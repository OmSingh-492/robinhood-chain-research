//! Validate a committed packet against the independent canonical block RPC.
use crate::m1_delta::CapturedBlock;
use alloy_primitives::{Address, B256, U256};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Packet {
    height: u64,
    header: Value,
    receipts: Vec<Value>,
    journal: CapturedBlock,
    #[serde(rename = "L1PricePerUnit")]
    l1_price_per_unit: Option<String>,
    timing: Option<Timing>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Timing {
    height: u64,
    block_hash: B256,
    parent_hash: B256,
    sequence: u64,
    #[serde(rename = "ExecutionUnixUS")]
    execution: u64,
    #[serde(rename = "CommitUnixUS")]
    commit: u64,
    #[serde(rename = "PublicationUnixUS")]
    publication: u64,
    #[serde(rename = "IngressUnixUS")]
    ingress: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct NodeClock {
    pub(crate) ingress: Option<u64>,
    pub(crate) execution: u64,
    pub(crate) commit: u64,
    pub(crate) publication: u64,
}

impl Packet {
    pub(crate) fn validate(self, height: u64, canonical: &Value) -> Option<(Vec<Vec<crate::graph::Slot>>, Vec<Value>, Option<U256>, Option<NodeClock>)> {
        // The ordinary block RPC is independent of the publication ring and its receipt cache.
        if self.height != height || self.header != *canonical || self.receipts.iter().any(|r| {
            r["from"].as_str().and_then(|a| a.parse::<Address>().ok()).is_none()
                || r.get("to").is_none() || r.get("contractAddress").is_none()
        }) {
            return None;
        }
        let writes = self.journal.into_writes(height, canonical, &self.receipts)?;
        let fee = self.l1_price_per_unit.as_deref().and_then(|s| {
            let digits = s.strip_prefix("0x")?;
            if digits.is_empty() || digits.len() > 64 || (digits.len() > 1 && digits.starts_with('0')) { return None; }
            U256::from_str_radix(digits, 16).ok()
        });
        let timing = self.timing.and_then(|t| {
            let (parent, hash) = crate::block_identity(canonical)?;
            (t.height == height && t.sequence.checked_add(crate::SEQ) == Some(height)
                && (t.parent_hash,t.block_hash) == (parent,hash)
                && t.execution > 0 && t.execution <= t.commit && t.commit <= t.publication
                && t.ingress.is_none_or(|ingress| ingress > 0 && ingress <= t.execution))
                .then_some(NodeClock { ingress:t.ingress, execution:t.execution, commit:t.commit, publication:t.publication })
        });
        Some((writes, self.receipts, fee, timing))
    }
}

#[derive(Deserialize)]
struct Response {
    result: Option<Packet>,
    error: Option<Value>,
}

// The node's direct packet (node M1_PACKET_HTTP=1, m2.conf m1_packet_direct=1): off for a minute after a refusal (a node without it, a timeout), then
// tried again. Its "null" is the RPC's null result. A read or parse failure takes the RPC for that height.
static DIRECT_OFF_UNTIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn fetch(rpc: &crate::graph::Rpc, height: u64) -> Option<(Packet, crate::graph::TraceTimes)> {
    fetch_with(rpc, height, crate::M1_PACKET_DIRECT.load(std::sync::atomic::Ordering::Relaxed))
}

fn fetch_with(rpc: &crate::graph::Rpc, height: u64, direct: bool) -> Option<(Packet, crate::graph::TraceTimes)> {
    use std::io::Read;
    use std::sync::atomic::Ordering::Relaxed;
    let mut times = crate::graph::TraceTimes { request: crate::ms(), mode: 4, ..Default::default() };
    if direct && DIRECT_OFF_UNTIL.load(Relaxed) <= times.request {
        match rpc.m1_direct(height) {
            Ok(response) => {
                times.headers = crate::ms();
                let mut wire = Vec::new();
                if response.into_reader().read_to_end(&mut wire).is_ok() {
                    times.body = crate::ms();
                    if let Ok(packet) = serde_json::from_slice::<Option<Packet>>(&wire) {
                        return packet.map(|p| (p, times));
                    }
                }
            }
            Err(_) => DIRECT_OFF_UNTIL.store(times.request + 60_000, Relaxed),
        }
        times.request = crate::ms();
    }
    let response = rpc.m1_response(height).ok()?;
    times.headers = crate::ms();
    let mut wire = Vec::new();
    response.into_reader().read_to_end(&mut wire).ok()?;
    times.body = crate::ms();
    let response: Response = serde_json::from_slice(&wire).ok()?;
    if response.error.is_some() { return None; }
    Some((response.result?, times))
}

/// A prefetch thread owns one packet reader. One request in flight preserves
/// its reply order while the owner looks up the independent canonical header.
pub(crate) struct Reader {
    requests: std::sync::mpsc::SyncSender<u64>,
    replies: std::sync::mpsc::Receiver<Option<(Packet, crate::graph::TraceTimes)>>,
}

impl Reader {
    pub(crate) fn new(url: &str) -> Self {
        let (requests, heights) = std::sync::mpsc::sync_channel(1);
        let (answers, replies) = std::sync::mpsc::sync_channel(1);
        let rpc = crate::graph::Rpc::new(url);
        std::thread::spawn(move || {
            for height in heights {
                if answers.send(fetch(&rpc, height)).is_err() { break; }
            }
        });
        Self { requests, replies }
    }

    pub(crate) fn alongside<T>(&mut self, height: u64, header: impl FnOnce() -> T) -> (T, Option<(Packet, crate::graph::TraceTimes)>) {
        let sent = self.requests.send(height).is_ok();
        let header = header();
        (header, if sent { self.replies.recv().ok().flatten() } else { None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use crate::{M1_JOURNAL, M1_PACKET_FEE, fetch_block_data, graph::Rpc};
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::Ordering::Relaxed;

    #[test]
    fn packet_and_trace_fallback_use_the_same_canonical_block() {
        let hash = B256::repeat_byte(1);
        let parent = B256::repeat_byte(2);
        let root = B256::repeat_byte(3);
        let tx = B256::repeat_byte(4);
        let account = Address::repeat_byte(5);
        let key = B256::repeat_byte(6);
        let value = B256::repeat_byte(7);
        let head = json!({"hash":hash,"parentHash":parent,"stateRoot":root,"number":"0x18","transactions":[tx],
            "timestamp":"0x10","l1BlockNumber":"0x1","baseFeePerGas":"0x7"});
        let receipt = json!({"blockNumber":"0x18","blockHash":hash,"transactionHash":tx,"transactionIndex":"0x0",
            "logs":[],"from":account,"to":null,"contractAddress":null});
        let packet = json!({"Height":24,"Header":head,"Receipts":[receipt],"Journal":{"Height":24,"Hash":hash,
            "Parent":parent,"Root":root,"Transactions":[{"TxHash":tx,"TxIndex":0,"Balances":null,
            "Slots":[{"Account":account,"Key":key,"Value":value}]}]}});
        // A canonical packet, malformed/reorg packet, missing enrichment and evicted packet
        // all pass through the same prefetch entry point as a live height.
        let mut wrong = packet.clone(); wrong["Journal"]["Parent"] = json!(root);
        let mut incomplete = packet.clone(); incomplete["Receipts"][0].as_object_mut().unwrap().remove("from");
        let original = M1_JOURNAL.swap(true, Relaxed);
        let old_fee = M1_PACKET_FEE.swap(false, Relaxed);
        let old_native = crate::M1_NATIVE.swap(false, Relaxed);
        let old_record = crate::record::RAW.swap(false, Relaxed);
        let mut with_fee = packet.clone();
        with_fee["L1PricePerUnit"] = json!("0x10000000000000000");
        with_fee["Timing"] = json!({"Height":24,"BlockHash":hash,"ParentHash":parent,"Sequence":24,
            "ExecutionUnixUS":110,"CommitUnixUS":200,"PublicationUnixUS":201,"IngressUnixUS":100});
        let mut zero = with_fee.clone();
        zero["L1PricePerUnit"] = json!("0x0");
        zero["Timing"]["BlockHash"] = json!(parent);
        let mut malformed = packet.clone();
        malformed["L1PricePerUnit"] = json!("0x00");
        let cases = [packet.clone(), wrong, incomplete, Value::Null, with_fee, zero, packet, malformed, Value::Null, Value::Null, Value::Null, Value::Null, Value::Null];
        for persistent in [false,true] {
        for (i, case) in cases.iter().cloned().enumerate() {
            let optimized_fee = (4..8).contains(&i);
            M1_JOURNAL.store(i <= 8, Relaxed);
            crate::M1_NATIVE.store(i >= 8, Relaxed);
            crate::record::RAW.store(i == 10, Relaxed);
            M1_PACKET_FEE.store(optimized_fee, Relaxed);
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let calls = match i { 1..=3 | 8 | 11 => 4, 6..=7 | 9..=10 | 12 => 3, _ => 2 };
            std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let mut trace_calls = 0;
                    for _ in 0..calls {
                        let (mut stream, _) = listener.accept().unwrap();
                        let mut reader = BufReader::new(&stream);
                        let mut len = None;
                        loop {
                            let mut line = String::new(); reader.read_line(&mut line).unwrap();
                            assert!(!line.is_empty()); if line == "\r\n" {break}
                            if let Some((key, value)) = line.split_once(':') && key.eq_ignore_ascii_case("content-length") {
                                len = Some(value.trim().parse::<usize>().unwrap());
                            }
                        }
                        let mut body = vec![0;len.unwrap()]; reader.read_exact(&mut body).unwrap();
                        let body: Value = serde_json::from_slice(&body).unwrap();
                        let mut reply = |request: &Value| {
                            let result = match request["method"].as_str().unwrap() {
                                "eth_getBlockByNumber" => head.clone(),
                                "eth_call" => {
                                    if optimized_fee { assert_eq!(request["params"][1],json!({"blockHash":hash,"requireCanonical":true})); }
                                    json!(B256::from(U256::from(13)))
                                },
                                "debug_m1Packet" => case.clone(),
                                "eth_getBlockReceipts" => {assert_eq!(request["params"][0],json!(hash));json!([receipt])},
                                "debug_traceBlockByHash" => {assert_eq!(request["params"][0],json!(hash));trace_calls+=1;
                                    if request["params"][1]["tracer"] == "m1WritesTracer" {
                                        assert!(matches!(i,8|9|11|12));
                                        if i == 11 { json!([{"txHash":tx,"error":"ReferenceError: m1WritesTracer is not defined"}]) }
                                        else { json!([{"txHash":if i == 12 {hash} else {tx},"result":{"Slots":[{"Account":account,"Key":key,"Value":value}],"Balances":null,"Removed":null,"ResetStorage":null}}]) }
                                    } else {
                                    let cfg = request["params"][1]["tracerConfig"].as_object().unwrap();
                                    let balance_key = cfg.keys().find(|key| *key != "prestateTracer").unwrap();
                                    json!([{"txHash":tx,"result":{"prestateTracer":{"pre":{},"post":{account.to_string():{"storage":{key.to_string():value}}}}, (balance_key):{}}}])}},
                                method => panic!("unexpected RPC {method}"),
                            };
                            json!({"jsonrpc":"2.0","id":request["id"],"result":result})
                        };
                        let reply=if let Some(r)=body.as_array() {Value::Array(r.iter().map(reply).collect())} else {reply(&body)};
                        let wire=serde_json::to_vec(&reply).unwrap();
                        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",wire.len()).unwrap();
                        stream.write_all(&wire).unwrap();
                    }
                    trace_calls
                });
                let rpc = Rpc::new(&url);
                let (writes,receipts,header,_,raw,(_,times),identity) = if persistent {
                    let mut reader = Reader::new(&url);
                    crate::fetch_block_with_reader(&rpc,24,0,"0x00000000",None,Some(&mut reader))
                } else {
                    fetch_block_data(&rpc,24,0,"0x00000000",None)
                };
                if i == 12 { assert!(writes.is_err()); }
                else {
                    let writes = writes.unwrap();
                    assert_eq!(writes.verify_canonical,matches!(i,8|9));
                    assert_eq!(writes.per_tx,vec![vec![(account,key,value)]]);
                }
                assert_eq!(raw.is_some(),i==10);
                assert_eq!(receipts.unwrap()[0],receipt);assert_eq!(header.0.unwrap().n,24);
                let fallback = (1..=3).contains(&i) || i >= 8;
                assert_eq!(identity,Some((parent,hash)));assert_eq!(times.mode==4,!fallback);
                assert_eq!(header.1,Some(match i {4=>2f64.powi(64),5=>0.0,_=>13.0}));
                assert_eq!(times.node.is_some(),i==4);
                assert_eq!(server.join().unwrap(),usize::from(fallback) + usize::from(i==11));
            });
        }
        }
        M1_JOURNAL.store(original, Relaxed);
        M1_PACKET_FEE.store(old_fee, Relaxed);
        crate::M1_NATIVE.store(old_native, Relaxed);
        crate::record::RAW.store(old_record, Relaxed);
    }

    // A tiny HTTP node: GET /m1/packet/<h> answers `direct` (None: 404), POST answers {"result": rpc}.
    fn node(direct: Option<Value>, rpc: Value, requests: usize) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        (url, std::thread::spawn(move || (0..requests).map(|_| {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new(); reader.read_line(&mut first).unwrap();
            let mut len = 0;
            loop {
                let mut line = String::new(); reader.read_line(&mut line).unwrap();
                if line == "\r\n" { break }
                if let Some((k, v)) = line.split_once(':') && k.eq_ignore_ascii_case("content-length") { len = v.trim().parse().unwrap(); }
            }
            let mut body = vec![0; len]; reader.read_exact(&mut body).unwrap();
            let (status, wire) = if first.starts_with("GET /m1/packet/24 ") {
                direct.as_ref().map_or(("404 Not Found", b"404 page not found".to_vec()), |d| ("200 OK", serde_json::to_vec(d).unwrap()))
            } else {
                ("200 OK", serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":rpc})).unwrap())
            };
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", wire.len()).unwrap();
            stream.write_all(&wire).unwrap();
            first.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
        }).collect()))
    }

    #[test]
    fn direct_slim_packet_validates_to_the_rpc_packet() {
        let (hash, parent, root, tx, account) = (B256::repeat_byte(1), B256::repeat_byte(2), B256::repeat_byte(3), B256::repeat_byte(4), Address::repeat_byte(5));
        let head = json!({"hash":hash,"parentHash":parent,"stateRoot":root,"number":"0x18","transactions":[tx],"timestamp":"0x10","logsBloom":format!("0x{}", "0".repeat(512))});
        let log = json!({"address":account,"topics":[B256::repeat_byte(8)],"data":"0x01","blockNumber":"0x18"});
        let mut full_log = log.clone();
        for (k, v) in [("transactionHash", json!(tx)), ("transactionIndex", json!("0x0")), ("blockHash", json!(hash)), ("blockTimestamp", json!("0x10")), ("logIndex", json!("0x0")), ("removed", json!(false))] { full_log[k] = v; }
        let receipt = |l: &Value| json!({"blockNumber":"0x18","blockHash":hash,"transactionHash":tx,"transactionIndex":"0x0","logs":[l],"from":account,"to":null,"contractAddress":null,"status":"0x1"});
        let mut full_receipt = receipt(&full_log);
        full_receipt["logsBloom"] = json!(format!("0x{}", "0".repeat(512)));
        let packet = |r: Value| json!({"Height":24,"Header":head,"Receipts":[r],"L1PricePerUnit":"0x10","Journal":{"Height":24,"Hash":hash,"Parent":parent,"Root":root,
            "Transactions":[{"TxHash":tx,"TxIndex":0,"Balances":null,"Slots":[{"Account":account,"Key":B256::repeat_byte(6),"Value":B256::repeat_byte(7)}]}]}});
        let (full, slim) = (packet(full_receipt), packet(receipt(&log)));
        let seen = |p: Option<(Packet, crate::graph::TraceTimes)>| p.unwrap().0.validate(24, &head).unwrap();
        // direct: one GET; then the RPC path alone: one POST
        let (url, server) = node(Some(slim.clone()), full.clone(), 2);
        let rpc = crate::graph::Rpc::new(&url);
        let (a, b) = (seen(fetch_with(&rpc, 24, true)), seen(fetch_with(&rpc, 24, false)));
        assert_eq!(server.join().unwrap(), ["GET /m1/packet/24", "POST /"]);
        assert_eq!((&a.0, a.2, a.3.is_none()), (&b.0, b.2, b.3.is_none()));
        assert_eq!(a.0, vec![vec![(account, B256::repeat_byte(6), B256::repeat_byte(7))]]);
        for k in ["address", "topics", "data", "blockNumber"] { assert_eq!(a.1[0]["logs"][0][k], b.1[0]["logs"][0][k]); }
        // "null": not in the ring, as the RPC's null result (no RPC call)
        let (url, server) = node(Some(Value::Null), full.clone(), 1);
        assert!(fetch_with(&crate::graph::Rpc::new(&url), 24, true).is_none());
        assert_eq!(server.join().unwrap(), ["GET /m1/packet/24"]);
        // a node without it: 404, then the RPC packet; the direct path rests a minute
        let (url, server) = node(None, full.clone(), 3);
        let rpc = crate::graph::Rpc::new(&url);
        let c = seen(fetch_with(&rpc, 24, true));
        let d = seen(fetch_with(&rpc, 24, true));
        assert_eq!(server.join().unwrap(), ["GET /m1/packet/24", "POST /", "POST /"]);
        assert_eq!((&c.0, &c.1), (&b.0, &b.1));
        assert_eq!(d.0, b.0);
    }
}
