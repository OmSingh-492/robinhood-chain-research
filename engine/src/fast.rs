//! Arbitrum's paid Fast Feed: each transaction the sequencer orders, with its receipt, as one JSON frame, in two auction
//! rounds a block about 125 ms apart. Nothing marks a round's end, so the next round's first transaction or a learned
//! quiet time declares it. The server keeps no backlog: whatever it sends while we are away is lost.
use alloy_primitives::{Address, B256, hex};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tungstenite::{Message, client::IntoClientRequest, stream::MaybeTlsStream};

/// The newest round the feed has shown: its block and the feed's number of the round (block << 8 | round). A block whose
/// last round is shown takes nothing more: a plan made for it would land a block late (`send::Sender::closes`).
pub static SHOWN: AtomicU64 = AtomicU64::new(0);
/// A delayed or replayed feed frame must never renew an expired block's send permission.
pub static NEWEST_BLOCK: AtomicU64 = AtomicU64::new(0);

/// Rounds the quiet time is learned from (about four minutes of them).
const GAPS: usize = 1024;

type Ws = tungstenite::WebSocket<MaybeTlsStream<TcpStream>>;

/// One sequenced transaction: its receipt's status, gas used, effective gas price and base fee, signed bytes and logs.
#[derive(Clone, Debug, PartialEq)]
pub struct FastTx {
    pub block: u64,
    pub index: u64,
    pub round: u64,
    pub ts_ms: u64,
    /// our clock at arrival
    pub at_ms: u64,
    pub hash: B256,
    pub ok: bool,
    pub gas: u64,
    pub price: u64,
    pub base: u64,
    pub raw: Vec<u8>,
    pub logs: Vec<(Address, Vec<B256>, Vec<u8>)>,
}

#[derive(Debug, PartialEq)]
pub enum Fast {
    Tx(FastTx),
    /// the round's transactions are all in: (block, round, how many, first and last arrival ms)
    Quiet(u64, u64, usize, u64, u64),
    /// the connection is down (why): nothing is known until the next Tx
    Down(String),
}

/// Runs forever on the calling thread: connects with the key, reconnects with backoff (1 s doubling to 30 s) and calls
/// `out` for every event in order. A read waits a millisecond at most, so a round's end is seen within one of its quiet
/// time being up (the v1 client spun on the socket for a whole core). `out` runs on this thread: it must hand work off.
pub fn run(url: &str, key: &str, out: &mut dyn FnMut(Fast)) {
    let (mut rounds, mut backoff) = (Rounds::new(), 1);
    loop {
        let why = match connect(url, key) {
            Ok(mut ws) => {
                backoff = 1;
                listen(&mut ws, &mut rounds, out)
            }
            Err(e) => e,
        };
        rounds.forget();
        out(Fast::Down(why));
        thread::sleep(Duration::from_secs(backoff));
        backoff = (backoff * 2).min(30);
    }
}

fn connect(url: &str, key: &str) -> Result<Ws, String> {
    let mut req = url.into_client_request().map_err(|e| e.to_string())?;
    if req.uri().scheme_str() != Some("wss") {
        return Err("The authenticated feed requires a wss URL".into());
    }
    req.headers_mut().insert("Authorization", format!("Bearer {}", key.trim()).parse().map_err(|_| "the key is not a header value")?);
    // our own socket, 5 s to connect and for each step of the handshake (`tungstenite::connect` waits for ever, and
    // follows redirects with every header, the key among them); a 401 here is a missing or expired ticket
    let host = req.uri().host().ok_or("Missing feed hostname")?;
    let port = req.uri().port_u16().unwrap_or(443);
    let addr = (host.trim_matches(&['[', ']'][..]), port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?
        .next()
        .ok_or("Missing feed address")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| format!("connect: {e}"))?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let (ws, _) = tungstenite::client_tls_with_config(req, tcp, None, None).map_err(|e| format!("handshake: {e}"))?;
    match ws.get_ref() {
        MaybeTlsStream::Rustls(s) => s.get_ref().set_read_timeout(Some(Duration::from_millis(1))).map_err(|e| e.to_string())?,
        _ => return Err("not a TLS stream".into()),
    }
    Ok(ws)
}

/// Reads until the connection fails, then says why.
fn listen(ws: &mut Ws, rounds: &mut Rounds, out: &mut dyn FnMut(Fast)) -> String {
    let mut heard = now_us();
    loop {
        let m = match ws.read() {
            Ok(m) => m,
            // (the read's millisecond is up; a signal ends it the same way)
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                let now = now_us();
                if let Some(q) = rounds.tick(now) {
                    out(q);
                }
                if now.saturating_sub(heard) > 90_000_000 {
                    return "no data for 90 s (the server pings every 30 s)".into();
                }
                continue;
            }
            Err(e) => return format!("read: {e}"),
        };
        let at = now_us();
        heard = at;
        let bytes = match &m {
            Message::Binary(b) => &b[..],
            Message::Text(s) => s.as_bytes(),
            // (1013: we fell more than 2048 messages behind)
            Message::Close(c) => return format!("closed: {c:?}"),
            // (a ping's pong is queued by tungstenite and goes out on the next read)
            _ => continue,
        };
        match parse(bytes, at / 1000) {
            Ok(t) => {
                NEWEST_BLOCK.fetch_max(t.block, Relaxed);
                SHOWN.store(t.block << 8 | t.round.min(255), Relaxed);
                if let Some(q) = rounds.arrive((t.block, t.round), t.ts_ms, at) {
                    out(q);
                }
                out(Fast::Tx(t));
            }
            Err(e) => {
                rounds.forget();
                out(Fast::Down(e));
            }
        }
    }
}

/// One frame. A malformed hash is left zero, as the logs still count; a malformed log fails the frame, as a lost log
/// would leave its pool wrong.
fn parse(bytes: &[u8], at_ms: u64) -> Result<FastTx, String> {
    let m: Value = serde_json::from_slice(bytes).map_err(|e| format!("feed json: {e}"))?;
    let (t, r) = (&m["transaction"], &m["transaction"]["receipt"]);
    let need = |v: &Value, what: &str| num(v).ok_or_else(|| format!("feed message without {what}"));
    // (a reverted transaction's logs may be null: none)
    let logs = r["logs"].as_array().into_iter().flatten().map(|l| {
        let topics = l["topics"].as_array()?.iter().map(|x| x.as_str()?.parse::<B256>().ok()).collect::<Option<Vec<_>>>()?;
        Some((l["address"].as_str()?.parse::<Address>().ok()?, topics, hex::decode(l["data"].as_str()?).ok()?))
    });
    Ok(FastTx {
        logs: logs.collect::<Option<Vec<_>>>().ok_or("feed message with a malformed log")?,
        block: need(&t["block_number"], "block")?,
        index: need(&t["tx_index"], "index")?,
        round: num(&m["pga_round"]).unwrap_or(0),
        ts_ms: need(&m["timestamp_ms"], "timestamp")?,
        at_ms,
        hash: t["tx_hash"].as_str().and_then(|h| h.parse().ok()).unwrap_or_default(),
        ok: num(&r["status"]) == Some(1),
        gas: num(&r["gas_used"]).unwrap_or(0),
        price: num(&r["effective_gas_price"]).unwrap_or(0),
        base: num(&r["base_fee"]).unwrap_or(0),
        raw: t["raw_tx"].as_str().and_then(|h| hex::decode(h).ok()).unwrap_or_default(),
    })
}

/// What ArbOS's transaction that opens a block brings (type 0x6a; its data, the envelope's last 132 bytes, is
/// `startBlock(uint256 l1BaseFee, uint64 l1BlockNumber, uint64 l2BlockNumber, uint64 timePassed)`): the L1 number and the
/// seconds since the block before. The block's second is the parent's and those, its L1 number the larger of the
/// parent's and that one (2,001 of 2,001 blocks each, 2026-11-11).
pub fn opening(raw: &[u8]) -> Option<(u64, u64)> {
    let d = raw.len().checked_sub(132).map(|k| &raw[k..]).filter(|d| raw[0] == 0x6a && d[..4] == [0x6b, 0xf6, 0xa4, 0x2d])?;
    let word = |k: usize| d[4 + 32 * k..28 + 32 * k].iter().all(|&b| b == 0).then(|| u64::from_be_bytes(d[28 + 32 * k..36 + 32 * k].try_into().unwrap()));
    Some((word(1)?, word(3)?))
}

/// A JSON number or a 0x-hex string.
fn num(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok())
}

fn now_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64)
}

/// Declares rounds over. The next (block, round) ends the open one at once; otherwise it ends after `quiet` us without an
/// arrival: 1.5 x (the gap 99 in 100 of the last GAPS rounds had none wider than + 1 ms of timestamp resolution), within
/// 3-40 ms, and 30 ms until GAPS rounds are seen. Gaps are the server's timestamps, so our own stalls never shrink them.
/// (The widest gap of all set the timer before: 35-40 ms of every round's 125, while 98 in 100 rounds have none over
/// 10 ms and 4 in 10,000 one over 30 ms; 28,000 rounds, 2026-11-11. A fixed 3 ms ended 10% of rounds early, v1.) A
/// transaction after its round's end reopens it, the round ends again, and its gap teaches the timer.
struct Rounds {
    key: (u64, u64),
    n: usize,
    first: u64,
    last: u64,
    ts: u64,
    open: bool,
    /// the widest gap inside this round so far, and those of the last GAPS rounds
    wide: u64,
    gaps: VecDeque<u64>,
    quiet: u64,
}

impl Rounds {
    fn new() -> Rounds {
        Rounds { key: (0, 0), n: 0, first: 0, last: 0, ts: 0, open: false, wide: 0, gaps: VecDeque::with_capacity(GAPS), quiet: 30_000 }
    }

    /// A transaction of `key` stamped `ts` (ms) arrived at `at` (us): the end of the round it closes, if any.
    fn arrive(&mut self, key: (u64, u64), ts: u64, at: u64) -> Option<Fast> {
        let mut done = None;
        if self.n > 0 && key == self.key {
            // (reopened: what its end recorded is taken back, and recorded again with this gap in it)
            if !self.open {
                self.gaps.pop_back();
            }
            self.wide = self.wide.max(ts.saturating_sub(self.ts));
        } else {
            done = self.end();
            (self.key, self.n, self.first, self.wide) = (key, 0, at, 0);
        }
        (self.n, self.last, self.ts, self.open) = (self.n + 1, at, ts, true);
        done
    }

    /// The end of the open round once nothing has arrived for the quiet time by `now` (us).
    fn tick(&mut self, now: u64) -> Option<Fast> {
        if self.open && now.saturating_sub(self.last) >= self.quiet { self.end() } else { None }
    }

    fn end(&mut self) -> Option<Fast> {
        if !self.open {
            return None;
        }
        self.open = false;
        if self.gaps.len() == GAPS {
            self.gaps.pop_front();
        }
        self.gaps.push_back(self.wide);
        if self.gaps.len() == GAPS {
            let mut v: Vec<u64> = self.gaps.iter().copied().collect();
            let g = *v.select_nth_unstable(GAPS - 1 - GAPS / 100).1;
            self.quiet = ((g.min(40) + 1) * 1500).clamp(3000, 40_000);
        }
        Some(Fast::Quiet(self.key.0, self.key.1, self.n, self.first / 1000, self.last / 1000))
    }

    /// A drop or a lost frame cuts the open round: it is never declared over.
    fn forget(&mut self) {
        (self.n, self.open) = (0, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{address, keccak256};

    #[test]
    fn fast_feed_message_parses() {
        let sync = keccak256("Sync(uint112,uint112)");
        let raw = format!(
            r#"{{"version":1,"timestamp_ms":1793225753123,"pga_round":2,"transaction":{{"block_number":519177354,"tx_index":3,"raw_tx":"0x02","tx_hash":"0x{}","receipt":{{"status":"0x1","gas_used":"0x5208","gas_used_for_l1":"0x0","cumulative_gas_used":"0x5208","effective_gas_price":"0x989680","base_fee":"0x989680","logs":[{{"address":"0x82aF49447D8a07e3bd95BD0d56f35241523fBab1","topics":["{}","0x0000000000000000000000000000000000000000000000000000000000000001"],"data":"0x0000000000000000000000000000000000000000000000000000000000000005"}}]}}}}}}"#,
            "ab".repeat(32),
            sync
        );
        let t = parse(raw.as_bytes(), 7).unwrap();
        assert_eq!((t.block, t.index, t.round, t.ts_ms, t.at_ms, &t.raw[..]), (519177354, 3, 2, 1793225753123, 7, &[2u8][..]));
        assert_eq!((t.hash, t.ok, t.gas, t.price, t.base), (B256::repeat_byte(0xab), true, 21000, 10_000_000, 10_000_000));
        assert_eq!(t.logs, vec![(address!("82aF49447D8a07e3bd95BD0d56f35241523fBab1"), vec![sync, B256::with_last_byte(1)], B256::with_last_byte(5).to_vec())]);
        assert!(parse(raw.replace(&"ab".repeat(32), "ab").as_bytes(), 0).is_ok_and(|t| t.hash.is_zero() && t.logs.len() == 1), "a malformed hash never costs the logs");
        assert!(parse(raw.replace(r#""data":"0x"#, r#""data":"0xz"#).as_bytes(), 0).is_err(), "a malformed log fails the frame");
        assert!(parse(b"{}", 0).is_err());
    }

    /// Blocks 523337889 and 523337890 (their headers: seconds 1794417098 after 1794417097, then the same; L1 number
    /// 26393093, then 26393095).
    #[test]
    fn opening_transaction_brings_the_l1_number_and_the_seconds_passed() {
        let raw = |l1: &str, passed: &str| hex::decode(format!("6af88982a4b1b8846bf6a42d{}{:0>64}{:0>64}{:0>64}", "0".repeat(64), l1, "1f3180a1", passed)).unwrap();
        assert_eq!((opening(&raw("192ba05", "1")), opening(&raw("192ba07", "0"))), (Some((26393093, 1)), Some((26393095, 0))));
        let mut other = raw("192ba05", "1");
        other[8] ^= 1;
        assert_eq!((opening(&other), opening(&raw("192ba05", "1")[1..]), opening(&[0x6a]), opening(&[])), (None, None, None, None), "another call, another type, too short");
    }

    #[test]
    fn rounds_end_on_the_next_round_or_after_the_quiet_time() {
        let mut r = Rounds::new();
        assert_eq!(r.arrive((10, 1), 1000, 1_000_000), None);
        assert_eq!(r.tick(1_029_999), None, "a gap under the 30 ms start timer keeps the round open");
        assert_eq!(r.arrive((10, 1), 1029, 1_030_000), None);
        assert_eq!(r.arrive((10, 2), 1040, 1_040_000), Some(Fast::Quiet(10, 1, 2, 1000, 1030)), "the next round ends it at once");
        assert_eq!(r.tick(1_069_999), None);
        assert_eq!(r.tick(1_070_000), Some(Fast::Quiet(10, 2, 1, 1040, 1040)), "30 ms of quiet ends it");
        assert_eq!(r.tick(1_100_000), None, "once");
        assert_eq!(r.arrive((10, 2), 1080, 1_080_000), None, "a late transaction reopens its round");
        assert_eq!(r.tick(1_110_000), Some(Fast::Quiet(10, 2, 2, 1040, 1080)));
        assert_eq!(r.arrive((11, 1), 1200, 1_200_000), None);
        r.forget();
        assert_eq!(r.arrive((11, 2), 1300, 1_300_000), None, "a round cut by a drop is never declared over");
    }

    #[test]
    fn quiet_time_is_learned_from_what_99_in_100_rounds_stay_within() {
        // GAPS rounds of two transactions, `many` of them `wide` ms apart and the rest 1 ms
        let learned = |wide: u64, many: usize| {
            let (mut r, mut ts) = (Rounds::new(), 0);
            for i in 0..GAPS {
                ts += 100;
                assert_eq!(r.arrive((i as u64, 1), ts, ts * 1000).is_some(), i > 0, "a round's first transaction ends the round before");
                ts += if i < many { wide } else { 1 };
                assert_eq!(r.arrive((i as u64, 1), ts, ts * 1000), None);
                assert_eq!(r.quiet, 30_000, "30 ms until GAPS rounds are seen");
            }
            assert!(r.arrive((GAPS as u64, 1), ts + 100, (ts + 100) * 1000).is_some());
            r.quiet
        };
        let rare = GAPS / 100;
        assert_eq!((learned(30, rare), learned(30, rare + 1), learned(5, rare + 1), learned(0, GAPS)), (3000, 40_000, 9000, 3000), "1 round in 100 wider than the rest does not set the timer; more do");
        // a round reopened by a late transaction counts once, with the late gap
        let mut r = Rounds::new();
        assert_eq!(r.arrive((1, 1), 1000, 1_000_000), None);
        assert!(r.tick(1_030_000).is_some());
        assert_eq!(r.arrive((1, 1), 1035, 1_035_000), None);
        assert!(r.tick(1_065_000).is_some());
        assert_eq!(r.gaps, [35]);
    }
}
