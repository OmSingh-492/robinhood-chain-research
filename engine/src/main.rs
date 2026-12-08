mod comp;
mod exec;
mod fast;
mod graph;
mod m1_capture;
mod m1_code;
mod m1_delta;
mod m1_heads;
mod m1_ahead;
mod unknown_report;
mod m1_chain;
mod record;
mod replay_five;
mod replay_first_touch;
mod native;
mod pass1;
mod prof;
mod ports;
mod quote;
mod search;
mod send;
mod snap;

use alloy_primitives::{Address, B256, U256};
use graph::*;
use quote::Hdr;
use search::Search;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tungstenite::Message;

const NODE: &str = "http://localhost:8547";
/// One round of the sequencer's auction in ms (two a block).
const ROUND: u64 = 100;
const HEADS: &str = "ws://localhost:8548";
// The default feed endpoint is the local Nitro relay.
const FEED: &str = "ws://localhost:9642";

fn node() -> String {
    std::env::var("NODE_URL").unwrap_or_else(|_| NODE.into())
}

fn work_dir() -> std::path::PathBuf {
    std::env::var_os("ROBINHOOD_ENGINE_DIR")
        .map_or_else(|| ".robinhood-engine".into(), std::path::PathBuf::from)
}
const SEQ: u64 = 0;
const LOAD: u8 = 0;
const CHECK: u8 = 1;
/// A normal load with diagnostic samples. A successful load always adds its state to the mirror.
const MEASURE: u8 = 2;
/// Recheck an unmirrored watch's dedicated token balances on the bounded idle worker.
const WATCH: u8 = 3;
const KINDS: [&str; 4] = ["load", "check", "measure", "watch"];
/// Loader jobs running (pool, kind, start ms): the minute line names those past 5 s (a job that never ends never reports).
static INFLIGHT: Mutex<Vec<(u32, u8, u64)>> = Mutex::new(Vec::new());
struct Flight((u32, u8, u64));
impl Drop for Flight {
    fn drop(&mut self) {
        INFLIGHT.lock().unwrap().retain(|x| *x != self.0);
    }
}
/// A pool's key in logs and probe_first.txt: its id where it has one, else its address.
fn pool_key(q: &Pool) -> String {
    if q.id.is_zero() { format!("{:?}", q.addr) } else { format!("{:?}", q.id) }.to_lowercase()
}

// 0 = streaming, 1 = buffered, 2 = buffered with uncompressed loopback trace replies.
static M1_BUFFER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static M1_NATIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static M1_JOURNAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static M1_PACKET_FEE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static M1_PACKET_DIRECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
// m2.conf m1_ahead=K (blocks read ahead, `m1_ahead`; 0 = off) and m1_ahead_verify=1 (read as before, count differences)
static M1_AHEAD: AtomicU64 = AtomicU64::new(0);
static M1_AHEAD_VERIFY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static M1_YIELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn m1_settings() {
    let cfg = conf("m2.conf");
    M1_BUFFER.store(match cfg.get("m1_buffer").map(String::as_str) { Some("1") => 1, Some("2") => 2, _ => 0 }, Relaxed);
    M1_NATIVE.store(cfg.get("m1_native").is_some_and(|v| v == "1"), Relaxed);
    M1_JOURNAL.store(cfg.get("m1_journal").is_some_and(|v| v == "1"), Relaxed);
    M1_PACKET_FEE.store(cfg.get("m1_packet_fee").is_some_and(|v| v == "1"), Relaxed);
    M1_PACKET_DIRECT.store(cfg.get("m1_packet_direct").is_some_and(|v| v == "1"), Relaxed);
    M1_YIELD.store(cfg.get("m1_yield").is_some_and(|v| v == "1"), Relaxed);
    M1_AHEAD.store(cfg.get("m1_ahead").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0).min(64), Relaxed);
    M1_AHEAD_VERIFY.store(cfg.get("m1_ahead_verify").is_some_and(|v| v == "1"), Relaxed);
}

type Job = (u32, Pool, u8);

thread_local! {
    static M2_COORDINATOR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether this thread keeps to BG_CPUS (`search::background`).
    static BG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn split_stages() -> bool {
    static ENABLED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var("M2_SPLIT_STAGES").as_deref() == Ok("1"));
    *ENABLED
}

/// The calling thread, and the threads it starts from now, on the cores from `lo` up. Cores 0 and 1 are the node's and
/// M1's but for a step (which has every core) and the idle class: the next block is executed and traced on them while
/// M2's idle work and a first build run (run 236 without this: the node's head 8 ms after the feed, not 1-2).
fn cores(lo: usize) {
    // (a thread `search::background` put on BG_CPUS stays there; and the engine's own cores are read by `main` before
    // any thread: read first by the builder after its move they were CPU 5 alone, and M2's thread followed it there)
    if BG.get() {
        return;
    }
    // (only ever the cores the engine was started on, its taskset: the node has the others to itself here, and M1 keeps
    // the first third of ours, two at most)
    static OWN: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
    unsafe {
        let own = OWN.get_or_init(|| {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set);
            (0..libc::CPU_SETSIZE as usize).filter(|&c| libc::CPU_ISSET(c, &set)).collect()
        });
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        static STAGES: std::sync::OnceLock<Option<(Vec<usize>, Vec<usize>)>> = std::sync::OnceLock::new();
        let stages = STAGES.get_or_init(|| split_stages().then(|| {
            let m1 = std::env::var("M1_CPUS").expect("split stages require M1_CPUS");
            let parse = |value: &str| {
                let cpus: Vec<usize> = value.split(',').map(|v| v.trim().parse().expect("invalid stage CPU")).collect();
                assert!(!cpus.is_empty() && cpus.iter().all(|c| own.contains(c)), "empty stage or CPU outside launch affinity");
                cpus
            };
            let producer = parse(&m1);
            let consumer = parse(&std::env::var("M2_CPUS").expect("M1_CPUS requires M2_CPUS"));
            // Linux sibling IDs can be a comma-separated list of ranges (e.g. 0-1,4-5).
            for cpu in &producer {
                let list = fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"))
                    .expect("read Linux physical CPU topology for split stages");
                for entry in list.trim().split(',') {
                    let (lo, hi) = entry.split_once('-').unwrap_or((entry, entry));
                    let siblings = lo.parse::<usize>().expect("invalid topology CPU")..=hi.parse::<usize>().expect("invalid topology CPU");
                    assert!(consumer.iter().all(|c| !siblings.contains(c)), "M1 and M2 share a physical core");
                }
            }
            (producer, consumer)
        }));
        let cpus = match stages {
            Some((producer, consumer)) => if M2_COORDINATOR.get() { consumer.as_slice() } else { producer.as_slice() },
            None => &own[lo.min(own.len() / 3)..],
        };
        for &cpu in cpus { libc::CPU_SET(cpu, &mut set); }
        let rc = libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set);
        if stages.is_some() { assert_eq!(rc, 0, "setting M1/M2 affinity: {}", std::io::Error::last_os_error()); }
    }
}

#[derive(Clone)]
enum Ev {
    /// Replay-only envelope holding all five ready block events in source order.
    ReadyFive(replay_five::Release, VecDeque<Ev>),
    /// Ordered after all M1 parent loads, sent to the builder alone.
    ReplayParentLoaded(u64),
    /// block, writes, changed pools, head time, pools with liquidity events, header, L1 price, when M1 handed it over
    /// (ms), and the words keyed by the next block's number as they are at this one (`Graph::number`)
    Block(u64, Arc<Vec<Slot>>, Vec<u32>, u64, Vec<(u32, f64)>, Hdr, f64, u64, Vec<((Address, B256), B256)>, Option<Arc<ReceiptProof>>, Option<Arc<BlockWrites>>, Option<(send::ProofBlock, bool)>, Option<Arc<Vec<Value>>>),
    /// who traded in a block, sent after it (no search waits on it): the block, its base fee, the receipts of
    /// transactions to our executor, every transaction that touched a pool (from, to, tip, gas used, pools)
    Seen(u64, u64, Vec<Value>, Vec<Touch>),
    Merge(u32, u64, Vec<Slot>, Pool, Vec<Span>),
    Add(Pool),
    Reset(u64),
    /// the engine is stopping: save the search state (all events before this one replayed), then acknowledge
    Save(mpsc::Sender<bool>),
    /// a block foretold from the feed before the node has it (`foretell`), to M2 only: the block, its writes, the words
    /// keyed by the next block's number, its header, and (when it was ready in ms, its transactions, those traced again,
    /// then for a round of the Fast Feed: the round, whose writes these are on top of the block's earlier rounds, and
    /// when its first transaction came; 0 and 0 for a whole block of the free feed), and the round's liquidity events
    /// (the contract and the first topic of each Mint, Burn and ModifyLiquidity log; none known for the free feed)
    // Receipt rounds also carry the block's actual L1 gas estimate.
    Told(u64, Vec<Slot>, Vec<((Address, B256), B256)>, Hdr, [u64; 5], Vec<(Address, B256)>, Option<f64>),
    /// account code read anew at a block (`m1_code`: type-4 authorities, accounts created or cleared), M1 to the builder
    /// and M2 in its order
    Code(u64, Vec<(Address, quote::Code)>),
}

enum Req {
    /// slots, code, and pools whose bounds missed state (`Search::prefetch`)
    Fetch(Vec<(Address, B256)>, Vec<Address>, Vec<u32>),
    Caps(Vec<u32>),
    /// native V3/V4 pools whose largest liquidity to scan (M2-PROOF.md E4)
    Lmax(Vec<u32>),
}

/// m2.conf every: whether M2 steps on the block it holds before it takes the next event. With m2.conf merge never:
/// the step comes once the queue is empty, on the newest block, for the pools of every block taken meanwhile.
fn step_before_next_block(ordered: bool, lag: u64, stopping: bool, merge: u64) -> bool {
    merge == 0 && (ordered || lag < 9000 && !stopping)
}

/// m2.conf merge above 1: the ms a step on the block held waits for a block the node has announced and M1 has not
/// handed over yet (M2 has held this one, its queue empty, since `from`): `merge - 1` ms in all, never while stopping.
fn merge_wait(merge: u64, head: u64, block: u64, from: u64, now: u64, stopping: bool) -> u64 {
    if merge > 1 && head > block && !stopping { (from + merge - 1).saturating_sub(now) } else { 0 }
}

/// m2.conf merge on a queue as M2's loop takes it: the blocks handed over while a step ran (or a restart's backlog) are
/// all applied, in order, and one step follows on the last, with the pools of all of them; a block alone is stepped on
/// at once, as before. Without merge each block has its step.
#[cfg(test)]
#[test]
fn merge_steps_once_on_the_newest_queued_block_with_every_blocks_pools() {
    // (block, the pools it moved); `run` is the loop's shape: apply, then step or take the next
    let run = |queues: &[Vec<(u64, Vec<u32>)>], merge: u64| {
        let (mut applied, mut steps, mut changed): (Vec<u64>, Vec<(u64, Vec<u32>)>, std::collections::BTreeSet<u32>) = Default::default();
        for queue in queues {
            let mut last = None;
            for (n, pools) in queue {
                applied.push(*n);
                changed.extend(pools);
                last = Some(*n);
                if step_before_next_block(true, 0, false, merge) {
                    steps.push((last.take().unwrap(), std::mem::take(&mut changed).into_iter().collect()));
                }
            }
            if let Some(n) = last {
                steps.push((n, std::mem::take(&mut changed).into_iter().collect()));
            }
        }
        (applied, steps)
    };
    // a quiet block, a burst of five behind a slow step, a restart's backlog of 3,000
    let backlog: Vec<(u64, Vec<u32>)> = (7..3007).map(|n| (n, vec![(n % 50) as u32, 900])).collect();
    let queues = vec![vec![(1, vec![4])], (2..7).map(|n| (n, vec![n as u32, 9])).collect(), backlog];
    let (applied, steps) = run(&queues, 1);
    assert_eq!(applied, (1..3007).collect::<Vec<_>>(), "every block applied, in order");
    assert_eq!(steps.iter().map(|s| s.0).collect::<Vec<_>>(), vec![1, 6, 3006], "one step a queue, on its newest block");
    assert_eq!(steps[1].1, vec![2, 3, 4, 5, 6, 9], "with the pools of every block of the burst, each once");
    assert_eq!(steps[2].1, (0..50).chain([900]).collect::<Vec<_>>());
    let (applied, steps) = run(&queues, 0);
    assert_eq!((applied.len(), steps.len()), (3006, 3006), "ordered stepping: a step a block");
}

#[cfg(test)]
#[test]
fn merge_waits_only_for_an_announced_block_and_only_so_long() {
    assert_eq!(merge_wait(0, 9, 8, 100, 100, false), 0);
    assert_eq!(merge_wait(1, 9, 8, 100, 100, false), 0);
    assert_eq!(merge_wait(16, 9, 8, 100, 104, false), 11);
    assert_eq!(merge_wait(16, 9, 8, 100, 115, false), 0);
    assert_eq!(merge_wait(16, 8, 8, 100, 104, false), 0);
    assert_eq!(merge_wait(16, 9, 8, 100, 104, true), 0);
}

fn builder_stamp(source: (u64, u64), replica: (u64, u64)) -> std::cmp::Ordering {
    if source.0 < replica.0 { std::cmp::Ordering::Less }
    else if source > replica { std::cmp::Ordering::Greater }
    else { std::cmp::Ordering::Equal }
}

#[cfg(test)]
#[test]
fn proof_fifo_drains_each_block_and_holds_future_builder_work() {
    assert!(step_before_next_block(true, 10_000, true, 0));
    assert!(step_before_next_block(true, 10_000, false, 0));
    assert!(!step_before_next_block(false, 10_000, false, 0));
    use std::cmp::Ordering::{Equal, Greater, Less};
    assert_eq!(builder_stamp((2, 100), (2, 101)), Equal);
    assert_eq!(builder_stamp((2, 101), (2, 101)), Equal);
    assert_eq!(builder_stamp((2, 102), (2, 101)), Greater);
    assert_eq!(builder_stamp((1, 150), (2, 101)), Less);
    assert_eq!(builder_stamp((3, 30), (2, 101)), Greater);
}

enum Msg {
    /// fetched slots and code at a block; the flag: the answer to M2's own request (else the builder's other work)
    Slots(u64, u64, Vec<((Address, B256), B256)>, Vec<(Address, quote::Code)>, bool),
    Pools(Vec<search::Built>, usize),
    Caps(Vec<(u32, u64, [f64; 2])>),
    /// (pool, block scanned at, largest liquidity and token capacities; None when the scan failed or did not add up)
    Lmax(Vec<(u32, u64, Option<(quote::Lmax, [f64; 2])>)>),
    /// pools whose quotes read the clock, with what they read (bit 2: the output moves with it, measured again)
    Reads(Vec<(u32, u8)>),
    /// the background loop's profitable plans and the block whose state they were found on (M2 prices each again)
    Bg(u64, Vec<search::Opp>),
    Done,
    /// Builder has handled the parent-load marker and published its initial builds.
    ReplayParentBuilt(u64),
}

/// Block n's header (number, timestamp, L1 block, base fee); None when the node errs or a field is missing (never
/// zeros: a zero base fee or L1 block would price gas at nothing and fail every deadline).
fn header(rpc: &Rpc, n: u64) -> Option<Hdr> {
    let hb = rpc.call("eth_getBlockByNumber", json!([hexn(n), false])).ok()?;
    parsed_header(n, &hb)
}

fn parsed_header(n: u64, hb: &Value) -> Option<Hdr> {
    let num = |k: &str| hb[k].as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok());
    if num("number")? != n { return None; }
    Some(Hdr { n, ts: num("timestamp")?, l1: num("l1BlockNumber")?, fee: num("baseFeePerGas")? })
}

type ReceiptPart = (Arc<Vec<Value>>, Hdr, f64);
struct ReceiptOffer {
    height: u64,
    timestamp: u64,
    receipts: Arc<Vec<Value>>,
    words: ReceiptWords,
    sent: HashSet<(Address,B256)>,
}
type BlockData = (Result<BlockWrites, String>, Option<Arc<Vec<Value>>>, (Option<Hdr>, Option<f64>), [u64; 3], Option<record::Raw>, (u64, TraceTimes), Option<(B256, B256)>);
// Validate identity and order before exposing a partial response to M2.
fn receipt_batch(n: u64, head: &Value, rec: &[Value]) -> bool {
    let num = |v: &Value| u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok();
    let Some(hash) = head["hash"].as_str().and_then(|h| h.parse::<B256>().ok()) else { return false };
    num(&head["number"]) == Some(n) && head["transactions"].as_array().is_some_and(|txs| txs.len() == rec.len() &&
        rec.iter().zip(txs).enumerate().all(|(i,(r,t))| num(&r["blockNumber"]) == Some(n) && num(&r["transactionIndex"]) == Some(i as u64)
            && r["blockHash"].as_str().and_then(|h| h.parse::<B256>().ok()) == Some(hash)
            && t.as_str().and_then(|h| h.parse::<B256>().ok()).is_some() && r["transactionHash"] == *t && r["logs"].as_array().is_some_and(|logs| logs.iter().all(|l| l["removed"] != true
                && l.get("blockHash").is_none_or(|h| h == &r["blockHash"]) && l.get("transactionHash").is_none_or(|h| h == t)))))
}

fn round_differences(g: &Graph, real: &HashMap<(Address,B256),B256>, told: &HashMap<(Address,B256),B256>, receipt: bool) -> HashSet<(Address,B256)> {
    real.iter().filter(|(k,v)| told.get(*k) != Some(*v)).map(|(k,_)| *k)
        .chain(told.iter().filter(|(k,v)| !real.contains_key(*k) && (!receipt || g.slots.get(*k).map(|x| &x.0) != Some(*v))).map(|(k,_)| *k)).collect()
}

fn receipt_owners(g: &Graph, off: &HashSet<(Address,B256)>, liq: &[(u32,f64)], dirty: &mut HashSet<u32>) {
    for k in off {
        dirty.extend(g.write_pools(k));
        dirty.extend(g.home.get(&k.0).copied().filter(|&p| p != NONE));
    }
    dirty.extend(liq.iter().map(|x| x.0));
}

fn receipt_family(kind: usize) -> usize { [0, 1, 1, 2, 2][kind] }

// Compare final writes, including deletions. An unwritten prediction is checked
// against the original mirror, before applying the block.
fn receipt_conflicts(g: &Graph, words: &ReceiptWords, writes: &[Slot]) -> [u64; 3] {
    let real: HashMap<_, _> = writes.iter().map(|&(a,k,v)| ((a,k),v)).collect();
    let mut bad = [0; 3];
    for (k, &(v,kind,_)) in words {
        let actual = real.get(k).copied().or_else(|| g.slots.get(k).map(|x| x.0));
        if actual.is_some_and(|value| value != v) { bad[receipt_family(kind)] += 1; }
    }
    bad
}

/// Header and L1 base-fee estimate in a single JSON-RPC batch (one HTTP round-trip instead of two).
fn header_and_l1(rpc: &Rpc, n: u64, l1_sel: &str) -> ((Option<Hdr>, Option<f64>), Option<Value>, Option<Value>) {
    let tag = hexn(n);
    let Ok(r) = rpc.header_batch(vec![
        ("eth_getBlockByNumber", json!([tag, false])),
        ("eth_call", json!([{ "to": "0x000000000000000000000000000000000000006C", "data": l1_sel }, hexn(n)])),
    ]) else {
        return ((None, None), None, None);
    };
    let hd = r.first().and_then(|hb| parsed_header(n,hb));
    let fee = r.get(1).and_then(fee_from_abi);
    let mut raw=r.into_iter();
    ((hd, fee), raw.next(), raw.next().filter(|_|fee.is_some()))
}

fn fee_from_abi(value: &Value) -> Option<f64> {
    value.as_str()?.parse::<B256>().ok().map(|w| search::fl(U256::from_be_slice(w.as_slice())))
}

fn canonical_fee(rpc: &Rpc, height: u64, hash: B256, selector: &str) -> Option<(f64, Value)> {
    let address = "0x000000000000000000000000000000000000006c";
    let call = json!({"to":address,"data":selector});
    let tag = json!({"blockHash":hash,"requireCanonical":true});
    let raw = match rpc.call("eth_call", json!([&call,&tag])) {
        Ok(raw) => raw,
        Err(e) if e.contains("missing trie node") || e.contains("historical state") => {
            // Nitro's trace backend can recreate a missing post-state from a retained ancestor.
            let result = rpc.call("debug_traceCall", json!([call,tag,{
                "tracer":"callTracer","tracerConfig":{"onlyTopCall":true},"timeout":"5s"}])).ok()?;
            let value = traced_fee_output(&result, address, selector)?;
            let roots = rpc.call("debug_intermediateRoots", json!([hash,{}])).ok()?;
            let header = rpc.call("eth_getBlockByNumber", json!([hexn(height),false])).ok()?;
            let (parent, confirmed) = block_identity(&header)?;
            if confirmed != hash { return None; }
            if header["transactions"].as_array()?.is_empty() {
                let prior = rpc.call("eth_getBlockByHash", json!([parent,false])).ok()?;
                if !roots.as_array()?.is_empty() || block_identity(&prior)?.1 != parent
                    || !same_state_root(&prior, &header) { return None; }
            } else if !recreated_root_matches(&roots, &header) { return None; }
            value.clone()
        }
        Err(_) => return None,
    };
    Some((fee_from_abi(&raw)?, raw))
}

fn same_state_root(a: &Value, b: &Value) -> bool {
    a["stateRoot"].as_str().and_then(|v| v.parse::<B256>().ok()).is_some_and(|root|
        b["stateRoot"].as_str().and_then(|v| v.parse::<B256>().ok()) == Some(root))
}

fn recreated_root_matches(roots: &Value, header: &Value) -> bool {
    let (Some(roots), Some(txs)) = (roots.as_array(), header["transactions"].as_array()) else { return false; };
    let root = header["stateRoot"].as_str().and_then(|v| v.parse::<B256>().ok());
    !roots.is_empty() && roots.len() == txs.len() && root.is_some()
        && roots.last().and_then(Value::as_str).and_then(|v| v.parse::<B256>().ok()) == root
}

fn traced_fee_output<'a>(trace: &'a Value, address: &str, selector: &str) -> Option<&'a Value> {
    (trace.get("error").is_none() && trace["type"].as_str() == Some("CALL")
        && trace["to"].as_str()?.eq_ignore_ascii_case(address)
        && trace["input"].as_str()?.eq_ignore_ascii_case(selector)).then(|| &trace["output"])
}

#[cfg(test)]
#[test]
fn recreated_fee_accepts_only_the_requested_successful_call() {
    let a = "0x000000000000000000000000000000000000006c";
    let selector = "0xf5d6ded7";
    let root = B256::repeat_byte(3);
    let header = json!({"stateRoot":root,"transactions":["tx"]});
    assert!(recreated_root_matches(&json!([root]),&header));
    assert!(same_state_root(&header,&header));
    assert!(!same_state_root(&json!({}),&json!({})));
    assert!(!same_state_root(&json!({"stateRoot":B256::ZERO}),&header));
    for bad in [json!([]),json!([root,root]),json!([B256::ZERO]),json!([null])] {
        assert!(!recreated_root_matches(&bad,&header));
    }
    let good = json!({"type":"CALL","to":a,"input":selector,"output":format!("{:#066x}",19u64)});
    assert_eq!(traced_fee_output(&good,a,selector).and_then(fee_from_abi),Some(19.0));
    for (k,v) in [("error", "execution reverted"), ("type","CREATE"), ("to","0x01"), ("input","0x00"), ("output","0x01")] {
        let mut bad=good.clone();bad[k]=json!(v);
        assert!(traced_fee_output(&bad,a,selector).and_then(fee_from_abi).is_none());
    }
}

fn block_identity(header: &Value) -> Option<(B256, B256)> {
    Some((header["parentHash"].as_str()?.parse().ok()?, header["hash"].as_str()?.parse().ok()?))
}

fn canonical_checkpoint_hash(rpc: &Rpc, height: u64) -> Option<B256> {
    let block = rpc.call("eth_getBlockByNumber", json!([hexn(height), false])).ok()?;
    if block["number"].as_str().and_then(|v| u64::from_str_radix(v.strip_prefix("0x")?, 16).ok()) != Some(height) {
        return None;
    }
    block_identity(&block).map(|(_, hash)| hash)
}

fn resume_checkpoint(graph: &mut Graph, anchor: Option<B256>, start: u64, canonical: impl FnOnce(u64) -> B256) -> bool {
    if anchor.is_some_and(|hash| canonical(graph.block) == hash) {
        // No pre-checkpoint worker survives restart. The restored graph has its
        // final values and recent writes; all newly admitted reads must start here.
        graph.base = graph.block;
        return true;
    }
    eprintln!("checkpoint at {} lacks a matching canonical identity; retaining the pool catalog and reloading state at {start}", graph.block);
    graph.reset(start);
    false
}

fn startup_checkpoint_hash(rpc: &Rpc, height: u64) -> B256 {
    (0..60).find_map(|attempt| {
        if attempt != 0 { thread::sleep(Duration::from_secs(1)); }
        canonical_checkpoint_hash(rpc, height)
    }).expect("canonical checkpoint header unavailable for a minute")
}

static JOURNAL_HITS: AtomicU64 = AtomicU64::new(0);
static JOURNAL_FALLBACKS: AtomicU64 = AtomicU64::new(0);

fn fetch_block_data(rpc: &Rpc, n: u64, queued: u64, l1_sel: &str, early: Option<&mut dyn FnMut(ReceiptPart)>) -> BlockData {
    fetch_block_with_reader(rpc, n, queued, l1_sel, early, None)
}

fn fetch_block_with_reader(rpc: &Rpc, n: u64, queued: u64, l1_sel: &str, early: Option<&mut dyn FnMut(ReceiptPart)>, reader: Option<&mut m1_capture::Reader>) -> BlockData {
    let capture = record::RAW.load(std::sync::atomic::Ordering::Acquire);
    let journal = M1_JOURNAL.load(Relaxed);
    let native = M1_NATIVE.load(Relaxed);
    // An ordered live search consumes the canonical packet, or the existing hash-pinned
    // trace fallback. Number-only legacy reads are still available for historical benchmarks.
    let pin_live = search::ordered_fifo() && std::env::var_os("REPLAY").is_none();
    if journal || native || pin_live {
        let packet_fee = pin_live || journal && M1_PACKET_FEE.load(Relaxed);
        let header = || {
            if packet_fee {
                let raw = rpc.call("eth_getBlockByNumber", json!([hexn(n), false])).ok();
                ((raw.as_ref().and_then(|v| parsed_header(n, v)), None), raw, None)
            } else {
                header_and_l1(rpc, n, l1_sel)
            }
        };
        let (read_header, captured) = if !journal || capture {
            (header(), None)
        } else if let Some(reader) = reader {
            reader.alongside(n, header)
        } else {
            thread::scope(|scope| {
                let packet = scope.spawn(|| m1_capture::fetch(rpc, n));
                (header(), packet.join().unwrap())
            })
        };
        if let (mut header, Some(canonical), mut price) = read_header
            && let (Some(hd), Some(identity)) = (header.0, block_identity(&canonical)) {
            let validate = |(packet, times): (m1_capture::Packet, TraceTimes)| {
                packet.validate(n, &canonical).map(|decoded| (decoded, times))
            };
            let mut packet = captured.and_then(validate);
            if packet.is_none() && journal && std::env::var_os("REPLAY").is_some() {
                // A captured archive packet is already committed. Retry a failed transport read
                // against the same independent header and charge the retry to the replay clock.
                packet = m1_capture::fetch(rpc, n).and_then(validate);
            }
            if let Some(((writes, receipts, committed_fee, clock), mut times)) = packet {
                let fee = if packet_fee { committed_fee.map(search::fl) } else { header.1 };
                let Some(fee) = fee.or_else(|| canonical_fee(rpc, n, identity.1, l1_sel).map(|v| v.0)) else {
                    return (Err("canonical fee unavailable".into()), None, (None,None), [0;3], None, (queued,times), Some(identity));
                };
                JOURNAL_HITS.fetch_add(1, Relaxed);
                let done = ms();
                times.parsed = done;
                times.node = clock;
                return (Ok(BlockWrites::from(writes).pinned(identity.1)), Some(Arc::new(receipts)), (Some(hd), Some(fee)), [done; 3], None, (queued, times), Some(identity));
            }
            // An evicted or rejected packet still has an independent canonical header.
            // Pin both replacement reads to its hash so a concurrent rewind cannot mix forks.
            if journal { JOURNAL_FALLBACKS.fetch_add(1, Relaxed); }
            return thread::scope(|scope| {
                let trace = scope.spawn(|| graph::canonical_diff(rpc, identity.1, &canonical, capture, native));
                if packet_fee || header.1.is_none() {
                    let confirmed = canonical_fee(rpc, n, identity.1, l1_sel);
                    header.1 = confirmed.as_ref().map(|v| v.0);
                    price = confirmed.map(|v| v.1);
                }
                let receipts = rpc.call("eth_getBlockReceipts", json!([identity.1])).ok().and_then(|r| match r {
                    Value::Array(rows) if receipt_batch(n, &canonical, &rows) => Some(Arc::new(rows)),
                    _ => None,
                });
                let ready = ms();
                if let (Some(send), Some(r), Some(fee)) = (early, &receipts, header.1) && !r.is_empty() {
                    send((r.clone(), hd, fee));
                }
                let (writes, raw_trace, times) = trace.join().unwrap();
                let writes = writes.and_then(|w|header.1.map(|_|w.pinned(identity.1)).ok_or_else(||"canonical fee unavailable".to_owned()));
                let raw = raw_trace.zip(price).map(|(trace, fee)| (canonical.clone(), trace, fee));
                (writes, receipts, header, [ready, ready, ms()], raw, (queued, times), Some(identity))
            });
        }
        if journal { JOURNAL_FALLBACKS.fetch_add(1, Relaxed); }
        return (Err("canonical header unavailable".into()), None, (None, None), [0; 3], None, (queued, TraceTimes::default()), None);
    }
    thread::scope(|sc| {
        let h = sc.spawn(move || {
            let (writes, raw, times) = graph::diff_raw(rpc, n, capture);
            (writes, raw, ms(), times)
        });
        let p = sc.spawn(|| (header_and_l1(rpc, n, l1_sel), ms()));
        let rec = match rpc.call("eth_getBlockReceipts", json!([hexn(n)])) {
            Ok(Value::Array(receipts)) => Some(Arc::new(receipts)),
            _ => None,
        };
        let rec_at = ms();
        let ((header, raw, price), hdr_at) = p.join().unwrap();
        if let (Some(send), Some(r), (Some(hd), Some(fee)), Some(raw)) = (early,&rec,header,raw.as_ref())
            && !r.is_empty() && receipt_batch(n,&raw,r) { send((r.clone(),hd,fee)); }
        let (trace, tr, trace_at, times) = h.join().unwrap();
        let identity = raw.as_ref().and_then(block_identity);
        (trace.map(BlockWrites::from), rec, header, [rec_at, rec_at.max(hdr_at), trace_at],raw.zip(tr).zip(price).map(|((h,t),p)|(h,t,p)), (queued, times), identity)
    })
}

/// Bounded head-driven block prefetcher: kicks off tracing the instant `newHeads` announces block `n`
/// (even while M1 is busy fetching/applying `n - 1`), reusing persistent HTTP keep-alive clients.
enum BlockPart { Receipts(ReceiptPart), Confirmed(BlockData) }

fn finish_block(rx: mpsc::Receiver<BlockPart>, offer: &mut dyn FnMut(ReceiptPart)) -> Option<BlockData> {
    while let Ok(part) = rx.recv() {
        match part {
            BlockPart::Receipts(r) => offer(r),
            BlockPart::Confirmed(d) => return Some(d),
        }
    }
    None
}

struct PrefetchState {
    min_block: u64,
    queue: VecDeque<(u64, u64, mpsc::SyncSender<BlockPart>)>,
    inflight: HashMap<u64, mpsc::Receiver<BlockPart>>,
}

struct Prefetch {
    inner: Arc<(Mutex<PrefetchState>, Condvar)>,
}

impl Prefetch {
    fn new(url: String, l1_sel: String, start: u64, workers: usize) -> Self {
        let inner = Arc::new((Mutex::new(PrefetchState { min_block: start, queue: VecDeque::new(), inflight: HashMap::new() }), Condvar::new()));
        let l1_sel = Arc::new(l1_sel);
        for _ in 0..workers {
            let (st, url, sel) = (inner.clone(), url.clone(), l1_sel.clone());
            thread::spawn(move || {
                let rpc = Rpc::new(&url);
                let mut reader = None;
                loop {
                    let (n, queued, tx) = {
                        let mut g = st.0.lock().unwrap();
                        loop {
                            if let Some((n, queued, tx)) = g.queue.pop_front() {
                                if n >= g.min_block {
                                    break (n, queued, tx);
                                }
                                continue;
                            }
                            g = st.1.wait(g).unwrap();
                        }
                    };
                    let mut notify = |r| { let _ = tx.send(BlockPart::Receipts(r)); };
                    let early = RCPT.load(Relaxed).then_some(&mut notify as &mut dyn FnMut(ReceiptPart));
                    if M1_JOURNAL.load(Relaxed) && reader.is_none() {
                        reader = Some(m1_capture::Reader::new(&url));
                    }
                    let data = fetch_block_with_reader(&rpc, n, queued, &sel, early, reader.as_mut());
                    let _ = tx.send(BlockPart::Confirmed(data));
                }
            });
        }
        Prefetch { inner }
    }

    // All admitted work uses the same three persistent workers and four queued/in-flight
    // slots. Fill the rolling window again as soon as M1 claims its next height.
    fn enqueue(g: &mut PrefetchState, n: u64) -> bool {
        if n <= g.min_block || n > g.min_block.saturating_add(6) || g.inflight.len() >= 4 || g.inflight.contains_key(&n) {
            return false;
        }
        let (tx, rx) = mpsc::sync_channel(2);
        g.inflight.insert(n, rx);
        g.queue.push_back((n, ms(), tx));
        true
    }

    fn kick(&self, n: u64) {
        let mut g = self.inner.0.lock().unwrap();
        if Self::enqueue(&mut g, n) {
            self.inner.1.notify_one();
        }
    }

    fn take_through(&self, n: u64, target: u64) -> Option<mpsc::Receiver<BlockPart>> {
        let mut g = self.inner.0.lock().unwrap();
        g.min_block = g.min_block.max(n);
        g.inflight.retain(|&k, _| k >= n);
        let current = g.inflight.remove(&n);
        let mut added = 0;
        for height in n.saturating_add(1)..=target.min(n.saturating_add(6)) {
            if g.inflight.len() == 4 { break; }
            added += usize::from(Self::enqueue(&mut g, height));
        }
        for _ in 0..added { self.inner.1.notify_one(); }
        current
    }

    fn clear(&self, at: u64) {
        let mut g = self.inner.0.lock().unwrap();
        g.min_block = at;
        g.queue.clear();
        g.inflight.clear();
    }
}

/// The chain's minimum base fee (ArbGasInfo.getMinimumGasPrice): the least any block's base fee can be.
fn min_base_fee(rpc: &Rpc) -> Option<u64> {
    let r = rpc.call("eth_call", json!([{ "to": "0x000000000000000000000000000000000000006C", "data": "0xf918379a" }, "latest"])).ok()?;
    u64::from_str_radix(r.as_str()?.trim_start_matches("0x").trim_start_matches('0'), 16).ok()
}

type Replayed = (u64, u64, Vec<u32>, Vec<(u32, f64)>, Option<u32>, Hdr, f64);
type Touch = (Address, Address, u64, u64, Vec<u32>, u64);

/// A simulation's revert data for opps.tsv: an executor code as text (AUTH, HASH, LOSS, PART), else hex; - for none.
fn rev(d: &[u8]) -> String {
    match d {
        [] => "-".into(),
        [a, b, c, e] if [a, b, c, e].iter().all(|x| x.is_ascii_uppercase()) => String::from_utf8_lossy(d).into(),
        // Error(string): its text
        [0x08, 0xc3, 0x79, 0xa0, ..] if d.len() >= 68 => {
            let n = U256::from_be_slice(&d[36..68]).saturating_to::<usize>();
            format!("Error:{}", String::from_utf8_lossy(&d[68..(68 + n).min(d.len())]))
        }
        _ => alloy_primitives::hex::encode(d),
    }
}

/// A plan's cycle: its hops, sorted (a rotation from another start is the same cycle).
fn cycle(o: &search::Opp) -> Vec<(u32, u8, u8)> {
    let mut k = o.path.clone();
    k.sort_unstable();
    k
}

/// A plan's cycle by name: each hop's family, pool (a V4 pool by its id: they share the PoolManager's address) and direction.
fn route(rep: &Graph, o: &search::Opp) -> String {
    o.path.iter().map(|x| { let pl = &rep.pools[x.0 as usize]; format!("{:?}:{}:{}{}", pl.fam, if pl.fam == Fam::V4 { pl.id.to_string() } else { pl.addr.to_string() }, x.1, x.2) }).collect::<Vec<_>>().join(">")
}

/// The tokens along a plan's route: its start, then what each hop pays out.
fn toks(rep: &Graph, o: &search::Opp) -> String {
    std::iter::once(o.start).chain(o.path.iter().map(|x| rep.pools[x.0 as usize].tokens.get(x.2 as usize).copied().unwrap_or_default())).map(|t| t.to_string()).collect::<Vec<_>>().join(",")
}

/// An opps.tsv row: a plan priced on block n's state, `vs` its audit columns (verify, optimum); the last column 1 for a
/// background find (`Opp::bg`).
fn row(rep: &Graph, n: u64, o: &search::Opp, vs: &str) -> String {
    format!("{n}\t{}\t{}\t{:?}\t{}\t{:.0}\t{:.0}\t{:.0}\t{:.0}\t{vs}\t{}\t{}\t{}\t{}\t{}\t{:.0}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{}\t{:.0}\t{}\t{}\t{}\t{}", o.start, o.path.len(), o.path.iter().map(|x| (rep.pools[x.0 as usize].addr, x.1, x.2)).collect::<Vec<_>>(), o.x, o.profit, o.eth, o.cost, o.eth - o.cost, o.gas as i64, o.bytes, o.sim_us, o.x0, o.iters, o.worst, o.gmax, !o.prog.is_empty(), o.why, o.path.iter().map(|x| format!("{:?}", rep.pools[x.0 as usize].fam)).collect::<Vec<_>>().join(">"), o.readers, o.path.iter().map(|x| { let pl = &rep.pools[x.0 as usize]; if pl.fam == Fam::V4 { pl.id.to_string() } else { pl.addr.to_string() } }).collect::<Vec<_>>().join(","), rev(&o.rev), o.bound, o.send as u8, o.at, o.fired, o.bg as u8)
}

// Expand reset-bearing events before any replica compares predictions or applies writes.
fn localize_resets(ev: &mut Ev, rep: &mut Graph) -> bool {
    if let Ev::Block(n, words, _, _, _, _, _, _, _, proof, source, ..) = ev
        && let Some(source) = source.take() {
        *words = Arc::new(source.for_replica(rep, *n).concat());
        *proof = None;
        return true;
    }
    false
}

fn replay(rep: &mut Graph, ev: Ev) -> Option<Replayed> {
    match ev {
        Ev::Block(n, wr, mut ch, th, liq, h, l1u, _, nk, ..) => {
            // pools whose quotes read another contract (an oracle) changed with its writes too (the replica homes those)
            ch.extend(rep.apply(n, &wr).into_iter().filter(|p| !ch.contains(p)).collect::<Vec<_>>());
            rep.number(n, &nk);
            return Some((n, th, ch, liq, None, h, l1u));
        }
        Ev::Merge(p, b, reads, pool, span) => {
            if b < rep.base || rep.block.saturating_sub(b) > MAX_MERGE_AGE || rep.retry_reset_load(b, &reads, &span, &pool) { return None; }
            rep.full.extend(span);
            rep.tokens.extend(&pool.tokens);
            rep.pools[p as usize] = pool;
            rep.merge(p, b, &reads, &mut vec![], &mut vec![]);
            return Some((0, 0, vec![], vec![], Some(p), Hdr::default(), 0.0));
        }
        Ev::Add(pool) => {
            rep.add(pool);
        }
        Ev::Reset(n) => rep.reset(n),
        Ev::ReadyFive(..) | Ev::ReplayParentLoaded(_) => unreachable!("misrouted replay control"),
        Ev::Seen(..) | Ev::Save(_) | Ev::Told(..) | Ev::Code(..) => {}
    }
    None
}

/// Slots fetched, and words bounds read to watch (pool, block read at, words), for M1's graph too (its snapshot then
/// keeps them across restarts): (block, slots, watches); and the mappings M2's quotes read at their execution block's
/// number (contract, the rest of the key's preimage), whose word for each next block M1 reads with that block.
type Watch = Vec<(u32, u64, Vec<(Address, B256, B256)>)>;
type Fetched = (u64, u64, Vec<((Address, B256), B256)>, Watch, Vec<(Address, B256)>);

/// The words a search's bounds read since the last call, watched by replica `rep` from now (`Graph::watch`): the pools
/// whose bound is stale already (a word written since), and the watches for M1.
fn watch(rep: &mut Graph, s: &mut search::Search, more: Watch) -> (Vec<u32>, Watch) {
    let w: Watch = s.deps().into_iter().map(|(p, (at, d))| (p, at, d)).chain(more).filter(|x| !x.2.is_empty()).collect();
    (w.iter().filter(|(p, at, d)| rep.watch(*p, *at, d)).map(|x| x.0).collect(), w)
}

fn builder(mut rep: Graph, rx: mpsc::Receiver<Ev>, req: mpsc::Receiver<Req>, out: mpsc::Sender<(u64, u64, Msg)>, dir: String, resumed: bool, m1: mpsc::Sender<Fetched>) {
    // Stamp every reply, including unversioned code, reads and completion markers, at its source.
    macro_rules! publish { ($msg:expr) => {out.send((rep.epoch(), rep.block, $msg))}; }
    M2_COORDINATOR.set(true);
    BG.set(search::background(false));
    cores(2);
    let mut rpc = Rpc::new(&node());
    if search::ordered_fifo() && std::env::var_os("REPLAY").is_none() {
        rpc.pinned = canonical_checkpoint_hash(&rpc, rep.block).map(|hash| (rep.block, hash));
    }
    let mut sum = OpenOptions::new().create(true).append(true).open(format!("{dir}/builder.log")).unwrap();
    let mut s = Search::new((0..rep.pools.len() as u32).filter(|&p| rep.at[p as usize] > 0));
    // a resumed run's pools are built already (M2's snapshot): only new ones are learned
    // after a restore every pool is built again in the background: its port validated again (validated ports live in
    // memory only) and its bounds made with this code; M2 takes each as an update
    let (mut redo, mut redo_pass): (VecDeque<u32>, usize) = (VecDeque::new(), 0);
    // pools whose port was learned on code that moved since (`Ev::Code`): learned again, before other building
    let mut recode: VecDeque<u32> = VecDeque::new();
    // (the rebuild's turn among the builder's passes: see where it runs)
    let (mut redo_turn, mut warm_turn) = (false, false);
    if resumed {
        let n = s.restore(&rep, &state("search.bin")).map(|_| s.built);
        // ports first: until its port is registered again a moved port pool is bounded by revm, cap only, and so off
        // the hot path (sound, but uncovered)
        let mut ps = s.pools();
        ps.sort_by_key(|p| !s.info.get(p).is_some_and(|f| f.port));
        redo = ps.into();
        let _ = writeln!(sum, "{} resumed: {n:?} pools from the snapshot, all to be built again", ms());
        // M2 searches on the restored bounds (sound, looser where the code changed) while they are made again
        let _ = publish!(Msg::Done);
    }
    let (mut hdr, mut minute, mut served, mut keys, mut done) = (Hdr::default(), ms() / 60_000, 0u64, 0u64, false);
    let (mut t_learn, mut t_bound, mut n_learn, mut rpc_learn, mut rpc_bound) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut next, mut t_next, mut rpc_next): (HashSet<u32>, u64, u64) = (HashSet::new(), 0, 0);
    let mut plog = OpenOptions::new().create(true).append(true).open(format!("{dir}/ports.tsv")).unwrap();
    let (mut lq, mut dust): (VecDeque<u32>, f64) = (VecDeque::new(), 0.0);
    // slots, code and pools M2 asked for: kept until served, and served first (M2 waits on them; warming only prepares)
    let (mut ks, mut cs, mut wp): (Vec<(Address, B256)>, Vec<Address>, Vec<u32>) = (vec![], vec![], vec![]);
    let (mut aud, mut cur, mut sweeps, mut a_pools, mut a_sizes, mut a_bad, mut t_aud) = (vec![], 0usize, 0u64, 0u64, 0u64, 0u64, 0u64);
    // the mirror against the node (M2-PROOF.md A1): every slot again and again, read at the replica's block (mirror.tsv)
    let mut mlog = OpenOptions::new().create(true).append(true).open(format!("{dir}/mirror.tsv")).unwrap();
    let (mut mkeys, mut kc, mut m_sweeps, mut m_ok, mut m_bad) = (Vec::<(Address, B256)>::new(), 0usize, 0u64, 0u64, 0u64);
    // clock-reading pools left to re-measure (`reclock`, 8 a pass from every 10 minutes) and their counts (read, move)
    let (mut reclock_at, mut reclk, mut rk): (u64, VecDeque<u32>, [usize; 2]) = (0, VecDeque::new(), [0; 2]);
    // when the pools left on revm were last learned again (every 10 minutes, as after a restore)
    let mut relearn_at = ms();
    // native pools whose idle curvature scan failed, and when (tried again 2,400 blocks later)
    let mut lm_tried: HashMap<u32, u64> = HashMap::new();
    // the background loop (owner's plan, item 8): every marked pool (no curve bound, off M2's hot path) in turn, busiest
    // first, searched to 3 edges as if it had changed, unless it moved in the last BG_SKIP blocks; 50 ms a pool, one
    // evaluation thread; profitable plans to bg.tsv, and to M2 (priced again there, sent if still profitable)
    let bg_skip = std::env::var("BG_SKIP").ok().and_then(|v| v.parse().ok()).unwrap_or(8u64);
    let (mut bg_moved, mut bg_list, mut bg_pos, mut bg_at, mut l1u): (HashMap<u32, u64>, Vec<u32>, usize, u64, f64) = (HashMap::new(), vec![], 0, 0, 0.0);
    let (mut bg_n, mut bg_done, mut bg_hit, mut bg_best, mut bg_ms) = (0u64, 0u64, 0u64, 0f64, 0u64);
    let mut bg_next = 0u64;
    let mut bglog = OpenOptions::new().create(true).append(true).open(format!("{dir}/bg.tsv")).unwrap();
    // a resumed run registers its ports again at the first block (until then a port's audited curve does not count)
    let (mut reg_due, mut lowered) = (resumed, false);
    let mut replay_parent = None;
    loop {
        while let Ok(mut ev) = rx.try_recv() {
            if let Ev::ReplayParentLoaded(n) = ev {
                assert_eq!(rep.block, n, "builder replica is on a different replay parent");
                replay_parent = Some(n);
                continue;
            }
            if search::ordered_fifo() && std::env::var_os("REPLAY").is_none() {
                match &ev {
                    Ev::Block(_, _, _, _, _, _, _, _, _, _, _, source, _) => rpc.pinned = source.map(|(p,_)| (p.height,p.hash)),
                    Ev::Reset(_) => rpc.pinned = None,
                    _ => {}
                }
            }
            if let Ev::Code(_, codes) = &ev {
                recode.extend(s.code_moved(codes).1);
                continue;
            }
            localize_resets(&mut ev, &mut rep);
            let reset = matches!(ev, Ev::Reset(_));
            match replay(&mut rep, ev) {
                Some((_, _, _, _, Some(p), _, _)) => s.fresh(p),
                Some((n, _, ch, liq, None, h, lu)) => {
                    (hdr, l1u) = (h, lu);
                    liq.iter().for_each(|&(p, add)| s.liquidity(p, add, n));
                    ch.iter().for_each(|&p| _ = bg_moved.insert(p, n));
                    s.first(&ch);
                    next.extend(ch);
                }
                None => {}
            }
            if reset {
                // a reset graph is built again from nothing: the rebuild queue of the restore goes with it
                // and `hdr` must not stay stuck on a pre-reset block timestamp/L1 number during `warm()`.
                s = Search::new(std::iter::empty());
                hdr = Hdr::default();
                (done, redo_pass, reg_due) = (false, 0, false);
                (redo, ks, cs, wp, lq, reclk, recode) = Default::default();
            }
        }
        if search::PRESSURE.load(Relaxed) {
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        // the first build or rebuild runs beside M2 (which has little to search then); once done the builder and all it
        // starts are in the idle class, on any core (a thread is not raised back from it, so later builds run in it too)
        if done && !lowered {
            lowered = true;
            search::idle_class();
            cores(0);
        }
        if reg_due && hdr.n > 0 {
            reg_due = false;
            let t = Instant::now();
            search::doing("register ports".into());
            let (n, of) = s.register_ports(&rep, &rpc, hdr);
            let _ = writeln!(sum, "{} ports registered again: {n} of {of} in {} ms", ms(), t.elapsed().as_millis());
        }
        // the background loop: one marked pool each 150 ms whenever blocks flow (rebuilds included); the marked and dust
        // sets are M2's (its snapshot: bound status and payout per pool), busiest first
        if hdr.n > 0 && ms() >= bg_next {
            bg_next = ms() + 150;
            if ms() > bg_at + 600_000 || bg_pos >= bg_list.len() {
                bg_at = ms();
                let act: HashMap<u32, u64> = fs::read_to_string(format!("{dir}/activity.tsv")).unwrap_or_default().lines().filter_map(|l| {
                    let mut f = l.split('\t');
                    Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
                }).collect();
                dust = conf("m2.conf").get("dust_milli_eth").and_then(|v| v.parse::<f64>().ok()).map_or(dust, |v| v * 1e15);
                if let Some(sn) = comp::SNAP.lock().unwrap().clone() {
                    bg_list = sn.status.iter().filter(|x| *x.1 != b'B' && sn.capv.get(x.0).is_some_and(|&v| v > 0.0 && v >= dust)).map(|x| *x.0).collect();
                    bg_list.sort_by_key(|p| (std::cmp::Reverse(act.get(p).copied().unwrap_or(0)), *p));
                }
                bg_pos = 0;
            }
            if let Some(&p) = bg_list.get(bg_pos) {
                bg_pos += 1;
                if bg_moved.get(&p).is_none_or(|&b| b + bg_skip < hdr.n) && s.of_pool(p).iter().any(|e| e.live) {
                    let t = Instant::now();
                    let (u, w, e) = (s.unrated, s.warmed, s.eval);
                    (s.unrated, s.warmed, s.eval, s.bg) = (true, true, 1, true);
                    let st = s.step(&rep, &rpc, hdr, &[p], 50, l1u);
                    (s.unrated, s.warmed, s.eval, s.bg) = (u, w, e, false);
                    (bg_n, bg_done, bg_ms) = (bg_n + 1, bg_done + !st.incomplete as u64, bg_ms + t.elapsed().as_millis() as u64);
                    let found: Vec<search::Opp> = st.opps.into_iter().filter(|o| o.gas > 0 && o.gas != u64::MAX && !o.prog.is_empty() && o.eth > o.cost).collect();
                    for o in &found {
                        let net = o.eth - o.cost;
                        (bg_hit, bg_best) = (bg_hit + 1, bg_best.max(net));
                        let route = o.path.iter().map(|x| { let pl = &rep.pools[x.0 as usize]; format!("{:?}:{}:{}{}", pl.fam, if pl.fam == Fam::V4 { pl.id.to_string() } else { pl.addr.to_string() }, x.1, x.2) }).collect::<Vec<_>>().join(",");
                        let _ = writeln!(bglog, "{}\t{p}\t{:?}\t{}\t{:.9}\t{}\t{}\t{route}", hdr.n, rep.pools[p as usize].fam, rep.pools[p as usize].addr, net / 1e18, o.gas, o.path.len());
                    }
                    if !found.is_empty() {
                        let _ = publish!(Msg::Bg(hdr.n, found));
                    }
                }
            }
        }
        if rep.block == 0 {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        // Whenever `rep.block` jumped without a matching `Ev::Block` (e.g., startup or `Ev::Reset`), fetch the
        // full header for `rep.block` so `warm()` and learns always run at that block's real timestamp, L1 block,
        // and base fee rather than time 0 or a stale snapshot header.
        if hdr.n != rep.block || hdr.ts == 0 {
            if let Some(h) = header(&rpc, rep.block) {
                hdr = h;
            } else if hdr.n != rep.block {
                hdr = Hdr { n: rep.block, ..hdr };
            }
        }
        let mut ps = vec![];
        while let Ok(r) = req.try_recv() {
            match r {
                Req::Fetch(k, c, p) => {
                    ks.extend(k);
                    cs.extend(c);
                    wp.extend(p);
                }
                Req::Caps(p) => ps.extend(p),
                Req::Lmax(v) => lq.extend(v),
            }
        }
        // largest liquidity of native V3/V4 pools M2 asked about (each walks the pool's whole tick bitmap in the mirror)
        let lm = quote::Mirror::new(&rep, &rpc, hdr, &s.code);
        let ls: Vec<(u32, u64, Option<(quote::Lmax, [f64; 2])>)> = lq.drain(..lq.len() * (hdr.n > 0) as usize).map(|p| (p, hdr.n, rep.pools.get(p as usize).zip(s.info.get(&p)).and_then(|(q, f)| quote::lmax(&lm, q, f)))).collect();
        if !ls.is_empty() && hdr.n > 0 {
            let _ = publish!(Msg::Lmax(ls));
        }
        if !ps.is_empty() {
            ps.sort_unstable();
            ps.dedup();
            let (cv, fx) = s.capsof(&rep, &rpc, hdr, &ps);
            let got: Vec<((Address, B256), B256)> = fx.got.into_iter().collect();
            for &((a, k), v) in &got {
                rep.settle(hdr.n, a, k, v);
            }
            let _ = m1.send((rep.epoch(), hdr.n, got.clone(), vec![], vec![]));
            let _ = publish!(Msg::Slots(rep.epoch(), hdr.n, got, fx.code.into_iter().collect(), false));
            let _ = publish!(Msg::Caps(cv));
        }
        // `asked`: slots M2 requested after a miss keep their zeros (its quotes read them); bulk work (warming, learning,
        // audits) keeps only non-zero values, so the mirrors do not fill with the empty bitmap words big quotes walk
        let (fx, built, asked) = if (!ks.is_empty() || !cs.is_empty() || !wp.is_empty()) && hdr.n > 0 {
            ks.sort_unstable();
            ks.dedup();
            cs.sort_unstable();
            cs.dedup();
            (wp.sort_unstable(), wp.dedup());
            (served, keys) = (served + 1, keys + (ks.len() + cs.len()) as u64);
            search::doing(format!("prefetch {} slots {} codes {} pools", ks.len(), cs.len(), wp.len()));
            let fx = s.prefetch(&rep, &rpc, hdr, &ks, &cs, &wp);
            (ks, cs, wp) = (vec![], vec![], vec![]);
            (fx, vec![], true)
        } else if !recode.is_empty() && hdr.n > 0 {
            // (pools whose port was learned on code that has moved: learned again, our own execution judging each
            // direction on the new code; a direction that no longer pays as the port says carries nothing)
            let mut ps: Vec<u32> = recode.drain(..).collect();
            (ps.sort_unstable(), ps.dedup());
            search::doing(format!("relearn {} pools on moved code", ps.len()));
            let (fx, built) = s.rebuild(&rep, &rpc, hdr, &ps, false);
            (fx, built, false)
        } else if !redo.is_empty() && hdr.n > 0 && { redo_turn = !redo_turn; redo_turn || next.is_empty() && !s.busy() } {
            // a batch at a time: M2's fetch requests are served between batches. Every other pass while the next-block
            // warming or the learning has work: alone it came last, and in a busy session the warming never runs dry
            // (2026-11-23 22:00 IST: 21,232 pools still to rebuild 20 minutes after a restart, the search priced 2,374
            // candidates a step at 494 ms)
            let ps: Vec<u32> = (0..256).map_while(|_| redo.pop_front()).collect();
            search::doing(format!("rebuild pass {} {} pools from {:?}", redo_pass + 1, ps.len(), ps.first()));
            let (fx, built) = s.rebuild(&rep, &rpc, hdr, &ps, redo_pass == 1);
            if redo.is_empty() {
                let _ = writeln!(sum, "{} rebuilt pass {}: {}; {}", ms(), redo_pass + 1, if redo_pass == 0 { "ports registered again, native code proven again, modeled pools bounded again" } else { "pools left on revm given the model of their code, all bounded again" }, s.census());
                let no: Vec<u64> = ports::LEARN_NO.iter().map(|x| x.swap(0, std::sync::atomic::Ordering::Relaxed)).collect();
                let _ = writeln!(sum, "{} ports not kept: no parameters {}, both directions not exact for us {}, nothing executes {}", ms(), no[0], no[1], no[2]);
                // a second pass over pools left on revm: a model proven since on a pool of the same code holds, and every one
                // is bounded again with this code
                if redo_pass == 0 {
                    redo = s.info.iter().filter(|(_, f)| !f.native && !f.port).map(|x| *x.0).collect();
                }
                redo_pass += 1;
            }
            (fx, built, false)
        // (the next-block warming and the learning of new pools take turns while both have work: the warming alone
        // never ran dry once M1 mirrored 65k pools, and no pool was learned for hours, live 2026-11-24)
        } else if !next.is_empty() && hdr.n > 0 && { warm_turn = !warm_turn; warm_turn || !s.busy() } {
            let t = Instant::now();
            // at most 256 pools a pass (after a resume every pool changed meanwhile is here at once)
            let ps: Vec<u32> = next.iter().copied().take(256).collect();
            ps.iter().for_each(|p| _ = next.remove(p));
            search::doing(format!("warmnext {} pools", ps.len()));
            let fx = s.warmnext(&rep, &rpc, hdr, &[hdr.ts + 1], &ps);
            (t_next, rpc_next) = (t_next + t.elapsed().as_millis() as u64, rpc_next + (fx.got.len() + fx.code.len()) as u64);
            (fx, vec![], false)
        } else if s.busy() {
            let (t, b0) = (Instant::now(), s.built);
            search::doing(format!("warm at {} built", s.built));
            let (fx, built) = s.warm(&rep, &rpc, hdr);
            let (us, nr) = (t.elapsed().as_millis() as u64, (fx.got.len() + fx.code.len()) as u64);
            if built.is_empty() {
                (t_learn, n_learn, rpc_learn) = (t_learn + us, n_learn + (s.built - b0) as u64, rpc_learn + nr);
            } else {
                (t_bound, rpc_bound) = (t_bound + us, rpc_bound + nr);
            }
            (fx, built, false)
        } else if done && redo.is_empty() && hdr.n > 0 && ms() > relearn_at + 600_000 {
            // every 10 minutes the pools left on revm are learned again, both passes of a restore: one learned while it
            // quoted nothing (a stock oracle pool outside its hours, a pool empty then, state not held yet) stayed on
            // simulation until the next restart (11 Metric pools learned at night were still so at noon, 11-17)
            relearn_at = ms();
            redo = s.info.iter().filter(|(_, f)| !f.native && !f.port).map(|x| *x.0).collect();
            redo_pass = 0;
            (search::Fetch::default(), vec![], false)
        } else if done && (!reclk.is_empty() || ms() > reclock_at + 600_000) {
            // every 10 minutes: whether each clock-reading pool's output moves with the clock (a ramp, a fee decay), 8 pools a
            // pass: M2's fetch requests are served between passes (all 10,561 at once held them 3 minutes, run 210)
            if reclk.is_empty() {
                (reclock_at, reclk, rk) = (ms(), s.clocked(), [0; 2]);
            }
            let ps: Vec<u32> = (0..8).map_while(|_| reclk.pop_front()).collect();
            let (rs, fx) = s.reclock(&rep, &rpc, hdr, &ps);
            rk = [rk[0] + rs.len(), rk[1] + rs.iter().filter(|x| x.1 & 4 != 0).count()];
            if reclk.is_empty() {
                let _ = writeln!(sum, "{} clock re-measured: {} pools read it, {} move with it", ms(), rk[0], rk[1]);
            }
            let _ = publish!(Msg::Reads(rs));
            (fx, vec![], false)
        } else {
            if !done {
                done = true;
                reclock_at = ms();
                let _ = publish!(Msg::Done);
                let _ = writeln!(sum, "{} warm: {} pools built", ms(), s.built);
                // Immediately run one template pass over pools still left on revm (those whose code template was
                // proven later in the initial warm pass) instead of waiting 10 minutes for `relearn_at`.
                if redo.is_empty() && redo_pass == 0 {
                    redo = s.info.iter().filter(|(_, f)| !f.native && !f.port).map(|x| *x.0).collect();
                    redo_pass = 1;
                }
            }
            // idle: curvature for every native V3/V4 pool (E4): the largest liquidity of those still without it, 64 a pass
            let need: Vec<u32> = s.info.iter().filter(|(p, f)| f.native && !s.lmax.contains_key(p) && lm_tried.get(p).is_none_or(|&b| b + 2_400 < hdr.n)).map(|(&p, _)| p).take(64).collect();
            if !need.is_empty() {
                let lm = quote::Mirror::new(&rep, &rpc, hdr, &s.code);
                let ls: Vec<(u32, u64, Option<(quote::Lmax, [f64; 2])>)> = need.iter().map(|&p| (p, hdr.n, quote::lmax(&lm, &rep.pools[p as usize], &s.info[&p]))).collect();
                for &(p, _, l) in &ls {
                    lm_tried.insert(p, hdr.n);
                    if let Some((l, c)) = l {
                        s.lmax.insert(p, l);
                        if rep.pools[p as usize].fam == Fam::V4 {
                            s.v4cap.insert(p, c);
                        }
                    }
                }
                let _ = publish!(Msg::Lmax(ls));
            }
            // idle: 256 mirrored slots against the node at the replica's block
            if kc >= mkeys.len() {
                mkeys = rep.slots.keys().copied().collect();
                (kc, m_sweeps) = (0, m_sweeps + 1);
            }
            let ch = &mkeys[kc..(kc + 256).min(mkeys.len())];
            kc += ch.len();
            let calls = ch.iter().map(|&(a, k)| if k == BAL { ("eth_getBalance", json!([a, hexn(rep.block)])) } else { ("eth_getStorageAt", json!([a, k, hexn(rep.block)])) }).collect();
            if let Ok(r) = rpc.batch(calls).map_err(|_| ()).and_then(|r| if r.len() == ch.len() { Ok(r) } else { Err(()) }) {
                for (&(a, k), v) in ch.iter().zip(r) {
                    let (Some(v), Some(ours)) = (v.as_str().and_then(|x| U256::from_str_radix(x.trim_start_matches("0x"), 16).ok()).map(B256::from), rep.slots.get(&(a, k)).map(|x| x.0)) else { continue };
                    if v == ours {
                        m_ok += 1;
                    } else {
                        m_bad += 1;
                        let _ = writeln!(mlog, "{}\t{a}\t{k}\t{ours}\t{v}", rep.block);
                    }
                }
            }
            // and the exact models against revm a few pools at a time (logged only)
            if cur >= aud.len() {
                aud = s.info.iter().filter(|(_, f)| f.native || f.port).map(|(&p, _)| p).collect();
                aud.sort_unstable();
                (cur, sweeps) = (0, sweeps + 1);
            }
            if aud.is_empty() {
                thread::sleep(Duration::from_millis(2));
                (search::Fetch::default(), vec![], false)
            } else {
                let (t, ps) = (Instant::now(), aud[cur..(cur + 4).min(aud.len())].to_vec());
                cur += ps.len();
                let (bad, n, fx) = s.audit(&rep, &rpc, hdr, &ps);
                for &(p, i, j, x, a, b, node) in &bad {
                    let (pl, f) = (&rep.pools[p as usize], s.info.get(&p).copied().unwrap_or_default());
                    let nd = node.map_or("-\t-".into(), |(c, d)| format!("{c:?}\t{d:?}"));
                    let _ = writeln!(plog, "{}\t{}\t{:?}\t{}\t{}\t{}\t{i}\t{j}\t{x}\t{a:?}\t{b:?}\t{nd}", ms(), hdr.n, pl.fam, pl.addr, pl.id, if f.native { "native" } else { "port" });
                }
                (a_pools, a_sizes, a_bad, t_aud) = (a_pools + ps.len() as u64, a_sizes + n as u64, a_bad + bad.len() as u64, t_aud + t.elapsed().as_millis() as u64);
                (fx, vec![], false)
            }
        };
        // every value fetched is kept, zeros too: each is a slot some quote or the next swap reads (the zero bitmap words of
        // spans are answered without a fetch)
        let got: Vec<((Address, B256), B256)> = fx.got.into_iter().collect();
        for &((a, k), v) in &got {
            rep.settle(hdr.n, a, k, v);
        }
        s.code.extend(fx.code.iter().map(|(a, c)| (*a, c.clone())));
        // the words its bounds read: watched here, and by M1's graph (M2 watches those of the pools it installs)
        let (_, w) = watch(&mut rep, &mut s, built.iter().map(|b| (b.p, b.at, b.dep.clone())).collect());
        // a request is always answered (even with nothing: M2 then asks again for what is still missing)
        if !got.is_empty() || !w.is_empty() {
            let _ = m1.send((rep.epoch(), hdr.n, got.clone(), w, vec![]));
        }
        if asked || !got.is_empty() || !fx.code.is_empty() {
            let _ = publish!(Msg::Slots(rep.epoch(), hdr.n, got, fx.code.into_iter().collect(), asked));
        }
        if !built.is_empty() {
            let _ = publish!(Msg::Pools(built, s.backlog()));
        }
        if replay_parent.is_some() && done && !s.busy() && redo.is_empty() {
            publish!(Msg::ReplayParentBuilt(replay_parent.take().unwrap())).unwrap();
            if replay_first_touch::freeze_builder() {
                // Immutable replay control: keep the channels alive and drain incoming event data.
                // No H+1 port registration, read flags, code, scan, or builder fact can reach the H search.
                let _ = writeln!(sum,"{} replay builder frozen at parent {}",ms(),rep.block);
                while rx.recv().is_ok() { while req.try_recv().is_ok() {} }
                return;
            }
        }
        if ms() / 60_000 != minute {
            minute = ms() / 60_000;
            let _ = writeln!(sum, "{} block {} built {} backlog {} rebuild left {} pass {redo_pass} requests {served} keys {keys} learn {n_learn} pools {t_learn} ms {rpc_learn} fetched, bounds {t_bound} ms {rpc_bound} fetched, next-block warm {t_next} ms {rpc_next} fetched, audit sweep {sweeps} pools {a_pools} sizes {a_sizes} disagree {a_bad} {t_aud} ms, mirror sweep {m_sweeps} at {kc}/{} slots right {m_ok} wrong {m_bad} {}", ms(), rep.block, s.built, s.backlog(), redo.len(), mkeys.len(), s.census());
            (served, keys, t_learn, t_bound, n_learn, rpc_learn, rpc_bound, t_next, rpc_next) = (0, 0, 0, 0, 0, 0, 0, 0, 0);
            (a_pools, a_sizes, a_bad, t_aud) = (0, 0, 0, 0);
            let _ = writeln!(sum, "{} bg: {bg_n} marked pools searched ({bg_done} complete, {} ms each) at {bg_pos} of {}, profitable {bg_hit}, best net {:.6} ETH", ms(), bg_ms / bg_n.max(1), bg_list.len(), bg_best / 1e18);
            (bg_n, bg_done, bg_hit, bg_best, bg_ms) = (0, 0, 0, 0.0, 0);
        }
    }
}

fn m2(mut rep: Graph, rx: mpsc::Receiver<Ev>, req: mpsc::Sender<Req>, inb: mpsc::Receiver<(u64, u64, Msg)>, dir: String, resumed: bool, m1: mpsc::Sender<Fetched>) {
    M2_COORDINATOR.set(true);
    cores(0);
    search::start_worker_team();
    let mut rpc = Rpc::new(&node());
    if search::ordered_fifo() && std::env::var_os("REPLAY").is_none() {
        rpc.pinned = canonical_checkpoint_hash(&rpc, rep.block).map(|hash| (rep.block, hash));
    }
    let open = |n: &str| OpenOptions::new().create(true).append(true).open(format!("{dir}/{n}")).unwrap();
    let (mut m2log, mut opps, mut sum, mut slow) = (open("m2.tsv"), open("opps.tsv"), open("m2.log"), open("slow.tsv"));
    if rep.ids.contains_key(&(quote::EMPTY_V4_MANAGER,quote::EMPTY_V4_ID)) {
        let hash = rpc.pinned.map(|x|x.1).or_else(|| canonical_checkpoint_hash(&rpc,rep.block));
        let verified = hash.is_some_and(|hash| quote::authenticate_empty_v4(&mut rep,&rpc,hash));
        let _ = writeln!(sum,"{} B73A at parent {} hash {hash:?} authenticated bitmap {verified}", ms(), rep.block);
    }
    let mut bitmap_revision = None;
    let mut numbered = HashSet::<(Address, B256)>::new();
    let mut unproven = open("unproven.tsv");
    let mut threshold_log = std::io::BufWriter::new(open("m2-threshold.tsv"));
    if threshold_log.get_ref().metadata().is_ok_and(|m| m.len()==0) {
        writeln!(threshold_log,"height\tpool_index\tfamily\taddress\tpool_id\tthreshold_wei\tstate").unwrap();
    }
    let (mut stall, mut unkp) = (HashMap::<String, usize>::new(), HashMap::<u32, usize>::new());
    // evaluated cycles that beat their sampled bound, and edges whose samples are not concave (left unbounded)
    let (mut viol, mut convex, mut convex_seen) = (open("bound.tsv"), open("convex.tsv"), HashSet::<(u32, u8, u8)>::new());
    let mut qlog = open("quarantine.tsv");
    let mut s = Search::new(std::iter::empty());
    // proven only from the first step (m2.conf strict=0 turns it off within a minute)
    s.strict = true;
    let initial_m2_config = conf("m2.conf");
    s.inclusive_routes = inclusive_m2_routes(&initial_m2_config);
    read_m2_profit_floor(&mut s, &initial_m2_config, search::proof_fifo());
    let mut m3 = send::Sender::new(&rpc, &dir);
    // the paper shadow, the pools the blocks moved since the last step, and whether plans are replayed on the node too
    // (TRUTH=1: the executor's study, not needed for the paper numbers)
    let paper_on = initial_m2_config.get("paper").map_or_else(|| std::env::var("PAPER").as_deref() != Ok("0"), |v| v != "0");
    let truth = paper_on && initial_m2_config.get("truth").map_or_else(|| std::env::var("TRUTH").as_deref() == Ok("1"), |v| v == "1");
    // (a replay's node is its proxy: no old state to run a call on, so no audit of a plan against the node)
    let replaying = std::env::var("REPLAY").is_ok();
    // (three ledgers, one per executor: the program as made, the planned input run whenever it still pays, the best
    // input on the state it lands on; `send::Paper`)
    let mut papers: Vec<_> = (0..if paper_on { 3 } else { 0 }).map(|r| send::Paper::new(&dir, truth && r == 0, r)).collect();
    let (mut hit, mut book) = (HashSet::<u32>::new(), 0u64);
    // the ledgers kept (m2.conf ledgers: 1 the program as made, 2 with band, 3 with sizer; their looks run in this thread
    // before each block's step) and their ms per block this minute
    let (mut ledgers, mut lat_book) = (papers.len(), Vec::<u64>::new());
    // opportunities above their base cost (block, pools, margin in wei, route), checked against the next block's
    // transactions (census.tsv: rivals touching any of their pools, their tip per gas, gas and tip/margin share)
    let (mut census, mut found) = (open("census.tsv"), Vec::<(u64, Vec<u32>, f64, String, u64)>::new());
    let mine: HashSet<Address> = m3.wallets.iter().map(|w| w.addr).chain(send::key("owner").map(|k| send::address(&k))).collect();
    let _ = writeln!(sum, "{} m2 thread start", ms());
    // (minute 0: the per-minute block, settings included, runs at the first loop pass)
    let (mut changed, mut last, mut minute, mut sent): (HashSet<u32>, Option<(u64, u64, Hdr, f64, u64)>, u64, u64) = (HashSet::new(), None, 0, 0);
    // the per-minute work's next part (0: none due, 5: all, the first minute), when the newest head came (ms: work no
    // block may wait on begins only just after one), and the pools' status one part makes for the next
    let (mut part, mut head_ms, mut tables): (u8, u64, HashMap<u32, u8>) = (0, 0, Default::default());
    // per minute: the refresh's edges by cause and those deferred, its bounds by family and model (`Step::rf`, `Step::rt`)
    let (mut rf_min, mut rt_min): ([usize; 5], HashMap<(Fam, u8), [u64; 7]>) = ([0; 5], HashMap::new());
    let mut rp_min: HashMap<u32, [u64; 4]> = HashMap::new();
    let mut rf_us_min = [0u64; 2];
    // backlog pools tried while idle since the last block (each once: one that misses state waits for a step), and how
    // many were bounded there this minute
    let (mut tried, mut caught): (HashSet<u32>, usize) = (HashSet::new(), 0);
    // per minute: steps with a token priced under what its tree path pays (`Step::under`: a rate that rose, an edge not
    // priced both ways), and the most such tokens in one step
    let mut under_min = [0usize; 4];
    // of `changed`, the pools whose state a block moved (swaps, liquidity, a reload): always anchors; the rest (a bound made
    // again for caps, curvature, an install, a return to the hot path) are anchors only where their bound or probe changed
    let mut real: HashSet<u32> = HashSet::new();
    // a resumed run checks its constant-product fees again once caught up (the node keeps no state as old as the
    // snapshot's): two minutes in, a few edges at each idle moment
    let (mut recheck_at, mut rc) = (if resumed { ms() + 120_000 } else { u64::MAX }, (0u64, 0usize, 0usize));
    let (mut lat, mut lat_head, mut n_cands, mut n_opps, mut n_steps) = (Vec::<u64>::new(), Vec::<u64>::new(), 0u64, 0u64, 0u64);
    let mut n_clk = [0usize; 2];
    let (mut n_eval, mut n_trunc, mut n_tight, mut n_viol, mut n_incomplete, mut n_unexec) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut n_tx = [0u64; 3];
    // pools whose refresh missed state (not mirrored yet, fetched for the next block), per family, per minute
    let mut stale_fam: std::collections::BTreeMap<String, u64> = Default::default();
    let (mut missed_n, mut missedf): (HashMap<(Address, B256), u64>, File) = (HashMap::new(), open("missed.tsv"));
    // per-block search budget (M2_BUDGET_MS): bounds refresh, cycle search and exact evaluation together
    let mut budget = std::env::var("M2_BUDGET_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(60u64);
    let mut step_min = 20u64;
    // (hops, budget_ms, unbounded, exotic, start_milli_eth, quota_k): Search::new's own defaults until m2.conf says otherwise
    let mut tuned = (s.hops(), budget, 1usize, 1usize, 1000usize, 5000usize);
    // exhaustive audit of one step every `audit_min` minutes (m2.conf; 0 = off): audit.tsv
    let (mut audit_min, mut audit_at, mut auditf) = (0u64, ms(), open("audit.tsv"));
    let (mut asked, mut asked_code, mut asked_p, mut asked_at, mut lat_fetch, mut n_unknown, mut n_fetched) = (HashSet::<(Address, B256)>::new(), HashSet::<Address>::new(), HashSet::<u32>::new(), 0u64, Vec::<u64>::new(), 0u64, 0u64);
    let (mut held, mut waiting, mut stale, mut bq): (Vec<(u64, Vec<((Address, B256), B256)>)>, Vec<search::Built>, HashSet<u32>, usize) = (vec![], vec![], HashSet::new(), usize::MAX);
    // bulk re-bounds (pools whose missed state came in, pools back on the hot path): a few a step, so a restart's thousands
    // never stall a block; `hold`: back on the hot path, off until bounded again (then anchors)
    let (mut due, mut queued, mut hold): (VecDeque<u32>, HashSet<u32>, HashSet<u32>) = Default::default();
    // pools a step's refresh deadline left (their edges unknown meanwhile), the moved first: each step takes as many as
    // the last one bounded edges, so a flood costs a step what it can do, never more (run 185: a backlog of 64k pools
    // sorted each step ate the whole refresh time, and nothing was bounded again)
    let (mut backlog, mut inback, mut admit): (VecDeque<u32>, HashSet<u32>, usize) = (VecDeque::new(), HashSet::new(), 64);
    // retries of a pool whose state was missed, since its last real change: at most 2 (an oracle read at a new index every
    // block would otherwise loop: miss, fetch, bound again, miss)
    let mut retries: HashMap<u32, u8> = HashMap::new();
    // a resumed run starts from the last run's search state; pools it had not refreshed yet are refreshed first
    if resumed {
        let mut due = s.restore(&rep, &state("search.bin"));
        // a search state older than the graph (M2 could not save: it had panicked) holds bounds of some older block: every
        // pool is bounded again before the search uses it
        if !snap_fresh() {
            due = Some(s.pools());
        }
        let _ = writeln!(sum, "{} resumed: {} pools built, {:?} due a refresh", ms(), s.built, due.as_ref().map(|d| d.len()));
        s.min_fee = min_base_fee(&rpc).unwrap_or(0);
        // pins live in memory only: until a native pool is pinned again its curve is no proof (off the hot path)
        if let Some(h) = header(&rpc, rep.block) {
            let t = std::time::Instant::now();
            let (n, of) = s.repin(&rep, &rpc, h);
            let _ = writeln!(sum, "{} natives pinned again: {n} of {of} in {} ms", ms(), t.elapsed().as_millis());
            // the rest by family, layout, fee and hook (templates to pin next)
            let un: Vec<String> = s.unpinned().into_iter().map(|p| { let (pl, f) = (&rep.pools[p as usize], s.info.get(&p).copied().unwrap_or_default()); format!("{p}\t{:?}\t{}\t{}\t{}\t{:?}\t{}\n", pl.fam, pl.addr, pl.id, f.lay, f.fee, if pl.args.len() > 2 { format!("{:x}", U256::from_be_bytes(pl.arg(2).0) & U256::from(0x3fffu32)) } else { "-".into() }) }).collect();
            let _ = fs::write(format!("{dir}/unpinned.tsv"), un.concat());
        }
        changed.extend(due.into_iter().flatten());
    }
    // pools whose caps / curvature scan M2 asked for (and when: a failed scan is asked again 240 blocks later)
    let (mut asked_cap, mut asked_l): (HashSet<u32>, HashMap<u32, u64>) = (HashSet::new(), HashMap::new());
    // largest liquidity a minute: pools asked, answered, answered none (a miss or ticks that do not add up)
    let mut lm_n = [0u64; 3];
    let mut hook_moved: HashMap<Address, u64> = HashMap::new();
    // the last block each pool's state changed in: a pool built elsewhere on older state is bounded again here
    let (mut moved, mut hot_fee): (HashMap<u32, u64>, u64) = (HashMap::new(), 0);
    // per minute: steps by the level their search finished (every cycle above that many times its floor found)
    let mut levels: std::collections::BTreeMap<String, u64> = Default::default();
    // m3.conf hold= as last read (`m3.hold` is looked up again only when it changes)
    let mut hold_was = String::new();
    // bounds v1 gaps per minute: 2-3 hop candidates it does not cut, and their line-bound edges by family
    let (mut uncut, mut gaps, mut gapp) = (0usize, HashMap::<(Fam, u8), usize>::new(), HashMap::<u32, usize>::new());
    // the last minute's count by pool (the slow-pool rule reads it while the search is behind)
    let mut gap_last: Vec<(u32, usize)> = vec![];
    let (mut xcut, mut pcut) = (0usize, 0usize);
    let mut curved = [0usize; 2];
    let (mut off_marked, mut dust) = (false, 0f64);
    // m2.conf pass1 (owner 2026-11-24): the hot path searches the pools with closed-form math and Metric only (families
    // V2, V3, V4, PcsCl, Metric, none priced by simulation); every other pool is off the hot path and searched by the
    // background loop like a marked one. 51 h of ledger: 90% of the money still paying after a block is on such cycles;
    // US session 11-23: 881 of 910 plans priced, against 1 through a simulated pool
    let mut pass1 = false;
    // per minute: search steps by the anchor's pool (which changed pools make the search heavy)
    let mut heavy_pools: HashMap<u32, u64> = HashMap::new();
    // per minute: the us of each pool's slow quotes in the steps; pools priced by simulation alone whose quotes took
    // over 30 s of a minute (an eighth of four cores) go to the background loop for 30 minutes (`hogs`: the minute)
    let (mut slow_us, mut hogs): (HashMap<u32, u64>, HashMap<u32, u64>) = Default::default();
    let (mut idle, mut n_shared, mut n_watched): (Option<(Hdr, f64)>, u64, u64) = (None, 0, 0);
    // background finds over the threshold (the block found at, the plan) waiting to be priced again (64 at most, 4 blocks
    // old at most), the block each cycle (`cycle`) was last sent at by either path, and per minute: finds received, priced
    // again, still profitable, sent
    let (mut bgq, mut sent_at, mut bgn): (Vec<(u64, search::Opp)>, HashMap<Vec<(u32, u8, u8)>, u64>, [u64; 4]) = Default::default();
    // the foretelling of the next block (`Ev::Told`: the block, its words, when and of how many transactions, the edges
    // to bound ahead on it and the bounds made), when M2 last made such bounds, and for a block's m2.tsv row: a
    // foretelling came, ms from the block's arrival to it, bounds made ahead, those its own writes bore out, the words
    // they differ on that this replica keeps (ArbOS's and its L1 pool's balance aside), and the edges there were to bound
    let (mut told, mut ahead, mut made_at): (Option<(u64, HashMap<(Address, B256), B256>, [u64; 5], [usize; 2])>, [u64; 6], u64) = (None, [0; 6], 0);
    // per minute: foretellings taken, come after their block, come while M2 was not idle on the block before
    let mut n_told = [0u64; 3];
    // m2.conf fast: steps on the rounds of the block being built as the Fast Feed brings them (`Ev::Told` with a round).
    // The round waiting for its step (its words, numbered words, round); the block stepped on so, its foretold words and
    // numbered words so far and its header as foretold; the pools those steps bounded; the watches they hold back (the
    // words are not the node's yet); when the first of them began and the port table then; a block whose round came too
    // late to step on (its later rounds are left to the node); the most rounds seen in a block; a round's budget (ms
    // from its first transaction: its plans must be at the sequencer before the next round); and for a block's own
    // step, the pools its foretold rounds got wrong with the words that differed
    #[allow(clippy::type_complexity)]
    let (mut round, mut spec_n, mut spec_w, mut spec_nk, mut spec_h): (Option<(Vec<Slot>, Vec<((Address, B256), B256)>, u64, Vec<(Address, B256)>, bool)>, u64, HashMap<(Address, B256), B256>, Vec<((Address, B256), B256)>, Hdr) = (None, 0, HashMap::new(), vec![], Hdr::default());
    // (a round's budget leaves the block's own step and idle work their time before the next block's first round;
    // `kseen`: the most rounds in a block this minute, `kmax` from the next)
    let (mut spec_ch, mut spec_watch, mut spec_at, mut spec_ver, mut spec_skip, mut kmax, mut kseen, mut fast_budget): (HashSet<u32>, Watch, u64, u64, u64, u64, u64, u64) = (HashSet::new(), vec![], 0, 0, 0, 2, 0, 100);
    let mut redo: Option<HashSet<u32>> = None;
    let mut shadow_reads=None;
    let mut shadow_count=[0usize;2];
    let mut receipt_bounds = None;
    let mut rb = [0usize; 4]; // offered blocks, bounds made, validated bounds, failed checks
    let (mut receipt_spec, mut receipt_retry, mut receipt_last) = (false, false, [0; 3]);
    let (mut receipt_l1, mut receipt_left) = (0.0, HashSet::<u32>::new());
    // m2.conf every: blocks taken without a step of their own (M2 was too far behind the head), the run's
    let mut n_skip = 0u64;
    // m2.conf merge (0 unless set): a block is stepped on only once no newer one waits behind it. Every block is still
    // applied in order and looked at by the ledgers; the pools the blocks before it moved are searched with its own, on
    // its state: the only one a plan made now can land on. Above 1, a block the node has announced is waited for too,
    // `merge - 1` ms at most (`merge_from`: the block held and since when). `merged`: the steps that took more than one
    let (mut merge, mut merged, mut held_blocks, mut merge_from) = (0u64, 0u64, 0u64, (0u64, 0u64));
    // m2.conf early 2, 3, per minute (`Step::early`)
    let mut n_early = [0u64; 8];
    // (m2.conf closed: pass 1's counters this minute, its microseconds per step, pass1.tsv opened at its first row)
    let (mut n_p1, mut p1_us, mut p1log): ([u64; 16], Vec<u64>, Option<std::fs::File>) = ([0; 16], vec![], None);
    let mut n_p1t = [0u64; 7];
    // (p1_lane: lane cycles, screened, solved, solver rounds; by family its microseconds per step)
    let (mut n_p1q, mut p1_fam, mut p1_seg): ([u64; 4], HashMap<String, Vec<u64>>, HashMap<String, Vec<u64>>) = ([0; 4], HashMap::new(), HashMap::new());
    // m2.conf prof=1: the steps recorded (`prof`), one in 50 of those under 100 changed pools
    let mut prof_n = 0u64;
    // per minute: blocks stepped on by rounds, those whose header was not the one foretold, and how often each pool had
    // to be bounded again at its block (the most often first: a pool always there reads a word no foretelling holds)
    let (mut n_spec, mut redone): ([u64; 2], HashMap<u32, u32>) = ([0; 2], HashMap::new());
    let ready_run = replay_five::RUN.get();
    let mut first_touch = ready_run.filter(|_| replay_first_touch::freeze_builder())
        .map(|run| replay_first_touch::FirstTouch::open(&rep, &rpc, run.parent, &dir));
    let mut built_parent = None;
    let mut pending_builder = None;
    let mut timings = ready_run.map(|run| replay_five::Timings::open(&dir, run));
    let mut prepared = VecDeque::new();
    loop {
        let mut first = prepared.pop_front().or_else(|| rx.recv_timeout(Duration::from_millis(if last.is_some() { 0 } else { 2 })).ok());
        while let Some(mut ev) = first.take().or_else(|| prepared.pop_front()).or_else(|| rx.try_recv().ok()) {
            if let Ev::ReadyFive(stamp, batch) = ev {
                assert!(prepared.is_empty() && search::every() && s.warmed && s.built > 0, "prepared five requires a learned M2 with every=1");
                timings.as_mut().unwrap().begin(stamp, rep.block);
                prepared = batch;
                continue;
            }
            if let Ev::Save(ack) = &ev {
                if first_touch.as_ref().is_some_and(|ft| ft.admit) {
                    // This search also owns replay-local pools unavailable in M1's saved graph.
                    let _ = ack.send(false);
                    continue;
                }
                let due: HashSet<u32> = changed.iter().chain(&stale).chain(&queued).chain(&hold).chain(&inback).copied().collect();
                let r = s.save(&rep, &due, &state("search.bin"));
                let _ = writeln!(sum, "{} stop: search saved at block {} ({} pools, {} due) {r:?}", ms(), rep.block, s.built, due.len());
                // whether saved: M1 then stamps it current
                let _ = ack.send(r.is_ok());
                continue;
            }
            if let Ev::Told(n, w, nk, h, info, liqs, receipt_fee) = &ev {
                if search::ordered_fifo() { continue; }
                // Each height uses one source. A receipt round is already the final set of logs.
                if receipt_fee.is_some() != RCPT.load(Relaxed) || (spec_n == *n && receipt_spec) {
                    continue;
                }
                if receipt_fee.is_some() {
                    if last.is_some() || rep.block+1!=*n || search::READY.load(Relaxed)>=*n || s.ahead() || s.resting() {continue;}
                    let pools: Vec<_>=liqs.iter().filter_map(|id|rep.ids.get(id).or_else(||rep.home.get(&id.0).filter(|&&p|rep.pools.get(p as usize).is_some_and(|q|q.id==id.1)))).copied()
                        .filter(|&p| s.receipt_native(&rep,p)).collect();
                    if pools.is_empty() {continue;}
                    let (_,undo)=rep.foretold(*n,w,nk);
                    let made=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||s.foresee(&rep,&rpc,*h,&pools,true)));
                    rep.untell(*n,undo);
                    if let Ok([_,count])=made {
                        made_at=ms(); receipt_bounds=Some((*n,*h,ports::version()));
                        rb[0]+=1; rb[1]+=count;
                    } else {s.unforesee();}
                    continue;
                }
                // the next block foretold while M2 is idle on the one before: with `ahead` the bounds of the pools it moves are
                // made now on its writes (until M1 has the block's own), and the replica is put back; the block itself then
                // says which of them stand
                n_told[if rep.block >= *n { 1 } else if last.is_some() || rep.block + 1 < *n { 2 } else { 0 }] += 1;
                if info[3] > 0 {
                    // a round of the block being built: with `fast` it is stepped on at once (below), M2 being idle on the
                    // block before, or on this block's earlier rounds
                    let receipt = receipt_fee.is_some();
                    if !receipt { (kmax, kseen) = (kmax.max(info[3]), kseen.max(info[3])); }
                    let ready = if receipt { spec_n != *n && search::READY.load(Relaxed) < *n } else { FAST.load(Relaxed) };
                    if ready && last.is_none() && rep.block + 1 == *n && spec_skip != *n && (spec_n == *n || !s.resting())
                        && let Some(l1u) = receipt_fee.or(idle.map(|(_, f)| f)) {
                        (round, last) = (Some((w.clone(), nk.clone(), info[3], liqs.clone(), receipt)), Some((*n, info[4], *h, l1u, 0)));
                        break;
                    }
                    // (a round not taken: the block's later rounds are words on top of it, so they are left to the node too)
                    spec_skip = spec_skip.max(*n);
                    continue;
                }
                if last.is_none() && rep.block + 1 == *n && spec_n != *n {
                    let mut made = [0; 2];
                    if search::AHEAD.load(Relaxed) {
                        let (ch, undo) = rep.foretold(*n, w, nk);
                        // (with them the pools the step bounds whatever the block: those left changed, the next of the queues)
                        let ps: HashSet<u32> = ch.into_iter().filter(|p| !s.skips(&rep, *p)).chain(changed.iter().copied()).chain(due.iter().copied().take(64)).chain(backlog.iter().copied().take(admit)).collect();
                        let ps: Vec<u32> = ps.into_iter().collect();
                        // (a panic is a step's: its pool isolated by the hook, M2 lives on to save)
                        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.foresee(&rep, &rpc, *h, &ps,false)));
                        rep.untell(*n, undo);
                        (made, made_at) = (r.unwrap_or_else(|_| {
                            s.unforesee();
                            [0; 2]
                        }), ms());
                    }
                    told = Some((*n, nk.iter().copied().chain(w.iter().map(|x| ((x.0, x.1), x.2))).collect(), *info, made));
                }
                continue;
            }
            // (a pool loaded again or added, a reset: the replica changes by other than the block, so bounds made ahead go)
            if matches!(ev, Ev::Merge(..) | Ev::Add(_) | Ev::Reset(_)) {
                receipt_bounds=None;
                if receipt_spec { receipt_retry = true; }
                told = None;
                s.unforesee();
            }
            let reset = matches!(ev, Ev::Reset(_));
            let account_reset = localize_resets(&mut ev, &mut rep);
            if account_reset { rep.b73a_verified = false; }
            let mut validate_receipt=None;
            if let Ev::Block(n, wr, _, th, liq, hd, l1u, at, nk, certified, _, source_block, _) = &ev {
                if rep.b73a_verified {
                    rep.b73a_verified = source_block.is_some_and(|(source,_)| {
                        source.height==*n && !source.hash.is_zero() && bitmap_revision.replace(source.revision)
                            .is_none_or(|previous| previous==source.revision)
                    });
                }
                m3.proof_block = source_block.and_then(|(p, eligible)| eligible.then_some(p));
                if search::ordered_fifo() && !replaying {
                    rpc.pinned = source_block.map(|(p,_)| (p.height,p.hash));
                }
                (sent, head_ms, round) = (*at, *th, None);
                shadow_reads=certified.as_ref().filter(|p|!p.pools.is_empty()).map(|p|{
                    // A word omitted from the receipt overlay is safe only at its parent value.
                    let mut changed=HashSet::new();
                    for (k,v) in nk.iter().copied().chain(wr.iter().map(|&(a,k,v)|((a,k),v))) {
                        if !p.words.contains(&k) && rep.slots.get(&k).map(|x|x.0)!=Some(v){changed.insert(k);}
                    }
                    (*n,p.clone(),changed)
                });
                if let Some((height,header,ver))=receipt_bounds.take() {
                    if (height, header, ver)==(*n,*hd,ports::version()) && let Some(proof)=certified.as_ref().filter(|p|p.sent) {
                        validate_receipt=Some(proof.clone());
                    } else {s.unforesee();}
                }
                // steps ran on its rounds as foretold: the pools whose bounds its own writes do not bear out are bounded
                // again (all of them where its header is not the one foretold, or a port was registered since); the
                // others' stand, as do the steps' searches of them
                redo = (spec_n == *n && s.resting()).then(|| {
                    let real: HashMap<(Address, B256), B256> = nk.iter().copied().chain(wr.iter().map(|x| ((x.0, x.1), x.2))).collect();
                    let told: HashMap<(Address, B256), B256> = spec_nk.iter().copied().chain(spec_w.iter().map(|x| (*x.0, *x.1))).collect();
                    let off = round_differences(&rep, &real, &told, receipt_spec);
                    let all = account_reset || *hd != spec_h || ports::version() != spec_ver || (receipt_spec && (receipt_retry || *l1u != receipt_l1));
                    let mut dirty: HashSet<_> = s.rested(&rep, &off, &liq.iter().map(|x| x.0).collect(), all).into_iter().collect();
                    if receipt_spec {
                        // Some visited anchors needed no new bound, hence had no Search::rest read set.
                        // M1 may have learned a new owner from this transaction's logs.
                        // Only its fully matched pools can skip the confirmed search.
                        dirty.extend(spec_ch.iter().copied().filter(|p| all || certified.as_ref().is_none_or(|c| !c.pools.contains(p))));
                        dirty.extend(receipt_left.drain());
                        receipt_owners(&rep, &off, liq, &mut dirty);
                    }
                    dirty
                });
                if let Some(r) = &redo {
                    n_spec = [n_spec[0] + 1, n_spec[1] + (*hd != spec_h) as u64];
                    r.iter().for_each(|&p| *redone.entry(p).or_default() += 1);
                }
                // its foretelling against its own writes: the words they differ on (either way, the numbered words with
                // them), and the bounds made ahead that stand (`Search::foreseen`)
                ahead = [0; 6];
                if let Some((_, w, info, made)) = told.take().filter(|t| t.0 == *n) {
                    let real: HashMap<(Address, B256), B256> = nk.iter().copied().chain(wr.iter().map(|x| ((x.0, x.1), x.2))).collect();
                    let off: HashSet<(Address, B256)> = real.iter().filter(|x| w.get(x.0) != Some(x.1)).map(|x| *x.0).chain(w.keys().filter(|k| !real.contains_key(*k)).copied()).collect();
                    let kept = if account_reset { s.unforesee(); 0 } else { s.foreseen(&rep, &off, &liq.iter().map(|x| x.0).collect()) };
                    ahead = [1, if *th > 0 { info[0].saturating_sub(*th) } else { 0 }, made[1] as u64, kept as u64, off.iter().filter(|k| k.0 != ARBOS && **k != (L1_POOL, BAL) && (rep.slots.contains_key(*k) || rep.home.contains_key(&k.0))).count() as u64, made[0] as u64];
                }
            }
            if let Ev::Code(_, codes) = &ev {
                m1_code::N[4].fetch_add(s.code_moved(codes).0.len() as u64, Relaxed);
            }
            if let Ev::Seen(n, fee, ours, txs) = &ev {
                m3.settle(*n, *fee, ours, &txs.iter().filter(|t| !mine.contains(&t.0)).map(|t| (t.5, t.2, &t.4)).collect::<Vec<_>>());
                // census: who touched the pools of the opportunities whose plans land in this block
                // need: the share of our margin our tip must be to beat theirs per gas (the auction's key) with our gas
                for (b, pools, margin, route, gas) in found.iter().filter(|f| f.0 + 1 == *n) {
                    let rivals: Vec<String> = txs.iter().filter(|t| !mine.contains(&t.0) && t.4.iter().any(|p| pools.contains(p))).map(|t| format!("{}>{} tip {} gas {} share {:.3} need {:.3} index {}", t.0, t.1, t.2, t.3, t.2 as f64 * t.3 as f64 / margin, t.2 as f64 * *gas as f64 / margin, t.5)).collect();
                    let _ = writeln!(census, "{n}\t{b}\t{margin:.0}\t{}\t{route}\t{gas}\t{}", rivals.len(), rivals.join("; "));
                }
                found.retain(|f| f.0 + 1 > *n);
            }
            let first_touch_receipts = match (&mut first_touch, &ev) {
                (Some(ft), Ev::Block(_, writes, _, _, _, _, _, _, _, _, _, _, receipts)) => {
                    ft.writes(writes);
                    Some(receipts.as_ref().expect("first-touch replay requires M1 receipts").clone())
                }
                _ => None,
            };
            let r = replay(&mut rep, ev);
            if let (Some(proof),Some((_,_,_,liq,_,_,_)))=(validate_receipt,r.as_ref()) {
                let (kept,dropped)=s.confirm_receipt_bounds(&rep,&proof.pools,liq);
                rb[2]+=kept; rb[3]+=dropped;
            }
            // a pool M1 loaded again (check, liquidity event) is bounded again on what it read
            if let Some((_, _, _, _, Some(p), _, _)) = r {
                (changed.insert(p), real.insert(p));
                moved.insert(p, rep.block);
            }
            if let Some((n, th, ch, liq, None, h, l1u)) = r {
                let admissions = if let Some(ft) = &mut first_touch {
                    assert!(round.is_none() && spec_n == 0 && !s.resting() && h.n == n);
                    ft.prepare(&mut rep, &mut s, &rpc, h, first_touch_receipts.as_deref().unwrap(), &mut changed, &mut real)
                } else { Vec::new() };
                if let Some(t) = &mut timings {
                    t.record_inputs(n, ch.iter().copied().chain(liq.iter().map(|x| x.0)).chain(admissions));
                }
                ch.iter().chain(liq.iter().map(|x| &x.0)).for_each(|&p| _ = moved.insert(p, n));
                let was_receipt = receipt_spec && redo.is_some();
                // paper shadow: the trades in flight looked at on this block's own state (every block, stepped on or not)
                if paper_on { hit.extend(ch.iter().copied()); }
                if paper_on && h.n == n {
                    // (the ledgers' own work is not the search's: its ms are taken off the block's wait below, so a block
                    // with trades in flight is searched with the same budget as any other)
                    let tb = ms();
                    for paper in papers.iter_mut().take(ledgers) {
                        paper.settle(n, &|p, x| s.pays(&rep, &rpc, h, p, x), &|t, p| s.most_now(&rep, &rpc, h, t, p), &|p| moved.get(&p).copied().unwrap_or(0), &|prog, ts| s.runs(&rep, &rpc, h, prog, ts));
                    }
                    book += ms() - tb;
                    lat_book.push(ms() - tb);
                }
                // (after steps on its rounds: only the pools to bound again and those no round moved; the watches held
                // back go out for the pools that stand)
                if receipt_spec && let Some(r) = &redo {
                    let repair: HashSet<_> = ch.iter().copied().filter(|p| !spec_ch.contains(p)).chain(r.iter().copied())
                        .filter(|&p| rep.at.get(p as usize).is_some_and(|&at| at > 0)).collect();
                    RCPT_COUNTS[1].fetch_add(repair.len() as u64, Relaxed);
                }
                let ch: Vec<u32> = match &redo {
                    Some(r) => ch.into_iter().filter(|p| !spec_ch.contains(p) || r.contains(p)).chain(r.iter().copied()).collect(),
                    None => ch,
                };
                if let Some(r) = &redo {
                    // (each word as the replica holds it now: a later round may have written it after it was read)
                    let w: Watch = spec_watch.drain(..).filter(|x| !r.contains(&x.0)).map(|(p, at, d)| (p, at, d.into_iter().filter_map(|(a, k, _)| Some((a, k, rep.slots.get(&(a, k))?.0))).collect())).collect();
                    changed.extend(w.iter().filter(|(p, at, d)| rep.watch(*p, *at, d)).map(|x| x.0));
                    if !w.is_empty() {
                        let _ = m1.send((rep.epoch(), n, vec![], w, vec![]));
                    }
                    (spec_n, spec_ch) = (0, HashSet::new());
                    (receipt_spec, receipt_retry) = (false, false);
                    (spec_w.clear(), spec_nk.clear());
                }
                // hooked V4 pools priced only by revm that just moved: the porting queue (m2.log each minute)
                for &p in &ch {
                    if rep.pools.get(p as usize).is_some_and(|q| q.fam == Fam::V4 && q.args.len() > 2 && !q.arg(2).is_zero()) && s.info.get(&p).is_some_and(|f| !f.native && !f.port) {
                        *hook_moved.entry(Address::from_word(rep.pools[p as usize].arg(2))).or_default() += 1;
                    }
                }
                // The opening policy refreshes dependency watches and anchors them only when their bound changed.
                for p in ch {
                    let skipped = s.skips(&rep, p);
                    let watched = rep.watched.contains(&p);
                    n_shared += u64::from(skipped);
                    n_watched += u64::from(watched);
                    if s.inclusive_routes || !skipped {
                        changed.insert(p);
                        if s.inclusive_routes || !watched {
                            real.insert(p);
                        }
                    }
                }
                for (p, add) in liq {
                    s.liquidity(p, add, n);
                    asked_l.remove(&p);
                    (changed.insert(p), real.insert(p));
                }
                // (a block whose rounds were stepped on and borne out, with nothing else to bound: no step of its own)
                if redo.is_some() && changed.is_empty() && real.is_empty() {
                    if was_receipt { hit.clear(); }
                    (idle, hot_fee, redo) = (Some((h, l1u)), h.fee, None);
                } else {
                    if merge > 0 && last.is_some() {
                        (n_skip, held_blocks) = (n_skip + 1, held_blocks + 1);
                    }
                    last = Some((n, th, h, l1u, sent));
                }
            }
            if reset {
                (receipt_spec, receipt_retry) = (false, false);
                (round, redo, spec_n, spec_ch) = (None, None, 0, HashSet::new());
                (spec_w.clear(), spec_nk.clear(), spec_watch.clear());
                // a fresh search on the current settings (re-read at once); nothing queued or held before survives
                let share = (s.share, s.share_plain);
                let inclusive = s.inclusive_routes;
                s = Search::new(std::iter::empty());
                s.inclusive_routes = inclusive;
                read_m2_profit_floor(&mut s, &conf("m2.conf"), search::proof_fifo());
                m3.proof_block = None;
                rpc.pinned = None;
                (s.share, s.share_plain, s.strict) = (share.0, share.1, true);
                s.tune(tuned.0, tuned.2 != 0, tuned.3 != 0, tuned.4 as f64 / 1e3, tuned.5 as u64 * 1000);
                (changed, real, stale, held, waiting) = Default::default();
                (due, queued, hold, retries, bgq, sent_at) = Default::default();
                (backlog, inback, admit) = (VecDeque::new(), HashSet::new(), 64);
                (asked, asked_code, asked_p, asked_cap, asked_l, asked_at) = Default::default();
                minute = 0;
            }
            // (m2.conf every: a block is stepped on before the next one is taken, however many wait. More than 9,000
            // behind the head (15 min; the node keeps a block's state for 20 at the least, and a block's node checks
            // need the two after it), or once the engine is stopping (its save request waits behind them), the queue is
            // taken whole instead: those blocks get no step of their own, `n_skip` counts them)
            if last.is_some() && search::every() {
                if step_before_next_block(search::ordered_fifo(), search::HEAD.load(Relaxed).saturating_sub(rep.block), search::STOPPING.load(Relaxed), merge) {
                    break;
                }
                n_skip += (merge == 0) as u64;
            }
        }
        // (merge above 1: the node has announced a block M1 has not handed over yet: it is on its way, and a step begun
        // now would search a state already replaced)
        if last.is_some() && merge > 1 {
            if merge_from.0 != rep.block {
                merge_from = (rep.block, ms());
            }
            let left = merge_wait(merge, search::HEAD.load(Relaxed), rep.block, merge_from.1, ms(), search::STOPPING.load(Relaxed));
            if left > 0 && let Ok(ev) = rx.recv_timeout(Duration::from_millis(left)) {
                prepared.push_back(ev);
                continue;
            }
        }
        // from a block's bounds made ahead to the step that takes them nothing else changes a pool's facts (what M2 is
        // sent waits, installs and idle work too); with no step for them within 100 ms they are dropped
        if s.ahead() && last.is_none() && ms() >= made_at + 100 {
            told = None;
            s.unforesee();
        }
        // (the same while steps on a block's rounds wait for the block itself; a second without it, and their bounds are
        // made again on what the node has)
        if s.resting() && last.is_none() && ms() >= spec_at + 1000 {
            changed.extend(s.rested(&rep, &HashSet::new(), &HashSet::new(), true));
            if receipt_spec { changed.extend(&spec_ch); changed.extend(receipt_left.drain()); }
            (receipt_spec, receipt_retry) = (false, false);
            (spec_skip, spec_n, spec_ch) = (spec_skip.max(spec_n), 0, HashSet::new());
            (spec_w.clear(), spec_nk.clear(), spec_watch.clear());
        }
        let hush = s.ahead() || s.resting();
        while !hush && let Some((epoch, height, msg)) = pending_builder.take().or_else(|| inb.try_recv().ok()) {
            // Readiness carries no prices or storage words. A resumed builder can
            // publish it at the parent while M1 already queues the first child.
            let ready_in_epoch = matches!(msg, Msg::Done) && epoch == rep.epoch() && height <= rep.block;
            if search::ordered_fifo() && !ready_in_epoch {
                match builder_stamp((epoch, height), (rep.epoch(), rep.block)) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Greater => {
                        // One producer and one FIFO. Its later replies wait behind this one.
                        pending_builder = Some((epoch, height, msg));
                        break;
                    }
                    std::cmp::Ordering::Equal => {}
                }
            }
            match msg {
                Msg::Slots(epoch, b, kv, code, ans) => {
                    if epoch != rep.epoch() { continue; }
                    n_fetched += kv.len() as u64;
                    held.push((b, kv));
                    s.code.extend(code);
                    if !ans {
                        continue;
                    }
                    asked.clear();
                    asked_code.clear();
                    asked_p.clear();
                    if asked_at > 0 {
                        lat_fetch.push(ms() - asked_at);
                        asked_at = 0;
                    }
                    for p in stale.drain() {
                        let r = retries.entry(p).or_default();
                        if *r < 2 && queued.insert(p) {
                            *r += 1;
                            due.push_back(p);
                        }
                    }
                }
                Msg::Pools(bs, q) => {
                    waiting.extend(bs.into_iter().filter(|b| b.at >= rep.base));
                    bq = q;
                }
                Msg::Caps(cv) => {
                    // caps read before the pool's last liquidity event are stale (a mint adds capacity): dropped, asked again
                    for (p, _, c) in cv.into_iter().filter(|x| x.1 >= rep.base && s.liq_at.get(&x.0).is_none_or(|&l| l <= x.1)) {
                        s.v4cap.insert(p, c);
                        changed.insert(p);
                    }
                    asked_cap.clear();
                }
                Msg::Lmax(v) => {
                    for (p, b, l) in v.into_iter().filter(|x| x.1 >= rep.base) {
                        lm_n[1 + l.is_none() as usize] += 1;
                        // a liquidity event after the scanned block makes it stale (asked again on next use)
                        if let Some((l, cap)) = l.filter(|_| s.liq_at.get(&p).is_none_or(|&x| x <= b)) {
                            s.lmax.insert(p, l);
                            s.loose.remove(&p);
                            if rep.pools.get(p as usize).is_some_and(|x| x.fam == Fam::V4) {
                                s.v4cap.insert(p, cap);
                            }
                            changed.insert(p);
                        } else if l.is_some() {
                            // scanned before a liquidity event: stale, asked again on next use
                            asked_l.remove(&p);
                        }
                    }
                }
                Msg::Reads(rs) => {
                    for (p, r) in rs {
                        if s.moves(p, r & 4 != 0) {
                            changed.insert(p);
                        }
                    }
                }
                // (finds made before a reset are dropped with it)
                Msg::Bg(b, os) => {
                    for o in os.into_iter().filter(|o| b > rep.base && o.eth - o.cost > s.thresh) {
                        bgn[0] += 1;
                        if bgq.len() < 64 {
                            bgq.push((b, o));
                        }
                    }
                }
                Msg::Done => s.warmed = true,
                Msg::ReplayParentBuilt(n) => built_parent = Some(n),
            }
        }
        held.retain(|(b, kv)| {
            if *b > rep.block {
                return true;
            }
            for &((a, k), v) in kv {
                rep.settle(*b, a, k, v);
            }
            false
        });
        let mut room = 64;
        for b in std::mem::take(&mut waiting) {
            // (one made on a block this replica has not reached waits: the words it read are that block's; at most 64 a
            // pass, none once a newer block is ready: a block never waits on installs)
            if room > 0 && !hush && !s.newer() && rep.pools.get(b.p as usize).is_some_and(|p| p.tokens.len() >= 2) && b.at <= rep.block {
                room -= 1;
                // built on older state than this pool's last move here: unknown until bounded again
                // (or a word its bounds read was written since: watched here from now)
                let stale = moved.get(&b.p).is_some_and(|&n| n > b.at) | rep.watch(b.p, b.at, &b.dep);
                let p = b.p;
                if s.install(&rep, b, stale) {
                    changed.insert(p);
                }
            } else {
                waiting.push(b);
            }
        }
        if let Some(run) = ready_run && !run.learned.load(Relaxed) && rep.block == run.parent
            && built_parent == Some(run.parent) && s.warmed && s.built > 0 && waiting.is_empty() && search::every() {
            if search::proof_fifo() && std::env::var("REPLAY_M2_WARM_PARENT").as_deref() == Ok("1") && !changed.is_empty() {
                let started = Instant::now();
                let h = header(&rpc, rep.block).expect("archived parent header for M2 bound warmup");
                let fetch = s.prime_bounds(&rep, &rpc, h, &changed);
                let got: Vec<_> = fetch.got.into_iter().collect();
                for &((a, k), v) in &got {
                    rep.settle(h.n, a, k, v);
                }
                s.code.extend(fetch.code);
                let (stale, watches) = watch(&mut rep, &mut s, vec![]);
                let _ = m1.send((rep.epoch(), h.n, got, watches, vec![]));
                changed.extend(stale);
                let _ = writeln!(sum, "{} warmed M2 parent bounds for {} dirty pools in {} us", ms(), changed.len(), started.elapsed().as_micros());
            }
            if let Some(ps) = replay_five::PARENT_REGISTRY.get() {
                let mut status = File::create(format!("{dir}/parent-registry-models.tsv")).expect("open replay cohort status");
                writeln!(status, "pool_index\tdirections\tknown_bound_or_proven_zero\tpositive_quote\tproven_zero\tunproven_zero").unwrap();
                let mut unresolved = 0;
                for &p in ps {
                    let [total, ready, quoted, zero, unsure] = s.registry_direction_counts(p);
                    writeln!(status, "{p}\t{total}\t{ready}\t{quoted}\t{zero}\t{unsure}").unwrap();
                    unresolved += usize::from(total == 0 || ready < total || quoted == 0 && zero < total);
                }
                let _ = writeln!(sum, "{} replay parent registry {} pools installed, {} unresolved", ms(), ps.len(), unresolved);
                if std::env::var("REPLAY_REGISTRY_DIAGNOSTIC").as_deref() == Ok("1") {
                    // The controller is still waiting on learned. No measured block has been released.
                    std::process::exit(0);
                }
                if unresolved > 0 && std::env::var("REPLAY_REGISTRY_REPORT_UNRESOLVED").as_deref() != Ok("1") {
                    eprintln!("replay parent registry {unresolved}/{} pools lack usable directional state or any witnessed output; see parent-registry-models.tsv", ps.len());
                    std::process::exit(2);
                }
            }
            run.learned.store(true, Relaxed);
            let _ = writeln!(sum, "{} prepared replay ready at parent {} with {} pools built", ms(), rep.block, s.built);
        }
        // idle (no block waiting, none newer at M1): prices, the clock-moved pools' bounds for the next second, fee checks;
        // each stops once a newer block is ready (a block never waits on idle work), and all of it leaves cores 0 and 1 to the
        // node and M1 (the next block is executed and traced while this runs)
        if last.is_none() && !hush && !s.newer() && let Some((hh, l1u)) = idle {
            let all = s.eval;
            s.eval = all.saturating_sub(2).max(1);
            cores(2);
            if s.price_due && s.reprice(&rep, true) {
                s.price_due = false;
            }
            // a background find, one a pass, only in the 110 ms after a head (all of it stops there, or at a newer head): dropped
            // once a pool of its cycle moved since it was found, or since the cycle was last sent; else priced again on this
            // state and handed to M3 while its proven net passes the threshold and no newer block came meanwhile
            bgq.retain(|x| x.0 + 4 >= rep.block);
            if !search::ordered_fifo() && ms() < head_ms + 110 && !s.newer() && let Some(i) = bgq.iter().position(|x| x.0 <= rep.block) {
                let (b, find) = bgq.swap_remove(i);
                let (key, until) = (cycle(&find), Instant::now() + Duration::from_millis((head_ms + 110).saturating_sub(ms())));
                let since = |at: u64| find.path.iter().any(|x| moved.get(&x.0).is_some_and(|&n| n > at));
                if !since(b) && sent_at.get(&key).is_none_or(|&at| since(at)) {
                    // (a panic is the step's: M2 lives on to save)
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.again(&rep, &rpc, hh, l1u, &find, until))).ok().flatten();
                    // the words its bounds read: watched from now, here and by M1's graph
                    let (sb, w) = watch(&mut rep, &mut s, vec![]);
                    changed.extend(sb);
                    if !w.is_empty() {
                        let _ = m1.send((rep.epoch(), hh.n, vec![], w, vec![]));
                    }
                    if let Some(mut o) = r {
                        (bgn[1], bgn[2]) = (bgn[1] + 1, bgn[2] + o.send as u64);
                        o.send &= !s.newer();
                        (m3.round, m3.closes) = (0, (hh.n + 1) << 8 | (kmax + ROUND_BASE.load(Relaxed) - 1));
                        if o.send && !m3.fire(std::slice::from_ref(&o), hh, &|p| rep.pools[p as usize].addr).is_empty() {
                            bgn[3] += 1;
                            sent_at.insert(key, hh.n);
                        }
                        // (the paper shadow takes it as any other plan: a standing chance, no block's move made it)
                        for paper in papers.iter_mut().take(ledgers) {
                            paper.decide(std::slice::from_ref(&o), hh.n, search::HEAD.load(Relaxed).max(hh.n), 0, hh.fee as f64, &HashSet::new(), &|o| route(&rep, o), &|o| toks(&rep, o));
                        }
                        let _ = writeln!(opps, "{}", row(&rep, hh.n, &o, "-\t-\t-\t-"));
                    }
                }
            }
            s.prebound(&rep, &rpc, hh);
            // the backlog too (pools a refresh's deadline left): bounded here, on the state the next step starts from, so
            // that step's refresh has its own block's edges only
            if !s.newer() {
                let ps: Vec<u32> = backlog.iter().copied().filter(|p| !tried.contains(p)).take(64).collect();
                if !ps.is_empty() {
                    tried.extend(ps.iter().copied());
                    let left = s.catch_up(&rep, &rpc, hh, &ps);
                    let done: HashSet<u32> = ps.iter().copied().filter(|p| !left.contains(p)).collect();
                    backlog.retain(|p| !done.contains(p));
                    caught += done.len();
                    for p in done {
                        inback.remove(&p);
                        changed.insert(p);
                    }
                    let (sb, w) = watch(&mut rep, &mut s, vec![]);
                    changed.extend(sb);
                    if !w.is_empty() {
                        let _ = m1.send((rep.epoch(), hh.n, vec![], w, vec![]));
                    }
                }
            }
            if rc.0 > 0 && !s.newer() {
                let (n, of, got) = s.recheck_cp(&rep, &rpc, hh, 8);
                (rc.1, rc.2) = (rc.1 + n, rc.2 + of);
                // the words read: kept by this replica and M1's (the next check of these pairs reads them); those of a fee
                // that held watched from now (its proof stands on them)
                let (sb, w) = watch(&mut rep, &mut s, vec![]);
                changed.extend(sb);
                if !got.is_empty() || !w.is_empty() {
                    let _ = m1.send((rep.epoch(), hh.n, got.clone(), w, vec![]));
                    held.push((hh.n, got));
                }
                if !s.rechecking() {
                    let _ = writeln!(sum, "{} constant-product fees checked again: {} of {} edges held in {} ms", ms(), rc.1, rc.2, ms() - rc.0);
                    rc.0 = 0;
                }
            }
            s.eval = all;
            cores(0);
        }
        if let Some((n, th, hdr, l1u, sent)) = last.take() {
            let Some(hdr) = (if hdr.n == n { Some(hdr) } else { header(&rpc, n) }) else { continue };
            // a step on a round of the block being built: none with too little of its budget left (the block's later
            // rounds are then the node's too). Its foretold words go on the replica for the step alone, the block's
            // earlier rounds under them, and its bounds are kept apart (`Search::rest`) until the block itself comes
            let spec = round.take().filter(|_| rep.block + 1 == n);
            let receipt = spec.as_ref().is_some_and(|x| x.4);
            if receipt && search::READY.load(Relaxed) >= n {
                spec_skip = spec_skip.max(n);
                continue;
            }
            if spec.is_some() && !receipt && fast_budget.saturating_sub(ms().saturating_sub(th)) < step_min {
                spec_skip = spec_skip.max(n);
                continue;
            }
            let mut undo = None;
            match &spec {
                Some((w, nk, k, liqs, _)) => {
                    (receipt_spec, receipt_retry, receipt_l1) = (receipt, false, l1u);
                    receipt_left.clear();
                    if spec_n != n {
                        // (rounds of a block that never came: their bounds are made again)
                        changed.extend(s.rested(&rep, &HashSet::new(), &HashSet::new(), true));
                        (spec_n, spec_h, spec_at, spec_ver, spec_ch) = (n, hdr, ms(), ports::version(), HashSet::new());
                        (spec_w.clear(), spec_watch.clear());
                    }
                    // its liquidity events widen their pools' scans first, as a block's do (the amount is not read: the
                    // scan is dropped), and a pool an earlier round bounded on a word this round writes is bounded again
                    let lp: Vec<u32> = liqs.iter().filter_map(|k| rep.ids.get(k).or_else(|| rep.home.get(&k.0)).copied().filter(|&p| p != NONE)).collect();
                    lp.iter().for_each(|&p| (s.liquidity(p, f64::INFINITY, n), _ = asked_l.remove(&p)).0);
                    let again = s.rest_read(&w.iter().map(|x| (x.0, x.1)).collect());
                    let base: Vec<Slot> = spec_w.iter().map(|(k, v)| (k.0, k.1, *v)).collect();
                    let (_, u0) = rep.foretold(n, &base, &[]);
                    let (c, u1) = rep.foretold(n, w, nk);
                    undo = Some([u0, u1]);
                    let c: Vec<u32> = c.into_iter().filter(|p| !s.skips(&rep, *p)).chain(lp).chain(again).collect();
                    real.extend(c.iter().copied().filter(|p| !rep.watched.contains(p)));
                    (changed.extend(&c), spec_ch.extend(&c), spec_w.extend(w.iter().map(|x| ((x.0, x.1), x.2))));
                    spec_nk = nk.clone();
                    s.rest();
                    // (not the block's last round: its plans land in this block's next round, not in the next block: at the
                    // block's own second, whatever our clock says by now: the executor's DEADLINE stops a plan made for a
                    // later second)
                    if !receipt && *k < kmax {
                        s.land = Some(hdr);
                    }
                }
                None => idle = Some((hdr, l1u)),
            }
            tried.clear();
            hot_fee = hdr.fee;
            for p in (0..64).map_while(|_| due.pop_front()) {
                queued.remove(&p);
                changed.insert(p);
                if hold.remove(&p) {
                    s.off.remove(&p);
                    if let Some(b) = s.off_bits.get_mut(p as usize) {
                        *b = false;
                    }
                    real.insert(p);
                }
            }
            merged += (std::mem::take(&mut held_blocks) > 0) as u64;
            let mut ch: Vec<u32> = changed.drain().collect();
            for p in (0..admit).map_while(|_| backlog.pop_front()) {
                inback.remove(&p);
                ch.push(p);
            }
            (ch.sort_unstable(), ch.dedup());
            let rl: HashSet<u32> = real.drain().collect();
            rl.iter().for_each(|p| _ = retries.remove(p));
            // plans through cycles up to 3 edges go to M3 the moment those lengths are searched (no wait for longer ones)
            let t_start = ms();
            // the budget counts from the block's arrival (its feed message, or the node's head where that came first), so the
            // step's plans reach the sequencer before the next round is drained (m2.conf budget_ms 62: of a round's 125 ms
            // the feed takes 52-58 after the block's last round and a send 5; measured 2026-11-11). A block that reaches M2
            // with less than `step_min` of it left (m2.conf step_min_ms, 20 unless set) has missed that drain: its step
            // runs to the one after, a round later
            let w = (if th > 0 { t_start.saturating_sub(th) } else { 0 }).saturating_sub(std::mem::take(&mut book));
            // (a block's own step after steps on its rounds bounds what they got wrong and what they did not see: never a
            // round later, the next block's first round is due by then)
            let b = if receipt { budget } else if spec.is_some() {
                fast_budget.saturating_sub(w)
            } else if search::every() {
                budget
            } else if redo.is_some() {
                budget.saturating_sub(w).max(step_min)
            } else {
                (0..).map(|k| (budget + ROUND * k).saturating_sub(w)).find(|&b| b >= step_min).unwrap()
            };
            search::FORETOLD.set(spec.is_some());
            m3.round = spec.as_ref().map_or(0, |x| x.2);
            // (the block its plans are made for: this one on a round that is not its last, else the next)
            m3.closes = (n + (receipt || !(1..kmax).contains(&m3.round)) as u64) << 8 | (kmax + ROUND_BASE.load(Relaxed) - 1);
            (s.frozen, s.raised) = (m3.frozen(hdr.n), m3.raised());
            // a panic in a step (its pool isolated by the hook; M1 then saves and stops): M2 lives on to save, the step's
            // pools due
            let prof_rec = prof::ON.load(Relaxed) && (ch.len() >= 100 || { prof_n += 1; prof_n % 50 == 0 });
            if prof_rec { prof::begin(n); }
            let st = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.step_with(&rep, &rpc, hdr, &ch, Some(&rl), b, l1u, &mut |o| prof::within("fire", || if !receipt { m3.fire(o, hdr, &|p| rep.pools[p as usize].addr).into_iter().for_each(|x| _ = sent_at.insert(cycle(x), hdr.n)); }))));
            search::FORETOLD.set(false);
            if prof_rec { prof::end(&st.as_ref().map_or(String::new(), |st| prof::fields(st, [ch.len(), rl.len()], [th, t_start, b, receipt as u64, m3.round as u64], s.thresh, &|p| s.prof_main(p)))); }
            if let Some([u0, u1]) = undo {
                (rep.untell(n, u1), rep.untell(n, u0));
            }
            let Ok(mut st) = st else {
                if receipt { receipt_retry = true; }
                // (what the dropped step's bounds read on a foretold state is no watch)
                if spec.is_some() {
                    s.deps();
                }
                changed.extend(&ch);
                continue;
            };
            if search::proof_fifo() && m3.proof_block.is_none_or(|p| p.height != n) {
                // The original M1 touch set included unresolved registry pools or lacks canonical provenance.
                st.incomplete = true;
                for o in &mut st.opps { o.proof_height = None; o.send = false; }
            }
            if !st.threshold_changes.is_empty() {
                for &(id,below) in &st.threshold_changes {
                    let p = &rep.pools[id as usize];
                    let state = if below { "certified-below" } else { "retained" };
                    let _ = writeln!(threshold_log,"{n}\t{id}\t{:?}\t{}\t{}\t{:.0}\t{state}",p.fam,p.addr,p.id,s.dust);
                }
                let _ = threshold_log.flush();
            }
            if let Some((height,p,changed))=shadow_reads.take() && height==n {
                for (count,add) in shadow_count.iter_mut().zip(s.receipt_shadow(&rep,hdr,&p.pools,&changed)){*count+=add;}
            }
            if receipt {
                RCPT_COUNTS[0].fetch_add(1, Relaxed);
                // A cut below the bar is covered. Only retry interrupted work plus anchors
                // whose bounds or state still need a refresh on the confirmed block.
                receipt_retry = st.truncated > 0 || st.why_cov[4] > 0 || st.why_cov[2] > 0;
                receipt_left.extend(st.deferred.iter().chain(&st.stale).copied());
            }
            // pools the refresh deadline left: bounded at the next step (anchors then if a block moved them)
            admit = st.bounded.max(64);
            for &p in &st.deferred {
                if inback.insert(p) {
                    if rl.contains(&p) { backlog.push_front(p) } else { backlog.push_back(p) }
                }
            }
            // the words the step read from the node at this block (`search::READS`, `quote::Fetching`): kept here and by M1
            // from now (not those of a step on a round's foretold state: the node read the block before)
            let got: Vec<((Address, B256), B256)> = if spec.is_some() { vec![] } else { st.fetch.got.iter().map(|(k, v)| (*k, *v)).collect() };
            for &((a, k), v) in &got {
                rep.settle(n, a, k, v);
            }
            s.code.extend(st.fetch.code.iter().map(|(a, c)| (*a, c.clone())));
            // the words the step's bounds read: watched from now, here and by M1's graph (those read on a round's foretold
            // state are held back until the block's own writes bear them out)
            let (sb, w) = if spec.is_some() {
                spec_watch.extend(s.deps().into_iter().map(|(p, (at, d))| (p, at, d)));
                (vec![], vec![])
            } else {
                watch(&mut rep, &mut s, vec![])
            };
            changed.extend(sb);
            // (and the mappings its quotes read at the next block's number, each told once: M1 reads them ahead from now; at
            // most 128, a 3 ms read beside each block's trace)
            let nb: Vec<(Address, B256)> = st.fetch.numbered.iter().copied().filter(|k| numbered.len() < 128 && numbered.insert(*k)).collect();
            if !w.is_empty() || !nb.is_empty() || !got.is_empty() {
                let _ = m1.send((rep.epoch(), n, got, w, nb));
            }
            // M3 first: everything below is bookkeeping
            m3.poll(&rpc);
            if !receipt {
                m3.fire(&st.opps[st.fired..], hdr, &|p| rep.pools[p as usize].addr).into_iter().for_each(|x| _ = sent_at.insert(cycle(x), n));
            } else {
                // Paper can place the opportunity at receipt time. Only Ev::Block settles it.
                for paper in papers.iter_mut().take(ledgers) {
                    paper.decide(&st.opps, n, search::HEAD.load(Relaxed).max(n), t_start.saturating_sub(th), hdr.fee as f64,
                        &spec_ch, &|o| route(&rep, o), &|o| toks(&rep, o));
                }
            }
            // truth study: each model-profitable plan replayed on the node (truth.tsv), the cycle named by its pools
            // (a V4 pool by its id: they share the PoolManager's address) and directions; not after a step on a round
            // (the node has no such state: neither this, nor the audits below)
            if spec.is_none() {
                let route = |o: &search::Opp| route(&rep, o);
                // paper shadow: this step's chances taken (their looks: at each block's replay)
                for paper in papers.iter_mut().take(ledgers) {
                    paper.decide(&st.opps, n, search::HEAD.load(Relaxed).max(n), if th > 0 { t_start.saturating_sub(th) } else { 0 }, hdr.fee as f64, &hit, &route, &|o| toks(&rep, o));
                }
                hit.clear();
                if truth {
                    m3.replay(std::mem::take(&mut papers[0].sims));
                    m3.truth(&st.opps, hdr, s.thresh, &route);
                }
            }
            for o in st.opps.iter().filter(|o| paper_on && o.per > 0.0 && o.worst / o.per > o.cost) {
                let route = o.path.iter().map(|x| format!("{}:{}{}", rep.pools[x.0 as usize].addr, x.1, x.2)).collect::<Vec<_>>().join(",");
                // (held against the transactions of the block its plans land in: this one's for a step on a round)
                found.push((st.ctx.n - 1, o.path.iter().map(|x| x.0).collect(), o.worst / o.per - o.cost, route, o.gmax.max(o.gas)));
            }
            m3.expire(n, &rpc);
            let done = ms();
            if let Some(t) = &mut timings {
                assert!(spec.is_none() && rep.block == n, "M2 completion on incorrect state");
                assert_eq!((st.ctx.n, st.ctx.ts, st.ctx.l1), (n + 1, hdr.ts, hdr.l1), "replay quote context at {n}");
                if let Some(ft) = &mut first_touch {
                    let mut levels = st.replay_levels.clone();
                    ft.finish(&rep, &s, &mut levels);
                    t.finish(n, &rep, &levels, &s.dust_off);
                } else { t.finish(n, &rep, &st.replay_levels, &s.dust_off); }
                let _ = writeln!(sum, "{} replay block {n} bounds reused {} of {}", ms(), st.cached, st.refreshed);
                if ready_run.is_some_and(|run| run.last == n) {
                    replay_five::write_family_inventory(&dir, &rep, &s);
                }
            }
            if audit_min > 0 && done > audit_at + audit_min * 60_000 && st.cands > 0 && !s.newer() && spec.is_none() {
                audit_at = done;
                let t = Instant::now();
                let (cycles, cut, best, viol) = s.exhaustive(&rep, &rpc, hdr, st.ctx, &ch, l1u);
                let ours = st.opps.iter().filter(|o| o.gas > 0 && o.gas != u64::MAX).map(|o| (o.eth - o.cost, &o.path)).max_by(|a, b| a.0.total_cmp(&b.0));
                let route = |p: &Vec<(u32, u8, u8)>| p.iter().map(|x| format!("{}:{}{}", rep.pools[x.0 as usize].addr, x.1, x.2)).collect::<Vec<_>>().join(",");
                let (a, b) = (ours.map_or(f64::NEG_INFINITY, |x| x.0), best.as_ref().map_or(f64::NEG_INFINITY, |x| x.0));
                let verdict = if best.is_none() || a >= b - b.abs() * 1e-9 { "MATCH" } else if st.incomplete { "MISS-INCOMPLETE" } else { "MISS" };
                let _ = writeln!(auditf, "{n}\t{verdict}\tcycles {cycles}{}\tsearch best {a:.0} {}\texhaustive best {b:.0} {}\tbound violations {}\t{} ms\thops {} cands {} above-bound {} evaluated {}", if cut { " (cut)" } else { "" }, ours.map_or(String::new(), |x| route(x.1)), best.as_ref().map_or(String::new(), |x| route(&x.1)), viol.len(), t.elapsed().as_millis(), tuned.0, st.cands, st.tight, st.evaluated);
                for (p, u, pf) in viol.iter().take(20) {
                    let _ = writeln!(auditf, "{n}\tVIOLATION\tbound {u:.0}\tprofit {pf:.0}\t{}", route(p));
                }
            }
            let nmiss = st.fetch.missed.len() + st.fetch.missed_code.len();
            for &k in &st.fetch.missed {
                *missed_n.entry(k).or_default() += 1;
            }
            // each missed slot and the 4 after it: an array walked by index (oracle observations: the next block writes the
            // next one, read first for its gas) or a struct spanning slots (tick info) is fetched before it is needed
            // (64 of them from a small index past 255: an array's element, as an oracle's ring written one further each
            // second, so its next miss is a minute away, not 5 s; run 231: a third of the pool-steps an unknown edge kept
            // short were a read that failed)
            let span = |k: B256| if (U256::from(256u32)..U256::from(1u64 << 40)).contains(&U256::from_be_bytes(k.0)) { 64u8 } else { 5 };
            let ks: Vec<(Address, B256)> = st.fetch.missed.iter().flat_map(|&(a, k)| (0..span(k)).map(move |d| (a, B256::from(U256::from_be_bytes(k.0).wrapping_add(U256::from(d)))))).filter(|k| !rep.slots.contains_key(k) && asked.insert(*k)).collect();
            let cs: Vec<Address> = st.fetch.missed_code.iter().copied().filter(|a| asked_code.insert(*a)).collect();
            let ps: Vec<u32> = st.stale.iter().copied().filter(|p| asked_p.insert(*p)).collect();
            if !ks.is_empty() || !cs.is_empty() || !ps.is_empty() {
                let _ = req.send(Req::Fetch(ks, cs, ps));
                if asked_at == 0 {
                    asked_at = done;
                }
            }
            for &(p, i, j, us, x0e) in &st.slow {
                *slow_us.entry(p).or_default() += us as u64;
                let pl = &rep.pools[p as usize];
                let _ = writeln!(slow, "{n}\t{:?}\t{}\t{}\t{i}\t{j}\t{us}\t{x0e}\t{}", pl.fam, pl.addr, pl.id, s.info.get(&p).is_some_and(|f| f.native));
            }
            stale.extend(st.stale.iter().copied());
            let pl: Vec<u32> = st.needl.iter().copied().filter(|p| asked_l.get(p).is_none_or(|&b| b + 240 < n)).collect();
            pl.iter().for_each(|&p| _ = asked_l.insert(p, n));
            if !pl.is_empty() {
                lm_n[0] += pl.len() as u64;
                let _ = req.send(Req::Lmax(pl));
            }
            let pc: Vec<u32> = st.needcap.iter().copied().filter(|p| asked_cap.insert(*p)).collect();
            if !pc.is_empty() {
                let _ = req.send(Req::Caps(pc));
            }
            n_unknown += st.unknown as u64;
            (0..4).for_each(|k| rf_min[k] += st.rf[k]);
            (0..2).for_each(|k| rf_us_min[k] += st.rf_us[k]);
            under_min = [under_min[0] + (st.under[0] > 0) as usize, under_min[1] + (st.under[1] > 0) as usize, under_min[2].max(st.under[0]), under_min[3].max(st.under[1])];
            rf_min[4] += st.deferred.len();
            for (k, v) in &st.rp {
                let t = rp_min.entry(*k).or_default();
                *t = [t[0] + v[0], t[1] + v[1], t[2] + v[2], t[3] + v[3]];
            }
            for (k, v) in &st.rt {
                let t = rt_min.entry(*k).or_default();
                *t = [t[0] + v[0], t[1] + v[1], t[2].max(v[2]), t[3] + v[3], t[4] + v[4], t[5] + v[5], t[6] + v[6]];
            }
            for (e, n) in s.heavy.lock().map(|v| v.clone()).unwrap_or_default() {
                *heavy_pools.entry(s.edges[e as usize].p).or_default() += n;
            }
            for &p in &st.stale {
                let f = s.info.get(&p);
                *stale_fam.entry(format!("{:?}{}", rep.pools[p as usize].fam, if f.is_some_and(|f| f.native) { "n" } else if f.is_some_and(|f| f.port) { "p" } else { "" })).or_default() += 1;
            }
            lat.push(st.t[4] / 1000);
            if th > 0 {
                lat_head.push(done.saturating_sub(th));
            }
            (n_cands, n_steps, n_eval, n_trunc) = (n_cands + st.cands as u64, n_steps + 1, n_eval + st.evaluated as u64, n_trunc + (st.truncated > 0) as u64);
            (n_clk[0], n_clk[1]) = (n_clk[0] + st.clk[0], n_clk[1] + st.clk[1]);
            (n_tight, n_viol, n_incomplete) = (n_tight + st.tight as u64, n_viol + st.viol.len() as u64, n_incomplete + st.incomplete as u64);
            (0..3).for_each(|k| n_tx[k] += st.tx[k] as u64);
            (0..8).for_each(|k| n_early[k] += st.early[k]);
            if st.p1_us > 0 {
                (0..16).filter(|&k| k != 10).for_each(|k| n_p1[k] += st.p1[k]);
                n_p1[10] = st.p1[10];
                p1_us.push(st.p1_us);
                (0..4).for_each(|k| n_p1q[k] += st.p1_q[k]);
                for (f, us) in &st.p1_lane {
                    p1_fam.entry(f.clone()).or_default().push(*us);
                }
                for (f, us) in &st.p1_seg {
                    p1_seg.entry(f.clone()).or_default().push(*us);
                }
                [0, 1, 2, 3, 6].into_iter().for_each(|k| n_p1t[k] += st.p1_t[k]);
                (n_p1t[4], n_p1t[5]) = (n_p1t[4].max(st.p1_t[4]), n_p1t[5].max(st.p1_t[5]));
                // pass1.tsv: block, moved pool, start, hops, closed-form net (wei), its input, exact proven net (- none),
                // sent, differs beyond the bound, a search plan pass 1 missed (then cf is pass 1's best of the pool)
                for r in &st.p1_rows {
                    let f = p1log.get_or_insert_with(|| open("pass1.tsv"));
                    let id = |p: u32| { let pl = &rep.pools[p as usize]; if pl.fam == Fam::V4 { pl.id.to_string() } else { pl.addr.to_string() } };
                    let hops = r.path.iter().map(|x| format!("{}:{}{}", id(x.0), x.1, x.2)).collect::<Vec<_>>().join(",");
                    let _ = writeln!(f, "{n}\t{}\t{:?}\t{hops}\t{:.0}\t{:.0}\t{}\t{}\t{}\t{}", id(r.pool), r.start, r.cf, r.x, r.exact.map_or("-".into(), |v| format!("{v:.0}")), r.sent as u8, r.differ as u8, r.miss as u8);
                }
            }
            *levels.entry(if st.level.is_finite() { format!("{}", st.level) } else { "none".into() }).or_default() += 1;
            uncut += st.uncut;
            xcut += st.xcut;
            pcut += st.pcut;
            (curved[0], curved[1]) = (curved[0] + st.curved[0], curved[1] + st.curved[1]);
            st.gaps.iter().for_each(|(k, v)| *gaps.entry(*k).or_default() += v);
            st.gapp.iter().for_each(|(k, v)| *gapp.entry(*k).or_default() += v);
            // bounds v1 above an exact gross: tagged cf in bound.tsv (a bug in the v1 bound)
            for (p, why) in &st.quarantined {
                let pl = &rep.pools[*p as usize];
                let _ = writeln!(qlog, "{n}\t{:?}\t{}\t{}\t{why}", pl.fam, pl.addr, pl.id);
            }
            st.stall.iter().for_each(|(k, v)| *stall.entry(k.clone()).or_default() += v);
            st.unk.iter().for_each(|(k, v)| *unkp.entry(*k).or_default() += v);
            // pools with a plan that could not send and what stood in the way (unproven.tsv: net uETH, the length its
            // cycles were all evaluated to, why not further | the candidate that leaves it unproven, and its most)
            for (p, net, l, what, v) in &st.block {
                let pl = &rep.pools[*p as usize];
                let _ = writeln!(unproven, "{n}\t{:?}\t{}\t{}\t{:.3}\t{l}\t{what}\t{:.3}", pl.fam, pl.addr, pl.id, net / 1e12, v / 1e12);
            }
            // a token refusing our transfers: every pool of it unusable (quarantine.tsv, family "token")
            for (t, holder) in &st.badtok {
                let _ = writeln!(qlog, "{n}\ttoken\t{t}\t{holder}\trefuses a plain transfer to or from our executor");
            }
            for (path, u, pf, why) in &st.cf_viol {
                let _ = writeln!(viol, "{n}\tcf\t{u:.0}\t{pf:.0}\t{:?}\t{why}", path.iter().map(|x| (rep.pools[x.0 as usize].fam, rep.pools[x.0 as usize].addr, x.1, x.2)).collect::<Vec<_>>());
            }
            for (path, u, pf, why) in &st.viol {
                let _ = writeln!(viol, "{n}\t{u:.0}\t{pf:.0}\t{:?}\t{why}", path.iter().map(|x| (rep.pools[x.0 as usize].fam, rep.pools[x.0 as usize].addr, x.1, x.2)).collect::<Vec<_>>());
            }
            for &(p, i, j) in st.tangent_bad.iter().filter(|c| convex_seen.insert(**c)) {
                let _ = writeln!(convex, "{n}\ttangent\t{:?}\t{}\t{}\t{i}\t{j}", rep.pools[p as usize].fam, rep.pools[p as usize].addr, rep.pools[p as usize].id);
            }
            for &(p, i, j) in st.convex.iter().filter(|c| convex_seen.insert(**c)) {
                let _ = writeln!(convex, "{n}\t{:?}\t{}\t{}\t{i}\t{j}", rep.pools[p as usize].fam, rep.pools[p as usize].addr, rep.pools[p as usize].id);
            }
            let audit = Instant::now();
            for (k, o) in st.opps.iter().enumerate() {
                // profitable: a program that simulates, its profit worth more than its cost when sold for WETH; else
                // found but not executable yet (no plan, state missing, or the simulation failed)
                let exe = o.gas > 0 && o.gas != u64::MAX && !o.prog.is_empty();
                n_opps += (exe && o.eth > o.cost) as u64;
                n_unexec += (!exe && o.eth > o.cost) as u64;
                // (audits of the step's first plans, only just after a head: the next block never waits on them)
                let calm = spec.is_none() && !s.newer() && ms() < head_ms + 110;
                let v = if k < 1 && calm && !replaying { s.verify(&rep, &rpc, hdr, o) } else { None };
                let best = if k < 2 && calm { s.optimum(&rep, &rpc, hdr, o) } else { None };
                let vs = v.map(|(a, b, k)| format!("{a}\t{b}\t{}", k.map_or("EXACT".into(), |k| format!("MISMATCH@{k}")))).unwrap_or("-\t-\t-".into()) + &best.map(|x| format!("\t{x:.0}")).unwrap_or("\t-".into());
                let _ = writeln!(opps, "{}", row(&rep, n, o, &vs));
            }
            let audit = if st.opps.is_empty() { 0 } else { audit.elapsed().as_micros() };
            let backlog = if s.warmed { 0 } else { bq };
            // (the last five columns: pass 1 of the two-pass search, microseconds: total, segments, best cycles, bounds, exact plans)
            let _ = writeln!(m2log, "{n}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{audit}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", ch.len(), st.refreshed, st.built, s.built, st.cands, st.evaluated, st.t[0], st.t[1], st.t[2], st.t[3], st.t[4], st.unsure, st.truncated, done.saturating_sub(th), st.cat[0], st.cat[1], st.cat[2], st.found[0], st.found[1], st.found[2], st.first, th, st.ev[0][0], st.ev[1][0], st.ev[2][0], st.ev[0][1], st.ev[1][1], st.ev[2][1], st.unknown, nmiss, backlog, st.sim[0], st.sim[1], st.sim[2], st.bt[0], st.bt[1], st.bt[2], st.bt[3], st.tight, st.sampled, st.t_env, st.t_ub, st.convex.len(), st.viol.len(), st.incomplete as u8, st.visited, st.uleft, st.ucut as u8, st.pre, st.plev[0], st.plev[1], st.plev[2], st.plev[3], st.plev[4], st.vacuous, st.t_cand, st.cf[0], st.cf[1], st.cf[2], st.t_price, st.t_len[0], st.t_len[1], st.t_len[2], st.t_len[3], st.t_proof, st.evt[0], st.evt[1], st.evt[2], if th > 0 { t_start.saturating_sub(th) } else { 0 }, done.saturating_sub(t_start + st.t[4] / 1000), if sent > 0 { t_start.saturating_sub(sent) } else { 0 }, st.cov[0], st.cov[1], st.sendp[0], st.sendp[1], st.t_ref[0], st.t_ref[1], st.t_ref[2], st.why_cov[0], st.why_cov[1], st.why_cov[2], st.why_cov[3], st.why_cov[4], st.sendp[2], st.told, st.c3[0], st.c3[1], st.c3[2], st.late[0], st.late[1], ahead[0], ahead[1], ahead[2], ahead[3], ahead[4], ahead[5], spec.as_ref().map_or(0, |x| x.2), redo.take().map_or(0, |r| r.len() + 1), st.iced[0], st.iced[1], st.p1_us, st.p1_t[0], st.p1_t[1], st.p1_t[2], st.p1_t[3]);
            search::STEPPED.store(n, Relaxed);
        }
        // the per-minute work, in four parts on M2's thread (as one it took 120-240 ms: once a minute a block waited
        // up to that long, the queue's longest waits in run 212), each begun only just after a head, the next head a
        // block interval away; the first minute's at once (it loads the settings)
        if part == 0 && ms() / 60_000 != minute {
            (part, minute) = (if minute == 0 { 5 } else { 1 }, ms() / 60_000);
        }
        for k in if part == 5 { 1..=4 } else if part > 0 && !hush && !s.newer() && (search::every() || ms() < head_ms + 110) { part..=part } else { 1..=0 } {
            let tmin = Instant::now();
            if k == 1 {
                // M3 settings (m3.conf executor=0x.., live=1, share=.., share_plain=.., rungs=..,..); live only where it says 1 (absent: shadow)
                let c3 = conf("m3.conf");
                if let Some(v) = c3.get("share").and_then(|v| v.parse().ok()) {
                    s.share = v;
                }
                s.share_plain = c3.get("share_plain").and_then(|v| v.parse().ok()).unwrap_or(s.share);
                m3.rungs = c3.get("rungs").map_or(vec![], |v| v.split(',').filter_map(|x| x.parse().ok()).collect());
                exec::DEADLINE.store(c3.get("deadline").is_none_or(|v| v != "0"), Relaxed);
                m3.levels = c3.get("levels").is_some_and(|v| v == "1");
                m3.outbid = c3.get("levels").is_some_and(|v| v == "2");
                m3.set_sequencer(c3.get("sequencer").map(|s| s.as_str()));
                // (m3.conf hold: the pools no send goes through, by address or V4 id; looked up when the list changes)
                let hold_now = c3.get("hold").cloned().unwrap_or_default();
                if hold_now != hold_was {
                    let keys: Vec<String> = hold_now.split(',').map(|k| k.trim().to_lowercase()).filter(|k| !k.is_empty()).collect();
                    m3.hold = rep.pools.iter().enumerate().filter(|(_, q)| keys.contains(&pool_key(q))).map(|(p, _)| p as u32).collect();
                    eprintln!("M3 hold: {} keys, {} pools {:?}", keys.len(), m3.hold.len(), m3.hold);
                    hold_was = hold_now;
                }
                m3.configure(&rpc, c3.get("executor").and_then(|a| a.parse().ok()).or_else(exec::configured_executor), c3.get("live").is_some_and(|v| v == "1"), s.share);
                // M2 settings (m2.conf), read each minute: hops, budget_ms, unbounded, exotic (cycles must hold an exotic
                // pool), start_milli_eth (a start token's narrowest pool to WETH), quota_k, audit_min, min_net_ueth, near_pct,
                // gas_floor, step_min_ms, warm, fast, fast_budget_ms, rehearse, round_base, ahead, threads, send_solved, seen_floor,
                // v1_prune, strict, fork_lines, off_marked, dust_milli_eth, sweep_wei, cap_only
                {
                    let layouts = Arc::new(receipt_layouts(&rep, &s));
                    let c = conf("m2.conf");
                    record::catalog(c.get("record").and_then(|v|v.parse().ok()).unwrap_or(0),rep.block,&layouts,&s);
                    *RECEIPT_LAYOUTS.write().unwrap() = layouts;
                    RCPT.store(c.get("rcpt").is_some_and(|v| v == "1"), Relaxed);
                    let inclusive = inclusive_m2_routes(&c);
                    let policy_changed = s.inclusive_routes != inclusive;
                    s.inclusive_routes = inclusive;
                    // Search every admitted route in the established 2/3-hop proof scope. Keep the send
                    // rule strict and charge actual execution costs. The graph owns the pool liquidity gate.
                    let fifo = search::proof_fifo();
                    let num = |k: &str| {
                        if fifo {
                            match k {
                                "continue_covered" => return Some(1.0),
                                "flop" | "line_off" | "seen_floor" | "near_pct" | "send_solved" => return Some(0.0),
                                _ => {}
                            }
                        }
                        match (inclusive, k) {
                            (true, "every" | "cap_only" | "unbounded" | "continue_covered") => Some(1.0),
                            (true, "dust_milli_eth") => Some(100.0),
                            (true, "exotic" | "strict" | "flop" | "off_marked"
                                | "gas_floor" | "start_milli_eth" | "seen_floor" | "near_pct" | "send_solved") => Some(0.0),
                            (false, "cap_only" | "dust_milli_eth") => Some(c.get(k).and_then(|v| v.parse().ok()).unwrap_or(0.0)),
                            (false, "start_milli_eth") => Some(c.get(k).and_then(|v| v.parse().ok()).unwrap_or(1000.0)),
                            _ => c.get(k).and_then(|v| v.parse::<f64>().ok()),
                        }
                    };
                    let on = |k: &str, cur: bool| num(k).map_or(cur, |v| v != 0.0);
                    audit_min = num("audit_min").map_or(audit_min, |v| v as u64);
                    ledgers = num("ledgers").map_or(ledgers, |v| (v as usize).clamp(1, 3)).min(papers.len());
                    let old_floor = s.thresh;
                    read_m2_profit_floor(&mut s, &c, search::proof_fifo());
                    if part == 5 || old_floor != s.thresh {
                        match s.fifo_profit_floor_wei {
                            Some(wei) => { let _ = writeln!(sum, "{} settings minimum net profit {wei} wei", ms()); }
                            None => { let _ = writeln!(sum, "{} settings minimum net profit {} wei", ms(), s.thresh); }
                        }
                    }
                    s.near = num("near_pct").map_or(s.near, |v| v / 100.0);
                    s.seen_share = num("seen_floor").unwrap_or(0.0).clamp(0.0, 1.0);
                    s.gasfloor = num("gas_floor").unwrap_or(s.gasfloor);
                    step_min = num("step_min_ms").map_or(20, |v| v as u64).clamp(20, 200);
                    WARM_MAX.store(num("warm_max").map_or(0, |v| v as u64), Relaxed);
                    if on("warm", true) != WARM.swap(on("warm", true), Relaxed) {
                        let _ = writeln!(sum, "{} settings warm {}", ms(), on("warm", true) as u8);
                    }
                    if on("fast", false) != FAST.swap(on("fast", false), Relaxed) {
                        let _ = writeln!(sum, "{} settings fast {}", ms(), on("fast", false) as u8);
                    }
                    fast_budget = num("fast_budget_ms").map_or(fast_budget, |v| v as u64);
                    REHEARSE.store(on("rehearse", false), Relaxed);
                    kmax = std::mem::take(&mut kseen).max(2);
                    ROUND_BASE.store(num("round_base").map_or(1, |v| v as u64), Relaxed);
                    search::EVERY.store(on("every", false), Relaxed);
                    merge = num("merge").map_or(0, |v| v as u64);
                    search::EARLY.store(num("early").map_or(0, |v| v as u8), Relaxed);
                    search::CLOSED.store(num("closed").map_or(0, |v| v as u8), Relaxed);
                    search::QPROBE.store(on("qprobe", false), Relaxed);
                    search::P1_FORMS.store(on("p1_forms", false), Relaxed);
                    search::P1_METRIC.store(on("p1_metric", false), Relaxed);
                    search::P1_WALK.store(num("p1_walk").map_or(64, |v| v as usize), Relaxed);
                    *search::P1_LANE.write().unwrap() = c.get("p1_lane").map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
                    *search::P1_NOSEG.write().unwrap() = c.get("p1_noseg").map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
                    ports::metric_minute(num("metric_closed").map(|v| v as f64));
                    prof::ON.store(on("prof", false), Relaxed);
                    search::PAR_CACHE.store(num("par_cache").map_or(0, |v| v as u8), Relaxed);
                    search::BU_GEN.store(num("bu_gen").map_or(0, |v| v as u8), Relaxed);
                    search::READS.store(num("reads").map_or(16, |v| v as u32), Relaxed);
                    search::GUARDS.store(on("guards", true), Relaxed);
                    search::MODEL_FIRST.store(num("model_first").map_or(0, |v| v as u8), Relaxed);
                    search::FLOP.store(on("flop", false), Relaxed);
                    search::LINE_OFF.store(num("line_off").map_or(0, |v| v as u64), Relaxed);
                    if on("ahead", false) != search::AHEAD.swap(on("ahead", false), Relaxed) {
                        let _ = writeln!(sum, "{} settings ahead {}", ms(), on("ahead", false) as u8);
                    }
                    // (threads of a step's refresh and evaluation; idle work takes two fewer)
                    let th = num("threads").map_or(s.eval, |v| (v as usize).clamp(1, 16));
                    if th != s.eval {
                        s.eval = th;
                        let _ = writeln!(sum, "{} settings threads {th}", ms());
                    }
                    (s.solved, s.nocert) = num("send_solved").map_or((s.solved, s.nocert), |v| (v > 0.0, v > 1.0));
                    s.continue_covered = on("continue_covered", false);
                    (s.prune, s.strict, off_marked) = (on("v1_prune", s.prune), on("strict", s.strict), on("off_marked", off_marked));
                    pass1 = on("pass1", false);
                    ports::FORK_LINES.store(on("fork_lines", ports::FORK_LINES.load(Relaxed)), Relaxed);
                    dust = num("dust_milli_eth").map_or(dust, |v| v * 1e15);
                    s.sweep = num("sweep_wei").unwrap_or(s.sweep);
                    let was = s.unrated;
                    s.unrated = on("cap_only", s.unrated);
                    // cap-only pools searched again: every pool left unbounded meanwhile is bounded again
                    if s.unrated && !was {
                        changed.extend(s.pools().into_iter().filter(|&p| s.unratable(&rep, p)));
                    }
                    let n = |k: &str, cur: usize| num(k).map_or(cur, |v| v as usize);
                    let want = (n("hops", tuned.0), num("budget_ms").map_or(budget, |b| b as u64), n("unbounded", tuned.2), n("exotic", tuned.3), n("start_milli_eth", tuned.4), n("quota_k", tuned.5));
                    if want != tuned {
                        let h = s.tune(want.0, want.2 != 0, want.3 != 0, want.4 as f64 / 1e3, want.5 as u64 * 1000);
                        (budget, tuned) = (want.1, want);
                        let _ = writeln!(sum, "{} settings hops {h} budget_ms {budget} unbounded {} exotic {} start_milli_eth {} quota_k {}", ms(), want.2, want.3, want.4, want.5);
                    }
                    if policy_changed {
                        s.reprice(&rep, false);
                    }
                }
                let _ = writeln!(sum, "{} block {} steps {n_steps} edges {} built {} queue {} step ms p50/p90/p99 {}/{}/{} head->m2 ms p50/p90/p99 {}/{}/{} cands {n_cands} above-bound {n_tight} evaluated {n_eval} bound-violations {n_viol} incomplete-steps {n_incomplete} nonclock-anchors-complete {}/{} nonclock-incomplete-steps {} truncated-steps {n_trunc} profitable {n_opps} found-not-executable {n_unexec} unknown {n_unknown} fetched {n_fetched} fetch ms p50/p90 {}/{} port-panics {} slots {} missed-by-family [{}] shared-or-unratable-skipped {n_shared} watched-only {n_watched} uncertified-edges cap-only/open {} {}", ms(), rep.block, s.edges.len(), s.built, if s.warmed { 0 } else { bq }, pct(&mut lat, 0.5), pct(&mut lat, 0.9), pct(&mut lat, 0.99), pct(&mut lat_head, 0.5), pct(&mut lat_head, 0.9), pct(&mut lat_head, 0.99), n_tx[1], n_tx[0], n_tx[2], pct(&mut lat_fetch, 0.5), pct(&mut lat_fetch, 0.9), ports::PANICS.load(std::sync::atomic::Ordering::Relaxed), rep.slots.len(), stale_fam.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" "), s.open(&rep), s.census());
                let _ = writeln!(sum, "{} every {}: M2 at block {} behind the head {} blocks, budget_ms {budget}, blocks left without a step of their own (run) {n_skip}, merge {merge}: steps on more than one block (run) {merged}", ms(), search::every() as u8, rep.block, search::HEAD.load(Relaxed).saturating_sub(rep.block));
                let _ = writeln!(sum, "{} early {}: 2-hop plans sent at the 2-hop length's end {}, moved pools complete at 2 hops {} | 3 hops in batches {}, pools cut {}, plans sent at a cut {}, pending pools searched {}, dropped {}, plans sent from them {}", ms(), search::EARLY.load(Relaxed), n_early[0], n_early[1], n_early[2], n_early[3], n_early[4], n_early[5], n_early[6], n_early[7]);
                n_early = [0; 8];
                if !p1_us.is_empty() {
                    let _ = writeln!(sum, "{} closed {}: steps {} pass-1 ms p50/p90/max {:.2}/{:.2}/{:.2} | segments made {}, class-A pools {}, moved {}, cycles {}, screened out {}, optimised {}, pools over the floor {}, plans priced {}, over the floor {}, sent {}, differing beyond the bound {} of {} compared, {} with an exact quote refused, pools walked whole {} | search plans on class-A cycles of moved pools {}, beating pass 1 {} | ms in segments/best/bounds/exact {:.1}/{:.1}/{:.1}/{:.1}, slowest pool's best {:.2} ms, slowest pool's segments {:.2} ms, qprobe {:.1} ms", ms(), search::CLOSED.load(Relaxed), p1_us.len(), pct(&mut p1_us, 0.5) as f64 / 1e3, pct(&mut p1_us, 0.9) as f64 / 1e3, pct(&mut p1_us, 1.0) as f64 / 1e3, n_p1[0], n_p1[10], n_p1[1], n_p1[2], n_p1[3], n_p1[4], n_p1[5], n_p1[6], n_p1[7], n_p1[8], n_p1[9], n_p1[13], n_p1[14], n_p1[15], n_p1[11], n_p1[12], n_p1t[0] as f64 / 1e3, n_p1t[1] as f64 / 1e3, n_p1t[2] as f64 / 1e3, n_p1t[3] as f64 / 1e3, n_p1t[4] as f64 / 1e3, n_p1t[5] as f64 / 1e3, n_p1t[6] as f64 / 1e3);
                    let steps = p1_us.len().max(1);
                    let mut fam: Vec<(String, Vec<u64>)> = std::mem::take(&mut p1_fam).into_iter().collect();
                    fam.sort_by_key(|x| std::cmp::Reverse(x.1.iter().sum::<u64>()));
                    // (a family's ms in a step, p50/p90 over the minute's pass-1 steps: steps without its cycles count 0)
                    let row = |(f, v): &mut (String, Vec<u64>)| { v.resize(steps, 0); format!("{f} {:.2}/{:.2}", pct(v, 0.5) as f64 / 1e3, pct(v, 0.9) as f64 / 1e3) };
                    let _ = writeln!(sum, "{} p1_lane: cycles {} screened {} solved {} solver rounds {} | family ms per step p50/p90 | {}", ms(), n_p1q[0], n_p1q[1], n_p1q[2], n_p1q[3], fam.iter_mut().map(&row).collect::<Vec<_>>().join(" | "));
                    let mut seg: Vec<(String, Vec<u64>)> = std::mem::take(&mut p1_seg).into_iter().collect();
                    seg.sort_by_key(|x| std::cmp::Reverse(x.1.iter().sum::<u64>()));
                    let _ = writeln!(sum, "{} p1_seg: family segments ms per step p50/p90 | {}", ms(), seg.iter_mut().map(&row).collect::<Vec<_>>().join(" | "));
                    (n_p1, p1_us, n_p1t, n_p1q) = ([0; 16], vec![], [0; 7], [0; 4]);
                    // (qprobe: by family, edges probed, exact quote us p50/p99, cycles they close with class-A hops, edges
                    // with a proven rate bound)
                    let mut q: Vec<(String, Vec<(u64, u64, bool)>)> = std::mem::take(&mut s.p1_q).into_iter().collect();
                    q.sort_by_key(|x| std::cmp::Reverse(x.1.iter().map(|y| y.1).sum::<u64>()));
                    if !q.is_empty() {
                        let row = |(f, v): &mut (String, Vec<(u64, u64, bool)>)| {
                            let n: u64 = v.iter().map(|x| x.1).sum();
                            let mut ns: Vec<u64> = v.iter().map(|x| x.0).collect();
                            format!("{f} {} {:.1}/{:.1} {n} pv {}", v.len(), pct(&mut ns, 0.5) as f64 / 1e3, pct(&mut ns, 0.99) as f64 / 1e3, v.iter().filter(|x| x.2).count())
                        };
                        let _ = writeln!(sum, "{} qprobe: family edges us-p50/p99 cycles proven-rate-edges | {}", ms(), q.iter_mut().map(row).collect::<Vec<_>>().join(" | "));
                    }
                }
                let _ = writeln!(sum, "{} par_cache {}: held-bound checks on the workers {}, differing from the coordinator's {}", ms(), search::PAR_CACHE.load(Relaxed), search::PAR_CACHE_N[0].swap(0, Relaxed), search::PAR_CACHE_N[1].swap(0, Relaxed));
                let lean = s.code.values().filter(|c| c.0 == revm::primitives::KECCAK_EMPTY || c.1.original_bytes().starts_with(&[0xef, 0x01, 0x00])).count();
                let _ = writeln!(sum, "{} {}", ms(), m1_code::minute(lean));
                let b: Vec<u64> = search::BU_GEN_N.iter().map(|a| a.swap(0, Relaxed)).collect();
                let _ = writeln!(sum, "{} bu_gen {}: cache stages {} held-bound checks {} ms {:.1} | read-word checks {} differing {} | words compared {} by generation {} | ms {:.1} by generation {:.1} | full_rd words {} ms {:.1}", ms(), search::BU_GEN.load(Relaxed), b[9], b[7], b[8] as f64 / 1e6, b[0], b[1], b[2], b[3], b[4] as f64 / 1e6, b[5] as f64 / 1e6, b[6], b[10] as f64 / 1e6);
                stale_fam.clear();
                for paper in papers.iter_mut().take(ledgers) {
                    let _ = writeln!(sum, "{} {}", ms(), paper.report());
                }
                let _ = writeln!(sum, "{} paper ledgers {ledgers}: their looks per block ms p50/p90/p99/max {}/{}/{}/{}", ms(), pct(&mut lat_book, 0.5), pct(&mut lat_book, 0.9), pct(&mut lat_book, 0.99), lat_book.iter().max().copied().unwrap_or(0));
                lat_book.clear();
                let _ = writeln!(sum, "{} background finds over the threshold: received {} priced again {} still profitable {} sent {} waiting {}", ms(), bgn[0], bgn[1], bgn[2], bgn[3], bgq.len());
                bgn = [0; 4];
                let _=writeln!(sum,"{} receipt shadow both current bounds V3/V4 {:?}",ms(),std::mem::take(&mut shadow_count));
                if RCPT.load(Relaxed) || rb[0]>0 {
                    let _=writeln!(sum,"{} receipt bounds: blocks {} made {} validated {} rejected {}",ms(),rb[0],rb[1],rb[2],rb[3]); rb=[0;4];
                }
                receipt_counts(&mut sum, &mut receipt_last);
                let _ = writeln!(sum, "{} foretellings: blocks on the feed {}, not transactions only {}, a trace failed {}, handed over {} | at M2: taken {}, after their block {}, M2 not idle {}", ms(), FORE[0].swap(0, Relaxed), FORE[1].swap(0, Relaxed), FORE[2].swap(0, Relaxed), FORE[3].swap(0, Relaxed), n_told[0], n_told[1], n_told[2]);
                n_told = [0; 3];
                let mut top: Vec<(u32, u32)> = redone.drain().collect();
                top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                let _ = writeln!(sum, "{} blocks stepped on by rounds {}, header not as foretold {} | pools bounded again at their block {} | {}", ms(), n_spec[0], n_spec[1], top.len(), top.iter().take(8).map(|(p, c)| format!("{:?} {} {c}", rep.pools[*p as usize].fam, rep.pools[*p as usize].addr)).collect::<Vec<_>>().join(", "));
                n_spec = [0; 2];
                let _ = writeln!(sum, "{} fast feed rounds: over {}, block not whole {}, node not at the block before {}, a trace failed {}, handed over {} | most rounds in a block {kmax}", ms(), ROUNDS[0].swap(0, Relaxed), ROUNDS[1].swap(0, Relaxed), ROUNDS[2].swap(0, Relaxed), ROUNDS[3].swap(0, Relaxed), ROUNDS[4].swap(0, Relaxed));
                // a cycle sent whose pool moved since may be sent again: dropped; past 4,096 the older half goes too
                sent_at.retain(|k, at| !k.iter().any(|x| moved.get(&x.0).is_some_and(|&n| n > *at)));
                if sent_at.len() > 4096 {
                    let mut v: Vec<u64> = sent_at.values().copied().collect();
                    let mid = *v.select_nth_unstable(2048).1;
                    sent_at.retain(|_, at| *at > mid);
                }
                // edges that could pay a share of a 4-hop cycle's gas floor: what the search must walk through
                // (passes over every edge for the log only: every 10 minutes)
                if minute % 10 == 0 {
                    let _ = writeln!(sum, "{} hot-edges {} search levels {levels:?}", ms(), s.hot(&rep, 8_200.0 * hot_fee as f64));
                }
                (n_cands, n_opps, n_steps, n_unknown, n_fetched, n_eval, n_trunc, n_tight, n_viol, n_incomplete, n_unexec, n_shared, n_watched) = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
                n_tx = [0; 3];
                lat.clear();
                lat_head.clear();
                lat_fetch.clear();
                levels.clear();
            } else if k == 2 {
                // the hot path's pool set (owner's plan, item 7): marked pools and dust off; a pool coming back is bounded again
                s.reprove(&rep);
                if minute % 10 == 0 && let Some(f) = min_base_fee(&rpc) {
                    s.min_fee = f;
                }
                if ms() >= recheck_at {
                    recheck_at = u64::MAX;
                    rc = (ms(), 0, 0);
                    let _ = writeln!(sum, "{} constant-product fees to check again: {} edges", ms(), s.recheck_due());
                }
                // every pool's bound status, for the next part (it and the payouts take 50 ms each)
                tables = s.status();
            } else if k == 3 {
                let (st_, cv) = (std::mem::take(&mut tables), s.capv());
                // not bounded again: revm-priced (S, when marked pools are off); a port without its curve (M) is
                // still bounded on each move (cheap, and how its curve arrives), only kept out of the search
                // (a model without a rate bound is off the hot path as a revm pool is, and as little bounded there at each
                // move: 3,500 V4 hook edges a minute, a sixth of the refresh's time, run 222; the builder's passes bound them)
                // (strict=0: a model without a proven bound stays on the hot path, its quotes are exact and its sampled bound
                // only ranks; a pool priced by simulation alone is off either way)
                // (and a pool that only routes to another pool of ours, with a fee more: every cycle through it is dominated
                // by the same cycle through that pool; bounding it again at each of that pool's moves was half the
                // refresh's time, bench m2l: 17 aggregator hooks, 70 s of 147)
                // (and a pool priced by simulation alone whose EVM quotes ate over 30 s of the last minute: hook 0x896ef4E0's
                // 18 ms swaps took half the search's cores on 11-17 and every other pool's every-block search fell behind)
                // (any pool not priced by native math: a port that simulates a token's transfers on revm, `Port::Sim`, was the
                // second, 50 s a minute)
                for (&p, _) in slow_us.iter().filter(|x| *x.1 >= 30_000_000) {
                    if !s.info.get(&p).is_some_and(|f| f.native) {
                        hogs.insert(p, minute);
                    }
                }
                slow_us.clear();
                // (and, while the search is over 1,000 blocks behind the head, every pool not priced by native math whose
                // edges without a curve let over 2,000 candidates through in the last minute: what cannot be pruned is
                // what a burst's load is made of, and past 6,000 blocks behind whole blocks go unsearched)
                // (100 blocks = 10 s late: on 11-17 two hook pools without a curve sent 80k candidates a minute at 1-3 ms
            // each and the search sat 100-200 blocks behind for the rest of the US session without ever reaching 1,000)
                // (m2.conf line_off N: at N such candidates a minute at any lag, `search::LINE_OFF`)
                let line_off = search::LINE_OFF.load(Relaxed) as usize;
                let late = !search::ordered_fifo() && search::HEAD.load(Relaxed).saturating_sub(rep.block) > 100;
                if line_off > 0 || late {
                    for &(p, _) in gap_last.iter().filter(|x| x.1 >= if line_off > 0 { line_off } else { 2_000 }) {
                        if !s.info.get(&p).is_some_and(|f| f.native) {
                            hogs.insert(p, minute);
                        }
                    }
                }
                hogs.retain(|_, m| !s.inclusive_routes && *m + 30 > minute);
                if !hogs.is_empty() {
                    let _ = writeln!(sum, "{} slow pools (EVM-priced, simulating, or unprunable while the search is behind) off the hot path for 30 min: {}", ms(), hogs.keys().map(|&p| format!("{:?} {} {}", rep.pools[p as usize].fam, rep.pools[p as usize].addr, rep.pools[p as usize].id)).collect::<Vec<_>>().join(", "));
                }
                let noref: HashSet<u32> = st_.iter().filter(|x| !s.inclusive_routes && (off_marked && (*x.1 == b'S' || *x.1 == b'M' && s.strict) || hogs.contains_key(x.0) || pass1 && (*x.1 == b'S' || !matches!(rep.pools[*x.0 as usize].fam, Fam::V2 | Fam::V3 | Fam::V4 | Fam::PcsCl | Fam::Metric)) || ports::routes_to(&rep.pools[*x.0 as usize]).is_some_and(|a| rep.home.contains_key(&a)))).map(|x| *x.0).collect();
                // Market-price estimates in cv are diagnostics, not ETH upper bounds.
                s.dust_off.retain(|p| !noref.contains(p));
                let off: HashSet<u32> = noref.iter().chain(&s.dust_off).copied().collect();
                for &p in s.off.difference(&off) {
                    if queued.insert(p) {
                        due.push_back(p);
                    }
                    hold.insert(p);
                }
                // (pools off for their payout alone come back on a bound showing them at the dust line, within the minute)
                s.dust = dust;
                hold.retain(|p| queued.contains(p) && !off.contains(p));
                let off: HashSet<u32> = off.into_iter().chain(hold.iter().copied()).collect();
                let _ = writeln!(sum, "{} off: {} pools off the hot path (marked {}, certified below {:.3} ETH {}); partly proven {} (their unproven edges off: {})", ms(), off.len(), if off_marked { st_.values().filter(|&&c| c == b'M' || c == b'S').count() } else { 0 }, dust / 1e18, s.dust_off.len(), st_.values().filter(|&&c| c == b'P').count(), s.strict);
                s.off_bits = vec![false; rep.pools.len()];
                off.iter().for_each(|&p| s.off_bits[p as usize] = true);
                if minute % 10 == 0 {
                    let _ = writeln!(sum, "{} hot-path edges by proof: {}", ms(), s.proofs());
                }
                // pools by family, model (n native, p port, r revm) and status (B bounded, P partly, M unbounded model, S revm, Q):
                // every 10 minutes (a pass over every pool)
                if minute % 10 == 0 {
                    let mut by: HashMap<(Fam, u8, u8), usize> = HashMap::new();
                    for (&p, &c) in &st_ {
                        let f = s.info.get(&p).copied().unwrap_or_default();
                        *by.entry((rep.pools[p as usize].fam, if f.native { b'n' } else if f.port { b'p' } else { b'r' }, c)).or_default() += 1;
                    }
                    let mut by: Vec<String> = by.iter().map(|(k, v)| format!("{:?}{}{} {v}", k.0, k.1 as char, k.2 as char)).collect();
                    by.sort_unstable();
                    let _ = writeln!(sum, "{} pool status: {}", ms(), by.join(" "));
                }
                // coverage (every 30 minutes): the pools neither proven nor dust, with what each lacks (coverage.tsv), and a
                // summary by family, model and reason
                if ms() / 60_000 % 30 == 0 {
                    let mut by: std::collections::BTreeMap<String, (usize, f64)> = Default::default();
                    let mut out = String::new();
                    for (&p, &c) in st_.iter().filter(|x| matches!(x.1, b'M' | b'S' | b'P') && cv.get(x.0).is_some_and(|&v| v >= dust)) {
                        let (pl, f) = (&rep.pools[p as usize], s.info.get(&p).copied().unwrap_or_default());
                        let model = if f.native { "n" } else if f.port { "p" } else { "r" };
                        let why = s.why(&rep, p);
                        let kind = if f.port { ports::kind_of(pl) } else { "-".into() };
                        let hook = if pl.fam == Fam::V4 && pl.args.len() > 2 { format!("{:?}", Address::from_word(pl.arg(2))) } else { "-".into() };
                        let v = cv.get(&p).copied().unwrap_or(0.0) / 1e18;
                        let reason = why.split(',').next().and_then(|x| x.split(':').nth(1)).unwrap_or("-").to_string();
                        let e = by.entry(format!("{:?}{model}{} {reason}", pl.fam, c as char)).or_default();
                        (e.0, e.1) = (e.0 + 1, e.1 + v.min(1e6));
                        out.push_str(&format!("{p}\t{:?}\t{model}\t{}\t{:.3}\t{}\t{}\t{kind}\t{hook}\t{why}\n", pl.fam, c as char, v, pl.addr, pl.id));
                    }
                    let _ = fs::write(format!("{dir}/coverage.tsv"), out);
                    let mut v: Vec<_> = by.into_iter().collect();
                    v.sort_by(|a, b| b.1.0.cmp(&a.1.0));
                    let _ = writeln!(sum, "{} coverage, unproven pools above dust by family/model/status and first reason (pools, capacity ETH): {}", ms(), v.iter().map(|(k, (n, c))| format!("{k} {n} {c:.0}")).collect::<Vec<_>>().join("; "));
                }
                (s.off, s.noref) = (off, noref);
                // the search's excess per edge follows the new hot path now (else at the next idle moment)
                if !s.reprice(&rep, true) {
                    s.price_due = true;
                }
                // the competition tracker's and background loop's snapshot: every 10 minutes, from this minute's status and payouts
                let snap = minute % 10 == 0 || comp::SNAP.lock().unwrap().is_none();
                let comp_on = comp::FEED.get().is_some();
                let table = if snap && comp_on { comp::SNAP.lock().unwrap().as_ref().and_then(|x| x.table.clone()).filter(|t| t.len() == rep.pools.len() && ms() / 60_000 % 30 != 29).or_else(|| Some(Arc::new(rep.pools.iter().enumerate().map(|(k, p)| (p.addr, p.hub, p.id, format!("{:?}", p.fam), s.info.get(&(k as u32)).map_or(b'-', |f| if f.native { b'n' } else if f.port { b'p' } else { b'r' }), s.exotic(&rep, k as u32))).collect()))) } else { None };
                if snap {
                    *comp::SNAP.lock().unwrap() = Some(Arc::new(comp::Snap { price: s.tok.iter().zip(&s.price).filter(|x| *x.1 > 0.0).map(|(a, p)| (*a, *p)).collect(), status: st_.clone(), known: if comp_on { rep.pools.iter().flat_map(|p| [p.addr, p.hub]).filter(|a| !a.is_zero()).collect() } else { Default::default() }, table, capv: cv.clone() }));
                }
            } else {
                // the competition tracker's view: token prices, pool bound status, every address of the graph
                let nd: Vec<u64> = s.nd.iter().map(|x| x.swap(0, std::sync::atomic::Ordering::Relaxed)).collect();
                // the residuals by class and hops, the most first
                let mut left: Vec<(String, u64)> = std::mem::take(&mut *s.resid.lock().unwrap()).into_iter().collect();
                left.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                let of = |c: &str| left.iter().filter(|x| x.0.starts_with(c)).map(|x| x.1).sum::<u64>();
                let _ = writeln!(sum, "{} residual left: priced {} unpriced {} | by class and hops: {}", ms(), of("priced"), of("unpriced"), left.iter().take(24).map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>().join(", "));
                let sv: Vec<u64> = s.solv.iter().map(|x| x.swap(0, std::sync::atomic::Ordering::Relaxed)).collect();
                let sn: Vec<u64> = s.seen_n.iter().map(|x| x.swap(0, Relaxed)).collect();
                let _ = writeln!(sum, "{} learned cost floor (seen_floor {}): cycles with a plan priced {} | candidates left out {} evaluated all the same {} of them a plan under the floor {} netting over the threshold {}", ms(), s.seen_share, s.seen.lock().unwrap().len(), sn[0], sn[1], sn[2], sn[3]);
                let _ = writeln!(sum, "{} solver check: evaluations {} beaten {} (most gained {:.3} uETH) | send_solved {} | {}", ms(), sv[0], sv[1], sv[2] as f64 / 1e12, s.solved as u8, std::mem::take(&mut *s.solv_at.lock().unwrap()).1);
                let _ = writeln!(sum, "{} plain calls on the EVM: answered from another mirror of the same state {}, run {}", ms(), quote::SHARED_N[0].swap(0, Relaxed), quote::SHARED_N[1].swap(0, Relaxed));
                let kc = &alloy_primitives::utils::KECCAK_CACHE_STATS;
                let _ = writeln!(sum, "{} keccak table: hits {} misses {} of them evicting another key {}", ms(), kc.hits(), kc.misses(), kc.collisions());
                kc.reset();
                let mut ran: Vec<((Address, [u8; 4]), [u64; 2])> = std::mem::take(&mut *quote::RAN.lock().unwrap()).into_iter().collect();
                ran.sort_unstable_by(|a, b| b.1[1].cmp(&a.1[1]));
                let _ = writeln!(sum, "{} EVM calls run (callee selector count ms): {} callees, {} ms in all | {}", ms(), ran.len(), ran.iter().map(|x| x.1[1]).sum::<u64>() / 1000, ran.iter().take(14).map(|((a, s), v)| format!("{a} {} {} {}", alloy_primitives::hex::encode(s), v[0], v[1] / 1000)).collect::<Vec<_>>().join(", "));
                let _ = writeln!(sum, "{} flops (m2.conf flop {}): evaluations skipped for a cycle whose program failed {} | failures recorded {} | cycles waiting {} | audits (every 32nd skip priced all the same) {} of them a program that runs {}", ms(), search::FLOP.load(Relaxed) as u8, s.flops[0].swap(0, Relaxed), s.flops[1].swap(0, Relaxed), s.flop.lock().unwrap().len(), s.flops[2].swap(0, Relaxed), s.flops[3].swap(0, Relaxed));
                let a6: Vec<u64> = s.a6.iter().map(|x| x.swap(0, std::sync::atomic::Ordering::Relaxed)).collect();
                let _ = writeln!(sum, "{} A6 gas_floor {}: floors taken {} broken {} (largest shortfall {:.1}%) priced at more inputs {}", ms(), s.gasfloor, a6[0], a6[1], a6[3] as f64 / 1e4, a6[2]);
                let _ = writeln!(sum, "{} evaluated candidates: unproven or unpinned hop {} pool twice {} cut {} resolved by certificate {} resolved after residual quotes {} residual left {} incumbent or no changed pool {} no price for the start {} undecided {} hop line violated {} deferred {} | reaching the window with a hop lacking a line {} | no certificate asked {}", ms(), nd[0], nd[9], nd[1], nd[2], nd[3], nd[4], nd[5], nd[6], nd[7], nd[10], nd[11], nd[8], nd[12]);
                let mut ll: Vec<(String, u64)> = std::mem::take(&mut *s.lineless.lock().unwrap()).into_iter().collect();
                ll.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                let lv = std::mem::take(&mut *s.lviol.lock().unwrap());
                let _ = writeln!(sum, "{} residual windows by hop without a provided line: {} | hop lines violated: {}", ms(), ll.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" "), lv.join("; "));
                let _ = writeln!(sum, "{} edges bounded again without new state (clock, curvature, installs, returns): unchanged {} anchored {}", ms(), n_clk[0], n_clk[1]);
                let [pr_ck, pr_z, pr_sp, pr_cf, pr_pg, pr_au, pr_vi] = s.mpre_stat.each_ref().map(|x| x.swap(0, Relaxed));
                let pr_cut = pr_z + pr_sp + pr_cf + pr_pg;
                let pr_dis = s.mpre_bad.read().map_or(0, |b| b.len());
                let _ = writeln!(sum, "{} pretest-cut checked {pr_ck} cut {pr_cut} (zero {pr_z} spot {pr_sp} curve {pr_cf} pieces {pr_pg}) audited {pr_au} violations {pr_vi} disabled_pools {pr_dis}", ms());
                let mut rt: Vec<((Fam, u8), [u64; 7])> = rt_min.drain().collect();
                rt.sort_unstable_by(|a, b| b.1[1].cmp(&a.1[1]));
                let _ = writeln!(sum, "{} refresh edges by cause: block {} clock-no-prebound {} clock-other-context {} left-over {} (bounds time: moved {} ms, the rest {} ms) | pools deferred {} bounded while idle {} | bounds by model (edges, ms, longest ms, then ms in samples/cap/certificate/curves): {}", ms(), rf_min[0], rf_min[1], rf_min[2], rf_min[3], rf_us_min[0] / 1000, rf_us_min[1] / 1000, rf_min[4], caught, rt.iter().map(|((f, m), v)| format!("{f:?}{} {} {} {} {}/{}/{}/{}", *m as char, v[0], v[1] / 1000, v[2] / 1000, v[3] / 1000, v[4] / 1000, v[5] / 1000, v[6] / 1000)).collect::<Vec<_>>().join(", "));
                let mut rp: Vec<(u32, [u64; 4])> = rp_min.drain().collect();
                rp.sort_unstable_by(|a, b| b.1[1].cmp(&a.1[1]));
                let _ = writeln!(sum, "{} pools the refresh spent most on (edges bounded, ms, of them samples/curves): {} pools, {} ms in all | {}", ms(), rp.len(), rp.iter().map(|x| x.1[1]).sum::<u64>() / 1000, rp.iter().take(16).map(|(p, v)| {
                    // (a hub's pool by its id, with its port's kind: which model the time went to)
                    let pl = &rep.pools[*p as usize];
                    format!("{:?}{} {} [{}] {} {} {}/{}", pl.fam, if s.info.get(p).is_some_and(|f| f.native) { "n" } else if s.info.get(p).is_some_and(|f| f.port) { "p" } else { "r" }, if pl.id.is_zero() { pl.addr.to_string() } else { pl.id.to_string() }, ports::kind_of(pl).chars().take(40).collect::<String>(), v[0], v[1] / 1000, v[2] / 1000, v[3] / 1000)
                }).collect::<Vec<_>>().join(", "));
                rf_min = [0; 5];
                rf_us_min = [0; 2];
                caught = 0;
                // what kept changed pools short of 3 edges this minute (pool-steps), the most first
                let mut top: Vec<(String, usize)> = std::mem::take(&mut stall).into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                let _ = writeln!(sum, "{} pools short of 3 edges by what kept them: {}", ms(), top.iter().take(24).map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>().join(", "));
                let mut top: Vec<(u32, usize)> = std::mem::take(&mut unkp).into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                let _ = writeln!(sum, "{} unknown edges that kept them, by pool: {}", ms(), top.iter().take(8).map(|(p, v)| format!("{v} {:?} {} {}{}", rep.pools[*p as usize].fam, rep.pools[*p as usize].addr, rep.pools[*p as usize].id, match s.unk_why.get(p) { Some(b'd') => " not reached", Some(b'm') => " read failed or cut", _ => "" })).collect::<Vec<_>>().join(", "));
                let _ = writeln!(sum, "{} tokens priced under their tree path (one step in 32 looked at): steps with a rate that rose {} (most tokens {}), with an edge not priced both ways {} (most {})", ms(), under_min[0], under_min[2], under_min[1], under_min[3]);
                under_min = [0; 4];
                n_clk = [0; 2];
                let ps = std::mem::take(&mut s.pre_stat);
                let _ = writeln!(sum, "{} prebound calls {} bounded {} stored {} missed {} | clock branches: second {} l1 {} | installs matched {} other-context {} none {}", ms(), ps[0], ps[1], ps[2], ps[3], ps[4], ps[5], ps[6], ps[7], ps[8]);
                if ms() / 60_000 % 30 == 0 && !s.tokbad.is_empty() {
                    let before = s.tokbad.len();
                    let h = if ready_run.is_some() {
                        idle.map(|(h, _)| h).filter(|h| h.n == rep.block)
                            .or_else(|| header(&rpc, rep.block)).expect("replay retest header")
                    } else {
                        Hdr { n: rep.block, ts: ms() / 1000, ..Hdr::default() }
                    };
                    let back = s.retest_tokens(&rep, &rpc, h);
                    let _ = writeln!(sum, "{} refused transfers (token, payer): {before}, now {}, pools usable again {}", ms(), s.tokbad.len(), back.len());
                    changed.extend(back);
                }
                let mut gv: Vec<((Fam, u8), usize)> = gaps.drain().collect();
                gv.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                let _ = writeln!(sum, "{} v1-gaps uncut {uncut} under the summed excess {xcut} under the pieces {pcut} all-curved {} cut {} line edges {}", ms(), curved[0], curved[1], gv.iter().take(14).map(|((f, m), n)| format!("{f:?}{} {n}", *m as char)).collect::<Vec<_>>().join(" "));
                let mut gp: Vec<(u32, usize)> = gapp.drain().collect();
                gp.sort_by_key(|x| std::cmp::Reverse(x.1));
                let _ = writeln!(sum, "{} line-edge pools (uncut candidates through an edge of theirs without a curve): {}", ms(), gp.iter().take(16).map(|&(p, n)| {
                    let pl = &rep.pools[p as usize];
                    // (with what its curve needs: the largest liquidity held, asked when, its port only keeping shares)
                    let nc = s.nocurve.lock().unwrap().get(&p).copied().unwrap_or_default();
                    format!("{:?} {} {} [{}] {n} lmax {} asked {} shares {} bounds not-live/no-lmax/no-curve/curved {}/{}/{}/{} port {}", pl.fam, pl.addr, if pl.id.is_zero() { String::new() } else { pl.id.to_string()[..18].to_string() }, ports::kind_of(pl),
                        s.lmax.get(&p).map_or("none".into(), |l| format!("{:.3e}{}", l.all, if s.loose.contains(&p) { " loose" } else { "" })), asked_l.get(&p).map_or("never".into(), |&b| format!("{} blocks ago", rep.block.saturating_sub(b))), ports::cl_shares(pl), nc[0], nc[1], nc[2], nc[3], s.info.get(&p).is_some_and(|f| f.port))
                }).collect::<Vec<_>>().join(", "));
                s.nocurve.lock().unwrap().clear();
                gap_last = gp;
                let _ = writeln!(sum, "{} largest liquidity: pools asked {} answered {} answered none {} | held {}", ms(), lm_n[0], lm_n[1], lm_n[2], s.lmax.len());
                let _ = writeln!(sum, "{} candidate stage: pieces' bounds {} in {} ms of steps' wall, the cuts after them {} ms", ms(), search::CAND_T[0].swap(0, Relaxed), search::CAND_T[1].swap(0, Relaxed) / 1000, search::CAND_T[2].swap(0, Relaxed) / 1000);
                let mut ep: Vec<(u32, [u64; 2])> = std::mem::take(&mut *s.evpool.lock().unwrap()).into_iter().collect();
                ep.sort_unstable_by(|a, b| b.1[1].cmp(&a.1[1]));
                let [reuse, ran] = s.solver_samples.each_ref().map(|v| v.swap(0, Relaxed));
                let _ = writeln!(sum, "{} solver EVM hop samples reused {reuse} ran {ran}", ms());
                let [ps_n, ps_us, ps_none] = quote::PORT_SIM.each_ref().map(|v| v.swap(0, Relaxed));
                let _ = writeln!(sum, "{} port quotes simulated (their model gave no answer): {ps_n} in {} ms, without an output {ps_none}; asked outside a bound, in its samples, cap, certificate, curves, tangent size, end: {}", ms(), ps_us / 1000, quote::PORT_SIM_AT.each_ref().map(|v| v.swap(0, Relaxed).to_string()).join(" "));
                let [tg_n, tg_skip, tg_full, tg_diff] = search::TANGENT.each_ref().map(|v| v.swap(0, Relaxed));
                let _ = writeln!(sum, "{} tangent sizes (m2.conf model_first {}): searches {tg_n}, sizes the model passed over without a simulation {tg_skip}, full quotes {tg_full}, old and new differ {tg_diff}", ms(), search::MODEL_FIRST.load(Relaxed));
                let _ = writeln!(sum, "{} evaluation time by pool (evaluations, ms, share of each candidate's time): {} pools, {} ms | {}", ms(), ep.len(), ep.iter().map(|x| x.1[1]).sum::<u64>() / 1000, ep.iter().take(12).map(|(p, v)| {
                    let pl = &rep.pools[*p as usize];
                    format!("{:?} {} {} [{}] {} {}", pl.fam, pl.addr, if pl.id.is_zero() { String::new() } else { pl.id.to_string()[..18].to_string() }, ports::kind_of(pl), v[0], v[1] / 1000)
                }).collect::<Vec<_>>().join(", "));
                lm_n = [0; 3];
                uncut = 0;
                (xcut, pcut) = (0, 0);
                let mut ef: Vec<(String, [u64; 4])> = std::mem::take(&mut *s.evfam.lock().unwrap()).into_iter().collect();
                ef.sort_unstable_by(|a, b| b.1[1].cmp(&a.1[1]));
                // (and those through a pool priced by simulation: its every quote a revm run)
                let sim: Vec<&(String, [u64; 4])> = ef.iter().filter(|(k, _)| k.split('>').any(|h| h.trim_end_matches('*').ends_with('r'))).collect();
                let _ = writeln!(sum, "{} evaluations of up to 3 edges by family (count, ms, without a gain, priced): total {} in {} ms, through a simulated pool {} in {} ms | {}", ms(), ef.iter().map(|x| x.1[0]).sum::<u64>(), ef.iter().map(|x| x.1[1]).sum::<u64>() / 1000, sim.iter().map(|x| x.1[0]).sum::<u64>(), sim.iter().map(|x| x.1[1]).sum::<u64>() / 1000, ef.iter().take(24).map(|(k, v)| format!("{k} {} {} {} {}", v[0], v[1] / 1000, v[2], v[3])).collect::<Vec<_>>().join(", "));
                curved = [0; 2];
                let mut hm: Vec<(u64, Address)> = hook_moved.drain().map(|(a, n)| (n, a)).collect();
                hm.sort_unstable_by(|a, b| b.cmp(a));
                let _ = writeln!(sum, "{} unported-hook-activity {} hooks: {}", ms(), hm.len(), hm.iter().take(20).map(|(n, a)| format!("{a} {n}")).collect::<Vec<_>>().join(", "));
                let mut hp: Vec<(u64, u32)> = heavy_pools.drain().map(|(p, n)| (n, p)).collect();
                hp.sort_unstable_by(|a, b| b.cmp(a));
                let total: u64 = hp.iter().map(|x| x.0).sum();
                let _ = writeln!(sum, "{} heavy-anchors total {total} steps: {}", ms(), hp.iter().take(12).map(|&(n, p)| format!("{:?}{} {} {}", rep.pools[p as usize].fam, if s.info.get(&p).is_some_and(|f| f.native) { "n" } else if s.info.get(&p).is_some_and(|f| f.port) { "p" } else { "" }, rep.pools[p as usize].addr, n)).collect::<Vec<_>>().join("; "));
                // the slots missed most this minute (missed.tsv): one asked again and again is fetched but not kept, or keyed
                // by something that changes (an oracle index, the clock)
                let mut top: Vec<((Address, B256), u64)> = missed_n.drain().collect();
                top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                for ((a, k), n) in top.into_iter().take(30) {
                    let fam = rep.home.get(&a).and_then(|&p| rep.pools.get(p as usize)).map_or("-".into(), |p| format!("{:?}", p.fam));
                    let _ = writeln!(missedf, "{}\t{n}\t{a}\t{k}\t{fam}\t{}", rep.block, rep.slots.contains_key(&(a, k)));
                }
            }
            let _ = writeln!(sum, "{} per-minute work part {k} {} ms", ms(), tmin.elapsed().as_millis());
            part = (k + 1) % 5;
        }
    }
}
type Done = (u64, u32, u64, u8, Result<Vec<Slot>, String>, u64, Vec<Address>, Vec<Span>, Option<[f32; 4]>);

/// <name> as key=value lines. A key absent (or the file unreadable) keeps its current setting.
fn conf(name: &str) -> HashMap<String, String> {
    fs::read_to_string(work_dir().join(name)).unwrap_or_default().lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

fn fifo_profit_floor_wei(ueth: &str) -> Option<u64> {
    let ueth = ueth.strip_prefix('+').unwrap_or(ueth);
    let (units, fraction) = ueth.split_once('.').unwrap_or((ueth, ""));
    if ueth.is_empty() || (units.is_empty() && fraction.is_empty())
        || !units.bytes().chain(fraction.bytes()).all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let units = if units.is_empty() { 0 } else { units.parse::<u64>().ok()? };
    let (usable, tail) = fraction.split_at(fraction.len().min(12));
    let fraction = if usable.is_empty() { 0 } else { usable.parse::<u64>().ok()? };
    units.checked_mul(1_000_000_000_000)?
        .checked_add(fraction * 10u64.pow(12 - usable.len() as u32))?
        .checked_add(u64::from(tail.bytes().any(|b| b != b'0')))
}

fn inclusive_m2_routes(config: &HashMap<String, String>) -> bool {
    config.get("inclusive_routes").is_some_and(|value| value == "1")
}

fn read_m2_profit_floor(search: &mut Search, config: &HashMap<String, String>, fifo: bool) {
    let configured = config.get("min_net_ueth");
    if fifo {
        const DEFAULT_FLOOR_WEI: u64 = 488_000_000_000_000;
        let floor = configured.and_then(|s| fifo_profit_floor_wei(s)).unwrap_or(DEFAULT_FLOOR_WEI);
        search.fifo_profit_floor_wei = Some(floor);
        // Search stages use strict comparisons. Keep a point exactly at the
        // floor in the domain and check the integer amount at authorization.
        search.thresh = if floor == 0 { 0.0 } else { search::fdn(U256::from(floor)).next_down() };
    } else if let Some(ueth) = configured.and_then(|s| s.parse::<f64>().ok()) {
        search.thresh = ueth * 1e12;
    }
}

#[test]
fn fifo_reads_the_configured_profit_floor_without_float_rounding() {
    let mut search = Search::default();
    let mut config = HashMap::new();
    read_m2_profit_floor(&mut search, &config, true);
    assert_eq!(search.fifo_profit_floor_wei, Some(488_000_000_000_000));
    config.insert("min_net_ueth".to_owned(), "488.0000000000001".to_owned());
    read_m2_profit_floor(&mut search, &config, true);
    assert_eq!(search.fifo_profit_floor_wei, Some(488_000_000_000_001));
    assert_eq!(search.thresh, 488_000_000_000_001f64.next_down());
    assert_eq!(fifo_profit_floor_wei("-1"), None);
    assert_eq!(fifo_profit_floor_wei("18446744"), Some(18_446_744_000_000_000_000));
    assert_eq!(fifo_profit_floor_wei("18446744.999999999999"), None);
}

/// SIGTERM (systemctl stop/restart) and a thread's panic: M1 saves as on the stop file.
static TERM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static GO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf warm (1 unless set): a block's transactions are run at the node as calls the moment the feed brings them.
static WARM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf warm_max: a block of more transactions than this is not foretold (0: any); each is a trace on our node, and an
/// open's blocks hold up to ~150
static WARM_MAX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// m2.conf fast (0 unless set): M2 steps on each round of the block being built as the Fast Feed brings it, and its
/// plans go out before the node has the block (`fast_feed`).
static RCPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static RCPT_COUNTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
fn receipt_counts(log: &mut impl Write, last: &mut [u64; 3]) {
    let now = RCPT_COUNTS.each_ref().map(|c| c.load(Relaxed));
    if RCPT.load(Relaxed) || now != *last {
        let _ = writeln!(log, "{} receipt rounds: blocks stepped early {} pools redone {} derived words contradicted {}", ms(), now[0]-last[0], now[1]-last[1], now[2]-last[2]);
    }
    *last = now;
}
static FAST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The Fast Feed's rounds by what became of them (m2.log each minute): over, of a block not seen whole (joined late, a
/// frame lost, a transaction that is no signed one or outside the rounds), the node not yet at the block before, a
/// trace failed, handed to M2.
static ROUNDS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
/// m2.conf round_base (1 unless set): the Fast Feed's id of a block's first round (a lower id is a transaction outside
/// the rounds).
static ROUND_BASE: AtomicU64 = AtomicU64::new(1);
/// m2.conf rehearse (0 unless set): the free feed's whole blocks are handed to M2 as a block's last round, so `fast`
/// can be rehearsed without the Fast Feed (the step then runs when the foretelling is ready, before the node's block).
static REHEARSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The feed's blocks by what became of their foretelling (m2.log each minute): seen, not transactions only, a trace or
/// read failed, handed to M2.
static FORE: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static PANIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
extern "C" fn on_term(_: libc::c_int) {
    TERM.store(true, Relaxed);
}

/// Whether search.bin was saved with graph.bin (stamped after it at the same stop).
fn snap_fresh() -> bool {
    let t = |n: &str| fs::metadata(state(n)).and_then(|m| m.modified()).ok();
    matches!((t("search.bin"), t("graph.bin")), (Some(a), Some(b)) if a >= b)
}

/// A file of the state saved between runs (state/).
fn state(name: &str) -> String {
    let dir = work_dir().join("state");
    let _ = fs::create_dir_all(&dir);
    dir.join(name).to_string_lossy().into_owned()
}

/// M2 and the builder, each on a replica of the graph; the senders of their event streams.
/// M2 and the builder, each on a replica of the graph; the senders of their event streams, and the slots the builder
/// fetches (for M1's graph).
fn start_m2(g: &Graph, dir: &str, resumed: bool) -> (Vec<mpsc::Sender<Ev>>, mpsc::Receiver<Fetched>) {
    let ((t1, r1), (t2, r2), (qt, qr), (mt, mr), (ft, fr)) = (mpsc::channel::<Ev>(), mpsc::channel::<Ev>(), mpsc::channel::<Req>(), mpsc::channel::<(u64, u64, Msg)>(), mpsc::channel::<Fetched>());
    let r1 = if let Some(run) = replay_five::RUN.get() {
        let (tx, gated) = mpsc::channel();
        thread::Builder::new().name("replay-five".into()).spawn(move || run.forward(r1, tx)).unwrap();
        gated
    } else { r1 };
    if GO.load(Relaxed) && let Some(run) = replay_five::RUN.get() {
        // A cold replay can start M2 after M1 has already loaded the parent.
        t2.send(Ev::ReplayParentLoaded(run.parent)).unwrap();
    }
    let (rep, d, f2) = (g.clone(), dir.to_string(), ft.clone());
    let _ = thread::Builder::new().name("builder".into()).spawn(move || builder(rep, r2, qr, mt, d, resumed, ft));
    let (rep, d) = (g.clone(), dir.to_string());
    let _ = thread::Builder::new().name("m2".into()).spawn(move || m2(rep, r1, qt, mr, d, resumed, f2));
    (vec![t1, t2], fr)
}

/// Independent lanes keep large runs of identical pool classes from serializing
/// all increments through one counter. The last bucket includes every class >= 5.
fn class_counts(classes: &[u8]) -> [usize; 6] {
    let mut lanes = [[0usize; 6]; 8];
    let mut chunks = classes.chunks_exact(8);
    for group in &mut chunks {
        for i in 0..8 {
            lanes[i][group[i].min(5) as usize] += 1;
        }
    }
    let mut counts = [0; 6];
    for lane in lanes {
        for (count, n) in counts.iter_mut().zip(lane) {
            *count += n;
        }
    }
    for &class in chunks.remainder() {
        counts[class.min(5) as usize] += 1;
    }
    counts
}

#[cfg(test)]
#[test]
fn class_counts_includes_every_tail_and_overflow_class() {
    let classes: Vec<u8> = (0..=255).rev().collect();
    for len in 0..=classes.len() {
        let mut expected = [0usize; 6];
        for &class in &classes[..len] {
            expected[class.min(5) as usize] += 1;
        }
        assert_eq!(class_counts(&classes[..len]), expected);
    }
}

fn ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn xs(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn pct(v: &mut [u64], q: f64) -> u64 {
    v.sort_unstable();
    v.get(((v.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(0)
}

fn text(m: Message) -> Option<Value> {
    match m {
        Message::Text(s) => serde_json::from_str(&s).ok(),
        Message::Binary(b) => serde_json::from_slice(&b).ok(),
        _ => None,
    }
}

fn heads(tx: mpsc::Sender<(u64, u64)>, watch: Arc<m1_heads::Heads>) {
    loop {
        if let Ok((mut ws, _)) = tungstenite::connect(std::env::var("HEADS_URL").as_deref().unwrap_or(HEADS)) {
            watch.invalidate();
            let _ = ws.send(Message::Text(json!({"jsonrpc": "2.0", "id": 1, "method": "eth_subscribe", "params": ["newHeads"]}).to_string().into()));
            while let Ok(m) = ws.read() {
                let t = ms();
                if let Some(v) = text(m)
                    && let Some(n) = watch.notice(&v["params"]["result"],t) {
                    search::HEAD.fetch_max(n, Relaxed);
                    let _ = tx.send((n, t));
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// The contract that keeps block hashes (EIP-2935): each block's first write there is its parent's hash, at slot
/// (parent's number) mod 393,168 (Arbitrum's window; seen on 110 blocks).
const HISTORY: Address = alloy_primitives::address!("0000F90827F1C53a10cb7A02335B175320002935");

/// ArbOS's L1 pricing funds: every transaction pays into them what a trace of it as a call cannot tell, so their
/// foretold balance is never the block's (run 241: 1,731 of 1,774 blocks).
const L1_POOL: Address = alloy_primitives::address!("a4B00000000000000000000000000000000000F6");

/// ArbOS's base fee word (its L2 pricing space, offset 2): as a block leaves it, the base fee of the next block's header
/// (40 of 40 blocks, 2026-11-11; the parent's own fee is the next one's in 1 of 40).
fn fee_word() -> B256 {
    let mut k = alloy_primitives::keccak256([&alloy_primitives::keccak256([1u8]).0[..], &[0u8; 31]].concat());
    k.0[31] = 2;
    k
}

/// The words of the mappings `nums` (contract, the rest of the key's preimage) keyed by block n + 1's number, as they
/// are at block `at`; none on a failed read (the quotes that need one miss it, and it is fetched as any missed word).
fn numbered(rpc: &Rpc, nums: &[(Address, B256)], n: u64, at: u64) -> Vec<((Address, B256), B256)> {
    numbered_at(rpc, nums, n, json!(hexn(at)))
}

fn numbered_at(rpc: &Rpc, nums: &[(Address, B256)], n: u64, tag: Value) -> Vec<((Address, B256), B256)> {
    let ks: Vec<(Address, B256)> = nums.iter().map(|&(a, b)| (a, alloy_primitives::keccak256([B256::from(U256::from(n + 1)).0, b.0].concat()))).collect();
    let r = if ks.is_empty() { Ok(vec![]) } else { rpc.batch(ks.iter().map(|&(a, k)| ("eth_getStorageAt", json!([a, k, &tag]))).collect()) };
    let vs: Option<Vec<B256>> = r.ok().filter(|r| r.len() == ks.len()).and_then(|r| r.iter().map(|v| U256::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok().map(B256::from)).collect());
    vs.map_or(vec![], |vs| ks.into_iter().zip(vs).collect())
}

/// Receipt shadow. Use the pre-block mirror for untouched bits. In each pool the last
/// swap wins, and a liquidity event anywhere in the block disqualifies its swap words.
type ReceiptWords = HashMap<(Address, B256), (B256, usize, u32)>;

// Standard V3 slot0. A tick change writes the oracle once per timestamp, even if
// several swaps in that block cross ticks and the last returns to the initial tick.
fn v3_oracle_bits(g: &Graph, a: Address, before: B256, mut current: B256, tick: U256, ts: u64) -> Option<B256> {
    let u16_at = |w: B256, i| u16::from_be_bytes([w.0[i], w.0[i + 1]]);
    let (index, card, next) = (u16_at(current, 7), u16_at(current, 5), u16_at(current, 3));
    if card == 0 || index >= card || next < card || current.0[1] != 1 {
        return None;
    }
    if current.0[9..12] == tick.to_be_bytes::<32>()[29..] || current.0[5..9] != before.0[5..9] || next == 1 {
        return Some(current);
    }
    let observation = g.slots.get(&(a, B256::from(U256::from(8 + u32::from(index)))))?.0;
    if observation.0[0] != 1 || ts == 0 {
        return None;
    }
    if observation.0[28..] != (ts as u32).to_be_bytes() {
        let size = if index + 1 == card { next } else { card };
        current.0[7..9].copy_from_slice(&((index + 1) % size).to_be_bytes());
        current.0[5..7].copy_from_slice(&size.to_be_bytes());
    }
    Some(current)
}

type ReceiptLayouts = HashSet<(Fam, Address)>;
static RECEIPT_LAYOUTS: std::sync::LazyLock<std::sync::RwLock<Arc<ReceiptLayouts>>> =
    std::sync::LazyLock::new(Default::default);

// Only layouts established from runtime code already held by M2. A pinned V4
// manager fixes slot layout for all of its IDs, including pools with hooks.
fn receipt_layouts(g: &Graph, s: &Search) -> ReceiptLayouts {
    let unpinned: HashSet<_> = s.unpinned().into_iter().collect();
    s.info.iter().filter_map(|(&i, f)| {
        let p = &g.pools[i as usize];
        let hash = || s.code.get(&p.addr).map(|c| c.0);
        let ok = match p.fam {
            Fam::V2 => hash() == Some(alloy_primitives::b256!("5b83bdbcc56b2e630f2807bbadd2b0c21619108066b92a58de081261089e9ce5")),
            Fam::V3 => f.native && f.lay == 0 && !unpinned.contains(&i),
            Fam::V4 => hash() == Some(alloy_primitives::b256!("bd3881180b547f5fe817545743cfb4343e96b1bc6640dcd70c106b0066e95626")),
            _ => false,
        };
        ok.then_some((p.fam, p.addr))
    }).collect()
}

// On pinned native CL layouts, swaps change slot0 and active liquidity. Only a
// liquidity modification can change bitmap membership or a tick's liquidityNet;
// from_receipts drops every such pool for the entire block. A hook is excluded.
struct ReceiptProof { sent:bool, pools:HashSet<u32>, words:HashSet<(Address,B256)> }

fn receipt_models(g: &Graph, words: &ReceiptWords) -> HashSet<u32> {
    let mut pairs = HashMap::<u32,u8>::new();
    for (key,&(_,kind,p)) in words {
        if !g.slots.contains_key(key) { continue; }
        let pool = &g.pools[p as usize];
        let bit = match (pool.fam,kind) {
            (Fam::V3,1) => 1, (Fam::V3,2) => 2,
            (Fam::V4,3 | 4) if pool.args.len() >= 3 && pool.arg(2).is_zero() => if kind==3 {1} else {2},
            _ => continue,
        };
        *pairs.entry(p).or_default() |= bit;
    }
    pairs.into_iter().filter_map(|(p,b)| (b==3).then_some(p)).collect()
}

fn receipt_model_matches(g: &Graph, words: &ReceiptWords, models: &HashSet<u32>, writes: &[Slot]) -> HashSet<u32> {
    if models.is_empty(){return HashSet::new();}
    let mut ok=models.clone();
    let actual: HashMap<_,_>=writes.iter().map(|&(a,k,v)| ((a,k),v)).collect();
    for (k,&(v,_,p)) in words {
        if actual.get(k).copied().or_else(||g.slots.get(k).map(|x|x.0))!=Some(v) {ok.remove(&p);}
    }
    ok
}

fn from_receipts(g: &Graph, rec: &[Value], ts: u64, layouts: &ReceiptLayouts) -> ReceiptWords {
    if layouts.is_empty() { return ReceiptWords::new(); }
    use alloy_primitives::keccak256;
    let (sync, v3s, v4s) = (keccak256("Sync(uint112,uint112)"), keccak256("Swap(address,address,int256,int256,uint160,uint128,int24)"), keccak256("Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)"));
    let (mint, burn, modify) = (keccak256("Mint(address,address,int24,int24,uint128,uint256,uint256)"), keccak256("Burn(address,int24,int24,uint128,uint256,uint256)"), keccak256("ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"));
    let low = |bits: usize| (U256::from(1u8) << bits) - U256::from(1u8);
    let update = keccak256("ProtocolFeeUpdated(bytes32,uint24)");
    let mut out = ReceiptWords::new();
    let (mut skip, mut no_slot0) = (HashSet::new(), HashSet::new());
    let (grow, protocol) = (keccak256("IncreaseObservationCardinalityNext(uint16,uint16)"), keccak256("SetFeeProtocol(uint8,uint8,uint8,uint8)"));
    for l in rec.iter().flat_map(|r| r["logs"].as_array().into_iter().flatten()) {
        let topic = |k: usize| l["topics"].get(k)?.as_str()?.parse::<B256>().ok();
        let Some(t) = topic(0) else { continue };
        let singleton = t == v4s || t == modify || t == update;
        if !singleton && t != sync && t != v3s && t != mint && t != burn && t != grow && t != protocol {
            continue;
        }
        let Some(a) = l["address"].as_str().and_then(|v| v.parse::<Address>().ok()) else { continue };
        let pool = if singleton { topic(1).and_then(|id| g.ids.get(&(a, id))) } else { g.home.get(&a) };
        let Some(&p) = pool.filter(|&&p| g.at.get(p as usize).is_some_and(|&at| at > 0)) else { continue };
        let pool = &g.pools[p as usize];
        let family = if singleton { Fam::V4 } else if t == sync { Fam::V2 } else { Fam::V3 };
        if pool.fam != family || pool.addr != a || !layouts.contains(&(family, a)) {
            continue;
        }
        if t == grow || t == protocol {
            no_slot0.insert(p);
            out.remove(&(a, B256::ZERO));
            continue;
        }
        if t == mint || t == burn || t == modify {
            skip.insert(p);
            continue;
        }
        let Some(data) = l["data"].as_str() else { skip.insert(p); continue };
        let word = |i: usize| {
            let s = data.strip_prefix("0x")?.get(64 * i..64 * (i + 1))?;
            U256::from_str_radix(s, 16).ok()
        };
        // A dynamic hook may change the stored LP fee without an event. Swap.fee
        // is the applied fee (including overrides/protocol fee), not this word.
        let static_v4 = pool.args.first().is_some_and(|k| U256::from_be_bytes(k.0) <= U256::from(1_000_000u32));
        if t == update {
            let base = keccak256([pool.id.0, B256::from(U256::from(6u8)).0].as_flattened());
            if static_v4 && !no_slot0.contains(&p) && let Some(protocol) = word(0).filter(|x| *x <= low(24))
                && let Some(old) = out.get(&(a, base)).map(|v| v.0).or_else(|| g.slots.get(&(a, base)).map(|v| v.0)) {
                let v = (U256::from_be_bytes(old.0) & !(low(24) << 184usize)) | (protocol << 184usize);
                out.insert((a, base), (B256::from(v), 3, p));
            } else {
                no_slot0.insert(p);
                out.remove(&(a, base));
            }
        } else if t == sync {
            if let (Some(r0), Some(r1)) = (word(0), word(1)) && r0 <= low(112) && r1 <= low(112) && ts != 0 {
                let v = r0 | (r1 << 112usize) | (U256::from(ts as u32) << 224usize);
                out.insert((a, B256::from(U256::from(8u8))), (B256::from(v), 0, p));
            } else {
                skip.insert(p);
            }
        } else if let (Some(price), Some(liquidity), Some(tick)) = (word(2), word(3), word(4)) && price <= low(160) && liquidity <= low(128) {
            let (base, liq, kind) = if singleton {
                let base = U256::from_be_bytes(keccak256([pool.id.0, B256::from(U256::from(6u8)).0].as_flattened()).0);
                (B256::from(base), B256::from(base.wrapping_add(U256::from(3u8))), 3)
            } else {
                (B256::ZERO, B256::from(U256::from(4u8)), 1)
            };
            if (!singleton || static_v4) && !no_slot0.contains(&p) && let Some(&(before, _)) = g.slots.get(&(a, base)) {
                let current = out.get(&(a, base)).map_or(before, |x| x.0);
                let upper = if singleton { Some(current) } else { v3_oracle_bits(g, a, before, current, tick, ts) };
                if let Some(upper) = upper {
                    let v = (U256::from_be_bytes(upper.0) & !low(184)) | price | ((tick & low(24)) << 160usize);
                    out.insert((a, base), (B256::from(v), kind, p));
                } else {
                    no_slot0.insert(p);
                    out.remove(&(a, base));
                }
            }
            out.insert((a, liq), (B256::from(liquidity), kind + 1, p));
        } else {
            skip.insert(p);
        }
    }
    out.retain(|_, (_, _, p)| !skip.contains(p));
    out
}

#[derive(Default)]
struct ReceiptShadow {
    // Written: equal/different. Unwritten: matches prior value/different/prior unknown.
    kinds: [[u64; 5]; 5],
    words: [u64; 2],
    pools: [u64; 2],
    blocks: [u64; 2],
    time_us: [u128; 2],
    // Adjacent blocks with an arrival, late receipts, late receipts + header, late trace.
    timing: [u64; 4],
}

impl ReceiptShadow {
    /// After apply + own: new slots now have their owners. Count shared words for each
    /// affected pool. A moved pool with no attributable writes cannot be certified.
    fn compare(&mut self, g: &Graph, derived: ReceiptWords, writes: &[Slot], moved: &[u32]) {
        self.compare_sent(g, derived, writes, moved, None);
    }

    fn compare_sent(&mut self, g: &Graph, derived: ReceiptWords, writes: &[Slot], moved: &[u32],
        sent: Option<&HashSet<(Address,B256)>>) -> HashSet<u32> {
        let mut unsent = HashSet::new();
        let real: HashMap<_, _> = writes.iter().map(|&(a, k, v)| ((a, k), v)).collect();
        let mut covered = HashSet::new();
        let mut missing = HashSet::new();
        for (key, &(v, kind, pool)) in &derived {
            let i = match real.get(key) {
                Some(r) if *r == v => 0,
                Some(_) => 1,
                None => match g.slots.get(key) {
                    Some((old, _)) if *old == v => 2,
                    Some(_) => 3,
                    None => 4,
                },
            };
            self.kinds[kind][i] += 1;
            if matches!(i, 1 | 3 | 4) {
                missing.insert(pool);
                missing.extend(g.write_pools(key));
            }
        }
        for (key, real_value) in real {
            let matched = derived.get(&key).is_some_and(|d| d.0 == real_value);
            let mut owned = false;
            for p in g.write_pools(&key).filter(|&p| g.at.get(p as usize).is_some_and(|&at| at > 0)) {
                owned = true;
                if matched {
                    covered.insert(p);
                    if sent.is_some_and(|s| !s.contains(&key)) { unsent.insert(p); }
                } else { missing.insert(p); }
            }
            if owned {
                self.words[0] += matched as u64;
                self.words[1] += 1;
            }
        }
        let complete = moved.iter().filter(|p| covered.contains(*p) && !missing.contains(*p)).count();
        self.pools[0] += complete as u64;
        self.pools[1] += moved.len() as u64;
        if !moved.is_empty() {
            self.blocks[0] += (complete == moved.len()) as u64;
            self.blocks[1] += 1;
        }
        if sent.is_some() {
            moved.iter().copied().filter(|p| covered.contains(p) && !missing.contains(p) && !unsent.contains(p)).collect()
        } else { HashSet::new() }
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    fn swap_v4(a: Address, id: B256, price: u64, fee: u32) -> Value {
        json!({"address":a, "topics":[alloy_primitives::keccak256("Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)"),id],
            "data":format!("0x{:064x}{:064x}{price:064x}{:064x}{:064x}{fee:064x}",0,0,90,2)})
    }

    #[test]
    fn v4_protocol_updates_follow_log_order_and_dynamic_lp_fee_stays_unknown() {
        let mut g = Graph::default();
        let a = Address::repeat_byte(8);
        let id = B256::repeat_byte(7);
        let p = g.add(Pool {fam:Fam::V4,addr:a,hub:Address::ZERO,id,tokens:vec![],args:vec![B256::from(U256::from(500))],born:0});
        g.at[p as usize] = 1;
        let k = alloy_primitives::keccak256([id.0,B256::from(U256::from(6)).0].as_flattened());
        let liq = B256::from(U256::from_be_bytes(k.0)+U256::from(3));
        let high = (U256::from(500)<<208usize)|(U256::from(1)<<245usize);
        g.slots.insert((a,k),(B256::from(high),p));
        let pins = HashSet::from([(Fam::V4,a)]);
        let update = |v:u64| json!({"address":a,"topics":[alloy_primitives::keccak256("ProtocolFeeUpdated(bytes32,uint24)"),id],"data":format!("0x{v:064x}")});
        let rec = [json!({"logs":[update(2),swap_v4(a,id,3,700),update(7)]})];
        let words = from_receipts(&g,&rec,42,&pins);
        assert_eq!(words[&(a,k)].0,B256::from(high | (U256::from(7)<<184usize) | (U256::from(2)<<160usize) | U256::from(3)));
        assert!(from_receipts(&g,&rec,42,&HashSet::new()).is_empty());
        g.pools[p as usize].args[0]=B256::from(U256::from(0x800000u32));
        let words=from_receipts(&g,&rec,42,&pins);
        assert!(!words.contains_key(&(a,k)));
        assert_eq!(words[&(a,liq)].0,B256::from(U256::from(90)));
    }

    #[test]
    fn same_sync_signature_prices_only_the_pinned_v2_layout() {
        let mut g=Graph::default();
        let a=Address::repeat_byte(5);
        let b=Address::repeat_byte(6);
        for addr in [a,b] {
            let p=g.add(Pool{fam:Fam::V2,addr,hub:Address::ZERO,id:B256::ZERO,tokens:vec![],args:vec![],born:0});
            g.at[p as usize]=1;
            g.home.insert(addr,p);
        }
        let sync=|addr| json!({"address":addr,"topics":[alloy_primitives::keccak256("Sync(uint112,uint112)")],"data":format!("0x{:064x}{:064x}",12,23)});
        let words=from_receipts(&g,&[json!({"logs":[sync(a),sync(b)]})],0x1_0000_0007,&HashSet::from([(Fam::V2,a)]));
        assert_eq!(words.len(),1);
        assert_eq!(words[&(a,B256::from(U256::from(8)))].0,B256::from(U256::from(12)|(U256::from(23)<<112usize)|(U256::from(7)<<224usize)));
    }

    #[test]
    fn receipt_identity_rejects_mixed_forks_and_bad_order() {
        let hash=B256::repeat_byte(4);
        let tx=B256::repeat_byte(5);
        let head=json!({"number":"0x18","hash":hash,"transactions":[tx]});
        let mut r=json!({"transactionIndex":"0x0","transactionHash":tx,"blockNumber":"0x18","blockHash":hash,"logs":[]});
        assert!(receipt_batch(24,&head,&[r.clone()]));
        assert!(!receipt_batch(25,&head,&[r.clone()]));
        assert!(!receipt_batch(24,&head,&[]));
        r["transactionIndex"]=json!("0x1");
        assert!(!receipt_batch(24,&head,&[r.clone()]));
        r["transactionIndex"]=json!("0x0");
        r["logs"]=json!([{"removed":true}]);
        assert!(!receipt_batch(24,&head,&[r.clone()]));
        r["logs"]=json!([]);
        r["blockHash"]=json!(B256::ZERO);
        assert!(!receipt_batch(24,&head,&[r]));
    }

    #[test]
    fn conflicts_use_last_trace_write_and_old_value_for_unwritten() {
        let mut g=Graph::default();
        let a=Address::repeat_byte(1);
        let k=B256::ZERO;
        let expected=B256::repeat_byte(2);
        g.slots.insert((a,k),(expected,0));
        let p=HashMap::from([((a,k),(expected,2,0))]);
        assert_eq!(receipt_conflicts(&g,&p,&[]),[0;3]);
        assert_eq!(receipt_conflicts(&g,&p,&[(a,k,k),(a,k,expected)]),[0;3]);
        assert_eq!(receipt_conflicts(&g,&p,&[(a,k,expected),(a,k,k)]),[0,1,0]);
        g.slots.insert((a,k),(k,0));
        assert_eq!(receipt_conflicts(&g,&p,&[]),[0,1,0]);
        g.slots.clear();
        assert_eq!(receipt_conflicts(&g,&p,&[]),[0;3]);
    }

    #[test]
    fn receipt_repairs_missing_wrong_and_shared_reads() {
        let mut g=Graph::default();
        let a=Address::repeat_byte(1);
        let (ok,missing,wrong,silent)=(B256::repeat_byte(1),B256::repeat_byte(2),B256::repeat_byte(3),B256::repeat_byte(4));
        for (p,k) in [ok,missing,wrong,silent].into_iter().enumerate() {g.slots.insert((a,k),(k,p as u32));}
        g.more.insert((a,missing),vec![8]);
        g.dep.insert((a,wrong),vec![9]);
        let predicted=HashMap::from([((a,ok),ok),((a,wrong),ok),((a,silent),silent)]);
        let actual=HashMap::from([((a,ok),ok),((a,missing),missing),((a,wrong),wrong)]);
        let off=round_differences(&g,&actual,&predicted,true);
        assert_eq!(off,HashSet::from([(a,missing),(a,wrong)]));
        let mut dirty=HashSet::new();
        receipt_owners(&g,&off,&[(10,1.)],&mut dirty);
        assert_eq!(dirty,HashSet::from([1,2,8,9,10]));
        assert!(round_differences(&g,&actual,&predicted,false).contains(&(a,silent)));
    }

    #[test]
    fn confirmed_shortcut_needs_every_owned_write_in_the_transmitted_round() {
        let mut g=Graph::default();
        let a=Address::repeat_byte(2);
        let (k,l,v)=(B256::ZERO,B256::repeat_byte(1),B256::repeat_byte(2));
        g.at=vec![1,1,1];
        g.slots.insert((a,k),(v,0));
        g.slots.insert((a,l),(v,0));
        g.more.insert((a,l),vec![1]);
        let words=HashMap::from([((a,k),(v,1,0)),((a,l),(v,2,0))]);
        let actual=[(a,k,v),(a,l,v)];
        let stats=|| ReceiptShadow::default();
        let keys=HashSet::from([(a,k),(a,l)]);
        assert_eq!(stats().compare_sent(&g,words.clone(),&actual,&[0,1,2],Some(&keys)),HashSet::from([0,1]));
        assert_eq!(stats().compare_sent(&g,words.clone(),&actual,&[0,1,2],Some(&HashSet::from([(a,l)]))),HashSet::from([1]));
        assert!(stats().compare_sent(&g,words,&[(a,k,v),(a,l,k)],&[0,1,2],Some(&keys)).is_empty());
    }

    #[test]
    fn v3_node_storage_matches_receipts() {
        let samples: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/v3-receipts-1119.json")).unwrap();
        for sample in samples {
            let mut g = Graph::default();
            let a = sample["address"].as_str().unwrap().parse().unwrap();
            let word = |s: &str| sample[s].as_str().unwrap().parse::<B256>().unwrap();
            let p = g.add(Pool { fam: Fam::V3, addr: a, hub: a, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
            g.home.insert(a, p);
            g.at[p as usize] = sample["block"].as_u64().unwrap() - 1;
            let old = word("slot0_before");
            g.slots.insert((a, B256::ZERO), (old, p));
            let i = u16::from_be_bytes([old.0[7], old.0[8]]);
            g.slots.insert((a, B256::from(U256::from(8 + u32::from(i)))), (word("observation_before"), p));
            let mut logs = sample["logs"].clone();
            for event in logs.as_array_mut().unwrap() { event["address"] = json!(a); }
            let words = from_receipts(&g, &[json!({"logs": logs})], sample["timestamp"].as_u64().unwrap(), &HashSet::from([(Fam::V3, a)]));
            assert_eq!(words[&(a, B256::ZERO)].0, word("slot0_after"));
            assert_eq!(words[&(a, B256::from(U256::from(4)))].0, word("liq_after"));
        }
    }

    #[test]
    fn v3_oracle_wrap_growth_and_unknown() {
        let (mut g, a) = (Graph::default(), Address::ZERO);
        let mut before = B256::ZERO;
        // unlocked, cardinalityNext 5, cardinality 3, last index 2, tick zero
        before.0[1] = 1;
        (before.0[4], before.0[6], before.0[8]) = (5, 3, 2);
        let tick = U256::from(1);
        assert!(v3_oracle_bits(&g, a, before, before, tick, 12).is_none());
        let mut obs = B256::ZERO;
        obs.0[0] = 1;
        obs.0[31] = 11;
        g.slots.insert((a, B256::from(U256::from(10))), (obs, 0));
        assert_eq!(v3_oracle_bits(&g, a, before, before, tick, 11), Some(before));
        let grown = v3_oracle_bits(&g, a, before, before, tick, 12).unwrap();
        assert_eq!((grown.0[6], grown.0[8]), (5, 3));
        assert_eq!(v3_oracle_bits(&g, a, before, grown, tick, 12), Some(grown));
        before.0[4] = 3;
        assert_eq!(v3_oracle_bits(&g, a, before, before, tick, 12).unwrap().0[8], 0);
    }

    #[test]
    fn last_swap_wins_and_liquidity_events_exclude_only_their_pool() {
        let mut g = Graph::default();
        let hub = Address::repeat_byte(8);
        let ids = [B256::repeat_byte(1), B256::repeat_byte(2)];
        for id in ids {
            let p = g.add(Pool { fam: Fam::V4, addr: hub, hub, id, tokens: vec![], args: vec![B256::from(U256::from(500))], born: 0 });
            g.at[p as usize] = 1;
        }
        let swap = |id, price: u64| json!({
            "topics": [alloy_primitives::keccak256("Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)"), id],
            "address": hub, "data": format!("0x{:064x}{:064x}{price:064x}{:064x}{:064x}{:064x}", 0, 0, 90, 2, 500)
        });
        let modify = json!({"address":hub,"topics":[alloy_primitives::keccak256("ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"), ids[1]]});
        let base = alloy_primitives::keccak256([ids[0].0, B256::from(U256::from(6)).0].as_flattened());
        let old = U256::from(500) << 208usize;
        g.slots.insert((hub, base), (B256::from(old), 0));
        let rec = [json!({"logs":[swap(ids[0], 1), modify, swap(ids[1], 2), swap(ids[0], 3)]})];
        let derived = from_receipts(&g, &rec, 99, &HashSet::from([(Fam::V4, hub)]));
        let slot0 = B256::from(old | (U256::from(2) << 160usize) | U256::from(3));
        assert_eq!(derived.len(), 2);
        assert_eq!(derived[&(hub, base)], (slot0, 3, 0));
        let liq = B256::from(U256::from_be_bytes(base.0) + U256::from(3));
        let wr = [(hub, base, B256::ZERO), (hub, base, slot0), (hub, liq, B256::from(U256::from(90)))];
        let _ = g.apply(2, &wr);
        let mut stats = ReceiptShadow::default();
        stats.compare(&g, derived, &wr, &[0, 1]);
        assert_eq!((stats.words, stats.pools, stats.blocks), ([2, 2], [1, 2], [0, 1]));
        assert_eq!((stats.kinds[3][0], stats.kinds[4][0]), (1, 1));
    }

    #[test]
    fn threshold_watch_keeps_exact_empty_pair_and_upgrades_a_concurrent_touch() {
        let zero = json!(B256::ZERO);
        assert!(watch_balances_zero(&[zero.clone(),zero.clone()]));
        for bad in [Value::Null,json!("0x"),json!(B256::repeat_byte(1))] {
            assert!(!watch_balances_zero(&[zero.clone(),bad]));
        }
        assert!(!watch_balances_zero(&[zero]));
        let mut w = ThresholdWatches::new(&[0,1,2,3],true);
        assert_eq!(w.remaining.pop_front(),Some((2,0)));
        w.inflight.insert(2,false);
        assert!(!w.finish(2,11,true));
        assert!(!w.due(1210));
        assert!(w.due(1211));
        w.remaining.pop_front();
        w.inflight.insert(2,true);
        assert!(w.finish(2,1211,true));
        assert!(w.remaining.is_empty());
        assert!(w.finish(2,1211,false));
        assert!(!ThresholdWatches::new(&[2],false).due(u64::MAX));
    }

    #[test]
    fn shared_and_unwritten_words_count_against_full_coverage() {
        let mut g = Graph::default();
        let addr = Address::repeat_byte(2);
        let key = (addr, B256::ZERO);
        let mut stats = ReceiptShadow::default();
        g.at = vec![1, 1, 1];
        g.slots.insert(key, (B256::ZERO, 0));
        g.more.insert(key, vec![1]);
        g.dep.insert(key, vec![2]);
        stats.compare(&g, HashMap::new(), &[(key.0, key.1, B256::ZERO)], &[0, 1, 2]);
        assert_eq!((stats.words, stats.pools), ([0, 1], [0, 3]));
        let bad = HashMap::from([(key, (B256::repeat_byte(1), 1, 0))]);
        stats.compare(&g, bad, &[], &[0]);
        assert_eq!(stats.kinds[1][3], 1);
        stats.compare(&g, HashMap::new(), &[], &[]);
        assert_eq!(stats.blocks, [0, 2]);
    }
}

/// A block's writes foretold from its transactions on the state before it: each traced as a call at the parent block
/// (prestate diff; the block's number and time, the transaction's own gas price), all at once; then in order, one that
/// wrote a word an earlier one wrote, or that the node would not run on the parent's state alone, is traced again over
/// the earlier ones' writes. Balances add up (each gives what it added or took). With them the parent's hash in the
/// history contract, the words of `nums` keyed by the next block's number (as before the block, or as it writes them),
/// and the header the block is expected to have (its base fee the word ArbOS holds for it). ArbOS's own words are left
/// out (every transaction moves them). Exact where transactions meet only on words they write (reads are not in a
/// diff): M2 holds it against the node's own block, word for word. None: a trace or a read the node failed.
/// `acc` and `bal` hold the block's words and balances from its earlier rounds (the Fast Feed brings a block in rounds;
/// empty for a whole block): the transactions run over them, and they take these ones' in.
/// The block's second is the feed's (`ts`) or the parent's, whichever is later; with `passed` (the seconds its opening
/// transaction says passed since the parent) it is the parent's and those, `ts` a guess the traces start from: where the
/// block's second is another, they are run again at it. Its L1 number: the larger of `l1` and the parent's. (The traces
/// themselves read the parent's L1 number: the node lets no call override ArbOS's words.)
/// (How many were traced again, the words these transactions wrote, the numbered words, the header.)
#[allow(clippy::too_many_arguments)]
fn foretell(rpc: &Rpc, n: u64, ts: u64, l1: u64, passed: Option<u64>, txs: &[send::FeedTx], nums: &[(Address, B256)], acc: &mut HashMap<(Address, B256), B256>, bal: &mut HashMap<Address, U256>) -> Option<(usize, Vec<Slot>, Vec<((Address, B256), B256)>, Hdr)> {
    type Run = (Vec<Slot>, Vec<(Address, U256, U256)>);
    // a transaction's storage writes and the balances it moved (before, after), over the writes and balances so far
    let trace = |t: &send::FeedTx, acc: &HashMap<(Address, B256), B256>, bal: &HashMap<Address, U256>| -> Option<Run> {
        let mut ov = serde_json::Map::new();
        for (&(a, s), v) in acc {
            ov.entry(a.to_string()).or_insert_with(|| json!({"stateDiff": {}}))["stateDiff"][s.to_string()] = json!(v);
        }
        for (a, v) in bal {
            ov.entry(a.to_string()).or_insert_with(|| json!({}))["balance"] = json!(format!("{v:#x}"));
        }
        let mut call = json!({"from": t.0, "to": t.1, "value": format!("{:#x}", t.2), "gas": format!("{:#x}", t.3), "data": alloy_primitives::hex::encode_prefixed(&t.4)});
        match t.6 {
            Some(tip) => (call["maxFeePerGas"], call["maxPriorityFeePerGas"]) = (json!(format!("{:#x}", t.5)), json!(format!("{tip:#x}"))),
            None => call["gasPrice"] = json!(format!("{:#x}", t.5)),
        }
        let cfg = json!({"tracer": "prestateTracer", "tracerConfig": {"diffMode": true, "disableCode": true}, "blockOverrides": {"number": hexn(n), "time": hexn(ts)}, "stateOverrides": ov});
        let r = rpc.call("debug_traceCall", json!([call, hexn(n - 1), cfg])).ok()?;
        let num = |v: &Value| v["balance"].as_str().and_then(|x| U256::from_str_radix(x.trim_start_matches("0x"), 16).ok());
        let moved = r["post"].as_object().into_iter().flatten().filter_map(|(a, v)| Some((a.parse().ok()?, num(&r["pre"][a]).unwrap_or_default(), num(v)?))).collect();
        Some((writes(&json!({"result": r})).ok()?.into_iter().filter(|x| x.1 != BAL && x.0 != ARBOS).collect(), moved))
    };
    let parent = || {
        let r = rpc.batch(vec![("eth_getBlockByNumber", json!([hexn(n - 1), false])), ("eth_getStorageAt", json!([ARBOS, fee_word(), hexn(n - 1)]))]).ok()?;
        let num = |v: &Value| v.as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x").trim_start_matches('0'), 16).ok());
        let pts = num(&r.first()?["timestamp"])?;
        Some((r[0]["hash"].as_str()?.parse::<B256>().ok()?, Hdr { n, ts: passed.map_or(ts.max(pts), |p| pts + p), l1: l1.max(num(&r[0]["l1BlockNumber"])?), fee: num(r.get(1)?)? }))
    };
    let start = acc.is_empty() && bal.is_empty();
    let (par, mut nk, first): (_, _, Vec<Option<Run>>) = thread::scope(|sc| {
        let (acc, bal) = (&*acc, &*bal);
        let (p, k, hs) = (sc.spawn(parent), sc.spawn(|| numbered(rpc, nums, n, n - 1)), txs.iter().map(|t| sc.spawn(|| trace(t, acc, bal))).collect::<Vec<_>>());
        (p.join().unwrap(), k.join().unwrap(), hs.into_iter().map(|h| h.join().unwrap()).collect())
    });
    let (hash, hdr) = par?;
    if hdr.ts != ts {
        return foretell(rpc, n, hdr.ts, l1, passed, txs, nums, acc, bal);
    }
    // (these transactions' own words and the accounts they moved: what an earlier one of them wrote, a later one must run over)
    let (mut wrote, mut movers, mut again) = (HashMap::new(), HashSet::new(), 0);
    for (t, r) in txs.iter().zip(first) {
        let (w, moved, over) = match r {
            Some((w, b)) if !w.iter().any(|x| wrote.contains_key(&(x.0, x.1))) => (w, b, false),
            _ => {
                again += 1;
                let (w, b) = trace(t, acc, bal)?;
                (w, b, true)
            }
        };
        for x in w {
            (acc.insert((x.0, x.1), x.2), wrote.insert((x.0, x.1), x.2));
        }
        for (a, pre, post) in moved {
            // (traced over the balances so far: the balance itself; else what it added or took, on top of them)
            let now = if over { post } else { bal.get(&a).copied().unwrap_or(pre).wrapping_add(post).wrapping_sub(pre) };
            (bal.insert(a, now), movers.insert(a));
        }
    }
    // (the parent's hash is the block's first write: with its first transactions)
    if start {
        let k = (HISTORY, B256::from(U256::from((n - 1) % 393_168)));
        (acc.insert(k, hash), wrote.insert(k, hash));
    }
    nk.iter_mut().for_each(|x| x.1 = acc.get(&x.0).copied().unwrap_or(x.1));
    Some((again, wrote.into_iter().map(|(k, v)| (k.0, k.1, v)).chain(movers.into_iter().map(|a| (a, BAL, B256::from(bal[&a])))).collect(), nk, hdr))
}

/// The feed's blocks as they come: each one's arrival time, and (`WARM`) its writes foretold (`foretell`) on a thread
/// of its own and handed to M2 (`m2`, once it runs). The node executes a block one transaction after another and waits
/// on the disk for state it does not hold (9 reads of 0.57 ms a block, run 236: its head came 6-49 ms after the feed);
/// the traces read the same state side by side, so it is in memory when the node's own execution, and the trace after
/// it, get there. With `ahead`, idle work stops for a block as the feed brings it: M2 is free when its foretelling comes.
fn feed(seen: Arc<Mutex<HashMap<u64, u64>>>, m2: Arc<Mutex<Option<mpsc::Sender<Ev>>>>, nums: Arc<Mutex<Vec<(Address, B256)>>>) {
    let rpc = Arc::new(Rpc::new(&node()));
    let mut top = 0;
    loop {
        if let Ok((mut ws, _)) = tungstenite::connect(std::env::var("FEED_URL").as_deref().unwrap_or(FEED)) {
            while let Ok(m) = ws.read() {
                let t = ms();
                let Some(v) = text(m) else { continue };
                let mut g = seen.lock().unwrap();
                for x in v["messages"].as_array().into_iter().flatten() {
                    if let Some(q) = x["sequenceNumber"].as_u64() {
                        g.entry(q + SEQ).or_insert(t);
                        if q > top && search::AHEAD.load(Relaxed) {
                            search::HEAD.fetch_max(q + SEQ, Relaxed);
                        }
                        // (a block not seen before, its header's kind 3 an L2 message)
                        let l2 = &x["message"]["message"];
                        if q > top && WARM.load(Relaxed) && !search::ordered_fifo() {
                            FORE[0].fetch_add(1, Relaxed);
                            let mut txs = vec![];
                            // (a payload with more than signed transactions in it is not foretold)
                            let cap = WARM_MAX.load(Relaxed) as usize;
                            if l2["header"]["kind"] == 3 && l2["l2Msg"].as_str().and_then(send::base64).is_some_and(|b| send::feed_txs(&b, 0, &mut txs)) && (cap == 0 || txs.len() <= cap) {
                                let (rpc, m2, nums, n, ts, l1) = (rpc.clone(), m2.clone(), nums.lock().unwrap().clone(), q + SEQ, l2["header"]["timestamp"].as_u64().unwrap_or(0), l2["header"]["blockNumber"].as_u64().unwrap_or(0));
                                thread::spawn(move || {
                                    let Some((again, w, nk, hdr)) = foretell(&rpc, n, ts, l1, None, &txs, &nums, &mut HashMap::new(), &mut HashMap::new()) else {
                                        FORE[2].fetch_add(1, Relaxed);
                                        return;
                                    };
                                    FORE[3].fetch_add(1, Relaxed);
                                    if let Some(tx) = m2.lock().unwrap().as_ref() {
                                        let _ = tx.send(Ev::Told(n, w, nk, hdr, [ms(), txs.len() as u64, again as u64, 2 * REHEARSE.load(Relaxed) as u64, t], vec![], None));
                                    }
                                });
                            } else {
                                FORE[1].fetch_add(1, Relaxed);
                            }
                        }
                        top = top.max(q);
                    }
                }
                if g.len() > 4096 {
                    let lo = g.keys().max().unwrap() - 2048;
                    g.retain(|k, _| *k > lo);
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// The Fast Feed (`fast::run`, configured with FAST_FEED_URL and FAST_FEED_API_KEY): every transaction to fast.tsv
/// (arrival and feed ms, block, round, index, hash, status, gas, tip), and each round of the block being built, once
/// over, foretold on the block before and the block's earlier rounds (`foretell`) and handed to M2 (`Ev::Told`). A block
/// is foretold only from its opening transaction on (`fast::opening`: its second and L1 number are exact), the others all
/// signed ones, and once M1 has the block before: else its rounds are left to the node.
fn fast_feed(m2: Arc<Mutex<Option<mpsc::Sender<Ev>>>>, nums: Arc<Mutex<Vec<(Address, B256)>>>, cur: Arc<AtomicU64>, dir: String) {
    let (Ok(url), Ok(key)) = (std::env::var("FAST_FEED_URL"), std::env::var("FAST_FEED_API_KEY")) else { return };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || fast::run(&url, &key, &mut |e| _ = tx.send(e)));
    let rpc = Rpc::new(&node());
    let mut log = OpenOptions::new().create(true).append(true).open(format!("{dir}/fast.tsv")).unwrap();
    // the block being built: its number and second, the next index due, the open round's transactions, the words and
    // balances foretold so far, whether it can still be foretold, and what its opening transaction brought
    let (mut n, mut ts, mut next, mut txs, mut acc, mut bal, mut whole, mut open) = (0u64, 0u64, 0u64, Vec::<send::FeedTx>::new(), HashMap::new(), HashMap::<Address, U256>::new(), false, (0, 0));
    // the header of the last block foretold (exact: the next block's second and L1 number follow from it at once)
    let mut hd = Hdr::default();
    // the open round's liquidity events (M2 widens those pools' scans before it steps, as M1 does from a block's receipts)
    let events = ["Mint(address,address,int24,int24,uint128,uint256,uint256)", "Burn(address,int24,int24,uint128,uint256,uint256)", "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"].map(alloy_primitives::keccak256);
    let mut liq: Vec<(Address, B256)> = vec![];
    for e in rx {
        match e {
            fast::Fast::Tx(t) => {
                search::SKEW.store(t.at_ms as i64 - t.ts_ms as i64, Relaxed);
                let _ = writeln!(log, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", t.at_ms, t.ts_ms, t.block, t.round, t.index, t.hash, t.ok as u8, t.gas, t.price.saturating_sub(t.base));
                // (its round in the block, from 1; 0: a transaction outside the rounds)
                let k = (t.round + 1).saturating_sub(ROUND_BASE.load(Relaxed));
                if t.block != n {
                    // its second and L1 number: exact at once where the block before was foretold (M2's plans from now on
                    // land in this block or after: `search::OPENED`); else the feed's clock guesses the second, and
                    // `foretell` has both from the node's block before
                    let o = fast::opening(&t.raw).filter(|_| t.index == 0);
                    let exact = o.filter(|_| hd.n + 1 == t.block).map(|(l1, passed)| Hdr { n: t.block, ts: hd.ts + passed, l1: hd.l1.max(l1), fee: 0 });
                    if let Some(h) = exact {
                        *search::OPENED.lock().unwrap() = h;
                    }
                    (n, ts, whole, open) = (t.block, exact.map_or(t.ts_ms / 1000, |h| h.ts), o.is_some(), o.unwrap_or_default());
                    (acc.clear(), bal.clear(), txs.clear(), liq.clear());
                } else if t.index != next {
                    whole = false;
                }
                next = t.index + 1;
                liq.extend(t.logs.iter().filter(|l| l.1.first().is_some_and(|x| events.contains(x))).map(|l| (l.0, l.1.get(1).copied().unwrap_or_default())));
                match send::signed(&t.raw) {
                    Some(x) if k > 0 => txs.push(x),
                    // (ArbOS's own transaction opens a block, type 0x6a: it writes ArbOS's words alone, which no
                    // foretelling holds)
                    None if t.index == 0 && t.raw.first() == Some(&0x6a) => {}
                    _ => whole = false,
                }
            }
            fast::Fast::Quiet(b, r, _, first, _) if b == n => {
                let (round, liq) = (std::mem::take(&mut txs), std::mem::take(&mut liq));
                if round.is_empty() {
                    continue;
                }
                ROUNDS[0].fetch_add(1, Relaxed);
                // (idle work stops for a round once it is over: M2 is free when its foretelling comes)
                if whole && FAST.load(Relaxed) {
                    search::HEAD.fetch_max(n, Relaxed);
                }
                // (the node is often a few ms from the block before when a block's first round ends: 30 ms for it)
                for _ in 0..30 {
                    if !whole || cur.load(Relaxed) + 1 >= n {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let why = if !whole {
                    1
                } else if cur.load(Relaxed) + 1 != n {
                    2
                } else {
                    let nums = nums.lock().unwrap().clone();
                    match foretell(&rpc, n, ts, open.0, Some(open.1), &round, &nums, &mut acc, &mut bal) {
                        Some((again, w, nk, hdr)) => {
                            (ts, hd) = (hdr.ts, hdr);
                            if let Some(tx) = m2.lock().unwrap().as_ref() {
                                let _ = tx.send(Ev::Told(n, w, nk, hdr, [ms(), round.len() as u64, again as u64, (r + 1).saturating_sub(ROUND_BASE.load(Relaxed)), first], liq, None));
                            }
                            4
                        }
                        None => 3,
                    }
                };
                ROUNDS[why].fetch_add(1, Relaxed);
                whole &= why == 4;
            }
            fast::Fast::Quiet(..) => {}
            fast::Fast::Down(why) => {
                whole = false;
                let _ = writeln!(log, "{}\tdown\t{why}", ms());
            }
        }
    }
}

/// Returns true only for two complete ABI zero words. A revert, short reply or
/// unavailable token value requests the full probe instead.
fn watch_balances_zero(values: &[Value]) -> bool {
    values.len() == 2 && values.iter().all(|v| v.as_str().and_then(|s| s.parse::<B256>().ok()) == Some(B256::ZERO))
}

/// A completed idle watch that observed two zeros remains an unverified watch.
/// A direct touch arriving while the idle check is in flight always upgrades it.
#[derive(Default)]
struct ThresholdWatches {
    remaining: VecDeque<(u32,u64)>,
    inflight: HashMap<u32,bool>,
}

impl ThresholdWatches {
    fn new(classes: &[u8], live: bool) -> Self {
        let remaining = if live { classes.iter().enumerate().filter_map(|(i,&c)| (c==2).then_some((i as u32,0))).collect() }
            else { VecDeque::new() };
        Self { remaining, inflight: HashMap::new() }
    }

    fn due(&self, h: u64) -> bool { self.remaining.front().is_some_and(|x| x.1 <= h) }

    fn finish(&mut self, p: u32, h: u64, zero: bool) -> bool {
        let touched = self.inflight.remove(&p).unwrap_or(false);
        if zero && !touched {
            self.remaining.push_back((p,h.saturating_add(1200)));
            false
        } else { true }
    }
}

fn worker(primary: bool, jobs: Arc<Mutex<VecDeque<Job>>>, cur: Arc<AtomicU64>, epoch: Arc<AtomicU64>, out: mpsc::Sender<Done>) {
    search::background(true);
    let rpc = Rpc::new(&node());
    loop {
        // One worker always makes discovery and verification progress. Extra workers
        // leave node RPC capacity for canonical blocks while the live graph is behind.
        if !primary && M1_YIELD.load(Relaxed) && search::HEAD.load(Relaxed) > cur.load(Relaxed) {
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        // a job that runs no simulation (load, check, watch) before any measure queued ahead of it: a slow measure never
        // holds up the work behind it
        let job = { let mut q = jobs.lock().unwrap(); let n = q.iter().position(|j| j.2 != MEASURE).unwrap_or(0); q.remove(n) }.map(|job| (epoch.load(Relaxed), job));
        let Some((generation, (i, p, k))) = job else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        let _at = quote::at(&p);
        let (b, t) = (cur.load(Relaxed), ms());
        let _flight = { INFLIGHT.lock().unwrap().push((i, k, t)); Flight((i, k, t)) };
        if k == WATCH {
            // A cheap zero result saves mirror work, and never certifies ineligibility.
            let zero = matches!(p.fam,Fam::V2|Fam::V3) && p.tokens.len()==2 && {
                let calls=p.tokens.iter().map(|token| ("eth_call", json!([{"to":token,"data":alloy_primitives::hex::encode_prefixed(cd("balanceOf(address)",&[aw(p.addr)]))},hexn(b)]))).collect();
                rpc.batch(calls).is_ok_and(|v| watch_balances_zero(&v))
            };
            let result = if zero { Ok(vec![]) } else { Err("full probe required".into()) };
            let _ = out.send((generation,i,b,k,result,ms()-t,vec![],vec![],None));
            continue;
        }
        node_failed();
        let (calls, toks) = probes(&p, &rpc, b);
        let (all, mut err) = run(&rpc, b, &calls);
        // the tick-bitmap words this load read whole: held completely once merged; their zero reads need not be kept (zero
        // where absent), every other value read is
        let full = if err.is_empty() { span(&p, &rpc, b, &calls, &all) } else { vec![] };
        let words: HashSet<(Address, B256)> = full.iter().flat_map(span_keys).collect();
        let all: Vec<Slot> = all.into_iter().filter(|x| !(x.2.is_zero() && words.contains(&(x.0, x.1)))).collect();
        // a node failure in any call of the load (traces, storage reads, decimals, probe sizes, coins, spans) leaves its
        // facts unknown: the load is retried whole, never kept with defaults, and never counts against the pool
        if node_failed() && err.is_empty() {
            err = "a call failed".into();
        }
        let mut r = if !err.is_empty() {
            thread::sleep(Duration::from_millis(500));
            Err(format!("node: {err}"))
        } else if toks.len() < 2 {
            Err("fewer than two tokens".into())
        } else if all.iter().any(|x| x.0 == p.addr || (p.fam == Fam::BalV3 && x.0 == p.hub)) {
            Ok(all)
        } else {
            Err("no reads from the pool".into())
        };
        let m = match &r {
            Ok(all) if k == MEASURE => measure(&rpc, b, &Pool { tokens: toks.clone(), ..p }, all, &full),
            _ => None,
        };
        if k == MEASURE && r.is_ok() && m.is_none() {
            r = Err("node: header".into());
        }
        let _ = out.send((generation, i, b, k, r, ms() - t, toks, full, m));
    }
}

/// Cheap upper bounds, at block b, of what each V2 or V3 pool not yet classed can pay out, so that only pools that could be
/// live get the full `measure`: such a pool pays from its own balances (reserves say less: 244k launch-curve pairs report
/// virtual ones and hold nothing). They are classed watched with the bound as their measure (no rates); what was not
/// read stays for the measure, as do the pools of a singleton (V4: no cheap bound without every liquidity event),
/// measured when first touched and by the background pass. Returns how many were bounded.
fn bounds(g: &mut Graph, b: u64) -> usize {
    let num = |v: &Value| v.as_str().and_then(|x| x.get(2..66)).and_then(|x| U256::from_str_radix(x, 16).ok());
    let own: Vec<(usize, Address, [Address; 2])> = (0..g.pools.len()).filter(|&i| g.cls[i] == 0 && matches!(g.pools[i].fam, Fam::V2 | Fam::V3) && g.pools[i].tokens.len() == 2).map(|i| (i, g.pools[i].addr, [g.pools[i].tokens[0], g.pools[i].tokens[1]])).collect();
    let got = par(&own, 200, |rpc, ch| {
        let calls = ch.iter().flat_map(|&(_, a, t)| t.map(|t| ("eth_call", json!([{"to": t, "data": alloy_primitives::hex::encode_prefixed(cd("balanceOf(address)", &[aw(a)]))}, hexn(b)])))).collect();
        let Ok(r) = rpc.batch(calls) else { return vec![] };
        ch.iter().enumerate().filter_map(|(k, &(i, ..))| Some((i, [num(r.get(2 * k)?)?, num(r.get(2 * k + 1)?)?]))).collect()
    });
    for &(i, m) in &got {
        (g.meas[i], g.cls[i]) = ([search::fup(m[0]) as f32, search::fup(m[1]) as f32, 0.0, 0.0], 2);
    }
    got.len()
}

/// `f` over `v` in batches of `n`, on 8 threads with a node connection each: the results, in no order.
fn par<T: Sync, R: Send>(v: &[T], n: usize, f: impl Fn(&Rpc, &[T]) -> Vec<R> + Sync) -> Vec<R> {
    thread::scope(|s| {
        let hs: Vec<_> = v
            .chunks(v.len().div_ceil(8).max(1))
            .map(|part| {
                let f = &f;
                s.spawn(move || {
                    let rpc = Rpc::new(&node());
                    part.chunks(n).flat_map(|ch| f(&rpc, ch)).collect::<Vec<R>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

/// A probed pool's measure at block b (`Graph::meas`) by its own exact quotes (revm, no model): per direction, the input
/// grows 16-fold from a millionth of a unit until the output stops growing (by a ten-thousandth) or the pool cannot take
/// it whole (then bisected to 1/1024 of it); the output then is the largest it pays. Not measurable (more than two
/// tokens, a read the node did not answer, a swap over the gas limit): infinite, kept as live. None: no header.
fn measure(rpc: &Rpc, b: u64, p: &Pool, all: &[Slot], full: &[Span]) -> Option<[f32; 4]> {
    let h = header(rpc, b)?;
    if p.tokens.len() != 2 {
        return Some([f32::INFINITY; 4]);
    }
    // a pair our executor can never swap holds nothing tradeable, whatever its reserves
    if p.fam == Fam::V2 && p.id.is_zero() && !swappable(rpc, b, p.addr) {
        return Some([0.0; 4]);
    }
    let mut g = Graph::default();
    let q = g.add(p.clone());
    g.block = b;
    g.merge(q, b, all, &mut vec![], &mut vec![]);
    g.full.extend(full.iter().copied());
    let code = HashMap::new();
    let m = quote::Mirror::new(&g, rpc, h, &code);
    let mut f = quote::Info { native: false, port: false, ..quote::learn(&m, p) };
    // a pair whose fee could not be learned: fee-free, an upper bound of what it pays
    if p.fam == Fam::V2 && f.fee.1 == 0 {
        f.fee = (1, 1);
    }
    m.quota.set(4096);
    let top = U256::from(1u8) << 126usize;
    let mut out = [0f32; 4];
    for (i, j) in [(0usize, 1usize), (1, 0)] {
        let x = U256::from(10u8).pow(U256::from(quote::dec_of(&m, p.tokens[i]).saturating_sub(6)));
        let (rate, best) = largest(x, top, |x| quote::quote(&m, p, &f, i, j, x).filter(|y| !y.is_zero()).ok_or(m.src.get() >= 4));
        out[2 + i] = rate;
        out[j] = if best == U256::MAX { f32::INFINITY } else { search::fup(best) as f32 };
    }
    // a pool that is its own contract (no id) can pay no more than it holds, and a quote that fails for our side (an input
    // token we cannot fund) must not hide what it holds: its balances are the measure where larger; unread: live
    for k in (0..2).filter(|_| p.id.is_zero()) {
        let d = format!("0x{}", alloy_primitives::hex::encode(cd("balanceOf(address)", &[aw(p.addr)])));
        let v = rpc.call("eth_call", json!([{"to": p.tokens[k], "data": d}, hexn(b)])).ok().and_then(|r| U256::from_str_radix(r.as_str()?.trim_start_matches("0x"), 16).ok());
        out[k] = out[k].max(v.map_or(f32::INFINITY, |v| search::fup(v) as f32));
    }
    Some(out)
}

/// One direction of `measure`, `q` the pool's quote (Err(true): unknown, unbounded; Err(false): the pool cannot take
/// it): from x 16-fold up to `top`, then bisected; the rate y/x at the first size paid, and the largest output
/// (U256::MAX: unbounded). The bisection ends at adjacent sizes at the latest: below 1,024 units lo >> 10 is 0 and the
/// midpoint of lo + 1 is lo, quoted again forever (2026-11-24: every loader stuck 40+ minutes in V2 pairs whose input
/// token has 0, 6 or 9 decimals, where x starts at 1 or 1,000 units).
fn largest(mut x: U256, top: U256, mut q: impl FnMut(U256) -> Result<U256, bool>) -> (f32, U256) {
    let (mut lo, mut best, mut cut, mut rate) = (U256::ZERO, U256::ZERO, false, 0f32);
    while x <= top && !cut {
        match q(x) {
            Ok(y) if y <= best + best / U256::from(10_000u16) => break,
            Ok(y) => {
                if lo.is_zero() {
                    rate = (search::fup(y) / search::fup(x)) as f32;
                }
                (lo, best) = (x, y);
            }
            Err(true) => best = U256::MAX,
            Err(false) => cut = !best.is_zero(),
        }
        if best == U256::MAX {
            break;
        }
        if !cut {
            x <<= 4usize;
        }
    }
    while cut && best != U256::MAX && x - lo > (lo >> 10usize).max(U256::from(1u8)) {
        let mid = lo + (x - lo) / U256::from(2u8);
        match q(mid) {
            Ok(y) => (lo, best) = (mid, best.max(y)),
            Err(true) => best = U256::MAX,
            Err(false) => x = mid,
        }
    }
    (rate, best)
}

#[test]
fn largest_ends_and_is_exact_below_1024_units() {
    // a pool paying 7 per unit up to c units, refusing more (a fee-on-transfer or max-transaction token): every start
    // `measure` uses below 10^4 units, every cap to 20,000
    for x0 in [1u64, 10, 100, 1000] {
        for c in x0..20_000 {
            let mut n = 0;
            let (rate, best) = largest(U256::from(x0), U256::from(1u8) << 126usize, |x| {
                n += 1;
                assert!(n <= 2 * 46, "x0 {x0} cap {c}: no end");
                if x <= U256::from(c) { Ok(x * U256::from(7u8)) } else { Err(false) }
            });
            assert_eq!(rate, 7.0);
            // exact below 1,024 units, within 1/1024 of the cap above (as before)
            let lo = best / U256::from(7u8);
            assert!(lo <= U256::from(c) && (c < 1024 && lo == U256::from(c) || c >= 1024 && U256::from(c) - lo <= U256::from(c >> 10)), "x0 {x0} cap {c}: {lo}");
        }
    }
}

#[test]
fn largest_unchanged_above_1024_units() {
    // constant product (no cap: ends where the output stops growing), and a cap with an unknown quote past it
    let cp = |x: U256| Ok::<U256, bool>(U256::from(10u128.pow(24)) * x / (U256::from(10u128.pow(24)) + x));
    let (rate, best) = largest(U256::from(10u64.pow(12)), U256::from(1u8) << 126usize, cp);
    assert!(rate > 0.99 && best < U256::from(10u128.pow(24)) && best > U256::from(10u128.pow(24) - 10u128.pow(21)));
    let (_, best) = largest(U256::from(10u64.pow(12)), U256::from(1u8) << 126usize, |x| if x < U256::from(10u64.pow(15)) { Ok(x) } else { Err(true) });
    assert_eq!(best, U256::MAX);
}

/// Whether a V2-family pair can be swapped at all: its code (an EIP-1167 clone's target's) holds the
/// four-argument swap entry, BrownFi's three-argument entry, or delegates (a proxy). The display-only pairs of factory 0xfc2e4da3
/// (252 with reserves, measured live and priced by revm, 11-17) have neither. Unread code: swappable.
fn swappable(rpc: &Rpc, b: u64, a: Address) -> bool {
    let code = |a: Address| rpc.call("eth_getCode", json!([a, hexn(b)])).ok().and_then(|v| alloy_primitives::hex::decode(v.as_str()?).ok());
    let Some(mut c) = code(a) else { return true };
    if c.len() == 45 && c.starts_with(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]) {
        let Some(t) = code(Address::from_slice(&c[10..30])) else { return true };
        c = t;
    }
    has_v2_swap_entry(&c)
}

fn has_v2_swap_entry(c: &[u8]) -> bool {
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            0xf4 => return true,
            // Ordinary V2 and the funded three-argument swap emitted by executor op 2A.
            0x63 if matches!(c.get(i + 1..i + 5), Some([0x02, 0x2c, 0x0d, 0x9f] | [0x6d, 0x9a, 0x64, 0x0a])) => return true,
            op @ 0x60..=0x7f => i += (op - 0x5f) as usize,
            _ => {}
        }
        i += 1;
    }
    false
}

#[test]
fn recognizes_both_executor_v2_swap_entries() {
    assert!(has_v2_swap_entry(&[0x63, 0x02, 0x2c, 0x0d, 0x9f, 0x14]));
    assert!(has_v2_swap_entry(&[0x63, 0x6d, 0x9a, 0x64, 0x0a, 0x14]));
    assert!(has_v2_swap_entry(&[0x60, 0x00, 0xf4]));
    assert!(!has_v2_swap_entry(&[0x00]));
    assert!(!has_v2_swap_entry(&[0x64, 0x63, 0x6d, 0x9a, 0x64, 0x0a]));
    assert!(!has_v2_swap_entry(&[0x60, 0xf4, 0x63, 0x6d, 0x9a]));
}

fn add(g: &mut Graph, seen: &mut HashMap<(Address, B256), u32>, q: Pool) -> Option<u32> {
    if let Some(&i) = seen.get(&(q.addr, q.id)) {
        if q.fam == Fam::Shark && g.pools[i as usize].fam == Fam::V3 {
            g.pools[i as usize].fam = Fam::Shark;
        }
        return None;
    }
    let i = g.add(q.clone());
    seen.insert((q.addr, q.id), i);
    Some(i)
}

fn curve(addr: Address) -> Pool {
    Pool { fam: Fam::Curve, addr, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 }
}

struct Found {
    seen: HashMap<(Address, B256), u32>,
    fac: HashMap<Address, u64>,
    regs: HashMap<Address, bool>,
}

/// Pools a discovery log adds, retried while a node call failed (an enumeration cut short would miss pools).
fn take(g: &mut Graph, f: &mut Found, rpc: &Rpc, b: u64, v: &Value, live: bool) -> Vec<u32> {
    node_failed();
    let mut out = take1(g, f, rpc, b, v, live);
    for _ in 0..5 {
        if !node_failed() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
        out.extend(take1(g, f, rpc, b, v, true));
    }
    out
}

fn take1(g: &mut Graph, f: &mut Found, rpc: &Rpc, b: u64, v: &Value, live: bool) -> Vec<u32> {
    if let Some(q) = decode(v) {
        return add(g, &mut f.seen, q).into_iter().collect();
    }
    let Some((e, pool)) = hint(v) else { return vec![] };
    let num = |d: Option<Vec<u8>>| d.filter(|d| d.len() >= 32).map(|d| U256::from_be_slice(&d[..32]).saturating_to::<u64>());
    match pool {
        None if live || !f.fac.contains_key(&e) => {
            let done = f.fac.get(&e).copied().unwrap_or(0);
            let cnt = num(ecall(rpc, b, e, &sel("pool_count()"))).unwrap_or(0).min(100_000);
            let out = (done..cnt).filter_map(|k| ecall(rpc, b, e, &[&sel("pool_list(uint256)")[..], &U256::from(k).to_be_bytes::<32>()].concat())).filter(|d| d.len() >= 32).filter_map(|d| add(g, &mut f.seen, curve(Address::from_slice(&d[12..32])))).collect();
            // the factory counts as enumerated only when every call answered
            if !node_failing() {
                f.fac.insert(e, cnt.max(done));
            }
            out
        }
        Some(p) => {
            let ok = *f.regs.entry(e).or_insert_with(|| ecall(rpc, b, e, &sel("address_provider()")).is_some_and(|d| d.len() >= 32 && d[12..32].iter().any(|&x| x != 0)));
            if ok { add(g, &mut f.seen, curve(p)).into_iter().collect() } else { vec![] }
        }
        None => vec![],
    }
}

fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("-h" | "--help")) {
        println!("graph — Robinhood Chain pool graph and cycle search");
        println!("Run without arguments to follow a compatible Nitro node.");
        println!("Set NODE_URL for RPC, REPLAY=parent:last for a bounded replay, and M2=1 to enable search.");
        println!("See engine/README.md for configuration.");
        return;
    }
    if let Some(w @ ("deploy" | "fund" | "sweep" | "send")) = std::env::args().nth(1).as_deref() {
        return send::owner_tx(&graph::Rpc::new(&node()), w, std::env::args().nth(2).as_deref());
    }
    cores(0);
    // (every keccak of up to 87 bytes is answered from a process-wide table where asked before: the search threads
    // spent 22% of their time hashing storage keys, 20M a minute, the same ticks, bins and mapping words block after
    // block; profile of 2026-11-19. 1M entries, 128 MiB)
    let _ = alloy_primitives::utils::init_keccak_cache(1 << 20);
    let default = std::panic::take_hook();
    // a panic outside a port: the engine stops cleanly (M2's search and M1's graph saved, `stop` says why) and systemd starts
    // it again within the node's 128 blocks, so it resumes in seconds instead of loading cold (run 183: 18 cold restarts);
    // a tool (any argument) aborts as before: it must never stop the running engine
    // a panic outside a port: the pool its thread computed for (`quote::at`) goes to state/panics.tsv and is isolated at
    // every later start (never paid twice; a panic outside per-pool code isolates nothing); M1 then saves and exits 70,
    // and systemd resumes it within the node's 128 blocks. The main thread (M1 itself) ends the process; the research
    // thread (comp) only logs; a tool (any argument) aborts as before, never stopping the running engine
    let engine = std::env::args().len() == 1;
    let replaying = std::env::var_os("REPLAY").is_some();
    let proof_fifo = if replaying {
        std::env::var("REPLAY_PROOF_FIFO").as_deref() == Ok("1")
    } else {
        std::env::var("M2_PROOF_FIFO").as_deref() != Ok("0")
    };
    search::PROOF_FIFO.store(engine && proof_fifo, Relaxed);
    search::ORDERED_FIFO.store(engine && std::env::var("M2_ORDERED").as_deref() == Ok("1"), Relaxed);
    if engine {
        let _ = fs::remove_file(work_dir().join("stop"));
        let mut sk = search::SKIP.write().unwrap();
        for l in fs::read_to_string(state("panics.tsv")).unwrap_or_default().lines() {
            let mut c = l.split('\t');
            if let (Some(Ok(a)), Some(Ok(id))) = (c.next().map(|x| x.parse::<Address>()), c.next().map(|x| x.parse::<B256>())) {
                if !a.is_zero() {
                    sk.insert((a, id));
                }
            }
        }
        eprintln!("{} pools isolated by earlier panics (state/panics.tsv)", sk.len());
    }
    std::panic::set_hook(Box::new(move |info| {
        if ports::IN_PORT.with(|x| x.get()) {
            eprintln!("port panic at {}", info.location().map_or(String::new(), |l| l.to_string()));
            return;
        }
        default(info);
        if !engine {
            std::process::abort();
        }
        let name = thread::current().name().unwrap_or("").to_string();
        // (nor a thread working on a foretold state)
        if name == "comp" || search::FORETOLD.get() {
            return;
        }
        let (a, id) = quote::CUR.with(|c| c.get()).unwrap_or_default();
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(state("panics.tsv")) {
            let _ = writeln!(f, "{a}\t{id}\t{name}\t{}\t{}", info.location().map_or(String::new(), |l| l.to_string()), ms());
        }
        PANIC.store(true, Relaxed);
    }));
    // memory watchdog: from 10 GiB (systemd stops the engine at 16) what each thread is doing, at every further GiB
    thread::spawn(|| {
        let cg = fs::read_to_string("/proc/self/cgroup").ok().and_then(|c| c.lines().find_map(|l| l.strip_prefix("0::").map(str::to_string)));
        let cap = cg.and_then(|p| fs::read_to_string(format!("/sys/fs/cgroup{p}/memory.max")).ok()).and_then(|v| v.trim().parse::<u64>().ok()).map_or(16, |b| b >> 30);
        let mut next = cap.saturating_sub(5).max(8);
        loop {
            let rss = fs::read_to_string("/proc/self/statm").ok().and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(0) * 4096 >> 30;
            if rss >= next {
                eprintln!("{} memory {rss} GiB: {:?}", ms(), search::DOING.lock().map(|d| d.values().cloned().collect::<Vec<_>>()).unwrap_or_default());
                // the largest mappings by resident size (one giant allocation or many small ones), at 10 and 14 GiB
                if rss + 6 == cap || rss + 2 == cap {
                    let mut maps: Vec<(u64, String)> = vec![];
                    let mut cur = String::new();
                    for l in fs::read_to_string("/proc/self/smaps").unwrap_or_default().lines() {
                        if l.contains('-') && !l.contains(':') || l.split_whitespace().next().is_some_and(|f| f.contains('-') && f.chars().next().is_some_and(|c| c.is_ascii_hexdigit())) {
                            cur = l.to_string();
                        } else if let Some(v) = l.strip_prefix("Rss:") {
                            maps.push((v.trim().trim_end_matches(" kB").trim().parse().unwrap_or(0), cur.clone()));
                        }
                    }
                    maps.sort_unstable_by(|a, b| b.0.cmp(&a.0));
                    eprintln!("{} memory {rss} GiB: {} mappings; largest by RSS (MB): {:?}", ms(), maps.len(), maps.iter().take(10).map(|(k, n)| (k >> 10, n.split_whitespace().take(1).chain(n.split_whitespace().skip(5)).collect::<Vec<_>>().join(" "))).collect::<Vec<_>>());
                }
                next = rss + 1;
            }
            // backpressure: from 2 GiB under the engine's memory cap (its cgroup's memory.max, else 16 GiB) the search,
            // evaluation and builder batches stop early, until 3 GiB under it (a full graph alone takes ~11 GiB)
            let was = search::PRESSURE.swap(if rss + 2 >= cap { true } else if rss + 3 < cap { false } else { search::PRESSURE.load(Relaxed) }, Relaxed);
            if was != search::PRESSURE.load(Relaxed) {
                eprintln!("{} memory {rss} GiB: pressure {}", ms(), if was { "off" } else { "on" });
                next = next.min(rss.max(10));
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let workspace = work_dir();
    let dir = workspace.join("logs").to_string_lossy().into_owned();
    fs::create_dir_all(&dir).unwrap();
    let open = |n: &str| OpenOptions::new().create(true).append(true).open(format!("{dir}/{n}")).unwrap();
    prof::start(format!("{dir}/prof.tsv"));
    let mut trace_log = (std::env::var("M1_TRACE").as_deref() == Ok("1")).then(|| open("m1-trace.tsv"));
    let mut ingress_log = trace_log.as_ref().map(|_| open("m1-ingress.tsv"));
    let (mut blocks, mut checks, mut bads, mut rejects, mut sum) = (open("blocks.tsv"), open("checks.tsv"), open("bad.tsv"), open("rejects.tsv"), open("sync.log"));
    let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|x| x.parse().ok()).unwrap_or(d);
    let (limit, threads) = (env("LIMIT", usize::MAX), env("THREADS", 4));
    // a tool may read another node (NODE_URL: archive state while ours catches up); the engine reads only its own
    // REPLAY=P:E[:ms] (a past span, from the full state our node kept at block P; NODE_URL: the replay proxy, which serves
    // the span's traces and its words as they were): blocks come from a clock, one every `ms` (100), and nothing is
    // measured, probed or checked against the node (it holds no state of the span)
    let ready_five = std::env::var("REPLAY_M2_READY_FIVE").as_deref() == Ok("1");
    let replay: Option<(u64, u64, u64)> = std::env::var("REPLAY").ok().and_then(|s| {
        if ready_five { return replay_five::parse_span(&s); }
        let v: Vec<u64> = s.split(':').filter_map(|x| x.parse().ok()).collect();
        (v.len() >= 2).then(|| (v[0], v[1], v.get(2).copied().unwrap_or(100)))
    });
    if ready_five {
        let (parent, last, _) = replay.expect("prepared fives require REPLAY=parent:last[:pace_ms]");
        assert!(engine && std::env::var("REPLAY_BATCH").as_deref() == Ok("5")
                && std::env::var("M2").as_deref() == Ok("1"), "prepared fives require M2=1 and REPLAY_BATCH=5");
        assert!(conf("m2.conf").get("every").is_some_and(|s| s == "1"), "prepared fives require every=1");
        replay_five::RUN.set(replay_five::Run::new(parent, last)).ok().unwrap();
    }
    let node_url = node();
    let rpc = Rpc::new(&node_url);
    let l1_sel = format!("0x{}", alloy_primitives::hex::encode(sel("getL1BaseFeeEstimate()")));
    quote::INLINE.store(std::env::var("INLINE").map_or(true, |v| v != "0"), std::sync::atomic::Ordering::Relaxed);
    let mut g = Graph::default();
    let mut found = Found { seen: HashMap::new(), fac: HashMap::new(), regs: HashMap::new() };
    // the node can refuse connections for a few seconds (seen at restarts): wait up to a minute for it
    let start = if let Some(r) = replay { r.0 } else { (0..60)
        .find_map(|k| {
            if k > 0 {
                thread::sleep(Duration::from_secs(1));
            }
            rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok())
        })
        .expect("node unreachable for a minute") };
    if std::env::args().nth(1).as_deref() == Some("inventory") {
        // every pool not priced by an exact model (revm, or no model learned), grouped by what decides its code: the hook
        // (V4), else the factory it reports, else its code hash (state/inventory.tsv)
        let g = Graph::load(&state("graph.bin")).expect("graph.bin");
        let mut s = Search::new(std::iter::empty());
        s.restore(&g, &state("search.bin")).expect("search.bin");
        let class = |e: &search::Edge| if !e.live { 0 } else if e.r.is_infinite() { 1 } else if e.r == 0.0 { 2 } else { 3 };
        let ps: Vec<u32> = (0..g.pools.len() as u32).filter(|&p| g.pools[p as usize].tokens.len() >= 2 && !s.info.get(&p).is_some_and(|f| f.native || f.port)).collect();
        // one eth_call per 400 addresses: factory() each, and the code hash of each (EXTCODEHASH over the calldata words)
        let hashes = |addrs: &[Address]| -> Vec<B256> {
            // for (i = 0; i < calldatasize; i += 32) mstore(i, extcodehash(calldataload(i))); return(0, calldatasize)
            let prog = "0x60005b8036111560155780353f81526020016002565b366000f3";
            addrs.chunks(400).flat_map(|ch| {
                let data: String = ch.iter().map(|a| alloy_primitives::hex::encode(a.into_word())).collect();
                let r = rpc.call("eth_call", json!([{"to": "0x00000000000000000000000000000000000c0de1", "data": format!("0x{data}")}, "latest", {"0x00000000000000000000000000000000000c0de1": {"code": prog}}]));
                let b = r.ok().and_then(|v| alloy_primitives::hex::decode(v.as_str()?.trim_start_matches("0x")).ok()).unwrap_or_default();
                (0..ch.len()).map(move |i| b.get(i * 32..i * 32 + 32).map(B256::from_slice).unwrap_or_default()).collect::<Vec<_>>()
            }).collect()
        };
        let factory = |addrs: &[Address]| -> Vec<Option<Address>> {
            addrs.chunks(400).flat_map(|ch| {
                let calls = ch.iter().map(|a| ("eth_call", json!([{"to": a, "data": "0xc45a0155"}, "latest"]))).collect();
                let r = rpc.batch(calls).unwrap_or_default();
                (0..ch.len()).map(move |i| r.get(i).and_then(|v| v.as_str()).filter(|x| x.len() == 66).and_then(|x| x.parse::<B256>().ok()).map(Address::from_word).filter(|a| !a.is_zero())).collect::<Vec<_>>()
            }).collect()
        };
        let (v4, other): (Vec<u32>, Vec<u32>) = ps.iter().partition(|&&p| g.pools[p as usize].fam == Fam::V4);
        let hooks: Vec<Address> = v4.iter().map(|&p| Address::from_word(g.pools[p as usize].arg(2))).collect();
        let hh = hashes(&hooks);
        let oa: Vec<Address> = other.iter().map(|&p| g.pools[p as usize].addr).collect();
        let (fs, oh) = (factory(&oa), hashes(&oa));
        // group -> (pools, with a useful edge, edges by class [dead, open, cap, rated], example)
        let mut groups: std::collections::BTreeMap<(String, String, String), (usize, usize, [usize; 4], String)> = Default::default();
        let mut each = File::create(state("inventory_pools.tsv")).unwrap();
        let mut add = |p: u32, key: String| {
            let (pl, f) = (&g.pools[p as usize], s.info.get(&p));
            let model = match f { None => "unlearned", Some(f) if !f.ok => "unquotable", Some(_) => "revm" };
            let _ = writeln!(each, "{:?}\t{model}\t{key}\t{}\t{}\t{}\t{}", pl.fam, pl.addr, pl.id, pl.tokens.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(","), s.of_pool(p).iter().filter(|x| x.live && x.k > 0.0).count());
            let e = groups.entry((format!("{:?}", pl.fam), model.to_string(), key)).or_insert((0, 0, [0; 4], format!("{} {}", pl.addr, pl.id)));
            e.0 += 1;
            let es: Vec<search::Edge> = s.of_pool(p);
            e.1 += es.iter().any(|x| x.live && x.k > 0.0) as usize;
            es.iter().for_each(|x| e.2[class(x)] += 1);
        };
        for (k, &p) in v4.iter().enumerate() {
            let bits = U256::from_be_bytes(g.pools[p as usize].arg(2).0) & U256::from(0x3fffu32);
            add(p, format!("hook {} code {} bits {:014b}", hooks[k], hh[k], bits.to::<u32>()));
        }
        for (k, &p) in other.iter().enumerate() {
            add(p, fs[k].map_or(format!("code {}", oh[k]), |f| format!("factory {f}")));
        }
        let mut rows: Vec<_> = groups.into_iter().collect();
        rows.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(b.1.0.cmp(&a.1.0)));
        let mut out = File::create(state("inventory.tsv")).unwrap();
        writeln!(out, "family\tmodel\tgroup\tpools\tpools_with_useful_edge\tedges_dead\tedges_open\tedges_cap_only\tedges_rated\texample").unwrap();
        for ((fam, model, key), (n, u, c, ex)) in &rows {
            writeln!(out, "{fam}\t{model}\t{key}\t{n}\t{u}\t{}\t{}\t{}\t{}\t{ex}", c[0], c[1], c[2], c[3]).unwrap();
        }
        let mut by: std::collections::BTreeMap<(String, String), (usize, usize, usize)> = Default::default();
        for ((fam, model, _), (n, u, _, _)) in &rows {
            let e = by.entry((fam.clone(), model.clone())).or_default();
            (e.0, e.1, e.2) = (e.0 + 1, e.1 + n, e.2 + u);
        }
        for ((fam, model), (gs, n, u)) in by {
            println!("{fam}\t{model}\tgroups {gs}\tpools {n}\twith useful edge {u}");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("dfsstat") {
        // the search over each of the last BLOCKS blocks' changed pools, on the saved graph and search state: steps and
        // candidates per start token, and the bound classes of the candidates' edges (what keeps prefixes from being
        // pruned); DROP=cap,e1,... takes edges of those classes out first (what-if)
        let mut g = Graph::load(&state("graph.bin")).expect("graph.bin");
        let mut s = Search::new(std::iter::empty());
        s.restore(&g, &state("search.bin")).expect("search.bin");
        s.tune(env("HOPS", 3), env("UNBOUNDED", 0) != 0, env("EXOTIC", 1) != 0, env("START_MILLI_ETH", 1000) as f64 / 1e3, env("QUOTA", 50_000_000) as u64);
        // REBOUND=native: native pools bounded again with the current code (state: the snapshot, then the node's head)
        // REBOUND=all: every pool built again as the builder does after a restore (ports validated again, bounds remade)
        if std::env::var("REBOUND").as_deref() == Ok("native") {
            let t = Instant::now();
            let ps: Vec<u32> = s.info.iter().filter(|x| x.1.native).map(|x| *x.0).collect();
            s.rebound(&g, &rpc, header(&rpc, start).expect("header"), &ps, env("THREADS", 2));
            println!("rebound {} native pools in {} s", ps.len(), t.elapsed().as_secs());
        } else if let Ok(w @ ("all" | "models")) = std::env::var("REBOUND").as_deref() {
            // models: only pools priced by native math or a port (revm pools keep their snapshot bounds)
            let (t, ps) = (Instant::now(), s.pools().into_iter().filter(|p| w == "all" || s.info.get(p).is_some_and(|f| f.native || f.port)).collect::<Vec<u32>>());
            let ported = s.info.values().filter(|f| f.port).count();
            for second in [false, true] {
                let ps: Vec<u32> = if second { ps.iter().copied().filter(|p| s.info.get(p).is_some_and(|f| !f.native && !f.port)).collect() } else { ps.clone() };
                for ch in ps.chunks(4096) {
                    let h = header(&rpc, rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).unwrap_or(start)).expect("header");
                    s.rebuild(&g, &rpc, h, ch, second);
                }
            }
            println!("rebuilt {} pools in {} s; ports {ported} before, {} after", ps.len(), t.elapsed().as_secs(), s.info.values().filter(|f| f.port).count());
        }
        let class = |e: &search::Edge| if e.r.is_infinite() { "open" } else if e.r == 0.0 { "cap" } else if e.q > 0.0 { "curve" } else if e.c == 0.0 { "core" } else { "e1" };
        // HOT=1: prices, each edge's excess against them, and the edges whose excess could pay a share of a cycle's gas
        if std::env::var("HOT").is_ok() {
            let t = Instant::now();
            s.grow_prices();
            let p = s.price.clone();
            let fee = header(&rpc, start).expect("header").fee as f64;
            let theta = 8_200.0 * fee;
            let us_p = t.elapsed().as_micros();
            let t = Instant::now();
            let xs: Vec<(f64, u32)> = s.edges.iter().enumerate().filter(|(_, e)| e.live && e.k > 0.0).map(|(i, _)| (s.excess(i as u32, &p), i as u32)).collect();
            let us_x = t.elapsed().as_micros();
            let mut by: std::collections::BTreeMap<(bool, &str), (usize, usize)> = Default::default();
            for &(x, e) in &xs {
                let ed = s.edges[e as usize];
                let v = by.entry((s.exotic(&g, ed.p), class(&ed))).or_default();
                (v.0, v.1) = (v.0 + 1, v.1 + (x > theta) as usize);
            }
            println!("prices: {} of {} tokens in {us_p} us; excess of {} edges in {us_x} us; theta {theta:.3e} wei", p.iter().filter(|&&x| x > 0.0).count(), p.len(), xs.len());
            for ((ex, c), (n, h)) in &by {
                println!("  {} {c}: edges {n} hot {h}", if *ex { "exotic" } else { "two-constant" });
            }
            for t in std::env::var("TOKEN").unwrap_or_default().split(',').filter_map(|x| x.parse::<Address>().ok()) {
                println!("price path of {t}:");
                s.price_path(&g, t).iter().for_each(|l| println!("    {l}"));
            }
            // EXO=0|1: only two-constant / exotic edges in the list
            let exo = std::env::var("EXO").ok().map(|v| v == "1");
            let mut hot: Vec<&(f64, u32)> = xs.iter().filter(|x| x.0 > theta && x.0.is_finite() && exo.is_none_or(|w| s.exotic(&g, s.edges[x.1 as usize].p) == w)).collect();
            let mut dev: Vec<f64> = hot.iter().map(|&&(_, e)| { let ed = s.edges[e as usize]; ed.r * p[ed.b as usize] / p[ed.a as usize].max(1e-300) }).collect();
            dev.sort_by(|a, b| a.total_cmp(b));
            if !dev.is_empty() {
                println!("  normalized rate of listed hot edges: p10 {:.4} p50 {:.4} p90 {:.4} p99 {:.4}", dev[dev.len() / 10], dev[dev.len() / 2], dev[dev.len() * 9 / 10], dev[dev.len() * 99 / 100]);
            }
            hot.sort_by(|a, b| b.0.total_cmp(&a.0));
            for &&(x, e) in hot.iter().take(env("SHOW", 0)) {
                let ed = s.edges[e as usize];
                let f = s.info.get(&ed.p).copied().unwrap_or_default();
                println!("  excess {:.3e} ETH {} {:?}{} exotic {} {} {}->{} c {:.3e} r {:.4e} k {:.3e} q {:.3e} prices {:.3e} {:.3e}", x / 1e18, class(&ed), g.pools[ed.p as usize].fam, if f.native { "n" } else if f.port { "p" } else { "" }, s.exotic(&g, ed.p), g.pools[ed.p as usize].addr, s.tok[ed.a as usize], s.tok[ed.b as usize], ed.c, ed.r, ed.k, ed.q, p[ed.a as usize], p[ed.b as usize]);
            }
        }
        // FANOUT=1: the mirrored slots read by the most pools, and how many of the last BLOCKS blocks wrote each (a write
        // marks every pool reading it changed)
        if std::env::var("FANOUT").is_ok() {
            let mut top: Vec<(usize, (Address, B256))> = g.more.iter().map(|(k, v)| (v.len() + 1, *k)).filter(|x| x.0 >= 20).collect();
            top.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            let keys: HashSet<(Address, B256)> = top.iter().take(400).map(|x| x.1).collect();
            let head = rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).unwrap_or(start);
            let mut hits: HashMap<(Address, B256), usize> = HashMap::new();
            for b in head + 1 - env("BLOCKS", 20) as u64..=head {
                for (a, k, _) in diff(&rpc, b).map(|w| w.concat()).unwrap_or_default() {
                    if keys.contains(&(a, k)) {
                        *hits.entry((a, k)).or_default() += 1;
                    }
                }
            }
            let fam = |p: u32| format!("{:?}", g.pools[p as usize].fam);
            for (n, (a, k)) in top.iter().take(400).filter(|x| hits.contains_key(&x.1)).take(30) {
                let home = g.slots.get(&(*a, *k)).map_or(String::new(), |e| fam(e.1));
                let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
                for &p in &g.more[&(*a, *k)] {
                    let f = s.info.get(&p).copied().unwrap_or_default();
                    *kinds.entry(format!("{}{}", fam(p), if f.native { "n" } else if f.port { "p" } else { "" })).or_default() += 1;
                }
                println!("{n} pools\twritten in {} blocks\t{a} {k}\thome {home}\tsharers {kinds:?}", hits[&(*a, *k)]);
            }
            return;
        }
        let (drop, pools) = (std::env::var("DROP").unwrap_or_default(), std::env::var("DROPPOOL").unwrap_or_default().to_lowercase());
        for e in s.edges.iter_mut().filter(|e| drop.split(',').any(|d| d == class(e)) || pools.contains(&format!("{:?}", g.pools[e.p as usize].addr).to_lowercase())) {
            e.live = false;
        }
        // the blocks searched: the last BLOCKS up to the head now (the node keeps state for recent blocks only)
        let start = rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).unwrap_or(start);
        let fee = header(&rpc, start).expect("header").fee;
        let (mut weakest, mut by_edge) = (std::collections::BTreeMap::<String, usize>::new(), HashMap::<u32, usize>::new());
        for b in start + 1 - env("BLOCKS", 5) as u64..=start {
            let Ok(w) = diff(&rpc, b) else { continue };
            let ch = g.apply(b, &w.concat());
            // FEAS=1: how many candidates survive once every edge has its envelope, and how many of those pay (thresh=THRESH0)
            if std::env::var("FEAS").is_ok() {
                s.thresh = env("THRESH0", 20_000_000_000_000u64 as usize) as f64;
                let h = header(&rpc, b).expect("header");
                // the validated ports, as the builder registers them after a restore (once)
                if b == start + 1 - env("BLOCKS", 5) as u64 {
                    let m = quote::Mirror::new(&g, &rpc, h, &s.code);
                    let ps: Vec<(u32, quote::Info)> = s.info.iter().filter(|x| x.1.port).map(|(&p, &f)| (p, f)).collect();
                    let n = ps.iter().filter(|(p, f)| ports::register(&m, &g.pools[*p as usize], f)).count();
                    println!("  registered {n} of {} ports", ps.len());
                }
                println!("  feas block {b} changed {}: {}", ch.len(), s.feasibility(&g, &rpc, h, &ch, env("L1U", 0) as f64));
                s.thresh = 0.0;
                continue;
            }
            // THRESH=w1,w2,...: the search for cycles netting more than each threshold (wei), on this block
            for th in std::env::var("THRESH").unwrap_or_default().split(',').filter_map(|x| x.parse::<f64>().ok()) {
                s.thresh = th;
                let t = Instant::now();
                let (r, steps, cut) = s.dfsstat(&g, &ch, fee, env("QUOTA", 50_000_000) as u64);
                let unrated = r.iter().filter(|c| c.2.iter().any(|&e| !(s.edges[e as usize].r > 0.0 && s.edges[e as usize].r.is_finite()))).count();
                println!("  thresh {th:.0e} wei ms {} steps {steps} cut {cut} candidates {} unrated {unrated}", t.elapsed().as_millis(), r.len());
            }
            s.thresh = 0.0;
            let t = Instant::now();
            let (r, steps, cut) = s.dfsstat(&g, &ch, fee, env("QUOTA", 50_000_000) as u64);
            let unrated = r.iter().filter(|c| c.2.iter().any(|&e| !(s.edges[e as usize].r > 0.0 && s.edges[e as usize].r.is_finite()))).count();
            println!("block {b} changed {} ms {} steps {steps} cut {cut} candidates {} (unrated {unrated}, cut {}) starts {}", ch.len(), t.elapsed().as_millis(), r.len(), s.ucut.load(std::sync::atomic::Ordering::Relaxed), r.iter().map(|c| c.1).collect::<HashSet<u32>>().len());
            // COMPARE=1: the frontier walk on the same block (the margin join must keep exactly its candidates)
            if env("COMPARE", 0) != 0 {
                s.nojoin = true;
                let t = Instant::now();
                let (w, wsteps, wcut) = s.dfsstat(&g, &ch, fee, env("QUOTA", 50_000_000) as u64);
                s.nojoin = false;
                let (jset, wset): (HashSet<(u32, &Vec<u32>)>, HashSet<(u32, &Vec<u32>)>) = (r.iter().map(|c| (c.1, &c.2)).collect(), w.iter().map(|c| (c.1, &c.2)).collect());
                println!("  walk ms {} steps {wsteps} cut {wcut} candidates {} | walk-only {} join-only {}", t.elapsed().as_millis(), w.len(), wset.difference(&jset).count(), jset.difference(&wset).count());
                for (st, es) in wset.difference(&jset).take(5) {
                    println!("    walk-only start {} edges {:?}", s.tok[*st as usize], es.iter().map(|&e| { let ed = s.edges[e as usize]; (class(&ed), g.pools[ed.p as usize].addr, ed.c, ed.r, ed.k, ed.q) }).collect::<Vec<_>>());
                }
            }
            // the largest bounds valued in wei: each edge's family, model, bound class and (c, r, k, q)
            let mut all: Vec<(f64, u32, &Vec<u32>)> = r.iter().map(|c| (c.0 * s.price[c.1 as usize], c.1, &c.2)).collect();
            all.sort_by(|a, b| b.0.total_cmp(&a.0));
            for (u, st, es) in all.iter().take(env("SHOW", 0)) {
                println!("  bound {u:.4e} wei start {}", s.tok[*st as usize]);
                for &e in es.iter() {
                    let ed = s.edges[e as usize];
                    let f = s.info.get(&ed.p).copied().unwrap_or_default();
                    println!("    {} {:?}{} {} {}->{} c {:.3e} r {:.4e} k {:.3e} q {:.3e} changed {}", class(&ed), g.pools[ed.p as usize].fam, if f.native { "n" } else if f.port { "p" } else { "" }, g.pools[ed.p as usize].addr, s.tok[ed.a as usize], s.tok[ed.b as usize], ed.c, ed.r, ed.k, ed.q, ch.contains(&ed.p));
                }
            }
            for (_, _, es) in &r {
                let rank = |c: &str| ["curve", "core", "e1", "cap", "open"].iter().position(|x| *x == c).unwrap_or(9);
                *weakest.entry(es.iter().map(|&e| class(&s.edges[e as usize])).max_by_key(|c| rank(c)).unwrap_or("-").to_string()).or_default() += 1;
                es.iter().for_each(|&e| *by_edge.entry(e).or_default() += 1);
            }
        }
        println!("candidates by weakest edge class: {weakest:?}");
        let mut top: Vec<(usize, u32)> = by_edge.into_iter().map(|(e, n)| (n, e)).collect();
        top.sort_unstable_by(|a, b| b.cmp(a));
        for (n, e) in top.into_iter().take(40) {
            let ed = s.edges[e as usize];
            let (p, f) = (&g.pools[ed.p as usize], s.info.get(&ed.p).copied().unwrap_or_default());
            println!("{n}\t{}\t{:?}{}\t{} {}\t{} -> {}\tc {:.3e} r {:.3e} k {:.3e} q {:.3e}", class(&ed), p.fam, if f.native { "n" } else if f.port { "p" } else { "" }, p.addr, p.id, s.tok[ed.a as usize], s.tok[ed.b as usize], ed.c, ed.r, ed.k, ed.q);
        }
        return;
    }
    // the last run's graph, saved when it stopped (deploy): resumed if the node still holds every block since (it keeps
    // 128 blocks of state), discovery then adds only pools it did not have
    let live_checkpoint = engine && replay.is_none();
    let mut previous_hash: Option<(u64, B256)> = None;
    let saved_graph = if live_checkpoint {
        Graph::load_checkpoint(&state("graph.bin"))
    } else {
        Graph::load(&state("graph.bin")).map(|graph| (graph, None))
    };
    if live_checkpoint && m1_chain::enabled() && !saved_graph.as_ref().is_some_and(|(_,h)|h.is_some()) {
        m1_chain::strict::<()>(Err(std::io::Error::other("verified cursor checkpoint required at startup")));
    }
    // A displaced checkpoint can be behind the new head. Admit its replacement
    // at the old height, then account for every successor individually.
    let start=if live_checkpoint && m1_chain::enabled() {
        saved_graph.as_ref().map_or(start,|(g,_)|g.block.min(start))
    } else {start};
    let resumed = match saved_graph.filter(|(s, _)| replay.is_some() || (s.block <= start && start - s.block <= 3000)) {
        Some((sg, anchor)) => {
            g = sg;
            found.seen = g.pools.iter().enumerate().map(|(i, p)| ((p.addr, p.id), i as u32)).collect();
            let resume = !live_checkpoint || resume_checkpoint(&mut g, anchor, start, |h| startup_checkpoint_hash(&rpc, h));
            if resume { previous_hash = anchor.map(|hash| (g.block, hash)); }
            resume
        }
        None => false,
    };
    if live_checkpoint && !resumed {
        if m1_chain::enabled() {
            g.reset(start);
            g.cls.fill(0);
            g.meas.fill([0.0;4]);
        }
        previous_hash = Some((start, startup_checkpoint_hash(&rpc, start)));
    }
    let mut from = u64::MAX;
    for e in fs::read_dir(format!("{home}/discovery")).unwrap().flatten() {
        let path = e.path();
        match path.extension().and_then(|x| x.to_str()) {
            Some("jsonl") => {
                for l in BufReader::new(File::open(&path).unwrap()).lines().map_while(Result::ok) {
                    if let Ok(v) = serde_json::from_str::<Value>(&l) {
                        take(&mut g, &mut found, &rpc, start, &v, false);
                    }
                }
            }
            Some("next") => from = from.min(fs::read_to_string(&path).unwrap_or_default().trim().parse().unwrap_or(u64::MAX)),
            _ => {}
        }
    }
    for (name, fam) in [("virtu_pairs", Fam::Virtu), ("woofi_wooswap", Fam::Woofi), ("psm3_swap", Fam::Psm3), ("wombat_swap", Fam::Wombat), ("saddle_tokenswap", Fam::Saddle), ("well_events", Fam::Well), ("curve_registry_pooladded", Fam::Curve)] {
        for l in fs::read_to_string(format!("{home}/discovery/venues/{name}.tsv")).unwrap_or_default().lines() {
            let c: Vec<&str> = l.split('\t').collect();
            let (Some(Ok(e)), t1) = (c.first().map(|x| x.parse::<Address>()), c.get(1).and_then(|x| x.parse::<B256>().ok())) else { continue };
            if fam == Fam::Curve {
                let log = json!({"address": e, "topics": [alloy_primitives::keccak256(REGISTRY[1]), t1], "data": "0x", "blockNumber": "0x0"});
                take(&mut g, &mut found, &rpc, start, &log, false);
            } else {
                add(&mut g, &mut found.seen, Pool { fam, addr: e, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
            }
        }
    }
    // a resumed graph knows every pool up to its block, and the loop takes discovery logs from each block after it
    let mut b = if resumed { start + 1 } else { from };
    while b <= start {
        let e = (b + 9_999).min(start);
        match rpc.call("eth_getLogs", json!([{"fromBlock": hexn(b), "toBlock": hexn(e), "topics": [topics()]}])) {
            Ok(r) => {
                for v in r.as_array().into_iter().flatten() {
                    take(&mut g, &mut found, &rpc, start, v, true);
                }
                b = e + 1;
            }
            Err(x) => {
                let _ = writeln!(sum, "{} catch-up logs {b}-{e}: {x}", ms());
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
    if std::env::args().nth(1).as_deref() == Some("dump") {
        let mut f = File::create(format!("{home}/discovery/pools.tsv")).unwrap();
        for p in &g.pools {
            writeln!(f, "{:?}\t{}\t{}\t{}\t{}", p.fam, p.addr, p.hub, p.id, p.tokens.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(",")).unwrap();
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("quotetest") {
        let mut by: HashMap<String, Vec<u32>> = HashMap::new();
        for (i, p) in g.pools.iter().enumerate() {
            by.entry(format!("{:?}", p.fam)).or_default().push(i as u32);
        }
        let mut s = ms() | 1;
        let mut names: Vec<&String> = by.keys().collect();
        names.sort();
        let code = HashMap::new();
        for name in names {
            if std::env::var("QFAM").is_ok_and(|f| f != *name) {
                continue;
            }
            let v = &by[name];
            let (mut same, mut diff, mut none, mut us, mut nq) = (0, 0, 0, 0u128, 0u128);
            let (mut nsame, mut ndiff, mut nus, mut nn, mut nex, mut nf, mut rf) = (0, 0, 0u128, 0u128, String::new(), 0, 0);
            let mut ex = String::new();
            let only = std::env::var("QPOOL").ok().map(|x| x.to_lowercase());
            let pick: Vec<u32> = v.iter().copied().filter(|&p| only.as_ref().is_none_or(|o| o.split(',').any(|o| format!("{} {}", g.pools[p as usize].addr, g.pools[p as usize].id).to_lowercase().contains(o)))).collect();
            for k in 0..env("TESTN", 6).min(pick.len()) {
                let pi = if only.is_some() { pick[k] } else { pick[(xs(&mut s) % pick.len() as u64) as usize] };
                let (calls, toks) = probes(&g.pools[pi as usize], &rpc, start);
                let (all, _) = run(&rpc, start, &calls);
                let mut g2 = Graph::default();
                let mut p = g.pools[pi as usize].clone();
                if toks.len() >= 2 {
                    p.tokens = toks;
                }
                let q = g2.add(p.clone());
                g2.block = start;
                g2.merge(q, start, &all, &mut vec![], &mut vec![]);
                g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
                let h = header(&rpc, start).expect("header");
                let mm = quote::Mirror::new(&g2, &rpc, h, &code);
                let mut mn = quote::Mirror::new(&g2, &rpc, h, &code);
                mn.node = true;
                let f = quote::learn(&mm, &p);
                let fr = quote::Info { native: false, port: false, ..f };
                for (i, j) in [(0usize, 1usize), (1, 0)] {
                    if p.tokens.len() < 2 {
                        continue;
                    }
                    let d = quote::dec_of(&mm, p.tokens[i]);
                    for e in [d.saturating_sub(3), d, d + 2] {
                        let x = U256::from(10u8).pow(U256::from(e));
                        let t = std::time::Instant::now();
                        let a = quote::quote(&mm, &p, &fr, i, j, x);
                        us += t.elapsed().as_micros();
                        nq += 1;
                        let b = quote::quote(&mn, &p, &fr, i, j, x);
                        if f.native || f.port {
                            // a fresh mirror: the model reads only what the load holds (absent words of a bitmap span are
                            // zero) and fetches the rest, counted
                            let mf = quote::Mirror::new(&g2, &rpc, h, &code);
                            let t = std::time::Instant::now();
                            let c = quote::quote(&mf, &p, &f, i, j, x);
                            (nus, nn, nf) = (nus + t.elapsed().as_nanos(), nn + 1, nf + mf.got.borrow().len());
                            if c == a { nsame += 1 } else { ndiff += 1; if nex.is_empty() { nex = format!(" NATIVE-DIFF {} {i}->{j} x=1e{e} native {c:?} revm {a:?}", p.addr); } }
                        }
                        match (a, b) {
                            (Some(a), Some(b)) if a == b => same += 1,
                            (None, None) => none += 1,
                            _ => {
                                diff += 1;
                                if ex.is_empty() {
                                    ex = format!("{} {i}->{j} x=1e{e} revm {a:?} node {b:?} info {f:?}", p.addr);
                                }
                            }
                        }
                    }
                }
                rf += mm.got.borrow().len();
            }
            println!("{name:8} pools {:>6} quotes same {same:>3} differ {diff:>3} both-none {none:>3} revm us/quote {:>6} | native=revm {nsame} differ {ndiff} native ns/quote {} fetched {nf} | revm fetched {rf}  {ex}{nex}", v.len(), us / nq.max(1), nus / nn.max(1));
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("coverage") {
        // COVER file: fam<TAB>address<TAB>id per line; prints which model prices each pool and whether it equals revm
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        let (mut by, mut seen) = (HashMap::<String, [u32; 5]>::new(), HashSet::new());
        for l in fs::read_to_string(std::env::var("COVER").unwrap_or_default()).unwrap_or_default().lines() {
            let c: Vec<&str> = l.split('\t').collect();
            let (Some(a), Some(id)) = (c.get(1).and_then(|x| x.parse::<Address>().ok()), c.get(2).and_then(|x| x.parse::<B256>().ok())) else { continue };
            let Some(pi) = (0..g.pools.len()).find(|&p| g.pools[p].addr == a && (id.is_zero() || g.pools[p].id == id)) else { continue };
            if !seen.insert(pi) {
                continue;
            }
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut g2 = Graph::default();
            g2.block = start;
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p.clone());
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            let mm = quote::Mirror::new(&g2, &rpc, h, &code);
            let f = quote::learn(&mm, &g2.pools[q as usize]);
            let fr = quote::Info { native: false, port: false, ..f };
            let quotable = p.tokens.len() >= 2 && (0..2).any(|i| quote::quote(&mm, &g2.pools[q as usize], &fr, i, 1 - i, U256::from(10u8).pow(U256::from(quote::dec_of(&mm, p.tokens[i]).saturating_sub(3)))).is_some());
            let model = if f.native { 0 } else if f.port { 1 } else if !quotable { 3 } else { 2 };
            let e = by.entry(format!("{:?}", p.fam)).or_default();
            e[model] += 1;
            e[4] += 1;
            println!("{:?}\t{}\t{}\t{}\tshape{}\t{}", p.fam, p.addr, p.id, ["native", "port", "REVM", "dead"][model], f.shape, if p.fam == Fam::V4 { format!("hook {}", Address::from_word(p.arg(2))) } else { String::new() });
        }
        let mut v: Vec<_> = by.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1[4]));
        for (fam, c) in v {
            println!("SUMMARY {fam:9} active {:5} native {:5} port {:5} revm-only {:5} unquotable {:5}", c[4], c[0], c[1], c[2], c[3]);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("porttest") {
        // QPOOL: addresses; each pool's model (native or port) against revm on the node, every direction, sizes 10^(k/4)
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        for o in std::env::var("QPOOL").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut g2 = Graph::default();
            g2.block = start;
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p.clone());
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            m.quota.set(4096);
            let mut mn = quote::Mirror::new(&g2, &rpc, h, &code);
            mn.node = true;
            let f = quote::learn(&m, &p);
            println!("{:?} {} native {} port {} tokens {:?}", p.fam, p.addr, f.native, f.port, p.tokens);
            // PCALL: [address:]calldata,... - each call on the mirror and on the node
            for c in std::env::var("PCALL").unwrap_or_default().split(',').filter(|c| !c.is_empty()) {
                let (to, cd) = c.split_once(':').map_or((p.addr, c), |(a, d)| (a.parse().unwrap_or(p.addr), d));
                let d = alloy_primitives::hex::decode(cd.trim_start_matches("0x")).unwrap_or_default();
                println!("  call {c}: mirror {:?}\n    node   {:?}", quote::view(&m, to, d.clone()).map(alloy_primitives::hex::encode), quote::view(&mn, to, d).map(alloy_primitives::hex::encode));
            }
            // sizes per decade (PSTEP); the node's value is labelled by its source: R real swap on our own funds,
            // P real swap on a PoolManager borrow, V the family's quote call (view or simulation), U unverified (node
            // or state unavailable), G the real swap needs more gas than a transaction may use. Differences count only
            // between verified values (U on either side and G are counted apart).
            let step = std::env::var("PSTEP").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(4).max(1);
            let (mut same, mut diff, mut src, mut unver, mut gas) = ([0u32; 2], [0u32; 3], [0u32; 6], 0u32, 0u32);
            for i in 0..p.tokens.len() {
                for j in (0..p.tokens.len()).filter(|&j| j != i) {
                    let d = quote::dec_of(&m, p.tokens[i]);
                    for k in 0..step * (d + 7) {
                        let x = U256::from(10f64.powf(k as f64 / step as f64) as u128);
                        m.src.set(0);
                        let a = quote::quote(&m, &p, &f, i, j, x);
                        let ma = m.src.get() == 4;
                        let b = quote::quote(&mn, &p, &quote::Info { native: false, port: false, ..f }, i, j, x);
                        let l = mn.src.get().min(5) as usize;
                        src[l] += 1;
                        let tag = match (a, b) {
                            _ if ma || l == 4 => {
                                unver += 1;
                                "  (unverified)"
                            }
                            (_, None) if l == 5 => {
                                gas += 1;
                                "  (exceeds the gas cap)"
                            }
                            (x, y) if x == y => {
                                same[x.is_some() as usize] += 1;
                                ""
                            }
                            (None, Some(_)) => {
                                diff[0] += 1;
                                "  <-- DIFFERS"
                            }
                            (Some(_), None) => {
                                diff[1] += 1;
                                "  <-- DIFFERS"
                            }
                            _ => {
                                diff[2] += 1;
                                "  <-- DIFFERS"
                            }
                        };
                        if a.is_some() || b.is_some() || !tag.is_empty() {
                            println!("  {i}->{j} x {x}: model {a:?}{} node {b:?}/{}{tag}", if ma { "/U" } else { "" }, ["M", "R", "P", "V", "U", "G"][l]);
                        }
                    }
                }
            }
            println!("SUMMARY {:?} {} native {} port {} | equal quotes {} both-none {} | differ: model-none {} node-none {} values {} | over gas cap {} unverified {} | node source R {} P {} V {}", p.fam, p.addr, f.native, f.port, same[1], same[0], diff[0], diff[1], diff[2], gas, unver, src[1], src[2], src[3]);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("hooktest") {
        // QPOOL: V4 pools (id prefixes). Each one's swap as our own execution gets it (revm) beside the PoolManager's own
        // math at the stored LP fee, and what would make the two equal: an LP fee, a share of the output kept, a share of
        // the input kept (the forms a hook's fee takes). The evidence the learned hook models are built on.
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        for o in std::env::var("QPOOL").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| g.pools[p].fam == Fam::V4 && g.pools[p].id.to_string().to_lowercase().contains(o)) else { continue };
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut g2 = Graph::default();
            g2.block = start;
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p.clone());
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            m.quota.set(4096);
            let f = quote::learn(&m, &p);
            let fr = quote::Info { native: false, port: false, ..f };
            let s0 = quote::v4_slot0(&m, &p);
            let (lp0, hook) = (((s0 >> 208usize) & U256::from(0xffffffu32)).to::<u32>(), Address::from_word(p.arg(2)));
            let flags = u16::from_be_bytes([hook.0[18], hook.0[19]]) & 0x3fff;
            println!("V4 {} hook {hook} flags {flags:014b} key fee {} spacing {} stored lp fee {lp0} native {} port {} tokens {:?}", p.id, U256::from_be_bytes(p.arg(0).0), U256::from_be_bytes(p.arg(1).0), f.native, f.port, p.tokens);
            let fl = |v: U256| v.to_string().parse::<f64>().unwrap_or(0.0);
            for (i, j) in [(0usize, 1usize), (1, 0)] {
                let d = quote::dec_of(&m, p.tokens[i]);
                for e in d.saturating_sub(6)..=d + 1 {
                    let x = U256::from(10u8).pow(U256::from(e));
                    let r = quote::quote(&m, &p, &fr, i, j, x);
                    let n0 = quote::v4_at_fee(&m, &p, i == 0, x, lp0);
                    // the LP fee at which the manager's math pays exactly r (the output falls as the fee rises)
                    let fee = r.filter(|r| !r.is_zero()).and_then(|r| {
                        let (mut lo, mut hi) = (0u32, 999_999u32);
                        while lo < hi {
                            let mid = (lo + hi) / 2;
                            if quote::v4_at_fee(&m, &p, i == 0, x, mid).is_some_and(|y| y > r) { lo = mid + 1 } else { hi = mid }
                        }
                        (quote::v4_at_fee(&m, &p, i == 0, x, lo) == Some(r)).then_some(lo)
                    });
                    // the input that pays r at the stored fee (its shortfall: a share of the input kept before the swap)
                    let xin = r.filter(|r| !r.is_zero()).map(|r| {
                        let (mut lo, mut hi) = (U256::ZERO, x);
                        while lo < hi {
                            let mid = (lo + hi) >> 1usize;
                            if quote::v4_at_fee(&m, &p, i == 0, mid, lp0).is_some_and(|y| y >= r) { hi = mid } else { lo = mid + U256::from(1u8) }
                        }
                        (lo, quote::v4_at_fee(&m, &p, i == 0, lo, lp0) == Some(r))
                    });
                    println!("  {i}->{j} x 1e{e}: ours {r:?} | manager at stored fee {n0:?} | equal at lp fee {fee:?} | output kept {:.6} | input kept {}", match (r, n0) { (Some(r), Some(n)) if !n.is_zero() => 1.0 - fl(r) / fl(n), _ => f64::NAN }, xin.map_or("-".into(), |(v, ex)| format!("{:.6}{}", 1.0 - fl(v) / fl(x), if ex { " exact" } else { "" })));
                }
            }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("slotdump") {
        // QADDR, QSLOTS (decimal): those slots of the saved graph (value, owner pool) beside the node's at the graph's block
        let g = Graph::load(&state("graph.bin")).expect("graph.bin");
        let a: Address = std::env::var("QADDR").unwrap_or_default().parse().expect("QADDR");
        for k in std::env::var("QSLOTS").unwrap_or_default().split(',').filter_map(|x| x.trim().parse::<u64>().ok()) {
            let key = B256::from(U256::from(k));
            let node = rpc.call("eth_getStorageAt", json!([a, key, hexn(g.block)])).ok();
            let head = rpc.call("eth_getStorageAt", json!([a, key, "latest"])).ok();
            println!("block {} slot {k}: graph {:?} (owner {:?}, readers {:?}) node-at-block {:?} node-now {:?}", g.block, g.slots.get(&(a, key)).map(|x| x.0), g.slots.get(&(a, key)).map(|x| x.1), g.more.get(&(a, key)), node, head);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("portprobe") {
        // QPOOL: one pool. Its port's calls one at a time (quote, slope, cap, curve) at sizes 10^k, both ways, with the
        // process memory after each (which call of a port allocates)
        let rss = || fs::read_to_string("/proc/self/statm").ok().and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(0) * 4096 >> 20;
        let (code, h) = (HashMap::new(), header(&rpc, start).expect("header"));
        let o = std::env::var("QPOOL").unwrap_or_default().to_lowercase();
        let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(&o)) else { return };
        let (calls, toks) = probes(&g.pools[pi], &rpc, start);
        let (all, _) = run(&rpc, start, &calls);
        let mut g2 = Graph::default();
        g2.block = start;
        let mut p = g.pools[pi].clone();
        if toks.len() >= 2 {
            p.tokens = toks;
        }
        let q = g2.add(p.clone());
        g2.merge(q, start, &all, &mut vec![], &mut vec![]);
        g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
        let m = quote::Mirror::new(&g2, &rpc, h, &code);
        let f = quote::learn(&m, &p);
        println!("{:?} {} port {} ({}) rss {} MB", p.fam, p.addr, f.port, ports::kind_of(&p), rss());
        for (i, j) in [(0usize, 1usize), (1, 0)] {
            for k in [0u32, 6, 12, 18, 24] {
                let x = U256::from(10u8).pow(U256::from(k));
                let t = Instant::now();
                let y = ports::quote_port(&m, &p, i, j, x);
                println!("  {i}->{j} quote 1e{k}: {y:?} {} ms rss {} MB", t.elapsed().as_millis(), rss());
                let t = Instant::now();
                let sl = ports::slope_port(&m, &p, i, j, x);
                println!("  {i}->{j} slope 1e{k}: {sl:?} {} ms rss {} MB", t.elapsed().as_millis(), rss());
            }
            let t = Instant::now();
            println!("  {i}->{j} cap {:?} curve {:?} {} ms rss {} MB", ports::cap(&m, &p, j), ports::curve(&m, &p, i, j), t.elapsed().as_millis(), rss());
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("steptest") {
        // M2's first step after a resume, offline: the saved graph and search state, ports registered again, M2's hot path
        // (off: M, S, Q), the last BLOCKS blocks applied, then one step over every pool they changed (memory before, after)
        let rss = || fs::read_to_string("/proc/self/statm").ok().and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(0) * 4096 >> 20;
        let mut g = Graph::load(&state("graph.bin")).expect("graph.bin");
        let mut s = Search::new(std::iter::empty());
        s.restore(&g, &state("search.bin")).expect("search.bin");
        let start = rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).unwrap_or(start);
        let h = header(&rpc, start).expect("header");
        let (n, of) = s.register_ports(&g, &rpc, h);
        s.reprove(&g);
        s.tune(env("HOPS", 16), false, true, 1.0, 5_000_000);
        (s.warmed, s.strict) = (true, true);
        let st_ = s.status();
        let noref: HashSet<u32> = st_.iter().filter(|x| *x.1 == b'S').map(|x| *x.0).collect();
        let off: HashSet<u32> = noref.iter().copied().chain(st_.iter().filter(|x| *x.1 == b'M').map(|x| *x.0)).collect();
        s.off_bits = vec![false; g.pools.len()];
        off.iter().for_each(|&p| s.off_bits[p as usize] = true);
        (s.off, s.noref) = (off, noref);
        let mut ch: HashSet<u32> = HashSet::new();
        for b in start + 1 - env("BLOCKS", 20) as u64..=start {
            let Ok(w) = diff(&rpc, b) else { continue };
            ch.extend(g.apply(b, &w.concat()));
        }
        let ch: Vec<u32> = ch.into_iter().collect();
        println!("ports registered {n} of {of}; {} pools, {} off; changed {}; rss {} MB", s.built, s.off.len(), ch.len(), rss());
        for k in 0..env("STEPS", 1) {
            let t = Instant::now();
            let st = s.step(&g, &rpc, h, &ch, env("BUDGET", 80) as u64, 0.0);
            println!("step {k}: {} ms, refreshed {} cands {} evaluated {} incomplete {}; rss {} MB", t.elapsed().as_millis(), st.refreshed, st.cands, st.evaluated, st.incomplete, rss());
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("curvetest") {
        // QPOOL: pools. Each direction's port curve (ports::curve, audited or not) against the port's exact quotes at sizes
        // 10^(k/4) from 1 unit to 10^8 tokens: a quote above min(c + r x / (1 + b x), k) is a violation
        let (code, h) = (HashMap::new(), header(&rpc, start).expect("header"));
        for o in std::env::var("QPOOL").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut g2 = Graph::default();
            g2.block = start;
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p.clone());
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            let f = quote::learn(&m, &p);
            let mut sp = Search::new(std::iter::empty());
            sp.probe_pool(&g2, &rpc, h, q);
            println!("{:?} {} native {} port {} ({}) audited {} pinned {} frame {}", p.fam, p.addr, f.native, f.port, ports::kind_of(&p), ports::audited(&p), f.native && quote::pinned_cl(&m, &p, &f) == Some(true) && quote::frame_cl(&m, &p, &f), ports::frame_ok(&m, &p));
            for i in 0..p.tokens.len().min(2) {
                for j in (0..p.tokens.len().min(2)).filter(|&j| j != i) {
                    // a constant-product pair: its E3 bound where its fee holds now (fee check printed)
                    let cpb = (p.fam == Fam::V2 && f.shape == 2).then(|| {
                        println!("  {i}->{j} fee {:?} holds {:?}", f.fee, quote::v2fee_holds(&m, &p, i, j, f.fee));
                        search::cp_test(&m, &p, &f, i, j).map(|(r, q, c)| [c, r, r * q, f64::INFINITY])
                    }).flatten();
                    let d = quote::dec_of(&m, p.tokens[i]).min(30) as i32;
                    // its pieces (E12), as the engine bounds it: every quote under their line of each slope tried
                    let sizes: Vec<U256> = (0..=4 * (d + 8)).map(|e| U256::from(10f64.powf(e as f64 / 4.0).round() as u128)).collect();
                    let qs: Vec<(f64, f64)> = sizes.iter().filter_map(|&x| quote::quote(&m, &p, &f, i, j, x).map(|y| (search::fl(x), search::fl(y)))).collect();
                    let (mut n, mut worst, mut bad, mut np) = (0, 0f64, 0, 0);
                    for &(rx, _) in qs.iter().step_by(3) {
                        let Some(((a, dd), k)) = sp.piece_line_of(q, i as u8, j as u8, rx) else { continue };
                        np = k;
                        for &(x, y) in &qs {
                            let line = a + dd * x;
                            (n, worst, bad) = (n + 1, worst.max(y / line.max(1e-300)), bad + (y > line * (1.0 + 1e-12) + 1.0) as usize);
                        }
                    }
                    if np > 0 {
                        println!("  {i}->{j} {np} pieces: {n} quotes against their lines, largest quote/line {worst:.9}, violations {bad}");
                    }
                    let Some([c, r, b, k]) = cpb.or_else(|| ports::curve(&m, &p, i, j)) else { println!("  {i}->{j} no curve"); continue };
                    let (mut n, mut worst, mut bad) = (0, 0f64, 0);
                    for e in 0..=4 * (d + 8) {
                        let x = U256::from(10f64.powf(e as f64 / 4.0).round() as u128);
                        let Some(y) = quote::quote(&m, &p, &f, i, j, x) else { continue };
                        let xf = search::fl(x);
                        let ub = (c + r * xf / (1.0 + b * xf)).min(k);
                        let yf = search::fl(y);
                        n += 1;
                        worst = worst.max(yf / ub.max(1e-300));
                        bad += (yf > ub * (1.0 + 1e-12) + 1.0) as usize;
                    }
                    println!("  {i}->{j} c {c:.3e} r {r:.6e} b {b:.3e} k {k:.3e}: {n} quotes, largest quote/bound {worst:.9}, violations {bad}");
                }
            }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("swaptest") {
        // QPOOL: pools. The real swap through our executor op must pay exactly the model's quote y: a program that
        // borrows the input and requires y out passes its CHECK (reverts CurrencyNotSettled), one requiring y + 1
        // fails it (LOSS). Both on revm and on the node, every direction, sizes 10^(k/2).
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        let verdict = |out: &str| -> String {
            let h: String = out.trim_start_matches("0x").chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let text = alloy_primitives::hex::decode(h.get(136..).unwrap_or("")).map(|b| String::from_utf8_lossy(&b).trim_matches('\0').to_string()).unwrap_or_default();
            if h.starts_with("5212cba1") { "pass".into() } else if h.starts_with("4c4f5353") { "LOSS".into() } else if h.starts_with("08c379a0") { format!("Error({text})") } else { format!("other({})", h.get(..8).unwrap_or("")) }
        };
        for o in std::env::var("QPOOL").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut g2 = Graph::default();
            g2.block = start;
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p.clone());
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            let mut m = quote::Mirror::new(&g2, &rpc, h, &code);
            m.ctx = quote::Hdr { n: h.n + 1, ..h };
            m.quota.set(4096);
            let f = quote::learn(&m, &p);
            let info = HashMap::from([(q, f)]);
            println!("{:?} {} native {} port {}", p.fam, p.addr, f.native, f.port);
            let (mut good, mut bad) = (0, 0);
            for i in 0..p.tokens.len() {
                for j in (0..p.tokens.len()).filter(|&j| j != i) {
                    let d = quote::dec_of(&m, p.tokens[i]);
                    // the PoolManager lends at most what it holds of the input token
                    let t = exec::erc(p.tokens[i]);
                    let pm = exec::PM;
                    let lend = if t == p.tokens[i] { quote::view(&m, t, graph::cd("balanceOf(address)", &[graph::aw(pm)])).map(|r| graph::wd(&r, 0)) } else { Some(m.balance(pm)) }.unwrap_or_default();
                    for k in 0..2 * (d + 5) {
                        let x = U256::from(10f64.powf(k as f64 / 2.0) as u128);
                        if x > lend {
                            break;
                        }
                        let Some(y) = quote::quote(&m, &p, &f, i, j, x) else { continue };
                        let run2 = |min: U256| -> Option<(String, String, u64, u64)> {
                            let prog = exec::probe(&m, &g2, &info, (q, i as u8, j as u8), x, min)?;
                            let (_, rg, ro) = exec::simulate(&m, &prog, U256::ZERO);
                            let (_, ng, no) = exec::simulate_node(&m, &prog, U256::ZERO);
                            Some((verdict(&alloy_primitives::hex::encode(&ro)).into(), verdict(&no).into(), rg, ng))
                        };
                        let (Some(a), Some(b)) = (run2(y), run2(y + U256::from(1u8))) else {
                            println!("  {i}->{j} x {x}: no program");
                            continue;
                        };
                        // y + 1 fails either at our CHECK or in the pool (ops naming their output: V2, DMM, Virtu, DODO V1 buy)
                        let exact = a.0 == "pass" && a.1 == "pass" && b.0 != "pass" && b.1 != "pass";
                        if exact { good += 1 } else { bad += 1 }
                        println!("  {i}->{j} x {x} y {y}: at y revm {} node {}, at y+1 revm {} node {}, gas revm {} node {}{}", a.0, a.1, b.0, b.1, a.2, a.3, if exact { "" } else { "  <-- NOT EXACT" });
                    }
                }
            }
            println!("  exact {good} not exact {bad}");
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("opttest") {
        // PATHS: address:i:j,address:i:j;... (one cycle per ';'), X0 = solver start (default 1e12)
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        for cyc in std::env::var("PATHS").unwrap_or_default().split(';').filter(|c| !c.is_empty()) {
            let mut g2 = Graph::default();
            g2.block = start;
            let mut path = vec![];
            for o in cyc.to_lowercase().split(',') {
                let v: Vec<&str> = o.split(':').collect();
                let tag = |p: usize| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase();
                // (LIST: every pool the hop's text matches, with its tokens: a pool by its id where one address holds many)
                if std::env::var("LIST").is_ok() {
                    (0..g.pools.len()).filter(|&p| tag(p).contains(v[0])).for_each(|p| println!("  match {} {:?}", tag(p), g.pools[p].tokens));
                }
                let Some(pi) = (0..g.pools.len()).find(|&p| tag(p).contains(v[0])) else { continue };
                let (calls, toks) = probes(&g.pools[pi], &rpc, start);
                let (all, _) = run(&rpc, start, &calls);
                let mut p = g.pools[pi].clone();
                if toks.len() >= 2 {
                    p.tokens = toks;
                }
                let q = g2.add(p);
                g2.merge(q, start, &all, &mut vec![], &mut vec![]);
                // as M1: the bitmap words the load read whole are held completely
                g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
                path.push((q, v[1].parse().unwrap_or(0), v[2].parse().unwrap_or(1)));
            }
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            let info: HashMap<u32, quote::Info> = path.iter().map(|&(q, _, _)| (q, quote::learn(&m, &g2.pools[q as usize]))).collect();
            println!("{cyc}: {:?}", path.iter().map(|&(q, _, _)| (g2.pools[q as usize].fam, info[&q].native, info[&q].port)).collect::<Vec<_>>());
            // each hop's bound against its exact quotes at every power of ten: where the bound is loose (quote / bound),
            // and how the rate falls with size (quote / (r x))
            let mut s = Search::new(std::iter::empty());
            for &(q, i, j) in &path {
                let (pool, bs) = (&g2.pools[q as usize], s.probe_pool(&g2, &rpc, h, q));
                let Some(&(_, _, c, r, k, qc, _, _)) = bs.iter().find(|b| (b.0, b.1) == (i, j)) else { continue };
                let d = quote::dec_of(&m, pool.tokens[i as usize]).min(30) as i32;
                println!("  bound {:?} {} {i}->{j} c {c:.3e} r {r:.9e} q {qc:.3e} k {k:.3e} (1/(r q) = {:.3e} in)", pool.fam, pool.addr, 1.0 / (r * qc));
                for e in (d - 8).max(0)..=d + 6 {
                    let x = U256::from(10u8).pow(U256::from(e as u32));
                    let Some(y) = quote::quote(&m, pool, &info[&q], i as usize, j as usize, x) else { continue };
                    let (xf, yf) = (search::fl(x), search::fl(y));
                    println!("    in 1e{e}: out {y} quote/bound {:.6} quote/(r x) {:.6}", yf / search::at(c, r, k, qc, xf), yf / (r * xf));
                }
            }
            // the cycle's gross under the excess sum (Theorem 5), in start units: with prices that make every hop but one
            // fair at its rate bound, that one carries the whole margin; each choice is a valid bound, with the edges'
            // pieces (E12) and with their bounds alone
            let rate = |k: usize| s.of_pool(path[k].0).iter().find(|e| (e.i, e.j) == (path[k].1, path[k].2)).map_or(0.0, |e| e.r);
            for h in 0..path.len() {
                // prices by position: the token after hop h is worth 1, each next hop fair
                let mut pr = vec![0.0; path.len() + 1];
                pr[(h + 1) % path.len()] = 1.0;
                for d in 1..path.len() {
                    let k = (h + d) % path.len();
                    pr[(k + 1) % path.len()] = pr[k] / rate(k);
                }
                let sum = (0..path.len()).try_fold((0.0, 0.0, 0), |a, k| s.excess_of(path[k].0, path[k].1, path[k].2, pr[k], pr[(k + 1) % path.len()]).map(|x| (a.0 + x.0, a.1 + x.1, a.2 + x.2)));
                if let Some((with, alone, n)) = sum.filter(|_| pr[0] > 0.0) {
                    println!("  margin on hop {h}: gross at most {:.4e} with pieces ({n} in all), {:.4e} with the bounds alone (start units)", with / pr[0], alone / pr[0]);
                }
            }
            s.piece_report(&m, &g2, &info, &path);
            search::trace(&m, &g2, &info, &path, std::env::var("X0").ok().and_then(|x| x.parse().ok()).unwrap_or(1e12));
        }
        return;
    }
    if let Some(w @ ("deploy" | "fund" | "sweep" | "send")) = std::env::args().nth(1).as_deref() {
        return send::owner_tx(&rpc, w, std::env::args().nth(2).as_deref());
    }
    if std::env::args().nth(1).as_deref() == Some("lmaxtest") {
        // POOLS=a,b,...: each native V3/V4 pool's largest liquidity, and its exact quotes at 30 sizes each way against the
        // bound it gives (M2-PROOF.md E4); a quote above the bound is a counterexample
        let (code, h) = (HashMap::new(), header(&rpc, start).expect("header"));
        for o in std::env::var("POOLS").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let mut g2 = Graph::default();
            g2.block = start;
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p);
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            // as M1: the bitmap words the load read whole are held completely
            g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            let (pool, f) = (&g2.pools[q as usize], quote::learn(&m, &g2.pools[q as usize]));
            // from the mirror (exact inside spans) and from the node alone (a mirror of an empty graph reads every slot there)
            let empty = Graph::default();
            let (lm, ln) = (quote::lmax(&m, pool, &f), quote::lmax(&quote::Mirror::new(&empty, &rpc, h, &code), pool, &f));
            println!("{:?} {} native {} lmax {lm:?} node {ln:?} {}", pool.fam, pool.addr, f.native, if lm == ln { "equal" } else { "DIFFERS" });
            let lm = lm.map(|x| x.0);
            let Some(lm) = lm.filter(|_| f.native) else { continue };
            for (i, j) in [(0usize, 1usize), (1, 0)] {
                let Some((r, qc)) = quote::curve(&m, pool, &f, i < j, Some(lm), true) else { continue };
                let (mut worst, mut n) = (0f64, 0);
                for k in 0..30 {
                    let x = U256::from(10u8).pow(U256::from(quote::dec_of(&m, pool.tokens[i]) as usize + k / 3)) / U256::from(1_000_000u32) * U256::from(1 + k % 3 * 3);
                    let Some(y) = quote::quote(&m, pool, &f, i, j, x) else { continue };
                    let xf = search::fl(x);
                    let bound = r * xf / (1.0 + r * qc * xf);
                    worst = worst.max(search::fl(y) / bound);
                    n += 1;
                }
                println!("  {i}->{j}: rate {r:.6e} depth {:.4e}, {n} quotes, largest quote/bound {worst:.9} {}", 1.0 / qc, if worst > 1.0 + 1e-9 { "<-- ABOVE THE BOUND" } else { "" });
            }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("assume") {
        // M2's assumptions on random pools of every family (QFAM, TESTN): exact quotes at 40 sizes over 12 decades never
        // above the edge bound; chord slopes falling (concave) and outputs rising (monotone) within rounding, evidence
        // only (a failure in a family the proof calls concave is an error); and a pool not flagged as reading the clock
        // quoting the same 5 minutes later
        let (code, h) = (HashMap::<Address, quote::Code>::new(), header(&rpc, start).expect("header"));
        let mut by: std::collections::BTreeMap<String, Vec<u32>> = Default::default();
        for (i, p) in g.pools.iter().enumerate() {
            by.entry(format!("{:?}", p.fam)).or_default().push(i as u32);
        }
        let mut seed = ms() | 1;
        for (name, v) in &by {
            if std::env::var("QFAM").is_ok_and(|f| f != *name) {
                continue;
            }
            // pools, live edges, edges concave by the proof, quotes, bound violations, not monotone, not concave (proof
            // concave / not), clock-flagged pools, clock misses
            let mut n = [0usize; 12];
            let mut ex = String::new();
            // pools that quote at all (most pools of the big families are empty), up to 30 draws a pool wanted
            let mut tries = 0;
            // QPOOL: only these pools (address prefixes)
            let only: Vec<u32> = std::env::var("QPOOL").map(|q| v.iter().copied().filter(|&p| q.to_lowercase().split(',').any(|o| format!("{}", g.pools[p as usize].addr).to_lowercase().contains(o))).collect()).unwrap_or_default();
            while n[0] < env("TESTN", 6).min(v.len()) && tries < 30 * env("TESTN", 6) {
                tries += 1;
                let pi = if only.is_empty() { v[(xs(&mut seed) % v.len() as u64) as usize] as usize } else if tries as usize <= only.len() { only[tries as usize - 1] as usize } else { break };
                let mut g2 = Graph::default();
                g2.block = start;
                let (calls, toks) = probes(&g.pools[pi], &rpc, start);
                let (all, _) = run(&rpc, start, &calls);
                let mut p = g.pools[pi].clone();
                if toks.len() >= 2 {
                    p.tokens = toks;
                }
                let q = g2.add(p);
                g2.merge(q, start, &all, &mut vec![], &mut vec![]);
                g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
                let mut s = Search::new(std::iter::empty());
                let bs = s.probe_pool(&g2, &rpc, h, q);
                let (pool, f, cv) = (&g2.pools[q as usize], s.info[&q], s.concave(&g2, q));
                let clock = s.reads.get(&q).is_some_and(|r| r & 1 != 0);
                let m = quote::Mirror::new(&g2, &rpc, h, &code);
                let quotes = |i: u8, j: u8| (0..6).any(|k| quote::quote(&m, pool, &f, i as usize, j as usize, U256::from(10u8).pow(U256::from(quote::dec_of(&m, pool.tokens[i as usize]) as usize + 2 * k).saturating_sub(U256::from(6u8)))).is_some());
                if !bs.iter().any(|b| b.6 && quotes(b.0, b.1)) {
                    if std::env::var("ADEBUG").is_ok() {
                        eprintln!("skip {} tokens {} edges {} live {} info {:?}", pool.addr, pool.tokens.len(), bs.len(), bs.iter().filter(|b| b.6).count(), f);
                    }
                    continue;
                }
                n[0] += 1;
                n[8] += clock as usize;
                let mut later = quote::Mirror::new(&g2, &rpc, h, &code);
                later.ctx.ts += 300;
                for &(i, j, c, r, k, qc, live, _) in bs.iter().filter(|b| b.6) {
                    let _ = live;
                    n[1] += 1;
                    n[2] += cv as usize;
                    let x0 = U256::from(10u8).pow(U256::from(quote::dec_of(&m, pool.tokens[i as usize]).saturating_sub(6)));
                    let mut pts: Vec<(f64, f64)> = vec![];
                    let (mut mono, mut conc, mut bad) = (true, true, false);
                    for e in 0..40u32 {
                        let x = x0 << e as usize;
                        // sizes below what the pool trades are skipped; the first failure after a success ends the series
                        let Some(y) = quote::quote(&m, pool, &f, i as usize, j as usize, x) else {
                            if pts.is_empty() {
                                continue;
                            }
                            break;
                        };
                        n[3] += 1;
                        let (xf, yf) = (search::fl(x), search::fl(y));
                        if yf > k {
                            n[10] += 1;
                            // the real swap at that size: paying more than the holder holds means someone else pays, and
                            // the cap read from the holder is wrong (a bound below what the pool really pays)
                            if let Some(Some(out)) = exec::reveal(&m, pool, &f, i as usize, j as usize, x).filter(|o| o.is_some_and(|o| search::fl(o) > k)) {
                                n[11] += 1;
                                // the same real swap on the node: tells a wrong cap from a wrong simulation
                                let mut mn = quote::Mirror::new(&g2, &rpc, h, &code);
                                mn.node = true;
                                println!("  {name} {} {i}->{j} CAP WRONG at x {x}: real swap pays {out} (on the node: {:?}), cap {k:.6e}", pool.addr, exec::reveal(&mn, pool, &f, i as usize, j as usize, x));
                                for (t, a, b, v) in exec::flows(&m, pool, &f, i as usize, j as usize, x).unwrap_or_default() {
                                    println!("    flow {t}: {a} -> {b} {v}");
                                }
                            }
                        } else if yf > search::at(c, r, k, qc, xf) * (1.0 + 1e-9) + 1.0 {
                            n[4] += 1;
                            if !bad {
                                bad = true;
                                println!("  {name} {} {i}->{j} ABOVE BOUND at x {x}: y {y} bound {:.6e} (c {c:.6e} r {r:.6e} k {k:.6e} q {qc:.3e} probe 1e{}) native {} port {}", pool.addr, search::at(c, r, k, qc, xf), s.edges_x0e(q, i, j), f.native, f.port);
                            }
                        }
                        if let Some(&(px, py)) = pts.last() {
                            mono &= yf >= py;
                            // A2's rounding on both sides: each sample is the point (x - 8, y) with up to 8 output units
                            // missing, so a chord slope may rise by 2 x 8 over each gap
                            // (on the curve's live part: A2 allows a fixed deduction from the input first, M2-PROOF.md E1)
                            if let Some(&(ppx, ppy)) = pts.len().checked_sub(2).map(|k| &pts[k]).filter(|p| p.0 > 16.0 && p.1 > 8.0) {
                                let (s0, s1) = ((py - ppy) / (px - ppx), (yf - py) / (xf - px));
                                conc &= s1 <= s0 * (1.0 + 1e-9) + 16.0 * (1.0 / (xf - px) + 1.0 / (px - ppx)) + s0 * 8.0 * (1.0 / (px - 8.0) + 1.0 / (ppx - 8.0));
                            }
                        }
                        pts.push((xf, yf));
                        if !clock && e % 13 == 0 && quote::quote(&later, pool, &f, i as usize, j as usize, x) != Some(y) {
                            n[9] += 1;
                            if ex.is_empty() {
                                ex = format!(" CLOCK {} {i}->{j} x {x}: not flagged, quote moved in 5 minutes", pool.addr);
                            }
                        }
                    }
                    n[5] += !mono as usize;
                    n[6 + !cv as usize] += !conc as usize;
                    if (cv && !conc) || !mono || bad {
                        println!("  {name} {} {i}->{j} {} samples (x, y): {}", pool.addr, if !mono { "NOT MONOTONE" } else if cv && !conc { "NOT CONCAVE (proof says concave)" } else { "samples of the above" }, pts.iter().map(|(x, y)| format!("({x:.3e}, {y:.6e})")).collect::<Vec<_>>().join(" "));
                    }
                }
            }
            println!("{name:8} pools {:>3} edges {:>4} (concave by proof {:>4}) quotes {:>6} | above holdings {} (real swap pays more: {}) | above bound {} | not monotone {} | not concave: proof-concave {} other {} | clock pools {} clock misses {}{ex}", n[0], n[1], n[2], n[3], n[10], n[11], n[4], n[5], n[6], n[7], n[8], n[9]);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("misstest") {
        // QPOOL pools: quotes as M2 makes them (defer mode) at 12 sizes each way; the slots they missed fetched and kept as
        // the builder and M2 keep them; three rounds. A slot missed again after being kept means keeping is broken; new
        // slots each round mean the quote's reads move (keys from the clock, an oracle index)
        let (code, h) = (HashMap::<Address, quote::Code>::new(), header(&rpc, start).expect("header"));
        for o in std::env::var("QPOOL").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let mut g2 = Graph::default();
            g2.block = start;
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p);
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
            let f = quote::learn(&quote::Mirror::new(&g2, &rpc, h, &code), &g2.pools[q as usize]);
            let mut prev: HashSet<(Address, B256)> = HashSet::new();
            for round in 0..3 {
                let mut m = quote::Mirror::new(&g2, &rpc, h, &code);
                m.defer = true;
                let pool = g2.pools[q as usize].clone();
                for (i, j) in [(0usize, 1usize), (1, 0)] {
                    let d = quote::dec_of(&quote::Mirror::new(&g2, &rpc, h, &code), pool.tokens[i]) as usize;
                    for e in 0..12 {
                        let _ = quote::quote(&m, &pool, &f, i, j, U256::from(10u8).pow(U256::from((d + e).saturating_sub(6))));
                    }
                }
                let missed: HashSet<(Address, B256)> = m.missed.take().into_iter().collect();
                let again = missed.intersection(&prev).count();
                println!("{:?} {} round {round}: {} slots missed, {again} of them kept last round; e.g. {:?}", pool.fam, pool.addr, missed.len(), missed.iter().take(3).collect::<Vec<_>>());
                let mf = quote::Mirror::new(&g2, &rpc, h, &code);
                mf.fetch_many(&missed.iter().copied().collect::<Vec<_>>());
                for ((a, k), v) in mf.got.take() {
                    g2.settle(start, a, k, v);
                }
                prev = missed;
            }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("boundtest") {
        // POOLS=a,b,...: each pool's edge bounds through the same code as a refresh (catches a family's panics and shows
        // which pools are unbounded, M2-PROOF.md A2)
        let (code, h) = (HashMap::<Address, quote::Code>::new(), header(&rpc, start).expect("header"));
        let _ = &code;
        for o in std::env::var("POOLS").unwrap_or_default().to_lowercase().split(',').filter(|o| !o.is_empty()) {
            let Some(pi) = (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)) else { continue };
            let mut g2 = Graph::default();
            g2.block = start;
            let (calls, toks) = probes(&g.pools[pi], &rpc, start);
            let (all, _) = run(&rpc, start, &calls);
            let mut p = g.pools[pi].clone();
            if toks.len() >= 2 {
                p.tokens = toks;
            }
            let q = g2.add(p);
            g2.merge(q, start, &all, &mut vec![], &mut vec![]);
            // as M1: the bitmap words the load read whole are held completely
            g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
            let mut s = Search::new(std::iter::empty());
            let bs = s.probe_pool(&g2, &rpc, h, q);
            let pool = &g2.pools[q as usize];
            let open = bs.iter().filter(|b| b.6 && b.3.is_infinite()).count();
            let mq = quote::Mirror::new(&g2, &rpc, h, &code);
            let f = s.info.get(&q).copied().unwrap_or_default();
            let x = |t: Address| U256::from(10u8).pow(U256::from(quote::dec_of(&mq, t)));
            println!("{:?} {} {} edges {} live {} unbounded {open} curved {} info {:?} agree {:?} revm/native quotes {:?} {:?}", pool.fam, pool.addr, pool.id, bs.len(), bs.iter().filter(|b| b.6).count(), bs.iter().filter(|b| b.5 > 0.0).count(), f, quote::agree(&mq, pool, &quote::Info { native: false, port: false, ..f }), quote::quote(&mq, pool, &quote::Info { native: false, port: false, ..f }, 0, 1, x(pool.tokens[0])), quote::quote(&mq, pool, &quote::Info { native: true, ..f }, 0, 1, x(pool.tokens[0])));
            for b in bs.iter().take(4) {
                println!("  {}->{} c {:.3e} r {:.6e} k {:.3e} q {:.3e} live {} us (samples, cap, certificate, curves) {:?}", b.0, b.1, b.2, b.3, b.4, b.5, b.6, b.7);
            }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("signtest") {
        // a fixed key and transaction, to compare with another signer (cast mktx)
        let k = k256::ecdsa::SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let (raw, hash) = send::sign(&k, 7, 1_000_000, 20_000_000, 300_000, Some(exec::SEND_TO), U256::from(5u8), &[0xde, 0xad, 0xbe, 0xef]);
        return println!("address {}
raw {}
hash {hash}", send::address(&k), alloy_primitives::hex::encode_prefixed(&raw));
    }
    if std::env::args().nth(1).as_deref() == Some("exectest") {
        let code = HashMap::new();
        let h = header(&rpc, start).expect("header");
        // CYCLES: hops `pool` or `pool@j` (j: the output token's index, for pools with more than two tokens), ',' between
        // hops, ';' between cycles; or random:N for N WETH cycles of 2 and 3 pools drawn from every pool
        let spec = std::env::var("CYCLES").unwrap_or_default();
        let cycles: Vec<Vec<(usize, Option<usize>)>> = if let Some(n) = spec.strip_prefix("random:").and_then(|n| n.parse::<usize>().ok()) {
            let mut seed = ms() | 1;
            let toks = |p: usize| g.pools[p].tokens.iter().map(|&t| exec::erc(t)).collect::<Vec<_>>();
            let (mut with, mut pair): (HashMap<Address, Vec<usize>>, HashMap<(Address, Address), Vec<usize>>) = Default::default();
            for p in 0..g.pools.len() {
                let t = toks(p);
                for &x in &t {
                    if t.contains(&search::WETH) && x != search::WETH {
                        with.entry(x).or_default().push(p);
                    }
                    for &y in &t {
                        if x < y && x != search::WETH && y != search::WETH {
                            pair.entry((x, y)).or_default().push(p);
                        }
                    }
                }
            }
            let xs_: Vec<Address> = with.keys().copied().collect();
            let pick = |s: &mut u64, v: &[usize]| v[(xs(s) % v.len() as u64) as usize];
            let mut out = vec![];
            for k in 0..n * 50 {
                if out.len() >= n {
                    break;
                }
                let x = xs_[(xs(&mut seed) % xs_.len() as u64) as usize];
                let a = pick(&mut seed, &with[&x]);
                if k % 2 == 0 {
                    let b = pick(&mut seed, &with[&x]);
                    if a != b {
                        out.push(vec![(a, None), (b, None)]);
                    }
                } else {
                    let y = xs_[(xs(&mut seed) % xs_.len() as u64) as usize];
                    let Some(bs) = pair.get(&(x.min(y), x.max(y))) else { continue };
                    let (b, c) = (pick(&mut seed, bs), pick(&mut seed, &with[&y]));
                    if a != b && b != c && a != c {
                        let j = toks(b).iter().position(|&t| t == y);
                        out.push(vec![(a, None), (b, j), (c, None)]);
                    }
                }
            }
            out
        } else {
            spec.split(';')
                .filter(|c| !c.is_empty())
                .map(|cyc| {
                    cyc.to_lowercase()
                        .split(',')
                        .filter_map(|o| {
                            let (o, j) = o.split_once('@').map_or((o, None), |(o, j)| (o, j.parse::<usize>().ok()));
                            (0..g.pools.len()).find(|&p| format!("{} {}", g.pools[p].addr, g.pools[p].id).to_lowercase().contains(o)).map(|p| (p, j))
                        })
                        .collect()
                })
                .collect()
        };
        // plans built, revm and node agreeing (success, gas), gas under the proven floor, amounts whose gas moved without
        // a crossing moving (native hops), and our L1 cost over the node's estimate
        let (mut n_plan, mut n_agree, mut n_floor, mut n_step, mut l1r) = (0usize, 0usize, 0usize, 0usize, vec![]);
        for cyc in &cycles {
            let mut g2 = Graph::default();
            g2.block = start;
            let (mut ps, mut outs) = (vec![], vec![]);
            for &(pi, j) in cyc {
                outs.push(j);
                let (calls, toks) = probes(&g.pools[pi], &rpc, start);
                let (all, _) = run(&rpc, start, &calls);
                let mut p = g.pools[pi].clone();
                if toks.len() >= 2 {
                    p.tokens = toks;
                }
                let q = g2.add(p);
                g2.merge(q, start, &all, &mut vec![], &mut vec![]);
                // as M1: the bitmap words the load read whole are held completely
                g2.full.extend(span(&g2.pools[q as usize], &rpc, start, &calls, &all));
                ps.push(q);
            }
            let m = quote::Mirror::new(&g2, &rpc, h, &code);
            let info: HashMap<u32, quote::Info> = ps.iter().map(|&q| (q, quote::learn(&m, &g2.pools[q as usize]))).collect();
            let (mut t, mut path, mut a) = (search::WETH, vec![], vec![U256::from(env("EXEC_X", 10_000_000_000_000_000usize))]);
            for (&q, &oj) in ps.iter().zip(&outs) {
                let tk = &g2.pools[q as usize].tokens;
                let Some(i) = tk.iter().position(|&x| exec::erc(x) == t) else { break };
                let j = oj.filter(|&j| j != i && j < tk.len()).unwrap_or(1 - i.min(1));
                let Some(y) = quote::quote(&m, &g2.pools[q as usize], &info[&q], i, j, a[a.len() - 1]) else { break };
                path.push((q, i as u8, j as u8));
                a.push(y);
                t = exec::erc(tk[j]);
            }
            let fams: Vec<String> = ps.iter().map(|&q| format!("{:?}{}", g2.pools[q as usize].fam, if info[&q].native { "n" } else { "" })).collect();
            if path.len() != ps.len() || t != search::WETH {
                println!("{cyc:?}: not a WETH cycle or no quote ({fams:?}, amounts {a:?})");
                continue;
            }
            let f = a[0];
            let pre = [&[0x0eu8][..], &u128::try_from(f).unwrap().to_be_bytes()].concat();
            let exact = f + a[a.len() - 1] - a[0];
            let (Some(gd), Some(gs)) = (exec::guards(&m, &g2, &path, false), exec::guards(&m, &g2, &path, true)) else {
                println!("{cyc:?}: no guards for {fams:?}");
                continue;
            };
            let (Some(ok), Some(bad), Some(grd), Some(ex)) = (exec::plan(&m, &g2, &info, &path, &a, exact, &[], &[], &[], &pre, true), exec::plan(&m, &g2, &info, &path, &a, exact + U256::from(1u8), &[], &[], &[], &pre, true), exec::plan(&m, &g2, &info, &path, &a, exact, &[], &[], &gd, &pre, false), exec::plan(&m, &g2, &info, &path, &a, exact, &[], &[], &gs, &pre, false)) else {
                println!("{cyc:?}: no plan for {fams:?}");
                continue;
            };
            let (r1, r2, r3, r4) = (exec::simulate(&m, &ok, f), exec::simulate(&m, &bad, f), exec::simulate(&m, &grd, f), exec::simulate(&m, &ex, f));
            let (n1, n2, n3, n4) = (exec::simulate_node(&m, &ok, f), exec::simulate_node(&m, &bad, f), exec::simulate_node(&m, &grd, f), exec::simulate_node(&m, &ex, f));
            println!("{fams:?} bytes {}/{} amounts {a:?}\n  revm exact ok={} gas={} exact+1 ok={} ({}) guarded ok={} gas={} exit ok={} gas={}\n  node exact ok={} gas={} exact+1 ok={} guarded ok={} gas={} exit ok={} gas={}  {}", ok.len(), grd.len(), r1.0, r1.1, r2.0, alloy_primitives::hex::encode(&r2.2), r3.0, r3.1, r4.0, r4.1, n1.0, n1.1, n2.0, n3.0, n3.1, n4.0, n4.1, if n1.0 { String::new() } else { n1.2 });
            if std::env::var("EXDUMP").is_ok() {
                println!("  program exact {}", alloy_primitives::hex::encode_prefixed(&ok));
            }
            n_plan += 1;
            n_agree += (r1.0 == n1.0 && r1.1 == n1.1 && r3.0 == n3.0 && r3.1 == n3.1 && r4.0 == n4.0 && r4.1 == n4.1) as usize;
            // A3: no plan uses less gas than 0.8 x (21,000 + 5,000 per hop)
            let floor = 16_800 + 4_000 * path.len() as u64;
            n_floor += [&r1, &r3, &r4].iter().filter(|r| r.0 && r.1 < floor).count();
            // the net optimum's premise: gas changes with the input only where a hop crosses a tick (native hops)
            if path.iter().all(|&(q, _, _)| info[&q].native) {
                let mut seen: HashMap<Vec<usize>, u64> = HashMap::new();
                for fr in [100u64, 97, 90, 70, 50] {
                    let mut b = vec![a[0] * U256::from(fr) / U256::from(100u8)];
                    for &(q, i, j) in &path {
                        let Some(y) = quote::quote(&m, &g2.pools[q as usize], &info[&q], i as usize, j as usize, b[b.len() - 1]) else { break };
                        b.push(y);
                    }
                    if b.len() <= path.len() {
                        continue;
                    }
                    let cr: Vec<usize> = path.iter().zip(&b).map(|(&(q, i, j), &x)| quote::cl_ticks(&m, &g2.pools[q as usize], &info[&q], i < j, x).len()).collect();
                    let pre_b = [&[0x0eu8][..], &u128::try_from(b[0]).unwrap().to_be_bytes()].concat();
                    let Some(pb) = exec::plan(&m, &g2, &info, &path, &b, b[0] + b[b.len() - 1] - b[0], &[], &[], &[], &pre_b, true) else { continue };
                    let gb = exec::simulate(&m, &pb, b[0]);
                    if gb.0 && let Some(g0) = seen.insert(cr.clone(), gb.1).filter(|&g0| g0 != gb.1) {
                        n_step += 1;
                        println!("  gas moved without a crossing: crossings {cr:?} input x{fr}/100 gas {} vs {g0}", gb.1);
                    }
                }
            }
            // our L1 data cost (what M2 charges a plan) over the node's own estimate for the same calldata
            let l1u = ecall(&rpc, start, "0x000000000000000000000000000000000000006C".parse().unwrap(), &sel("getL1BaseFeeEstimate()")).filter(|d| d.len() >= 32).map(|d| search::fl(U256::from_be_slice(&d[..32]))).unwrap_or(0.0);
            let ours = l1u * 16.0 * exec::l1_len(&exec::tx_bytes(&ok, 1, h.fee, 2 * h.fee, 2 * r1.1)) as f64;
            let data = [&aw(exec::SEND_TO)[..], &n(0), &n(0x60), &n(ok.len() as u64), &ok, &vec![0u8; ok.len().next_multiple_of(32) - ok.len()]].concat();
            if let Some(d) = ecall(&rpc, start, Address::with_last_byte(0xc8), &[&sel("gasEstimateL1Component(address,bool,bytes)")[..], &data].concat()).filter(|d| d.len() >= 64) {
                let node = search::fl(U256::from_be_slice(&d[..32])) * search::fl(U256::from_be_slice(&d[32..64]));
                if node > 0.0 {
                    l1r.push(ours / node);
                }
                println!("  L1 cost ours {ours:.3e} node {node:.3e}");
            }
            // the profit goes to the owner (SWEEP); a plan for a second already gone stops at its DEADLINE
            let mut old = quote::Mirror::new(&g2, &rpc, h, &code);
            old.ctx.ts = h.ts.saturating_sub(2);
            let late = exec::plan(&old, &g2, &info, &path, &a, exact, &[], &[], &gd, &pre, false).map(|p| (exec::simulate(&m, &p, f), exec::simulate_node(&m, &p, f)));
            let sw = exec::swept(&m, &ok, f);
            println!("  swept to owner {sw:?} (exact {exact}: {}) late plan revm ok={:?} gas={:?} node ok={:?} gas={:?}", if sw == Some(exact) { "equal" } else { "DIFFERS" }, late.as_ref().map(|l| l.0.0), late.as_ref().map(|l| l.0.1), late.as_ref().map(|l| l.1.0), late.as_ref().map(|l| l.1.1));
            // each pool moved by another trader first (a small real swap in the same block): its guard must stop us
            for (k, &(q, i, j)) in path.iter().enumerate() {
                let xk = (a[k] / U256::from(100u8)).max(U256::from(1u8));
                let Some((sp, slot)) = exec::swap_prog(&m, &g2.pools[q as usize], &info[&q], i as usize, j as usize, xk) else {
                    println!("  guard hop {k} {}: no swap program to move it", fams[k]);
                    continue;
                };
                let r = exec::simulate_node_seq(&m, &[(sp, U256::ZERO), (grd.clone(), f)], &[(slot, xk)]);
                let (mv, gd) = (r.first().copied().unwrap_or_default(), r.get(1).copied().unwrap_or_default());
                let exited = gd.0 && gd.1 < n3.1 / 2;
                println!("  guard hop {k} {}: moved ok={} then guarded ok={} gas={} -> {}", fams[k], mv.0, gd.0, gd.1, if !mv.0 { "INCONCLUSIVE (move failed)" } else if exited { "exited" } else { "NOT EXITED" });
            }
        }
        l1r.sort_by(f64::total_cmp);
        println!("exectest: {} cycles, {n_plan} plans, revm = node (success and gas, 3 programs each) {n_agree}, under the gas floor {n_floor}, gas moved without a crossing {n_step}, L1 ours/node min {:?} median {:?} max {:?}", cycles.len(), l1r.first(), l1r.get(l1r.len() / 2), l1r.last());
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("test") {
        let mut by: HashMap<String, Vec<u32>> = HashMap::new();
        // ADDRS=a,b: only pools at these addresses
        let only: Vec<Address> = std::env::var("ADDRS").map(|x| x.split(',').filter_map(|a| a.parse().ok()).collect()).unwrap_or_default();
        for (i, p) in g.pools.iter().enumerate().filter(|x| only.is_empty() || only.contains(&x.1.addr)) {
            by.entry(format!("{:?}", p.fam)).or_default().push(i as u32);
        }
        let mut s = ms() | 1;
        let mut names: Vec<&String> = by.keys().collect();
        names.sort();
        for name in names {
            let v = &by[name];
            let (mut ok, mut slots, mut tried, mut err, t) = (0, 0, 0, String::new(), ms());
            for _ in 0..env("TESTN", 6).min(v.len()) {
                let p = &g.pools[v[(xs(&mut s) % v.len() as u64) as usize] as usize];
                let (calls, toks) = probes(p, &rpc, start);
                let (all, e) = run(&rpc, start, &calls);
                tried += 1;
                if toks.len() >= 2 && all.iter().any(|x| x.0 == p.addr || (p.fam == Fam::BalV3 && x.0 == p.hub)) {
                    ok += 1;
                    slots += all.len();
                    // MEAS=1: the pool's measure too (`measure`), a line per pool
                    if env("MEAS", 0) == 1 {
                        let (_at, t) = (quote::at(p), ms());
                        let full = span(p, &rpc, start, &calls, &all);
                        let m = measure(&rpc, start, &Pool { tokens: toks.clone(), ..p.clone() }, &all, &full);
                        println!("  {name}\t{}\t{}\t{:?}\t{m:?}\t{} ms", p.addr, p.id, toks, ms() - t);
                    }
                } else if err.is_empty() {
                    err = format!("{} tokens {} calls {}: {}", p.addr, toks.len(), calls.len(), e.chars().take(120).collect::<String>());
                }
            }
            println!("{name:8} pools {:>6}  probed {tried}  ok {ok}  slots/ok {:>6}  ms/pool {:>5}  {err}", v.len(), slots / ok.max(1), (ms() - t) / tried.max(1) as u64);
        }
        return;
    }
    let mut s = ms() | 1;
    let mut order: Vec<u32> = (0..g.pools.len() as u32).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, (xs(&mut s) % (i as u64 + 1)) as usize);
    }
    order.truncate(limit);
    // (state/probe_first.txt, a pool key a line (its id where it has one, else its address): those are probed first, 16
    // background jobs at once until the feeder is past them. 2026-11-24: a stray process overwrote the saved classes
    // and the 16,600 pools mirrored before sat unprobed among 1.17 M, probed at ~7 a minute)
    let first: HashSet<String> = fs::read_to_string(state("probe_first.txt")).unwrap_or_default().lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty()).collect();
    // (and state/probe_first.class, an older class file: the pools it holds as mirrored)
    let first_cls: HashSet<(Address, B256)> = Graph::mirrored_in(&state("probe_first.class")).into_iter().collect();
    // (and state/probe_first.idx, pool numbers a line: 2026-11-24 the pools M1's checks had sampled as mirrored in the
    // ten days before, from logs/checks.tsv: 25,050, the set the lost class file held)
    let first_idx: HashSet<u32> = fs::read_to_string(state("probe_first.idx")).unwrap_or_default().lines().filter_map(|l| l.trim().parse().ok()).collect();
    let probe_first = if first.is_empty() && first_cls.is_empty() && first_idx.is_empty() { 0 } else {
        let (a, b): (Vec<u32>, Vec<u32>) = order.iter().partition(|&&i| first_idx.contains(&i) || first.contains(&pool_key(&g.pools[i as usize])) || first_cls.contains(&(g.pools[i as usize].addr, g.pools[i as usize].id)));
        let n = a.len();
        order = a.into_iter().chain(b).collect();
        n
    };
    // (every pool stays in the order: the feeder skips loaded ones, so a reset after a resume loads them all again)
    if !resumed {
        g.block = start;
    }
    // This index is shared by the initial graph contents of M1 and its M2 replicas.
    // Build it before receiving any blocks.
    g.prepare_v4_ownership();
    let cur = Arc::new(AtomicU64::new(start));
    let jobs: Arc<Mutex<VecDeque<Job>>> = Arc::default();
    let (dtx, drx) = mpsc::channel::<Done>();
    let job_epoch = Arc::new(AtomicU64::new(g.epoch()));
    m1_settings();
    let replay_touch_receipts = replay_first_touch::freeze_builder();
    for index in 0..threads {
        let (j, c, e, o) = (jobs.clone(), cur.clone(), job_epoch.clone(), dtx.clone());
        thread::spawn(move || worker(index == 0, j, c, e, o));
    }
    let prefetch = (replay.is_none() || M1_JOURNAL.load(Relaxed))
        .then(|| Arc::new(Prefetch::new(node_url.clone(), l1_sel.clone(), g.block, 3)));
    let (htx, hrx) = mpsc::channel();
    let head_watch=Arc::new(m1_heads::Heads::default());
    let _ = send::PROOF_HEADS.set(head_watch.clone());
    let bd = dir.to_string();
    if let Some((p, e, pace)) = replay {
        // the replay's clock: a block every `pace` ms once the pools are loaded at P (GO), then a stop
        thread::spawn(move || {
            while !GO.load(Relaxed) {
                thread::sleep(Duration::from_millis(100));
            }
            // (REPLAY_WARM seconds, 300 unless set: the builder bounds the pools just loaded before the first block)
            thread::sleep(Duration::from_secs(std::env::var("REPLAY_WARM").ok().and_then(|x| x.parse().ok()).unwrap_or(300)));
            let ready_run = replay_five::RUN.get();
            if let Some(run) = ready_run {
                while !run.learned.load(Relaxed) {
                    if TERM.load(Relaxed) || PANIC.load(Relaxed) { return; }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            if let Ok(path) = std::env::var("REPLAY_ARRIVAL_LEDGER") {
                let run = ready_run.expect("arrival ledger requires prepared replay");
                let arrivals: Vec<u64> = fs::read_to_string(path).expect("read arrival ledger")
                    .lines().map(|line| line.parse().expect("arrival offset in milliseconds")).collect();
                assert!(arrivals.first() == Some(&0) && arrivals.windows(2).all(|pair| pair[0] <= pair[1]),
                    "arrival offsets must start at zero and be monotonic");
                run.send_arrivals(&arrivals, &htx);
                while search::STEPPED.load(Relaxed) < e && !TERM.load(Relaxed) && !PANIC.load(Relaxed) {
                    thread::sleep(Duration::from_millis(1));
                }
                if !TERM.load(Relaxed) && !PANIC.load(Relaxed) { TERM.store(true, Relaxed); }
                return;
            }
            let m2 = std::env::var("M2").as_deref() == Ok("1");
            // REPLAY_BATCH=k (k > 1): the stress test of 2026-11-20: k blocks released at once (one arrival time), as if the
            // node had held k feed entries back; the pace stays the average rate (k x pace between batches). batches.tsv: first
            // block, last block, release ms, ms until M2 had stepped the last (10 s at most). The blocks are still stepped
            // one by one, in order, each on its own state (every=1)
            let k: u64 = std::env::var("REPLAY_BATCH").ok().and_then(|x| x.parse().ok()).filter(|&k| k > 1).unwrap_or(1);
            let mut log = (k > 1).then(|| OpenOptions::new().create(true).append(true).open(format!("{bd}/batches.tsv")).ok()).flatten();
            assert!(ready_run.is_none() || log.is_some(), "cannot create replay controller ledger");
            let mut n = p + 1;
            while n <= e {
                thread::sleep(Duration::from_millis(pace * k));
                // (never more than two blocks ahead of the graph: where a trace is late the clock waits, as a chain
                // that paused, instead of piling blocks up; and not before M2 has stepped on the block before, 2 s
                // at most: every block is searched on its own state, none passed over while a step runs; a batch
                // starts once M1 holds the batch before)
                while search::READY.load(Relaxed).max(p) + if k > 1 { 1 } else { 2 } < n {
                    thread::sleep(Duration::from_millis(5));
                }
                let t = Instant::now();
                while m2 && search::STEPPED.load(Relaxed).max(p) + 1 < n && t.elapsed() < Duration::from_secs(2) {
                    thread::sleep(Duration::from_millis(1));
                }
                let (last, t0) = ((n + k - 1).min(e), ms());
                if let Some(run) = ready_run { run.feed_release(n, t0); }
                for m in n..=last {
                    if htx.send((m, t0)).is_err() {
                        return;
                    }
                }
                if let Some(f) = log.as_mut() {
                    let t = Instant::now();
                    while m2 && search::STEPPED.load(Relaxed) < last && (ready_run.is_some() || t.elapsed() < Duration::from_secs(10)) {
                        if ready_run.is_some() && (TERM.load(Relaxed) || PANIC.load(Relaxed)) { return; }
                        thread::sleep(Duration::from_millis(1));
                    }
                    if ready_run.is_some() { assert_eq!(search::STEPPED.load(Relaxed), last, "prepared replay failed to finish all five"); }
                    let _ = writeln!(f, "{n}\t{last}\t{t0}\t{}", ms() - t0);
                }
                n = last + 1;
            }
            thread::sleep(Duration::from_secs(10));
            TERM.store(true, Relaxed);
        });
    } else {
        let pf = prefetch.clone().unwrap();
        let (rtx, rrx) = mpsc::channel();
        let watch=head_watch.clone();
        thread::spawn(move || heads(rtx,watch));
        // BURST TEST (2026-11-20): while the file `head_batch` (in the logs dir) holds k > 1, heads are held and released k at a
        // time with one arrival time (the last one's), as if the node had held k feed entries back: M1 fetches and M2 steps them
        // as a burst on the real node. batches_live.tsv: first block, last block, release ms. Remove the file (or write 1) to stop
        let (hb, lg) = (format!("{bd}/head_batch"), format!("{bd}/batches_live.tsv"));
        thread::spawn(move || {
            let mut held: Vec<(u64, u64)> = vec![];
            let mut log = OpenOptions::new().create(true).append(true).open(lg).ok();
            for (n, t) in rrx {
                let k: usize = fs::read_to_string(&hb).ok().and_then(|x| x.trim().parse().ok()).unwrap_or(1);
                held.push((n, t));
                if held.len() < k {
                    continue;
                }
                let t0 = t;
                if held.len() > 1
                    && let Some(f) = log.as_mut()
                {
                    let _ = writeln!(f, "{}\t{}\t{t0}", held[0].0, n);
                }
                for (m, _) in held.drain(..) {
                    pf.kick(m);
                    if htx.send((m, t0)).is_err() {
                        return;
                    }
                }
            }
        });
    }
    // Off-hot-path 16-slot mirror verification thread: never blocks M1 between blocks.
    let (sk_a, sk_bad_a) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let sk_unavailable = Arc::new(AtomicU64::new(0));
    let (sk_tx, sk_rx) = mpsc::sync_channel::<(u64, B256, Vec<Slot>)>(16);
    let (sk_bad_tx, sk_bad_rx) = mpsc::channel::<String>();
    if replay.is_none() {
        let (url, sk_c, sk_bc, unavailable) = (node_url.clone(), sk_a.clone(), sk_bad_a.clone(), sk_unavailable.clone());
        thread::spawn(move || {
            search::idle_class();
            let rpc = Rpc::new(&url);
            for (n, hash, mut pick) in sk_rx {
                for delay_ms in [0, 50, 200] {
                    if delay_ms != 0 { thread::sleep(Duration::from_millis(delay_ms)); }
                    let values = rpc.check_storage(hash, &pick);
                    let mut pending = Vec::new();
                    for ((a,k,ours), value) in pick.drain(..).zip(values) {
                        let Some(v) = value else { pending.push((a,k,ours)); continue };
                        sk_c.fetch_add(1, Relaxed);
                        if v != ours {
                            sk_bc.fetch_add(1, Relaxed);
                            let _ = sk_bad_tx.send(format!("{n}\tslot\t-\t-\t{a}\t{k}\t{ours}\t{v}"));
                        }
                    }
                    pick = pending;
                    if pick.is_empty() { break; }
                }
                unavailable.fetch_add(pick.len() as u64, Relaxed);
            }
        });
    }
    let mut venue_q: VecDeque<Arc<Vec<Value>>> = VecDeque::new();
    let arrivals: Arc<Mutex<HashMap<u64, u64>>> = Arc::default();
    let a2 = arrivals.clone();
    // M2's event stream once it runs, and the mappings its quotes read at their execution block's number (`Fetched`: their
    // word for each next block is read with that block), both for the feed's foretellings too
    let (to_m2, nums): (Arc<Mutex<Option<mpsc::Sender<Ev>>>>, Arc<Mutex<Vec<(Address, B256)>>>) = Default::default();
    let (f1, f2) = (to_m2.clone(), nums.clone());
    // (a replay hears no feed: its blocks come from its clock)
    if replay.is_none() {
        thread::spawn(move || feed(a2, f1, f2));
    }
    let (f1, f2, f3, f4) = (to_m2.clone(), nums.clone(), cur.clone(), dir.to_string());
    // M1 alone unless M2=1: no search, no sender, no competition tracker, no fast feed
    let m2_on = std::env::var("M2").as_deref() == Ok("1");
    let read_only_ordered = search::ORDERED_FIFO.load(Relaxed) && std::env::var("LIVE").as_deref() != Ok("1");
    if m2_on && replay.is_none() && !read_only_ordered {
        thread::spawn(move || fast_feed(f1, f2, f3, f4));
    }
    // the competition tracker: off the hot path
    let cd = dir.to_string();
    if m2_on && std::env::var("COMP").as_deref() == Ok("1") {
        let _ = thread::Builder::new().name("comp".into()).spawn(move || {
            search::idle_class();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| comp::run(cd)));
        });
    }
    let _ = writeln!(sum, "{} start block {start} candidates {} probing {} threads {threads}", ms(), g.pools.len(), order.len());
    let (mut next, mut target, mut minute, mut n_blocks, mut since) = (0usize, start, ms() / 60_000, 0u64, start);
    let (mut head_at, mut busy, mut tries): (HashMap<u64, u64>, HashSet<u32>, HashMap<u32, u32>) = Default::default();
    let (mut later, mut lat_node, mut lat_graph): (Vec<u32>, Vec<u64>, Vec<u64>) = Default::default();
    let mut recorder=record::Recorder::default();
    let mut receipt_shadow = ReceiptShadow::default();
    let mut model_counts = [[0u64;2]; 4];
    let (mut disabled, mut offered, mut receipt_last): ([bool; 3], Option<ReceiptOffer>, [u64; 3]) = Default::default();
    let mut previous_ready: Option<(u64, [u64; 3])> = None;
    let mut ahead = {
        let rpc = Rpc::new(&node_url);
        let pin = |hash: B256| json!({"blockHash":hash,"requireCanonical":true});
        m1_ahead::Ahead::new(M1_AHEAD.load(Relaxed), Box::new(move |hash: B256, list: &[m1_ahead::Entry]| {
            list.chunks(128).flat_map(|ch| {
                let r = rpc.batch(ch.iter().map(|&(a, base, b)| ("eth_getStorageAt", json!([a, m1_ahead::slot(b, base), pin(hash)]))).collect());
                let r = r.ok().filter(|r| r.len() == ch.len()).unwrap_or_else(|| vec![Value::Null; ch.len()]);
                r.into_iter().map(|v| U256::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok().map(B256::from)).collect::<Vec<_>>()
            }).collect()
        }), true)
    };
    let (mut ck, mut ck_bad, mut rej, mut fresh, mut routed) = (0u64, 0u64, 0u64, 0u64, 0u64);
    // loads retried because the node failed (never held against a pool)
    let mut node_retries = 0u64;
    let (mut uses, mut vlive, mut vcand) = (0u64, 0u64, 0u64);
    let mut live: HashSet<Address> = HashSet::new();
    let mut unknown = unknown_report::UnknownReport::new(&dir,&node_url);
    let mut cand: HashSet<Address> = g.pools.iter().flat_map(|p| [p.addr, p.hub]).collect();
    let mut at_addr: HashMap<Address, Vec<u32>> = HashMap::new();
    for (i, p) in g.pools.iter().enumerate() {
        at_addr.entry(p.addr).or_default().push(i as u32);
    }
    let mut retry: HashMap<u32, u64> = HashMap::new();
    // (state/probe_bg, read each minute: background probe jobs at once, above BG; to run the whole probe pass fast in
    // quiet hours and take it back before a session, without a restart)
    let mut probe_bg = 0usize;
    // pool classes (`Graph::cls`) as last saved: a cold start measures its mirrored pools again (the one place a pool is
    // demoted), and any watched or failed pool a log touched after the save (up to the block replayed from) is probed again
    let thr: f64 = std::env::var("EMPTY_WEI").ok().and_then(|x| x.parse().ok()).unwrap_or(1e17);
    if (!live_checkpoint || !m1_chain::enabled()) && let Some(sb) = g.load_class(&state("class.bin"), &found.seen) {
        if !resumed {
            g.cls.iter_mut().filter(|c| **c == 1).for_each(|c| *c = 0);
        }
        let (upto, mut b, mut step, mut n) = (if resumed { g.block } else { start }, sb + 1, 1000u64, 0usize);
        while b <= upto {
            let e = (b + step - 1).min(upto);
            match rpc.call("eth_getLogs", json!([{"fromBlock": hexn(b), "toBlock": hexn(e)}])) {
                Ok(r) => {
                    let mut ps: Vec<u32> = g.touched(&json!({ "logs": r })).into_iter().map(|x| x.1).collect();
                    ps.extend(r.as_array().into_iter().flatten().filter_map(|l| l["address"].as_str()?.parse::<Address>().ok()).flat_map(|a| at_addr.get(&a).filter(|v| v.len() <= 4).into_iter().flatten().copied()));
                    for p in ps {
                        if g.cls[p as usize] >= 2 {
                            (g.cls[p as usize], n) = (0, n + 1);
                        }
                    }
                    (b, step) = (e + 1, 1000);
                }
                Err(x) => {
                    let _ = writeln!(sum, "{} class repair logs {b}-{e}: {x}", ms());
                    step = (step / 2).max(1);
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        let _ = writeln!(sum, "{} classes from block {sb} (resumed {resumed}), {n} touched up to {upto} probed again", ms());
    }
    // (a graph resumed from before classes were saved: its loaded pools are mirrored)
    (0..g.pools.len()).filter(|&i| g.at[i] > 0).for_each(|i| g.cls[i] = 1);
    // Optional opening replay cohort selected solely by historical activity through the parent. Its successful
    // normal loads retain even pools a finite probe samples at zero. Their class and bounds in the original seed
    // stay intact. Every requested load must finish before the first measured release.
    let parent_registry: HashSet<u32> = if let (Some(run), Some(path)) = (replay_five::RUN.get(), std::env::var_os("REPLAY_PARENT_REGISTRY")) {
        let ps = replay_five::parent_registry_pools(&g, run.parent, std::path::Path::new(&path)).expect("invalid replay parent registry cohort");
        let mut q = jobs.lock().unwrap();
        for &p in &ps {
            busy.insert(p);
            q.push_back((p, g.pools[p as usize].clone(), MEASURE));
        }
        replay_five::PARENT_REGISTRY.set(ps.clone()).expect("replay parent cohort already loaded");
        ps.into_iter().collect()
    } else { HashSet::new() };
    let mut parent_load_errors: HashMap<u32,String> = HashMap::new();

    // the rest, bounded cheaply first (`bounds`): at the block the graph is at
    let t = ms();
    let at = if resumed { g.block } else { start };
    let nb = bounds(&mut g, at);
    let mut watch = ThresholdWatches::new(&g.cls, replay.is_none());
    let mut prefer_watch = true;
    let _ = writeln!(sum, "{} bounds: {nb} V2 and V3 pools classed watched by their balances, {} ms", ms(), ms() - t);
    // (the listed pools not mirrored are known mirrored: loaded as a saved class file loads them (class 1, a load without
    // simulation); they and the listed ones without a measured rate are measured in the background once the listed pass
    // is done (`remeasure`: rates and depths price tokens). Replays measure them again like the unprobed ones)
    let mut remeasure: VecDeque<u32> = VecDeque::new();
    let mut rm_in: HashSet<u32> = HashSet::new();
    for &p in &order[..probe_first] {
        let i = p as usize;
        if replay.is_none() && (g.at[i] == 0 || g.meas[i][2..].iter().all(|&v| v == 0.0)) {
            remeasure.push_back(p);
        }
        if g.at[i] == 0 && replay.is_none() {
            g.cls[i] = 1;
        } else if g.at[i] == 0 && g.cls[i] >= 2 {
            g.cls[i] = 0;
        }
    }
    let _ = writeln!(sum, "{} probe_first: {probe_first} pools first, {} of them not mirrored", ms(), order[..probe_first].iter().filter(|&&p| g.at[p as usize] == 0).count());
    // (the listed pools by key, state/listed.keys: "address id" a line, for a restore that does not rely on pool numbers)
    if probe_first > 0 && replay.is_none() {
        let keys: String = order[..probe_first].iter().map(|&p| format!("{:?} {:?}\n", g.pools[p as usize].addr, g.pools[p as usize].id)).collect();
        let _ = fs::write(state("listed.keys"), keys);
    }
    // (one-time pool-set switch, state/keep.class: a loaded pool not in it is unloaded to watched with its measure kept;
    // a touch or the prices' live set loads it again, as for any watched pool; the file is renamed after)
    let keep: HashSet<(Address, B256)> = Graph::mirrored_in(&state("keep.class")).into_iter().collect();
    if !keep.is_empty() && replay.is_none() {
        let mut n = 0usize;
        for i in 0..g.pools.len() {
            if g.at[i] > 0 && !keep.contains(&(g.pools[i].addr, g.pools[i].id)) {
                (g.at[i], g.cls[i], n) = (0, 2, n + 1);
            }
        }
        let _ = fs::rename(state("keep.class"), state("keep.class.done"));
        let _ = writeln!(sum, "{} keep: {} pools on the list, {n} loaded pools not on it unloaded to watched", ms(), keep.len());
    }
    // kept at once (a pass over a million pools is minutes of node reads); and when the node went too far ahead meanwhile to
    // replay from here, start again from them: the next start takes the logs since for what was touched (exit 3)
    if nb > 0 {
        let _ = g.save_class(&state("class.bin"));
        if rpc.call("eth_blockNumber", json!([])).ok().and_then(|v| u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).is_none_or(|h| h > at + 6000) {
            let _ = writeln!(sum, "{} bounds took too long to replay from block {at}: starting again from the saved classes", ms());
            std::process::exit(3);
        }
    }
    // prices are made on a thread of their own from a copy of the classes (a pass over a million pools takes seconds: on
    // this thread it held every block back that long, once a minute); with them, the watched pools live at them
    let (rows, open) = g.rows();
    let (mut price, mut dirty, mut pricing) = (graph::prices(&rows, &open, thr), true, false);
    // (the next rows for the prices' thread, built a slice a pass while no block waits: epoch, next pool, rows, open)
    let (mut rows_build, mut rows_cap): (Option<(u64, usize, Vec<graph::Row>, Vec<Address>)>, usize) = (None, rows.len());
    let (ptx, pin) = mpsc::channel::<(u64,(Vec<graph::Row>, Vec<Address>))>();
    let (pout, prx) = mpsc::channel::<(u64,HashMap<Address, (f64, f64)>, Vec<u32>)>();
    thread::spawn(move || {
        search::idle_class();
        for (epoch,(rows,open)) in pin {
            let price = graph::prices(&rows, &open, thr);
            let lv = rows.iter().filter(|r| r.1 == 2 && graph::live(&r.2, r.3, &price, thr)).map(|r| r.0).collect();
            let _ = pout.send((epoch,price,lv));
        }
    });
    let kind = |g: &Graph, p: u32| if g.cls[p as usize] == 1 { LOAD } else { MEASURE };
    // a resumed run starts M2 at once, so it sees every block from the snapshot's on
    let (mut m2tx, mut fetched): (Vec<mpsc::Sender<Ev>>, Option<mpsc::Receiver<Fetched>>) = if resumed && m2_on {
        let (t, f) = start_m2(&g, &dir, !m1_chain::enabled());
        (t, Some(f))
    } else {
        (vec![], None)
    };
    *to_m2.lock().unwrap() = m2tx.first().cloned();
    // account code that moves after the search first read it (`m1_code`): read on its own thread, handed on by M1 in order
    let (code_tx, code_rx) = mpsc::channel::<(u64, Vec<(Address, Vec<u8>)>)>();
    let code_watch = replay.is_none().then(|| m1_code::Watch::spawn(&node(), move |n, c| _ = code_tx.send((n, c))));
    if resumed {
        let _ = writeln!(sum, "{} resumed at block {} (head {start}): {} pools, {} slots, {} to load", ms(), g.block, g.pools.len(), g.slots.len(), order.iter().filter(|&&p| g.at[p as usize] == 0).count());
    }
    let mut added = 0usize;
    let mut l1p = 0.0f64;
    // our wallets (owner and senders): their receipts go to M3 whatever executor they call
    let mine: HashSet<Address> = ["owner", "sender1", "sender2", "sender3", "sender4"].iter().filter_map(|n| send::key(n)).map(|k| send::address(&k)).collect();
    let mint_burn = [alloy_primitives::keccak256("Mint(address,address,int24,int24,uint128,uint256,uint256)"), alloy_primitives::keccak256("Burn(address,int24,int24,uint128,uint256,uint256)")];
    // from here a stop is a save (before, nothing is ours to save)
    unsafe { libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t) };
    let mut rewound = false;
    let mut chain_cursor = (live_checkpoint && m1_chain::enabled()).then(|| {
        let path=std::path::PathBuf::from(state("graph.bin"));
        m1_chain::strict(m1_chain::Chain::start(path.parent().unwrap(), &blocks, previous_hash.unwrap(), resumed))
    });
    let mut canonical_reset = None;
    let mut checked_revision=0;
    let mut next_tip_check=0;
    let mut check_pending=false;
    loop {
        unknown.flush();
        // stop (the deploy script): M2 saves its search state once it has replayed every block up to ours, then the
        // graph is saved at its block, for the next run to resume
        let asked = fs::metadata(workspace.join("stop")).is_ok();
        // slots fetched and words watched by M2 and its builder: M1's graph keeps them too (exact at their block, every
        // write since applied)
        let intake = |g: &mut Graph, numbered: &mut Vec<(Address, B256)>| {
            while let Some(Ok((epoch, b, kv, w, nb))) = fetched.as_ref().map(|f| f.try_recv()) {
                if epoch != g.epoch() { continue; }
                for ((a, k), v) in kv {
                    g.settle(b, a, k, v);
                }
                for (p, at, d) in w {
                    g.watch(p, at, &d);
                }
                numbered.extend(nb.into_iter().filter(|k| !numbered.contains(k)).collect::<Vec<_>>());
            }
        };
        if asked || TERM.load(Relaxed) || PANIC.load(Relaxed) {
            if let Some(chain)=&mut chain_cursor {
                if PANIC.load(Relaxed) {std::process::exit(70)}
                let applied=previous_hash.unwrap();
                let (tip,rewind)=m1_chain::strict(m1_heads::verified_tip(&rpc,applied)
                    .ok_or_else(||std::io::Error::other("canonical head unavailable on shutdown")));
                if let Some(n)=rewind {
                    let hash=if n==tip.n {tip.hash} else {m1_chain::strict(canonical_checkpoint_hash(&rpc,n)
                        .ok_or_else(||std::io::Error::other("replacement hash unavailable on shutdown")))};
                    let new=(n,hash);
                    if new!=applied {
                        m1_chain::strict(chain.reset(&blocks,new));
                        previous_hash=Some(new);
                        g.reset(n);
                        g.cls.fill(0);
                        g.meas.fill([0.0;4]);
                        nums.lock().unwrap().clear();
                        job_epoch.store(g.epoch(),Relaxed);
                        for tx in &m2tx {let _=tx.send(Ev::Reset(n));}
                    }
                }
            }
            // M2's search state is current only where M2 saved it now: then stamped with the graph's save (what M2 sent
            // before it saved is in the graph's)
            let saved = m2tx.first().is_some_and(|tx| {
                let (st, sr) = mpsc::channel();
                search::STOPPING.store(true, Relaxed);
                tx.send(Ev::Save(st)).is_ok() && sr.recv_timeout(Duration::from_secs(120)) == Ok(true)
            });
            intake(&mut g, &mut *nums.lock().unwrap());
            let known_hash = previous_hash.filter(|&(height, hash)| {
                live_checkpoint && height == g.block && !PANIC.load(Relaxed)
                    && canonical_checkpoint_hash(&rpc, height) == Some(hash)
            }).map(|(_, hash)| hash);
            let r = if let Some(chain)=&mut chain_cursor {
                let hash=m1_chain::strict(known_hash.ok_or_else(||std::io::Error::other("checkpoint changed branch")));
                let cursor=m1_chain::strict(chain.seal(&blocks,(g.block,hash)));
                Ok(m1_chain::strict(g.save_checkpoint_bound(&state("graph.bin"),Some(hash),Some(cursor))))
            } else {g.save_checkpoint(&state("graph.bin"),known_hash)};
            let _ = g.save_class(&state("class.bin"));
            if saved && r.is_ok() {
                let _ = File::options().write(true).open(state("search.bin")).and_then(|f| f.set_modified(SystemTime::now()));
            }
            let panicked = PANIC.load(Relaxed) && !asked;
            let _ = writeln!(sum, "{} stop{}: graph saved at block {} ({} pools, {} slots) {r:?}, search saved {saved}", ms(), if panicked { " after a panic" } else { "" }, g.block, g.pools.len(), g.slots.len());
            let _ = fs::remove_file(workspace.join("stop"));
            // after a panic: a failure, so systemd starts it again
            std::process::exit(if panicked { 70 } else { 0 });
        }
        intake(&mut g, &mut *nums.lock().unwrap());
        if let Ok((epoch,p,lv)) = prx.try_recv() && epoch==g.epoch() {
            (price, pricing) = (p, false);
            let mut q = jobs.lock().unwrap();
            for p in lv.into_iter().filter(|&p| replay.is_none() && g.cls[p as usize] == 2) {
                if busy.insert(p) {
                    q.push_back((p, g.pools[p as usize].clone(), MEASURE));
                }
            }
        }
        if let Ok((n, t)) = hrx.recv_timeout(Duration::from_millis(10)) {
            head_at.insert(n, t);
            target = target.max(n);
            while let Ok((n, t)) = hrx.try_recv() {
                head_at.insert(n, t);
                target = target.max(n);
            }
            // idle work stops for a head as it is announced, not once its writes are traced: the node traces it on cores
            // that work shares, and M2 is free when the block comes
            search::HEAD.fetch_max(target, Relaxed);
        }
        // (12,000 blocks, 20 min: the bounds pass at a cold start takes minutes; the node keeps 30 min of state)
        // a replay starts by loading every mirrored pool at its block P (as after a lost sync), then lets its clock go
        if let Some(r) = replay {
            if !rewound {
                (rewound, target) = (true, r.0);
            } else if !GO.load(Relaxed) && g.block == r.0 && next >= order.len() && busy.is_empty() && jobs.lock().unwrap().is_empty() {
                if !parent_registry.is_empty() {
                    let mut status = File::create(format!("{dir}/parent-registry-loads.tsv")).expect("open replay cohort status");
                    writeln!(status, "pool_index\tloaded_at\terror").unwrap();
                    let mut ps: Vec<_> = parent_registry.iter().copied().collect();
                    ps.sort_unstable();
                    let mut unresolved = 0;
                    for p in ps {
                        let loaded = g.at[p as usize];
                        let error = parent_load_errors.get(&p).map_or("", |e| e.as_str());
                        writeln!(status, "{p}\t{loaded}\t{}", error.replace(['\t','\n'], " ")).unwrap();
                        unresolved += usize::from(loaded != r.0);
                    }
                    if unresolved > 0 && std::env::var("REPLAY_REGISTRY_DIAGNOSTIC").as_deref() != Ok("1")
                        && std::env::var("REPLAY_REGISTRY_REPORT_UNRESOLVED").as_deref() != Ok("1") {
                        eprintln!("replay parent registry {unresolved}/{} pools failed to load at {}; see parent-registry-loads.tsv", parent_registry.len(), r.0);
                        std::process::exit(2);
                    }
                }
                if replay_five::RUN.get().is_some() && let Some(builder) = m2tx.get(1) {
                    builder.send(Ev::ReplayParentLoaded(r.0)).unwrap();
                }
                GO.store(true, Relaxed);
                let _ = writeln!(sum, "{} replay: {} pools loaded at block {}, clock to {} every {} ms", ms(), g.at.iter().filter(|&&x| x > 0).count(), r.0, r.1, r.2);
            }
        }
        let now=ms();
        if live_checkpoint && (check_pending || checked_revision!=head_watch.revision() || (now>=next_tip_check && head_watch.silence(now))) {
            if check_pending && now<next_tip_check {continue}
            check_pending=true;
            next_tip_check=now+100;
            let revision=head_watch.revision();
            let before=head_watch.sequence();
            if revision!=checked_revision {
                // The applied parent may still be canonical while prefetched
                // descendants or an early receipt offer belong to its old child.
                if let Some(pf)=&prefetch { pf.clear(g.block); }
                offered=None;
            }
            let Some(applied)=previous_hash.filter(|&(n,_)|n==g.block) else {continue};
            let Some((tip,reset))=m1_heads::verified_tip(&rpc,applied) else {continue};
            if !head_watch.verified(revision,before,tip) {continue}
            (checked_revision,check_pending,next_tip_check)=(revision,false,now+1000);
            target=tip.n;
            canonical_reset=reset;
            if reset.is_some() {
                search::HEAD.store(tip.n,Relaxed);
            }
        }
        // (a replay: from a saved graph of any other block, earlier or later; until then its clock stands)
        if canonical_reset.is_some() || (chain_cursor.is_none() && replay.is_none() && target > g.block + 12000) || replay.is_some_and(|r| rewound && !GO.load(Relaxed) && g.block != r.0) {
            let displaced=canonical_reset.is_some();
            let reset = canonical_reset.take().unwrap_or(target);
            let _ = writeln!(sum, "{} chain resync: node {target} graph {} reloading pools at {reset}", ms(), g.block);
            previous_hash = if live_checkpoint {
                let Some(hash) = canonical_checkpoint_hash(&rpc, reset) else {
                    head_watch.invalidate();
                    canonical_reset = None;
                    continue;
                };
                let new=(reset,hash);
                if let Some(chain)=&mut chain_cursor {
                    if previous_hash==Some(new) {continue}
                    m1_chain::strict(chain.reset(&blocks,new));
                }
                Some(new)
            } else { None };
            offered = None;
            previous_ready=None;
            head_at.clear();
            if live_checkpoint { arrivals.lock().unwrap().clear(); }
            search::READY.store(reset,Relaxed);
            g.reset(reset);
            if displaced {
                g.shared.clear();
                g.watched.clear();
                price.clear();
                (dirty,pricing)=(true,false);
                venue_q.clear();
                tries.clear();
                retry.clear();
                unknown.reset();
                found.fac.clear();
                found.regs.clear();
                g.cls.fill(0);
                g.meas.fill([0.0;4]);
                nums.lock().unwrap().clear();
                l1p=0.0;
            }
            if let Some(pf) = &prefetch {
                pf.clear(reset);
            }
            for tx in &m2tx {
                let _ = tx.send(Ev::Reset(reset));
            }
            cur.store(reset, Relaxed);
            {
                let mut queue = jobs.lock().unwrap();
                queue.clear();
                job_epoch.store(g.epoch(), Relaxed);
            }
            (busy, since, next, live) = (HashSet::new(), reset, 0, HashSet::new());
            watch = ThresholdWatches::new(&g.cls, replay.is_none());
        }
        while g.block < target {
            if live_checkpoint && head_watch.revision()!=checked_revision {break}
            while let Ok((hn, ht)) = hrx.try_recv() {
                head_at.insert(hn, ht);
                target = target.max(hn);
                search::HEAD.fetch_max(target, Relaxed);
            }
            let n = g.block + 1;
            let t0 = ms();
            // (m2.conf prof=1: the stages of this block in us from here, `prof` M rows)
            let (pf, mut pt) = (prof::ON.load(Relaxed).then(Instant::now), [0u64; 10]);
            let at = |pf: Option<Instant>| pf.map_or(0, |p| p.elapsed().as_micros() as u64);
            let enabled = RCPT.load(Relaxed) && !m2tx.is_empty();
            let mut offer = |(r, hd, fee): ReceiptPart| {
                if !enabled || offered.as_ref().is_some_and(|o| o.height == n) { return; }
                let layouts = RECEIPT_LAYOUTS.read().unwrap().clone();
                let pred = from_receipts(&g, &r, hd.ts, &layouts);
                let at = ms();
                let first = arrivals.lock().unwrap().get(&n).copied().into_iter().chain(head_at.get(&n).copied())
                    .filter(|&t| t != 0).min().unwrap_or(at);
                let mut models = receipt_models(&g,&pred);
                models.retain(|&p|g.pools[p as usize].fam==Fam::V4);
                let ids: Vec<_> = models.iter().filter(|&&p| !disabled[if g.pools[p as usize].fam==Fam::V3 {1} else {2}])
                    .map(|&p| {let q=&g.pools[p as usize]; (q.addr,q.id)}).collect();
                let mut w: Vec<_> = pred.iter().filter(|(k,d)| models.contains(&d.2) && !disabled[receipt_family(d.1)] && g.slots.contains_key(*k)).map(|(&(a,k), &(v,_,_))| (a,k,v)).collect();
                if w.is_empty() {
                    offered=Some(ReceiptOffer{height:n,timestamp:hd.ts,receipts:r,words:pred,sent:HashSet::new()});
                    return;
                }
                w.sort_unstable_by_key(|v| (v.0,v.1));
                let sent = w.iter().map(|x| (x.0,x.1)).collect();
                if m2tx[0].send(Ev::Told(n,w,vec![],hd,[at,r.len() as u64,0,1,first],ids,Some(fee))).is_ok() {
                    offered = Some(ReceiptOffer {height:n, timestamp:hd.ts, receipts:r, words:pred, sent});
                }
            };
            let pre_rx = prefetch.as_ref().and_then(|pf| pf.take_through(n, target));
            // (m1_ahead: this block's numbered words come from the read ahead, after its writes; none read here)
            let ahead_bases = nums.lock().unwrap().clone();
            ahead.set_k(M1_AHEAD.load(Relaxed));
            let from_ahead = replay.is_none() && live_checkpoint && search::ordered_fifo() && ahead.covered(n, &ahead_bases);
            let skip_read = from_ahead && !M1_AHEAD_VERIFY.load(Relaxed);
            let ((d, rec, (hd, l1u), ready, raw, (queued, trace), identity), mut nk) = thread::scope(|sc| {
                let mut bases = if skip_read { vec![] } else { nums.lock().unwrap().clone() };
                let use_hash = search::ordered_fifo() && live_checkpoint;
                let nk = (!use_hash && !bases.is_empty()).then(|| {
                    let rpc = &rpc;
                    let keys = std::mem::take(&mut bases);
                    let sp = Instant::now();
                    sc.spawn(move || (sp.elapsed().as_micros() as u64, numbered(rpc, &keys, n, n)))
                });
                // (the hash-pinned words go out with the packet, at the hash the node announced for n; kept only if the
                // packet is that block, else read again after it: 6 ms p50, 117 ms on busy blocks, serial before)
                let pinned = |hash: B256| json!({"blockHash":hash,"requireCanonical":true});
                let beside = (use_hash && !bases.is_empty()).then(|| head_watch.hash_of(n)).flatten().map(|hash| {
                    let (rpc, keys) = (&rpc, bases.clone());
                    let sp = Instant::now();
                    (hash, sc.spawn(move || (sp.elapsed().as_micros() as u64, numbered_at(rpc, &keys, n, pinned(hash)))))
                });
                let pre = pre_rx.is_some();
                let data = pre_rx.and_then(|rx| finish_block(rx,&mut offer)).unwrap_or_else(|| fetch_block_data(&rpc, n, ms(), &l1_sel, enabled.then_some(&mut offer)));
                (pt[0], pt[9]) = (at(pf), pre as u64);
                let mut took = |(d, w): (u64, Vec<((Address, B256), B256)>)| { pt[2] = d; w };
                let words = if use_hash && !bases.is_empty() {
                    match (beside, data.6) {
                        // (a read that came back empty, the block not yet readable at its hash, is made again as before)
                        (Some((at, job)), Some((_, hash))) if at == hash => Some(took(job.join().unwrap())).filter(|w| !w.is_empty()).unwrap_or_else(|| numbered_at(&rpc, &bases, n, pinned(hash))),
                        (_, id) => id.map_or_else(Vec::new, |(_,hash)| numbered_at(&rpc, &bases, n, pinned(hash))),
                    }
                } else { nk.map(|job| took(job.join().unwrap())).unwrap_or_default() };
                (data, words)
            });
            pt[1] = at(pf);
            // the block's writes, receipts (one per transaction, as the traces) and header, all of them, or retry it
            let (writes, rec, hd) = match (d, rec, hd) {
                (Ok(w), Some(r), Some(hd)) if r.len() == w.per_tx.len() => (w, r, hd),
                (d, r, hd) => {
                    let _ = writeln!(sum, "{t0} block {n} incomplete, retrying: diff {} receipts {} header {}", d.as_ref().map_or_else(|e| e.clone(), |w| format!("{} txs", w.per_tx.len())), r.map_or("failed".into(), |r| format!("{} txs", r.len())), if hd.is_some() { "ok" } else { "failed" });
                    break;
                }
            };
            if live_checkpoint {
                let announced_other=identity.is_some_and(|(_,hash)| head_watch.conflicts(n,hash));
                if announced_other || head_watch.revision()!=checked_revision {
                    if announced_other {head_watch.invalidate()}
                    if let Some(pf)=&prefetch {pf.clear(g.block);}
                    offered=None;
                    break;
                }
            }
            if writes.verify_canonical && (identity.is_none() || canonical_checkpoint_hash(&rpc, n) != identity.map(|x| x.1)) {
                if let Some(pf) = &prefetch { pf.clear(g.block); }
                offered = None;
                break;
            }
            if live_checkpoint || M1_JOURNAL.load(Relaxed) || M1_NATIVE.load(Relaxed) {
                let Some((parent, _)) = identity else { break };
                if previous_hash != Some((g.block, parent)) {
                    // Recheck the applied height once on activation or after a parent mismatch.
                    let Ok(h) = rpc.call("eth_getBlockByNumber", json!([hexn(g.block), false])) else { break };
                    let Some((_, canonical)) = block_identity(&h) else { break };
                    if previous_hash.is_some_and(|old| old != (g.block, canonical)) {
                        canonical_reset = Some(g.block);
                    }
                    if canonical_reset.is_some() || canonical != parent {
                        if let Some(pf) = &prefetch { pf.clear(g.block); }
                        offered = None;
                        break;
                    }
                }
            }
            let l1u = if let Some(fee) = l1u {
                fee
            } else if live_checkpoint {
                let Some(fee) = identity.and_then(|(_, hash)| canonical_fee(&rpc, n, hash, &l1_sel)) else { break; };
                fee.0
            } else {
                l1p
            };
            // Only an accepted block can supply the fee for a subsequent offline replay.
            l1p = l1u;
            recorder.push(&g,n,raw,&rec,&mut sum);
            pt[3] = at(pf);
            let t1 = ms();
            // (a replay's seconds are its blocks': plans and their programs run in the span's time, not today's)
            if replay.is_some() {
                search::SKEW.store(ms() as i64 - hd.ts as i64 * 1000, Relaxed);
            }
            // (the block's own writes are in: bounds M2 makes ahead on its foretold ones stop here)
            search::READY.store(n, Relaxed);
            let source_hash = writes.source_hash.filter(|&hash| identity.is_some_and(|(_, h)| h == hash));
            let (per_tx, reset_source) = writes.for_primary(&mut g, n);
            let wr = Arc::new(per_tx.concat());
            let started = Instant::now();
            let layouts = RECEIPT_LAYOUTS.read().unwrap().clone();
            let mut bad = [0; 3];
            let (derived, sent) = match offered.take().filter(|o| o.height == n) {
                Some(o) if Arc::ptr_eq(&o.receipts,&rec) && o.timestamp == hd.ts => (o.words,(!o.sent.is_empty()).then_some(o.sent)),
                other => {
                    // A retried height may return another receipt batch. Check what was
                    // actually offered too. The usual path reuses the original derivation.
                    if let Some(o) = other { bad = receipt_conflicts(&g, &o.words, &wr); }
                    (from_receipts(&g, &rec, hd.ts, &layouts),None)
                }
            };
            let models=receipt_model_matches(&g,&derived,&receipt_models(&g,&derived),&wr);
            receipt_shadow.time_us[0] += started.elapsed().as_micros();
            pt[4] = at(pf);
            let mut ch: HashSet<u32> = g.apply(n, &wr).into_iter().collect();
            pt[5] = at(pf);
            if replay.is_none() && let Some((parent, hash)) = identity {
                ahead.advance(n, parent, hash, &wr, reset_source.is_some());
                match (from_ahead, ahead.take(n, &ahead_bases)) {
                    (true, Some(v)) if skip_read => { nk = v; ahead.counts[0] += 1; }
                    (true, Some(v)) => {
                        let read: HashMap<_, _> = nk.iter().copied().collect();
                        ahead.counts[2] += v.iter().filter(|(k, x)| read.get(k).is_some_and(|y| y != x)).count() as u64;
                        ahead.counts[1] += 1;
                        ahead.counts[4] += 1;
                        ahead.counts[5] += v.iter().filter(|(k, _)| read.contains_key(k)).count() as u64;
                    }
                    // (covered before the block but not after its writes: a reset, or another parent)
                    (true, None) if skip_read => { nk = numbered_at(&rpc, &ahead_bases, n, json!({"blockHash":hash,"requireCanonical":true})); ahead.counts[1] += 1; }
                    _ => ahead.counts[1] += 1,
                }
                ahead.ask(&ahead_bases);
            }
            previous_hash = identity.map(|(_, hash)| (n, hash));
            g.number(n, &nk);
            pt[6] = at(pf);
            let touched: Vec<_> = rec.iter().map(|r| g.touched(r)).collect();
            for (w, pools) in per_tx.iter().zip(&touched) {
                if !pools.is_empty() {
                    g.own(w, pools);
                    ch.extend(pools.iter().map(|x| x.1));
                }
            }
            // a pool not mirrored that anything touched (a write at its own contract, its id in a log of its singleton, a V4
            // pool's own slots): measured again now
            let mut unresolved_touch = false;
            {
                // Include direct receipts and registered-asset transfers. A funding transfer
                // need not write the pool account. The worker queue deduplicates all sources.
                let direct = if replay.is_none() { g.direct_receipt_candidates(&rec, &at_addr) } else { HashSet::new() };
                let mut q = jobs.lock().unwrap();
                for p in wr.iter().flat_map(|s| at_addr.get(&s.0).filter(|v| v.len() <= 4).into_iter().flatten().copied()).chain(ch.iter().copied()).chain(direct) {
                    unresolved_touch |= search::proof_fifo() && g.at[p as usize] == 0;
                    if let Some(touched) = watch.inflight.get_mut(&p) { *touched = true; }
                    if replay.is_none() && g.at[p as usize] == 0 && !search::skipped(&g, p) && busy.insert(p) {
                        tries.remove(&p);
                        q.push_front((p, g.pools[p as usize].clone(), MEASURE));
                    }
                }
            }
            // (from here the mirrored ones alone: M2 and its builder know no other pool's state)
            let ch: Vec<u32> = ch.into_iter().filter(|&p| g.at[p as usize] > 0).collect();
            let before = receipt_shadow.kinds;
            for &p in &ch {
                let f=match g.pools[p as usize].fam {Fam::V2=>0,Fam::V3=>1,Fam::V4=>2,_=>3};
                model_counts[f][1]+=1; model_counts[f][0]+=u64::from(models.contains(&p));
            }
            let (certified, shadow_later) = if let Some(sent) = sent {
                let started = Instant::now();
                let unsent: HashSet<_>=derived.iter().filter(|(k,_)|!sent.contains(*k)).map(|(_,v)|v.2).collect();
                let full=models.difference(&unsent).copied().collect();
                receipt_shadow.compare(&g, derived, &wr, &ch);
                receipt_shadow.time_us[1] += started.elapsed().as_micros();
                (Some(Arc::new(ReceiptProof{sent:true,pools:full,words:sent})), None)
            } else {
                let proof=(!models.is_empty()).then(||{
                    let words=derived.iter().filter(|(_,v)|models.contains(&v.2)).map(|(k,_)|*k).collect();
                    Arc::new(ReceiptProof{sent:false,pools:models,words})
                });
                (proof,Some(derived))
            };
            let done_us = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
            pt[7] = at(pf);
            let t2 = done_us / 1000;
            let f = arrivals.lock().unwrap().get(&n).copied().unwrap_or(0);
            let h = head_at.remove(&n).unwrap_or(0);
            if let Some(chain)=&mut chain_cursor {
                let (parent,hash)=identity.expect("validated live block identity");
                let row=format!("{n}\t{f}\t{h}\t{t0}\t{t1}\t{t2}\t{}\t{}\n",wr.len(),ch.len());
                m1_chain::strict(chain.commit(&mut blocks,n,parent,hash,&row));
            }
            cur.store(n, Relaxed);
            let arrival = [f, h].into_iter().filter(|&t| t > 0).min();
            if let Some((prev, ready)) = previous_ready.replace((n, ready))
                && prev + 1 == n && let Some(arrival) = arrival {
                receipt_shadow.timing[0] += 1;
                for (count, at) in receipt_shadow.timing[1..].iter_mut().zip(ready) {
                    *count += u64::from(at > arrival);
                }
            }
            if !m2tx.is_empty() {
                // pools whose liquidity changed: V4 ModifyLiquidity, and Mint/Burn of address-held pools (V3), with the liquidity
                // each adds (V4 liquidityDelta above 0, a V3 Mint's amount; 0 for a removal; infinite where unread)
                let liq: Vec<(u32, f64)> = rec
                    .iter()
                    .flat_map(|r| r["logs"].as_array().into_iter().flatten())
                    .filter_map(|l| {
                        let word = |k: usize| l["data"].as_str().and_then(|d| alloy_primitives::hex::decode(d.trim_start_matches("0x")).ok()).and_then(|d| d.get(k * 32..k * 32 + 32).map(U256::from_be_slice));
                        if let Some(p) = g.liquidity(l) {
                            return Some((p, word(2).map_or(f64::INFINITY, |d| if d.bit(255) { 0.0 } else { search::fup(d) })));
                        }
                        let t0: B256 = l["topics"][0].as_str()?.parse().ok()?;
                        let a: Address = l["address"].as_str()?.parse().ok()?;
                        let p = mint_burn.contains(&t0).then(|| at_addr.get(&a).filter(|v| v.len() == 1).map(|v| v[0])).flatten()?;
                        Some((p, if t0 == mint_burn[0] { word(1).map_or(f64::INFINITY, search::fup) } else { 0.0 }))
                    })
                    .collect();
                search::HEAD.fetch_max(n, Relaxed);
                for tx in &m2tx {
                    let _ = tx.send(Ev::Block(n, wr.clone(), ch.clone(), arrival.unwrap_or(0), liq.clone(), hd, l1u, ms(), nk.clone(), certified.clone(), reset_source.clone(), identity.map(|(_,hash)| (send::ProofBlock { height: n, hash, revision: checked_revision }, !unresolved_touch && source_hash.is_some() && live_checkpoint)), replay_touch_receipts.then(|| rec.clone())));
                }
                // who traded: after the hand-off (no search waits on it, and it parses every receipt)
                let ours: Vec<Value> = rec.iter().filter(|r| r["from"].as_str().and_then(|t| t.parse::<Address>().ok()).is_some_and(|f| mine.contains(&f))).cloned().collect();
                // pools each transaction touched: its storage writes at a pool's own address, and hub pools by event id
                let addr = |r: &Value, k: &str| r[k].as_str().and_then(|x| x.parse::<Address>().ok()).unwrap_or_default();
                let txs: Vec<Touch> = per_tx
                    .iter()
                    .zip(rec.iter()).zip(touched)
                    .filter_map(|((w, r), pools)| {
                        let mut ps: Vec<u32> = w.iter().flat_map(|s| at_addr.get(&s.0).filter(|v| v.len() == 1).into_iter().flatten().copied()).collect();
                        ps.extend(pools.into_iter().map(|x| x.1));
                        ps.sort_unstable();
                        ps.dedup();
                        let num = |k: &str| r[k].as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                        (!ps.is_empty()).then(|| (addr(r, "from"), addr(r, "to"), num("effectiveGasPrice").saturating_sub(hd.fee), num("gasUsed"), ps, num("transactionIndex")))
                    })
                    .collect();
                if let Some(f) = comp::FEED.get()
                    && f.try_send(comp::Block { n, fee: hd.fee, rec: Arc::clone(&rec), touch: txs.iter().map(|t| (t.5, t.4.clone())).collect() }).is_err()
                {
                    comp::DROPS.fetch_add(1, Relaxed);
                }
                // Only M2 settles paper and tracks competition. The builder ignores Seen.
                let _ = m2tx[0].send(Ev::Seen(n, hd.fee, ours, txs));
                if let Some(w) = &code_watch {
                    w.offer(n, &rec[..], reset_source.as_deref().map_or(&[][..], |b| b.resets()));
                }
                while let Ok((b, c)) = code_rx.try_recv() {
                    let c: Vec<(Address, quote::Code)> = c.into_iter().map(|(a, x)| (a, quote::raw(x))).collect();
                    for tx in &m2tx {
                        let _ = tx.send(Ev::Code(b, c.clone()));
                    }
                }
            }
            let started = Instant::now();
            if let Some(d) = shadow_later { receipt_shadow.compare(&g, d, &wr, &ch); }
            for (kind, row) in receipt_shadow.kinds.iter().enumerate() {
                bad[receipt_family(kind)] += row[1]-before[kind][1] + row[3]-before[kind][3];
            }
            for (f,count) in bad.into_iter().enumerate().filter(|x| x.1 != 0) {
                if !disabled[f] && enabled {
                    let _ = writeln!(sum, "{} receipt derivation disabled: block {n} family {} contradicted {count}", ms(), ["V2","V3","V4"][f]);
                }
                disabled[f] = true;
                if enabled { RCPT_COUNTS[2].fetch_add(count, Relaxed); }
            }
            receipt_shadow.time_us[1] += started.elapsed().as_micros();
            if let Some(log) = &mut trace_log {
                let _ = writeln!(log, "{n}\t{h}\t{queued}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", trace.request,
                    trace.headers, trace.body, trace.parsed, ready[2], trace.mode, u8::from(M1_YIELD.load(Relaxed)));
            }
            if pf.is_some() {
                let c = trace.node;
                prof::line(&format!("M\t{t0}\t{n}\tfetch={}\twords={}\twords_delay={}\tcheck={}\tprep={}\tapply={}\tnumber={}\tdone={}\tpre={}\twrites={}\tpools={}\tqueued={queued}\treq={}\thdrs={}\tbody={}\tparsed={}\tmode={}\tnode_in={}\tnode_exec={}\tnode_commit={}\tnode_pub={}\tgraph={done_us}\tfeed={f}\thead={h}",
                    pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7], pt[9], wr.len(), ch.len(), trace.request, trace.headers, trace.body, trace.parsed, trace.mode,
                    c.and_then(|v|v.ingress).unwrap_or(0), c.map_or(0,|v|v.execution), c.map_or(0,|v|v.commit), c.map_or(0,|v|v.publication)));
            }
            if let (Some(log), Some((_, hash))) = (&mut ingress_log, identity) {
                let c = trace.node;
                let _ = writeln!(log, "{n}\t{hash}\t{}\t{}\t{}\t{}\t{done_us}",
                    c.and_then(|v|v.ingress).unwrap_or(0), c.map_or(0,|v|v.execution),
                    c.map_or(0,|v|v.commit), c.map_or(0,|v|v.publication));
            }
            if chain_cursor.is_none() {let _ = writeln!(blocks, "{n}\t{f}\t{h}\t{t0}\t{t1}\t{t2}\t{}\t{}", wr.len(), ch.len());}
            if f > 0 && h >= f {
                lat_node.push(h - f);
            }
            if h > 0 && t2 >= h {
                lat_graph.push(t2 - h);
            }
            n_blocks += 1;
            for r in rec.iter() {
                for l in r["logs"].as_array().into_iter().flatten() {
                    for p in take(&mut g, &mut found, &rpc, n, l, true) {
                        cand.extend([g.pools[p as usize].addr, g.pools[p as usize].hub]);
                        at_addr.entry(g.pools[p as usize].addr).or_default().push(p);
                        order.push(p);
                        fresh += 1;
                        for tx in &m2tx {
                            let _ = tx.send(Ev::Add(g.pools[p as usize].clone()));
                        }
                    }
                    if let Some(p) = g.sender(l)
                        && g.at[p as usize] > 0
                        && busy.insert(p)
                    {
                        routed += 1;
                        jobs.lock().unwrap().push_back((p, g.pools[p as usize].clone(), LOAD));
                    }
                }
            }
            if venue_q.len() < 64 {
                venue_q.push_back(Arc::clone(&rec));
            }
            let mut q = jobs.lock().unwrap();
            let done: Vec<u32> = if n % 2 == 0 { ch.iter().copied().filter(|&p| g.at[p as usize] > 0).collect() } else { vec![] };
            let c = if !done.is_empty() { Some(done[(xs(&mut s) % done.len() as u64) as usize]) } else { (0..8).filter_map(|_| order.get((xs(&mut s) % order.len().max(1) as u64) as usize).copied()).find(|&p| g.at[p as usize] > 0) };
            if let Some(c) = c.filter(|_| replay.is_none())
                && busy.insert(c)
            {
                q.push_front((c, g.pools[c as usize].clone(), CHECK));
            }
            drop(q);
            if replay.is_none() {
                let pick: Vec<(Address, B256, B256)> = wr
                    .iter()
                    .filter(|x| x.1 != BAL)
                    .filter_map(|x| g.slots.get(&(x.0, x.1)).map(|v| (x.0, x.1, v.0)))
                    .take(16)
                    .collect();
                if !pick.is_empty() {
                    let count = pick.len() as u64;
                    if identity.is_none_or(|(_,hash)| sk_tx.try_send((n,hash,pick)).is_err()) {
                        sk_unavailable.fetch_add(count, Relaxed);
                    }
                }
            }
            while let Ok((hn, ht)) = hrx.try_recv() {
                head_at.insert(hn, ht);
                target = target.max(hn);
                search::HEAD.fetch_max(target, Relaxed);
            }
        }
        // (the prices' rows: 65,536 pools a pass, 3-10 ms, only while no block waits; sent whole, in the epoch begun)
        if g.block >= target && let Some(b) = rows_build.as_mut() {
            let end = (b.1 + 65_536).min(g.pools.len());
            g.rows_into(b.1..end, &mut b.2, &mut b.3);
            b.1 = end;
            if end == g.pools.len() && let Some((epoch, _, rows, open)) = rows_build.take() {
                if epoch == g.epoch() {
                    (rows_cap, pricing) = (rows.len(), ptx.send((epoch, (rows, open))).is_ok());
                } else { dirty = true; }
            }
        }
        // Drain deferred venue classification and background slot-check mismatches once caught up.
        while let Ok(line) = sk_bad_rx.try_recv() {
            let _ = writeln!(bads, "{line}");
        }
        while let Some(rec) = venue_q.pop_front() {
            for r in rec.iter() {
                for a in venues(r) {
                    uses += 1;
                    if live.contains(&a) || g.home.contains_key(&a) {
                        vlive += 1;
                    } else if cand.contains(&a) {
                        vcand += 1;
                        let now = ms();
                        for &p in at_addr.get(&a).filter(|v| v.len() <= 4).into_iter().flatten() {
                            if replay.is_none() && g.at[p as usize] == 0 && retry.get(&p).is_none_or(|&t| now > t + 600_000) && busy.insert(p) {
                                retry.insert(p, now);
                                tries.remove(&p);
                                jobs.lock().unwrap().push_back((p, g.pools[p as usize].clone(), kind(&g, p)));
                            }
                        }
                    } else {
                        unknown.observe(a);
                    }
                }
            }
            if hrx.try_recv().map(|(hn, ht)| {
                head_at.insert(hn, ht);
                target = target.max(hn);
                search::HEAD.fetch_max(target, Relaxed);
            }).is_ok() {
                break;
            }
        }
        while let Ok((generation, p, b, k, r, took, toks, full, m)) = drx.try_recv() {
            if generation != g.epoch() || b < since {
                continue;
            }
            if k == WATCH {
                busy.remove(&p);
                let promote = watch.finish(p, b, r.is_ok());
                if promote && g.at[p as usize]==0 && busy.insert(p) {
                    jobs.lock().unwrap().push_back((p,g.pools[p as usize].clone(),MEASURE));
                }
                continue;
            }
            let pool = &g.pools[p as usize];
            if g.retry_reset_load(b, r.as_deref().unwrap_or(&[]), &full, pool) {
                jobs.lock().unwrap().push_back((p, pool.clone(), k));
                continue;
            }
            busy.remove(&p);
            if !toks.is_empty() {
                g.tokens.extend(&toks);
                g.pools[p as usize].tokens = toks;
            }
            let (fam, addr, hub) = (g.pools[p as usize].fam, g.pools[p as usize].addr, g.pools[p as usize].hub);
            if took > 5000 {
                let _ = writeln!(sum, "{} slow job: pool {p} {fam:?} {} {} {took} ms {}", ms(), pool_key(&g.pools[p as usize]), KINDS[k as usize], r.as_ref().map_or_else(|e| e.as_str(), |_| "ok"));
            }
            match r {
                Ok(reads) if g.block.saturating_sub(b) <= MAX_MERGE_AGE => {
                    // A successful full measurement supplies mirror state. Sampled maxima and
                    // asynchronous conversion prices are scheduling hints; neither proves both
                    // directions below the threshold at the current block.
                    if let Some(m) = m {
                        (g.meas[p as usize], dirty) = (m, true);
                    }
                    g.cls[p as usize] = 1;
                    let (mut bad, mut miss) = (vec![], vec![]);
                    g.merge(p, b, &reads, &mut bad, &mut miss);
                    // a non-empty word of a span held whole that the mirror lacked breaks the rule quotes rely on
                    // (M2-PROOF.md A1): logged as a wrong value
                    let ms: HashSet<B256> = miss.iter().filter(|x| x.0 == addr).map(|x| x.1).collect();
                    if !ms.is_empty() && g.block >= b {
                        for (base, lo, hi) in spans_of(&g, &g.pools[p as usize]) {
                            for s in (lo..=hi).map(|k| B256::from(alloy_primitives::keccak256([int(k), w(base)].concat()))).filter(|s| ms.contains(s)) {
                                let _ = writeln!(bads, "{}\tspan\t{p}\t{fam:?}\t{addr}\t{s}\t-\t-", g.block);
                            }
                        }
                    }
                    g.full.extend(full.iter().copied());
                    for tx in &m2tx {
                        let _ = tx.send(Ev::Merge(p, b, reads.clone(), g.pools[p as usize].clone(), full.clone()));
                    }
                    live.extend([addr, hub]);
                    if k == CHECK {
                        ck += 1;
                        ck_bad += (!bad.is_empty() || !miss.is_empty()) as u64;
                        let _ = writeln!(checks, "{}\t{p}\t{fam:?}\t{addr}\t{}\t{}\t{}\t{took}", g.block, reads.len(), bad.len(), miss.len());
                        for x in miss.iter().take(20) {
                            let _ = writeln!(bads, "{}\tmiss\t{p}\t{fam:?}\t{}\t{}\t-\t{}", g.block, x.0, x.1, x.2);
                        }
                    }
                    for x in bad.iter().take(20) {
                        let _ = writeln!(bads, "{}\t{}\t{p}\t{fam:?}\t{}\t{}\t{}\t{}", g.block, if k == CHECK { "check" } else { "load" }, x.0, x.1, x.2, x.3);
                    }
                }
                Ok(_) => {
                    // too old to merge: the state is read again at the end of the queue, a measure made is kept (a hint at
                    // block b, as every measure is) and not made again (a measure slower than MAX_MERGE_AGE ran again forever)
                    if let Some(m) = m {
                        (g.meas[p as usize], dirty) = (m, true);
                    }
                    busy.insert(p);
                    jobs.lock().unwrap().push_back((p, g.pools[p as usize].clone(), if m.is_some() { LOAD } else { k }));
                }
                Err(e) if parent_registry.contains(&p) && replay.is_some_and(|r| r.0 == b) => {
                    parent_load_errors.insert(p,e);
                }
                Err(e) if e.starts_with("node:") => {
                    node_retries += 1;
                    busy.insert(p);
                    jobs.lock().unwrap().push_back((p, g.pools[p as usize].clone(), k));
                }
                Err(e) => {
                    let t = tries.entry(p).or_default();
                    *t += 1;
                    if *t < 3 && !e.contains("no reads") {
                        busy.insert(p);
                        jobs.lock().unwrap().push_back((p, g.pools[p as usize].clone(), k));
                    } else if g.at[p as usize] == 0 {
                        rej += 1;
                        g.cls[p as usize] = if e.starts_with("fewer") { 3 } else if e.contains("no reads") { 4 } else { 5 };
                        let _ = writeln!(rejects, "{}\t{p}\t{fam:?}\t{addr}\t{}", g.block, e.chars().take(200).collect::<String>());
                    }
                }
            }
        }
        {
            let mut q = jobs.lock().unwrap();
            // (the background pass yields to everything else in flight: BG jobs at most, 1 unless set, so that it never
            // saturates the node, whose block traces the graph's latency rides on)
            // (after the listed pass, the listed pools loaded are measured again, their measures lost with the incident's
            // class file: REMEASURE jobs of their own (4), beside the background pass, never its rechecks' pace)
            if next >= probe_first {
                rm_in.retain(|p| busy.contains(p));
                while rm_in.len() < env("REMEASURE", 4) && q.len() < threads * 4 && let Some(p) = remeasure.pop_front() {
                    if busy.contains(&p) {
                        remeasure.push_back(p);
                        break;
                    }
                    if g.at[p as usize] > 0 && busy.insert(p) {
                        rm_in.insert(p);
                        q.push_back((p, g.pools[p as usize].clone(), MEASURE));
                    }
                }
            }
            while q.len() < threads * 4 && busy.len() < (if next < probe_first { 16 } else { env("BG", 1).max(probe_bg) }) && (next < order.len() || watch.due(g.block)) {
                // (no watch rechecks during the listed restore pass: it runs 16 jobs, the rechecks keep their BG pace)
                let recheck = next >= probe_first && watch.due(g.block) && (prefer_watch || next >= order.len());
                let p = if recheck {
                    watch.remaining.pop_front().unwrap().0
                } else {
                    let p = order[next];
                    next += 1;
                    p
                };
                let i = p as usize;
                if g.at[i] > 0 || (recheck && g.cls[i] != 2) || (!recheck && g.cls[i] >= 2) || search::skipped(&g,p) { continue; }
                if g.pools[i].born > g.block {
                    if recheck { watch.remaining.push_back((p,g.block.saturating_add(1200))); }
                    else { later.push(p); }
                } else if (replay.is_none() || g.cls[i] == 1) && busy.insert(p) {
                    let job = if recheck {
                        watch.inflight.insert(p,false);
                        WATCH
                    } else { kind(&g,p) };
                    q.push_back((p,g.pools[i].clone(),job));
                    prefer_watch = !recheck;
                }
            }
        }
        if m2_on && m2tx.is_empty() && target <= g.block + 8 {
            let (t, f) = start_m2(&g, &dir, false);
            (m2tx, fetched) = (t, Some(f));
            *to_m2.lock().unwrap() = m2tx.first().cloned();
            let _ = writeln!(sum, "{} m2 start: thread with a replica of {} slots", ms(), g.slots.len());
        }
        if ms() / 60_000 != minute {
            minute = ms() / 60_000;
            if replay.is_none() {
                m1_settings();
                let hits = JOURNAL_HITS.swap(0, Relaxed);
                let fallbacks = JOURNAL_FALLBACKS.swap(0, Relaxed);
                if hits + fallbacks > 0 { let _ = writeln!(sum, "{} M1 journal hits {hits} trace fallbacks {fallbacks}", ms()); }
                let c = std::mem::take(&mut ahead.counts);
                if M1_AHEAD.load(Relaxed) > 0 { let _ = writeln!(sum, "{} M1 ahead {}: served {} read {} differ {} failed {} verified blocks {} entries {}", ms(), M1_AHEAD.load(Relaxed), c[0], c[1], c[2], c[3], c[4], c[5]); }
            }
            let lines: Vec<String> = fs::read_to_string(format!("{home}/discovery/add.tsv")).unwrap_or_default().lines().map(String::from).collect();
            for l in lines.iter().skip(added) {
                let c: Vec<&str> = l.split('\t').collect();
                let fam = [Fam::Woofi, Fam::Wombat, Fam::Saddle, Fam::Psm3, Fam::Well, Fam::Virtu, Fam::V2, Fam::Curve].into_iter().find(|f| Some(format!("{f:?}").as_str()) == c.first().copied());
                if let (Some(fam), Some(Ok(a))) = (fam, c.get(1).map(|x| x.parse::<Address>())) {
                    let q = if fam == Fam::Curve { curve(a) } else { Pool { fam, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 } };
                    if let Some(p) = add(&mut g, &mut found.seen, q) {
                        cand.insert(a);
                        at_addr.entry(a).or_default().push(p);
                        order.push(p);
                        fresh += 1;
                        for tx in &m2tx {
                            let _ = tx.send(Ev::Add(g.pools[p as usize].clone()));
                        }
                    }
                }
            }
            added = lines.len();
            let born: Vec<u32> = later.iter().copied().filter(|&p| g.pools[p as usize].born <= g.block).collect();
            later.retain(|&p| g.pools[p as usize].born > g.block);
            order.extend(born);
            // prices again from every measure (on their thread), and each watched pool live at them measured again
            // (promoted if it still is) once they are back
            if dirty && !pricing && rows_build.is_none() {
                (dirty, rows_build) = (false, Some((g.epoch(), 0, Vec::with_capacity(rows_cap), vec![])));
            }
            if minute % 60 == 0 {
                let _ = g.save_class(&state("class.bin"));
            }
            let by = class_counts(&g.cls);
            probe_bg = fs::read_to_string(state("probe_bg")).ok().and_then(|x| x.trim().parse().ok()).unwrap_or(0);
            let _ = writeln!(sum, "{} classes: pools {} = mirrored {} + watched-unverified {} + failed {} (tokens {} no-reads {} other {}) + unprobed {}; priced tokens {} threshold {thr:.0} wei; listed to measure {}", ms(), g.pools.len(), by[1], by[2], by[3] + by[4] + by[5], by[3], by[4], by[5], by[0], price.len(), remeasure.len());
            let now = ms();
            let slow: Vec<String> = INFLIGHT.lock().unwrap().iter().filter(|x| now.saturating_sub(x.2) > 5000).map(|&(p, k, t)| format!("{p} {:?} {} {} {} ms", g.pools[p as usize].fam, pool_key(&g.pools[p as usize]), KINDS[k as usize], now - t)).collect();
            if !slow.is_empty() {
                let _ = writeln!(sum, "{now} jobs running over 5 s: {}", slow.join(", "));
            }
            let loaded = g.at.iter().filter(|&&x| x > 0).count();
            let mem = fs::read_to_string("/proc/self/statm").ok().and_then(|x| x.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(0) * 4096 >> 20;
            let (sk, sk_bad) = (sk_a.swap(0, Relaxed), sk_bad_a.swap(0, Relaxed));
            let unverified = sk_unavailable.swap(0, Relaxed);
            let _ = writeln!(
                sum,
                "{} block {} feed {} behind {} blocks {n_blocks} pools {} loaded {loaded} rejected {rej} new {fresh} routed {routed} waiting {} unborn {} busy {} slots {} shared {} mem {mem}MiB feed->node p50/p90/p99 {}/{}/{} ms node->graph {}/{}/{} ms checks {ck} bad {ck_bad} slotchecks {sk} bad {sk_bad} unverified {unverified} venues {uses} live {vlive} known {vcand} unknown {} spans {} node-retries {node_retries}",
                ms(),
                g.block,
                arrivals.lock().unwrap().keys().max().copied().unwrap_or(0),
                target - g.block,
                g.pools.len(),
                order.len() - next,
                later.len(),
                busy.len(),
                g.slots.len(),
                g.more.len(),
                pct(&mut lat_node, 0.5),
                pct(&mut lat_node, 0.9),
                pct(&mut lat_node, 0.99),
                pct(&mut lat_graph, 0.5),
                pct(&mut lat_graph, 0.9),
                pct(&mut lat_graph, 0.99),
                uses - vlive - vcand,
                g.full.len(),
            );
            (n_blocks, ck, ck_bad, uses, vlive, vcand, node_retries) = (0, 0, 0, 0, 0, 0, 0);
            lat_node.clear();
            lat_graph.clear();
            if replay.is_none() {
                let n=conf("m2.conf").get("record").and_then(|v|v.parse::<u64>().ok()).unwrap_or(0);
                let root=workspace.join("capture");
                recorder.configure(&root,n,|| {
                    let highest=prefetch.as_ref().and_then(|p|p.inner.0.lock().unwrap().inflight.keys().copied().max());
                    highest.unwrap_or(g.block).max(g.block).saturating_add(1)
                },&mut sum);
            }
            receipt_counts(&mut sum, &mut receipt_last);
            let _=writeln!(sum,"{} receipt native quote models [certified,moved] V2/V3/V4/other {:?}",ms(),std::mem::take(&mut model_counts));
            let r = std::mem::take(&mut receipt_shadow);
            let _ = writeln!(sum, "{} receipt shadow: next arrivals {} late receipts {} late receipts+header+fee {} late trace {}", ms(), r.timing[0], r.timing[1], r.timing[2], r.timing[3]);
            let _ = writeln!(sum, "{} receipt shadow: written equal/different, unwritten equal/different/unknown; V2 reserves {:?} V3 slot0 {:?} V3 liquidity {:?} V4 slot0 {:?} V4 liquidity {:?} | derived/total written words {}/{} moved mirrored pools {}/{} nonempty blocks {}/{} | derive/compare us {}/{}", ms(), r.kinds[0], r.kinds[1], r.kinds[2], r.kinds[3], r.kinds[4], r.words[0], r.words[1], r.pools[0], r.pools[1], r.blocks[0], r.blocks[1], r.time_us[0], r.time_us[1]);
            if minute % 10 == 0 {
                unknown.request();
            }
        }
    }
}
