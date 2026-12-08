//! M3: M2's opportunities sent through the executor. A sender has at most one transaction in flight, so its nonce is
//! always the next one and the four senders put up to four disjoint trades into the same block; the receipt (or none
//! after 8 blocks: the nonce is re-read from the node) frees it. Sending needs LIVE=1, the executor's address
//! (EXECUTOR), no halt file and a heartbeat touched in the last 15 minutes; otherwise transactions are built and
//! signed, never sent (shadow).

use crate::graph::Rpc;
use crate::quote::{GAS, Hdr};
use crate::search::{Opp, fl};
use alloy_primitives::{Address, B256, U256, hex, keccak256};
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// no sequencer endpoint until the owner's go for live sends (Phase 3)
const SEQUENCER: &str = "http://localhost:9";

struct Flight {
    hash: B256,
    block: u64,
    /// its pools: no other trade touches them while it flies (a second one could only exit at a guard, paying its tip)
    pools: Vec<u32>,
    /// guaranteed profit in the token the program counts its gain in (`paid`: WETH, or the start token of a plan
    /// without a sale), that token's units per wei
    worst: f64,
    per: f64,
    paid: Address,
    /// shadow mode: never sent; the sender is busy until the block it would land in
    shadow: bool,
    /// a background find's (`Opp::bg`): the hot path's plans go first (`fire`)
    bg: bool,
    /// the bid rung it went out at: how many of `Sender::rungs` its share of the margin reached
    rung: u32,
    /// the sequencer has answered its send (or it was never sent): until then it may still hold the transaction, and the
    /// sender's nonce is taken (`expire`)
    answered: bool,
    /// its pools other transactions went through in the blocks from its target to the one before it landed (`passed`)
    moved: Vec<u32>,
    /// hops of its cycle (`Sender::levels`)
    hops: u8,
    /// its plan's margin when sent (wei; m3.conf levels=2, `outbid`)
    net: f64,
}

/// What a flight holds of a pool: the pool alone, or with m3.conf levels=1 the pool at its cycle's hop count, so that
/// a pool carries one 2-hop and one 3-hop cycle at a time (owner, 2026-11-24: the 2-hop goes out as soon as it is
/// known and must not hold back the 3-hop, which may carry most of the profit; both sent, the sequencer runs them in
/// the order they came: the second runs on the state the first left and keeps its gain or stops at its band).
fn slot(levels: bool, pool: u32, hops: usize) -> (u32, u8) {
    (pool, if levels { hops as u8 } else { 0 })
}

/// m3.conf levels=2 (owner, 2026-11-24, with M2's two passes): a pool carries another flight of ours only if the new plan
/// nets more than every flight of ours in the air through it (`air`: the most of them by pool); the plans left are then
/// taken pool-disjoint, the most profitable set (`best_set`).
fn outbid(c: &mut Vec<(f64, &Opp)>, air: &HashMap<u32, f64>) {
    c.retain(|(net, o)| o.pools().all(|p| air.get(&p).is_none_or(|&a| *net > a)));
}

/// The most profitable set of plans holding no slot twice nor one of `taken`, at most `slots` of them (branch and
/// bound over `c`, sorted by margin): their indices.
fn best_set(c: &[(f64, &Opp)], taken: &HashSet<(u32, u8)>, slots: usize, levels: bool) -> Vec<usize> {
    fn go(i: usize, c: &[(f64, &Opp)], used: &mut HashSet<(u32, u8)>, cur: &mut Vec<usize>, val: f64, slots: usize, levels: bool, best: &mut (f64, Vec<usize>), n: &mut u32) {
        *n += 1;
        if val > best.0 {
            *best = (val, cur.clone());
        }
        if cur.len() == slots || i == c.len() || *n > 200_000 || val + c[i..].iter().take(slots - cur.len()).map(|x| x.0).sum::<f64>() <= best.0 {
            return;
        }
        let ps: Vec<(u32, u8)> = c[i].1.pools().map(|p| slot(levels, p, c[i].1.path.len())).collect();
        if ps.iter().all(|p| !used.contains(p)) {
            used.extend(&ps);
            cur.push(i);
            go(i + 1, c, used, cur, val + c[i].0, slots, levels, best, n);
            cur.pop();
            ps.iter().for_each(|p| _ = used.remove(p));
        }
        go(i + 1, c, used, cur, val, slots, levels, best, n);
    }
    let mut best = (0.0, vec![]);
    go(0, c, &mut taken.clone(), &mut vec![], 0.0, slots, levels, &mut best, &mut 0);
    best.1
}

impl Flight {
    /// Block n went by with it still in the air: the pools of its that the block's other transactions went through
    /// changed under it. They are "ahead" of it as much as those before it in its own block (`Sender::settle`): a
    /// transaction that lands blocks late (a slow step, a jam at the sequencer) and stops on them lost a race, its
    /// plan was not wrong. 2026-11-23: 7 reverts in a row, each 4-9 blocks late, counted "ahead 0" as wrong plans:
    /// each froze all its pools (24 s, then 96 s, 6 min, 24 min: the hub pools) and three more would have halted.
    fn passed(&mut self, n: u64, others: &[(u64, u64, &Vec<u32>)]) {
        if n >= self.block {
            for &p in &self.pools {
                if !self.moved.contains(&p) && others.iter().any(|t| t.2.contains(&p)) {
                    self.moved.push(p);
                }
            }
        }
    }
}

/// A pool a race was lost on (`Sender::bench`): the bid rung its cycles go out at, its stops in a row at the top rung,
/// the block none goes out before (the block of its last stop where it is not frozen), its wins in a row since.
#[derive(Clone, Copy, Default)]
struct Bench {
    rung: u32,
    stops: u32,
    until: u64,
    wins: u32,
}

impl Bench {
    /// A race lost in block n at bid rung `at` of `top`: below the top the pool's bid goes past that rung; at the top
    /// the pool is frozen a minute, then 4, 16 and 60 for each further stop in a row.
    fn stop(&mut self, at: u32, top: u32, n: u64) {
        if at < top {
            (self.rung, self.until, self.wins) = (self.rung.max(at + 1), n, 0);
        } else {
            (self.rung, self.stops, self.until, self.wins) = (top, self.stops + 1, n + (240u64 << (2 * self.stops).min(6)).min(14_400), 0);
        }
    }

    /// A win through the pool: its freezes start over, and three wins in a row take its bid a rung down.
    fn win(&mut self) {
        (self.stops, self.wins) = (0, self.wins + 1);
        if self.wins >= 3 || self.rung == 0 {
            (self.rung, self.wins) = (self.rung.saturating_sub(1), 0);
        }
    }
}

pub struct Wallet {
    key: SigningKey,
    pub addr: Address,
    nonce: u64,
    /// wei: the sequencer accepts a transaction only when this covers its gas limit at its max fee
    balance: f64,
    flight: Option<Flight>,
    /// the block it sends nothing before: the sequencer still holds an earlier transaction at its nonce (`poll`)
    rest: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofBlock {
    pub height: u64,
    pub hash: B256,
    pub revision: u64,
}

pub static PROOF_HEADS: std::sync::OnceLock<std::sync::Arc<crate::m1_heads::Heads>> = std::sync::OnceLock::new();

impl ProofBlock {
    fn permits(self, head: u64, shown: u64, revision: u64) -> bool {
        !self.hash.is_zero() && self.height == head && shown >> 8 <= self.height && revision == self.revision
    }

    fn current(self) -> bool {
        PROOF_HEADS.get().is_some_and(|heads|
            self.permits(crate::search::HEAD.load(Relaxed).max(crate::fast::NEWEST_BLOCK.load(Relaxed)), crate::fast::SHOWN.load(Relaxed), heads.revision()) &&
            !heads.conflicts(self.height, self.hash))
    }

    fn matches_latest(self, latest: &Value) -> bool {
        crate::m1_heads::Tip::parse(latest).is_some_and(|tip| tip.n == self.height && tip.hash == self.hash)
    }
}

const LOCAL_STALE: &str = "local proof block expired before submission";
/// Blocks behind the head past which a plan is not sent (`Sender::started_at`): 10 = the second its DEADLINE allows.
const STALE: u64 = 10;
type Submission = (Vec<u8>, B256, Option<ProofBlock>);

pub struct Sender {
    pub proof_block: Option<ProofBlock>,
    pub wallets: Vec<Wallet>,
    exec: Option<Address>,
    live: bool,
    url: String,
    stx: mpsc::Sender<(B256, u64, String)>,
    /// share of the guaranteed profit (after the base fee) bid as tip (BID_SHARE, default 0.9)
    share: f64,
    lanes: Vec<mpsc::Sender<Submission>>,
    /// the copy lanes (`lane`): one per sequencer address, each with its busy flag
    copies: Vec<Copy>,
    said: mpsc::Receiver<(B256, u64, String)>,
    /// flights given up on (no receipt in time, or refused by the sequencer), still matched against receipts for 200
    /// blocks: a late revert halts too
    late: Vec<(usize, Flight)>,
    /// shadow mode: each built transaction is replayed on the node (see `simulator`); results come back here
    sims: Option<(mpsc::Sender<Sim>, mpsc::Receiver<String>)>,
    /// truth study: every model-profitable plan replayed on the node like a shadow send (`truth`), results to truth.tsv;
    /// the last block each cycle was replayed, and replays not yet answered
    truth: Option<(mpsc::Sender<Sim>, mpsc::Receiver<String>)>,
    truth_log: File,
    /// the gas audit: revm's gas against the node's on the planned state (n, ok, revm, node, equal, hops)
    gas_log: File,
    tried: HashMap<String, u64>,
    pending: usize,
    log: File,
    dir: String,
    /// the Fast Feed round the step now firing ran on (0: a block's own step), for the log
    pub round: u64,
    /// the last round of the block that step's plans are made for, as the feed numbers it (`fast::SHOWN`): once the
    /// feed has shown it nothing is sent (run 257: two plans of steps that began a block late went out after their
    /// block's last round, landed in the next and stopped at a guard)
    pub closes: u64,
    /// the block the free senders' balances were last read at (`expire`)
    read_at: u64,
    /// pools a race was lost on: those of a transaction of ours that stopped early which a transaction ahead of it in
    /// its block went through too (all of its pools where none did: a wrong forecast). How often in a row, and the
    /// block no cycle through the pool is sent before: a minute after the first stop, four times as long after each
    /// further one (4, 16), an hour at most; a win through the pool clears it (the owner, 2026-11-12: every stop of the
    /// first live night was a race lost to a rival bidding 70-130% of the profit; with twice as long a step one cycle
    /// came back and lost three times in 16 minutes). With `rungs` a stop first raises the pool's bid: its cycles go out
    /// at the next rung's share of the margin, and it is frozen only by stops at the top rung; three wins in a row take it
    /// a rung down (2026-11-12: the transactions ahead of us in 50 lost races used our gas, 0.97 of it at the median,
    /// and paid tips of 0.15 / 0.62 / 1.07 of our margin at the quartiles, while no win of ours had a bidder behind
    /// it). Kept in bench.tsv (pool, rung, stops, block, wins), across restarts
    bench: HashMap<u32, Bench>,
    /// m3.conf hold=key,key (pool address, or V4 pool id): pools no send goes through while a model is checked (owner
    /// 2026-11-25: the V4 pair whose quotes the chain did not pay); M2 and the paper ledger are not touched
    pub hold: std::collections::HashSet<u32>,
    /// m3.conf rungs: the shares of the margin bid through a pool after its first, second, ... lost race (none: a
    /// lost race freezes the pool at once)
    pub rungs: Vec<f64>,
    /// Steady state before any send (the owner, 2026-11-22: the first nine live sends went out while M2 was 1,900 blocks
    /// behind): the moment a step first fired on the chain's newest block (none yet: M2 is still catching up), and how
    /// long after it nothing is sent (60 s, WARMUP_SECS: caches warm). A plan made over `STALE` blocks behind the head
    /// is never sent (its DEADLINE would stop it a second on: saves that gas and the sender).
    started_at: Option<Instant>,
    warmup: Duration,
    /// Consecutive unexplained reverts in band mode (ahead == 0): halts at >= 10 while allowing normal lost-race reverts.
    band_rev_streak: u32,
    /// m3.conf levels=1 (`slot`)
    pub levels: bool,
    /// m3.conf levels=2 (`outbid`; `levels` is then off)
    pub outbid: bool,
}

fn bench_file() -> String {
    crate::work_dir().join("bench.tsv").to_string_lossy().into_owned()
}

fn ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn num(v: &Value) -> u64 {
    v.as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).unwrap_or(0)
}

pub fn address(key: &SigningKey) -> Address {
    let p = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

/// Load a wallet key from the configured directory.
pub fn key(name: &str) -> Option<SigningKey> {
    let dir = std::env::var_os("WALLET_KEY_DIR")?;
    let path = std::path::PathBuf::from(dir).join(format!("{name}.key"));
    let h = std::fs::read_to_string(path).ok()?;
    SigningKey::from_slice(&hex::decode(h.trim()).ok()?).ok()
}

pub fn nonce(rpc: &Rpc, a: Address) -> Option<u64> {
    rpc.call("eth_getTransactionCount", json!([a, "latest"])).ok().map(|v| num(&v))
}

fn balance(rpc: &Rpc, a: Address) -> Option<f64> {
    rpc.call("eth_getBalance", json!([a, "latest"])).ok().and_then(|v| U256::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).map(fl)
}

fn list(p: &[u8]) -> Vec<u8> {
    let mut t = vec![];
    if p.len() < 56 {
        t.push(0xc0 + p.len() as u8);
    } else {
        let l = crate::exec::be(p.len() as u64);
        t.push(0xf7 + l.len() as u8);
        t.extend(l);
    }
    t.extend_from_slice(p);
    t
}

/// EIP-1559 transaction on this chain (`graph::CHAIN`, empty access list), signed: (raw bytes, hash).
#[allow(clippy::too_many_arguments)]
pub fn sign(key: &SigningKey, nonce: u64, tip: u64, max_fee: u64, gas: u64, to: Option<Address>, value: U256, data: &[u8]) -> (Vec<u8>, B256) {
    let rlp = crate::exec::rlp;
    let mut p = vec![];
    for x in [crate::graph::CHAIN, nonce, tip, max_fee, gas] {
        rlp(&mut p, &crate::exec::be(x));
    }
    rlp(&mut p, to.as_ref().map_or(&[][..], |a| a.as_slice()));
    rlp(&mut p, value.to_be_bytes_trimmed_vec().as_slice());
    rlp(&mut p, data);
    p.push(0xc0);
    let pre = [&[2u8][..], &list(&p)].concat();
    let (sig, id) = key.sign_prehash_recoverable(keccak256(&pre).as_slice()).expect("sign");
    let (sig, odd) = match sig.normalize_s() {
        Some(s) => (s, !id.is_y_odd()),
        None => (sig, id.is_y_odd()),
    };
    let trim = |b: &[u8]| b[b.iter().position(|&c| c != 0).unwrap_or(b.len())..].to_vec();
    rlp(&mut p, &crate::exec::be(odd as u64));
    rlp(&mut p, &trim(&sig.r().to_bytes()));
    rlp(&mut p, &trim(&sig.s().to_bytes()));
    let raw = [&[2u8][..], &list(&p)].concat();
    let hash = keccak256(&raw);
    (raw, hash)
}

/// A sending thread with its own warm HTTP/1.1 keep-alive connection to the sequencer: (hash, microseconds, reply).
/// Immediately writes halt file on HTTP 403/429 (never hammer rate-limited endpoints).
/// The sequencer answers a transaction only once it has ordered it, and at times holds one for seconds (live
/// 2026-11-22/23: 1 s to 127 s, ~13 episodes in 18 h): the reply is waited for 30 s, the wallet stays busy meanwhile
/// (`Flight::answered`), so its nonce is never signed twice. A post that dies at once went out on a socket the far
/// side had closed: it goes again, once, on a new one. `warm`: the lane pings every 15 s, so its socket never idles
/// out (the October lanes' method; a send on a cold socket costs a 10 ms handshake).
///
/// A COPY lane (`copy`: its number, the one sequencer address it dials, its busy flag): the sequencer's public endpoint
/// at times holds what comes in by one path for seconds while other paths are sequenced at once (2026-11-23 17:36 IST:
/// our send was answered after 8.16 s and landed with 1,100 other held transactions, while 473 public ones went into
/// the 71 blocks between; fee caps alike: not ordering). So every send also goes out, the same signed bytes, through
/// one warm lane per sequencer address; whichever path is free orders it, the rest answer "already known" or a low
/// nonce. A copy's reply starts with COPY<k> (`poll`): its acceptance answers the send, its errors say nothing.
/// A copy lane with no address is a SIDE DOOR: another endpoint that forwards to the sequencer by its own path (the
/// chain's public RPC, a provider; copies.conf, one url a line, may hold a key: the url is never logged). It is
/// never pinged (only sends reach it: those endpoints are rate-limited), and a 403 or 429 there halts nothing: that
/// lane alone stays off until the next start (never retried).
fn lane(url: String, dir: String, warm: bool, copy: Option<(usize, Option<std::net::SocketAddr>, std::sync::Arc<std::sync::atomic::AtomicBool>)>, say: mpsc::Sender<(B256, u64, String)>) -> mpsc::Sender<Submission> {
    let (tx, rx) = mpsc::channel::<Submission>();
    std::thread::spawn(move || {
        let warm = warm && std::env::var("SEQ_KEEPALIVE").as_deref() != Ok("0");
        let side = copy.as_ref().is_some_and(|c| c.1.is_none());
        // (a lane that is not pinged keeps no idle socket: each of its sends opens its own, never a stale one)
        let mut agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(2)).max_idle_connections(warm as usize);
        if let Some((_, Some(ip), _)) = &copy {
            let ip = *ip;
            agent = agent.resolver(move |_: &str| Ok(vec![ip]));
        }
        if side {
            agent = agent.user_agent("curl/8.5.0");
        }
        let agent = agent.build();
        let quiet = std::cell::Cell::new(false);
        let post = |body: &Value, secs: u64| {
            if quiet.get() {
                return "off after a 403/429".to_string();
            }
            let once = || (Instant::now(), agent.post(&url).timeout(Duration::from_secs(secs)).send_json(body));
            let (t, mut r) = once();
            if matches!(r, Err(ureq::Error::Transport(_))) && t.elapsed() < Duration::from_millis(50) {
                r = once().1;
            }
            let r = match r {
                Ok(r) => r.into_string().unwrap_or_else(|e| e.to_string()),
                Err(ureq::Error::Status(code, r)) => {
                    if (code == 403 || code == 429) && side {
                        quiet.set(true);
                    } else if code == 403 || code == 429 {
                        let _ = std::fs::write(format!("{dir}/halt"), format!("0 HTTP {code} from sequencer {url}\n"));
                    }
                    format!("HTTP {code}: {}", r.into_string().unwrap_or_else(|e| e.to_string()))
                }
                Err(e) => e.to_string(),
            };
            if side { r.replace(&url, "side-door") } else { r }
        };
        let rpc = Rpc::new(&crate::node());
        let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [] });
        if warm && url != SEQUENCER {
            drop(post(&ping, 2));
        }
        loop {
            match rx.recv_timeout(Duration::from_secs(15)) {
                Ok((raw, hash, proof)) => {
                    let t = Instant::now();
                    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [hex::encode_prefixed(&raw)] });
                    let valid = !crate::search::proof_fifo() || proof.is_some_and(|p|
                        p.current() && rpc.call("eth_getBlockByNumber", json!(["latest", false])).ok()
                            .is_some_and(|v| p.matches_latest(&v)) && p.current());
                    let r = if valid { post(&body, 30) } else { LOCAL_STALE.into() };
                    let r = match &copy {
                        Some((k, _, busy)) => {
                            busy.store(false, Relaxed);
                            format!("COPY{k} {r}")
                        }
                        None => r,
                    };
                    let _ = say.send((hash, t.elapsed().as_micros() as u64, r));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if warm && url != SEQUENCER {
                        drop(post(&ping, 2));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    tx
}

/// a copy lane: its queue, its busy flag, its group (which sequencer address it dials, or a side door)
type Copy = (mpsc::Sender<Submission>, std::sync::Arc<std::sync::atomic::AtomicBool>, usize);

/// One lane a wallet (each send on its own new socket) and env SEQ_PER_IP warm copy lanes (default: one a wallet, at most
/// 16) per address of the sequencer's host (at most 3 addresses), resolved once here. Why several a address (live 2026-11-25):
/// the sequencer answers a send only once it has ordered it, so a warm lane is held for 0.1 s to seconds; with one a
/// address every send took all three, and a second send in the same moment had none: it went by its wallet's fresh
/// socket alone, which the sequencer side served late (ordered p50/p90 456/3420 ms, landed n+3/n+22, worst n+32,
/// against 122/561 ms and n+2/n+5 with a warm lane; 14 of 68 sends).
fn lanes(n: usize, url: &str, dir: &str, say: &mpsc::Sender<(B256, u64, String)>) -> (Vec<mpsc::Sender<Submission>>, Vec<Copy>) {
    use std::net::ToSocketAddrs;
    let host = url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
    let at = if host.contains(':') { host.to_string() } else { format!("{host}:{}", if url.starts_with("https") { 443 } else { 80 }) };
    let mut ips: Vec<std::net::SocketAddr> = at.to_socket_addrs().map(|a| a.filter(|x| x.is_ipv4()).collect()).unwrap_or_default();
    (ips.sort(), ips.dedup(), ips.truncate(3));
    // (the side doors after the sequencer's own addresses: copies.conf beside the logs' directory)
    let doors: Vec<String> = std::fs::read_to_string(format!("{dir}/../copies.conf")).unwrap_or_default().lines().map(str::trim).filter(|l| l.starts_with("http")).map(String::from).collect();
    // (as many warm lanes a address as wallets: each wallet has at most one flight, so every flight finds one free on
    // each address however many are held; the owner 2026-11-25: "so that such lags never happen")
    let per = std::env::var("SEQ_PER_IP").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(n).clamp(1, 16);
    let n_ips = ips.len();
    let warm = ips.into_iter().enumerate().flat_map(|(g, ip)| (0..per).map(move |_| (url.to_string(), Some(ip), g)));
    let copies = warm.chain(doors.into_iter().enumerate().map(|(j, u)| (u, None, n_ips + j))).enumerate().map(|(k, (u, ip, g))| {
        let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        (lane(u, dir.into(), ip.is_some(), Some((k, ip, busy.clone())), say.clone()), busy, g)
    }).collect();
    ((0..n).map(|_| lane(url.into(), dir.into(), false, None, say.clone())).collect(), copies)
}

impl Sender {
    pub fn new(rpc: &Rpc, dir: &str) -> Sender {
        let exec = crate::exec::configured_executor();
        let (stx, said) = mpsc::channel();
        let url = std::env::var("SEQUENCER_URL").unwrap_or_else(|_| SEQUENCER.to_string());
        let mut wallets = vec![];
        for k in 1..=8 {
            let Some(key) = key(&format!("sender{k}")) else { continue };
            let addr = address(&key);
            let (Some(nonce), Some(balance)) = (nonce(rpc, addr), balance(rpc, addr)) else { continue };
            wallets.push(Wallet { key, addr, nonce, balance, flight: None, rest: 0 });
        }
        carry(exec);
        // live only at the address plans are built for (their sweeps follow its balances)
        let live = std::env::var("LIVE").as_deref() == Ok("1") && exec.is_some() && exec == crate::exec::configured_executor() && crate::exec::configured_owner().is_some();
        let (lanes, copies) = if live { lanes(wallets.len(), &url, dir, &stx) } else { (vec![], vec![]) };
        let log = std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/m3.tsv")).unwrap();
        // Robinhood Chain 4663 is FCFS: priority tip defaults to 0.0 (override via BID_SHARE / m3.conf share=).
        let share = std::env::var("BID_SHARE").ok().and_then(|v| v.parse().ok()).unwrap_or(0.0);
        let warmup = Duration::from_secs(std::env::var("WARMUP_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
        let [sims, truth] = replays(&wallets, exec, live);
        let truth_log = std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/truth.tsv")).unwrap();
        let gas_log = std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/gas.tsv")).unwrap();
        let mut s = Sender { proof_block: None, hold: Default::default(), wallets, exec, live, url, stx, share, lanes, copies, said, late: vec![], sims, truth, truth_log, gas_log, tried: HashMap::new(), pending: 0, log, dir: dir.into(), round: 0, closes: u64::MAX, read_at: 0, bench: HashMap::new(), rungs: vec![], started_at: None, warmup, band_rev_streak: 0, levels: false, outbid: false };
        for l in std::fs::read_to_string(bench_file()).unwrap_or_default().lines() {
            // (a row of three is from before the rungs: pool, stops, block; its races were lost at the base share)
            let f: Vec<u64> = l.split('\t').filter_map(|x| x.parse().ok()).collect();
            match f[..] {
                [p, stops, until] => _ = s.bench.insert(p as u32, Bench { rung: 1, stops: stops as u32, until, wins: 0 }),
                [p, rung, stops, until, wins] => _ = s.bench.insert(p as u32, Bench { rung: rung as u32, stops: stops as u32, until, wins: wins as u32 }),
                _ => {}
            }
        }
        let bals = s.wallets.iter().map(|w| format!("{}={:.0}", w.addr, w.balance)).collect::<Vec<_>>().join(" ");
        s.note(0, "START", "", &format!("live {} executor {exec:?} senders {} share {share} balances {bals} benched {}", s.live, s.wallets.len(), s.bench.len()));
        s
    }

    /// Executor, live sending and bid share changed while running (M2 reads m3.conf each minute). Going live
    /// re-reads the nonce and balance of every sender without a sent transaction in flight (shadow flights advanced
    /// the nonces without sending; a sent one's receipt is still due).
    pub fn set_sequencer(&mut self, url: Option<&str>) {
        if let Some(u) = url.filter(|u| !u.is_empty() && *u != self.url) {
            self.url = u.to_string();
            if self.live {
                (self.lanes, self.copies) = lanes(self.wallets.len(), &self.url, &self.dir, &self.stx);
            }
            self.note(0, "SEQUENCER", "", "endpoint updated");
        }
    }

    pub fn configure(&mut self, rpc: &Rpc, exec: Option<Address>, live: bool, share: f64) {
        let live = live && exec.is_some() && exec == crate::exec::configured_executor() && crate::exec::configured_owner().is_some();
        if (exec, live, share) == (self.exec, self.live, self.share) {
            return;
        }
        if live && !self.live {
            for w in self.wallets.iter_mut().filter(|w| w.flight.as_ref().is_none_or(|f| f.shadow)) {
                w.flight = None;
                w.nonce = nonce(rpc, w.addr).unwrap_or(w.nonce);
                w.balance = balance(rpc, w.addr).unwrap_or(w.balance);
            }
            if self.lanes.is_empty() {
                (self.lanes, self.copies) = lanes(self.wallets.len(), &self.url, &self.dir, &self.stx);
            }
        }
        if (exec, live) != (self.exec, self.live) {
            ([self.sims, self.truth], self.pending) = (replays(&self.wallets, exec, live), 0);
        }
        (self.exec, self.live, self.share) = (exec, live, share);
        carry(exec);
        let bals = self.wallets.iter().map(|w| format!("{}={:.0} nonce {}", w.addr, w.balance, w.nonce)).collect::<Vec<_>>().join(" ");
        self.note(0, "CONFIG", "", &format!("live {} executor {exec:?} share {share} {bals}", self.live));
    }

    fn note(&mut self, n: u64, ev: &str, who: &str, d: &str) {
        let _ = writeln!(self.log, "{}\t{n}\t{ev}\t{who}\t{d}", ms());
    }

    /// Why sending is off right now, if it is: shadow mode, a halt (a revert or a win below its cost, until the halt
    /// file is removed), or a stale heartbeat (nobody watching for 15 minutes).
    fn off(&self) -> Option<&'static str> {
        if !self.live {
            return Some("shadow");
        }
        if self.started_at.is_none_or(|t| t.elapsed() < self.warmup) {
            return Some("warmup");
        }
        if self.url == SEQUENCER {
            return Some("no sequencer");
        }
        if std::path::Path::new(&format!("{}/halt", self.dir)).exists() {
            return Some("halted");
        }
        let hb = std::fs::metadata(crate::work_dir().join("heartbeat")).ok().and_then(|entry| entry.modified().ok());
        if hb.and_then(|t| t.elapsed().ok()).is_none_or(|e| e > Duration::from_secs(900)) {
            return Some("heartbeat stale");
        }
        None
    }

    fn halt(&mut self, n: u64, why: &str) {
        let _ = std::fs::write(format!("{}/halt", self.dir), format!("{n} {why}\n"));
        self.note(n, "HALT", "", why);
    }

    /// Send the best disjoint opportunities of block h.n (each with a guaranteed profit above its base cost), one per
    /// free sender. Tip per gas: `share` of that margin over the gas used. Returns the plans that went out (or shadow).
    pub fn fire<'a>(&mut self, opps: &'a [Opp], h: Hdr, pools: &dyn Fn(u32) -> Address) -> Vec<&'a Opp> {
        // margin: guaranteed profit less the base cost at the most gas any allowed context needs
        // only cycles through a changed pool searched to at least 3 edges (Opp::send); ties go to the fewer hops
        let behind = crate::search::HEAD.load(Relaxed).max(crate::fast::NEWEST_BLOCK.load(Relaxed)).saturating_sub(h.n);
        if behind == 0 && self.started_at.is_none() {
            self.started_at = Some(Instant::now());
            self.note(h.n, "STEADY", "", &format!("at the head: sends open in {} s", self.warmup.as_secs()));
        }
        let benched = |o: &Opp| o.pools().any(|p| self.hold.contains(&p) || self.bench.get(&p).is_some_and(|v| h.n < v.until));
        let fifo = crate::search::proof_fifo();
        let proof = self.proof_block;
        let mut c: Vec<(f64, &Opp)> = opps.iter().filter(|o| o.send &&
            (!fifo || !o.bg && o.proof_height == Some(h.n) && proof.is_some_and(|p| p.height == h.n && p.current())) && o.gas > 0 && o.gmax >= o.gas && !o.prog.is_empty() && o.per > 0.0 && !benched(o)).map(|o| (o.worst / o.per - o.cost * o.gmax as f64 / o.gas as f64, o)).filter(|x| x.0 > 0.0).collect();
        c.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.path.len().cmp(&b.1.path.len())));
        c.truncate(64);
        if !c.is_empty() && crate::fast::SHOWN.load(Relaxed) >= self.closes {
            self.note(h.n, "LATE", "", &format!("{} plans\tbest net-wei {:.0}\tround {}", c.len(), c[0].0, self.round));
            return vec![];
        }
        if !c.is_empty() && behind > STALE && self.off().is_none() {
            self.note(h.n, "STALE", "", &format!("{} plans\tbest net-wei {:.0}\t{behind} blocks behind", c.len(), c[0].0));
            return vec![];
        }
        // a background find's flight never holds a hot plan back (in shadow it lands before the next block's plans are fired,
        // and its pools are not held for them); a background find leaves two senders free and every flight's pools alone
        let bg = opps.iter().any(|o| o.bg);
        for w in self.wallets.iter_mut().filter(|w| w.flight.as_ref().is_some_and(|f| f.bg && f.shadow && h.n >= f.block)) {
            w.flight = None;
        }
        let levels = self.levels && !self.outbid;
        let (off, mut taken) = (self.off(), self.wallets.iter().flat_map(|w| w.flight.iter().filter(|f| bg || !f.bg).flat_map(|f| f.pools.iter().map(|&p| slot(levels, p, f.hops as usize)))).collect::<HashSet<(u32, u8)>>());
        if self.outbid {
            let mut air: HashMap<u32, f64> = HashMap::new();
            for f in self.wallets.iter().flat_map(|w| w.flight.iter().filter(|f| bg || !f.bg)) {
                for &p in &f.pools {
                    let a = air.entry(p).or_insert(f64::NEG_INFINITY);
                    *a = a.max(f.net);
                }
            }
            outbid(&mut c, &air);
            taken.clear();
        }
        // the most profitable set of slot-disjoint ones, at most one per free sender
        let slots = self.wallets.iter().filter(|w| w.flight.is_none() && h.n >= w.rest).count().saturating_sub(2 * bg as usize);
        let mut out = vec![];
        for (net, o) in best_set(&c, &taken, slots, levels).into_iter().map(|i| c[i]) {
            if o.path.iter().any(|x| taken.contains(&slot(levels, x.0, o.path.len()))) {
                continue;
            }
            let route = o.path.iter().map(|x| format!("{}:{}{}", pools(x.0), x.1, x.2)).collect::<Vec<_>>().join(",");
            // the tip M2 verified the program at (search.rs exact), else share of the margin over the most gas
            let tip = if o.tip > 0 { o.tip } else { (self.share * net / o.gmax as f64) as u64 };
            // limit: the most gas seen in any allowed context, x1.5 for refunds (counted after the peak) and the 63/64
            // forwarding rule, +100k for L1 gas units
            let (gas, base) = ((o.gmax * 3 / 2 + 100_000).min(GAS), (h.fee as f64 * crate::exec::FEE_SIGN) as u64);
            // (the free senders, each with the most a gas its balance covers at this limit: the sequencer wants the
            // limit at max fee in the sender's balance)
            let free: Vec<(usize, u64)> = (0..self.wallets.len()).filter(|&k| self.wallets[k].flight.is_none() && h.n >= self.wallets[k].rest).map(|k| (k, (self.wallets[k].balance / gas as f64) as u64)).collect();
            if free.is_empty() {
                self.note(h.n, "BUSY", "", &route);
                break;
            }
            // the first one that covers the bid; else the richest bids what it covers, where no contract of the plan
            // read the gas price (it runs the same at any tip). Shadow with unfunded senders takes any.
            let dry = off == Some("shadow") && self.wallets.iter().all(|w| w.balance == 0.0);
            let pick = free.iter().copied().find(|x| dry || x.1 >= base + tip).or_else(|| free.iter().copied().max_by_key(|x| x.1).filter(|x| o.readers.is_empty() && x.1 > base));
            let Some((k, can)) = pick else {
                self.note(h.n, "UNDERFUNDED", "", &format!("needs {:.0} wei\t{route}", gas as f64 * (base + tip) as f64));
                continue;
            };
            let tip = if dry { tip } else { tip.min(can - base) };
            let fee = base + tip;
            let rung = self.rungs.iter().filter(|&&x| x * net <= tip as f64 * o.gmax as f64 * 1.001).count() as u32;
            taken.extend(o.path.iter().map(|x| slot(levels, x.0, o.path.len())));
            out.push(o);
            let w = &self.wallets[k];
            let (raw, hash) = sign(&w.key, w.nonce, tip, fee, gas, Some(self.exec.unwrap_or(crate::exec::executor())), crate::exec::value_of(&o.prog), &o.prog);
            let (who, nonce) = (w.addr.to_string(), w.nonce);
            let d = format!("{hash}\tnonce {nonce}\tstart {}\tx {}\tworst {:.0}\tnet-wei {net:.0}\ttip {tip}\tgas {} max {} limit {gas}\tbytes {}\tround {}\t{}{route}", o.start, o.x, o.worst, o.gas, o.gmax, raw.len(), self.round, if o.bg { "bg\t" } else { "" });
            match off {
                Some(why) => {
                    self.note(h.n, &format!("SHADOW({why})"), &who, &d);
                    if let Some((tx, _)) = &self.sims {
                        let w = &self.wallets[k];
                        let _ = tx.send(Sim { hash, from: w.addr, prog: o.prog.clone(), gas, fee, base: h.fee, tip, n: h.n, ts: o.ts, worst: o.worst, per: o.per, start: o.start, paid: crate::exec::checked(&o.prog).map_or(o.start, |x| x.0), tag: String::new(), revm: 0, hops: o.path.len(), reads: !o.readers.is_empty() });
                    }
                    if why == "shadow" {
                        let w = &mut self.wallets[k];
                        w.flight = Some(Flight { hash, block: h.n + 1, pools: o.pools().collect(), worst: o.worst, per: o.per, paid: crate::exec::checked(&o.prog).map_or(o.start, |x| x.0), shadow: true, bg: o.bg, rung, answered: true, moved: vec![], hops: o.path.len() as u8, net });
                        w.nonce += 1;
                    }
                }
                None => {
                    // (one free copy lane of each group: each sequencer address and each side door; a lane still waiting
                    // on an earlier send is on a held path: left out, another of its group taken)
                    let mut used: Vec<usize> = vec![];
                    for (c, busy, g) in &self.copies {
                        if used.contains(g) || busy.swap(true, Relaxed) {
                            continue;
                        }
                        used.push(*g);
                        if c.send((raw.clone(), hash, proof)).is_err() {
                            busy.store(false, Relaxed);
                        }
                    }
                    if self.lanes[k].send((raw, hash, proof)).is_err() {
                        out.pop();
                        continue;
                    }
                    let w = &mut self.wallets[k];
                    w.flight = Some(Flight { hash, block: h.n + 1, pools: o.pools().collect(), worst: o.worst, per: o.per, paid: crate::exec::checked(&o.prog).map_or(o.start, |x| x.0), shadow: false, bg: o.bg, rung, answered: false, moved: vec![], hops: o.path.len() as u8, net });
                    w.nonce += 1;
                    self.note(h.n, if fifo { "QUEUED" } else { "SENT" }, &who, &d);
                }
            }
        }
        out
    }

    /// Sequencer replies: a transaction it refuses before ordering it (its checks of the nonce, the balance, the fee
    /// cap and the gas limit: `REFUSED`) leaves its nonce unused; re-read it and free the sender (its receipt, should
    /// one come all the same, is still matched: `late`). Any other reply but its acceptance (another error, a timeout,
    /// a dropped connection) says nothing: the transaction may be in, and its receipt or `expire` frees the sender.
    pub fn poll(&mut self, rpc: &Rpc) {
        const REFUSED: [&str; 4] = ["nonce too", "insufficient funds", "max fee per gas less than block base fee", "intrinsic gas too low"];
        while let Ok((hash, us, r)) = self.said.try_recv() {
            // a copy's reply (`lane`): logged; its acceptance answers the send, anything else says nothing
            if let Some(rest) = r.strip_prefix("COPY") {
                let who = self.wallets.iter().find(|w| w.flight.as_ref().is_some_and(|f| f.hash == hash)).map_or(String::new(), |w| w.addr.to_string());
                self.note(0, "COPY", &who, &format!("{hash}\t{us} us\t{}", rest.chars().take(200).collect::<String>()));
                if rest.contains("\"result\"") && let Some(f) = self.wallets.iter_mut().filter_map(|w| w.flight.as_mut()).find(|f| f.hash == hash) {
                    f.answered = true;
                }
                continue;
            }
            let v = serde_json::from_str::<Value>(&r).unwrap_or_default();
            let ev = if r == LOCAL_STALE { "LOCAL_STALE" } else if !v["result"].is_null() { "ACCEPTED" } else if v["error"]["message"].as_str().is_some_and(|m| REFUSED.iter().any(|x| m.contains(x))) { "REJECTED" } else { "UNANSWERED" };
            let held = v["error"]["message"].as_str().is_some_and(|m| m.contains("replacement transaction underpriced"));
            // (its own copy was ordered first: the sequencer knows the transaction, or its nonce is used. The send is
            // answered; its receipt settles it)
            let twin = !self.copies.is_empty() && v["error"]["message"].as_str().is_some_and(|m| m.contains("already known") || m.contains("nonce too low"));
            let ev = if twin { "TWIN" } else { ev };
            // (a reply after `expire` gave its flight up is logged all the same)
            let on = self.wallets.iter().position(|w| w.flight.as_ref().is_some_and(|f| f.hash == hash));
            let Some(k) = on.or_else(|| self.late.iter().find(|x| x.1.hash == hash).map(|x| x.0)) else { continue };
            let who = self.wallets[k].addr.to_string();
            self.note(0, ev, &who, &format!("{hash}\t{us} us\t{}", r.chars().take(300).collect::<String>()));
            if let Some(f) = on.and_then(|k| self.wallets[k].flight.as_mut()) {
                f.answered = true;
            }
            if r == LOCAL_STALE && on.is_some() {
                // This lane did no network write. The wallet has exactly one reserved nonce.
                let w = &mut self.wallets[k];
                w.flight.take();
                w.nonce = w.nonce.saturating_sub(1);
            } else if (ev == "REJECTED" || held) && on.is_some() {
                let w = &mut self.wallets[k];
                self.late.push((k, w.flight.take().unwrap()));
                w.nonce = nonce(rpc, w.addr).unwrap_or(w.nonce);
                w.balance = balance(rpc, w.addr).unwrap_or(w.balance);
                // (an earlier transaction of its sits in the sequencer at this nonce: nothing through it for 10 s)
                if held {
                    w.rest = self.read_at.max(crate::search::HEAD.load(Relaxed)) + 100;
                }
            }
        }
    }

    /// The pools no cycle is sent through at block n (`bench`).
    pub fn frozen(&self, n: u64) -> HashSet<u32> {
        self.bench.iter().filter(|x| n < x.1.until).map(|x| *x.0).collect()
    }

    /// The share of the margin bid through each pool a race was lost on: its rung's (`rungs`).
    pub fn raised(&self) -> HashMap<u32, f64> {
        self.bench.iter().filter(|x| x.1.rung > 0 && !self.rungs.is_empty()).map(|x| (*x.0, self.rungs[(x.1.rung as usize).min(self.rungs.len()) - 1])).collect()
    }

    /// Our receipts in block n: a trade that gained is a WIN (or a LOSS when it gained less than it cost), one that
    /// stopped early is an EXIT (a guard saw the pool move, or the deadline passed); a revert halts sending until its
    /// cause is found, and so does a loss. `others`: the block's other transactions (index, tip a gas, pools they went
    /// through): an EXIT benches the pools it shares with those ahead of it (`bench`).
    pub fn settle(&mut self, n: u64, base: u64, rec: &[Value], others: &[(u64, u64, &Vec<u32>)]) {
        let exec = self.exec.unwrap_or(crate::exec::executor());
        // our own transactions that gained in this block (index, -, pools): what they went through moved under those
        // of ours behind them, in this block and in the air (two flights can share a pool: `slot`)
        let mut won: Vec<(u64, u64, Vec<u32>)> = vec![];
        for r in rec {
            let hash = r["transactionHash"].as_str().and_then(|x| x.parse::<B256>().ok()).unwrap_or_default();
            let (k, f) = if let Some(k) = self.wallets.iter().position(|w| w.flight.as_ref().is_some_and(|f| f.hash == hash)) {
                (k, self.wallets[k].flight.take().unwrap())
            } else if let Some(i) = self.late.iter().position(|x| x.1.hash == hash) {
                self.late.swap_remove(i)
            } else {
                // one of ours we do not track (sent before a restart): log; only halt in guarded mode
                let from = r["from"].as_str().and_then(|x| x.parse::<Address>().ok());
                if r["status"].as_str() != Some("0x1") && self.wallets.iter().any(|w| Some(w.addr) == from) {
                    self.note(n, "REVERT", &format!("{from:?}"), &format!("{hash}\tuntracked"));
                    if crate::search::GUARDS.load(Relaxed) {
                        self.halt(n, &format!("REVERT {hash} (untracked)"));
                    }
                }
                continue;
            };
            // the tip is charged on L2 gas only: L1 gas units pay the base fee
            let (used, l1) = (num(&r["gasUsed"]), num(&r["gasUsedForL1"]));
            let paid = used.saturating_sub(l1) as f64 * num(&r["effectiveGasPrice"]) as f64 + l1 as f64 * base as f64;
            self.wallets[k].balance -= paid;
            let gain = gained(&r["logs"], f.paid, exec);
            let got = gain / f.per;
            let ev = if r["status"].as_str() != Some("0x1") { "REVERT" } else if gain <= 0.0 { "EXIT" } else if got < paid { "LOSS" } else { "WIN" };
            let who = self.wallets[k].addr.to_string();
            // a stop benches the pools it shares with the transactions ahead of it (in the block its plan was made on
            // those of its own round: they paid at least its tip; the earlier rounds' are what it was planned on); a
            // win frees its pools (`bench`). `ahead` in its line: how many of its pools those went through (none: no
            // race was lost, the plan was wrong or late)
            let (at, tip) = (num(&r["transactionIndex"]), num(&r["effectiveGasPrice"]).saturating_sub(base));
            let ahead = |p: &u32| f.moved.contains(p) || others.iter().any(|t| t.0 < at && (n >= f.block || t.1 >= tip) && t.2.contains(p)) || won.iter().any(|t| t.0 < at && t.2.contains(p));
            let n_ahead = f.pools.iter().filter(|p| ahead(p)).count();
            let band = !crate::search::GUARDS.load(Relaxed);
            self.note(n, ev, &who, &format!("{hash}\tplanned block {}\tgas {} for-l1 {}\tpaid-wei {paid:.0}\tgained {gain:.0} (worst {:.0})\tnet-wei {:.0}\tahead {n_ahead}\tbefore-its-block {}", f.block, num(&r["gasUsed"]), num(&r["gasUsedForL1"]), f.worst, got - paid, f.moved.len()));
            if ev == "LOSS" {
                self.halt(n, &format!("{ev} {hash}"));
            } else if ev == "REVERT" {
                if !band {
                    self.halt(n, &format!("{ev} {hash}"));
                } else if n_ahead > 0 {
                    self.band_rev_streak = 0;
                } else {
                    self.band_rev_streak += 1;
                    if self.band_rev_streak >= 10 {
                        self.halt(n, &format!("BAND_REVERT_STREAK({}) {hash}", self.band_rev_streak));
                    }
                }
            } else if ev == "WIN" {
                self.band_rev_streak = 0;
            }
            let stopped = ev == "EXIT" || (ev == "REVERT" && band && (n_ahead == 0 || !self.rungs.is_empty()));
            let hit: Vec<u32> = if stopped {
                if n_ahead > 0 { f.pools.iter().copied().filter(ahead).collect() } else { f.pools.clone() }
            } else if ev == "WIN" {
                f.pools.iter().copied().filter(|p| self.bench.contains_key(p)).collect()
            } else {
                vec![]
            };
            let top = self.rungs.len() as u32;
            for p in &hit {
                let e = self.bench.entry(*p).or_default();
                if stopped { e.stop(f.rung, top, n) } else { e.win() }
            }
            if stopped {
                let d = format!("{hash}\tpools {hit:?} (of {:?}) lost at rung {} of {top}: now {}", f.pools, f.rung, hit.iter().map(|p| { let e = self.bench[p]; if n < e.until { format!("{p} frozen to block {}", e.until) } else { format!("{p} rung {}", e.rung) } }).collect::<Vec<_>>().join(", "));
                self.note(n, "BENCH", &who, &d);
            }
            if !hit.is_empty() {
                self.bench.retain(|_, v| (v.rung > 0 || n < v.until) && n < v.until + 345_600);
                let _ = std::fs::write(bench_file(), self.bench.iter().map(|(p, v)| format!("{p}\t{}\t{}\t{}\t{}\n", v.rung, v.stops, v.until, v.wins)).collect::<String>());
            }
            if ev == "WIN" || ev == "LOSS" {
                won.push((at, 0, f.pools));
            }
        }
        // those still in the air after this block
        let own: Vec<(u64, u64, &Vec<u32>)> = won.iter().map(|t| (t.0, t.1, &t.2)).collect();
        self.wallets.iter_mut().filter_map(|w| w.flight.as_mut()).chain(self.late.iter_mut().map(|x| &mut x.1)).for_each(|f| {
            f.passed(n, others);
            f.passed(n, &own);
        });
    }

    /// Senders whose transaction has no receipt 8 blocks after its target block: re-read the nonce and free them.
    pub fn expire(&mut self, n: u64, rpc: &Rpc) {
        self.late.retain(|x| n <= x.1.block + 200);
        // shadow flights land in their target block
        for w in self.wallets.iter_mut() {
            if w.flight.as_ref().is_some_and(|f| f.shadow && n >= f.block) {
                w.flight = None;
            }
        }
        if let Some((_, rx)) = &self.sims {
            let lines: Vec<String> = rx.try_iter().collect();
            for l in lines {
                let _ = writeln!(self.log, "{}\t{n}\t{l}", ms());
            }
        }
        if let Some((_, rx)) = &self.truth {
            let lines: Vec<String> = rx.try_iter().collect();
            self.pending = self.pending.saturating_sub(lines.len());
            for l in lines {
                match l.strip_prefix("GAS\t") {
                    Some(g) => _ = writeln!(self.gas_log, "{g}"),
                    None => _ = writeln!(self.truth_log, "{}\t{n}\t{l}", ms()),
                }
            }
        }
        for k in 0..self.wallets.len() {
            let Some(f) = self.wallets[k].flight.as_ref().filter(|f| n > f.block + if f.answered { 8 } else { 300 }) else { continue };
            let d = format!("{} planned block {}", f.hash, f.block);
            let w = &mut self.wallets[k];
            self.late.push((k, w.flight.take().unwrap()));
            w.nonce = nonce(rpc, w.addr).unwrap_or(w.nonce);
            w.balance = balance(rpc, w.addr).unwrap_or(w.balance);
            let who = w.addr.to_string();
            self.note(n, "NO-RECEIPT", &who, &d);
        }
        // (a top-up shows, and what the receipts' sums left out: the free senders' balances, read again each minute)
        if n >= self.read_at + 240 {
            self.read_at = n;
            for w in self.wallets.iter_mut().filter(|w| w.flight.is_none()) {
                w.balance = balance(rpc, w.addr).unwrap_or(w.balance);
            }
        }
    }
}

/// The shadow replays (the trades built, and the truth study's plans): there only while nothing is sent.
fn replays(wallets: &[Wallet], exec: Option<Address>, live: bool) -> [Option<(mpsc::Sender<Sim>, mpsc::Receiver<String>)>; 2] {
    let callers: Vec<Address> = std::iter::once(crate::exec::owner()).chain(wallets.iter().map(|w| w.addr)).collect();
    [(); 2].map(|_| (!live).then(|| simulator(callers.clone(), exec.unwrap_or(crate::exec::executor()))))
}

impl Sender {
    /// Truth study (shadow mode only): every executable plan whose model net (gross less cost, before the tip) passes
    /// `thresh` is replayed on the node like a shadow send, at the bid fire() would make: once per cycle per 40 blocks,
    /// at most 32 waiting. `key` names the cycle (pool ids, directions).
    pub fn truth(&mut self, opps: &[Opp], h: Hdr, thresh: f64, key: &dyn Fn(&Opp) -> String) {
        let Some((tx, _)) = &self.truth else { return };
        let from = self.wallets.first().map_or(crate::exec::owner(), |w| w.addr);
        for o in opps.iter().filter(|o| o.why == 0 && !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX && o.gmax >= o.gas && o.per > 0.0 && o.eth - o.cost > thresh) {
            let k = key(o);
            if self.pending >= 32 || self.tried.get(&k).is_some_and(|&b| h.n < b + 40) {
                continue;
            }
            let net = o.worst / o.per - o.cost * o.gmax as f64 / o.gas as f64;
            let tip = if o.tip > 0 { o.tip } else { (self.share * net.max(0.0) / o.gmax as f64) as u64 };
            let (gas, fee) = ((o.gmax * 3 / 2 + 100_000).min(GAS), (h.fee as f64 * crate::exec::FEE_SIGN) as u64 + tip);
            let tag = format!("{k}\tnet {:.0}\tmargin {net:.0}\tkept {:.0}\tgas {} gmax {} tip {tip}", o.eth - o.cost, net - tip as f64 * o.gas as f64, o.gas, o.gmax);
            if tx.send(Sim { hash: B256::ZERO, from, prog: o.prog.clone(), gas, fee, base: h.fee, tip, n: h.n, ts: o.ts, worst: o.worst, per: o.per, start: o.start, paid: crate::exec::checked(&o.prog).map_or(o.start, |x| x.0), tag, revm: o.gas, hops: o.path.len(), reads: !o.readers.is_empty() }).is_ok() {
                self.tried.insert(k, h.n);
                self.pending += 1;
            }
        }
        if self.tried.len() > 200_000 {
            self.tried.retain(|_, b| h.n < *b + 40);
        }
    }

    /// The paper trades' replays on the node (shadow mode only): results to truth.tsv as the truth study's.
    pub fn replay(&mut self, sims: Vec<Sim>) {
        if let Some((tx, _)) = &self.truth {
            self.pending += sims.into_iter().filter_map(|s| tx.send(s).ok()).count();
        }
    }
}

/// What a run gained in token t (its receipt's or simulation's logs): Transfers into the executor less those out of it to
/// anyone but the owner (a sweep moves gains already counted). Summed in integers: a float sum of amounts near 1e18
/// loses wei, and a run reads short of its CHECK by a few (run 222: 13 of 630).
fn gained(logs: &Value, t: Address, exec: Address) -> f64 {
    let tr = keccak256("Transfer(address,address,uint256)");
    let (mut inn, mut out, mut sold) = (U256::ZERO, U256::ZERO, vec![]);
    for l in logs.as_array().into_iter().flatten() {
        let word = |k: usize| l["topics"][k].as_str().and_then(|x| x.parse::<B256>().ok());
        let (Some(from), Some(to)) = (word(1).map(Address::from_word), word(2).map(Address::from_word)) else { continue };
        if word(0) == Some(tr) && to == crate::exec::owner() {
            sold.push(from);
        }
        if word(0) != Some(tr) || l["address"].as_str().and_then(|a| a.parse::<Address>().ok()) != Some(t) {
            continue;
        }
        let v = U256::from_str_radix(l["data"].as_str().unwrap_or("").trim_start_matches("0x"), 16).unwrap_or_default();
        if to == exec {
            inn = inn.saturating_add(v);
        } else if from == exec && to != crate::exec::owner() && !sold.contains(&to) {
            out = out.saturating_add(v);
        }
    }
    if inn >= out { fl(inn - out) } else { -fl(out - inn) }
}

/// The senders' addresses (their keys' own: up to 8 trader wallets).
fn senders() -> Vec<Address> {
    (1..=8).filter_map(|k| key(&format!("sender{k}")).map(|k| address(&k))).collect()
}

static CARRIED: std::sync::RwLock<Vec<Address>> = std::sync::RwLock::new(Vec::new());

/// The addresses our transactions carry: the executor (the caller a pool sees; where it will be deployed until it is),
/// the owner and the senders (tx.origin). A contract that treats addresses apart is read for these (`ports::frame_ok`).
pub fn carried() -> Vec<Address> {
    let v = CARRIED.read().unwrap().clone();
    if v.is_empty() { carry(crate::exec::configured_executor()) } else { v }
}

fn carry(exec: Option<Address>) -> Vec<Address> {
    let v: Vec<Address> = [exec.unwrap_or(crate::exec::executor()), crate::exec::owner()].into_iter().chain(senders()).collect();
    *CARRIED.write().unwrap() = v.clone();
    v
}

/// A built transaction for the shadow replay.
#[derive(Clone)]
pub struct Sim {
    hash: B256,
    from: Address,
    prog: Vec<u8>,
    gas: u64,
    /// the fee cap signed, and the planned block's base fee
    fee: u64,
    base: u64,
    tip: u64,
    n: u64,
    ts: u64,
    worst: f64,
    per: f64,
    start: Address,
    /// the token the program counts its gain in (its last op's): only its transfers count as gained
    paid: Address,
    /// what the line is about (truth study: the cycle and the model's numbers)
    tag: String,
    /// revm's gas for the program at planning and its hops: the gas audit compares the node's run on the planned state
    revm: u64,
    hops: usize,
    /// a contract read the gas price or base fee as the program ran: no audit at base fee 0 for it
    reads: bool,
}

/// Shadow mode: replays each built transaction on the node (eth_simulateV1) as the sender would send it, to our executor
/// code at its future address with its real callers: on the state it was planned on (it must pay the owner at least its
/// guaranteed profit: else SIM-FAIL) and on the newest state (how often the chance is gone by then). One line each.
fn simulator(callers: Vec<Address>, exec: Address) -> (mpsc::Sender<Sim>, mpsc::Receiver<String>) {
    let (tx, rx) = mpsc::channel::<Sim>();
    let (otx, orx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let rpc = Rpc::new("http://localhost:8547");
        let code = format!("0x{}{}", include_str!("../contract/Executor.hex").trim(), callers.iter().map(|a| B256::left_padding_from(a.as_slice())).chain(std::iter::repeat(B256::ZERO)).take(9).map(alloy_primitives::hex::encode).collect::<String>());
        while let Ok(j) = rx.recv() {
            // (a plan built on a block's foretold state waits for the node to have the block: 2 s at most)
            for _ in 0..40 {
                if rpc.call("eth_blockNumber", json!([])).ok().is_none_or(|v| num(&v) >= j.n) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let (mut out, mut kinds) = (vec![], vec![]);
            let ov = json!({ exec.to_string(): { "code": code }, j.from.to_string(): { "balance": "0xde0b6b3a7640000" } });
            // at the planned block's base fee, so the gas price is that plus the tip, as the plan was simulated (without it
            // the node simulates at base fee 0 and the gas price is the tip alone)
            let call = |tip: u64| json!({ "from": j.from, "to": exec, "data": hex::encode_prefixed(&j.prog), "gas": format!("{:#x}", j.gas), "maxFeePerGas": format!("{:#x}", j.fee.max(j.base + tip)), "maxPriorityFeePerGas": format!("{:#x}", tip), "value": format!("{:#x}", crate::exec::value_of(&j.prog)) });
            // plan0: the planned state without a tip (a pool or token reading the gas price shows as plan failing, plan0 not)
            for (tag, at, tip) in [("plan", format!("{:#x}", j.n), j.tip), ("plan0", format!("{:#x}", j.n), 0), ("latest", "latest".to_string(), j.tip)] {
                let call = call(tip);
                // (latest too runs in the planned second: at its own it stops at DEADLINE every time and tells nothing; in
                // the planned one its guards and CHECK meet the state the transaction would have found)
                let bo = json!({ "time": format!("{:#x}", j.ts), "baseFeePerGas": format!("{:#x}", j.base) });
                let r = rpc.call("eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": bo, "stateOverrides": ov, "calls": [call] }], "validation": false }, at]));
                let Ok(v) = r else {
                    out.push(format!("{tag} error {}", r.err().unwrap_or_default().chars().take(120).collect::<String>()));
                    continue;
                };
                let c = &v[0]["calls"][0];
                let gain = gained(&c["logs"], j.paid, exec);
                let (ok, gas) = (c["status"].as_str() == Some("0x1"), num(&c["gasUsed"]));
                // an early stop returns the offset of the op that stopped it (0: DEADLINE; else a GUARD)
                let stop = c["returnData"].as_str().filter(|d| d.len() == 66).and_then(|d| u64::from_str_radix(&d[50..], 16).ok());
                let kind = if !ok { "REVERT" } else if stop.is_some() { "EXIT" } else if gain + 1.0 < j.worst { "SHORT" } else { "WIN" };
                // on its own state a built transaction must win: anything else is a bug to find
                let fail = tag == "plan" && kind != "WIN";
                kinds.push(kind);
                // gas audit (gas.tsv): the node's gas on the planned state, without the tip, against revm's at planning. The
                // node adds the gas units that pay L1 at a base fee above 0 (revm has none), so its run for the audit is at
                // base fee 0: equal for every program but one whose pools read the gas price (their path differs there: not
                // compared, `reads`)
                if tag == "plan0" && j.revm > 0 {
                    let free = json!({ "from": j.from, "to": exec, "data": hex::encode_prefixed(&j.prog), "gas": format!("{:#x}", j.gas), "maxFeePerGas": "0x0" });
                    let r = rpc.call("eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": { "time": format!("{:#x}", j.ts) }, "stateOverrides": ov, "calls": [free] }], "validation": false }, at]));
                    let (ok0, gas0) = r.map_or((false, 0), |v| (v[0]["calls"][0]["status"].as_str() == Some("0x1"), num(&v[0]["calls"][0]["gasUsed"])));
                    let equal = if j.reads { "reads-fee".to_string() } else { (j.revm == gas0).to_string() };
                    let _ = otx.send(format!("GAS\t{}\t{ok0}\t{}\t{gas0}\t{equal}\t{}\t{gas}", j.n, j.revm, j.hops));
                }
                out.push(format!("{tag} {kind} gas {gas}{} gained {gain:.0} worst {:.0} profit-wei {:.0}{}{}", stop.map_or(String::new(), |o| format!(" at {o}")), j.worst, gain / j.per.max(1e-300), if fail { " SIM-FAIL" } else { "" }, if ok { String::new() } else { format!(" {}", c["error"]["data"].as_str().or(c["error"]["message"].as_str()).unwrap_or("")) }));
            }
            // plan fails where plan0 wins: the contracts that read the gas price or base fee in the planned transaction,
            // traced on the planned state at the block's real base fee
            if kinds.len() > 1 && kinds[0] != "WIN" && kinds[1] == "WIN" {
                let tr = "{r:{},step:function(l){var o=l.op.toNumber();if(o==0x3a||o==0x48)this.r[toHex(l.contract.getAddress())+(o==0x3a?' GASPRICE':' BASEFEE')]=1},fault:function(){},result:function(){return Object.keys(this.r)}}";
                let r = rpc.call("debug_traceCall", json!([call(j.tip), format!("{:#x}", j.n), { "tracer": tr, "stateOverrides": ov, "blockOverrides": { "time": format!("{:#x}", j.ts), "baseFeePerGas": format!("{:#x}", j.base) } }]));
                out.push(format!("fee-readers {} prog {}", r.map_or_else(|e| e.chars().take(120).collect(), |v| v.to_string()), hex::encode_prefixed(&j.prog)));
            }
            // where the plan's gas goes on the planned state (truth.tsv TRACE: its gas, hops, then every call frame's own
            // gas as callee:selector:gas, the transaction's first)
            if let Ok(v) = rpc.call("debug_traceCall", json!([call(j.tip), format!("{:#x}", j.n), { "tracer": "callTracer", "stateOverrides": ov, "blockOverrides": { "time": format!("{:#x}", j.ts), "baseFeePerGas": format!("{:#x}", j.base) } }])) {
                let mut parts = vec![];
                frames(&v, &mut parts);
                let _ = otx.send(format!("TRACE\t{}\t{}\t{}\t{}", j.hash, num(&v["gasUsed"]), j.hops, parts.join(" ")));
            }
            // (its reader gone: sending went live, or the executor changed; what is still queued is not run)
            if otx.send(format!("SIM\t{}\t{}\tstart {}\t{}{}", j.from, j.hash, j.start, out.join(" | "), if j.tag.is_empty() { String::new() } else { format!("\t{}", j.tag) })).is_err() {
                return;
            }
        }
    });
    (tx, orx)
}

/// A call tree (callTracer) as each frame's own gas, callee:selector:gas, depth first.
pub(crate) fn frames(v: &Value, out: &mut Vec<String>) {
    let kids = v["calls"].as_array().map_or(&[][..], |k| &k[..]);
    let own = num(&v["gasUsed"]).saturating_sub(kids.iter().map(|c| num(&c["gasUsed"])).sum());
    out.push(format!("{}:{}:{own}", v["to"].as_str().unwrap_or("-"), v["input"].as_str().map_or("", |i| &i[..i.len().min(10)])));
    kids.iter().for_each(|c| frames(c, out));
}

/// A paper trade: a cycle taken on its block's state, looked at again on the blocks after it.
struct Trade {
    /// the block whose state it was taken on, and the chain's newest block then (a search running behind takes it late:
    /// it could land only after that one)
    n: u64,
    at: u64,
    start: Address,
    path: Vec<(u32, u8, u8)>,
    x: U256,
    /// start units per wei, its program's guaranteed gain and worst-case gas cost at its block (wei), the most gas the
    /// program used in simulation, ms from the block's arrival to its pricing, and whether a pool of it moved in that
    /// block (else the chance was standing there already)
    per: f64,
    gross: f64,
    cost: f64,
    gas: u64,
    lat: u64,
    fresh: bool,
    /// the strict rule would send it (`Opp::send`: every cycle of up to 3 edges through its changed pool was searched)
    strict: bool,
    route: String,
    /// the pools it holds: all of them while it flies and after a win (a pool's state is taken once); a win lets a pool
    /// go at its next move, the ones whose move made the chance (`anchors`) only once its cycle no longer pays; `dead`:
    /// looks in a row that could not price the cycle; `shared`: a pool of it was in a trade still flying or holding
    held: Vec<u32>,
    anchors: Vec<u32>,
    dead: u8,
    shared: bool,
    /// its gross (wei) on the state after each of the LOOKS blocks following its own (NaN: no look; -inf: no quote), the
    /// block a win's held pools were last looked at, its ledger line written, and its replay on the node (TRUTH=1)
    later: [f64; LOOKS],
    seen: u64,
    done: bool,
    sim: Option<Sim>,
    /// its program and planned second, and whether the program still ran on the states after n+1 and n+2 (1 yes, 0
    /// stopped or reverted, 9 not run: the cycle no longer paid)
    prog: Vec<u8>,
    ts: u64,
    ran: [u8; 2],
    /// the tokens along its route (the start, then what each hop pays out), and which of its hops blocks n, n+1 and n+2
    /// moved (a character a hop, 1 moved): what made the chance and what changed under it, for any later study
    toks: String,
    mv: [String; 3],
    /// the most its cycle grosses on the states after n+1 and n+2 at the best input for that state (wei; what an
    /// on-chain sizer could take), and whether it won after n+1 under its ledger's rule
    best: [f64; 2],
    won: bool,
}

const LOOKS: usize = 8;
const RULES: [&str; 3] = ["paper", "band", "sizer"];

/// Paper shadow (the owner's rule, 2026-11-14; no keys, nothing sent): each block's plans that gain more than their
/// worst-case gas are taken on paper on that block's state (block n), and looked at again on the state after each of the
/// next LOOKS blocks, exactly those blocks whatever the search's own delay, each hop quoted on our own graph. Still paying
/// its gas after block n+1 = WIN of what it then pays (nobody took it in the first block it could be taken in); else LOSS
/// of that gas. A chance is counted once (the owner, 2026-11-16: a win's chance is gone): a trade holds its pools until
/// its first look; a win took the state of every pool of its cycle, and a pool is let go only at its next move on the
/// real chain, the pools whose move made the chance only once the cycle no longer pays its gas there either (what it
/// took is still on the real chain until then); a loss holds nothing. A line's last column: 1 where a pool of the trade
/// was in another trade still flying or holding (a stricter count leaves those out). With TRUTH=1 the node itself runs each trade's program on the states after blocks n, n+1 and n+2
/// (truth.tsv, tag PAPER, route, n, blocks after). paper.tsv, a line per trade once its looks are in: ms, block n,
/// blocks the chain was ahead when it was priced (at - n), LOOKS, WIN/LOSS after n+1, fresh, hops, start, guaranteed
/// gain, cost, gross after n+1, n+2, n+3 (wei), program gas, ms from the block's arrival to pricing, input, route, strict
/// rule, gross after n+4..n+8, WIN/LOSS after the block following the newest one when it was priced (at + 1), and whether
/// the program still ran after n+1 and n+2 (1 yes, 0 stopped, 9 not run). WIN after n+1 needs both: the cycle pays and the
/// program runs (STOP: it pays but the program made on block n stops at a guard there). Then, for later study of what
/// wins and what loses (no classes made here): the tokens along the route, the hops moved by block n, by n+1 and by
/// n+2, the planned second and the program (hex: with them any archive node can run the trade again). Every line also
/// goes to paper.win.tsv (WIN after n+1) or paper.loss.tsv (all else): winning and losing cycles kept apart. Last, the
/// most the cycle grosses after n+1 and after n+2 at the best input for that state. Three ledgers run side by side, one
/// per executor (`rule`), each holding the pools of its own wins: 0 paper.* = the program made on block n as it is (its
/// guards stop it on any change); 1 band.* = the planned input, run whenever the cycle still pays its gas (a guard as a
/// band, or a conditional transaction); 2 sizer.* = the best input for the state it lands on (an on-chain sizer).
pub struct Paper {
    log: File,
    split: [File; 2],
    rule: u8,
    open: Vec<Trade>,
    /// this minute's and the run's: 0 trades, 1 fresh ones, 2 looked at, 3-8 wins and net wei after blocks n+1, n+2 and
    /// n+3, 9-10 wins and net after the block following the newest one at pricing, 11-12 chances passed for a held pool
    min: [f64; 13],
    all: [f64; 13],
    /// TRUTH=1: the trades' replays for the node, taken by the caller each step
    node: bool,
    pub sims: Vec<Sim>,
}

impl Paper {
    pub fn new(dir: &str, node: bool, rule: u8) -> Paper {
        let open = |f: &str| std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/{}{f}", RULES[rule as usize])).unwrap();
        Paper { log: open(".tsv"), split: [open(".loss.tsv"), open(".win.tsv")], rule, open: vec![], min: [0.0; 13], all: [0.0; 13], node, sims: vec![] }
    }

    fn add(&mut self, k: usize, v: f64) {
        (self.min[k], self.all[k]) = (self.min[k] + v, self.all[k] + v);
    }

    /// Block n's state is in (called for every block, in order). Each trade whose own block is 1..LOOKS before it is
    /// looked at on it (`pays`: its gross there in start units); a win's held pools that moved since are let go once its
    /// cycle no longer grosses its cost (`most`, two wins a block at most: the solver's best input, start units).
    /// `moved`: the block a pool's state last changed in.
    #[allow(clippy::type_complexity)]
    pub fn settle(&mut self, n: u64, pays: &dyn Fn(&[(u32, u8, u8)], U256) -> Option<f64>, most: &dyn Fn(Address, &[(u32, u8, u8)]) -> Option<f64>, moved: &dyn Fn(u32) -> u64, runs: &dyn Fn(&[u8], u64) -> bool) {
        // (the solver's looks at held wins: `cap` a block, the longest unlooked first; m2.conf every: no block waits)
        let (mut checks, rule, cap) = (0, self.rule, if crate::search::every() { 16 } else { 2 });
        let mut open = std::mem::take(&mut self.open);
        open.sort_by_key(|t| t.seen);
        for mut t in open {
            let (k, first) = (n.saturating_sub(t.n) as usize, t.seen == t.n);
            if (1..=LOOKS).contains(&k) && t.later[k - 1].is_nan() {
                let g = pays(&t.path, t.x).map_or(f64::NEG_INFINITY, |g| g / t.per);
                if k <= 2 {
                    // (rule 0: a win is the transaction's: the cycle still pays AND the program made on block n still runs)
                    t.ran[k - 1] = if rule == 0 && g > t.cost { runs(&t.prog, t.ts) as u8 } else { 9 };
                    // (the solver's best input on this state: the sizer's outcome; the other ledgers do not need it, and it is
                    // their costliest look, in M2's thread before the block's step)
                    t.best[k - 1] = if rule == 2 { most(t.start, &t.path).map_or(f64::NEG_INFINITY, |b| b / t.per) } else { f64::NAN };
                    t.mv[k] = t.path.iter().map(|x| if moved(x.0) == n { '1' } else { '0' }).collect();
                }
                // what the trade gets on this state under the ledger's rule (the looks after n+2 are the planned input's)
                let got = match rule {
                    0 if k <= 2 && t.ran[k - 1] != 1 => f64::NEG_INFINITY,
                    2 if k <= 2 => t.best[k - 1].max(g),
                    _ => g,
                };
                let (win, net) = (got > t.cost, if got > t.cost { got - t.cost } else { -t.cost });
                if k == 1 {
                    t.won = win;
                }
                t.later[k - 1] = g;
                if k <= 3 {
                    (self.add(1 + 2 * k, win as u8 as f64), self.add(2 + 2 * k, net));
                }
                if let Some(s) = t.sim.as_ref().filter(|_| k <= 2) {
                    self.sims.push(Sim { n, tag: format!("{}\t{k}", s.tag), ..s.clone() });
                }
                if n == t.at + 1 {
                    (self.add(9, win as u8 as f64), self.add(10, net));
                }
                if first {
                    self.add(2, 1.0);
                    // (a win took the state of every pool of its cycle: the chance is gone, by any route)
                    if !win {
                        t.held.clear();
                    }
                    t.seen = n;
                }
            } else if first && k > LOOKS {
                t.held.clear();
            }
            if t.seen != t.n && !t.held.is_empty() {
                // a pool that did not make the chance is let go at its next move (the chain has traded it since)
                t.held.retain(|&p| t.anchors.contains(&p) || moved(p) <= t.n + 1);
                // those that made it: still paying at its own input, held on (a cheap look); else the best input says
                // (the solver); gone, or not priced 50 looks in a row: each is let go at its next move too
                if t.held.iter().any(|&p| moved(p) > t.seen) {
                    if pays(&t.path, t.x).is_some_and(|g| g / t.per > t.cost) {
                        (t.seen, t.dead) = (n, 0);
                    } else if checks < cap {
                        (checks, t.seen) = (checks + 1, n);
                        t.dead = match most(t.start, &t.path) {
                            Some(g) if g / t.per > t.cost => 0,
                            Some(_) => u8::MAX,
                            None => t.dead + 1,
                        };
                        if t.dead >= 50 {
                            t.anchors.clear();
                            t.held.retain(|&p| moved(p) <= t.n + 1);
                        }
                    }
                }
            }
            if k >= LOOKS && !t.done {
                t.done = true;
                let lab = |g: f64| if g.is_nan() { "NA" } else if g > t.cost { "WIN" } else { "LOSS" };
                let first = if t.won { "WIN" } else if t.later[0].is_nan() { "NA" } else if rule == 0 && t.later[0] > t.cost { "STOP" } else { "LOSS" };
                let rest = t.later[3..].iter().map(|g| format!("{g:.0}")).collect::<Vec<_>>().join("\t");
                let mv = |k: usize| if t.mv[k].is_empty() { "-" } else { t.mv[k].as_str() };
                let line = format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.0}\t{:.0}\t{:.0}\t{:.0}\t{:.0}\t{}\t{}\t{}\t{}\t{}\t{rest}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.0}\t{:.0}\t{}", ms(), t.n, t.at - t.n, LOOKS, first, t.fresh as u8, t.path.len(), t.start, t.gross, t.cost, t.later[0], t.later[1], t.later[2], t.gas, t.lat, t.x, t.route, t.strict as u8, t.later.get((t.at - t.n) as usize).map_or("NA", |&g| lab(g)), t.ran[0], t.ran[1], t.toks, mv(0), mv(1), mv(2), t.ts, hex::encode_prefixed(&t.prog), t.best[0], t.best[1], t.shared as u8);
                let _ = writeln!(self.log, "{line}");
                let _ = writeln!(self.split[t.won as usize], "{line}");
            }
            if !t.done || !t.held.is_empty() {
                self.open.push(t);
            }
        }
    }

    /// The step's chances on block n: the plans gaining more than their worst-case gas (their costliest simulated run,
    /// never under `gas_hi` at the base fee), the best first, each pool in one trade at most. `at`: the chain's
    /// newest block now; `wait`: ms from block n's arrival to the step; `hit`: the pools the block moved.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(&mut self, opps: &[Opp], n: u64, at: u64, wait: u64, fee: f64, hit: &HashSet<u32>, route: &dyn Fn(&Opp) -> String, toks: &dyn Fn(&Opp) -> String) {
        let held: HashSet<u32> = self.open.iter().flat_map(|t| t.held.iter().copied()).collect();
        // (every pool of the trades still flying or holding: a trade through one is marked `shared`, for a stricter count)
        let live: HashSet<u32> = self.open.iter().filter(|t| !t.held.is_empty()).flat_map(|t| t.path.iter().map(|x| x.0)).collect();
        // (only a plan whose program ran in every context it may land in: a cycle the model alone prices can be one no
        // transaction gets, as the three-pool "win" of the first run whose program stops at a token's failed transfer;
        // its guaranteed gain less its costliest run, as `fire` counts a margin)
        let cost = |o: &Opp| (o.cost * o.gmax as f64 / o.gas as f64).max(crate::search::gas_hi(o.path.len()) as f64 * fee);
        let mut c: Vec<(f64, &Opp)> = opps.iter().filter(|o| o.why == 0 && !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX && o.gmax >= o.gas && o.per > 0.0 && o.profit > 0.0 && o.eth > 0.0).map(|o| (o.worst / o.per - cost(o), o)).filter(|x| x.0 > 0.0).collect();
        c.sort_by(|a, b| b.0.total_cmp(&a.0));
        let (mut taken, mut passed): (HashSet<u32>, HashSet<u32>) = Default::default();
        for (net, o) in c {
            let ps: Vec<u32> = o.path.iter().map(|x| x.0).collect();
            if ps.iter().any(|p| taken.contains(p)) {
                continue;
            }
            if ps.iter().any(|p| held.contains(p)) {
                // (one a block for the pools it shares with others passed: they are the same chance by another route)
                if ps.iter().all(|p| !passed.contains(p)) {
                    (self.add(11, 1.0), self.add(12, net));
                }
                passed.extend(&ps);
                continue;
            }
            taken.extend(&ps);
            let anchors: Vec<u32> = ps.iter().copied().filter(|p| hit.contains(p)).collect();
            let (fresh, r) = (!anchors.is_empty(), route(o));
            (self.add(0, 1.0), self.add(1, fresh as u8 as f64));
            // (the node's own word on it, as a shadow send without a tip: on its block's state now, on the next two at their looks)
            let sim = self.node.then(|| Sim { hash: B256::ZERO, from: crate::exec::owner(), prog: o.prog.clone(), gas: (o.gmax * 3 / 2 + 100_000).min(GAS), fee: (fee * crate::exec::FEE_CAP) as u64, base: fee as u64, tip: 0, n, ts: o.ts, worst: o.worst, per: o.per, start: o.start, paid: crate::exec::checked(&o.prog).map_or(o.start, |x| x.0), tag: format!("PAPER\t{r}\t{n}"), revm: 0, hops: o.path.len(), reads: !o.readers.is_empty() });
            if let Some(s) = &sim {
                self.sims.push(Sim { tag: format!("{}\t0", s.tag), ..s.clone() });
            }
            self.open.push(Trade { n, at, start: o.start, path: o.path.clone(), x: o.x, per: o.profit / o.eth, gross: o.worst / o.per, cost: cost(o), gas: o.gmax, strict: o.send, lat: wait + o.at / 1000, fresh, route: r, shared: ps.iter().any(|p| live.contains(p)), held: ps.clone(), anchors: if fresh { anchors } else { ps }, dead: 0, later: [f64::NAN; LOOKS], seen: n, done: false, sim, prog: o.prog.clone(), ts: o.ts, ran: [9; 2], toks: toks(o), mv: [o.path.iter().map(|x| if hit.contains(&x.0) { '1' } else { '0' }).collect(), String::new(), String::new()], best: [f64::NAN; 2], won: false });
        }
    }

    /// The minute's line and the run's (m2.log), and the minute's counts start over.
    pub fn report(&mut self) -> String {
        let line = |c: &[f64; 13]| format!("trades {} (fresh {}) looked-at {} | paying after block n+1: wins {} net-wei {:.0} | after n+2: wins {} net-wei {:.0} | after n+3: wins {} net-wei {:.0} | after the block following our pricing: wins {} net-wei {:.0} | passed for a held pool {} (net-wei {:.0})", c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12]);
        let out = format!("{} minute: {} || run: {} || flying or held {} holding {} pools", RULES[self.rule as usize], line(&self.min), line(&self.all), self.open.len(), self.open.iter().map(|t| t.held.len()).sum::<usize>());
        self.min = [0.0; 13];
        out
    }
}

/// `graph deploy` / `graph fund <wei>`: the owner's transactions (deploy the executor with the owner and the four
/// senders as callers; send each sender ETH for gas). Printed only, unless SEND=1.
pub fn owner_tx(rpc: &Rpc, what: &str, arg: Option<&str>) {
    let Some(ok) = key("owner") else { return println!("no owner key") };
    let me = address(&ok);
    if crate::exec::configured_owner() != Some(me) {
        return println!("Set EXECUTOR_OWNER to the address of the configured owner key");
    }
    if matches!(what, "deploy" | "sweep") && crate::exec::configured_executor().is_none() {
        return println!("Set EXECUTOR to the executor address");
    }
    let Some(mut n) = nonce(rpc, me) else { return println!("no nonce for {me}") };
    let fee = rpc.call("eth_gasPrice", json!([])).ok().map(|v| num(&v)).unwrap_or(20_000_000);
    let send = std::env::var("SEND").as_deref() == Ok("1");
    let senders = senders();
    let bal = |a: Address| rpc.call("eth_getBalance", json!([a, "latest"])).ok().map(|v| U256::from_str_radix(v.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or_default()).unwrap_or_default();
    println!("owner {me} nonce {n} balance {} wei, gas price {fee}", bal(me));
    let mut txs = vec![];
    if what == "deploy" {
        let init = hex::decode(include_str!("../contract/Executor.init.hex").trim()).unwrap();
        let data = [init, std::iter::once(me).chain(senders.iter().copied()).map(|a| B256::left_padding_from(a.as_slice())).chain(std::iter::repeat(B256::ZERO)).take(9).flat_map(|w| w.0).collect()].concat();
        let est = rpc.call("eth_estimateGas", json!([{ "from": me, "data": hex::encode_prefixed(&data) }])).ok().map(|v| num(&v)).unwrap_or(3_000_000);
        let at = Address::from_slice(&keccak256(list(&[crate::exec::rlp_of(me.as_slice()), crate::exec::rlp_of(&crate::exec::be(n))].concat()))[12..]);
        // Plans use the configured executor's balances and allowances.
        if at != crate::exec::executor() {
            return println!("deploy would land at {at} (owner nonce {n}), configured EXECUTOR is {}", crate::exec::executor());
        }
        println!("deploy: {} bytes, gas estimate {est}, executor will be {at} (callers: owner + {senders:?})", data.len());
        txs.push(sign(&ok, n, 0, 2 * fee, est * 3 / 2, None, U256::ZERO, &data));
    } else if what == "fund" {
        let v = U256::from_str_radix(arg.unwrap_or("0"), 10).unwrap_or_default();
        for s in &senders {
            // (the gas a plain transfer needs here: 21,000 and the units that pay for its L1 data; 22,736 on 2026-11-11)
            let est = rpc.call("eth_estimateGas", json!([{ "from": me, "to": s, "value": format!("{v:#x}") }])).ok().map(|v| num(&v)).unwrap_or(100_000);
            println!("fund {s}: {v} wei (has {}), gas estimate {est}", bal(*s));
            txs.push(sign(&ok, n, 0, 2 * fee, est * 3 / 2, Some(*s), v, &[]));
            n += 1;
        }
    }
    // `graph sweep`: the executor's resting profit (SWEEP of each token in env TOKENS) and every sender's ETH to the owner;
    // `graph send <to>`: the owner's balance of each token in TOKENS, then all its ETH, to `to` (shutdown, 2026-11-12)
    let toks: Vec<Address> = std::env::var("TOKENS").unwrap_or_default().split(',').filter_map(|t| t.trim().parse().ok()).collect();
    let est = |from: Address, to: Address, value: U256, data: &[u8]| rpc.call("eth_estimateGas", json!([{ "from": from, "to": to, "value": format!("{value:#x}"), "data": hex::encode_prefixed(data) }])).ok().map(|v| num(&v));
    let gas_wei = |g: u64| U256::from(g * 3 / 2) * U256::from(2 * fee);
    if what == "sweep" {
        let prog: Vec<u8> = toks.iter().flat_map(|t| [&[0x23u8][..], t.as_slice(), &0u128.to_be_bytes()].concat()).collect();
        if !prog.is_empty() {
            let Some(g) = est(me, crate::exec::executor(), U256::ZERO, &prog) else { return println!("sweep: the executor refuses the program") };
            println!("sweep {} tokens from the executor {} to the owner, gas estimate {g}", toks.len(), crate::exec::executor());
            txs.push(sign(&ok, n, 0, 2 * fee, g * 3 / 2, Some(crate::exec::executor()), U256::ZERO, &prog));
        }
        for k in 1..=8 {
            let Some(sk) = key(&format!("sender{k}")) else { continue };
            let a = address(&sk);
            let (b, g) = (bal(a), est(a, me, U256::from(1), &[]).unwrap_or(100_000));
            if b <= gas_wei(g) {
                println!("sender{k} {a}: {b} wei, not above its gas");
                continue;
            }
            println!("sender{k} {a}: {} of {b} wei to the owner, gas estimate {g}", b - gas_wei(g));
            txs.push(sign(&sk, nonce(rpc, a).unwrap_or(0), 0, 2 * fee, g * 3 / 2, Some(me), b - gas_wei(g), &[]));
        }
    } else if what == "send" {
        let Some(to) = arg.and_then(|a| a.parse::<Address>().ok()) else { return println!("send: give the address to send to") };
        let mut reserve = U256::ZERO;
        for t in toks {
            let q = [&[0x70u8, 0xa0, 0x82, 0x31][..], B256::left_padding_from(me.as_slice()).as_slice()].concat();
            let held = rpc.call("eth_call", json!([{ "to": t, "data": hex::encode_prefixed(&q) }, "latest"])).ok().and_then(|v| U256::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).unwrap_or_default();
            if held.is_zero() {
                continue;
            }
            let data = [&[0xa9u8, 0x05, 0x9c, 0xbb][..], B256::left_padding_from(to.as_slice()).as_slice(), &held.to_be_bytes::<32>()].concat();
            let Some(g) = est(me, t, U256::ZERO, &data) else { return println!("send: token {t} refuses the transfer of {held}") };
            println!("send {held} of token {t} to {to}, gas estimate {g}");
            txs.push(sign(&ok, n, 0, 2 * fee, g * 3 / 2, Some(t), U256::ZERO, &data));
            (reserve, n) = (reserve + gas_wei(g), n + 1);
        }
        let (b, g) = (bal(me), est(me, to, U256::from(1), &[]).unwrap_or(100_000));
        if b > reserve + gas_wei(g) {
            println!("send {} of {b} wei (ETH) to {to}, gas estimate {g}", b - reserve - gas_wei(g));
            txs.push(sign(&ok, n, 0, 2 * fee, g * 3 / 2, Some(to), b - reserve - gas_wei(g), &[]));
        }
    }
    if what == "deploy" {
        // the deployment and then calls to it, simulated on the node: every caller allowed, a stranger refused, and a
        // program that wraps 1000 wei and sweeps it pays the owner
        let init = hex::decode(include_str!("../contract/Executor.init.hex").trim()).unwrap();
        let data = [init, std::iter::once(me).chain(senders.iter().copied()).map(|a| B256::left_padding_from(a.as_slice())).chain(std::iter::repeat(B256::ZERO)).take(9).flat_map(|w| w.0).collect()].concat();
        let at = Address::from_slice(&keccak256(list(&[crate::exec::rlp_of(me.as_slice()), crate::exec::rlp_of(&crate::exec::be(n))].concat()))[12..]);
        let Ok(hd) = rpc.call("eth_getBlockByNumber", json!(["latest", false])) else { return println!("no latest header") };
        let (ts, l1) = (num(&hd["timestamp"]), num(&hd["l1BlockNumber"]));
        let prog = [&[0x22u8][..], &ts.to_be_bytes(), &l1.to_be_bytes(), &[0x0e], &1000u128.to_be_bytes(), &[0x23], crate::search::WETH.as_slice(), &0u128.to_be_bytes()].concat();
        let stranger: Address = "0x00000000000000000000000000000000000beef1".parse().unwrap();
        let mut calls = vec![json!({ "from": me, "data": hex::encode_prefixed(&data), "gas": "0x1c9c380" })];
        for c in std::iter::once(me).chain(senders.iter().copied()).chain([stranger]) {
            calls.push(json!({ "from": c, "to": at, "data": hex::encode_prefixed(&prog), "value": "0x3e8", "gas": "0x1c9c380" }));
        }
        let ov: serde_json::Map<String, Value> = std::iter::once(me).chain(senders.iter().copied()).chain([stranger]).map(|a| (a.to_string(), json!({ "balance": "0xde0b6b3a7640000" }))).collect();
        let r = rpc.call("eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": { "time": format!("{ts:#x}") }, "stateOverrides": ov, "calls": calls }], "validation": false }, "latest"]));
        let (tr, to) = (keccak256("Transfer(address,address,uint256)").to_string(), B256::left_padding_from(me.as_slice()).to_string());
        match r {
            Ok(v) => {
                for (k, c) in v[0]["calls"].as_array().into_iter().flatten().enumerate() {
                    let paid = c["logs"].as_array().into_iter().flatten().filter(|l| l["topics"][0].as_str() == Some(tr.as_str()) && l["topics"][2].as_str() == Some(to.as_str())).count();
                    let who = if k == 0 { "deploy".into() } else if k == 1 { "owner".into() } else if k <= 1 + senders.len() { format!("sender{}", k - 1) } else { "stranger".into() };
                    println!("simulated {who}: status {} gas {} owner-transfers {paid} {}", c["status"].as_str().unwrap_or("?"), num(&c["gasUsed"]), c["error"]["data"].as_str().unwrap_or(""));
                }
            }
            Err(e) => println!("simulation failed: {e}"),
        }
    }
    let seq_rpc = if send {
        let Ok(url) = std::env::var("SEQUENCER_URL") else {
            return println!("Set SEQUENCER_URL to submit transactions");
        };
        Some(Rpc::new(&url))
    } else {
        None
    };
    for (raw, hash) in txs {
        if let Some(srpc) = &seq_rpc {
            println!("{hash}: {}", srpc.call("eth_sendRawTransaction", json!([hex::encode_prefixed(&raw)])).map_or_else(|e| e, |v| v.to_string()));
        } else {
            println!("{hash}: not sent ({} bytes; SEND=1 sends)", raw.len());
        }
    }
}

/// An RLP item at the head of `b`: (whether a list, its payload, the length of its whole encoding).
fn item(b: &[u8]) -> Option<(bool, &[u8], usize)> {
    let h = *b.first()?;
    let long = |n: usize| b.get(1..1 + n).map(|l| l.iter().fold(0usize, |a, &x| a << 8 | x as usize));
    let (list, off, len) = match h {
        0..=0x7f => (false, 0, 1),
        0x80..=0xb7 => (false, 1, (h - 0x80) as usize),
        0xb8..=0xbf => (false, 1 + (h - 0xb7) as usize, long((h - 0xb7) as usize)?),
        0xc0..=0xf7 => (true, 1, (h - 0xc0) as usize),
        _ => (true, 1 + (h - 0xf7) as usize, long((h - 0xf7) as usize)?),
    };
    Some((list, b.get(off..off.checked_add(len)?)?, off + len))
}

/// A feed transaction as a call: (sender, to, value, gas limit, data, the most it pays a gas, its tip: None where the
/// type has one gas price).
pub type FeedTx = (Address, Option<Address>, U256, u64, Vec<u8>, U256, Option<U256>);

/// A signed transaction of the legacy, access-list or fee-market type as a call.
pub fn signed(raw: &[u8]) -> Option<FeedTx> {
    let (ty, body) = if *raw.first()? < 0x80 { (raw[0], &raw[1..]) } else { (0, raw) };
    let (true, mut q, _) = item(body)? else { return None };
    let mut its = vec![];
    while !q.is_empty() {
        let (_, pl, n) = item(q)?;
        its.push((&q[..n], pl));
        q = &q[n..];
    }
    // (where the gas limit is, how many fields are signed)
    let (g, n) = match ty {
        0 => (2, 6),
        1 => (3, 8),
        2 => (4, 9),
        _ => return None,
    };
    if its.len() != n + 3 || its[g - 2..=g + 2].iter().any(|x| x.1.len() > 32) {
        return None;
    }
    let num = |x: &[u8]| x.iter().fold(0u64, |a, &b| a << 8 | b as u64);
    let mut pre: Vec<u8> = its[..n].iter().flat_map(|x| x.0.iter().copied()).collect();
    let v = num(its[n].1);
    let (hash, odd) = if ty != 0 {
        (keccak256([&[ty][..], &list(&pre)].concat()), v)
    } else if v >= 35 {
        crate::exec::rlp(&mut pre, &crate::exec::be((v - 35) / 2));
        pre.extend([0x80, 0x80]);
        (keccak256(list(&pre)), (v - 35) % 2)
    } else {
        (keccak256(list(&pre)), v.wrapping_sub(27))
    };
    let word = |x: &[u8]| (x.len() <= 32).then(|| B256::left_padding_from(x));
    let sig = k256::ecdsa::Signature::from_scalars(word(its[n + 1].1)?.0, word(its[n + 2].1)?.0).ok()?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(hash.as_slice(), &sig, k256::ecdsa::RecoveryId::from_byte(u8::try_from(odd).ok()?)?).ok()?;
    let from = Address::from_slice(&keccak256(&key.to_encoded_point(false).as_bytes()[1..])[12..]);
    let to = its[g + 1].1;
    let fee = |k: usize| U256::from_be_slice(its[k].1);
    Some((from, (to.len() == 20).then(|| Address::from_slice(to)), U256::from_be_slice(its[g + 2].1), num(its[g].1), its[g + 3].1.to_vec(), fee(g - 1), (ty == 2).then(|| fee(g - 2))))
}

/// The signed transactions of a feed message's L2 payload (kind 4: one; kind 3: a batch of payloads, each behind its
/// 8-byte length), as `signed` gives them. False where something in it is not one (another kind of payload, a
/// set-code transaction, one that does not decode): the block then holds more than these.
pub fn feed_txs(m: &[u8], depth: u8, out: &mut Vec<FeedTx>) -> bool {
    match m.first() {
        Some(4) => signed(&m[1..]).map(|t| out.push(t)).is_some(),
        Some(3) if depth < 16 => {
            let (mut q, mut whole) = (&m[1..], true);
            while let Some(x) = q.get(..8).map(|l| u64::from_be_bytes(l.try_into().unwrap()) as usize).and_then(|n| q.get(8..8usize.checked_add(n)?)) {
                whole &= feed_txs(x, depth + 1, out);
                q = &q[8 + x.len()..];
            }
            whole
        }
        _ => false,
    }
}

/// Standard base64 (the feed's payloads); None on a character outside the alphabet.
pub fn base64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        (acc, bits) = (acc << 6 | v as u32, bits + 6);
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod feed_tests {
    use super::*;

    #[test]
    fn proof_fifo_lane_requires_the_same_canonical_hash_and_no_newer_feed() {
        let p = ProofBlock { height: 16, hash: B256::repeat_byte(9), revision: 2 };
        let mut h = json!({"number":"0x10","hash":p.hash,"parentHash":B256::repeat_byte(1)});
        assert!(p.matches_latest(&h));
        assert!(p.permits(16,16 << 8 | 2,2));
        assert!(!p.permits(16,17 << 8,2));
        assert!(!p.permits(17,16 << 8,2));
        assert!(!p.permits(16,16 << 8,3));
        h["hash"] = json!(B256::repeat_byte(8));
        assert!(!p.matches_latest(&h));
        h["hash"] = json!(p.hash);
        h["number"] = json!("0x11");
        assert!(!p.matches_latest(&h));
        assert!(!p.matches_latest(&Value::Null));
    }

    /// A transaction we sign comes back from a feed payload with its sender and fields, alone and in a batch; a legacy
    /// one (EIP-155) too.
    #[test]
    fn gained_handles_sell_sweep_and_sale_pool_in_cycle() {
        let tr = keccak256("Transfer(address,address,uint256)").to_string();
        let exec = crate::exec::executor();
        let own = crate::exec::owner();
        let sale = crate::exec::SALE;
        let weth = crate::graph::WETH;
        let usdg = crate::exec::USDG;
        let dromos: Address = "0x7615926023bb149f36095645c2a81dc367d39750".parse().unwrap();
        let log = |tok: Address, from: Address, to: Address, v: u128| json!({
            "address": tok.to_string(),
            "topics": [tr, B256::left_padding_from(from.as_slice()).to_string(), B256::left_padding_from(to.as_slice()).to_string()],
            "data": format!("{v:#x}"),
        });
        // Case 1: WETH cycle using SALE as hop 0, then 2d SELL through SALE paying USDG to OWNER
        let logs_sell = json!([
            log(weth, exec, sale, 10_000),      // hop 0 pays SALE x=10_000 WETH (before SALE paid OWNER -> counted in out)
            log(weth, dromos, exec, 12_500),    // hop 1 pays EXEC y=12_500 WETH (counted in inn)
            log(usdg, sale, own, 5_000_000),    // 2d SELL: SALE pays USDG to OWNER -> marks SALE in `sold`
            log(weth, exec, sale, 2_500),       // 2d SELL cb: EXEC pays gain=2_500 WETH to SALE (ignored!)
        ]);
        assert_eq!(gained(&logs_sell, weth, exec), 2_500.0);

        // Case 2: USDG-native cycle with 0x23 SWEEP USDG direct to OWNER
        let logs_sweep = json!([
            log(usdg, dromos, exec, 20_500_000),
            log(usdg, exec, dromos, 20_000_000),
            log(usdg, exec, own, 500_000),
        ]);
        assert_eq!(gained(&logs_sweep, usdg, exec), 500_000.0);
    }

    /// A one-thread HTTP/1.1 server for the lane: each connection's request k (0-based over the whole run) is handled
    /// by `plan(k)`: Some(ms) answers after that long and keeps the connection, None reads the request and resets it.
    fn sequencer(plan: fn(usize) -> Option<u64>) -> String {
        use std::io::Read;
        let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut k = 0;
            for c in l.incoming() {
                let mut c = c.unwrap();
                loop {
                    let (mut buf, mut tmp) = (vec![], [0u8; 4096]);
                    let body = loop {
                        let Ok(n) = c.read(&mut tmp) else { break None };
                        if n == 0 { break None }
                        buf.extend_from_slice(&tmp[..n]);
                        let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                        let head = String::from_utf8_lossy(&buf[..e]).to_ascii_lowercase();
                        let len: usize = head.split("content-length:").nth(1).and_then(|x| x.lines().next()?.trim().parse().ok()).unwrap_or(0);
                        if buf.len() >= e + 4 + len { break Some(()) }
                    };
                    if body.is_none() { break }
                    let step = plan(k);
                    k += 1;
                    let Some(wait) = step else { break };
                    std::thread::sleep(Duration::from_millis(wait));
                    let r = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x{k:064x}\"}}");
                    if c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{r}", r.len()).as_bytes()).is_err() { break }
                }
            }
        });
        url
    }

    #[test]
    fn a_lane_waits_for_a_held_reply_and_resends_once_on_a_dead_socket() {
        let (stx, said) = mpsc::channel();
        // request 0 answered at once; request 1 dropped unanswered (the far side closed the socket); request 2 (the
        // lane's own second try, on a new socket) answered; request 3 held 1.5 s (the old lane gave up at 1 s)
        let l = lane(sequencer(|k| [Some(0), None, Some(0), Some(1500)][k.min(3)]), "/tmp".into(), false, None, stx);
        for (k, least) in [(1u8, 0u64), (2, 0), (3, 1_500_000)] {
            l.send((vec![k], B256::repeat_byte(k), None)).unwrap();
            let (hash, us, r) = said.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(hash, B256::repeat_byte(k));
            assert!(r.contains("\"result\""), "send {k}: {r}");
            assert!(us >= least && us < least + 1_000_000, "send {k}: {us} us");
        }
    }

    #[test]
    fn a_copy_lane_dials_its_one_address_marks_its_reply_and_frees_itself() {
        let (stx, said) = mpsc::channel();
        // the url names a host that does not resolve: the copy lane must reach the server by its pinned address alone
        let server = sequencer(|_| Some(0));
        let ip: std::net::SocketAddr = server.trim_start_matches("http://").parse().unwrap();
        let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let l = lane(format!("http://sequencer.invalid:{}", ip.port()), "/tmp".into(), true, Some((2, Some(ip), busy.clone())), stx);
        l.send((vec![7], B256::repeat_byte(7), None)).unwrap();
        let (hash, _, r) = said.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(hash, B256::repeat_byte(7));
        assert!(r.starts_with("COPY2 ") && r.contains("\"result\""), "{r}");
        assert!(!busy.load(Relaxed), "the lane is free again once answered");
    }

    #[test]
    fn warmup_gate_blocks_sends_until_elapsed() {
        let (stx, said) = mpsc::channel();
        let tmp = format!("/tmp/m3_warmup_test_{}", std::process::id());
        let _ = std::fs::create_dir_all(&tmp);
        let mk = |started_at: Option<Instant>, warmup: Duration| Sender {
            proof_block: None,
            wallets: vec![],
            exec: Some(crate::exec::executor()),
            live: true,
            url: SEQUENCER.into(),
            stx: stx.clone(),
            share: 0.0,
            lanes: vec![],
            copies: vec![],
            said: mpsc::channel().1,
            late: vec![],
            sims: None,
            truth: None,
            truth_log: std::fs::OpenOptions::new().create(true).append(true).open(format!("{tmp}/t.tsv")).unwrap(),
            gas_log: std::fs::OpenOptions::new().create(true).append(true).open(format!("{tmp}/g.tsv")).unwrap(),
            tried: HashMap::new(),
            pending: 0,
            log: std::fs::OpenOptions::new().create(true).append(true).open(format!("{tmp}/m.tsv")).unwrap(),
            dir: tmp.clone(),
            round: 0,
            closes: u64::MAX,
            read_at: 0,
            bench: HashMap::new(),
            hold: Default::default(),
            rungs: vec![],
            started_at,
            warmup,
            band_rev_streak: 0,
            levels: false,
            outbid: false,
        };
        let _ = said;
        assert_eq!(mk(None, Duration::ZERO).off(), Some("warmup"), "never at the head yet: nothing is sent");
        let fresh = mk(Some(Instant::now()), Duration::from_secs(60));
        assert_eq!(fresh.off(), Some("warmup"));
        let warmed = mk(Some(Instant::now() - Duration::from_secs(61)), Duration::from_secs(60));
        assert_ne!(warmed.off(), Some("warmup"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_flight_in_the_air_marks_the_pools_others_went_through_from_its_target_block_on() {
        let mut f = Flight { hash: B256::ZERO, block: 101, pools: vec![7, 8, 9], worst: 0.0, per: 1.0, paid: Address::ZERO, shadow: false, bg: false, rung: 0, answered: true, moved: vec![], hops: 3, net: 0.0 };
        let (a, b) = (vec![8, 30], vec![9]);
        // the block it was planned on is the state it priced: nothing in it is ahead of it
        f.passed(100, &[(0, 0, &a)]);
        assert!(f.moved.is_empty());
        f.passed(101, &[(3, 0, &a)]);
        f.passed(102, &[(0, 0, &a), (5, 0, &b)]);
        assert_eq!(f.moved, vec![8, 9], "each pool once; pool 7 nobody went through");
    }

    #[test]
    fn a_pool_carries_one_cycle_or_with_levels_one_cycle_a_hop_count() {
        let opp = |pools: &[u32]| {
            let mut o = Opp::default();
            o.path = pools.iter().map(|&p| (p, 0, 1)).collect();
            o
        };
        // pool 1 is in a 2-hop cycle (1, 2), a better 3-hop one (1, 3, 4) and a lesser 3-hop one (1, 5, 6)
        let (a, b, c3) = (opp(&[1, 2]), opp(&[1, 3, 4]), opp(&[1, 5, 6]));
        let c = [(5.0, &b), (2.0, &a), (1.0, &c3)];
        let none = HashSet::new();
        // as before: one cycle through pool 1, the best
        assert_eq!(best_set(&c, &none, 8, false), vec![0]);
        // levels: the best 3-hop one and the 2-hop one, never two of the same hop count
        assert_eq!(best_set(&c, &none, 8, true), vec![0, 1]);
        // a 2-hop flight through pool 1 in the air: without levels nothing goes through it, with them the best 3-hop one does
        let flying: HashSet<(u32, u8)> = [slot(false, 1, 2), slot(false, 2, 2)].into();
        assert_eq!(best_set(&c, &flying, 8, false), Vec::<usize>::new());
        let flying: HashSet<(u32, u8)> = [slot(true, 1, 2), slot(true, 2, 2)].into();
        assert_eq!(best_set(&c, &flying, 8, true), vec![0]);
        // one free sender: the best alone
        assert_eq!(best_set(&c, &none, 1, true), vec![0]);
    }

    #[test]
    fn a_pool_carries_another_flight_only_netting_more_than_those_in_the_air() {
        let opp = |pools: &[u32]| {
            let mut o = Opp::default();
            o.path = pools.iter().map(|&p| (p, 0, 1)).collect();
            o
        };
        let (a, b, d, e) = (opp(&[1, 2]), opp(&[1, 3, 4]), opp(&[9, 8]), opp(&[2, 7]));
        // a flight through pools 1 and 2 netting 3 is in the air
        let air: HashMap<u32, f64> = [(1, 3.0), (2, 3.0)].into();
        let mut c = vec![(5.0, &b), (3.0, &a), (2.0, &d), (2.5, &e)];
        outbid(&mut c, &air);
        // 5 through pool 1 beats it; 3 through it does not (equal); 9-8 touches none; 2.5 through pool 2 is under it
        assert_eq!(c.iter().map(|x| x.0).collect::<Vec<_>>(), vec![5.0, 2.0]);
        // and among those left one plan a pool, the most profitable set
        let f = opp(&[1, 9]);
        let mut c = vec![(6.0, &f), (5.0, &b), (2.0, &d)];
        outbid(&mut c, &air);
        assert_eq!(best_set(&c, &HashSet::new(), 8, false), vec![1, 2]);
    }

    #[test]
    fn a_lost_race_raises_the_pools_bid_then_freezes_it_and_wins_take_it_down() {
        let mut b = Bench::default();
        b.stop(0, 2, 100);
        assert_eq!((b.rung, b.stops, b.until), (1, 0, 100), "lost at the base share: the first rung, not frozen");
        b.stop(1, 2, 200);
        assert_eq!((b.rung, b.until), (2, 200));
        b.stop(2, 2, 300);
        assert_eq!((b.rung, b.stops, b.until), (2, 1, 540), "lost at the top: frozen a minute");
        b.stop(2, 2, 600);
        assert_eq!((b.stops, b.until), (2, 1560), "and four minutes at the next stop in a row");
        (b.win(), b.win());
        assert_eq!((b.rung, b.stops, b.wins), (2, 0, 2));
        b.win();
        assert_eq!((b.rung, b.wins), (1, 0), "three wins in a row: a rung down");
        // a race lost at a lower bid than the pool's says nothing of its rung; one lost above it takes it past that
        let mut c = Bench { rung: 2, ..Default::default() };
        c.stop(0, 2, 5);
        assert_eq!(c.rung, 2);
        let mut d = Bench::default();
        d.stop(1, 2, 5);
        assert_eq!(d.rung, 2);
        // without rungs a stop freezes at once and a win clears, as before them
        let mut e = Bench::default();
        e.stop(0, 0, 100);
        assert_eq!((e.rung, e.stops, e.until), (0, 1, 340));
        e.win();
        assert_eq!((e.rung, e.stops), (0, 0));
    }

    #[test]
    fn feed_payload_gives_senders() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let to = Address::repeat_byte(9);
        let (raw, _) = sign(&key, 5, 1, 2_000_000_000, 300_000, Some(to), U256::from(77u8), &[1, 2, 3]);
        let want = (address(&key), Some(to), U256::from(77u8), 300_000u64, vec![1u8, 2, 3], U256::from(2_000_000_000u64), Some(U256::from(1u8)));
        let mut out = vec![];
        assert!(feed_txs(&[&[4u8][..], &raw].concat(), 0, &mut out) && !feed_txs(&[0, 1], 0, &mut out));
        let one = [&[4u8][..], &raw].concat();
        feed_txs(&[&[3u8][..], &(one.len() as u64).to_be_bytes(), &one, &(one.len() as u64).to_be_bytes(), &one].concat(), 0, &mut out);
        assert_eq!(out, vec![want.clone(), want.clone(), want]);
        // legacy: nonce, gas price, gas, to, value, data, then v = 35 + 2 x chain + parity
        let rlp = crate::exec::rlp;
        let mut p = vec![];
        for x in [5u64, 100, 21_000] {
            rlp(&mut p, &crate::exec::be(x));
        }
        rlp(&mut p, to.as_slice());
        rlp(&mut p, &[1]);
        rlp(&mut p, &[]);
        let mut pre = p.clone();
        rlp(&mut pre, &crate::exec::be(42161));
        pre.extend([0x80, 0x80]);
        let (sig, id) = key.sign_prehash_recoverable(keccak256(list(&pre)).as_slice()).unwrap();
        rlp(&mut p, &crate::exec::be(35 + 2 * 42161 + id.is_y_odd() as u64));
        rlp(&mut p, sig.r().to_bytes().as_slice());
        rlp(&mut p, sig.s().to_bytes().as_slice());
        let mut out = vec![];
        feed_txs(&[&[4u8][..], &list(&p)].concat(), 0, &mut out);
        assert_eq!(out, vec![(address(&key), Some(to), U256::from(1u8), 21_000, vec![], U256::from(100u8), None)]);
        assert_eq!(base64("AQID/w==").unwrap(), vec![1, 2, 3, 255]);
    }

    /// Live feed payloads (FEED_SAMPLES: lines of block, base64 payload, the node's from:to:gas:type per transaction):
    /// every transaction comes back with the node's sender, target and gas limit.
    #[test]
    #[ignore]
    fn feed_payloads_match_the_node() {
        let (mut blocks, mut txs) = (0, 0);
        for l in std::fs::read_to_string(std::env::var("FEED_SAMPLES").unwrap()).unwrap().lines() {
            let f: Vec<&str> = l.split('\t').collect();
            let mut out = vec![];
            // (something else than signed transactions of the three types in it: not foretold)
            if !feed_txs(&base64(f[1]).unwrap(), 0, &mut out) {
                continue;
            }
            let got: Vec<String> = out.iter().map(|t| format!("{:?}:{}:{}", t.0, t.1.map_or("null".into(), |a| format!("{a:?}")), t.3).to_lowercase()).collect();
            let want: Vec<String> = f[2].split(',').filter(|x| !x.is_empty()).map(|x| x.rsplitn(2, ':').nth(1).unwrap().to_lowercase()).collect();
            assert_eq!(got, want, "block {}: types {:?}", f[0], f[2].split(',').map(|x| x.rsplit(':').next().unwrap()).collect::<Vec<_>>());
            (blocks, txs) = (blocks + 1, txs + got.len());
        }
        println!("{blocks} feed payloads, {txs} transactions: senders, targets and gas limits as the node's");
        assert!(txs > 20);
    }
}
