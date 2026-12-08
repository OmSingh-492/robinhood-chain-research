//! Competition tracker, off the hot path (own thread, core 1, low priority). For every transaction of a block that touched
//! a pool of the graph or swapped with an address outside it: the net token flows of its sender and target (Transfer and
//! WETH logs), their exact ETH change (the node's state-diff trace), its value in ETH at M2's prices, fee and tip; its class
//! (CYCLE: a gain without a loss; ONEWAY: one token for another, a private contract's likely CEX-DEX trade; USER: a
//! contract many senders call, a router); whether a pool it used moved earlier in the same block (the opportunity created
//! there) and whether one has no curve bound (marked) or the trade met an address outside the graph. comp.tsv per trade of
//! a private contract, comp.log per minute: the go/no-go shares.

use alloy_primitives::{Address, B256, U256};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

/// A block's receipts and, per transaction index, the graph's pools it touched.
pub struct Block {
    pub n: u64,
    pub fee: u64,
    pub rec: Arc<Vec<Value>>,
    pub touch: Vec<(u64, Vec<u32>)>,
}

/// M2's view, refreshed each minute: wei of ETH per raw unit of each token; per pool b'B' (curve bound), b'M' (no curve
/// bound), b'S' (simulated); every address of the graph (pools and hubs).
#[derive(Default)]
pub struct Snap {
    pub price: HashMap<Address, f64>,
    pub status: HashMap<u32, u8>,
    pub known: HashSet<Address>,
    /// per pool id: address, hub, id, family, model, whether it is exotic (refreshed every 30 minutes; the activity
    /// dump's names)
    pub table: Option<Arc<Vec<(Address, Address, B256, String, u8, bool)>>>,
    /// per pool: its largest edge capacity in ETH at M2's prices (infinite: no cap)
    pub capv: HashMap<u32, f64>,
}

pub static FEED: OnceLock<mpsc::SyncSender<Block>> = OnceLock::new();
pub static SNAP: Mutex<Option<Arc<Snap>>> = Mutex::new(None);
pub static DROPS: AtomicU64 = AtomicU64::new(0);

const WETH: Address = crate::graph::WETH;
/// a contract called by more senders than this is public (a router): its trades are users' (the counts persist across
/// restarts: state/comp_senders.tsv)
const PUBLIC: usize = 3;
/// public routers and aggregators on Arbitrum, ERC-4337 entry points, and router entry selectors (audit 2026-11-06)
const ROUTERS: [Address; 16] = [
    alloy_primitives::address!("0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"),
    alloy_primitives::address!("0xE592427A0AEce92De3Edee1F18E0157C05861564"),
    alloy_primitives::address!("0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24"),
    alloy_primitives::address!("0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506"),
    alloy_primitives::address!("0xA51afAFe0263b40EdaEf0Df8781eA9aa03E381a3"),
    alloy_primitives::address!("0x5E325eDA8064b456f4781070C0738d849c824258"),
    alloy_primitives::address!("0x1111111254EEB25477B68fb85Ed929f73A960582"),
    alloy_primitives::address!("0x111111125421cA6dc452d289314280a0f8842A65"),
    alloy_primitives::address!("0xDef1C0ded9bec7F1a1670819833240f027b25EfF"),
    alloy_primitives::address!("0xa669e7A0d4b3e4Fa48af2dE86BD4CD7126Be4e13"),
    alloy_primitives::address!("0xc873fEcbd354f5A56E00E710B90EF4201db2448d"),
    alloy_primitives::address!("0x6131B5fae19EA4f9D964eAc0408E4408b66337b5"),
    alloy_primitives::address!("0xDEF171Fe48CF0115B1d80b88dc8eAB59176FEe57"),
    alloy_primitives::address!("0x6A000F20005980200259B80c5102003040001068"),
    alloy_primitives::address!("0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"),
    alloy_primitives::address!("0x0000000071727De22E5E9d8BAf0edAc6f37da032"),
];
const ROUTER_SEL: [[u8; 4]; 28] = [
    [0x35, 0x93, 0x56, 0x4c], [0x24, 0x85, 0x6b, 0xc3], [0x04, 0xe4, 0x5a, 0xaf], [0x41, 0x4b, 0xf3, 0x89], [0xc0, 0x4b, 0x8d, 0x59],
    [0xb8, 0x58, 0x18, 0x3f], [0xdb, 0x3e, 0x21, 0x98], [0xf2, 0x8c, 0x04, 0x98], [0x5a, 0xe4, 0x01, 0xdc], [0xac, 0x96, 0x50, 0xd8],
    [0x1f, 0x04, 0x64, 0xd1], [0x38, 0xed, 0x17, 0x39], [0x88, 0x03, 0xdb, 0xee], [0x7f, 0xf3, 0x6a, 0xb5], [0x18, 0xcb, 0xaf, 0xe5],
    [0x4a, 0x25, 0xd9, 0x4a], [0xfb, 0x3b, 0xdb, 0x41], [0x5c, 0x11, 0xd7, 0x95], [0xb6, 0xf9, 0xde, 0x95], [0x79, 0x1a, 0xc9, 0x47],
    [0x12, 0xaa, 0x3c, 0xaf], [0x05, 0x02, 0xb1, 0xc5], [0xe4, 0x49, 0x02, 0x2e], [0x07, 0xed, 0x23, 0x79], [0x83, 0xbd, 0x37, 0xf9],
    [0x3b, 0x63, 0x5c, 0xe4], [0xe2, 0x1f, 0xd0, 0xe9], [0x41, 0x55, 0x65, 0xb0],
];
/// swap events of the families on Arbitrum (a cycle swaps at least twice)
const SWAPS: [&str; 12] = [
    "Swap(address,uint256,uint256,uint256,uint256,address)",
    "Swap(address,address,int256,int256,uint160,uint128,int24)",
    "Swap(address,address,int256,int256,uint160,uint128,int24,uint128,uint128)",
    "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)",
    "Swap(bytes32,address,address,uint256,uint256)",
    "Swap(address,address,address,uint256,uint256,uint256,uint256)",
    "TokenExchange(address,int128,uint256,int128,uint256)",
    "TokenExchangeUnderlying(address,int128,uint256,int128,uint256)",
    "TokenExchange(address,uint256,uint256,uint256,uint256,uint256,uint256)",
    "TokenExchange(address,uint256,uint256,uint256,uint256)",
    "Swap(address,address,uint24,bytes32,bytes32,uint24,bytes32,bytes32)",
    "Swap(address,address,uint256,uint256,uint256,uint256)",
];

struct Trade {
    idx: u64,
    hash: String,
    class: &'static str,
    from: Address,
    to: Address,
    senders: usize,
    tip: u64,
    gas: u64,
    fee: f64,
    gross: f64,
    status: String,
    foreign: usize,
    earlier: Option<u64>,
    marked: bool,
    /// its pools that are exotic (M2's market, m2.conf exotic=1): the last column of comp.tsv
    exotic: usize,
    unpriced: bool,
    legs: (u32, u32, u32),
    liq: bool,
    pools: Vec<u32>,
    user: bool,
    swaps: u32,
    liquidation: bool,
    notional: f64,
}

#[derive(Default)]
struct Agg {
    blocks: u64,
    n: HashMap<&'static str, (u64, f64)>,
    // per class: (count, net) of same-block trades through a marked pool or an outside address, and of all with net > 0
    kill: HashMap<&'static str, [(u64, f64); 2]>,
}

fn word(v: &Value) -> Option<B256> {
    v.as_str()?.parse().ok()
}

fn addr(v: &Value) -> Option<Address> {
    v.as_str()?.parse().ok()
}

fn hexu(v: &Value) -> u64 {
    v.as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).unwrap_or(0)
}

fn fl(v: U256) -> f64 {
    crate::search::fl(v)
}

fn num(v: &Value) -> f64 {
    v.as_str().and_then(|x| U256::from_str_radix(x.trim_start_matches("0x"), 16).ok()).map_or(0.0, fl)
}

pub fn run(dir: String) {
    let (tx, rx) = mpsc::sync_channel::<Block>(64);
    if FEED.set(tx).is_err() {
        return;
    }
    let rpc = crate::graph::Rpc::new(&crate::node());
    let open = |n: &str| std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/{n}")).unwrap();
    let (mut tsv, mut log) = (open("comp.tsv"), open("comp.log"));
    // each profitable cycle of a private contract with the pools it used (rivals.tsv: block, index, hash, net ETH, its
    // exotic pools, swaps, outside addresses, gas, each pool's id or address, and where its gas went: every call
    // frame's own gas, traced while the node still has the state): what M2 and M3 are checked against, cycle by cycle
    let mut rivals = open("rivals.tsv");
    // private contracts seen running a cycle: their transactions that move nothing are attempts that gave up (QUIET rows:
    // status, callee, gas price, gas, trace), three a block at most
    let mut bots: HashSet<Address> = HashSet::new();
    let sfile = crate::work_dir().join("state/comp_senders.tsv");
    let mut senders: HashMap<Address, HashSet<Address>> = std::fs::read_to_string(&sfile).unwrap_or_default().lines().filter_map(|l| {
        let (a, f) = l.split_once('\t')?;
        Some((a.parse().ok()?, f.split(',').filter_map(|x| x.parse().ok()).collect()))
    }).collect();
    let (mut agg, mut minute) = (Agg::default(), now_min());
    // transactions per pool (every class), dumped with each pool's name and bound status every 30 minutes: activity.tsv
    let mut act: HashMap<u32, [u64; 2]> = HashMap::new();
    while let Ok(b) = rx.recv() {
        let Some(snap) = SNAP.lock().unwrap().clone() else { continue };
        agg.blocks += 1;
        for t in trades(&b, &snap, &mut senders, &rpc) {
            let net = t.gross - t.fee;
            for &p in &t.pools {
                let a = act.entry(p).or_default();
                a[0] += 1;
                a[1] += (t.class == "CYCLE" || t.class == "ONEWAY") as u64;
            }
            let e = agg.n.entry(t.class).or_default();
            // a one-way trade's net at our prices is noise (~0.1% of its size): its size is summed instead
            (e.0, e.1) = (e.0 + 1, e.1 + if t.class == "ONEWAY" { t.notional } else { net });
            let k = agg.kill.entry(t.class).or_default();
            let v = if t.class == "ONEWAY" { t.notional } else { net };
            if (t.class == "CYCLE" && net > 0.0) || t.class == "ONEWAY" {
                k[1] = (k[1].0 + 1, k[1].1 + v);
                if t.earlier.is_some() && (t.marked || t.foreign > 0) {
                    k[0] = (k[0].0 + 1, k[0].1 + v);
                }
            }
            if t.class == "CYCLE" {
                bots.insert(t.to);
            }
            if t.class == "CYCLE" && net > 0.0 && let Some(tb) = &snap.table {
                let keys: Vec<String> = t.pools.iter().filter_map(|&p| tb.get(p as usize)).map(|x| if x.2.is_zero() { x.0.to_string() } else { x.2.to_string() }).collect();
                let mut parts = vec![];
                if let Ok(v) = rpc.call("debug_traceTransaction", json!([t.hash, { "tracer": "callTracer" }])) {
                    crate::send::frames(&v, &mut parts);
                }
                let _ = writeln!(rivals, "{}\t{}\t{}\t{:.9}\t{}\t{}\t{}\t{}\t{}\t{}", b.n, t.idx, t.hash, net / 1e18, t.exotic, t.swaps, t.foreign, t.gas, keys.join(","), parts.join(" "));
            }
            if t.class != "USER" {
                let _ = writeln!(tsv, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.3}\t{}\t{:.9}\t{:.9}\t{:.9}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.6}\t{}", b.n, t.idx, t.hash, t.class, t.from, t.to, t.senders, t.status, t.tip as f64 / 1e9, t.gas, t.fee / 1e18, t.gross / 1e18, net / 1e18, t.foreign, t.earlier.map_or("-".into(), |i| i.to_string()), t.marked as u8, t.unpriced as u8, t.pools.len(), t.swaps, t.notional / 1e18, t.exotic);
            }
        }
        for r in b.rec.iter().filter(|r| addr(&r["to"]).is_some_and(|a| bots.contains(&a)) && r["logs"].as_array().is_none_or(|l| l.is_empty())).take(3) {
            let mut parts = vec![];
            if let Ok(v) = rpc.call("debug_traceTransaction", json!([r["transactionHash"], { "tracer": "callTracer" }])) {
                crate::send::frames(&v, &mut parts);
            }
            let _ = writeln!(rivals, "{}\t{}\t{}\tQUIET\t{}\t{}\t{}\t{}\t\t{}", b.n, hexu(&r["transactionIndex"]), r["transactionHash"].as_str().unwrap_or(""), r["status"].as_str().unwrap_or(""), r["to"].as_str().unwrap_or(""), hexu(&r["effectiveGasPrice"]), hexu(&r["gasUsed"]), parts.join(" "));
        }
        if now_min() != minute {
            minute = now_min();
            if minute % 30 == 0 {
                let _ = std::fs::write(&sfile, senders.iter().map(|(a, f)| format!("{a}\t{}\n", f.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))).collect::<String>());
            }
            if minute % 30 == 0
                && let Some(tb) = &snap.table
                && let Ok(mut f) = std::fs::File::create(format!("{dir}/activity.tsv"))
            {
                let mut v: Vec<(u32, [u64; 2])> = snap.status.keys().map(|&p| (p, act.get(&p).copied().unwrap_or_default())).collect();
                v.sort_by(|a, b| b.1[0].cmp(&a.1[0]).then(a.0.cmp(&b.0)));
                for (p, c) in v {
                    let Some(x) = tb.get(p as usize) else { continue };
                    let _ = writeln!(f, "{p}\t{}\t{}\t{}\t{}\t{}\t{:.6}\t{}\t{}", c[0], c[1], x.3, x.4 as char, snap.status.get(&p).map_or('-', |&c| c as char), snap.capv.get(&p).map_or(-1.0, |v| v / 1e18), x.0, x.2);
                }
            }
            let cls = |c: &str| agg.n.get(c).map_or("0 0.000000".into(), |x| format!("{} {:.6}", x.0, x.1 / 1e18));
            let kill = |c: &str| agg.kill.get(c).map_or("0/0 0.000000/0.000000".into(), |k| format!("{}/{} {:.6}/{:.6}", k[0].0, k[1].0, k[0].1 / 1e18, k[1].1 / 1e18));
            let _ = writeln!(log, "{} blocks {} dropped {} CYCLE {} (count, net ETH) ONEWAY {} (count, traded ETH) LIQUIDATION {} LIQ {} OTHER {} FAILED {} USER {} | same-block via marked or outside / all: CYCLE profitable {} ONEWAY traded {}", crate::ms(), agg.blocks, DROPS.swap(0, Relaxed), cls("CYCLE"), cls("ONEWAY"), cls("LIQUIDATION"), cls("LIQ"), cls("OTHER"), cls("FAILED"), cls("USER"), kill("CYCLE"), kill("ONEWAY"));
            agg = Agg::default();
        }
    }
}

fn now_min() -> u64 {
    crate::ms() / 60_000
}

fn trades(b: &Block, s: &Snap, senders: &mut HashMap<Address, HashSet<Address>>, rpc: &crate::graph::Rpc) -> Vec<Trade> {
    let (transfer, deposit, withdrawal) = (alloy_primitives::keccak256("Transfer(address,address,uint256)"), alloy_primitives::keccak256("Deposit(address,uint256)"), alloy_primitives::keccak256("Withdrawal(address,uint256)"));
    let (swaps_t, liqcall): (Vec<B256>, B256) = (SWAPS.iter().map(|x| alloy_primitives::keccak256(x)).collect(), alloy_primitives::keccak256("LiquidationCall(address,address,address,uint256,uint256,address,bool)"));
    // each transaction's entry selector (a router call is a user's swap)
    let sel: HashMap<String, [u8; 4]> = rpc.call("eth_getBlockByNumber", json!([format!("{:#x}", b.n), true])).ok().and_then(|v| v["transactions"].as_array().cloned()).unwrap_or_default().iter().filter_map(|t| {
        let i = t["input"].as_str()?.trim_start_matches("0x");
        let d = alloy_primitives::hex::decode(i.get(..8)?).ok()?;
        Some((t["hash"].as_str()?.to_lowercase(), [d[0], d[1], d[2], d[3]]))
    }).collect();
    let touch: HashMap<u64, &Vec<u32>> = b.touch.iter().map(|(i, p)| (*i, p)).collect();
    // the earliest transaction of the block that moved each pool
    let mut first: HashMap<u32, u64> = HashMap::new();
    for (i, ps) in &b.touch {
        for &p in ps {
            let f = first.entry(p).or_insert(*i);
            *f = (*f).min(*i);
        }
    }
    let mut out: Vec<(Trade, HashMap<Address, f64>)> = vec![];
    for r in b.rec.iter() {
        let (idx, Some(from), Some(to)) = (hexu(&r["transactionIndex"]), addr(&r["from"]), addr(&r["to"])) else { continue };
        let actor = [from, to];
        let (mut flows, mut counter, mut emit) = (HashMap::<Address, f64>::new(), HashSet::<Address>::new(), HashSet::<Address>::new());
        // swap legs: tokens the actor sends to a pool or hub of the graph, receives from one, and pool-to-pool hops; a
        // mint or burn touching the actor marks a liquidity operation
        let (mut legs, mut liq, mut ends) = ((0u32, 0u32, 0u32), false, HashSet::<Address>::new());
        // swap events, an Aave-style liquidation, and the actor's payouts to addresses that never paid it (a profit sweep)
        let (mut swaps, mut liquidation, mut outs, mut payers) = (0u32, false, Vec::<(Address, Address, f64)>::new(), HashSet::<Address>::new());
        for l in r["logs"].as_array().into_iter().flatten() {
            let t: Vec<B256> = l["topics"].as_array().into_iter().flatten().filter_map(word).collect();
            let (Some(a), Some(t0)) = (addr(&l["address"]), t.first()) else { continue };
            let v = l["data"].as_str().unwrap_or("").trim_start_matches("0x").get(..64).and_then(|h| U256::from_str_radix(h, 16).ok()).map_or(0.0, fl);
            let who = |k: usize| Address::from_word(t[k]);
            swaps += swaps_t.contains(t0) as u32;
            liquidation |= *t0 == liqcall;
            if *t0 == transfer && t.len() == 3 {
                emit.insert(a);
                let (x, y) = (who(1), who(2));
                let (kx, ky) = (s.known.contains(&x), s.known.contains(&y));
                if kx {
                    ends.insert(x);
                }
                if ky {
                    ends.insert(y);
                }
                liq |= a != WETH && ((x.is_zero() && actor.contains(&y)) || (y.is_zero() && actor.contains(&x)));
                if actor.contains(&x) && ky {
                    legs.0 += 1;
                } else if kx && actor.contains(&y) {
                    legs.1 += 1;
                } else if kx && ky {
                    legs.2 += 1;
                }
                match (actor.contains(&x), actor.contains(&y)) {
                    (true, false) => {
                        *flows.entry(a).or_default() -= v;
                        counter.insert(y);
                        outs.push((a, y, v));
                    }
                    (false, true) => {
                        *flows.entry(a).or_default() += v;
                        counter.insert(x);
                        payers.insert(x);
                    }
                    _ => {}
                }
            } else if a == WETH && t.len() == 2 && actor.contains(&who(1)) && (*t0 == deposit || *t0 == withdrawal) {
                *flows.entry(WETH).or_default() += if *t0 == deposit { v } else { -v };
            }
        }
        for &(tok, y, v) in &outs {
            if !s.known.contains(&y) && !y.is_zero() && !emit.contains(&y) && !payers.contains(&y) {
                *flows.entry(tok).or_default() += v;
                counter.remove(&y);
            }
        }
        // the graph's pools this transaction used: those M1 saw it write whose own address or hub moved tokens in it
        let pools: Vec<u32> = touch.get(&idx).map(|v| v.iter().copied().filter(|p| s.table.as_ref().and_then(|t| t.get(*p as usize)).is_none_or(|x| ends.contains(&x.0) || ends.contains(&x.1))).collect()).unwrap_or_default();
        let foreign = counter.iter().filter(|c| !s.known.contains(*c) && !emit.contains(*c) && !c.is_zero()).count();
        if pools.is_empty() && foreign == 0 {
            continue;
        }
        let e = senders.entry(to).or_default();
        if e.len() <= PUBLIC {
            e.insert(from);
        }
        let hash = r["transactionHash"].as_str().unwrap_or("").to_lowercase();
        let user = e.len() > PUBLIC || from == to || ROUTERS.contains(&to) || sel.get(&hash).is_some_and(|x| ROUTER_SEL.contains(x));
        let earlier = pools.iter().filter_map(|p| first.get(p)).copied().filter(|&i| i < idx).min();
        let marked = pools.iter().any(|p| s.status.get(p).is_none_or(|&c| c != b'B'));
        let exotic = pools.iter().filter(|p| s.table.as_ref().and_then(|t| t.get(**p as usize)).is_some_and(|x| x.5)).count();
        let (gas, price) = (hexu(&r["gasUsed"]), hexu(&r["effectiveGasPrice"]));
        let t = Trade { idx, hash, class: "", from, to, senders: e.len(), tip: price.saturating_sub(b.fee), gas, fee: gas as f64 * price as f64, gross: 0.0, status: r["status"].as_str().unwrap_or("").into(), foreign, earlier, marked, exotic, unpriced: false, legs, liq, pools: pools.clone(), user, swaps, liquidation, notional: 0.0 };
        out.push((t, flows));
    }
    // exact ETH changes of private contracts' successful trades (one batch per block)
    let traced: Vec<usize> = (0..out.len()).filter(|&k| !out[k].0.user && out[k].0.status == "0x1").collect();
    let calls: Vec<(&str, Value)> = traced.iter().map(|&k| ("debug_traceTransaction", json!([out[k].0.hash, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": true}}]))).collect();
    let res = if calls.is_empty() { vec![] } else { rpc.batch(calls).unwrap_or_default() };
    let mut eth: HashMap<usize, Option<f64>> = HashMap::new();
    for (&k, v) in traced.iter().zip(res.iter().map(Some).chain(std::iter::repeat(None))) {
        let t = &out[k].0;
        let d = v.filter(|v| v.is_object()).map(|v| {
            [t.from, t.to].iter().map(|a| {
                let key = format!("{a:#x}");
                let (pre, post) = (&v["pre"][&key]["balance"], &v["post"][&key]["balance"]);
                if post.is_null() { 0.0 } else { num(post) - num(pre) }
            }).sum::<f64>()
        });
        eth.insert(k, d);
    }
    out.into_iter().enumerate().map(|(k, (mut t, flows))| {
        let mut vals: Vec<f64> = vec![];
        for (tok, f) in &flows {
            match if *tok == WETH { Some(1.0) } else { s.price.get(tok).copied().filter(|p| *p > 0.0) } {
                Some(p) => vals.push(f * p),
                None => t.unpriced |= f.abs() > 0.0,
            }
        }
        // the sender's balance change includes the fee it paid: added back, the ETH the trade itself moved
        match eth.get(&k) {
            Some(Some(d)) => vals.push(d + t.fee),
            Some(None) => t.unpriced = true,
            None => {}
        }
        t.gross = vals.iter().sum();
        t.notional = vals.iter().filter(|v| **v > 0.0).sum();
        let tol = 1e-6 * vals.iter().fold(0f64, |a, v| a.max(v.abs())) + 1e9;
        let (neg, pos) = (vals.iter().filter(|v| **v < -tol).count(), vals.iter().filter(|v| **v > tol).count());
        // a cycle sends to a pool, gets back from one, crosses at least two pools and loses nothing; one-way trades one
        // token for another through pools
        let (out_, in_, hop) = t.legs;
        let swapped = out_ > 0 && in_ > 0;
        let _ = hop;
        t.class = if t.status != "0x1" {
            "FAILED"
        } else if t.user {
            "USER"
        } else if t.liquidation {
            "LIQUIDATION"
        } else if t.liq {
            "LIQ"
        } else if swapped && neg == 0 && pos > 0 && (t.pools.len() >= 2 || t.swaps >= 2) {
            "CYCLE"
        } else if swapped && neg > 0 && pos > 0 {
            "ONEWAY"
        } else {
            "OTHER"
        };
        t
    }).collect()
}
