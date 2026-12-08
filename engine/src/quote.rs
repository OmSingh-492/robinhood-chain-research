use crate::graph::*;
use alloy_primitives::{Address, B256, U256, address, hex, keccak256};
use revm::bytecode::Bytecode;
use revm::context::TxEnv;
use revm::context_interface::result::ExecutionResult;
use revm::database_interface::{DatabaseRef, WrapDatabaseRef};
use revm::primitives::{KECCAK_EMPTY, TxKind, hardfork::SpecId};
use revm::state::AccountInfo;
use revm::{Context, ExecuteEvm, MainBuilder, MainContext};
use serde_json::json;
use std::cell::RefCell;
use std::collections::HashMap;
#[derive(Debug)]
pub struct Miss;

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("state not mirrored yet")
    }
}

impl std::error::Error for Miss {}
impl revm::database_interface::DBErrorMarker for Miss {}
use std::sync::OnceLock;

pub const QADDR: Address = address!("00000000000000000000000000000000000c0ffe");
const QUOTER: &str = "0x608060405236600a57005b600436038060045f37805ffdfea26469706673582212204ed4b5f80f706c2d3d3af68cd91843e3c34eac2c85ee944860e8170b6ff92c1764736f6c634300081c0033";

pub type Code = (B256, Bytecode);

/// Placed at a token payer's address (helper 4): transfers `amount` of `token` to `to` as the payer and returns what `to`
/// received (its balance after less before); reverts where the token refuses. Source: a 30-line Yul object (calldata
/// token, to, amount), compiled with solc 0.8.38 --strict-assembly --optimize.
const TOKSIM: &str = "0x5f35602035906370a0823160e01b5f528160045260205f602481845afa15607b575f519163a9059cbb60e01b5f528060045260403560245260205f60448180865af115607f575f511560203d1416607b5760245f60209381936370a0823160e01b83526004525afa15607b575f51818110607b57035f5260205ff35b5f80fd5b3d5f803e3d5ffd";

pub fn helper(i: usize) -> String {
    if i == 3 { crate::exec::runtime() } else { [PROBE, EKUBO, QUOTER, "", TOKSIM][i].to_string() }
}

fn helpers() -> &'static [Code; 5] {
    static H: OnceLock<[Code; 5]> = OnceLock::new();
    H.get_or_init(|| [0, 1, 2, 3, 4].map(|i| raw(hex::decode(helper(i)).unwrap())))
}

/// What `to` receives when `from` transfers `x` of token `t` (the token's own transfer on this mirror: a tax, a cap or
/// a refusal as the token applies them; native ETH arrives whole). Our executor is funded by override: x itself where
/// the balance is a word (`bal_slot`), else a large balance (`fund_slot`). None where the transfer writes the pool's
/// own storage (a token swapping its tax back through the pool inside the transfer: the pool's state moves under the
/// swap, so no share of this state's math is exact).
pub fn received(m: &Mirror, t: Address, from: Address, to: Address, x: U256) -> Option<U256> {
    // (ether and WETH9 move exactly what is sent)
    if t.is_zero() || t == WETH {
        return Some(x);
    }
    let own = if from == crate::exec::executor() { Some(bal_slot(m, t, from).map(|k| (k, B256::from(x))).or_else(|| fund_slot(m, t, from))?) } else { None };
    if let Some((k, v)) = own {
        m.sov.borrow_mut().insert(k, v);
    }
    let d = [B256::from(U256::from_be_slice(t.as_slice())).0, B256::from(U256::from_be_slice(to.as_slice())).0, B256::from(x).0].concat();
    let ((ok, r, _), w) = written(|| exec_v(m, DEAD, from, &d, U256::ZERO, &[(from, 4)]));
    if let Some((k, _)) = own {
        m.sov.borrow_mut().remove(&k);
    }
    let pool = if from == crate::exec::executor() { to } else { from };
    (ok && r.len() == 32 && !w.iter().any(|w| w.0 == pool)).then(|| U256::from_be_slice(&r))
}

pub fn raw(b: Vec<u8>) -> Code {
    if b.is_empty() { (KECCAK_EMPTY, Bytecode::default()) } else { (keccak256(&b), Bytecode::new_raw(b.into())) }
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Hdr {
    pub n: u64,
    pub ts: u64,
    pub l1: u64,
    pub fee: u64,
}

#[derive(Default)]
enum SpanCache {
    #[default]
    Empty,
    Hit(Address, B256, i64, i64, Option<std::sync::Arc<Vec<u64>>>),
    Miss(Address, B256, i64, i64),
}

type Bal3Snapshot = (std::sync::Arc<crate::ports::Port>, Option<std::sync::Arc<balancer_v3::Snapshot>>);
pub struct Mirror<'a> {
    g: &'a Graph,
    pub rpc: &'a Rpc,
    pub h: Hdr,
    code: &'a HashMap<Address, Code>,
    pub new_code: RefCell<HashMap<Address, Code>>,
    pub got: RefCell<FxMap<(Address, B256), B256>>,
    ov: RefCell<Vec<(Address, usize)>>,
    pub sov: RefCell<FxMap<(Address, B256), B256>>,
    /// where the last quote's value came from: 0 model, 1 real swap on our own funds, 2 real swap on a PoolManager
    /// borrow, 3 the family's quote call (a view or simulation), 4 unknown (state or node unavailable), 5 the real
    /// swap needs more gas than a transaction may use
    pub src: std::cell::Cell<u8>,
    /// Single immutable evaluation mirror; timestamp is the callback's only ambient input.
    empty_b73a: std::cell::Cell<Option<(u64,bool)>>,
    /// the last call ran out of gas (GAS)
    pub oog: std::cell::Cell<bool>,
    /// answers of plain calls on this mirror (`exec`; a sender other than nobody is in the key): on where it makes bounds or evaluates candidates
    #[allow(clippy::type_complexity)]
    pub memo: RefCell<Option<HashMap<(Option<Address>, Address, Vec<u8>), ((bool, Vec<u8>, u64), Vec<(Address, B256, B256)>, u8, bool)>>>,
    /// Enabled only for one evaluation worker on one immutable graph and predicted context.
    pub solver: Option<RefCell<SolverSamples>>,
    /// Slot-only Balancer snapshots local to this worker and execution context.
    /// Keep the registered port alive so even replacement at the same address gets a distinct key.
    #[allow(clippy::type_complexity)]
    bal3: RefCell<FxMap<(Address, usize), (Bal3Snapshot, Vec<(Address, B256, B256)>, u8)>>,
    pub raw_reveals: Option<RefCell<RawReveals>>,
    // Only exists on an opted-in evaluator; drops with this Mirror (including between waves).
    pub rejected_hops: Option<RefCell<RejectedHops>>,
    pub measured_revert: std::cell::Cell<bool>,
    pub log: RefCell<Option<Vec<(Address, B256, B256)>>>,
    pub node: bool,
    pub left: std::cell::Cell<u32>,
    pub defer: bool,
    /// in defer mode: what the mirror lacks is read from the node all the same, `left` words at most and none after a
    /// read that failed (the search's mirrors: `search::READS` a batch of work, more for a plan: `Fetching`)
    pub fetch: std::cell::Cell<bool>,
    pub miss: std::cell::Cell<bool>,
    /// every read that failed (not mirrored in defer mode, the quota spent, the node erring), counted in every mode: a
    /// result computed after one is unknown, never a value (`Search::bound` compares counts)
    pub fails: std::cell::Cell<u32>,
    pub missed: RefCell<Vec<(Address, B256)>>,
    /// of those, the mapping entries keyed by the execution block's number (contract, the rest of the key's preimage): a
    /// new word every block, read for each block by M1 as it comes (`Graph::number`)
    pub numbered: RefCell<Vec<(Address, B256)>>,
    /// discovery pass of `quote`: unknown slots read as zero only to learn which they are (`found`), then fetched together
    discover: std::cell::Cell<bool>,
    found: RefCell<Vec<(Address, B256)>>,
    /// bitmap words known to be zero by a span read whole (`read_full`): answered here, never exported
    zeros: RefCell<FxSet<(Address, B256)>>,
    /// of a span's absent words read as zero, those at another contract than the reading pool's own (in the log too)
    foreign: RefCell<FxSet<(Address, B256)>>,
    /// the bitmap last asked for a word (`word`): either a positive span/run hit or a cached short-run miss
    /// (preventing O(N^2) `Graph::run` rescans when a pool holds <256 contiguous bitmap words outside `g.full`).
    span: RefCell<SpanCache>,
    listed: std::cell::Cell<u32>,
    /// bitmap words read via `read_full` during `logged_full` (address, slot, value; B256::ZERO for implicit zeros)
    pub full_rd: RefCell<Option<Vec<(Address, B256, B256)>>>,
    /// `g.full` spans consulted by `span_at` during `logged_full`
    pub full_spans: RefCell<Option<Vec<((Address, B256), Option<(i64, i64)>)>>>,
    /// true if `span_at` attached a `nonzero`/`run` bitmap list (`Some(bits)`) during this bound
    pub used_bits: std::cell::Cell<bool>,
    pub missed_code: RefCell<Vec<Address>>,
    /// Algebra dynamic fees computed at this mirror's block, per pool
    pub fees: RefCell<HashMap<Address, Option<[u32; 2]>>>,
    /// a hook's per-block work run ahead of a swap (`ports::fobo_raise`), per pool and context (block, second): the
    /// PoolManager words it writes, none where unknown
    #[allow(clippy::type_complexity)]
    pub raised: RefCell<HashMap<(B256, u64, u64), Option<Vec<(B256, B256)>>>>,
    /// a port's size-independent value of a pool at this mirror's state (`memo_u32`: a CL fork's dynamic fee), by pool and
    /// crate, with the reads and clock bits it made
    #[allow(clippy::type_complexity)]
    pub memo32: RefCell<FxMap<(Address, &'static str), (Option<u32>, Vec<(Address, B256, B256)>, u8)>>,
    /// TideFi's ladder setup per pool, direction and clock at this mirror's state (`memo_tf`)
    #[allow(clippy::type_complexity)]
    pub memo_tf: RefCell<FxMap<v4h_73036032::MemoKey, (Option<v4h_73036032::Setup>, Vec<(Address, B256, B256)>, u8)>>,
    /// Metric's per-pool pre-walk state (`Pre`: slot0 + provider quote + registry config) at this mirror's state (`memo_metric`)
    #[allow(clippy::type_complexity)]
    pub memo_metric: RefCell<FxMap<Address, (Option<metric::Pre>, Vec<(Address, B256, B256)>, u8)>>,
    /// node fetches a revm quote may make (more is None, never a wrong value)
    pub quota: std::cell::Cell<u32>,
    /// block context swaps run in (number, timestamp, L1 number, base fee): the state block `h` unless set to the
    /// block a transaction will execute in
    pub ctx: Hdr,
    /// (base fee, gas price) in wei a simulation runs at (`tx_fees`): none is the context's base fee for both, a
    /// transaction's least. Never 0 and 0 as the node runs a call by default: no transaction executes there, and a pool
    /// reading the gas price can pay more there than it ever does (run 212: a WETH/USDC pool, 0.49% more)
    pub price: std::cell::Cell<Option<(u64, u64)>>,
    /// past this, or once the counter of `head` passes its block (`search::HEAD`: M1 has a newer head; `search::READY`: M1
    /// has the block's own writes), a quote starts nothing (None, `late` set): work in flight when its batch stops
    /// (`par_until`) ends at the quote it is in, not at its last
    pub until: Option<std::time::Instant>,
    pub head: Option<(&'static std::sync::atomic::AtomicU64, u64)>,
    pub late: std::cell::Cell<bool>,
}

/// While it lives, mirrors in defer mode read the words and code they lack from the node at their state block (32 words
/// each at most): a plan whose exact gross beats its bar is priced and verified on complete state at first sight (a
/// pool's next oracle slot in the next second, a token's balance of a holder never seen), not dropped for a word. What
/// they read the graph keeps from then on (`Fetch::got`). Their own setting comes back when it ends.
pub struct Fetching<'a, 'b>(Vec<(&'a Mirror<'b>, bool, u32)>);

/// Inline reads on (`Fetching`, `search::READS`), live and in a replay alike. (They were off in replays for a day: 83
/// Thursday wins through one hook pool "reverted on the archive"; the archive check had put one word after our
/// executor's code where it reads five, so its SWEEP paid a code fragment and reverted. Checked again right, they run.)
/// INLINE=0 turns them off.
pub static INLINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

impl<'a, 'b> Fetching<'a, 'b> {
    pub fn on(ms: impl Iterator<Item = &'a Mirror<'b>>) -> Self {
        let on = INLINE.load(std::sync::atomic::Ordering::Relaxed);
        Fetching(ms.filter(|m| m.defer && on).map(|m| (m, m.fetch.replace(true), m.left.replace(crate::search::READS.load(std::sync::atomic::Ordering::Relaxed).max(32)))).collect())
    }
}

impl Drop for Fetching<'_, '_> {
    fn drop(&mut self) {
        for &(m, fetch, left) in &self.0 {
            m.fetch.set(fetch);
            // (a node that failed it stays unasked)
            m.left.set(if m.left.get() == 0 { 0 } else { left });
        }
    }
}

impl<'a> Mirror<'a> {
    /// The graph this mirror reads (pool indices for `exec::exact_for_us`).
    pub fn graph(&self) -> &'a Graph {
        self.g
    }

    /// Numeric quote whose caller does not collect an exact state access trace.
    pub(super) fn value_only(&self) -> bool {
        !self.node && !self.discover.get() && self.log.borrow().is_none() && WRITES.with(|w| w.borrow().is_none())
    }

    pub fn new(g: &'a Graph, rpc: &'a Rpc, h: Hdr, code: &'a HashMap<Address, Code>) -> Self {
        Mirror { g, rpc, h, code, new_code: Default::default(), got: Default::default(), ov: Default::default(), sov: Default::default(), src: Default::default(), empty_b73a: Default::default(), oog: Default::default(), solver: None, bal3: Default::default(), raw_reveals: None, rejected_hops: None, measured_revert: Default::default(), log: Default::default(), memo: Default::default(), memo32: Default::default(), memo_tf: Default::default(), memo_metric: Default::default(), node: false, left: std::cell::Cell::new(u32::MAX), defer: false, fetch: Default::default(), miss: Default::default(), fails: Default::default(), missed: Default::default(), numbered: Default::default(), missed_code: Default::default(), discover: Default::default(), found: Default::default(), zeros: Default::default(), foreign: Default::default(), span: Default::default(), listed: Default::default(), full_rd: Default::default(), full_spans: Default::default(), used_bits: Default::default(), fees: Default::default(), raised: Default::default(), quota: std::cell::Cell::new(64), ctx: h, price: Default::default(), until: None, head: None, late: Default::default() }
    }

    fn slot(&self, a: Address, k: B256) -> B256 {
        self.get(a, k).unwrap_or_default()
    }

    /// The (base fee, gas price) simulations on this mirror run at (`price`).
    pub fn tx_fees(&self) -> (u64, u64) {
        self.price.get().unwrap_or((self.ctx.fee, self.ctx.fee))
    }

    /// Past `until` or `head`: a failed read (the answer is unknown), `late` set.
    pub fn past(&self) -> bool {
        let p = self.until.is_some_and(|u| std::time::Instant::now() >= u) || self.head.is_some_and(|(at, b)| at.load(std::sync::atomic::Ordering::Relaxed) > b);
        if p {
            self.late.set(true);
            self.fail();
        }
        p
    }

    /// A slot's exact value, or None when it is not known exactly: not mirrored in defer mode (recorded for a later
    /// fetch), the fetch quota spent, or the node erring. Every None sets `miss`, so nothing is computed on a guess
    /// (M1 mirrors zeros its probes read like any other value; an unread slot is unknown, not zero).
    /// `log` records the words read from the chain's state (not an override, nor a span's zero: Graph::full).
    fn get(&self, a: Address, k: B256) -> Option<B256> {
        // (work its block counter has overtaken, `head`, ends at its next read, not at the end of the quote it is in:
        // a swap on revm can run 5 ms, and a step waited on bounds made ahead that the block's own writes had cut)
        if self.head.is_some_and(|(at, b)| at.load(std::sync::atomic::Ordering::Relaxed) > b) {
            self.late.set(true);
            self.fail();
            return None;
        }
        if let Some(&v) = self.sov.borrow().get(&(a, k)) {
            return Some(v);
        }
        let known = self.g.slots.get(&(a, k)).map(|x| x.0).or_else(|| self.got.borrow().get(&(a, k)).copied());
        let v = match known {
            Some(v) => v,
            // a tick-bitmap word inside a span read whole (Graph::full), its slot just computed by revm: zero; at another
            // contract than the pool's own it is recorded as read (`foreign`: no word to keep or watch, but one a bound
            // made ahead stands on)
            None if self.zeros.borrow().contains(&(a, k)) || PRE.with(|p| p.borrow().get(&k).copied()).is_some_and(|(i, b)| self.g.full.get(&(a, b)).is_some_and(|&(lo, hi)| (lo..=hi).contains(&i))) => {
                if CUR.with(|c| c.get()).is_none_or(|c| c.0 != a)
                    && let Some(l) = self.log.borrow_mut().as_mut()
                {
                    self.foreign.borrow_mut().insert((a, k));
                    l.push((a, k, B256::ZERO));
                }
                return Some(B256::ZERO);
            }
            None if self.discover.get() => {
                self.found.borrow_mut().push((a, k));
                return Some(B256::ZERO);
            }
            None if self.defer && !self.fetch.get() || self.left.get() == 0 => {
                self.fail();
                if self.defer {
                    self.missed.borrow_mut().push((a, k));
                    if let Some((_, b)) = PRE.with(|p| p.borrow().get(&k).copied()).filter(|x| x.0 == self.ctx.n as i64) {
                        self.numbered.borrow_mut().push((a, b));
                    }
                }
                return None;
            }
            None => {
                // (a plan runs in four contexts on four mirrors of one state: a word one of them read is not asked again)
                let seen = if self.fetch.get() { READ.with(|r| r.borrow().get(&(self.h.n, self.rpc.pinned.map(|p| p.1), a, k)).copied()) } else { None };
                let v = match seen {
                    Some(v) => v,
                    None => {
                        self.left.set(self.left.get() - 1);
                        let (m, p) = if k == BAL { ("eth_getBalance", json!([a, hexn(self.h.n)])) } else { ("eth_getStorageAt", json!([a, k, hexn(self.h.n)])) };
                        let r = if self.defer { self.rpc.quick(m, p) } else { self.rpc.call(m, p) };
                        let Some(v) = r.ok().and_then(|v| U256::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()).map(B256::from) else {
                            self.fail();
                            // (a search mirror asks no more of a node that did not answer, and the word is fetched the
                            // usual way)
                            if self.defer {
                                self.left.set(0);
                                self.missed.borrow_mut().push((a, k));
                            }
                            return None;
                        };
                        if self.fetch.get() {
                            READ.with(|r| {
                                let mut r = r.borrow_mut();
                                let hash = self.rpc.pinned.map(|p| p.1);
                                r.retain(|x, _| x.0 == self.h.n && x.1 == hash);
                                r.insert((self.h.n, hash, a, k), v);
                            });
                        }
                        v
                    }
                };
                self.got.borrow_mut().insert((a, k), v);
                v
            }
        };
        if let Some(l) = self.log.borrow_mut().as_mut() {
            l.push((a, k, v));
        }
        Some(v)
    }

    /// Whether the log holds word `k` of `a` as a span's absent word, read as zero at another pool's contract.
    pub fn foreign(&self, a: Address, k: B256) -> bool {
        self.foreign.borrow().contains(&(a, k))
    }

    /// What a mirror of the same state in another context (`search::rollovers`) missed and read, taken over.
    pub fn absorb(&self, o: &Mirror) {
        self.missed.borrow_mut().extend(o.missed.take());
        self.numbered.borrow_mut().extend(o.numbered.take());
        self.missed_code.borrow_mut().extend(o.missed_code.take());
        self.foreign.borrow_mut().extend(o.foreign.take());
        self.listed.set(self.listed.get().saturating_add(o.listed.get()));
        if o.used_bits.get() {
            self.used_bits.set(true);
        }
        if let (Some(l), Some(x)) = (self.log.borrow_mut().as_mut(), o.log.borrow_mut().as_mut()) {
            l.append(x);
        }
        if let (Some(l), Some(x)) = (self.full_rd.borrow_mut().as_mut(), o.full_rd.borrow_mut().as_mut()) {
            l.append(x);
        }
        if let (Some(l), Some(x)) = (self.full_spans.borrow_mut().as_mut(), o.full_spans.borrow_mut().as_mut()) {
            l.append(x);
        }
    }

    /// A tick-bitmap word inside a span read whole (Graph::full): a word the mirror lacks is zero. The answer is
    /// remembered here, so revm running the same swap on this mirror reads it too.
    fn read_full(&self, a: Address, k: B256) -> U256 {
        let known = self.sov.borrow().get(&(a, k)).copied().or_else(|| self.g.slots.get(&(a, k)).map(|x| x.0)).or_else(|| self.got.borrow().get(&(a, k)).copied());
        let val = match known {
            Some(v) => v,
            None => {
                self.zeros.borrow_mut().insert((a, k));
                B256::ZERO
            }
        };
        if let Some(l) = self.full_rd.borrow_mut().as_mut() {
            l.push((a, k, val));
        }
        U256::from_be_bytes(val.0)
    }

    /// Word `k` of the mapping at slot `base` of `a` (a tick bitmap): inside a span read whole (Graph::full) a word the
    /// mirror lacks is zero, elsewhere as `read`. A long span's empty words are answered from the graph's list of its
    /// non-zero ones (no hash, no lookup; not under storage overrides): one in 1,024 of those answers is read all the
    /// same, and a difference ends the lists for the whole process (`LISTS_WRONG`, stderr).
    pub fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        let b = B256::from(base);
        if k == self.ctx.n as i64 && self.ctx.n > 0 {
            let key = word_key(b, k);
            if self.defer && !self.g.slots.contains_key(&(a, key)) {
                self.numbered.borrow_mut().push((a, b));
            }
            return self.read(a, key);
        }
        self.span_at(a, b, k);
        let sp = self.span.borrow();
        let SpanCache::Hit(sa, sb, lo, hi, bits) = &*sp else {
            drop(sp);
            return self.read(a, word_key(b, k));
        };
        if *sa != a || *sb != b || !(*lo..=*hi).contains(&k) {
            drop(sp);
            return self.read(a, word_key(b, k));
        }
        if let Some(bits) = bits
            && bits[((k - *lo) / 64) as usize] >> ((k - *lo) % 64) & 1 == 0
            && self.lists()
            && (self.tick() || self.empty(a, b, k))
        {
            return U256::ZERO;
        }
        drop(sp);
        self.read_full(a, word_key(b, k))
    }

    /// The bitmap last asked about (`span`): refilled only when switching bitmap or stepping outside the cached interval.
    fn span_at(&self, a: Address, b: B256, k: i64) {
        let mut sp = self.span.borrow_mut();
        match &*sp {
            SpanCache::Hit(sa, sb, lo, hi, _) if *sa == a && *sb == b && (*lo..=*hi).contains(&k) => return,
            SpanCache::Miss(sa, sb, lo, hi) if *sa == a && *sb == b && (*lo..=*hi).contains(&k) => return,
            _ => {}
        }
        let full_span = self.g.full.get(&(a, b)).copied();
        if let Some(l) = self.full_spans.borrow_mut().as_mut() {
            l.push(((a, b), full_span));
        }
        *sp = match full_span {
            Some((lo, hi)) => {
                let bits = if hi - lo >= 256 && !LISTS_WRONG.load(std::sync::atomic::Ordering::Relaxed) { self.g.nonzero(a, b, lo, hi) } else { None };
                if bits.is_some() {
                    self.used_bits.set(true);
                }
                SpanCache::Hit(a, b, lo, hi, bits)
            }
            None => match self.g.run_or_bounds(a, b, k) {
                Ok((lo, hi, bits)) => {
                    self.used_bits.set(true);
                    SpanCache::Hit(a, b, lo, hi, Some(bits))
                }
                Err((lo, hi)) => SpanCache::Miss(a, b, lo, hi),
            },
        };
    }

    /// Whether a list may answer here: no storage override on this mirror, no list found wrong.
    fn lists(&self) -> bool {
        self.sov.borrow().is_empty() && !LISTS_WRONG.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Counts an answer taken from a list: false at each 1,024th, which is then checked (`empty`).
    fn tick(&self) -> bool {
        self.listed.set(self.listed.get().wrapping_add(1));
        self.listed.get() % 1024 != 0
    }

    /// The check of a list's answer: whether word `k` is zero as this mirror reads it. If not, no list is used again.
    fn empty(&self, a: Address, b: B256, k: i64) -> bool {
        let key = word_key(b, k);
        let zero = !self.g.slots.get(&(a, key)).map(|x| x.0).or_else(|| self.got.borrow().get(&(a, key)).copied()).is_some_and(|v| !v.is_zero());
        if !zero {
            LISTS_WRONG.store(true, std::sync::atomic::Ordering::Relaxed);
            eprintln!("bitmap word list wrong: {a} base {b} word {k} is not zero; lists off");
        }
        zero
    }

    /// The first word from `k` on (upward if `up`, else downward) of the bitmap at `base` of `a` not known empty: `k`
    /// itself unless the bitmap's list shows it empty, then the next listed one that way, or the word just past the
    /// span. Each 1,024th answer that passes over words is checked at the word half way.
    pub fn gap(&self, a: Address, base: U256, k: i64, up: bool) -> i64 {
        let b = B256::from(base);
        self.span_at(a, b, k);
        let sp = self.span.borrow();
        let SpanCache::Hit(sa, sb, lo, hi, Some(bits)) = &*sp else { return k };
        if *sa != a || *sb != b || !(*lo..=*hi).contains(&k) {
            return k;
        }
        let (lo, hi) = (*lo, *hi);
        if !self.lists() {
            return k;
        }
        let i = (k - lo) as usize;
        let (mut c, sh) = (i / 64, i % 64);
        let to = if up {
            let mut x = bits[c] >> sh << sh;
            loop {
                if x != 0 {
                    break lo + (c * 64 + x.trailing_zeros() as usize) as i64;
                }
                c += 1;
                if c >= bits.len() {
                    break hi + 1;
                }
                x = bits[c];
            }
        } else {
            let mut x = bits[c] << (63 - sh) >> (63 - sh);
            loop {
                if x != 0 {
                    break lo + (c * 64 + 63 - x.leading_zeros() as usize) as i64;
                }
                if c == 0 {
                    break lo - 1;
                }
                c -= 1;
                x = bits[c];
            }
        };
        if to != k && !self.tick() && !self.empty(a, b, k + (to - k) / 2) {
            return k;
        }
        to
    }

    /// Storage read for native models: same lookup and miss rules as revm reads (a miss reads as zero here, and sets
    /// `miss`, which the quote checks).
    fn fail(&self) {
        self.miss.set(true);
        self.fails.set(self.fails.get() + 1);
    }

    pub fn read(&self, a: Address, k: B256) -> U256 {
        self.get(a, k).map_or(U256::ZERO, |v| U256::from_be_bytes(v.0))
    }

    /// Many slots at block h.n in batches of 256 (one round trip each); a failed read stays unknown.
    pub fn fetch_many(&self, ks: &[(Address, B256)]) {
        for ch in ks.chunks(256) {
            let calls = ch.iter().map(|&(a, k)| if k == BAL { ("eth_getBalance", json!([a, hexn(self.h.n)])) } else { ("eth_getStorageAt", json!([a, k, hexn(self.h.n)])) }).collect();
            let Ok(r) = self.rpc.batch(calls) else { continue };
            if r.len() != ch.len() {
                continue;
            }
            for (&(a, k), v) in ch.iter().zip(r) {
                if let Some(v) = v.as_str().and_then(|x| U256::from_str_radix(x.trim_start_matches("0x"), 16).ok()) {
                    self.got.borrow_mut().insert((a, k), B256::from(v));
                }
            }
        }
    }

    /// The account's code (None in defer mode when it is not mirrored yet).
    pub fn code(&self, a: Address) -> Option<Vec<u8>> {
        self.code_get(a).map(|c| c.1.original_bytes().to_vec())
    }

    /// The keccak of a contract's code (kept with it: no hashing here).
    pub fn code_hash(&self, a: Address) -> Option<B256> {
        self.code_get(a).map(|c| c.0)
    }

    pub fn fetch_code(&self, a: Address) {
        self.code_of(a);
    }

    pub fn balance(&self, a: Address) -> U256 {
        self.slot(a, BAL).into()
    }

    fn code_of(&self, a: Address) -> Code {
        self.code_get(a).unwrap_or_else(|| raw(vec![]))
    }

    fn code_get(&self, a: Address) -> Option<Code> {
        if let Some(i) = self.ov.borrow().iter().find(|x| x.0 == a).map(|x| x.1) {
            return Some(helpers()[i].clone());
        }
        let code = self.external_code(a);
        CODE_READS.with(|reads| {
            if let Some(reads) = reads.borrow_mut().as_mut() {
                reads.push((a, code.as_ref().map(|c| c.0)));
            }
        });
        code
    }

    fn external_code(&self, a: Address) -> Option<Code> {
        if let Some(x) = self.code.get(&a).or(self.new_code.borrow().get(&a)) {
            return Some(x.clone());
        }
        if self.defer && (!self.fetch.get() || self.left.get() == 0) {
            self.fail();
            self.missed_code.borrow_mut().push(a);
            return None;
        }
        // a node error is a miss, never empty code (revm would run the contract as an account with no code)
        let r = if self.defer { self.rpc.quick("eth_getCode", json!([a, hexn(self.h.n)])) } else { self.rpc.call("eth_getCode", json!([a, hexn(self.h.n)])) };
        let Some(x) = r.ok().and_then(|v| hex::decode(v.as_str()?).ok()) else {
            self.fail();
            if self.defer {
                self.left.set(0);
                self.missed_code.borrow_mut().push(a);
            }
            return None;
        };
        let x = raw(x);
        self.new_code.borrow_mut().insert(a, x.clone());
        Some(x)
    }
}

impl DatabaseRef for Mirror<'_> {
    type Error = Miss;

    fn basic_ref(&self, a: Address) -> Result<Option<AccountInfo>, Miss> {
        let (h, c) = self.code_get(a).ok_or(Miss)?;
        Ok(Some(AccountInfo { balance: self.get(a, BAL).ok_or(Miss)?.into(), nonce: 1, code_hash: h, code: Some(c), ..Default::default() }))
    }

    fn code_by_hash_ref(&self, _: B256) -> Result<Bytecode, Miss> {
        Ok(Bytecode::default())
    }

    fn storage_ref(&self, a: Address, k: U256) -> Result<U256, Miss> {
        Ok(self.get(a, B256::from(k)).ok_or(Miss)?.into())
    }

    /// Arbitrum BLOCKHASH: ArbOS's pseudo-hash for the last 256 L1 block numbers, zero otherwise. ArbOS keeps them
    /// in its state account, blockhashes subspace (key keccak(0x06)), ring index 1 + n % 256.
    fn block_hash_ref(&self, n: u64) -> Result<B256, Miss> {
        if n >= self.ctx.l1 || n + 256 < self.ctx.l1 {
            return Ok(B256::ZERO);
        }
        let k = U256::from(1 + n % 256).to_be_bytes::<32>();
        let mut slot = keccak256([keccak256([6u8]).as_slice(), &k[..31]].concat()).0;
        slot[31] = k[31];
        self.get(address!("A4B05FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), B256::from(slot)).ok_or(Miss)
    }
}

/// A list of non-zero bitmap words (`Graph::nonzero`) answered zero for a word that is not: no list is used again.
pub static LISTS_WRONG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

thread_local! {
    /// Mapping slots the running revm execution computed for small integer keys: slot -> (key, base slot)
    static PRE: RefCell<FxMap<B256, (i64, B256)>> = RefCell::new(FxMap::default());
    /// what models read since `clocked` began: the block clock (bit 0), the gas price or base fee (bit 1)
    static CLOCK: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    /// words read from the node by this thread's fetching mirrors (`Mirror::fetch`), by state block: the last block's only
    static READ: RefCell<FxMap<(u64, Option<B256>, Address, B256), B256>> = RefCell::new(FxMap::default());
    /// storage slots revm simulations wrote, while `written` collects them
    static WRITES: RefCell<Option<Vec<(Address, B256, B256)>>> = const { RefCell::new(None) };
    static CODE_READS: RefCell<Option<Vec<(Address, Option<B256>)>>> = const { RefCell::new(None) };
    /// the contracts whose code read the gas price or base fee since `fee_readers` last took them (code address)
    static READERS: RefCell<std::collections::BTreeSet<Address>> = RefCell::new(Default::default());
}

/// Begin an independent M2 wave with the scratch state of a fresh scoped worker.
pub(crate) fn reset_worker_state() {
    PRE.with(|p| p.borrow_mut().clear());
    READ.with(|r| r.borrow_mut().clear());
    CLOCK.set(0);
    WRITES.with(|w| *w.borrow_mut() = None);
    CODE_READS.with(|reads| *reads.borrow_mut() = None);
    READERS.with(|r| r.borrow_mut().clear());
}

/// The contracts (code addresses) that read the gas price or base fee in revm since the last call.
pub fn fee_readers() -> Vec<Address> {
    READERS.with(|r| std::mem::take(&mut *r.borrow_mut()).into_iter().collect())
}

fn fee_read<H: revm::interpreter::Host + ?Sized>(c: &Ictx<'_, H>) {
    use revm::interpreter::interpreter_types::InputsTr;
    let i = &c.interpreter.input;
    let a = i.bytecode_address().copied().unwrap_or_else(|| i.target_address());
    CLOCK.with(|x| x.set(x.get() | 2));
    READERS.with(|r| r.borrow_mut().insert(a));
}

/// A model read the block clock (timestamp, block number, block hash): its output may change with time alone.
pub fn clock_read() {
    CLOCK.with(|c| c.set(c.get() | 1));
}

/// A model read a block number or hash (L1's): the clock, and not the timestamp alone.
pub fn number_read() {
    CLOCK.with(|c| c.set(c.get() | 33));
}

/// A model read the L2 block number (`ArbSys.arbBlockNumber()`): the clock, without implying L1 block dependence
/// (avoids redundant L1-rollover walks in `bound_in` while still tracking clock sensitivity).
pub fn l2_number_read() {
    CLOCK.with(|c| c.set(c.get() | 65));
}

/// `f`, and what it read of the block context: bit 0 the clock, bit 1 the gas price or base fee, bit 5 a block number
/// or hash (with bit 0).
/// `f` with every storage slot its revm simulations wrote and the value left there (an outer call sees them too).
pub fn written<T>(f: impl FnOnce() -> T) -> (T, Vec<(Address, B256, B256)>) {
    let was = WRITES.with(|w| w.borrow_mut().replace(vec![]));
    let r = f();
    let got = WRITES.with(|w| std::mem::replace(&mut *w.borrow_mut(), was)).unwrap_or_default();
    WRITES.with(|w| {
        if let Some(o) = w.borrow_mut().as_mut() {
            o.extend(got.iter().copied());
        }
    });
    (r, got)
}

/// `f` with every storage word it reads through `m` (address, slot, value), kept also in an outer log if one runs.
pub fn logged<T>(m: &Mirror, f: impl FnOnce() -> T) -> (T, Vec<(Address, B256, B256)>) {
    let was = m.log.replace(Some(vec![]));
    let r = f();
    let got = m.log.replace(None).unwrap_or_default();
    *m.log.borrow_mut() = was.map(|mut o| {
        o.extend(got.iter().copied());
        o
    });
    (r, got)
}

/// Like `logged`, and also captures every `read_full` slot, every `g.full` span consulted by
/// `span_at`, and whether any `nonzero`/`run` bitmap list was attached (clearing `m.span` so
/// consecutive edges on the same mirror record their own spans freshly).
#[allow(clippy::type_complexity)]
pub fn logged_full<T>(m: &Mirror, f: impl FnOnce() -> T) -> (T, Vec<(Address, B256, B256)>, Vec<(Address, B256, B256)>, Vec<((Address, B256), Option<(i64, i64)>)>, bool) {
    *m.span.borrow_mut() = SpanCache::Empty;
    let listed0 = m.listed.get();
    let prev_bits = m.used_bits.replace(false);
    let was_fr = m.full_rd.replace(Some(vec![]));
    let was_fs = m.full_spans.replace(Some(vec![]));
    let (r, rd) = logged(m, f);
    let fr = m.full_rd.replace(None).unwrap_or_default();
    let fs = m.full_spans.replace(None).unwrap_or_default();
    let used_lists = m.used_bits.get() || m.listed.get() != listed0;
    m.used_bits.set(prev_bits || used_lists);
    *m.full_rd.borrow_mut() = was_fr.map(|mut o| {
        o.extend(fr.iter().copied());
        o
    });
    *m.full_spans.borrow_mut() = was_fs.map(|mut o| {
        o.extend(fs.iter().copied());
        o
    });
    (r, rd, fr, fs, used_lists)
}

/// Record code dependencies across every mirror used by this bound, including rollover contexts.
pub fn code_reads<T>(f: impl FnOnce() -> T) -> (T, Vec<(Address, Option<B256>)>) {
    let outer = CODE_READS.with(|reads| reads.replace(Some(vec![])));
    let result = f();
    let mut reads = CODE_READS.with(|reads| reads.replace(outer).unwrap());
    reads.sort_unstable();
    reads.dedup();
    CODE_READS.with(|outer| {
        if let Some(outer) = outer.borrow_mut().as_mut() {
            outer.extend(reads.iter().copied());
        }
    });
    (result, reads)
}

pub fn clocked<T>(f: impl FnOnce() -> T) -> (T, u8) {
    let was = CLOCK.with(|c| c.replace(0));
    let r = f();
    let read = CLOCK.with(|c| c.replace(was | c.get()));
    (r, read)
}

type Ictx<'a, H> = revm::interpreter::InstructionContext<'a, H, revm::interpreter::interpreter::EthInterpreter>;
type Res = revm::interpreter::InstructionExecResult;

fn timestamp_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    clock_read();
    revm::interpreter::instructions::block_info::timestamp(c)
}

fn number_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    number_read();
    revm::interpreter::instructions::block_info::block_number(c)
}

fn blockhash_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    number_read();
    revm::interpreter::instructions::host::blockhash(c)
}

fn gasprice_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    fee_read(&c);
    revm::interpreter::instructions::tx_info::gasprice(c)
}

fn basefee_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    fee_read(&c);
    revm::interpreter::instructions::block_info::basefee(c)
}

/// KECCAK256 that also notes each mapping slot it computes for a small integer key (`PRE`), so `Mirror::get` knows a
/// tick-bitmap word of a span read whole when revm reads it. The hash, gas and memory effects are the original's.
fn keccak_rec<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_, H>) -> Res {
    let preimage = if let (Ok(off), Ok(len)) = (c.interpreter.stack.peek(0), c.interpreter.stack.peek(1))
        && len == U256::from(64u8)
        && let Ok(off) = usize::try_from(off)
        && off.checked_add(64).is_some_and(|e| e <= c.interpreter.memory.len())
    {
        let b = c.interpreter.memory.slice_len(off, 64);
        let sign = if b[24] & 0x80 == 0 { 0u8 } else { 0xff };
        b[..24].iter().all(|&x| x == sign).then(|| (i64::from_be_bytes(b[24..32].try_into().unwrap()), B256::from_slice(&b[32..])))
    } else {
        None
    };
    let interp = c.interpreter;
    revm::interpreter::instructions::system::keccak256(Ictx { interpreter: interp, host: c.host })?;
    if let Some(entry) = preimage
        && let Ok(hash) = interp.stack.peek(0)
    {
        PRE.with(|p| p.borrow_mut().insert(B256::from(hash), entry));
    }
    Ok(())
}

/// A port's value of a pool that depends on the state, the clock and the swapper only (a CL fork's dynamic fee,
/// `fee_memo`), computed once per mirror (one state and context) and pool: a hit replays the reads and clock bits the
/// first computation made, as `exec`'s memo does. Not while writes are collected, under storage overrides, in a
/// discovery pass, on a mirror without memo, nor kept where a read failed or the work was cut.
pub fn memo_u32(m: &Mirror, key: (Address, &'static str), f: &dyn Fn() -> Option<u32>) -> Option<u32> {
    memo_in(m, &m.memo32, key, f)
}

/// TideFi's ladder setup once per mirror, pool, direction and clock (its `memo` hook), as `memo_u32`.
pub fn memo_tf(m: &Mirror, key: v4h_73036032::MemoKey, f: &dyn Fn() -> Option<v4h_73036032::Setup>) -> Option<v4h_73036032::Setup> {
    memo_in(m, &m.memo_tf, key, f)
}

/// Metric's per-pool pre-walk state (`Pre`) once per mirror and pool, replaying all reads and clock bits on hit.
pub fn memo_metric(m: &Mirror, pool: Address, f: &dyn Fn() -> Option<metric::Pre>) -> Option<metric::Pre> {
    memo_in(m, &m.memo_metric, pool, f)
}

/// Prepare slot-only Vault accounting once per mirror. Replay all storage and clock dependencies on a hit.
pub fn bal3_snapshot(m: &Mirror, pool: Address, port: &std::sync::Arc<crate::ports::Port>,
                     read: impl Fn() -> Option<balancer_v3::Snapshot>) -> Option<std::sync::Arc<balancer_v3::Snapshot>> {
    let key = (pool, std::sync::Arc::as_ptr(port) as usize);
    memo_in(m, &m.bal3, key, &|| (port.clone(), read().map(std::sync::Arc::new))).1
}

/// Each hit replays all reads and clock bits of the original computation.
#[allow(clippy::type_complexity)]
fn memo_in<K: std::hash::Hash + Eq, V: Clone, S: std::hash::BuildHasher>(m: &Mirror, map: &RefCell<HashMap<K, (V, Vec<(Address, B256, B256)>, u8), S>>, key: K, f: &dyn Fn() -> V) -> V {
    let on = !m.node && !m.discover.get() && m.memo.borrow().is_some() && m.ov.borrow().is_empty() && m.sov.borrow().is_empty() && WRITES.with(|w| w.borrow().is_none());
    if !on {
        return f();
    }
    if let Some((r, reads, bits)) = map.borrow().get(&key) {
        if let Some(l) = m.log.borrow_mut().as_mut() {
            l.extend_from_slice(reads);
        }
        CLOCK.with(|c| c.set(c.get() | *bits));
        return r.clone();
    }
    let (f0, outer, was) = (m.fails.get(), m.log.replace(Some(vec![])), CLOCK.with(|c| c.replace(0)));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    let (bits, reads) = (CLOCK.with(|c| c.replace(was | c.get())), m.log.replace(outer).unwrap_or_default());
    if let Some(l) = m.log.borrow_mut().as_mut() {
        l.extend(reads.iter().copied());
    }
    let r = r.unwrap_or_else(|e| std::panic::resume_unwind(e));
    if m.fails.get() == f0 && !m.late.get() && bits & 2 == 0 {
        map.borrow_mut().insert(key, (r.clone(), reads, bits));
    }
    r
}

/// Exact EVM hop samples reused by candidates on the same evaluation worker.
#[derive(Default)]
pub struct SolverSamples {
    #[allow(clippy::type_complexity)]
    values: FxMap<(u32, U256), ((U256, f64, f64), u8, bool, u8)>,
    pub counts: [u64; 2],
}

#[derive(Default)]
pub struct RejectedHops {
    // Source and observed clock reads; quote_once finishes with an unlimited remaining read quota.
    values: FxMap<(u32, U256), (u8, u8, Vec<(B256, (i64, B256))>)>,
    pub hits: u64,
    pub verify_every: u64,
    pub verified: [u64; 2], // sampled and mismatched
}

impl RejectedHops {
    pub fn for_replay() -> Self {
        static EVERY: std::sync::LazyLock<u64> = std::sync::LazyLock::new(||
            std::env::var("REPLAY_M2_REVERT_VERIFY_EVERY").ok().and_then(|s| s.parse().ok()).unwrap_or(0));
        Self { verify_every: *EVERY, ..Self::default() }
    }
}

thread_local! {
    // When verifying a solver negative, its fresh closure executes the underlying helper or reveal.
    static VERIFY_SOLVER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Each table belongs to one evaluator mirror. The two possible EXEC funding conventions
// have different bytecode and, for our funds, a transient balance slot override.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum RawCall {
    Reveal(Option<(Address, B256)>, U256),
    // sender, callee, and the single (account, helper runtime index) bytecode override. Value is always zero.
    Helper(Address, Address, (Address, usize)),
}
type RevealKey = (RawCall, Vec<u8>, Option<(Address, B256)>);
type RawSwap = (bool, Vec<u8>, u64);
type Preimages = Vec<(B256, (i64, B256))>;

#[derive(Default)]
pub struct RawReveals {
    values: FxMap<RevealKey, (RawSwap, u8, Preimages)>,
    stamp: Option<([u64; 4], u32, bool, usize, usize, usize)>,
    pub counts: [u64; 3],
    pub helpers: [u64; 3],
    pub verify_every: u64,
    pub verified: [u64; 4], // all sampled, all mismatches, helper sampled, helper mismatches
    quarantined: bool,
}

// Sampled replay only. The raw VM can read/extend the worker's archive cache, enqueue missing
// slots, and report fee readers. Compare the same pre-call state against every predicted hit side effect.
#[derive(PartialEq)]
struct RawAuditState {
    cur: Option<(Address, B256)>,
    flags: (u8, bool, bool, bool, u32, bool, u32, u32),
    overlays_and_collectors: (usize, usize, bool, bool),
    pending: (usize, usize, usize, usize, usize),
    storage: FxMap<(Address, B256), B256>,
    code: HashMap<Address, B256>,
    zeros: FxSet<(Address, B256)>,
    archive: FxMap<(u64, Option<B256>, Address, B256), B256>,
    fee_readers: std::collections::BTreeSet<Address>,
}

fn raw_audit_state(m: &Mirror) -> RawAuditState {
    RawAuditState {
        cur: CUR.get(),
        flags: (m.src.get(), m.measured_revert.get(), m.miss.get(), m.late.get(), m.fails.get(),
            m.fetch.get(), m.left.get(), m.quota.get()),
        overlays_and_collectors: (m.ov.borrow().len(), m.sov.borrow().len(), m.log.borrow().is_some(), WRITES.with(|w| w.borrow().is_some())),
        // Only append operations are reachable from a VM call.
        pending: (m.missed.borrow().len(), m.missed_code.borrow().len(), m.numbered.borrow().len(),
            m.found.borrow().len(), m.foreign.borrow().len()),
        storage: m.got.borrow().clone(),
        code: m.new_code.borrow().iter().map(|(&a, c)| (a, c.0)).collect(),
        zeros: m.zeros.borrow().clone(),
        archive: READ.with(|r| r.borrow().clone()),
        fee_readers: READERS.with(|r| r.borrow().clone()),
    }
}

impl RawReveals {
    pub fn for_replay() -> Self {
        static EVERY: std::sync::LazyLock<u64> = std::sync::LazyLock::new(||
            std::env::var("REPLAY_M2_RAW_VERIFY_EVERY").ok().and_then(|s| s.parse().ok()).unwrap_or(0));
        Self { verify_every: *EVERY, ..Self::default() }
    }
}

pub(crate) fn cached_reveal(m: &Mirror, program: Vec<u8>, own: Option<(Address, B256)>, x: U256,
    run: impl FnOnce(&[u8]) -> RawSwap) -> RawSwap {
    if m.raw_reveals.is_none() { return run(&program); }
    cached_raw(m, program, RawCall::Reveal(own, x), run)
}

fn cached_raw(m: &Mirror, program: Vec<u8>, identity: RawCall, run: impl FnOnce(&[u8]) -> RawSwap) -> RawSwap {
    let Some(table) = &m.raw_reveals else { return run(&program) };
    if VERIFY_SOLVER.get() || program.len() > 1024 || !m.defer || m.node || m.head.is_some() || m.until.is_some() || m.price.get().is_some()
        || m.discover.get() || m.log.borrow().is_some() || WRITES.with(|w| w.borrow().is_some()) || m.late.get()
        || m.miss.get() || !m.ov.borrow().is_empty() || !m.sov.borrow().is_empty() {
        return run(&program);
    }
    // New mirror-local state only accumulates within a candidate wave. Start a fresh cache when the
    // set of locally available words or code, the execution context, or the read budget changes.
    let stamp = || ([m.ctx.n, m.ctx.ts, m.ctx.l1, m.ctx.fee], m.left.get(), m.fetch.get(),
        m.got.borrow().len(), m.new_code.borrow().len(), m.zeros.borrow().len());
    let before = stamp();
    let helper = matches!(identity, RawCall::Helper(..));
    let key = (identity, program, CUR.get());
    {
        let mut table = table.borrow_mut();
        if table.quarantined {
            drop(table);
            return run(&key.1);
        }
        if table.stamp != Some(before) {
            table.values.clear();
            table.stamp = Some(before);
        }
        if let Some((outcome, bits, preimages)) = table.values.get(&key) {
            let ordinal = if helper { table.helpers[0] } else { table.counts[0] - table.helpers[0] };
            if table.verify_every > 0 && ordinal % table.verify_every == 0 {
                let (expected, expected_bits, expected_pre) = (outcome.clone(), *bits, preimages.clone());
                table.counts[0] += 1;
                table.helpers[0] += helper as u64;
                drop(table);
                let before_call = raw_audit_state(m);
                let (actual, actual_bits) = clocked(|| run(&key.1));
                let pre_ok = PRE.with(|p| {
                    let p = p.borrow();
                    p.len() == expected_pre.len() && expected_pre.iter().all(|(k, v)| p.get(k) == Some(v))
                });
                let mismatch = u8::from(actual != expected) | (u8::from(actual_bits != expected_bits) << 1)
                    | (u8::from(!pre_ok) << 2) | (u8::from(m.oog.get() || before_call != raw_audit_state(m)) << 3);
                let mut table = m.raw_reveals.as_ref().unwrap().borrow_mut();
                table.verified[0] += 1;
                table.verified[2] += helper as u64;
                if mismatch != 0 {
                    table.verified[1] += 1;
                    table.verified[3] += helper as u64;
                    table.quarantined = true;
                    table.values.clear();
                    eprintln!("raw-verify-mismatch height={} context={:?} pool={:?} call={identity:?} data_hash={} mask={mismatch} expected_gas={} actual_gas={} expected_bits={expected_bits} actual_bits={actual_bits}",
                        m.h.n, m.ctx, key.2, keccak256(&key.1), expected.2, actual.2);
                }
                // For every audited hit the caller gets the fresh result and its actual side effects.
                return actual;
            }
            PRE.with(|p| { let mut p = p.borrow_mut(); p.clear(); p.extend(preimages.iter().copied()); });
            CLOCK.with(|c| c.set(c.get() | *bits));
            m.oog.set(false);
            let result = outcome.clone();
            table.counts[0] += 1;
            table.helpers[0] += helper as u64;
            return result;
        }
        table.counts[1] += 1;
        table.helpers[1] += helper as u64;
    }
    let fails = m.fails.get();
    let (outcome, bits) = clocked(|| run(&key.1));
    if outcome.2 > 0 && outcome.1.len() <= 96 && bits & 2 == 0 && !m.miss.get() && !m.late.get() && !m.oog.get()
        && m.fails.get() == fails && stamp() == before {
        let mut table = table.borrow_mut();
        if table.values.len() < 512 {
            PRE.with(|p| {
                let p = p.borrow();
                if p.len() <= 32 {
                    table.values.insert(key, (outcome.clone(), bits, p.iter().map(|(&k, &v)| (k, v)).collect()));
                    table.counts[2] += 1;
                    table.helpers[2] += helper as u64;
                }
            });
        }
    }
    outcome
}

pub fn solver_sample(m: &Mirror, edge: u32, x: U256, run: impl FnOnce() -> Option<(U256, f64, f64)>) -> Option<(U256, f64, f64)> {
    let Some(samples) = &m.solver else { return run() };
    // Logged reads, overrides and transaction-specific pricing must see the underlying execution.
    if m.node || !m.defer || m.head.is_some() || m.until.is_some() || m.discover.get() || m.log.borrow().is_some()
        || m.price.get().is_some() || !m.ov.borrow().is_empty() || !m.sov.borrow().is_empty() || WRITES.with(|w| w.borrow().is_some()) {
        return run();
    }
    {
        let mut samples = samples.borrow_mut();
        if let Some(&(value, src, oog, bits)) = samples.values.get(&(edge, x)) {
            samples.counts[0] += 1;
            m.src.set(src);
            m.oog.set(oog);
            m.miss.set(false);
            CLOCK.with(|c| c.set(c.get() | bits));
            return Some(value);
        }
        samples.counts[1] += 1;
    }
    if let Some(reverts) = &m.rejected_hops {
        let mut reverts = reverts.borrow_mut();
        if let Some((src, bits, preimages)) = reverts.values.get(&(edge, x)) {
            if reverts.verify_every > 0 && reverts.hits % reverts.verify_every == 0 {
                let (src, bits, pre) = (*src, *bits, preimages.clone());
                reverts.hits += 1;
                drop(reverts);
                let mut expected = raw_audit_state(m);
                expected.flags.0 = src;
                expected.flags.1 = true; // measured_revert
                expected.flags.2 = false; // miss
                expected.flags.6 = u32::MAX; // quote_once restores the read budget
                m.measured_revert.set(false);
                let (actual, actual_bits) = clocked(|| {
                    struct Uncached(bool);
                    impl Drop for Uncached { fn drop(&mut self) { VERIFY_SOLVER.set(self.0); } }
                    let _uncached = Uncached(VERIFY_SOLVER.replace(true));
                    run()
                });
                let pre_ok = PRE.with(|p| {
                    let p = p.borrow();
                    p.len() == pre.len() && pre.iter().all(|(k, v)| p.get(k) == Some(v))
                });
                let mismatch = u8::from(actual.is_some()) | (u8::from(bits != actual_bits) << 1)
                    | (u8::from(!pre_ok) << 2) | (u8::from(m.oog.get() || expected != raw_audit_state(m)) << 3);
                let mut reverts = m.rejected_hops.as_ref().unwrap().borrow_mut();
                reverts.verified[0] += 1;
                if mismatch != 0 {
                    reverts.verified[1] += 1;
                    reverts.values.clear();
                    eprintln!("revert-verify-mismatch height={} context={:?} edge={edge} amount={x} mask={mismatch} expected_bits={bits} actual_bits={actual_bits}", m.h.n, m.ctx);
                }
                return actual;
            }
            // An actual REVM invocation clears PRE and records its mapping preimages.
            PRE.with(|p| { let mut p = p.borrow_mut(); p.clear(); p.extend(preimages.iter().copied()); });
            m.src.set(*src);
            m.measured_revert.set(true);
            m.oog.set(false);
            m.miss.set(false);
            m.left.set(u32::MAX);
            CLOCK.with(|c| c.set(c.get() | *bits));
            reverts.hits += 1;
            return None;
        }
        m.measured_revert.set(false);
    }
    let failed = m.fails.get();
    let (value, bits) = clocked(run);
    if value.is_none() && m.measured_revert.get() && matches!(m.src.get(), 1 | 2)
        && m.fails.get() == failed && !m.miss.get() && !m.late.get() && !m.oog.get() && bits & 2 == 0
        && let Some(reverts) = &m.rejected_hops {
        let mut reverts = reverts.borrow_mut();
        if reverts.verified[1] == 0 && reverts.values.len() < 2048 {
            PRE.with(|p| {
                let p = p.borrow();
                if p.len() <= 32 {
                    reverts.values.insert((edge, x), (m.src.get(), bits, p.iter().map(|(&k,&v)|(k,v)).collect()));
                }
            });
        }
    }
    if let Some(v) = value && failed == m.fails.get() && !m.miss.get() && !m.late.get() && bits & 2 == 0 {
        let mut samples = samples.borrow_mut();
        // Lazy, bounded per worker. Early common inputs survive a flood of unique solver iterations.
        if samples.values.len() < 2048 {
            samples.values.insert((edge, x), (v, m.src.get(), m.oog.get(), bits));
        }
    }
    value
}

type Asked = (Option<Address>, Address, Vec<u8>);
type Answer = ((bool, Vec<u8>, u64), Vec<(Address, B256, B256)>, u8, bool);
/// Answers of plain calls shared by every mirror of one graph, state block and context (`exec`'s memo, across
/// mirrors): a step's bounds and evaluations run on dozens of mirrors, four a batch, and each asked a hook for its
/// fee, a Metric provider for its quote, a token for a balance again on the EVM (profile of 2026-11-19: half of the
/// search threads' time was revm). By graph (M2's, the builder's replica), foretold or not, state block and context;
/// a graph's older blocks go when a new one's first answer comes. `SHARED_N`: answers taken from it, and run.
#[allow(clippy::type_complexity)]
static SHARED: std::sync::LazyLock<std::sync::Mutex<HashMap<(usize, bool, [u64; 5]), HashMap<Asked, Answer>>>> = std::sync::LazyLock::new(Default::default);
pub static SHARED_N: [std::sync::atomic::AtomicU64; 2] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
/// The plain calls that ran, by callee and selector: how many and their microseconds (m2.log's `EVM calls run` line:
/// which views to replace by reads of their words).
#[allow(clippy::type_complexity)]
pub static RAN: std::sync::LazyLock<std::sync::Mutex<HashMap<(Address, [u8; 4]), [u64; 2]>>> = std::sync::LazyLock::new(Default::default);

pub fn exec(m: &Mirror, from: Address, to: Address, data: &[u8], ov: &[(Address, usize)]) -> (bool, Vec<u8>, u64) {
    // a plain call is answered once per mirror where `Mirror::memo` is on (a mirror that makes bounds or
    // evaluates candidates: a pair's reserves and balances are asked for its sample, its cap and its curve, a reflection
    // token's balanceOf walks its excluded holders each time, a Fluid pool asks its centre price at every quote; runs
    // 234-235): the same state and context give the same answer, and a second asking gets the words the first read and
    // the clock bits it set, as if run. Not under overrides, nor while writes are collected. Such a mirror's block,
    // context, defer and node mode never change (reviewed 2026-11-11)
    // (a call as another contract makes it too, an extension as its pool or a source as its provider: its sender in the key)
    let on = ov.is_empty() && !m.node && !m.discover.get() && m.memo.borrow().is_some() && m.sov.borrow().is_empty() && WRITES.with(|w| w.borrow().is_none());
    if !on {
        if m.raw_reveals.is_some() && let &[override_] = ov && override_.1 <= 2 {
            static HELPERS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(||
                std::env::var("REPLAY_M2_HELPER_QUOTES").as_deref() == Ok("1"));
            if *HELPERS {
                return cached_raw(m, data.to_vec(), RawCall::Helper(from, to, override_),
                    |bytes| exec_v(m, from, to, bytes, U256::ZERO, ov));
            }
        }
        return exec_v(m, from, to, data, U256::ZERO, ov);
    }
    // (by the pool it is asked for: a pool's reads of its own span's absent words go without a record, `Mirror::get`)
    let key = (CUR.with(|c| c.get()).map(|c| c.0), to, if from == DEAD { data.to_vec() } else { [data, from.as_slice()].concat() });
    if let Some((r, bits, oog)) = m.memo.borrow().as_ref().and_then(|c| {
        c.get(&key).map(|(r, reads, bits, oog)| {
            if let Some(l) = m.log.borrow_mut().as_mut() {
                l.extend_from_slice(reads);
            }
            (r.clone(), *bits, *oog)
        })
    }) {
        CLOCK.with(|c| c.set(c.get() | bits));
        m.oog.set(oog);
        return r;
    }
    let world = (m.g as *const Graph as usize, crate::search::FORETOLD.get(), [m.h.n, m.ctx.n, m.ctx.ts, m.ctx.l1, m.ctx.fee]);
    if let Some((r, reads, bits, oog)) = SHARED.lock().unwrap().get(&world).and_then(|c| c.get(&key).cloned()) {
        SHARED_N[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(l) = m.log.borrow_mut().as_mut() {
            l.extend(reads.iter().copied());
        }
        CLOCK.with(|c| c.set(c.get() | bits));
        m.oog.set(oog);
        if let Some(c) = m.memo.borrow_mut().as_mut() {
            c.insert(key, (r.clone(), reads, bits, oog));
        }
        return r;
    }
    SHARED_N[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (f0, outer, was) = (m.fails.get(), m.log.replace(Some(vec![])), CLOCK.with(|c| c.replace(0)));
    // (a panic in the run, caught by a port's guard: the caller's log and clock bits are put back all the same)
    let t = std::time::Instant::now();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exec_v(m, from, to, data, U256::ZERO, ov)));
    {
        let mut sel = [0u8; 4];
        sel[..data.len().min(4)].copy_from_slice(&data[..data.len().min(4)]);
        let mut ran = RAN.lock().unwrap();
        let v = ran.entry((to, sel)).or_default();
        *v = [v[0] + 1, v[1] + t.elapsed().as_micros() as u64];
    }
    let (bits, reads) = (CLOCK.with(|c| c.replace(was | c.get())), m.log.replace(outer).unwrap_or_default());
    if let Some(l) = m.log.borrow_mut().as_mut() {
        l.extend(reads.iter().copied());
    }
    let r = r.unwrap_or_else(|e| std::panic::resume_unwind(e));
    // (not one that failed a read, was cut, or read the gas price: the price a mirror simulates at can be set anew;
    // emptied at 4,096 answers: a mirror that bounds a whole build's pools would keep every read log)
    if m.fails.get() == f0 && !m.late.get() && bits & 2 == 0 {
        {
            let mut sh = SHARED.lock().unwrap();
            if !sh.contains_key(&world) {
                sh.retain(|k, _| k.0 != world.0 || k.2[0] + 2 > world.2[0]);
            }
            let c = sh.entry(world).or_default();
            if c.len() >= 16_384 {
                c.clear();
            }
            c.insert(key.clone(), (r.clone(), reads.clone(), bits, m.oog.get()));
        }
        if let Some(c) = m.memo.borrow_mut().as_mut() {
            if c.len() >= 4096 {
                c.clear();
            }
            c.insert(key, (r.clone(), reads, bits, m.oog.get()));
        }
    }
    r
}

/// Gas a simulated call may use, on revm and on the node alike: a swap that needs more cannot run in a transaction.
pub const GAS: u64 = 30_000_000;

/// Nitro's precompiles that are warm (measured on our node: BALANCE costs a warm access): ArbSys 0x64 to 0x69, 0x6b
/// to 0x74 and ArbDebug 0xff, besides Ethereum's.
const ARB_PRECOMPILES: [u8; 17] = [0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0xff];

fn warm_osaka() -> &'static revm::primitives::AddressSet {
    static W: OnceLock<revm::primitives::AddressSet> = OnceLock::new();
    W.get_or_init(|| {
        let mut warm = revm::handler::EthPrecompiles::new(SpecId::OSAKA).warm_addresses().clone();
        warm.extend(ARB_PRECOMPILES.map(Address::with_last_byte));
        warm
    })
}

/// Ethereum's precompiles plus Arbitrum's, warm as in Nitro. ArbSys answers arbBlockNumber (the context's L2 block),
/// arbChainID and arbOSVersion (55 + ArbOS 61) at Nitro's cost: 800 to open ArbOS state + 3 per returned word = 803
/// (traced on our node). Any other Arbitrum precompile call reverts, so a quote that needs one fails visibly.
struct ArbPrecompiles {
    eth: revm::handler::EthPrecompiles,
    warm: std::borrow::Cow<'static, revm::primitives::AddressSet>,
    l2: u64,
}

impl ArbPrecompiles {
    fn new(spec: SpecId, l2: u64) -> Self {
        let eth = revm::handler::EthPrecompiles::new(spec);
        let warm = if spec == SpecId::OSAKA {
            std::borrow::Cow::Borrowed(warm_osaka())
        } else {
            let mut w = eth.warm_addresses().clone();
            w.extend(ARB_PRECOMPILES.map(Address::with_last_byte));
            std::borrow::Cow::Owned(w)
        };
        ArbPrecompiles { eth, warm, l2 }
    }
}

impl<C: revm::context_interface::ContextTr> revm::handler::PrecompileProvider<C> for ArbPrecompiles {
    type Output = revm::interpreter::InterpreterResult;

    fn set_spec(&mut self, spec: <C::Cfg as revm::context::Cfg>::Spec) -> bool {
        let changed = <revm::handler::EthPrecompiles as revm::handler::PrecompileProvider<C>>::set_spec(&mut self.eth, spec);
        if changed {
            let mut w = self.eth.warm_addresses().clone();
            w.extend(ARB_PRECOMPILES.map(Address::with_last_byte));
            self.warm = std::borrow::Cow::Owned(w);
        }
        changed
    }

    fn run(&mut self, ctx: &mut C, inputs: &revm::interpreter::CallInputs) -> Result<Option<Self::Output>, String> {
        use revm::interpreter::{Gas, InstructionResult, InterpreterResult};
        let a = inputs.bytecode_address;
        if a.0[..19] != [0u8; 19] || !ARB_PRECOMPILES.contains(&a.0[19]) {
            return <revm::handler::EthPrecompiles as revm::handler::PrecompileProvider<C>>::run(&mut self.eth, ctx, inputs);
        }
        let input = inputs.input.as_bytes(ctx);
        let v = match (a == Address::with_last_byte(0x64), input.get(..4)) {
            (true, Some([0xa3, 0xb1, 0xb3, 0x1d])) => {
                number_read();
                Some(self.l2)
            }
            (true, Some([0xd1, 0x27, 0xf5, 0x4a])) => Some(CHAIN),
            (true, Some([0x05, 0x10, 0x38, 0xf2])) => Some(116),
            _ => None,
        };
        let mut gas = Gas::new(inputs.gas_limit);
        let (r, out) = match v {
            Some(v) if gas.record_regular_cost(803) => (InstructionResult::Return, U256::from(v).to_be_bytes::<32>().to_vec().into()),
            Some(_) => (InstructionResult::PrecompileOOG, Default::default()),
            None => (InstructionResult::Revert, Default::default()),
        };
        Ok(Some(InterpreterResult::new(r, out, gas)))
    }

    fn warm_addresses(&self) -> &revm::primitives::AddressSet {
        &self.warm
    }

    fn contains(&self, address: &Address) -> bool {
        self.warm.contains(address)
    }
}

pub fn exec_v(m: &Mirror, from: Address, to: Address, data: &[u8], value: U256, ov: &[(Address, usize)]) -> (bool, Vec<u8>, u64) {
    exec_mode(m, from, to, data, value, ov, false)
}

fn b73a_identity(m: &Mirror, p: &Pool) -> bool {
    use alloy_primitives::{address,b256};
    p.id == b256!("9fe0ba98650b4c6dd2bcba6f19748a3cd58089cdf1f5fdce0bee65ef7e58f369") &&
        p.addr == address!("8366a39cc670b4001a1121b8f6a443a643e40951") &&
        p.arg(0) == B256::from(U256::from(0x800000)) && p.arg(1) == B256::from(U256::from(10)) &&
        Address::from_word(p.arg(2)) == address!("684cf83c3f526548616507db44f440afc957e080") &&
        p.tokens.as_slice() == [address!("5fc5360d0400a0fd4f2af552add042d716f1d168"),address!("d0601ce157db5bdc3162bbac2a2c8af5320d9eec")] &&
        m.code_hash(p.addr) == Some(b256!("bd3881180b547f5fe817545743cfb4343e96b1bc6640dcd70c106b0066e95626")) &&
        m.code_hash(Address::from_word(p.arg(2))) == Some(b256!("b73a4b4c073276a65ce3a85248e220ba849045a7ec4f3874faae5aeabcb21935"))
}

fn b73a_fee(m: &Mirror, p: &Pool) -> Option<u32> {
    let numerical_sender = p.args.get(3).map(|w| Address::from_word(*w)).unwrap_or(crate::graph::DEAD);
    {
        let key = v4h_take::Params { ts: 10, dir: [None, None] };
        let pool = v4h_take::Pool { address: Address::from_word(p.arg(2)), hub: p.addr, id: p.id, tokens: p.tokens.clone() };
        let fee_for = |sender| {
            let input = v4h_take::before_swap(&key, &pool, sender, true, U256::from(1));
            let r = crate::quote::amount_independent_hook(m, p.addr, pool.address, &input)?;
            // Exactly bytes4 + int256 zero + uint24(OVERRIDE_FEE_FLAG | fee).
            if r.len() != 96 || r[..4] != input[..4] || r[4..32].iter().any(|&b| b != 0) || r[93] & 0x80 != 0 { return None; }
            v4h_take::override_of(&r)
        };
        let fee = fee_for(crate::exec::executor())?;
        // Funded execution and the numerical V4 helper enter the manager from different
        // contracts. Each must independently satisfy the interpreter guard at this state.
        if numerical_sender != crate::exec::executor() && fee_for(numerical_sender)? != fee { return None; }
        Some(fee)
    }
}


pub(crate) const EMPTY_V4_ID: B256 = alloy_primitives::b256!("9fe0ba98650b4c6dd2bcba6f19748a3cd58089cdf1f5fdce0bee65ef7e58f369");

pub(crate) const EMPTY_V4_MANAGER: Address = address!("8366a39cc670b4001a1121b8f6a443a643e40951");

fn b73a_keys() -> &'static [B256] {
    static KEYS: OnceLock<Vec<B256>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let base = U256::from_be_bytes(keccak256([EMPTY_V4_ID.0,n(6)].concat()).0);
        let bitmap = B256::from(base + U256::from(5));
        let lo = (-887272i64).div_euclid(10) >> 8;
        let hi = 887272i64.div_euclid(10) >> 8;
        std::iter::once(B256::from(base + U256::from(3)))
            .chain((lo..=hi).map(|i| word_key(bitmap,i))).collect()
    })
}

pub(crate) fn b73a_word(k: B256) -> bool {
    static KEYS: OnceLock<FxSet<B256>> = OnceLock::new();
    KEYS.get_or_init(|| b73a_keys().iter().copied().collect()).contains(&k)
}

/// A restored bitmap span has no version tag. Authenticate active liquidity and every
/// reachable tick word with one EIP-1898 call, then retain them explicitly, zeros included.
/// The graph's ordinary block writes update these keys. No RPC in the solver.
pub(crate) fn authenticate_empty_v4(g: &mut Graph, rpc: &Rpc, hash: B256) -> bool {
    if !g.ids.contains_key(&(EMPTY_V4_MANAGER,EMPTY_V4_ID)) || hash.is_zero() { return false; }
    let keys = b73a_keys();
    let mut words = vec![n(32), n(keys.len() as u64)];
    words.extend(keys.iter().map(|k| k.0));
    let data = cd("extsload(bytes32[])", &words);
    let Ok(value) = rpc.quick("eth_call",json!([{"to":EMPTY_V4_MANAGER,"data":hex::encode_prefixed(data)},
        {"blockHash":hash,"requireCanonical":true}])) else { return false };
    let Some(response) = value.as_str().and_then(|s| hex::decode(s).ok()) else { return false };
    authenticate_b73a_reply(g, &response)
}

fn authenticate_b73a_reply(g: &mut Graph, response: &[u8]) -> bool {
    g.b73a_verified = false;
    let keys = b73a_keys();
    if response.len() != (2+keys.len())*32 || wd(response,0) != U256::from(32) ||
        wd(response,1) != U256::from(keys.len()) { return false; }
    // An existing explicit value that disagrees means the replica and RPC snapshots differ.
    for (k,bytes) in keys.iter().zip(response[64..].chunks_exact(32)) {
        if g.slots.get(&(EMPTY_V4_MANAGER,*k)).is_some_and(|(v,_)| v.as_slice()!=bytes) { return false; }
    }
    for (k,bytes) in keys.iter().zip(response[64..].chunks_exact(32)) {
        g.settle(g.block,EMPTY_V4_MANAGER,*k,B256::from_slice(bytes));
    }
    g.b73a_verified=true;
    true
}

fn empty_b73a_ranges(m: &Mirror, p: &Pool) -> bool {
    m.g.b73a_verified && p.addr==EMPTY_V4_MANAGER && b73a_keys().iter()
        .all(|k| m.g.slots.get(&(p.addr,*k)).is_some_and(|(v,_)| v.is_zero()))
}

/// Independent solver hop only. A zero active range plus *every* reachable bitmap word empty
/// gives no paid input or output at any size. A hooked pool also needs a beforeSwap that cannot
/// write or call out in this execution context and no afterSwap/delta flags. No route certificate.
pub(crate) fn solver_empty_v4(m: &Mirror, p: &Pool) -> bool {
    if p.id != EMPTY_V4_ID || p.fam != Fam::V4 || !m.defer || m.node || m.solver.is_none() ||
        m.g.block != m.h.n || m.discover.get() || m.log.borrow().is_some() || m.miss.get() ||
        m.late.get() || m.price.get().is_some() || !m.ov.borrow().is_empty() ||
        !m.sov.borrow().is_empty() || WRITES.with(|w| w.borrow().is_some()) { return false; }
    if let Some((ts,r)) = m.empty_b73a.get() && ts == m.ctx.ts { return r; }
    let before = m.fails.get();
    let r = b73a_identity(m,p) && empty_b73a_ranges(m,p) && b73a_fee(m,p).is_some() &&
        !m.miss.get() && before == m.fails.get();
    if !m.late.get() && before==m.fails.get() { m.empty_b73a.set(Some((m.ctx.ts,r))); }
    r
}

/// Use the authenticated empty ranges during bound probes as well as sizing.
/// A cached guard replays the range and hook dependencies into each bound.
fn probe_empty_v4(m: &Mirror, p: &Pool) -> bool {
    if p.id != EMPTY_V4_ID || p.fam != Fam::V4 || !m.g.b73a_verified || !m.defer || m.node
        || m.g.block != m.h.n || m.discover.get() || m.log.borrow().is_none()
        || !m.ov.borrow().is_empty() || !m.sov.borrow().is_empty()
        || WRITES.with(|w| w.borrow().is_some())
    {
        return false;
    }
    // The bound's code log is per edge, even when the worker already checked this context.
    if !m.code.contains_key(&p.addr) || !m.code.contains_key(&Address::from_word(p.arg(2))) || !b73a_identity(m, p) {
        return false;
    }
    memo_u32(m, (p.addr, "empty-b73a-bound"), &|| {
        if !empty_b73a_ranges(m, p) {
            return None;
        }
        // A guard that lacks mirrored data cannot make the ordinary quote unknown.
        let mut guard = Mirror::new(m.g, m.rpc, m.h, m.code);
        (guard.defer, guard.ctx, guard.until, guard.head) = (true, m.ctx, m.until, m.head);
        let (fee, reads) = logged(&guard, || b73a_fee(&guard, p));
        let fee = fee.filter(|_| guard.fails.get() == 0 && !guard.late.get())?;
        if let Some(log) = m.log.borrow_mut().as_mut() {
            log.extend(reads);
            log.extend(b73a_keys().iter().map(|&key| (p.addr, key, B256::ZERO)));
        }
        Some(fee)
    }).is_some()
}

/// A successful callback using this instruction set cannot change the manager, call another
/// contract, read its gas/transaction origin or depend on the swap direction/amount/price limit.
/// Any unsupported reachable instruction halts the trial and the caller uses the full swap.
pub(crate) fn amount_independent_hook(m: &Mirror, from: Address, to: Address, data: &[u8]) -> Option<Vec<u8>> {
    if m.node || !m.ov.borrow().is_empty() || data.len() != 356 { return None; }
    let (ok, answer, _) = exec_mode(m, from, to, data, U256::ZERO, &[], true);
    (ok && !m.miss.get()).then_some(answer)
}

fn independent_calldataload<H: revm::interpreter::Host + ?Sized>(c: Ictx<'_,H>) -> Res {
    // The three words of SwapParams start at byte 196 and end just before 292.
    // Reject any overlapping 32-byte load, including unaligned reads.
    if !c.interpreter.stack.peek(0).is_ok_and(|i| i <= U256::from(164) || i >= U256::from(292)) {
        return revm::interpreter::instructions::control::invalid(c);
    }
    revm::interpreter::instructions::system::calldataload(c)
}

fn exec_mode(m: &Mirror, from: Address, to: Address, data: &[u8], value: U256, ov: &[(Address, usize)], inspect_fee: bool) -> (bool, Vec<u8>, u64) {
    m.oog.set(false);
    if m.node {
        let mut o = serde_json::Map::new();
        for &(a, i) in ov {
            o.insert(a.to_string(), json!({ "code": helper(i) }));
        }
        for (&(a, s), v) in m.sov.borrow().iter() {
            let e = o.entry(a.to_string()).or_insert(json!({}));
            if s == BAL {
                e["balance"] = json!(format!("{:#x}", U256::from_be_bytes(v.0)));
            } else {
                e["stateDiff"][s.to_string()] = json!(v);
            }
        }
        // the same fees as revm's run below (`tx_fees`); the node takes the gas at that price from the sender first, so it is
        // added to the balance the call is to see
        let (bf, gp) = m.tx_fees();
        let held = o.get(&from.to_string()).and_then(|e| U256::from_str_radix(e["balance"].as_str()?.trim_start_matches("0x"), 16).ok());
        let bal = if !value.is_zero() { value * U256::from(2u8) } else { held.unwrap_or_else(|| m.balance(from)) };
        if !value.is_zero() || gp > 0 {
            o.entry(from.to_string()).or_insert(json!({}))["balance"] = json!(format!("{:#x}", bal + U256::from(GAS) * U256::from(gp)));
        }
        let bo = json!({"number": format!("{:#x}", m.ctx.n), "time": format!("{:#x}", m.ctx.ts), "baseFeePerGas": format!("{bf:#x}")});
        let r = node_call(m.rpc, "eth_call", json!([{"from": from, "to": to, "data": hex::encode_prefixed(data), "value": format!("{value:#x}"), "gas": format!("{GAS:#x}"), "gasPrice": format!("{gp:#x}")}, hexn(m.h.n), o, bo]));
        return match r {
            Ok(v) => (true, hex::decode(v.as_str().unwrap_or("0x")).unwrap_or_default(), 0),
            // a node that keeps failing is unknown state (None, never "reverts")
            Err(e) if transient(&e) => {
                m.fail();
                (false, vec![], 0)
            }
            Err(e) if !e.contains("revert") => {
                m.oog.set(e.contains("gas"));
                (false, vec![], 0)
            }
            Err(e) => (false, serde_json::from_str::<serde_json::Value>(&e).ok().and_then(|e| hex::decode(e["data"].as_str()?).ok()).unwrap_or_default(), 0),
        };
    }
    *m.ov.borrow_mut() = ov.to_vec();
    let h = m.ctx;
    let mut evm = Context::mainnet()
        .with_db(WrapDatabaseRef(m))
        .modify_cfg_chained(|c| {
            c.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
            c.chain_id = CHAIN;
            c.disable_nonce_check = true;
            c.disable_balance_check = true;
            c.disable_base_fee = true;
            c.disable_eip3607 = true;
            c.disable_block_gas_limit = true;
            c.disable_fee_charge = true;
            c.disable_eip7623 = true;
            c.tx_gas_limit_cap = Some(u64::MAX);
            c.limit_contract_code_size = Some(usize::MAX);
        })
        .modify_block_chained(|b| {
            b.number = U256::from(h.l1);
            b.timestamp = U256::from(h.ts);
            b.gas_limit = u64::MAX;
            b.basefee = m.tx_fees().0;
            // (what a contract sees in a real transaction here: the sequencer as coinbase, prevrandao 1 (read from our
            // node 2026-11-17). revm's zeros are how hook 0x896ef4E0 tells a simulation from a transaction: it then adds
            // 18,000 times the pool's liquidity inside beforeSwap, owes the manager for it and the lock never settles:
            // 265,705 phantom programs in a day through a pool that really holds $21 of ETH)
            b.beneficiary = alloy_primitives::address!("A4b000000000000000000073657175656e636572");
            b.prevrandao = Some(B256::with_last_byte(1));
        })
        .build_mainnet()
        .with_precompiles(ArbPrecompiles::new(SpecId::OSAKA, h.n));
    let t = evm.instruction.instruction_table_mut();
    t[0x20] = revm::interpreter::Instruction::new(keccak_rec);
    (t[0x40], t[0x42], t[0x43]) = (revm::interpreter::Instruction::new(blockhash_rec), revm::interpreter::Instruction::new(timestamp_rec), revm::interpreter::Instruction::new(number_rec));
    (t[0x3a], t[0x48]) = (revm::interpreter::Instruction::new(gasprice_rec), revm::interpreter::Instruction::new(basefee_rec));
    PRE.with(|p| p.borrow_mut().clear());
    if inspect_fee {
        use revm::interpreter::{Instruction, instructions::control::invalid};
        for (opcode, op) in t.iter_mut().enumerate() {
            // Branches can vary with storage or time. Only the path actually executed in
            // this context qualifies. Memory has no external input besides checked loads.
            if !matches!(opcode, 0x00..=0x20 | 0x33..=0x36 | 0x42 | 0x50..=0x54 |
                0x56..=0x59 | 0x5b | 0x5e..=0x9f | 0xf3 | 0xfd) {
                *op = Instruction::new(invalid);
            }
        }
        t[0x35] = Instruction::new(independent_calldataload);
    }
    let tx = TxEnv { caller: from, kind: TxKind::Call(to), data: data.to_vec().into(), value, gas_limit: GAS, chain_id: Some(CHAIN), gas_price: m.tx_fees().1 as u128, ..Default::default() };
    let r = evm.transact(tx);
    m.ov.borrow_mut().clear();
    if let Ok(rs) = &r {
        WRITES.with(|w| {
            if let Some(v) = w.borrow_mut().as_mut() {
                v.extend(rs.state.iter().flat_map(|(a, acc)| acc.storage.iter().filter(|x| x.1.is_changed()).map(|(k, v)| (*a, B256::from(*k), B256::from(v.present_value)))));
            }
        });
    }
    match r.map(|r| r.result) {
        Ok(ExecutionResult::Success { output, gas, .. }) => (true, output.into_data().to_vec(), gas.tx_gas_used()),
        Ok(ExecutionResult::Revert { output, gas, .. }) => (false, output.to_vec(), gas.tx_gas_used()),
        Ok(ExecutionResult::Halt { gas, reason, .. }) => {
            if std::env::var("QDEBUG").is_ok() {
                eprintln!("revm halt: {reason:?} to {to}");
            }
            m.oog.set(matches!(reason, revm::context::result::HaltReason::OutOfGas(_)));
            (false, vec![], gas.tx_gas_used())
        }
        Err(e) => {
            if std::env::var("QDEBUG").is_ok() {
                eprintln!("revm error: {e:?}");
            }
            (false, vec![], 0)
        }
    }
}

pub fn view(m: &Mirror, to: Address, d: Vec<u8>) -> Option<Vec<u8>> {
    let (ok, r, _) = exec(m, DEAD, to, &d, &[]);
    (ok && r.len() >= 32).then_some(r)
}

/// Where `who`'s balance of ERC20 `t` is stored, per pair: of the slots balanceOf(who) reads (on revm), the one that,
/// set to a value, makes balanceOf return that value. None where balances are not stored as such (shares, rebasing).
pub fn bal_slot(m: &Mirror, t: Address, who: Address) -> Option<(Address, B256)> {
    static S: OnceLock<std::sync::Mutex<HashMap<(Address, Address), Option<(Address, B256)>>>> = OnceLock::new();
    let s = S.get_or_init(Default::default);
    if let Some(&r) = s.lock().unwrap().get(&(t, who)) {
        return r;
    }
    let mut r = Mirror::new(m.g, m.rpc, m.h, m.code);
    r.defer = m.defer;
    let bal = || view(&r, t, cd("balanceOf(address)", &[aw(who)])).map(|v| wd(&v, 0));
    *r.log.borrow_mut() = Some(vec![]);
    let hit = bal().and_then(|_| {
        let reads = r.log.borrow_mut().take().unwrap_or_default();
        let v = U256::from(0x5eed_f00du64) << 64usize;
        reads.into_iter().rev().map(|(a, k, _)| (a, k)).filter(|&(_, k)| k != BAL).find(|&key| {
            r.sov.borrow_mut().insert(key, B256::from(v));
            let ok = bal() == Some(v);
            r.sov.borrow_mut().remove(&key);
            ok
        })
    });
    if r.fails.get() > 0 {
        m.fails.set(m.fails.get() + r.fails.get());
        m.miss.set(true);
        m.missed.borrow_mut().extend(r.missed.take());
        m.missed_code.borrow_mut().extend(r.missed_code.take());
        return None;
    }
    s.lock().unwrap().insert((t, who), hit);
    hit
}

const USDG: Address = address!("5fc5360d0400a0fd4f2af552add042d716f1d168");
const USDG_IMPL_SLOT: B256 = alloy_primitives::b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// The deployed USDG proxy delegates through its ERC-1967 implementation slot. Its audited
/// balanceOf getter returns the low 64 bits of the account's word in mapping 1.
fn usdg_word(m: &Mirror, who: Address) -> Option<(B256, U256)> {
    if m.discover.get() || m.code_hash(USDG)? != alloy_primitives::b256!("864cc9ad53b338b82da1f7cab85ab0b3d5c8861acb422b6fec63cf36234f36a6") {
        return None;
    }
    let implementation = Address::from_word(m.get(USDG, USDG_IMPL_SLOT)?);
    let (base, packed) = metric::twap::erc20_balance_layout(m.code_hash(implementation)?)?;
    if !packed || base != 1 { return None; }
    let k = key64(aw(who), n(base));
    Some((k, m.get(USDG, k)?.into()))
}

/// A funded V4 test may override only the account balance. Preserve the other packed fields
/// and reject an amount its deployed getter cannot represent.
pub(crate) fn funded_token_word(m: &Mirror, token: Address, who: Address, x: U256) -> Option<((Address,B256),B256)> {
    if token == USDG {
        let amount = u64::try_from(x).ok()?;
        let (key, stored) = usdg_word(m, who)?;
        return Some(((token, key), B256::from((stored & !U256::from(u64::MAX)) | U256::from(amount))));
    }
    Some((bal_slot(m, token, who)?, B256::from(x)))
}

type BalLayout = ((Address, B256), Vec<(Address, B256, B256)>);

/// Fast storage-backed `token.balanceOf(who)` for ERC-20 tokens (plain mappings and EIP-1967 proxies like USDC):
/// learns once per `(token, who)` the balance slot plus any auxiliary guard slots (e.g. proxy implementation slot)
/// read by `balanceOf(who)`. On subsequent calls reads storage directly (~30 ns, zero revm/exec/SHARED mutex);
/// falls back to `view(balanceOf)` if any guard slot changes or the token is non-plain (e.g. rebasing).
pub fn token_balance_fast(m: &Mirror, token: Address, who: Address) -> Option<U256> {
    let fallback = || {
        let mut d = [0u8; 36];
        d[..4].copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
        d[16..].copy_from_slice(who.as_slice());
        view(m, token, d.to_vec()).map(|r| wd(&r, 0))
    };
    if m.node || m.discover.get() || !m.ov.borrow().is_empty() || !m.sov.borrow().is_empty() {
        return fallback();
    }
    if token == USDG {
        return usdg_word(m, who).map(|(_, word)| word & U256::from(u64::MAX)).or_else(fallback);
    }
    static LAYOUT: OnceLock<std::sync::Mutex<HashMap<(Address, Address), Option<BalLayout>>>> = OnceLock::new();
    let map = LAYOUT.get_or_init(Default::default);
    let cached = map.lock().unwrap().get(&(token, who)).cloned();
    let layout = match cached {
        Some(l) => l,
        None => {
            let mut r = Mirror::new(m.g, m.rpc, m.h, m.code);
            r.defer = m.defer;
            let bal = || view(&r, token, cd("balanceOf(address)", &[aw(who)])).map(|v| wd(&v, 0));
            *r.log.borrow_mut() = Some(vec![]);
            let (first, bits) = clocked(bal);
            let reads = r.log.borrow_mut().take().unwrap_or_default();
            if r.fails.get() > 0 {
                return fallback();
            }
            let hit = if bits == 0 && first.is_some() {
                let mut uniq: Vec<(Address, B256, B256)> = Vec::new();
                for (a, k, v) in reads {
                    if !uniq.iter().any(|x| x.0 == a && x.1 == k) {
                        uniq.push((a, k, v));
                    }
                }
                let v1 = U256::from(0x5eed_f00du64) << 64usize;
                let v2 = U256::from(0x1234_5678u64) << 64usize;
                uniq.iter().rev().copied().find(|&(a, k, _)| {
                    if k == BAL {
                        return false;
                    }
                    r.sov.borrow_mut().insert((a, k), B256::from(v1));
                    let ok1 = bal() == Some(v1);
                    r.sov.borrow_mut().insert((a, k), B256::from(v2));
                    let ok2 = ok1 && bal() == Some(v2);
                    r.sov.borrow_mut().remove(&(a, k));
                    ok2
                }).map(|(ba, bk, _)| {
                    let guards: Vec<(Address, B256, B256)> = uniq.into_iter().filter(|&(a, k, _)| (a, k) != (ba, bk) && k != BAL).collect();
                    ((ba, bk), guards)
                })
            } else {
                None
            };
            if r.fails.get() > 0 {
                return fallback();
            }
            map.lock().unwrap().insert((token, who), hit.clone());
            hit
        }
    };
    let Some(((ba, bk), guards)) = layout else { return fallback() };
    let f0 = m.fails.get();
    for (ga, gk, gv) in guards {
        let cur = B256::from(m.read(ga, gk));
        if m.fails.get() > f0 {
            return None;
        }
        if cur != gv {
            return fallback();
        }
    }
    let val = m.read(ba, bk);
    (m.fails.get() == f0).then_some(val)
}

/// A word `balanceOf(who)` reads that, set to a large value, gives `who` a large balance of `t` (2^64 units or more, above
/// what it holds): where the balance is no word of its own (a reflection token's rOwned: balance = r / rate). The word
/// and that value; only to fund a payer in a simulation, never as an amount.
pub fn fund_slot(m: &Mirror, t: Address, who: Address) -> Option<((Address, B256), B256)> {
    static S: OnceLock<std::sync::Mutex<HashMap<(Address, Address), Option<((Address, B256), B256)>>>> = OnceLock::new();
    let s = S.get_or_init(Default::default);
    if let Some(&r) = s.lock().unwrap().get(&(t, who)) {
        return r;
    }
    let mut r = Mirror::new(m.g, m.rpc, m.h, m.code);
    r.defer = m.defer;
    let bal = || view(&r, t, cd("balanceOf(address)", &[aw(who)])).map(|v| wd(&v, 0));
    *r.log.borrow_mut() = Some(vec![]);
    let hit = bal().and_then(|b0| {
        let reads = r.log.borrow_mut().take().unwrap_or_default();
        reads.into_iter().rev().map(|(a, k, _)| (a, k)).filter(|&(_, k)| k != BAL).find_map(|key| {
            [255usize, 224, 192, 160, 128].into_iter().find_map(|e| {
                let v = B256::from(U256::from(1u8) << e);
                r.sov.borrow_mut().insert(key, v);
                let ok = bal().is_some_and(|b| b > b0 && b >= U256::from(1u8) << 64usize);
                r.sov.borrow_mut().remove(&key);
                ok.then_some((key, v))
            })
        })
    });
    if r.fails.get() > 0 {
        m.fails.set(m.fails.get() + r.fails.get());
        m.miss.set(true);
        m.missed.borrow_mut().extend(r.missed.take());
        m.missed_code.borrow_mut().extend(r.missed_code.take());
        return None;
    }
    s.lock().unwrap().insert((t, who), hit);
    hit
}

fn near(a: U256, x: U256) -> bool {
    a <= x && a >= x - x / U256::from(1_000_000u32)
}

fn full(r: &[u8], zf: bool, x: U256) -> Option<U256> {
    let v = U256::from_be_slice(r.get(..32).filter(|_| r.len() == 32)?);
    let (i, o) = (half(v, zf), half(v, !zf));
    (i < 0 && U256::from(i.unsigned_abs()) == x && o >= 0).then(|| U256::from(o as u128))
}

fn neg(d: &[u8], k: usize) -> Option<U256> {
    let v = U256::from_be_slice(d.get(k * 32..k * 32 + 32)?);
    (v.bit(255) || v.is_zero()).then(|| U256::ZERO.wrapping_sub(v))
}

pub fn half(v: U256, high: bool) -> i128 {
    let l = (if high { v >> 128usize } else { v }).into_limbs();
    ((l[1] as u128) << 64 | l[0] as u128) as i128
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Info {
    pub shape: u8,
    pub fee: (u64, u64),
    pub aux: Address,
    pub ok: bool,
    pub native: bool,
    pub port: bool,
    pub lay: u8,
}

thread_local! {
    /// the pool this thread computes for (`at`): a panic isolates exactly it (state/panics.tsv), or nothing
    pub static CUR: std::cell::Cell<Option<(Address, B256)>> = const { std::cell::Cell::new(None) };
}

/// While the guard lives this thread computes for pool p (nested guards restore the outer pool).
pub struct At(Option<(Address, B256)>);
impl Drop for At {
    fn drop(&mut self) {
        CUR.with(|c| c.set(self.0));
    }
}
pub fn at(p: &Pool) -> At {
    At(CUR.with(|c| c.replace(Some((p.addr, p.id)))))
}

/// A native pool's largest active liquidity (M2-PROOF.md E4): over all its ranges, and over the ranges a swap going down
/// (`side[0]`) or up (`side[1]`) can enter from the range the price was in when scanned (that range counts for both).
/// The sides hold while the pool's tick stays in that range, `at` = [its lower tick, its upper tick).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Lmax {
    pub all: f64,
    pub side: [f64; 2],
    pub at: [i32; 2],
}

impl Lmax {
    /// The largest liquidity a swap can meet from tick `t`, going down (`zf`) or up: its side's while the pool is in the
    /// range scanned, any range's otherwise.
    pub fn toward(&self, zf: bool, t: i32) -> f64 {
        if t >= self.at[0] && t < self.at[1] { self.side[!zf as usize] } else { self.all }
    }
}

/// The largest liquidity of the ranges at or below, and at or above, the range holding `tick` (that range counts for
/// both), and that range's ticks [lower, upper), from the initialized ticks in ascending order with their nets: the
/// liquidity of the range ending at a tick is the sum of the nets below it.
pub fn sides(ticks: &[i64], nets: &[i128], tick: i32) -> Option<([i128; 2], [i32; 2])> {
    let (mut l, mut side, mut at) = (0i128, [0i128; 2], [i32::MIN, i32::MAX]);
    for (k, (&t, &v)) in ticks.iter().zip(nets).enumerate() {
        if t > tick as i64 {
            (side[1], at[1]) = (side[1].max(l), at[1].min(t as i32));
        } else {
            at[0] = t as i32;
        }
        if k > 0 && ticks[k - 1] <= tick as i64 {
            side[0] = side[0].max(l);
        }
        l = l.checked_add(v)?;
    }
    Some((side, at))
}

#[inline]
fn key64(a: [u8; 32], b: [u8; 32]) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&a);
    buf[32..].copy_from_slice(&b);
    keccak256(buf)
}

/// Largest active liquidity over all price ranges of a V3/V4 pool (and on each side of its price, `Lmax`), and the most of
/// each token its ranges hold, from its tick bitmap and ticks in the mirror (M2-PROOF.md E4, E6): every word of the range,
/// exact inside a span (A1), any other read like any slot (fetched, or a miss). None on a miss, or when the ticks do not
/// add up to zero and to the pool's current liquidity.
pub fn lmax(m: &Mirror, p: &Pool, f: &Info) -> Option<(Lmax, [f64; 2])> {
    let _at = at(p);
    let key = |k: i64, base: U256| key64(int(k), w(base));
    let (s0, lq, tb, tt, ts) = if p.fam == Fam::V4 {
        let st = U256::from_be_bytes(key64(p.id.0, n(6)).0);
        (B256::from(st), B256::from(st + U256::from(3u8)), st + U256::from(5u8), st + U256::from(4u8), wd(&p.arg(1).0, 0).saturating_to::<i64>())
    } else {
        (B256::ZERO, B256::from(U256::from(4 + f.lay)), U256::from(6 + f.lay), U256::from(5 + f.lay), f.fee.1 as i64)
    };
    let ts = ts.max(1);
    discovered(m, || {
        m.miss.set(false);
        let (head0, head1) = (m.read(p.addr, s0), m.read(p.addr, lq));
        let tick = (((head0 >> 160usize) & U256::from(0xffffffu32)).to::<u32>() << 8) as i32 >> 8;
        let liq = (head1 & ((U256::from(1u8) << 128usize) - U256::from(1u8))).to::<u128>() as i128;
        let mut ticks: Vec<i64> = vec![];
        for wp in (-887272i64).div_euclid(ts) >> 8..=887272i64.div_euclid(ts) >> 8 {
            let wv = m.word(p.addr, tb, wp);
            ticks.extend((0..256usize).filter(|&b| wv.bit(b)).map(|b| (wp * 256 + b as i64) * ts));
        }
        let nets: Vec<U256> = ticks.iter().map(|&t| m.read(p.addr, key(t, tt))).collect();
        if m.miss.get() {
            return None;
        }
        if ticks.iter().any(|t| t.abs() > 887272) {
            return None;
        }
        use alloy_primitives::U512;
        let (mut l, mut most, mut here, mut cap) = (0i128, 0i128, None, [U512::ZERO; 2]);
        let (side, at) = sides(&ticks, &nets.iter().map(|&v| half(v, true)).collect::<Vec<_>>(), tick)?;
        for (k, (&t, &v)) in ticks.iter().zip(&nets).enumerate() {
            if t > tick as i64 && here.is_none() {
                here = Some(l);
            }
            // what each range can pay out over the whole profile, whatever the current price (so still an upper
            // bound after any swap; only a liquidity event changes it): from its encoded tick prices a < b, token0
            // L Q (b - a) / (a b) and token1 L (b - a) / Q, each rounded up, summed in integers
            if k > 0 && l > 0 {
                let (a, b) = (U512::from(crate::native::sqrt_at(ticks[k - 1] as i32)), U512::from(crate::native::sqrt_at(t as i32)));
                let ld = U512::from(l as u128) * (b - a);
                cap[0] = cap[0].saturating_add((ld << 96usize).div_ceil(a * b));
                cap[1] = cap[1].saturating_add(ld.div_ceil(U512::from(1u8) << 96usize));
            }
            l = l.checked_add(half(v, true))?;
            most = most.max(l);
        }
        let up = |x: U512| crate::search::fup(x.saturating_to::<U256>());
        let fu = |x: i128| crate::search::fup(U256::from(x as u128));
        (l == 0 && here.unwrap_or(l) == liq).then_some((Lmax { all: fu(most), side: [fu(side[0]), fu(side[1])], at }, [up(cap[0]), up(cap[1])]))
    })
}

/// Whether a V4 hook can only choose the LP fee or revert (M2-PROOF.md E2): no swap-delta flags (bits 3 and 2), and no
/// instruction in its code can call, delegate, create or self-destruct (a linear scan skipping PUSH data sees every
/// instruction a jump can reach, since jumps land only on JUMPDESTs at instruction boundaries; data read as code only adds
/// false alarms). Such a hook cannot touch the pool or the swapper's amounts, so the fee-free curve bounds its pool. Cached per hook.
pub fn fee_only(m: &Mirror, hook: Address) -> bool {
    static C: std::sync::OnceLock<std::sync::RwLock<HashMap<Address, bool>>> = std::sync::OnceLock::new();
    let c = C.get_or_init(Default::default);
    if let Some(&v) = c.read().unwrap().get(&hook) {
        return v;
    }
    let flags = u16::from_be_bytes([hook.0[18], hook.0[19]]) & 0x3fff;
    let Some(code) = m.code(hook).filter(|c| !c.is_empty()) else { return false };
    let mut i = 0;
    let mut ok = flags & 0b1100 == 0;
    while ok && i < code.len() {
        let o = code[i];
        ok = !matches!(o, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff);
        i += 1 + if (0x60..=0x7f).contains(&o) { (o - 0x5f) as usize } else { 0 };
    }
    c.write().unwrap().insert(hook, ok);
    ok
}

/// A native V3/V4 pool's output bound (M2-PROOF.md, E4): the rate after fee at the first liquid price on the way (a swap
/// crosses empty ranges for free) and, with the largest liquidity `lm`, curvature 1/D, D the output-side virtual reserve
/// of a constant-product pool holding `lm` from that price (0 without `lm`: the straight line). Rate 0: no liquidity that
/// way, the swap pays nothing. Fee-free unless `fee` (a hook that sets the fee per swap, E2).
pub fn curve(m: &Mirror, p: &Pool, f: &Info, zf: bool, lm: Option<Lmax>, fee: bool) -> Option<(f64, f64)> {
    cl_with(m, p, f, zf, |c| {
        use crate::search::{dn, fdn, fup, up};
        let lm = lm.map(|x| x.toward(zf, c.tick));
        let Some(s) = crate::native::liquid_from(c, zf)? else { return Some((0.0, 0.0)) };
        // the price bracketed by its encoded sqrt (dividing by 2^96 is exact), every step outward: rate up,
        // curvature down
        let (hi, lo) = (fup(s) / 79228162514264337593543950336.0, fdn(s) / 79228162514264337593543950336.0);
        let g = if fee { up(1.0 - dn(c.fee as f64 / 1e6)) } else { 1.0 };
        let l = lm.filter(|&l| l > 0.0);
        (lo > 0.0).then(|| if zf { (up(g * up(hi * hi)), l.map_or(0.0, |l| dn(1.0 / up(hi * l)))) } else { (up(g / dn(lo * lo)), l.map_or(0.0, |l| dn(lo / l))) })
    })
}

/// A pool with a position of `add` liquidity put in for the swap at its current price (a hook's just-in-time range,
/// `ports::adds_liquidity`): the fee-free curve from the current price itself (the added range can make it the first
/// liquid one: never a lower rate than `curve`'s, which starts at the first liquid price on the way) with the largest
/// liquidity `lm.all + add` (E4 on the profile with the position in: no range holds more). None without `lm`.
pub fn curve_jit(m: &Mirror, p: &Pool, f: &Info, zf: bool, lm: Option<Lmax>, add: f64) -> Option<(f64, f64)> {
    use crate::search::{dn, fdn, fup, up};
    let l = up(lm?.all + add.max(0.0));
    cl_with(m, p, f, zf, |c| {
        if !(l > 0.0) {
            return Some((0.0, 0.0));
        }
        let (hi, lo) = (fup(c.sqrt) / 79228162514264337593543950336.0, fdn(c.sqrt) / 79228162514264337593543950336.0);
        (lo > 0.0).then(|| if zf { (up(hi * hi), dn(1.0 / up(hi * l))) } else { (up(1.0 / dn(lo * lo)), dn(lo / l)) })
    })
}

/// A native V3/V4 pool's liquid ranges on a swap's way as output pieces (`native::pieces`, M2-PROOF.md E12); None on a miss.
pub fn cl_pieces(m: &Mirror, p: &Pool, f: &Info, zf: bool, lm: Option<Lmax>, fee: bool, n: usize) -> Option<Vec<[f64; 3]>> {
    m.miss.set(false);
    cl_with(m, p, f, zf, |c| crate::native::pieces(c, zf, lm.map(|x| x.toward(zf, c.tick)), fee, n)).filter(|_| !m.miss.get())
}

fn lim(zf: bool) -> U256 {
    if zf { U256::from(4295128740u64) } else { U256::from_str_radix("1461446703485210103287273052203988822378723970341", 10).unwrap() }
}

pub(crate) fn cl_quote(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Option<U256> {
    cl_with(m, p, f, zf, |c| crate::native::swap(c, zf, x))
}

/// A native pool's exact output with the slope and curvature just after x (`quote_d`'s).
pub(crate) fn cl_local(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Option<(U256, f64, f64)> {
    cl_with(m, p, f, zf, |c| crate::native::local(c, zf, x))
}

/// A native V3/V4 pool's swap as SwapSegments with their proven bounds (native::segments), at its stored fee or, V4, at
/// LP fee `lp` (a hook's override; the protocol fee added as the PoolManager adds it). `Segments::kept` gives the share
/// forms of hooks and token rules, `upto` their caps. None on a miss, or without liquidity that way.
#[allow(dead_code)] // (the first pass will call it)
pub fn cl_segments(m: &Mirror, p: &Pool, f: &Info, zf: bool, lp: Option<u32>) -> Option<crate::native::segments::Segments> {
    m.miss.set(false);
    cl_segments_jit(m, p, f, zf, lp, None)
}

/// `cl_segments` with a position of liquidity added for the swap (`v4_jit`'s: a hook's just-in-time range); a miss
/// before it (not reset here) is a miss of it too.
pub fn cl_segments_jit(m: &Mirror, p: &Pool, f: &Info, zf: bool, lp: Option<u32>, jit: Option<(i128, i32, i32)>) -> Option<crate::native::segments::Segments> {
    cl_at(m, p, f, zf, lp, jit, |c| crate::native::segments::segments(c, zf, 10_000)).filter(|_| !m.miss.get())
}

/// `cl_at` for a pool running V3 math in another layout (`ports::segments`: clpools' kinds): its slot0 word and
/// liquidity, the mapping bases of its ticks (`tt`) and bitmap (`tb`), fee and spacing, as its port reads them.
#[allow(clippy::too_many_arguments, dead_code)]
pub fn cl_layout<T>(m: &Mirror, p: &Pool, s0: U256, liq: U256, tt: U256, tb: U256, fee: u32, ts: i32, run: impl FnOnce(&crate::native::Cl) -> Option<T>) -> Option<T> {
    let _at = at(p);
    let key = |k: i64, base: U256| key64(int(k), w(base));
    let word = |wp: i32| m.word(p.addr, tb, wp as i64);
    let gap = |wp: i32, up: bool| m.gap(p.addr, tb, wp as i64, up).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let net = |t: i32| half(m.read(p.addr, key(t as i64, tt)), true);
    let tick = ((((s0 >> 160usize) & U256::from(0xffffffu32)).to::<u32>() << 8) as i32) >> 8;
    let sqrt = s0 & ((U256::from(1u8) << 160usize) - U256::from(1u8));
    (!sqrt.is_zero() && fee < 1_000_000).then_some(())?;
    run(&crate::native::Cl { sqrt, tick, liq, fee, ts: ts.max(1), v4: false, word: &word, net: &net, gap: Some(&gap) })
}

/// Hop inputs at which a native CL swap of `x` starts crossing each initialized tick.
/// Initialized ticks a native CL swap of `x` crosses.
pub fn cl_ticks(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Vec<i32> {
    cl_with(m, p, f, zf, |c| Some(crate::native::crossed(c, zf, x))).unwrap_or_default()
}

/// Liquidity-moving steps of a native CL swap of `x` (its rounding: 3 units each at most, native::steps).
pub fn cl_steps(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Option<usize> {
    cl_with(m, p, f, zf, |c| crate::native::steps(c, zf, x))
}

pub fn cl_cross(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Vec<U256> {
    cl_with(m, p, f, zf, |c| Some(crate::native::crossings(c, zf, x))).unwrap_or_default()
}

/// A native CL hop's global supporting line (a, d) of its output at input x (native::anchor); None on a miss.
pub fn cl_line(m: &Mirror, p: &Pool, f: &Info, zf: bool, x: U256) -> Option<(f64, f64)> {
    m.miss.set(false);
    // The trace is adverse only strictly inside the price limits (MIN_SQRT + 1 < price going down,
    // price < MAX_SQRT - 1 going up)
    let (lo, hi) = (U256::from(4295128739u64), U256::from_str_radix("1461446703485210103287273052203988822378723970342", 10).ok()?);
    cl_with(m, p, f, zf, |c| if zf && lo + U256::from(1u8) < c.sqrt || !zf && c.sqrt < hi - U256::from(1u8) { crate::native::anchor(c, zf, x) } else { None }).filter(|_| !m.miss.get())
}

/// Deployment pins, on Robinhood Chain: the Uniswap V3 pool 0x28db..6778 (22,142 bytes; its factory's CREATE2 with
/// the canonical init code hash, and its code equal to Arbitrum's pinned pool 0xc31e..a443 outside the 27 immutable words:
/// checked 2026-11-14) whose immutable words hold, by key, 0 the pool itself, 1 its factory, 2 token0, 3 token1, 4 fee,
/// 5 tickSpacing, 6 maxLiquidityPerTick; and the V4 PoolManager 0x8366..0951 (24,009 bytes, equal to Arbitrum's pinned
/// one but for its one immutable, its own address).
const V3_REF: Address = address!("28db1f2ecc4dc0e1c9e4a4a7c7e18c6eca246778");
const V3_REF_HASH: B256 = B256::new(hex!("42aa7b58581f3defee48869c45665e7c176b020852874bce47b22afcccce414f"));
/// Deployed template: the PancakeSwap V3 pool 0x0e8f..9eab (runtime keccak 0x0bb0..5d13, 22,962 bytes, layout 1:
/// slot0 spills into slot 1), its 34 immutable words keyed as above (no word for the pool itself)
const PCS_REF: Address = address!("0e8fcea6153205e3a3a184b0613578c3d1729eab");
const PCS_REF_HASH: B256 = B256::new(hex!("0bb0759a62b9d540fe44956172af88417540b13bcdb57c052a761ef6f2475d13"));
const PCS_IMM: [(usize, u8); 34] = [(2324, 2), (3249, 5), (3488, 4), (4884, 3), (5186, 2), (6983, 4), (7038, 4), (7120, 2), (7169, 3), (8194, 2), (8296, 3), (8563, 6), (8694, 1), (8735, 1), (9074, 2), (9208, 3), (10453, 1), (10494, 1), (10915, 1), (10960, 1), (11001, 1), (11241, 5), (11277, 3), (11313, 4), (11776, 4), (11842, 4), (11913, 4), (11984, 4), (16564, 2), (16893, 3), (20173, 6), (20228, 6), (20280, 5), (20330, 5)];
const V3_IMM: [(usize, u8); 27] = [(2258, 2), (3072, 5), (3311, 4), (4551, 3), (4853, 2), (6603, 4), (6658, 4), (6740, 2), (6789, 3), (7822, 2), (7924, 3), (8174, 6), (8315, 1), (8829, 1), (9150, 2), (9284, 3), (10457, 1), (10493, 5), (10529, 3), (10565, 4), (11259, 0), (15650, 2), (15979, 3), (19295, 6), (19350, 6), (19402, 5), (19452, 5)];
const V4_PM_HASH: B256 = B256::new(hex!("bd3881180b547f5fe817545743cfb4343e96b1bc6640dcd70c106b0066e95626"));

/// Whether runtime code can change no other contract: no CALL, CALLCODE, DELEGATECALL, CREATE, CREATE2 or SELFDESTRUCT at
/// any instruction execution can reach (STATICCALL only reads), so it writes its own storage alone. Instructions as the EVM
/// parses them (push data skipped); the trailing compiler metadata (its length in the last two bytes) is skipped only where
/// no execution reaches it: no JUMPDEST in it and a STOP, JUMP, RETURN, REVERT or INVALID right before it (review
/// 2026-11-07). Empty code (code can be deployed there later) and 0xEF code (Stylus, a delegation) are not.
/// `call_free` of a contract's code, remembered by its hash (a frame guard asks at every bound).
pub fn free_code(m: &Mirror, a: Address) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<HashMap<B256, bool>>> = std::sync::OnceLock::new();
    let Some(c) = m.code_get(a) else { return false };
    *SEEN.get_or_init(Default::default).lock().unwrap().entry(c.0).or_insert_with(|| call_free(&c.1.original_bytes()))
}

pub fn call_free(code: &[u8]) -> bool {
    if code.first().is_none_or(|&b| b == 0xef) {
        return false;
    }
    let (mut at, mut i, n) = (vec![], 0, code.len());
    while i < n {
        at.push(i);
        i += 1 + if (0x60..=0x7f).contains(&code[i]) { (code[i] - 0x5f) as usize } else { 0 };
    }
    let mut end = n;
    if n > 2 {
        let ml = u16::from_be_bytes([code[n - 2], code[n - 1]]) as usize;
        if ml + 2 < n && matches!(code[n - 2 - ml], 0xa1..=0xa3) {
            let t = n - 2 - ml;
            let k = at.partition_point(|&s| s < t);
            if k > 0 && at[k - 1] + 1 == t && matches!(code[t - 1], 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe) && !at[k..].iter().any(|&s| code[s] == 0x5b) {
                end = t;
            }
        }
    }
    at.iter().take_while(|&&s| s < end).all(|&s| !matches!(code[s], 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xff))
}

/// The swap frame of a pinned PancakeSwap pool (R16: its LM pool is called during swaps): no LM pool, or one whose code
/// is `call_free` (it can only write its own storage: no other pool or balance moves). Read each time (the factory owner
/// can set another LM pool); any other template: true.
pub fn frame_cl(m: &Mirror, p: &Pool, f: &Info) -> bool {
    let _at = at(p);
    if p.fam != Fam::V3 || f.lay != 1 {
        return true;
    }
    m.miss.set(false);
    let lm = Address::from_word(m.read(p.addr, B256::from(U256::from(65544u32))).into());
    !m.miss.get() && (lm.is_zero() || m.code(lm).is_some_and(|c| call_free(&c)))
}

/// Whether a native CL pool runs a pinned template: a hookless V4 pool of the pinned PoolManager, or a V3 pool
/// whose code equals the pinned pool's outside the immutable words, each word what the constructor puts there (itself,
/// its tokens, fee, spacing, the spacing's maxLiquidityPerTick; any factory). None where a code is not in the mirror yet
/// (unknown, not "not pinned"). Each table word must follow a PUSH32 in the pinned code (a check of the table itself).
pub fn pinned_cl(m: &Mirror, p: &Pool, f: &Info) -> Option<bool> {
    let _at = at(p);
    match p.fam {
        // a hook is never called on a swap without its before/after-swap flags (bits 7, 6; their delta flags 3, 2 act only
        // through them): the pool swaps as a hookless one
        Fam::V4 if !(p.args.len() > 2 && [7, 6, 3, 2].iter().all(|&b| !U256::from_be_bytes(p.arg(2).0).bit(b))) => Some(false),
        Fam::V4 => Some(m.code_get(p.addr)?.0 == V4_PM_HASH),
        Fam::V3 if p.tokens.len() == 2 => {
            // the template whose layout the pool's model learned: Uniswap/Sushi (0) or PancakeSwap (1, and no LM pool, R16)
            let (at, hash, imm): (Address, B256, &[(usize, u8)]) = match f.lay {
                0 => (V3_REF, V3_REF_HASH, &V3_IMM),
                1 => (PCS_REF, PCS_REF_HASH, &PCS_IMM),
                _ => return Some(false),
            };
            let (c, r) = (m.code(p.addr)?, m.code(at)?);
            if c.len() != r.len() || keccak256(&r) != hash || !imm.iter().all(|&(o, _)| o > 0 && o + 32 <= r.len() && r[o - 1] == 0x7f) {
                return Some(false);
            }
            let mask = |v: &[u8]| {
                let mut v = v.to_vec();
                imm.iter().for_each(|&(o, _)| v[o..o + 32].fill(0));
                v
            };
            let ts = f.fee.1 as i64;
            let word = |o: usize| U256::from_be_slice(&c[o..o + 32]);
            let max_liq = || (1..=16384).contains(&ts).then(|| {
                let (lo, hi) = (-887272 / ts * ts, 887272 / ts * ts);
                U256::from(u128::MAX / ((hi - lo) / ts + 1) as u128)
            });
            Some(mask(&c) == mask(&r)
                && imm.iter().all(|&(o, k)| match k {
                    0 => word(o) == U256::from_be_slice(p.addr.as_slice()),
                    1 => true,
                    2 => word(o) == U256::from_be_slice(p.tokens[0].as_slice()),
                    3 => word(o) == U256::from_be_slice(p.tokens[1].as_slice()),
                    4 => word(o) == U256::from(f.fee.0),
                    5 => word(o) == U256::from(ts as u64),
                    _ => max_liq() == Some(word(o)),
                }))
        }
        _ => Some(false),
    }
}

fn cl_with<T>(m: &Mirror, p: &Pool, f: &Info, zf: bool, run: impl FnOnce(&crate::native::Cl) -> Option<T>) -> Option<T> {
    cl_at(m, p, f, zf, None, None, run)
}

/// A V4 pool's stored slot 0 (price, tick, protocol fee, LP fee) and its tick spacing.
pub fn v4_slot0(m: &Mirror, p: &Pool) -> U256 {
    m.read(p.addr, key64(p.id.0, n(6)))
}

/// A V4 pool's own math for an exact input at LP fee `lp` (pips; the protocol fee of slot 0 is added as the PoolManager
/// adds it), whatever its hook does: the core of a hooked pool's learned model, and of the tests that find it.
pub fn v4_at_fee(m: &Mirror, p: &Pool, zf: bool, x: U256, lp: u32) -> Option<U256> {
    cl_at(m, p, &Info::default(), zf, Some(lp), None, |c| crate::native::swap(c, zf, x))
}

/// A V4 pool's own math at its stored fee with a position of liquidity `l` over ticks [lo, hi) added for the swap (a
/// hook's just-in-time liquidity, added in beforeSwap and removed in afterSwap).
pub fn v4_jit(m: &Mirror, p: &Pool, zf: bool, x: U256, l: U256, lo: i32, hi: i32) -> Option<U256> {
    cl_at(m, p, &Info::default(), zf, None, Some((l.saturating_to::<i128>(), lo, hi)), |c| crate::native::swap(c, zf, x))
}

/// (`lp`: an LP fee in place of the stored one, V4 only; `jit`: a position added for the swap, V4 only)
fn cl_at<T>(m: &Mirror, p: &Pool, f: &Info, zf: bool, lp: Option<u32>, jit: Option<(i128, i32, i32)>, run: impl FnOnce(&crate::native::Cl) -> Option<T>) -> Option<T> {
    let _at = at(p);
    let key = |k: i64, base: U256| key64(int(k), w(base));
    let (a, base, s0, liq, fee, ts) = if p.fam == Fam::V4 {
        let st = U256::from_be_bytes(key64(p.id.0, n(6)).0);
        let s0 = m.read(p.addr, B256::from(st));
        let pf = ((s0 >> 184usize) & U256::from(0xffffffu32)).to::<u32>();
        let lp = lp.unwrap_or(((s0 >> 208usize) & U256::from(0xffffffu32)).to::<u32>());
        let pr = if zf { pf & 0xfff } else { pf >> 12 };
        let fee = if pr == 0 { lp } else { pr + lp - pr * lp / 1_000_000 };
        (p.addr, st, s0, m.read(p.addr, B256::from(st + U256::from(3u8))), fee, wd(&p.arg(1).0, 0).saturating_to::<i32>())
    } else {
        (p.addr, U256::ZERO, m.read(p.addr, B256::ZERO), m.read(p.addr, B256::from(U256::from(4 + f.lay))), f.fee.0 as u32, f.fee.1 as i32)
    };
    let mask = |v: U256, b: usize| v & ((U256::from(1u8) << b) - U256::from(1u8));
    let tick = (mask(s0 >> 160usize, 24).to::<u32>() << 8) as i32 >> 8;
    let (tb, tt) = if p.fam == Fam::V4 { (base + U256::from(5u8), base + U256::from(4u8)) } else { (U256::from(6 + f.lay), U256::from(5 + f.lay)) };
    let word = |wp: i32| m.word(a, tb, wp as i64);
    let gap = |wp: i32, up: bool| m.gap(a, tb, wp as i64, up).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let (jl, jlo, jhi) = jit.unwrap_or((0, 0, 0));
    let net = |t: i32| half(m.read(a, key(t as i64, tt)), true) + if t == jlo { jl } else if t == jhi { -jl } else { 0 };
    let liq = mask(liq, 128) + if jl > 0 && (jlo..jhi).contains(&tick) { U256::from(jl as u128) } else { U256::ZERO };
    let c = crate::native::Cl { sqrt: mask(s0, 160), tick, liq, fee, ts: ts.max(1), v4: p.fam == Fam::V4, word: &word, net: &net, gap: Some(&gap) };
    if c.sqrt.is_zero() || fee >= 1_000_000 {
        return None;
    }
    run(&c)
}

/// A pool's exact output. Outside defer mode the slots it needs are learned first: a pass reads unknown slots as zero
/// only to find which they are (its answer is discarded), they are fetched together, repeated while the path finds new
/// ones (3 times at most); then the quote runs on exact values, fetching anything still unknown one by one.
pub fn quote(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<U256> {
    if m.past() {
        return None;
    }
    let _at = at(p);
    discovered(m, || quote_once(m, p, f, i, j, x))
}

/// `run` on the mirror; outside defer mode first up to 3 discovery passes, unknown slots read as zero only to learn which
/// they are, then fetched together.
fn discovered<T>(m: &Mirror, run: impl Fn() -> T) -> T {
    if !m.defer && !m.discover.get() {
        for _ in 0..3 {
            m.discover.set(true);
            let _ = run();
            m.discover.set(false);
            let ks = m.found.take();
            if ks.is_empty() {
                break;
            }
            m.fetch_many(&ks);
        }
        // a cache filled during a pass holds values computed on guessed zeros
        m.fees.borrow_mut().clear();
    }
    run()
}

/// A minute's quotes of ported pools that their model did not answer and a simulation did (m2.log `port quotes
/// simulated`): how many, their microseconds, and those that then gave no output.
pub static PORT_SIM: [std::sync::atomic::AtomicU64; 3] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
/// Those simulations by where the quote was asked (`SITE`): outside a bound, then in a bound's samples, cap, certificate,
/// curves, tangent size, and after its curves.
pub static PORT_SIM_AT: [std::sync::atomic::AtomicU64; 7] = [const { std::sync::atomic::AtomicU64::new(0) }; 7];
thread_local! {
    /// Which part of a bound this thread is in (0: none), for `PORT_SIM_AT`.
    pub static SITE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}
/// `SITE` for a scope: the part it was in before comes back when this drops.
pub struct Site(u8);
impl Site {
    pub fn enter(k: u8) -> Site {
        Site(SITE.with(|s| s.replace(k)))
    }
    pub fn at(k: u8) {
        SITE.with(|s| s.set(k));
    }
}
impl Drop for Site {
    fn drop(&mut self) {
        SITE.with(|s| s.set(self.0));
    }
}

fn quote_once(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<U256> {
    if f.native {
        m.miss.set(false);
        return cl_quote(m, p, f, i < j, x).filter(|_| !m.miss.get());
    }
    if f.port
        && let Some(y) = crate::ports::quote_port(m, p, i, j, x)
    {
        return y;
    }
    m.left.set(m.quota.get());
    m.miss.set(false);
    m.src.set(3);
    let t = f.port.then(std::time::Instant::now);
    // the real swap through our executor where it applies, else the family's quote call
    let out = if !f.port && probe_empty_v4(m, p) {
        m.oog.set(false);
        None
    } else {
        crate::exec::reveal(m, p, f, i, j, x).unwrap_or_else(|| quote1(m, p, f, i, j, x))
    };
    if let Some(t) = t {
        PORT_SIM[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        PORT_SIM_AT[SITE.with(|s| s.get()) as usize % 7].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        PORT_SIM[1].fetch_add(t.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
        PORT_SIM[2].fetch_add(out.is_none() as u64, std::sync::atomic::Ordering::Relaxed);
    }
    let over = m.left.get() == 0 || m.miss.get();
    if over {
        m.src.set(4);
    }
    m.left.set(u32::MAX);
    out.filter(|_| !over)
}

/// Exact output with the local shape just after x: slope s and Moebius curvature k, y(x + d) ~ y + s d / (1 + k d).
/// Exact (real numbers) for constant-product and concentrated-liquidity math within the current range; NaN where unknown.
pub fn quote_d(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    quote_d_mode(m, p, f, i, j, x, false)
}

/// Solver-only fast quote_d: native CL uses `local_fast` (O(1) empty-word skipping, sound upper bound on exact EVM output).
pub fn quote_d_fast(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    quote_d_mode(m, p, f, i, j, x, true)
}

fn quote_d_mode(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256, fast: bool) -> Option<(U256, f64, f64)> {
    if m.past() {
        return None;
    }
    let _at = at(p);
    if f.native {
        m.miss.set(false);
        return cl_with(m, p, f, i < j, |c| if fast { crate::native::local_fast(c, i < j, x) } else { crate::native::local(c, i < j, x) }).filter(|_| !m.miss.get());
    }
    if f.port
        && let Some(y) = crate::ports::quote_d(m, p, i, j, x)
    {
        // (a port whose quotes are revm's gives its model's output here, a thousand times cheaper: under strict it is on
        // the hot path only with its checked curve, whose fee the pool was shown to charge at least (E13), so never below
        // revm's output: the solver's gate drops nothing revm would pass, and the plan is simulated on the deployed code.
        // Without strict, or in the background loop, the gate can drop a cycle where the model's fee is above the pool's)
        return y;
    }
    quote(m, p, f, i, j, x).map(|y| (y, f64::NAN, f64::NAN))
}

pub(crate) fn quote1(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<U256> {
    let (z, o) = (n(0), n(1));
    let (a, b) = (*p.tokens.get(i)?, *p.tokens.get(j)?);
    let zf = i < j;
    let flag = |c: bool| if c { o } else { z };
    let w0 = |d: Option<Vec<u8>>| d.map(|d| wd(&d, 0));
    let from = p.args.get(3).map(|x| Address::from_word(*x)).unwrap_or(DEAD);
    let out = match p.fam {
        // a pair reverts on a zero output (INSUFFICIENT_OUTPUT_AMOUNT)
        Fam::V2 if f.shape == 1 => w0(view(m, p.addr, cd("getAmountOut(uint256,address)", &[w(x), aw(a)]))).filter(|y| !y.is_zero()),
        Fam::V2 => {
            let r = view(m, p.addr, cd("getReserves()", &[]))?;
            let (ri, ro) = if zf { (wd(&r, 0), wd(&r, 1)) } else { (wd(&r, 1), wd(&r, 0)) };
            let xin = x * U256::from(f.fee.0);
            (xin * ro).checked_div(ri * U256::from(f.fee.1) + xin).filter(|y| !y.is_zero())
        }
        Fam::Kyber => {
            let r = view(m, p.addr, cd("getTradeInfo()", &[]))?;
            let (ro, vi, vo) = if zf { (wd(&r, 1), wd(&r, 2), wd(&r, 3)) } else { (wd(&r, 0), wd(&r, 3), wd(&r, 2)) };
            let e = U256::from(10u8).pow(U256::from(18u8));
            let xin = x * e.saturating_sub(wd(&r, 4)) / e;
            (xin * vo).checked_div(vi + xin).filter(|y| *y < ro && !y.is_zero())
        }
        Fam::Virtu => {
            let r = view(m, p.addr, cd("getBalances()", &[]))?;
            let fee = w0(view(m, p.addr, cd("fee()", &[])))?;
            let (bi, bo) = if zf { (wd(&r, 0), wd(&r, 1)) } else { (wd(&r, 1), wd(&r, 0)) };
            (x * fee * bo).checked_div(bi * U256::from(1000u16) + x * fee).filter(|y| !y.is_zero())
        }
        Fam::V3 | Fam::Grid => {
            let l = if p.fam == Fam::Grid { if zf { U256::from(989315u64) } else { U256::from_str_radix("1461300573427867316570072651998408279850435624080", 10).unwrap() } } else { lim(zf) };
            let d = if f.shape == 1 { cd("swap(address,int256,bool,uint160,bytes)", &[aw(DEAD), w(x), flag(zf), w(l), n(0xa0), z]) } else { cd("swap(address,bool,int256,uint160,bytes)", &[aw(DEAD), flag(zf), w(x), w(l), n(0xa0), z]) };
            let (_, r, _) = exec(m, QADDR, p.addr, &d, &[(QADDR, 2)]);
            (r.len() >= 64 && wd(&r, if zf { 0 } else { 1 }) == x).then(|| neg(&r, if zf { 1 } else { 0 })).flatten()
        }
        Fam::V4 => {
            let s = cd("swap((address,address,uint24,int24,address),(bool,int256,uint160),bytes)", &[aw(p.tokens[0]), aw(p.tokens[1]), p.arg(0).0, p.arg(1).0, p.arg(2).0, flag(zf), w(U256::ZERO.wrapping_sub(x)), w(lim(zf)), n(0x120), z]);
            let (_, r, _) = exec(m, from, p.addr, &lockdata("unlock(bytes)", p.addr, &s), &[(from, 0)]);
            full(&r, zf, x)
        }
        Fam::PcsCl | Fam::PcsBin => {
            let key = [aw(p.tokens[0]), aw(p.tokens[1]), p.arg(0).0, aw(p.addr), p.arg(1).0, p.arg(2).0];
            let inner = if p.fam == Fam::PcsCl {
                cd("swap((address,address,address,address,uint24,bytes32),(bool,int256,uint160),bytes)", &[&key[..], &[flag(zf), w(U256::ZERO.wrapping_sub(x)), w(lim(zf)), n(0x140), z]].concat())
            } else {
                cd("swap((address,address,address,address,uint24,bytes32),bool,int128,bytes)", &[&key[..], &[flag(zf), w(U256::ZERO.wrapping_sub(x)), n(0x120), z]].concat())
            };
            let (_, r, _) = exec(m, from, f.aux, &lockdata("lock(bytes)", p.addr, &inner), &[(from, 0)]);
            full(&r, zf, x)
        }
        Fam::Ekubo => {
            let l = if zf { U256::from(4611797791050542631u64) } else { U256::from_str_radix("79227682466138141934206691491", 10).unwrap() };
            let params = (l << 160usize) | (x << 32usize) | (U256::from(!zf as u8) << 31usize) | U256::from(0x7fffffffu64);
            let data = [&sel("lock()")[..], &aw(p.addr), &[0u8; 4], &aw(p.tokens[0]), &aw(p.tokens[1]), &p.arg(0).0, &w(params)].concat();
            let (_, r, _) = exec(m, DEAD, p.addr, &data, &[(DEAD, 1)]);
            if std::env::var("QDEBUG").is_ok() {
                eprintln!("ekubo node={} out {}", m.node, hex::encode(&r));
            }
            let v = U256::from_be_slice(r.get(..32)?);
            (half(v, zf) > 0 && U256::from(half(v, zf) as u128) == x && half(v, !zf) < 0).then(|| U256::from(half(v, !zf).unsigned_abs()))
        }
        Fam::BalV2 => view(m, p.hub, qbs(p.id, x, a, b)).and_then(|r| neg(&r, 3)),
        Fam::BalV3 => {
            let (_, r, _) = exec(m, DEAD, p.hub, &lockdata("unlock(bytes)", p.hub, &v3swap(p.addr, a, b, x)), &[(DEAD, 0)]);
            (r.len() == 96).then(|| wd(&r, 2))
        }
        Fam::Curve => w0(view(m, p.addr, cd(if f.shape == 1 { "get_dy(uint256,uint256,uint256)" } else { "get_dy(int128,int128,uint256)" }, &[n(i as u64), n(j as u64), w(x)]))),
        Fam::Llamma => w0(view(m, p.addr, cd("get_dy(uint256,uint256,uint256)", &[n(i as u64), n(j as u64), w(x)]))),
        Fam::Dfx => w0(view(m, p.addr, cd("viewOriginSwap(address,address,uint256)", &[aw(a), aw(b), w(x)]))),
        Fam::Well => w0(view(m, p.addr, cd("getSwapOut(address,address,uint256)", &[aw(a), aw(b), w(x)]))),
        Fam::Dodo => w0(view(m, p.addr, cd(if i == 0 { "querySellBase(address,uint256)" } else { "querySellQuote(address,uint256)" }, &[aw(DEAD), w(x)]))),
        Fam::Dodo1 if i == 0 => w0(view(m, p.addr, cd("querySellBaseToken(uint256)", &[w(x)]))),
        Fam::Dodo1 => {
            let (mut lo, mut hi) = (U256::ZERO, w0(view(m, b, cd("balanceOf(address)", &[aw(p.addr)])))?);
            while lo < hi {
                let mid = (lo + hi + U256::from(1u8)) >> 1usize;
                match w0(view(m, p.addr, cd("queryBuyBaseToken(uint256)", &[w(mid)]))) {
                    Some(pay) if pay <= x => lo = mid,
                    _ => hi = mid - U256::from(1u8),
                }
            }
            Some(lo)
        }
        Fam::Woofi => w0(view(m, p.addr, cd("query(address,address,uint256)", &[aw(a), aw(b), w(x)]))),
        Fam::Psm3 => w0(view(m, p.addr, cd("previewSwapExactIn(address,address,uint256)", &[aw(a), aw(b), w(x)]))),
        Fam::Wombat => w0(view(m, p.addr, cd("quotePotentialSwap(address,address,int256)", &[aw(a), aw(b), w(x)]))),
        Fam::Saddle => w0(view(m, p.addr, cd("calculateSwap(uint8,uint8,uint256)", &[n(i as u64), n(j as u64), w(x)]))),
        Fam::Lb => view(m, p.addr, cd("getSwapOut(uint128,bool)", &[w(x), flag(i == 0)])).filter(|r| wd(r, 0).is_zero()).map(|r| wd(&r, 1)),
        Fam::Maverick => {
            let act = wd(&view(m, p.addr, cd("getState()", &[]))?, 5).as_limbs()[0] as i32 as i64;
            let max = 322378 / wd(&p.arg(0).0, 0).saturating_to::<i64>().max(1);
            let t = if i == 0 { (act + 15000).min(max) } else { (act - 15000).max(-max) };
            let (_, r, _) = exec(m, QADDR, p.addr, &cd("swap(address,(uint256,bool,bool,int32),bytes)", &[aw(DEAD), w(x), flag(i == 0), z, int(t), n(0xc0), o, z]), &[(QADDR, 2)]);
            (r.len() >= 96 && near(wd(&r, 1), x)).then(|| wd(&r, 2))
        }
        Fam::Izi => {
            let d = if i == 0 { cd("swapX2Y(address,uint128,int24,bytes)", &[aw(DEAD), w(x), int(-800000), n(0x80), o, z]) } else { cd("swapY2X(address,uint128,int24,bytes)", &[aw(DEAD), w(x), int(800000), n(0x80), o, z]) };
            let (_, r, _) = exec(m, QADDR, p.addr, &d, &[(QADDR, 2)]);
            (r.len() >= 64 && near(wd(&r, if i == 0 { 0 } else { 1 }), x)).then(|| wd(&r, if i == 0 { 1 } else { 0 }))
        }
        Fam::Trident => {
            let s = w0(view(m, f.aux, cd("toShare(address,uint256,bool)", &[aw(a), w(x), z])))?;
            let so = w0(view(m, p.addr, cd("getAmountOut(bytes)", &[n(0x20), n(0x40), aw(a), w(s)])))?;
            w0(view(m, f.aux, cd("toAmount(address,uint256,bool)", &[aw(b), w(so), z])))
        }
        Fam::Fluid => {
            let (_, r, _) = exec(m, DEAD, p.addr, &cd("swapIn(bool,uint256,uint256,address)", &[flag(zf), w(x), z, aw(DEAD)]), &[]);
            (r.len() >= 36).then(|| U256::from_be_slice(&r[4..36]))
        }
        Fam::Shark => {
            let l = w0(view(m, p.addr, cd(if zf { "minPrice()" } else { "maxPrice()" }, &[])))?;
            let r = view(m, p.addr, cd("quote((uint160,uint128,bool,bool))", &[w(l), w(x), o, flag(zf)]))?;
            (near(wd(&r, 0), x) && !wd(&r, 1).bit(255)).then(|| wd(&r, 1))
        }
        Fam::Metric => {
            // the real swap (price limit 0 selling token0, 2^128-1 buying it): the pool pays out, then the Quoter's
            // metricOmmSwapCallback reverts with (amount0, amount1)
            let l = if zf { U256::ZERO } else { U256::from(u128::MAX) };
            let d = cd("swap(address,bool,int128,uint128,bytes,bytes)", &[aw(DEAD), flag(zf), w(x), w(l), n(0xc0), n(0xe0), z, z]);
            let (_, r, _) = exec(m, QADDR, p.addr, &d, &[(QADDR, 2)]);
            (r.len() >= 64 && wd(&r, if zf { 0 } else { 1 }) == x).then(|| neg(&r, if zf { 1 } else { 0 })).flatten()
        }
    };
    out
}

pub fn learn(m: &Mirror, p: &Pool) -> Info {
    learning(m, || learn1(m, p))
}

/// `f` with the node fetches a learning reference quote may make: the real swap touches the PoolManager's and our
/// executor's token balances too, and a sparse tick or point walk hundreds of words
fn learning<T>(m: &Mirror, f: impl FnOnce() -> T) -> T {
    let q = m.quota.replace(512);
    let y = f();
    m.quota.set(q);
    y
}

fn learn1(m: &Mirror, p: &Pool) -> Info {
    let mut f = Info { ok: true, ..Default::default() };
    let x = |t: Address| U256::from(10u8).pow(U256::from(dec_of(m, t).saturating_sub(4)));
    match p.fam {
        Fam::V3 | Fam::Curve => {
            let works = |f: &Info| quote(m, p, f, 0, 1, x(p.tokens[0])).is_some() || quote(m, p, f, 1, 0, x(p.tokens[1])).is_some();
            if !works(&f) && works(&Info { shape: 1, ..f }) {
                f.shape = 1;
            }
            if p.fam == Fam::V3 && f.shape == 0 {
                let fee = view(m, p.addr, cd("fee()", &[])).map(|r| wd(&r, 0).saturating_to::<u64>());
                let ts = view(m, p.addr, cd("tickSpacing()", &[])).map(|r| wd(&r, 0).saturating_to::<i64>());
                if let (Some(fee), Some(ts)) = (fee, ts) {
                    f.fee = (fee, ts as u64);
                    // storage layout: liquidity at slot 4 (Uniswap), 5 (PancakeSwap V3: slot0 spills into slot 1), or 6
                    let liq = view(m, p.addr, cd("liquidity()", &[])).map(|r| wd(&r, 0));
                    f.lay = (0..3u8).find(|&k| liq.is_some_and(|l| !l.is_zero() && m.read(p.addr, B256::from(U256::from(4 + k))) & ((U256::from(1u8) << 128usize) - U256::from(1u8)) == l)).unwrap_or(0);
                    let (fa, code) = (view(m, p.addr, cd("factory()", &[])).filter(|r| r.len() >= 32).map(|r| wa(&r, 0)), m.code(p.addr));
                    f.native = match agree(m, p, &f) {
                        Some(ok) => {
                            if let (true, Some(fa), Some(code)) = (ok, fa, &code) {
                                known().write().unwrap().v3.entry(fa).or_insert((code.clone(), f.lay));
                            }
                            ok
                        }
                        // nothing to compare (an empty pool): the model of a pool of the same factory whose code differs
                        // only in immutables (same template, same instructions), with its storage layout
                        None => match (fa.and_then(|fa| known().read().unwrap().v3.get(&fa).cloned()), &code) {
                            (Some((rc, lay)), Some(code)) if same_template(code, &rc) => {
                                f.lay = lay;
                                true
                            }
                            _ => false,
                        },
                    };
                }
            }
        }
        Fam::Trident => f.aux = view(m, p.addr, cd("bento()", &[])).map(|r| wa(&r, 0)).unwrap_or_default(),
        Fam::V4 => {
            let (fee, hook) = (wd(&p.arg(0).0, 0), U256::from_be_bytes(p.arg(2).0));
            if fee < U256::from(0x800000u32) && !hook.bit(7) && !hook.bit(3) && !hook.bit(2) {
                f.native = match agree(m, p, &f) {
                    Some(ok) => {
                        if ok {
                            known().write().unwrap().managers.insert(p.addr);
                        }
                        ok
                    }
                    // nothing to compare (an empty pool): the PoolManager whose math agreed on another pool is the same
                    // contract, and a hook without swap flags cannot change amounts
                    None => known().read().unwrap().managers.contains(&p.addr),
                };
            }
        }
        Fam::PcsCl | Fam::PcsBin => f.aux = view(m, p.addr, cd("vault()", &[])).map(|r| wa(&r, 0)).unwrap_or_default(),
        Fam::V2 => {
            if view(m, p.addr, cd("getAmountOut(uint256,address)", &[w(x(p.tokens[0])), aw(p.tokens[0])])).is_some() {
                f.shape = 1;
            } else {
                let hash = m.code(p.addr).filter(|c| !c.is_empty()).map(keccak256);
                match v2fee(m, p) {
                    Some(fee) => {
                        (f.shape, f.fee) = (2, fee);
                        // the slot holding reserve0 | reserve1 << 112 (8 in Uniswap V2; forks add variables before it)
                        if let Some(r) = view(m, p.addr, cd("getReserves()", &[])) {
                            let (r0, r1, mask) = (wd(&r, 0), wd(&r, 1), (U256::from(1u8) << 112usize) - U256::from(1u8));
                            if let Some(k) = (0u8..32).find(|&k| { let w = m.read(p.addr, B256::from(U256::from(k))); w & mask == r0 && (w >> 112usize) & mask == r1 }) {
                                f.lay = k.wrapping_sub(8);
                            }
                        }
                        hash.map(|h| known().write().unwrap().v2.insert(h));
                    }
                    // the fee could not be measured (a token whose transfers have rules: a tax, a wallet limit, a
                    // switch): the same code as a pair proven constant-product is constant-product with some fee >= 0,
                    // so the fee-free curve bounds it (E3); quoted by revm, exact for our executor (fee 1/1 never
                    // validates as a port)
                    None if hash.is_some_and(|h| known().read().unwrap().v2.contains(&h)) => (f.shape, f.fee) = (2, (1, 1)),
                    None => f.ok = false,
                }
            }
        }
        _ => {}
    }
    if let Some(aux) = crate::ports::learn(m, p, &f) {
        (f.port, f.aux) = (true, aux);
        // native math under transfer rules (a direction our execution cannot take, a taxed token: `agree` passes a pool
        // whose reference reverts where the math quotes): the ruled port prices it, not the bare math
        if crate::ports::is_ruled(p) {
            f.native = false;
        }
    }
    f
}

/// Whether native math matches revm on this pool at 3 sizes each way; None when no size could be compared (revm quoted
/// nothing: an empty pool).
pub fn agree(m: &Mirror, p: &Pool, f: &Info) -> Option<bool> {
    let nf = Info { native: true, ..*f };
    let mut seen = 0;
    for (i, j) in [(0usize, 1usize), (1, 0)] {
        let d = dec_of(m, p.tokens[i]);
        for e in [d.saturating_sub(5), d.saturating_sub(2), d] {
            let x = U256::from(10u8).pow(U256::from(e));
            let b = quote(m, p, &nf, i, j, x);
            // the native model must be what our own execution gets (any family); untestable: the revm reference
            let ours = m.graph().ids.get(&(p.addr, p.id)).and_then(|&q| crate::exec::exact_for_us(m, m.graph(), &HashMap::from([(q, nf)]), (q, i as u8, j as u8), x, b));
            // triage (RDBG_POOL=<id prefix>): why a pool's native math is or is not taken
            if std::env::var("RDBG_POOL").is_ok_and(|v| !v.is_empty() && p.id.to_string().starts_with(&v)) {
                eprintln!("agree {} {i}->{j} x {x}: native {b:?}, exact for us {ours:?}, in ids {}, missed {}, reference {:?}", p.id, m.graph().ids.contains_key(&(p.addr, p.id)), m.miss.get(), quote(m, p, f, i, j, x));
            }
            if let Some(ok) = ours {
                if !ok {
                    return Some(false);
                }
                seen += b.is_some_and(|v| !v.is_zero()) as usize;
                continue;
            }
            // no output and a revert are the same to us: nothing trades
            let (a, b) = (quote(m, p, f, i, j, x).filter(|v| !v.is_zero()), b.filter(|v| !v.is_zero()));
            match (a, b) {
                (Some(a), Some(b)) if a != b => return Some(false),
                (Some(_), Some(_)) => seen += 1,
                (Some(_), None) => return Some(false),
                _ => {}
            }
        }
    }
    (seen > 0).then_some(true)
}

/// Models proven on one pool that hold for others with the same code: V4 PoolManagers whose native math agreed, V3
/// factories with the code (and storage layout) of a pool that agreed, and V2 pair code proven constant-product.
#[derive(Default)]
struct Known {
    managers: std::collections::HashSet<Address>,
    v3: HashMap<Address, (Vec<u8>, u8)>,
    v2: std::collections::HashSet<B256>,
}

fn known() -> &'static std::sync::RwLock<Known> {
    static K: OnceLock<std::sync::RwLock<Known>> = OnceLock::new();
    K.get_or_init(Default::default)
}

/// A pool proven native or constant-product in an earlier run (a restored snapshot) proves its code again here: its
/// PoolManager, its factory's template, its pair code.
pub fn seed(m: &Mirror, p: &Pool, f: &Info) {
    match p.fam {
        Fam::V4 if f.native => _ = known().write().unwrap().managers.insert(p.addr),
        Fam::V3 if f.native => {
            if let Some(fa) = view(m, p.addr, cd("factory()", &[])).filter(|r| r.len() >= 32).map(|r| wa(&r, 0))
                && !known().read().unwrap().v3.contains_key(&fa)
                && let Some(code) = m.code(p.addr)
            {
                known().write().unwrap().v3.insert(fa, (code, f.lay));
            }
        }
        Fam::V2 if f.shape == 2 && f.fee != (1, 1) => {
            if let Some(c) = m.code(p.addr).filter(|c| !c.is_empty()) {
                known().write().unwrap().v2.insert(keccak256(c));
            }
        }
        _ => {}
    }
}

/// The model a pool left on revm has by the code it shares with pools proven since (`learn1`'s rules for a pool with
/// nothing to compare), else its port learned again (new ports, or a pool empty when first learned); None when neither.
pub fn template(m: &Mirror, p: &Pool, f: &Info) -> Option<Info> {
    template1(m, p, f).or_else(|| {
        let f = v2lay(m, p, f).unwrap_or(*f);
        learning(m, || crate::ports::learn(m, p, &f)).map(|aux| Info { port: true, aux, ..f })
    })
}

/// A constant-product pair whose reserves are not in slot 8: the slot that holds reserve0 | reserve1 << 112 (`lay` = slot - 8).
fn v2lay(m: &Mirror, p: &Pool, f: &Info) -> Option<Info> {
    if p.fam != Fam::V2 || f.shape != 2 || f.lay != 0 {
        return None;
    }
    let r = view(m, p.addr, cd("getReserves()", &[]))?;
    let (r0, r1, mask) = (wd(&r, 0), wd(&r, 1), (U256::from(1u8) << 112usize) - U256::from(1u8));
    let k = (0u8..32).find(|&k| {
        let w = m.read(p.addr, B256::from(U256::from(k)));
        w & mask == r0 && (w >> 112usize) & mask == r1
    })?;
    (k != 8).then_some(Info { lay: k.wrapping_sub(8), ..*f })
}

fn template1(m: &Mirror, p: &Pool, f: &Info) -> Option<Info> {
    match p.fam {
        Fam::V4 => {
            let (fee, hook) = (wd(&p.arg(0).0, 0), U256::from_be_bytes(p.arg(2).0));
            // (as `learn1` decides it: native where the math agrees with our own execution now, or where nothing can be
            // compared and the manager's math agreed on another pool. A pool whose first learning failed for want of
            // state, or in a state it did not trade in, stayed on revm for good: nine PACK pools, 11-17)
            (fee < U256::from(0x800000u32) && !hook.bit(7) && !hook.bit(3) && !hook.bit(2) && agree(m, p, f).unwrap_or_else(|| known().read().unwrap().managers.contains(&p.addr))).then_some(Info { native: true, ..*f })
        }
        Fam::V3 if f.shape == 0 && f.fee.1 > 0 => {
            let fa = view(m, p.addr, cd("factory()", &[])).filter(|r| r.len() >= 32).map(|r| wa(&r, 0))?;
            let (rc, lay) = known().read().unwrap().v3.get(&fa).cloned()?;
            (agree(m, p, &Info { lay, ..*f }) != Some(false) && same_template(&m.code(p.addr)?, &rc)).then_some(Info { native: true, lay, ..*f })
        }
        Fam::V2 if !f.ok => {
            let h = keccak256(m.code(p.addr).filter(|c| !c.is_empty())?);
            known().read().unwrap().v2.contains(&h).then_some(Info { ok: true, shape: 2, fee: (1, 1), ..*f })
        }
        _ => None,
    }
}

/// Whether two contracts' code differs only inside PUSH32 data, the values Solidity writes in for immutables: the same
/// template, the same instructions.
fn same_template(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        let n = if (0x60..=0x7f).contains(&a[i]) { (a[i] - 0x5f) as usize } else { 0 };
        let end = (i + 1 + n).min(a.len());
        if a[i] != b[i] || n != 32 && a[i + 1..end] != b[i + 1..end] {
            return false;
        }
        i = end;
    }
    true
}

pub fn dec_of(m: &Mirror, t: Address) -> u32 {
    if t.is_zero() || t == address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE") {
        return 18;
    }
    view(m, t, cd("decimals()", &[])).map(|r| wd(&r, 0).saturating_to::<u32>()).filter(|d| *d <= 36).unwrap_or(18)
}

/// Whether a constant-product pair pays no more than its K check with `fee` allows swapping tokens[i] for tokens[j] in
/// this state, (b_i d - e_i (d - f)) (b_j d - e_j (d - f)) >= r_i r_j d^2 (fee f / d, e the surpluses over the reserves):
/// for an input of a thousandth of its reserve, one unit above that most is refused. Checked at each bound (owner
/// 2026-11-07: a fee may change; a lower one fails here). None where the state is not known exactly.
pub fn v2fee_holds(m: &Mirror, p: &Pool, i: usize, j: usize, fee: (u64, u64)) -> Option<bool> {
    let was = m.miss.replace(false);
    let held = v2fee_at(m, p, i, j, fee);
    let missed = m.miss.get();
    m.miss.set(was || missed);
    held.filter(|_| !missed)
}

fn v2fee_at(m: &Mirror, p: &Pool, i: usize, j: usize, fee: (u64, u64)) -> Option<bool> {
    let r = view(m, p.addr, cd("getReserves()", &[]))?;
    let (ri, rj, ti, tj) = (wd(&r, i), wd(&r, j), *p.tokens.get(i)?, *p.tokens.get(j)?);
    let (f, d) = (U256::from(fee.0), U256::from(fee.1));
    if ri.is_zero() || rj.is_zero() || fee.1 == 0 || fee.0 > fee.1 || i == j {
        return None;
    }
    let (bi, reads) = logged(m, || view(m, ti, cd("balanceOf(address)", &[aw(p.addr)])).map(|r| wd(&r, 0)));
    let (bi, bj) = (bi?, view(m, tj, cd("balanceOf(address)", &[aw(p.addr)])).map(|r| wd(&r, 0))?);
    let (ta, slot, _) = reads.into_iter().rev().find(|x| x.1 != BAL && U256::from_be_bytes(x.2.0) == bi)?;
    let dx = (ri / U256::from(1000u16)).max(U256::from(1u8));
    let (bi2, ej) = (bi + dx, bj.saturating_sub(rj));
    let ei = bi2.saturating_sub(ri);
    let adj_i = (bi2 * d).checked_sub(ei * (d - f))?;
    // the largest out with adj_i ((b_j - out) d - e_j (d - f)) >= r_i r_j d^2
    let need = (ri * rj * d * d).div_ceil(adj_i) + ej * (d - f);
    let out = bj.checked_sub(need.div_ceil(d))?;
    if out.is_zero() || out >= rj {
        return None;
    }
    let sim = |o: U256| {
        let prev = m.sov.borrow_mut().insert((ta, slot), B256::from(bi2));
        let (a0, a1) = if i == 0 { (U256::ZERO, o) } else { (o, U256::ZERO) };
        let ok = exec(m, DEAD, p.addr, &cd("swap(uint256,uint256,address,bytes)", &[w(a0), w(a1), aw(DEAD), n(0x80), n(0)]), &[]).0;
        match prev {
            Some(v) => _ = m.sov.borrow_mut().insert((ta, slot), v),
            None => _ = m.sov.borrow_mut().remove(&(ta, slot)),
        }
        ok
    };
    // an upper bound needs only that the pair pays no more (a higher fee, a reverting pair: less; the bound holds); the
    // swap at the boundary itself shows what a swap writes (reserves, accumulators: not configuration, `written`)
    let _ = sim(out);
    Some(!sim(out + U256::from(1u8)))
}

fn v2fee(m: &Mirror, p: &Pool) -> Option<(u64, u64)> {
    let r = view(m, p.addr, cd("getReserves()", &[]))?;
    let (r0, r1, t0) = (wd(&r, 0), wd(&r, 1), *p.tokens.first()?);
    if r0.is_zero() || r1.is_zero() {
        return None;
    }
    let (bal, reads) = logged(m, || view(m, t0, cd("balanceOf(address)", &[aw(p.addr)])).map(|r| wd(&r, 0)));
    let bal = bal?;
    let (ta, slot, _) = reads.into_iter().rev().find(|x| x.1 != BAL && U256::from_be_bytes(x.2.0) == bal)?;
    let dx = (r0 / U256::from(1000u16)).max(U256::from(1u8));
    let xe = (bal + dx).saturating_sub(r0);
    let sim = |out: U256| {
        m.sov.borrow_mut().insert((ta, slot), B256::from(bal + dx));
        let ok = exec(m, DEAD, p.addr, &cd("swap(uint256,uint256,address,bytes)", &[n(0), w(out), aw(DEAD), n(0x80), n(0)]), &[]).0;
        m.sov.borrow_mut().clear();
        ok
    };
    for (num, den) in [(997, 1000), (9975, 10000), (998, 1000), (9970, 10000), (9980, 10000), (9983, 10000), (9990, 10000), (999, 1000), (9995, 10000), (9997, 10000), (9999, 10000), (996, 1000), (995, 1000), (990, 1000), (1, 1)] {
        let xin = xe * U256::from(num);
        let out = (xin * r1).checked_div(r0 * U256::from(den) + xin).unwrap_or_default();
        if !out.is_zero() && sim(out) && !sim(out + U256::from(1u8)) {
            return Some((num, den));
        }
    }
    None
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b73a_replays_the_deployed_fee_from_the_two_canonical_storage_words() {
        use alloy_primitives::{address,b256};
        let (manager,hook) = (address!("8366a39cc670b4001a1121b8f6a443a643e40951"),address!("684cf83c3f526548616507db44f440afc957e080"));
        let mut g = Graph::default();
        let mut code = HashMap::new();
        for a in [manager,hook,address!("A4b000000000000000000073657175656e636572")] {
            g.slots.insert((a,BAL),(B256::ZERO,0));
            code.insert(a,raw(vec![]));
        }
        // H119120925, canonical 0x93a07d6049d79bc28650b6b73b60e2d8a5aefea73ef943e894c454ea72e692ec.
        g.slots.insert((hook,b256!("dd74d10cf06763d398ce1d0e34b460c42b2d41ceb3b789e76ba542cd4206b686")),
            (b256!("00000000000000000000000000000000010001f40003e80000000004b00001f4"),0));
        g.slots.insert((hook,b256!("4054bae740d6a686d6fab5c11968fae37b64d05e7287dfb0da54b08f7a0c2025")),(B256::ZERO,0));
        let runtime = raw(hex::decode(include_str!("../tests/data/v4-b73a-runtime.hex").trim().trim_start_matches("0x")).unwrap());
        assert_eq!(runtime.0, b256!("b73a4b4c073276a65ce3a85248e220ba849045a7ec4f3874faae5aeabcb21935"));
        code.insert(hook,runtime);
        let rpc = Rpc::new("http://localhost:1");
        let mut m = Mirror::new(&g,&rpc,Hdr{n:119120925,l1:26456915,ts:1795185059,fee:1},&code);
        m.defer = true;
        let asset = v4h_take::Pool { address:hook,hub:manager,id:b256!("9fe0ba98650b4c6dd2bcba6f19748a3cd58089cdf1f5fdce0bee65ef7e58f369"),
            tokens: vec![address!("5fc5360d0400a0fd4f2af552add042d716f1d168"),address!("d0601ce157db5bdc3162bbac2a2c8af5320d9eec")] };
        let key = v4h_take::Params{ts:10,dir:[None,None]};
        for zf in [false,true] {
            for x in [1u128, 1_000_000, 10u128.pow(18),10u128.pow(24)] {
                let call = v4h_take::before_swap(&key,&asset,crate::exec::executor(),zf,U256::from(x));
                let result = amount_independent_hook(&m,manager,hook,&call).expect("missing guarded hook result");
                assert_eq!(v4h_take::override_of(&result), Some(1200));
                assert_eq!(result, exec(&m,manager,hook,&call,&[]).1);
            }
        }
    }

    #[test]
    fn b73a_empty_range_needs_the_whole_span_and_tracks_fresh_last_word() {
        let (manager, id) = (EMPTY_V4_MANAGER, EMPTY_V4_ID);
        let p = Pool { fam:Fam::V4,addr:manager,hub:Address::ZERO,id,tokens:vec![],args:vec![],born:0 };
        let mut g = Graph::default();
        g.add(p.clone());
        let (liq,last) = (b73a_keys()[0], *b73a_keys().last().unwrap());
        let code = HashMap::new();
        let rpc = Rpc::new("http://localhost:1");
        let check = |g:&Graph| { let mut m=Mirror::new(g,&rpc,Hdr::default(),&code);m.defer=true;empty_b73a_ranges(&m,&p) };
        let mut reply = vec![0u8;32*(2+b73a_keys().len())];
        reply[..32].copy_from_slice(&n(32));
        reply[32..64].copy_from_slice(&n(b73a_keys().len() as u64));
        assert!(!check(&g));
        assert!(!authenticate_b73a_reply(&mut g,&reply[..reply.len()-32]));
        assert!(!check(&g));
        assert!(authenticate_b73a_reply(&mut g,&reply));assert!(check(&g));
        g.apply(1,&[(manager,last,B256::with_last_byte(1))]);assert!(!check(&g));
        assert!(!authenticate_b73a_reply(&mut g,&reply));
        g.apply(2,&[(manager,last,B256::ZERO)]);assert!(!check(&g));
        assert!(authenticate_b73a_reply(&mut g,&reply));assert!(check(&g));
        g.apply(3,&[(manager,liq,B256::with_last_byte(1))]);assert!(!check(&g));
        g.apply(4,&[(manager,liq,B256::ZERO)]);assert!(check(&g));
        // A late worker may not resurrect an empty mirror after an inconsistent merge.
        g.merge(0,3,&[(manager,last,B256::with_last_byte(3))],&mut vec![],&mut vec![]);
        assert!(!g.b73a_verified);
        g.apply(5,&[(manager,last,B256::ZERO)]);
        assert!(authenticate_b73a_reply(&mut g,&reply));
        g.number(5,&[((manager,last),B256::ZERO)]);
        g.number(70,&[]);assert!(!check(&g));
        g.merge(0,5,&[(manager,last,B256::ZERO)],&mut vec![],&mut vec![]);
        assert!(!check(&g));
        assert!(authenticate_b73a_reply(&mut g,&reply));
        g.apply(7,&[]);assert!(!check(&g));
    }

    #[test]
    fn b73a_guard_rejects_even_unaligned_amount_reads_and_stateful_paths() {
        use alloy_primitives::address;
        let (caller,to)= (Address::repeat_byte(1),Address::repeat_byte(2));
        let input = vec![0u8;356];
        let run = |bytes: &[u8]| {
            let mut g = Graph::default();
            let mut code = HashMap::new();
            for a in [caller,to,address!("A4b000000000000000000073657175656e636572")] {
                g.slots.insert((a,BAL),(B256::ZERO,0));code.insert(a,raw(vec![]));
            }
            code.insert(to,raw(bytes.to_vec()));
            let rpc = Rpc::new("http://localhost:1");
            let mut m = Mirror::new(&g,&rpc,Hdr::default(),&code);m.defer = true;
            amount_independent_hook(&m,caller,to,&input)
        };
        // Load a varying word at offset 196 or overlap it by one byte. The preceding word ending at 195 is safe.
        for (offset,valid) in [(164,true),(165,false),(196,false),(228,false)] {
            assert_eq!(run(&[0x60,offset,0x35,0x5f,0x52,0x60,0x20,0x5f,0xf3]).is_some(),valid);
        }
        assert!(run(&[0x5f,0x5f,0x55,0x00]).is_none());
        assert!(run(&[0x32,0x5f,0x52,0x60,0x20,0x5f,0xf3]).is_none());
    }

    #[test]
    fn mapping_preimage_uses_the_successful_opcode_result() {
        use revm::context_interface::DummyHost;
        use revm::interpreter::{Interpreter, interpreter::{EthInterpreter, ExtBytecode, InputsImpl, SharedMemory}};
        for (key, len, gas, tracked) in [(U256::from(7), 64, 500, true), (U256::MAX, 64, 500, true),
            (U256::from(1) << 160usize, 64, 500, false), (U256::ZERO, 32, 500, false), (U256::ZERO, 64, 0, false)] {
            let base = B256::repeat_byte(4);
            let setup = || {
                let mut i = Interpreter::<EthInterpreter>::new(SharedMemory::new(), ExtBytecode::new(Bytecode::default()), InputsImpl::default(), false, SpecId::default(), gas);
                i.memory.resize(64);
                i.memory.set_u256(0, key);
                i.memory.set(32, base.as_slice());
                assert!(i.stack.push(U256::from(len)) && i.stack.push(U256::ZERO));
                i
            };
            let (mut reference, mut hooked) = (setup(), setup());
            let mut host = DummyHost::default();
            let expected = revm::interpreter::instructions::system::keccak256(Ictx { interpreter: &mut reference, host: &mut host });
            PRE.with(|p| p.borrow_mut().clear());
            let result = keccak_rec(Ictx { interpreter: &mut hooked, host: &mut host });
            assert_eq!(result, expected);
            assert_eq!(hooked.gas.remaining(), reference.gas.remaining());
            assert_eq!(hooked.stack.data(), reference.stack.data());
            PRE.with(|p| {
                let p = p.borrow();
                assert_eq!(p.len(), tracked as usize);
                if tracked {
                    let hash = B256::from(hooked.stack.peek(0).unwrap());
                    assert_eq!(p[&hash], (key.as_limbs()[0] as i64, base));
                }
            });
        }
    }

    #[test]
    fn raw_reveals_audit_replays_real_results_and_quarantines_each_difference() {
        let (g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        for differing in 0..=4 {
            let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
            m.defer = true;
            m.raw_reveals = Some(RefCell::new(RawReveals { verify_every: 1, ..Default::default() }));
            let key = RawCall::Helper(DEAD, Address::ZERO, (DEAD, 1));
            let run = |alter| {
                // As with exec_v, each invocation starts with empty PRE and overwrites OOG.
                PRE.with(|p| {
                    let mut p = p.borrow_mut();
                    p.clear();
                    let value = if alter && differing == 3 { 2 } else { 1 };
                    p.insert(B256::ZERO, (value, B256::ZERO));
                });
                if !(alter && differing == 2) { number_read(); }
                m.oog.set(false);
                if alter && differing == 4 { m.missed.borrow_mut().push((DEAD, B256::ZERO)); }
                (false, vec![if alter && differing == 1 { 8 } else { 7 }], 123)
            };
            assert_eq!(cached_raw(&m, vec![5], key, |_| run(false)).1, vec![7]);
            m.oog.set(true);
            let actual = cached_raw(&m, vec![5], key, |_| run(true));
            assert_eq!(actual.1, vec![if differing == 1 { 8 } else { 7 }]);
            let mms = u64::from(differing != 0);
            let t = m.raw_reveals.as_ref().unwrap().borrow();
            assert_eq!(t.verified, [1, mms, 1, mms]);
            assert_eq!(t.quarantined, differing != 0);
            drop(t);
            if differing != 0 {
                assert_eq!(cached_raw(&m, vec![5], key, |_| (true, vec![9], 456)).1, vec![9]);
            }
        }
    }

    #[test]
    fn raw_reveals_isolate_helper_call_identities_and_funding_conventions() {
        let (g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.raw_reveals = Some(Default::default());
        let (a, b, c) = (Address::with_last_byte(0xa1), Address::with_last_byte(0xb1), Address::with_last_byte(0xc1));
        let calls = std::cell::Cell::new(0);
        let data = vec![0x12, 0x34];
        let mut expected = vec![];
        for id in [RawCall::Reveal(None, U256::ZERO), RawCall::Helper(a, b, (a, 0)), RawCall::Helper(b, b, (a, 0)),
            RawCall::Helper(a, a, (a, 0)), RawCall::Helper(a, b, (c, 0)), RawCall::Helper(a, b, (a, 1))] {
            let r = (false, vec![calls.get()], 21000);
            assert_eq!(cached_raw(&m, data.clone(), id, |_| { calls.set(calls.get() + 1); r.clone() }), r);
            expected.push((id, r));
        }
        for (id, wanted) in expected {
            assert_eq!(cached_raw(&m, data.clone(), id, |_| panic!("expected hit")), wanted);
        }
        let table = m.raw_reveals.as_ref().unwrap().borrow();
        assert_eq!(table.counts, [6, 6, 6]);
        assert_eq!(table.helpers, [5, 5, 5]);
    }

    #[test]
    fn raw_reveals_key_funding_program_state_and_replay_clock_and_preimages() {
        let (g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.raw_reveals = Some(Default::default());
        m.defer = true;
        let (slot, x) = ((Address::ZERO, B256::ZERO), U256::from(17));
        let pre = (B256::with_last_byte(4), (17i64, B256::ZERO));
        let outcome = (false, vec![0x52, 0x45], 32450);
        let calls = std::cell::Cell::new(0usize);
        let run = |_: &[u8]| {
            calls.set(calls.get() + 1);
            number_read();
            PRE.with(|p| { let mut p = p.borrow_mut(); p.clear(); p.insert(pre.0, pre.1); });
            m.oog.set(false);
            outcome.clone()
        };
        let call = |k, a, payload| cached_reveal(&m, vec![payload], k, a, run);
        let result = clocked(|| call(Some(slot), x, 4));
        PRE.with(|p| p.borrow_mut().clear());
        m.oog.set(true);
        assert_eq!(clocked(|| call(Some(slot), x, 4)), result);
        assert!(!m.oog.get());
        assert_eq!(PRE.with(|p| p.borrow().get(&pre.0).copied()), Some(pre.1));
        assert_eq!(calls.get(), 1);
        for (own, amount, payload) in [(None, x, 4), (Some(slot), x + U256::from(1), 4), (Some(slot), x, 5)] {
            assert_eq!(call(own, amount, payload), outcome);
        }
        assert_eq!(calls.get(), 4);
        m.sov.borrow_mut().insert(slot, B256::ZERO);
        assert_eq!(call(Some(slot), x, 4), outcome);
        m.sov.borrow_mut().clear();
        assert_eq!(logged(&m, || call(Some(slot), x, 4)).0, outcome);
        m.got.borrow_mut().insert(slot, B256::from(x));
        assert_eq!(call(Some(slot), x, 4), outcome);
        assert_eq!(call(Some(slot), x, 4), outcome);
        assert_eq!(calls.get(), 7);
        assert_eq!(m.raw_reveals.as_ref().unwrap().borrow().counts, [2,5,5]);
        let mut other = Mirror::new(&g, &rpc, Hdr::default(), &code);
        other.defer = true;
        other.raw_reveals = Some(Default::default());
        assert_eq!(cached_reveal(&other, vec![4], Some(slot), x, |_| (true, vec![1], 123)), (true, vec![1], 123));
    }

    #[test]
    fn raw_reveals_retry_unknown_resource_limited_and_fee_sensitive_results() {
        let (g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.raw_reveals = Some(Default::default());
        for reason in 0..5 {
            let calls = std::cell::Cell::new(0);
            for _ in 0..2 {
                m.miss.set(false);
                m.oog.set(false);
                m.left.set(100);
                let out = cached_reveal(&m, vec![reason], None, U256::ZERO, |_| {
                    calls.set(calls.get() + 1);
                    match reason {
                        0 => m.fail(),
                        1 => m.oog.set(true),
                        2 => CLOCK.with(|c| c.set(c.get() | 2)),
                        3 => m.left.set(99),
                        _ => {}
                    }
                    (false, vec![], if reason == 4 { 0 } else { 5000 })
                });
                assert!(!out.0);
            }
            assert_eq!(calls.get(), 2);
        }
        assert!(m.raw_reveals.as_ref().unwrap().borrow().values.is_empty());
    }

    #[test]
    fn usdg_packed_balance_matches_deployed_getter_and_preserves_account_flags() {
        let imp = address!("68184c449e1a8f34fa18d289737129fd27b66f8f");
        let who = crate::exec::executor();
        let owner = address!("A4b000000000000000000073657175656e636572");
        let mut graph = Graph::default();
        let mut code = HashMap::new();
        for address in [USDG, imp, who, DEAD, owner] {
            graph.slots.insert((address, BAL), (B256::ZERO, 0));
            code.insert(address, raw(vec![]));
        }
        for (address, runtime) in [(USDG, include_str!("../ports/metric/tests/fixtures/code/tw_5fc5360d.hex")),
                                   (imp, include_str!("../ports/metric/tests/fixtures/code/tw_68184c44.hex"))] {
            code.insert(address, raw(hex::decode(runtime.trim()).unwrap()));
        }
        graph.slots.insert((USDG, USDG_IMPL_SLOT), (imp.into_word(), 0));
        let k = key64(aw(who), n(1));
        let upper = U256::MAX ^ U256::from(u64::MAX);
        let rpc = Rpc::new("http://localhost:1");
        for amount in [0u64, 1, 1_000_000, u64::MAX] {
            graph.slots.insert((USDG, k), (B256::from(upper | U256::from(amount)), 0));
            let mut m = Mirror::new(&graph, &rpc, Hdr::default(), &code);
            m.defer = true;
            assert_eq!(token_balance_fast(&m, USDG, who), Some(U256::from(amount)));
            assert_eq!(view(&m, USDG, cd("balanceOf(address)", &[aw(who)])).map(|r| wd(&r, 0)), Some(U256::from(amount)));
            assert_eq!(funded_token_word(&m,USDG,who,U256::from(17)), Some(((USDG,k), B256::from(upper | U256::from(17)))));
            assert!(funded_token_word(&m,USDG,who,U256::from(u64::MAX)+U256::ONE).is_none());
            assert!(!m.miss.get());
        }
        graph.slots.insert((USDG,USDG_IMPL_SLOT),(who.into_word(),0));
        let mut m=Mirror::new(&graph,&rpc,Hdr::default(),&code);
        m.defer=true;
        assert!(funded_token_word(&m,USDG,who,U256::ONE).is_none());
    }

    #[test]
    fn raw_reveals_differential_executor_bytecode_and_funding_override() {
        let beneficiary = address!("A4b000000000000000000073657175656e636572");
        let (mut g, mut code) = (Graph::default(), HashMap::new());
        let rpc = Rpc::new("http://localhost:1");
        for a in [DEAD, crate::exec::executor(), beneficiary] {
            g.slots.insert((a, BAL), (B256::ZERO, 0));
            code.insert(a, raw(vec![]));
        }
        let mut base = Mirror::new(&g, &rpc, Hdr::default(), &code);
        base.defer = true;
        let mut cached = Mirror::new(&g, &rpc, Hdr::default(), &code);
        cached.defer = true;
        cached.raw_reveals = Some(Default::default());
        // Executor BAL(native), then REVEAL(native,native): gain=0 and leftover=the exact funding amount.
        let mut program = vec![0u8; 62];
        program[0] = 0x0b;
        program[21] = 0x21;
        let execute = |m: &Mirror, bytes: &[u8], x| {
            let key = (crate::exec::executor(), BAL);
            cached_reveal(m, bytes.to_vec(), Some(key), x, |data| {
                m.sov.borrow_mut().insert(key, B256::from(x));
                let r = exec_v(m, DEAD, crate::exec::executor(), data, U256::ZERO, &[(crate::exec::executor(), 3)]);
                m.sov.borrow_mut().remove(&key);
                r
            })
        };
        for size in [17u64, 241] {
            let x = U256::from(size);
            let result = execute(&base, &program, x);
            assert!(!base.miss.get());
            assert!(!result.0 && result.2 > 0);
            assert_eq!(result.1.len(), 68);
            assert_eq!(&result.1[..4], b"REVL");
            assert_eq!(U256::from_be_slice(&result.1[36..]), x);
            assert_eq!(execute(&cached, &program, x), result);
            assert_eq!(execute(&cached, &program, x), result);
        }
        let invalid = execute(&base, &[0xff], U256::ZERO);
        assert!(!invalid.0 && invalid.2 > 0);
        assert_eq!(execute(&cached, &[0xff], U256::ZERO), invalid);
        assert_eq!(execute(&cached, &[0xff], U256::ZERO), invalid);
        assert_eq!(cached.raw_reveals.as_ref().unwrap().borrow().counts, [3, 3, 3]);
    }

    #[test]
    fn solver_samples_keep_state_and_retry_missing_reads() {
        let g = Graph::default();
        let code = HashMap::new();
        let rpc = Rpc::new("http://localhost:1");
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.solver = Some(Default::default());
        let x = U256::from(42u8);
        let sample = || {
            number_read();
            m.src.set(3);
            m.get(Address::ZERO, B256::ZERO).map(|v| (U256::from_be_bytes(v.0), 2.0, 0.0))
        };
        assert_eq!(solver_sample(&m, 1, x, sample), None);
        m.got.borrow_mut().insert((Address::ZERO, B256::ZERO), B256::from(x));
        m.miss.set(false);
        let (r, bits) = clocked(|| solver_sample(&m, 1, x, sample));
        assert_eq!(r.unwrap().0, x);
        m.src.set(0);
        assert_eq!(clocked(|| solver_sample(&m, 1, x, || panic!("expected reuse"))), (r, bits));
        assert_eq!(m.src.get(), 3);
        assert!(!logged(&m, || solver_sample(&m, 1, x, sample)).1.is_empty());
        m.sov.borrow_mut().insert((Address::ZERO, B256::ZERO), B256::ZERO);
        assert_eq!(solver_sample(&m, 1, x, sample).unwrap().0, U256::ZERO);
        m.sov.borrow_mut().clear();
        assert_eq!(solver_sample(&m, 2, x, || None), None);
        assert_eq!(solver_sample(&m, 1, x + U256::from(1u8), || None), None);
        assert_eq!(m.solver.as_ref().unwrap().borrow().counts, [1, 4]);
    }

    #[test]
    fn negative_samples_audit_reports_and_quarantines_disagreements() {
        let (g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.solver = Some(Default::default());
        m.rejected_hops = Some(RefCell::new(RejectedHops { verify_every: 1, ..Default::default() }));
        let x = U256::from(1u8);
        let rejected = || {
            number_read();
            PRE.with(|p| p.borrow_mut().clear());
            m.oog.set(false); m.miss.set(false); m.src.set(1); m.left.set(u32::MAX);
            m.measured_revert.set(true);
            None
        };
        assert!(solver_sample(&m, 7, x, rejected).is_none());
        m.measured_revert.set(false);
        assert!(solver_sample(&m, 7, x, || { assert!(VERIFY_SOLVER.get()); rejected() }).is_none());
        assert!(m.measured_revert.get());
        assert_eq!(m.rejected_hops.as_ref().unwrap().borrow().verified, [1, 0]);
        assert!(solver_sample(&m, 7, x, || { assert!(VERIFY_SOLVER.get()); Some((x, 1.0, 0.0)) }).is_some());
        assert_eq!(m.rejected_hops.as_ref().unwrap().borrow().verified, [2, 1]);
        assert!(solver_sample(&m, 7, x, || Some((x, 2.0, 0.0))).is_some());
        assert!(!VERIFY_SOLVER.get());
    }

    #[test]
    fn negative_samples_require_completed_reveal_and_retry_unknowns() {
        let g = Graph::default();
        let code = HashMap::new();
        let rpc = Rpc::new("http://localhost:1");
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.solver = Some(Default::default());
        m.rejected_hops = Some(Default::default());
        let x = U256::from(123u32);
        let reject = || {
            number_read();
            m.src.set(1);
            m.oog.set(false);
            m.miss.set(false);
            m.measured_revert.set(true);
            PRE.with(|p| { let mut p = p.borrow_mut(); p.clear(); p.insert(B256::ZERO,(7,B256::ZERO)); });
            None
        };
        let (result,bits) = clocked(|| solver_sample(&m, 7, x, reject));
        assert!(result.is_none());
        m.src.set(4); m.oog.set(true); m.miss.set(true); m.left.set(0);
        PRE.with(|p| p.borrow_mut().clear());
        assert_eq!(clocked(||solver_sample(&m, 7,x,||panic!("expected replay"))).1,bits);
        assert_eq!((m.src.get(),m.oog.get(),m.miss.get(),m.left.get()),(1,false,false,u32::MAX));
        assert_eq!(m.rejected_hops.as_ref().unwrap().borrow().hits,1);
        PRE.with(|p| assert_eq!(p.borrow().get(&B256::ZERO),Some(&(7,B256::ZERO))));
        let successful = || Some((x,1.0,0.0));
        assert!(logged(&m,||solver_sample(&m,7,x,successful)).0.is_some());
        m.sov.borrow_mut().insert((Address::ZERO,B256::ZERO),B256::ZERO);
        assert!(solver_sample(&m,7,x,successful).is_some());
        m.sov.borrow_mut().clear();
        for i in 0..6 {
            let key=10+i;
            assert!(solver_sample(&m,key,x,||{
                reject();
                match i {
                    0=>m.fail(),
                    1=>m.oog.set(true),
                    2=>m.src.set(4),
                    3=>m.measured_revert.set(false),
                    4=>m.miss.set(true),
                    _=>m.late.set(true),
                }
                None
            }).is_none());
            m.miss.set(false); m.oog.set(false); m.late.set(false);
            assert_eq!(solver_sample(&m,key,x,successful).unwrap().0,x);
        }
    }

    #[test]
    fn bal3_worker_snapshot_checks_port_identity_overrides_and_missing_words() {
        let g = Graph::default();
        let code = HashMap::new();
        let rpc = Rpc::new("http://localhost:1");
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.memo.replace(Some(HashMap::new()));
        let a = Address::repeat_byte(12);
        let k = (a, B256::from(U256::from(5u8)));
        let port = std::sync::Arc::new(crate::ports::Port::Plain(997, 1000, 0));
        let replacement = std::sync::Arc::new(crate::ports::Port::Plain(997, 1000, 0));
        let calls = std::cell::Cell::new(0);
        let load = || {
            calls.set(calls.get() + 1);
            clock_read();
            m.get(k.0, k.1)?;
            None // A readable but inactive pool also has a state dependency.
        };
        assert!(bal3_snapshot(&m, a, &port, load).is_none());
        m.got.borrow_mut().insert(k, B256::ZERO);
        assert!(bal3_snapshot(&m, a, &port, load).is_none());
        let ((_, deps), bits) = clocked(|| logged(&m, || bal3_snapshot(&m, a, &port, load)));
        assert_eq!(deps, [(k.0, k.1, B256::ZERO)]);
        assert_eq!(bits & 1, 1);
        assert_eq!(calls.get(), 2);
        assert!(bal3_snapshot(&m, a, &replacement, load).is_none());
        m.sov.borrow_mut().insert(k, B256::repeat_byte(9));
        assert!(bal3_snapshot(&m, a, &port, load).is_none());
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn port_memo_replays_dependencies_and_retries_unknown_values() {
        let g = Graph::default();
        let code = HashMap::new();
        let rpc = Rpc::new("http://localhost:1");
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        m.memo.replace(Some(HashMap::new()));
        let a = Address::repeat_byte(1);
        let key = (a, "test");
        let read = (a, B256::ZERO);
        let fee = || {
            number_read();
            m.get(read.0, read.1).map(|v| v.0[31] as u32)
        };
        assert_eq!(memo_u32(&m, key, &fee), None);
        m.got.borrow_mut().insert(read, B256::repeat_byte(7));
        for _ in 0..2 {
            m.log.replace(Some(Vec::new()));
            assert_eq!(clocked(|| memo_u32(&m, key, &fee)), (Some(7), 33));
            assert_eq!(m.log.take().unwrap(), [(a, B256::ZERO, B256::repeat_byte(7))]);
        }
        assert_eq!(memo_u32(&m, key, &|| panic!("expected cached fee")), Some(7));
        m.sov.borrow_mut().insert(read, B256::repeat_byte(9));
        assert_eq!(memo_u32(&m, key, &fee), Some(9));
        m.sov.borrow_mut().clear();
        assert_eq!(memo_u32(&m, key, &fee), Some(7));
        let priced = || {
            CLOCK.with(|c| c.set(c.get() | 2));
            Some(m.tx_fees().1 as u32)
        };
        for tip in [11, 12] {
            m.price.set(Some((1, tip)));
            assert_eq!(memo_u32(&m, (a, "gas"), &priced), Some(tip as u32));
        }
    }

    /// `word` and `gap` against the slots themselves: on a span recorded whole, on a run of words the mirror holds with no
    /// span recorded, on a short span (no list), at a hub's contract (no list), outside the span, and under a storage
    /// override (no list answers). Then a list made wrong on purpose: the check catches it and no list is used again.
    #[test]
    fn bitmap_words_match_the_slots() {
        let (a, c, hub) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let (b6, b15) = (B256::from(U256::from(6u8)), B256::from(U256::from(15u8)));
        let val = |n: u64| B256::from(U256::from(n));
        let mut g = Graph::default();
        for addr in [a, c] {
            let p = g.add(Pool { fam: Fam::V3, addr, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
            g.home.insert(addr, p);
        }
        g.home.insert(hub, NONE);
        g.full.insert((a, b6), (-3466, 3465));
        g.full.insert((a, b15), (-20, 20));
        g.full.insert((hub, b6), (-3466, 3465));
        for k in [-3466i64, -3000, -65, -64, -1, 0, 1, 63, 64, 700, 3465] {
            for (x, b) in [(a, b6), (a, b15), (hub, b6)] {
                if b != b15 || k.abs() <= 20 {
                    g.slots.insert((x, word_key(b, k)), (val(k.unsigned_abs() + 7), 0));
                }
            }
        }
        // no span: every word from -400 to 900 mirrored, zeros too
        for k in -400..=900i64 {
            g.slots.insert((c, word_key(b15, k)), (val(if k % 97 == 0 { 5 } else { 0 }), 1));
        }
        let (rpc, code) = (Rpc::new("http://localhost:9"), HashMap::new());
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        let want = |g: &Graph, x: Address, b: B256, k: i64| g.slots.get(&(x, word_key(b, k))).map_or(U256::ZERO, |v| U256::from_be_bytes(v.0.0));
        let base = |b: B256| U256::from_be_bytes(b.0);
        let (mut passed, mut asked) = (0, 0);
        for round in 0..3 {
            for (x, b, lo, hi, listed) in [(a, b6, -3466i64, 3465i64, true), (c, b15, -400, 900, true), (a, b15, -20, 20, false), (hub, b6, -3466, 3465, false)] {
                let vals: Vec<U256> = (lo..=hi).map(|k| want(&g, x, b, k)).collect();
                let at = |w: i64| vals[(w - lo) as usize];
                for k in lo..=hi {
                    assert_eq!(m.word(x, base(b), k), at(k), "word {k} of {x} {b}");
                    for up in [true, false] {
                        let to = m.gap(x, base(b), k, up);
                        let first = if up { (k..=hi).find(|&w| !at(w).is_zero()).unwrap_or(hi + 1) } else { (lo..=k).rev().find(|&w| !at(w).is_zero()).unwrap_or(lo - 1) };
                        // (with a list and no override: the first non-empty word that way; else the word asked from)
                        assert_eq!(to, if listed && round != 1 { first } else { k }, "gap from {k} of {x} {b}, up {up}, round {round}");
                        (passed, asked) = (passed + (to != k) as usize, asked + 1);
                    }
                }
            }
            // an override anywhere: lists answer nothing, the values stay
            if round == 0 {
                m.sov.borrow_mut().insert((Address::repeat_byte(9), B256::ZERO), B256::ZERO);
            } else {
                m.sov.borrow_mut().clear();
            }
        }
        assert!(passed > 10_000 && !LISTS_WRONG.load(std::sync::atomic::Ordering::Relaxed), "{passed} of {asked} answers passed over words");
        // outside the span: an unknown word (a miss, never a zero taken as known)
        m.miss.set(false);
        assert!(m.word(a, base(b6), 3500).is_zero() && m.miss.get());
        // a list gone stale (a slot set behind its back): zero until the 1,024th answer is checked, right from then on
        let mut g2 = g.clone();
        assert!(g2.nonzero(a, b6, -3466, 3465).is_some());
        g2.slots.insert((a, word_key(b6, 100)), (val(3), 0));
        let mut m2 = Mirror::new(&g2, &rpc, Hdr::default(), &code);
        m2.defer = true;
        let got: Vec<U256> = (0..1100).map(|_| m2.word(a, base(b6), 100)).collect();
        assert!(got[0].is_zero() && got[1023] == U256::from(3u8) && got[1024..].iter().all(|v| *v == U256::from(3u8)) && LISTS_WRONG.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(m2.gap(a, base(b6), 101, true), 101);
        LISTS_WRONG.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn short_bitmap_run_does_not_rescan_quadratically() {
        let mut g = Graph::default();
        let a = Address::repeat_byte(0x1d);
        let p = g.add(Pool { fam: Fam::V3, addr: a, hub: a, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.home.insert(a, p);
        let b15 = B256::from(U256::from(15u8));
        // Mirror a 200-word contiguous bitmap run (< 256 threshold, NOT in g.full: exact m4x Dromos scenario)
        for k in -100i64..100 {
            let v = if k == 50 { B256::from(U256::from(1u8)) } else { B256::ZERO };
            g.slots.insert((a, word_key(b15, k)), (v, p));
        }
        let rpc = Rpc::new("http://localhost:0");
        let code = HashMap::new();
        let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
        m.defer = true;
        // Verify exact answers on all 200 words + outside the run
        for k in -100i64..100 {
            let expected = if k == 50 { U256::from(1u8) } else { U256::ZERO };
            assert_eq!(m.word(a, U256::from(15u8), k), expected);
            assert_eq!(m.gap(a, U256::from(15u8), k, true), k);
        }
        assert!(!m.miss.get());
        // Benchmark cached miss vs uncached miss (simulating old behavior by clearing span each call)
        let reps = 200usize;
        let t_new = std::time::Instant::now();
        let mut acc = U256::ZERO;
        for _ in 0..reps {
            *m.span.borrow_mut() = SpanCache::Empty;
            for k in -100i64..100 {
                acc ^= m.word(a, U256::from(15u8), k);
            }
        }
        let ns_new = t_new.elapsed().as_nanos() as f64 / (reps * 200) as f64;
        let t_old = std::time::Instant::now();
        for _ in 0..reps {
            for k in -100i64..100 {
                *m.span.borrow_mut() = SpanCache::Empty;
                acc ^= m.word(a, U256::from(15u8), k);
            }
        }
        let ns_old = t_old.elapsed().as_nanos() as f64 / (reps * 200) as f64;
        std::hint::black_box(acc);
        println!("short-run (200 words) Mirror::word: old (uncached miss) {ns_old:.0} ns/word -> new (cached miss + precomputed word_key) {ns_new:.0} ns/word ({:.1}x faster)", ns_old / ns_new);
        // (timing is printed above, not asserted: 3x under parallel load, 44x alone; unit tests never assert on wall-clock)
        let _ = (ns_new, ns_old);
    }
}
