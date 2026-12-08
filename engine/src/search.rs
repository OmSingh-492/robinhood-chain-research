use crate::graph::*;
use crate::quote::*;
use alloy_primitives::{Address, B256, U256, address};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

/// An edge's bound bits and probe sample (`Search::was_of`).
type Was = ((u64, u64, u64, u64), (u8, Option<U256>), bool);

/// Pinned-template verdicts (`quote::pinned_cl`) by pool, layout and fee: facts of immutable code, shared by the builder and
/// M2 (each pool's frame is read again at every use)
static TPL: std::sync::LazyLock<std::sync::RwLock<HashMap<(Address, B256, u8, (u64, u64)), bool>>> = std::sync::LazyLock::new(Default::default);

pub const WETH: Address = crate::graph::WETH;

/// The newest block M1 has handed to M2: best-effort work (cycles past 3 edges) stops once a newer one waits.
pub static HEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
thread_local! {
    /// This thread works on a foretold state (M2 in a step on a round, and the workers it starts): a panic here blames
    /// no pool and stops nothing (the foretelling may be at fault; the step is dropped).
    pub static FORETOLD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// This thread was pinned to BG_CPUS, or started by a thread that was, with inheritance enabled.
    static INHERIT_BG_AFFINITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The newest block the Fast Feed has brought the opening transaction of, where its second and L1 number are known
/// exactly (`fast::opening` on the block before, itself foretold): a plan made once it is open lands in it or after.
pub static OPENED: std::sync::Mutex<Hdr> = std::sync::Mutex::new(Hdr { n: 0, ts: 0, l1: 0, fee: 0 });
/// Our clock at a Fast Feed frame's arrival less the frame's stamp (ms; 0 without that feed): the sequencer stamps
/// blocks by its own clock, and ours was 20 ms off it (2026-11-11).
pub static SKEW: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// The sequencer's second now: never past it (a frame's travel time is in `SKEW`), so a block not yet open is stamped
/// with this second or a later one.
fn quote_second(header_second: u64) -> u64 {
    // M1 has prepared four successors when M2 starts an all-ready five. Its global feed clock
    // would leak later timestamps into earlier blocks, and drift during a long search.
    if crate::replay_five::RUN.get().is_some() {
        return header_second;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
    header_second.max(((now - SKEW.load(std::sync::atomic::Ordering::Relaxed)) / 1000) as u64)
}

/// The newest block whose own writes M1 has (its trace is in): bounds made ahead on its foretold writes stop there.
pub static READY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The newest block M2 has stepped on (a replay's clock sends the next block only then: every block is searched).
pub static STEPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// m2.conf ahead (0 unless set): M2 makes a block's bounds on its foretold writes while the node executes it (`foresee`).
pub static AHEAD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf every (0 unless set; the owner's data run, 2026-11-16): every block gets its own step, in order, on its own
/// state and with the whole budget, however far the chain's head is by then (M2 may run behind the feed); the bounds
/// refresh and a candidate are not cut short, and the minute's work does not wait for a calm head.
pub static EVERY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Require a whole-block winning certificate to authorize a send.
pub static PROOF_FIFO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Process canonical heights in order, with a separate decision about winning certificates.
pub static ORDERED_FIFO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn proof_fifo() -> bool {
    PROOF_FIFO.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn ordered_fifo() -> bool {
    proof_fifo() || ORDERED_FIFO.load(std::sync::atomic::Ordering::Relaxed)
}

fn expired(until: Option<Instant>) -> bool {
    until.is_some_and(|limit| Instant::now() >= limit)
}

pub fn every() -> bool {
    ordered_fifo() || EVERY.load(std::sync::atomic::Ordering::Relaxed)
}
/// The engine is stopping (M1 has asked M2 to save): M2 takes its queue whole to reach the request.
pub static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf guards (1 unless set): plans start with the exact-state guards (`exec::guards`) and CHECK nearly the planned
/// gain; guards=0 is the band executor (owner's data 11-16: the guard forfeits most standing chances).
pub static GUARDS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
/// m2.conf flop (0 unless set): a cycle whose own program failed the last k times it was priced is priced again only
/// 2^k blocks later, 64 at most (`Search::flop`).
pub static FLOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf `line_off` (0 = off): a pool not priced by native math whose edges WITHOUT A CURVE let this many candidates
/// through in a minute leaves the hot path for 30 minutes (the background loop keeps searching it), whether or not
/// the search is behind. Measured 2026-11-18 over 15.5 h: 65 such pools (a learned hook form, Equator, TideFi) made
/// 68% of all candidates and 88% of the evaluation time, and none of the day's 32 wins went through one of them.
pub static LINE_OFF: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// m2.conf early (0 unless set). 2, per level (owner 2026-11-23: one 2-hop and one 3-hop plan a pool): once every 2-hop
/// cycle through a moved pool is resolved, its best 2-hop plan over the threshold goes to M3, no 3-hop work waited for;
/// the 3-hop plans go as before, M3 letting one through a pool a 2-hop of ours flies through (m3.conf levels=1).
/// 3 (owner 2026-11-24): 2, and the 3-hop length in batches of pools, the most mispriced first, each batch's plans sent at
/// its end; once a newer block waits the 3-hop work stops: the best plan found so far of each pool not done goes (exact,
/// not proven best), the pools not done wait (`Search::cut_off`) and are searched in spare time only, at the end of a
/// later step that was not cut, newest first, until a block waits; one that moves again is searched as a moved pool.
pub static EARLY: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// m2.conf closed (owner's two-pass M2, 2026-11-24; `Search::pass1`): 0 off (the search as before, bit for bit); 1 pass 1
/// at each step's start, its plans sent; 2 pass 1 made, planned and counted (pass1.tsv, m2.log `closed`), none sent
pub static CLOSED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// m2.conf qprobe=1 (with closed): per moved pool not of class A, each edge's exact quote timed once at 0.01 of its input
/// token and the cycles it would close with class-A hops counted (`Search::p1_q`, m2.log `qprobe`): what admitting its
/// family to pass 1 as quote-only hops would cost
pub static QPROBE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf p1_forms=1 (with closed): pass 1 takes every pool's form (`ports::segments_with(.., true)`: fees a hook or a
/// fee module answers, forms reading the clock), not only those reading their pool's own words (`ports::segments`,
/// `ports::OWN_WORDS`): `p1_remake` makes them again whenever a word they read is written or, reading the block
/// context, at every step
pub static P1_FORMS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf p1_metric=1 (with closed, p1_forms=0): Metric pools take every form in pass 1 though they read the clock (the
/// owner's exception, 2026-11-25: closed form and most of the money); other pools only the forms of their own words
pub static P1_METRIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// m2.conf p1_walk (default 64; 0: whole): the most bitmap steps pass 1 walks a concave pool's ranges (`p1_remake`);
/// a cycle whose optimum reaches the end of such a walk has that pool walked whole, at once
pub static P1_WALK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(64);
/// m2.conf p1_lane (families as `fam_key` names them, comma-separated; `all`; empty: none): pools of these families
/// without segments but with a proven rate bound on every edge join pass 1 as quote-only hops (`p1_found`)
pub static P1_LANE: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());
/// m2.conf p1_noseg (families as `fam_key` names them, comma-separated): their segments are not made (too slow a
/// build for pass 1, measured: `p1_seg`); in `p1_lane` too they are quote-only hops, else pass 2 alone prices them
pub static P1_NOSEG: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// A pool's family as pass 1 counts it (qprobe, p1_lane): `Fam/native`, `Fam/revm`, or `Fam/` + its port's kind.
pub fn fam_key(g: &Graph, info: &HashMap<u32, Info>, p: u32) -> String {
    let (pl, f) = (&g.pools[p as usize], info.get(&p).copied().unwrap_or_default());
    format!("{:?}/{}", pl.fam, if f.native { "native".into() } else if f.port { crate::ports::kind_of(pl) } else { "revm".into() })
}
/// m2.conf par_cache=1: a step's check of which edges' bounds still hold (`bound_unchanged`: every read word, generation,
/// clock bit and metadata compared) on the step's workers in chunks taken in turn, not on the coordinator alone (25 ms
/// p50 of a busy step, 26% of it, live 2026-11-24); 2: both ways, compared (`PAR_CACHE_N`: parallel checks, mismatches)
pub static PAR_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// m2.conf bu_gen: how `bound_unchanged` compares a held bound's read words (`BoundCache::rd`). 0: every word against the
/// replica. 1: a contract whose words the replica has not changed since the bound was held (`Graph::contract_gen`, moved
/// by every write, load, merge, removal and reset of its words) is not compared word by word. 2: both, the old answer
/// used; `BU_GEN_N` counts [comparisons, differing, words compared old, words compared by generation, ns old, ns by
/// generation, full_rd words compared (V4 manager / Balancer vault path), `bound_unchanged` calls, their ns, cache stages,
/// full_rd ns]
pub static BU_GEN: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub static BU_GEN_N: [std::sync::atomic::AtomicU64; 11] = [const { std::sync::atomic::AtomicU64::new(0) }; 11];
pub static PAR_CACHE_N: [std::sync::atomic::AtomicU64; 2] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
/// m2.conf model_first (0 unless set): where a port's tangent is taken (`first_priced`). 1: at the smallest size the
/// port's own model prices; 2: as before, the new search run beside it and compared (TANGENT[3] counts the differences).
pub static MODEL_FIRST: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// A minute's tangent searches (m2.log `tangent sizes`): searches, sizes the model passed over without a simulation, full
/// quotes made, searches where the two ways differ (model_first=2).
pub static TANGENT: [std::sync::atomic::AtomicU64; 4] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
/// The candidate stage's parts a minute (m2.log `candidate stage`): pieces' bounds computed and their microseconds (wall
/// of the step, on the threads), the cuts and sorts after them (wall).
pub static CAND_T: [std::sync::atomic::AtomicU64; 3] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
const ETHS: [Address; 2] = [Address::ZERO, address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE")];
const STARTS: [Address; 1] = [WETH];
const HOPS: usize = 16;
/// Starts whose gains stay in kind (no sale): USDG settles straight to OWNER via SWEEP, skipping 2d SELL (-37k..79k gas + 1 bps).
pub const KEPT: [Address; 1] = [crate::exec::USDG];

/// Memory pressure (the watchdog: set from 12 GiB, cleared under 8): the search, evaluation and the builder's batches stop
/// early (an incomplete step), the bounds refresh still runs.
pub static PRESSURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn pressed() -> bool {
    PRESSURE.load(std::sync::atomic::Ordering::Relaxed)
}

/// What each live thread is doing (thread, since ms, what): the memory watchdog prints it. One entry per thread, gone with
/// it (the scoped workers of every parallel call are new threads: a list kept for minutes grew to thousands of entries
/// and every call scanned it under this lock).
pub static DOING: std::sync::LazyLock<std::sync::Mutex<HashMap<std::thread::ThreadId, (String, u64, String)>>> = std::sync::LazyLock::new(Default::default);

struct Gone(std::thread::ThreadId);

impl Drop for Gone {
    fn drop(&mut self) {
        if let Ok(mut d) = DOING.lock() {
            d.remove(&self.0);
        }
    }
}

thread_local! {
    static GONE: Gone = Gone(std::thread::current().id());
}

/// Pools (by identity) that made the engine panic: kept off everything until reviewed (main loads state/panics.tsv).
pub static SKIP: std::sync::LazyLock<std::sync::RwLock<HashSet<(Address, B256)>>> = std::sync::LazyLock::new(Default::default);

/// Whether a pool made the engine panic before (isolated).
pub fn skipped(g: &Graph, p: u32) -> bool {
    g.pools.get(p as usize).is_some_and(|q| SKIP.read().is_ok_and(|s| s.contains(&(q.addr, q.id))))
}

pub fn doing(what: String) {
    let t = std::thread::current();
    GONE.with(|_| {});
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    if let Ok(mut d) = DOING.lock() {
        let e = d.entry(t.id()).or_insert_with(|| (t.name().map_or_else(|| format!("{:?}", t.id()), str::to_string), now, String::new()));
        (e.1, e.2) = (now, what);
    }
}
const SAFE: f64 = 1.0 + 1e-9;
/// The margin rule (M2-PROOF.md section 9): an edge whose log margin exceeds MU_W is outside it, and slack on a cycle's
/// summed margin for floating-point rounding.
const MU_W: f64 = 0.02;
const TOL: f64 = 1e-9;

#[derive(Clone, Copy, Default, Debug)]
pub struct Edge {
    pub p: u32,
    pub i: u8,
    pub j: u8,
    pub a: u32,
    pub b: u32,
    pub c: f64,
    pub r: f64,
    pub k: f64,
    /// curvature 1/D of the output bound (0: none known; M2-PROOF.md E3, E4)
    pub q: f64,
    pub live: bool,
    pub sure: bool,
    pub x0e: u8,
    /// not a price source: a hooked V4 pool (its ranges are its hook's accounting) or one whose ranges hold more than the
    /// PoolManager does
    pub nosrc: bool,
    /// its bound is proven (`proven_e`): an audited curve, a native curve or a constant-product pair's
    pub pv: bool,
    /// its last bounding missed state (fetched for the next block): out of the search until bounded again, its last
    /// bound and proof kept (a fetch's delay is no lost proof: the pool keeps its status and its place on the hot path)
    pub unk: bool,
}

/// The rest of what an edge's bound established, beside it (`Search::fx`: the search reads only `Edge`); `bound` makes
/// them, `set` alone writes them, `Built` and snapshots carry them: the block it became unknown at (unknown for over 240
/// blocks it is no proof); a constant-product bound whose fee held; a port's state-derived curve [c, r, b, cap] and
/// whether it is audited (then it is the bound); nothing executes at any probe size; why the cap is infinite (0 finite;
/// 1 V4 capacity not scanned, 2 a hook returning deltas, 3 no cap, 4 a sample above the cap); what its quotes read (bit
/// 0 the clock, 1 the gas price, 2 the output moved with the clock, 3 its proven curve read the clock: made again every
/// second, never calm); its probe sample (size 10^x0e, output).
#[derive(Clone, Copy, Default, Debug)]
pub struct Fact {
    pub unk_at: u64,
    pub cpok: bool,
    pub cf: Option<[f64; 4]>,
    pub aud: bool,
    pub empty: bool,
    pub kinf: u8,
    /// what its quotes read of the block context (`quote::clocked`: 1 the clock, 2 the gas price, 32 a block number or
    /// hash), and 4 its output moves with the clock, 8 its audited curve reads it, 16 no block number was read: the bound
    /// holds through the L1 blocks of its second
    pub read: u8,
    pub probe: (u8, Option<U256>),
}

/// An edge's output pieces (M2-PROOF.md E12), beside its bound: its output is at most c plus, over every split of the
/// input among the pieces (r, q, k), the sum of min(H_{r,q}(z), k) of each one's share z. A native pool's liquid ranges on
/// the way (c = 0), a DODO pool's two sides of its target. The edge's excess is at most c's value plus the pieces' own
/// (`Search::excess_at`), and a line of any slope lies above it (`piece_line`).
pub type Prof = (f64, Vec<[f64; 3]>);

/// The line a + d z above an edge's pieces for every z >= 0, for the slope d the pieces have at input x when it is split
/// best among them (their tangent there). Any d >= 0 gives a line above: a = c + the sum over the pieces of sup_z
/// (min(H(z), k) - d z), each `gain` of the piece scaled by 1/d, rounded up; x only chooses d.
fn piece_line(p: &Prof, x: f64) -> Option<(f64, f64)> {
    line_at(p, &kinks(&p.1), x)
}

/// A kink of the input the pieces take (`kinks`): (s, change of slope, fill, the rate there).
type Kink = (f64, f64, f64, f64);

/// The input the pieces take at marginal rate d = 1/s^2, split best among them: a curved piece takes
/// (sqrt(r) s - 1) / (r q), linear in s from s = 1/sqrt(r) until its cap fills at s = 1/((1 - q k) sqrt(r)); one without
/// curvature takes its whole fill k / r at d = r, as one whose cap fills before its curvature shows (q k < 10^-9: its
/// two kinks would cancel slopes of 1/q, the others' with them). So it is piecewise linear in s: its kinks, sorted.
fn kinks(v: &[[f64; 3]]) -> Vec<Kink> {
    let mut ev = vec![];
    for p in v.iter().filter(|p| p[0] > 0.0) {
        let s = 1.0 / p[0].sqrt();
        if p[1] > 0.0 && p[1] * p[2] >= 1e-9 {
            ev.push((s, s / p[1], 0.0, p[0]));
            if p[1] * p[2] < 1.0 {
                let e = s / (1.0 - p[1] * p[2]);
                ev.push((e, -s / p[1], 0.0, e.powi(-2)));
            }
        } else {
            ev.push((s, 0.0, p[2] / p[0], p[0]));
        }
    }
    ev.sort_by(|a, b| a.0.total_cmp(&b.0));
    ev
}

/// `piece_line` with the pieces' kinks (`kinks`).
fn line_at((c, v): &Prof, ev: &[Kink], x: f64) -> Option<(f64, f64)> {
    if !(v.iter().all(|p| p[0].is_finite()) && x >= 0.0) {
        return None;
    }
    // the rate at which the pieces together take x (any result is a valid slope)
    let (mut w, mut m, mut at) = (0.0, 0.0, ev.first()?.0);
    let mut d = None;
    for &(s, dm, fill, r) in ev {
        if m > 0.0 && w + m * (s - at) >= x {
            break;
        }
        w += m * (s - at);
        if w + fill >= x {
            d = Some(r);
            break;
        }
        (w, m, at) = (w + fill, m + dm, s);
    }
    // (past the last kink: on at the slope left, or, all filled, a slope near 0 where the line is their caps' sum)
    let d = d.unwrap_or_else(|| if m > 0.0 { (at + (x - w) / m).powi(-2) } else { ev[0].3 * 1e-18 });
    // (a nearly straight piece absorbs x at a d within rounding under its rate, where its gain is that rounding over its
    // curvature: unbounded as the curvature goes to 0 (a tail of 2^128 - 1 liquidity put the line 18 times over the
    // tangent, run 232): the line at that rate instead, within 10^-12 of the tangent)
    let d = v.iter().map(|p| p[0]).filter(|&r| r > d && r <= d * (1.0 + 1e-12)).fold(d, f64::max);
    // (a piece whose rate is at most d adds nothing: left out, so a rate equal to d is not rounded above it, where a piece
    // with no curvature and no cap would read as unbounded)
    let a = v.iter().filter(|p| p[0] > d).fold(*c, |a, p| up(a + gain(Bd { c: 0.0, r: up(p[0] / d), k: p[2], q: p[1] })));
    (a.is_finite() && d.is_finite() && d > 0.0).then_some((a, d))
}

/// A hop's output at most at input z (`Search::piece_gain`): the least of its bound, an optional concave `m.ctx` spot
/// cap (`out(z) <= sr * z`), and its pieces' line there.
fn piece_out((b, p, cap_r): &(Bd, Option<(&Prof, &[Kink])>, Option<f64>), z: f64) -> f64 {
    let mut m = up(b.c + hyp(b.r, b.q, z)).min(b.k);
    if let Some(sr) = *cap_r {
        m = m.min(up(sr * z));
    }
    p.as_ref().and_then(|(p, ev)| line_at(p, ev, z)).map_or(m, |(a, d)| m.min(up(a + up(d * z))))
}

/// Golden-section piece+spot upper bound on cycle gain over `fs`, returning early once proven `<= bar`.
fn piece_gain_bar_hops(fs: &[(Bd, Option<(&Prof, &[Kink])>, Option<f64>)], tol: f64, bar: f64) -> f64 {
    if fs.iter().any(|f| !f.0.r.is_finite() || !f.0.c.is_finite()) {
        return f64::INFINITY;
    }
    let out = |x: f64| fs.iter().fold(x, |z, f| piece_out(f, z));
    let top = out(f64::MAX);
    if !top.is_finite() {
        return f64::INFINITY;
    }
    let g0 = up(out(0.0));
    let (mut a, mut b) = (0.0, top);
    let (mut ga, mut gb, mut ob) = (g0, up(out(top) - top), out(top));
    let (mut m1, mut m2) = (b - 0.618_033_988_749_895 * (b - a), a + 0.618_033_988_749_895 * (b - a));
    let (mut o1, mut o2) = (out(m1), out(m2));
    let (mut g1, mut g2) = (up(o1 - m1), up(o2 - m2));
    let n_err = fs.len() as f64 * 1e-9;
    for _ in 0..60 {
        let ub = up(up(up(g1.max(g2).max(ga).max(gb).max(g0) + up(b - a)) + up(n_err * ob)) * SAFE);
        if b - a < tol || (bar > 0.0 && ub <= bar) {
            return ub;
        }
        if g1 < g2 {
            (a, ga, m1, o1, g1) = (m1, g1, m2, o2, g2);
            m2 = a + 0.618_033_988_749_895 * (b - a);
            o2 = out(m2);
            g2 = up(o2 - m2);
        } else {
            (b, gb, ob, m2, o2, g2) = (m2, g2, o2, m1, o1, g1);
            m1 = b - 0.618_033_988_749_895 * (b - a);
            o1 = out(m1);
            g1 = up(o1 - m1);
        }
    }
    up(up(up(g1.max(g2).max(ga).max(gb).max(g0) + up(b - a)) + up(n_err * ob)) * SAFE)
}

/// Sound single-context pre-test over assembled hop bounds `fs`:
/// 1) Outward-rounded product of `c == 0` spot-capped rates `<= 1.0` -> proven zero gain (`reason = 2`).
/// 2) Composed single-context curve bound `gain(then(bds)) <= bar` (`reason = 3`).
/// 3) Piece + spot-cap golden-section upper bound `<= bar` (`reason = 4`).
fn pretest_hops(fs: &[(Bd, Option<(&Prof, &[Kink])>, Option<f64>)], bar: f64) -> Option<(f64, usize)> {
    if fs.iter().all(|f| f.0.c == 0.0) {
        let rprod = fs.iter().fold(1.0, |a, f| up(a * f.2.map_or(f.0.r, |sr| f.0.r.min(sr))));
        if rprod <= 1.0 {
            return Some((0.0, 2));
        }
    }
    let g_cf = gain(fs.iter().fold(ID, |a, f| then(a, f.0)));
    if g_cf <= bar {
        return Some((g_cf, 3));
    }
    let g_pg = piece_gain_bar_hops(fs, (bar * 1e-3).max(0.0), bar);
    let best = g_cf.min(g_pg);
    (best <= bar).then_some((best, 4))
}

/// A direction whose model is not our execution: no bound claimed, no proof (a port's bad direction, an edge an
/// evaluation found unmodelled).
fn unmodel(f: &mut Edge, x: &mut Fact) {
    (f.c, f.r, f.q) = (f64::INFINITY, f64::INFINITY, 0.0);
    (x.cpok, x.cf, x.aud, x.read) = (false, None, false, x.read & !8);
}

/// Output bound min(c + H(x), k) with H(x) = r x / (1 + r q x); q = 1/D is the curvature, 0 for a straight line
/// (M2-PROOF.md, section 3).
#[derive(Clone, Copy, Debug)]
struct Bd {
    c: f64,
    r: f64,
    k: f64,
    q: f64,
}

const ID: Bd = Bd { c: 0.0, r: 1.0, k: f64::INFINITY, q: 0.0 };
/// no bound at all: a hop whose output is not provably concave (M2-PROOF.md, A2); never pruned
const OPEN: Bd = Bd { c: f64::INFINITY, r: f64::INFINITY, k: f64::INFINITY, q: 0.0 };

/// Outward rounding: +, -, *, /, sqrt are correctly rounded, so the exact result of one lies within one ulp of
/// the float: `up` is at or above it, `dn` at or below (a nonnegative quantity stays nonnegative).
pub fn up(x: f64) -> f64 {
    x.next_up()
}
pub fn dn(x: f64) -> f64 {
    if x == f64::INFINITY { f64::MAX } else if x > 0.0 { x.next_down() } else { x.max(0.0) }
}
/// a * b rounded up, 0 when either is 0 (0 * inf is 0 here: a rate 0 hop pays nothing whatever came in)
fn mul_up(a: f64, b: f64) -> f64 {
    if a == 0.0 || b == 0.0 { 0.0 } else { up(a * b) }
}
/// The least f64 at or above n (upward cap conversion): its top 53 bits, plus one if any lower bit is set,
/// scaled by an exact power of two.
pub fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    let top = (n >> s).to::<u64>();
    (top + (n != U256::from(top) << s) as u64) as f64 * f64::from_bits((1023 + s as u64) << 52)
}
/// The greatest f64 at or below n.
pub fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    (n >> s).to::<u64>() as f64 * f64::from_bits((1023 + s as u64) << 52)
}

/// An edge bound (c, r, k, q) at input x: min(c + H(x), k), rounded up.
pub fn at(c: f64, r: f64, k: f64, q: f64, x: f64) -> f64 {
    up(c + hyp(r, q, x)).min(k)
}

/// H(x) = r x / (1 + r q x) = 1 / (1/(r x) + q), rounded up (x = inf: 1/q).
fn hyp(r: f64, q: f64, x: f64) -> f64 {
    if r <= 0.0 || x <= 0.0 {
        return 0.0;
    }
    if q <= 0.0 {
        return up(r * x);
    }
    up(1.0 / dn(dn(1.0 / up(r * x)) + q))
}

/// p, then q (Theorem 1): c, r, k rounded up, the curvature down.
fn then(p: Bd, q: Bd) -> Bd {
    if p.r.is_infinite() || q.r.is_infinite() {
        return OPEN;
    }
    Bd { c: up(q.c + mul_up(q.r, p.c)), r: mul_up(q.r, p.r), k: at(q.c, q.r, q.k, q.q, p.k), q: if q.r > 0.0 { dn(q.q + dn(p.q / q.r)) } else { q.q } }
}

/// Best output minus input under a bound (Theorem 4), rounded up. Rate at most 1: c (and at most k). Otherwise, with
/// curvature, the free optimum c + (sqrt r - 1)^2 / (r q) at x* = (sqrt r - 1) / (r q), sqrt r - 1 taken as
/// (r - 1) / (sqrt r + 1) (no cancellation); the cap's k - x_k (x_k where c + H reaches k) only where x_k <= x* is
/// certified, else min(k, the free optimum).
fn gain(b: Bd) -> f64 {
    let (c, r, k, q) = (b.c, b.r, b.k, b.q);
    if r.is_infinite() || c.is_infinite() {
        return f64::INFINITY;
    }
    (if r <= 1.0 || k <= c {
        c.min(k)
    } else if q > 0.0 {
        let (s_hi, s_lo) = (up(up(r - 1.0) / dn(dn(r.sqrt()) + 1.0)), dn(dn(r - 1.0) / up(up(r.sqrt()) + 1.0)));
        let free = up(c + up(up(s_hi * s_hi) / dn(r * q)));
        let (y_lo, y_hi) = (dn(k - c), up(k - c));
        let x_lo = dn(y_lo / up(r * up(1.0 - dn(q * y_lo))));
        let den = dn(1.0 - up(q * y_hi));
        let x_hi = if den > 0.0 { up(y_hi / dn(r * den)) } else { f64::INFINITY };
        if k.is_finite() && x_hi <= dn(s_lo / up(r * q)) { up(k - x_lo).min(free) } else { free.min(k) }
    } else if !k.is_finite() {
        f64::INFINITY
    } else {
        up(k - dn(dn(k - c) / r))
    }) * SAFE
}


/// The deep search's per-tail tables (d, x): m edges back to the tail, any / holding an exotic edge.
type Tables = (Vec<Vec<f64>>, Vec<Vec<f64>>);

/// An f64 ordered for a max-heap (NaN never occurs: callers pass widths of finite or infinite capacity).
#[derive(PartialEq, PartialOrd, Clone, Copy)]
pub struct Ordered(f64);
impl Eq for Ordered {}
impl Ord for Ordered {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&o.0)
    }
}
fn ordered(x: f64) -> Ordered {
    Ordered(x)
}

fn eb(e: &Edge) -> Bd {
    Bd { c: e.c, r: e.r, k: e.k, q: e.q }
}

fn unique_join_cycles<'a, const N: usize>(cycles: impl Iterator<Item = &'a [u32]>) -> Vec<Vec<u32>> {
    let mut seen = FxSet::<[u32; N]>::default();
    let mut result = Vec::new();
    for edges in cycles {
        let first = edges.iter().enumerate().min_by_key(|(_, e)| *e).unwrap().0;
        let mut cycle = [u32::MAX; N];
        let split = edges.len() - first;
        cycle[..split].copy_from_slice(&edges[first..]);
        cycle[split..edges.len()].copy_from_slice(&edges[..first]);
        if seen.insert(cycle) {
            result.push(cycle[..edges.len()].to_vec());
        }
    }
    result
}

impl Edge {
    /// In the search: its state is known and its bound allows some output (a cap of zero proves it can carry none).
    fn useful(&self) -> bool {
        self.live && !self.unk && self.k > 0.0
    }
}

/// Upper bound of a hop's output against its input: nondecreasing, piecewise linear through breakpoints (x, y) from
/// x = 0, slope `tail` after the last, never above `cap`.
#[derive(Clone, Debug, Default)]
pub struct Env {
    x: Vec<f64>,
    y: Vec<f64>,
    tail: f64,
    cap: f64,
}

/// Units of rounding in the pool's favour, on each side (M2-PROOF.md A2): an exact output at input x is at least the
/// hop's real-valued (concave) curve at x - ROUND input units, less ROUND output units. A sample (x, y) is therefore the
/// point (x - ROUND, y + ROUND) above that curve. A native CL swap rounds in every step that moves liquidity: its samples
/// use ROUND + 3 per step (native::steps).
const ROUND: f64 = 8.0;
/// Liquid ranges a native pool's pieces hold each by itself (E12; those beyond are one piece).
const PIECES: usize = 6;

impl Env {
    /// The single-sample bound c + r x (`Edge`), capped.
    fn line(c: f64, r: f64, k: f64) -> Env {
        Env { x: vec![0.0], y: vec![c], tail: r, cap: k }
    }

    /// From exact outputs y_i at increasing inputs x_i, under A2 with an unknown flat input fee (the curve is 0 up to some
    /// δ ≥ 0, concave and nondecreasing after; M2-PROOF.md E7): at a_i = x_i − ε it is at most b_i = y_i + ε, at x_i at
    /// least y_i. Past a_i it rises at most at s_i = the least (b_i − y_j)/(a_i − x_j) over earlier samples with y_j > 0
    /// (they lie past δ; concavity bounds every later derivative by that chord). Before a_i it is at most
    /// max(0, b_i − t_i (a_i − x)) with t_i = the largest (y_j − b_i)/(x_j − a_i) over later samples, at least 0. The bound
    /// is the least of these branches (a sample with no earlier positive one bounds only backward), kept exactly at every
    /// kink. None where the samples contradict concavity, or bound no slope at all.
    fn from(s: &[(f64, f64)], cap: f64) -> Option<Env> {
        Self::from_eps(s, cap, ROUND)
    }

    /// `from` with rounding e units on each side of every sample.
    fn from_eps(s: &[(f64, f64)], cap: f64, e: f64) -> Option<Env> {
        let n = s.len();
        let (a, b): (Vec<f64>, Vec<f64>) = s.iter().map(|p| (p.0 - e, (p.1 + e) * SAFE)).unzip();
        if n == 0 || a[0] <= 0.0 || s.windows(2).any(|w| w[1].0 <= w[0].0) {
            return None;
        }
        let fwd: Vec<Option<f64>> = (0..n).map(|i| (0..i).filter(|&j| s[j].1 > 0.0 && s[j].0 < a[i]).map(|j| (b[i] - s[j].1) / (a[i] - s[j].0) * SAFE).min_by(|x, y| x.total_cmp(y))).collect();
        let back: Vec<f64> = (0..n).map(|i| (i + 1..n).map(|j| (s[j].1 - b[i]) / (s[j].0 - a[i]) / SAFE).fold(0.0, f64::max)).collect();
        // a chord after a_i steeper than every derivative after it: not concave
        if (0..n).any(|i| fwd[i].is_some_and(|f| back[i] > f * (1.0 + 1e-9))) || fwd.iter().all(|f| f.is_none()) {
            return None;
        }
        let branch = |i: usize, x: f64| if x <= a[i] { (b[i] - back[i] * (a[i] - x)).max(0.0) } else { fwd[i].map_or(f64::INFINITY, |f| b[i] + f * (x - a[i])) };
        let at = |x: f64| (0..n).map(|i| branch(i, x)).fold(f64::INFINITY, f64::min);
        // every kink: 0, each a_i, where a backward line meets 0, and where any two lines cross
        let mut lines: Vec<(f64, f64, f64)> = (0..n).map(|i| (a[i], b[i], back[i])).collect();
        lines.extend((0..n).filter_map(|i| fwd[i].map(|f| (a[i], b[i], f))));
        let mut xs = vec![0.0];
        xs.extend(a.iter().copied());
        xs.extend((0..n).filter(|&i| back[i] > 0.0).map(|i| a[i] - b[i] / back[i]));
        for (k, &(x1, y1, m1)) in lines.iter().enumerate() {
            for &(x2, y2, m2) in &lines[k + 1..] {
                if m1 != m2 {
                    xs.push((y2 - y1 + m1 * x1 - m2 * x2) / (m1 - m2));
                }
            }
        }
        xs.retain(|x| x.is_finite() && *x >= 0.0);
        xs.sort_by(|p, q| p.total_cmp(q));
        xs.dedup_by(|p, q| *p - *q <= 1e-12 * q.abs().max(1.0));
        let ys: Vec<f64> = xs.iter().map(|&x| at(x)).collect();
        // past the last kink every branch is a forward line and the flattest is the least
        let tail = fwd.iter().flatten().fold(f64::INFINITY, |t, &f| t.min(f));
        (ys.iter().all(|y| y.is_finite()) && ys.windows(2).all(|w| w[1] >= w[0] * (1.0 - 1e-12))).then(|| Env { x: xs, y: ys, tail, cap })
    }

    fn at(&self, x: f64) -> f64 {
        let n = self.x.len();
        let v = if x >= self.x[n - 1] {
            self.y[n - 1] + self.tail * (x - self.x[n - 1])
        } else {
            let i = self.x.partition_point(|&b| b <= x);
            self.y[i - 1] + (self.y[i] - self.y[i - 1]) * ((x - self.x[i - 1]) / (self.x[i] - self.x[i - 1]))
        };
        v.min(self.cap)
    }

    /// Smallest input whose bound reaches v, erring small (a larger input would understate the cycle's bound): values at
    /// a kink agree only up to rounding.
    fn inv(&self, v: f64) -> f64 {
        let (n, v) = (self.x.len(), v * (1.0 - 1e-12));
        if v <= self.y[0] {
            return 0.0;
        }
        if v > self.cap {
            return f64::INFINITY;
        }
        if v > self.y[n - 1] {
            return if self.tail > 0.0 { self.x[n - 1] + (v - self.y[n - 1]) / self.tail } else { f64::INFINITY };
        }
        let i = self.y.partition_point(|&b| b < v);
        self.x[i - 1] + (self.x[i] - self.x[i - 1]) * ((v - self.y[i - 1]) / (self.y[i] - self.y[i - 1]))
    }

    /// The pointwise larger of two envelopes, at the union of their breakpoints: on each piece between them both are linear,
    /// their larger is convex, and the chord joining its ends is above it.
    fn max(&self, o: &Env) -> Env {
        let mut x: Vec<f64> = self.x.iter().chain(&o.x).copied().collect();
        (x.sort_by(|a, b| a.total_cmp(b)), x.dedup());
        let y = x.iter().map(|&v| self.at_raw(v).max(o.at_raw(v))).collect();
        Env { x, y, tail: self.tail.max(o.tail), cap: self.cap.max(o.cap) }
    }

    /// `at` without the cap.
    fn at_raw(&self, x: f64) -> f64 {
        let n = self.x.len();
        if x >= self.x[n - 1] {
            return self.y[n - 1] + self.tail * (x - self.x[n - 1]);
        }
        let i = self.x.partition_point(|&b| b <= x);
        self.y[i - 1] + (self.y[i] - self.y[i - 1]) * ((x - self.x[i - 1]) / (self.x[i] - self.x[i - 1]))
    }

    fn kinks(&self) -> impl Iterator<Item = f64> + '_ {
        self.x[1..].iter().copied().chain(std::iter::once(self.inv(self.cap)).filter(|x| x.is_finite()))
    }
}

/// Best profit (output minus input) a cycle can make under its hops' bounds. The composite bound is piecewise linear,
/// so the maximum sits at a kink of some hop, mapped back to the cycle's input; infinite when uncapped and gaining
/// beyond every kink.
fn ub(es: &[&Env]) -> f64 {
    let f = |x: f64| es.iter().fold(x, |a, e| e.at(a));
    // the domain's end x = 0 too: a bound's constant can make the most there
    let mut best = f(0.0);
    for h in 0..es.len() {
        for b in es[h].kinks() {
            let x = es[..h].iter().rev().fold(b, |v, e| e.inv(v));
            if x.is_finite() {
                best = best.max(f(x) - x);
            }
        }
    }
    if f(1e70) - 1e70 > best { f64::INFINITY } else { best }
}

/// One evaluation's opportunities (kind, opportunity, microseconds into the step), per kind (count, microseconds), fetches,
/// bound violations (path, bound, exact profit), and each pool of an evaluation over 5 ms with its microseconds.
#[allow(clippy::type_complexity)]
type Evald = (Vec<(u8, Opp, u64)>, [[u64; 2]; 3], Fetch, Vec<(Vec<(u32, u8, u8)>, f64, f64, U256)>, Vec<(u32, u64)>, [u64; 3]);
/// A deferred certificate: the candidate's index, the solver's start input, its priced input, its bound less its cost.
type Pend = (usize, Option<U256>, Option<U256>, f64, f64);

/// Exact single-context (`m.ctx`) upper bound for one edge, cached per worker across a single `(h, ctx)` step.
enum MPre {
    /// Edge is proven to revert for all inputs at `m.ctx` (`out(x) = 0`).
    Zero,
    /// Tighter sound `m.ctx` upper bound (no rollover widening): `(bd, optional_pieces_with_kinks, optional_spot_cap)`.
    Bound(Bd, Option<(Prof, Vec<Kink>, f64)>, Option<f64>),
}

/// Per-worker `Mirror` caches reused across all evaluation waves of one `(h, ctx)` step.
#[derive(Default)]
#[allow(clippy::type_complexity)]
struct EvalCache {
    memo: HashMap<(Option<Address>, Address, Vec<u8>), ((bool, Vec<u8>, u64), Vec<(Address, B256, B256)>, u8, bool)>,
    solver: crate::quote::SolverSamples,
    memo32: FxMap<(Address, &'static str), (Option<u32>, Vec<(Address, B256, B256)>, u8)>,
    memo_tf: FxMap<v4h_73036032::MemoKey, (Option<v4h_73036032::Setup>, Vec<(Address, B256, B256)>, u8)>,
    memo_metric: FxMap<Address, (Option<metric::Pre>, Vec<(Address, B256, B256)>, u8)>,
    fees: HashMap<Address, Option<[u32; 2]>>,
    raised: HashMap<(B256, u64, u64), Option<Vec<(B256, B256)>>>,
    m_pre: FxMap<u32, Option<MPre>>,
}

/// E11's envelope from samples (x, Y, s) at increasing x: the curve is at most Y at x, rises at most at slope s after x, and
/// never falls; below the first sample it is at most the first Y. The least of the lines and caps, exactly (every kink).
fn sup_env(pts: &[(f64, f64, f64)], cap: f64) -> Option<Env> {
    if pts.is_empty() {
        return None;
    }
    let n = pts.len();
    // the bound at x: the least line of the samples at or below x, capped by the next sample's Y
    let at = |x: f64| {
        let k = pts.partition_point(|p| p.0 <= x);
        if k == 0 {
            return pts[0].1;
        }
        let line = pts[..k].iter().map(|p| p.1 + p.2 * (x - p.0)).fold(f64::INFINITY, f64::min);
        if k < n { line.min(pts[k].1) } else { line }
    };
    // kinks: the samples and every crossing of two lines, or of a line and a cap, in the interval after the line's start
    let mut xs: Vec<f64> = vec![0.0];
    xs.extend(pts.iter().map(|p| p.0));
    for a in 0..n {
        for b in a + 1..n {
            // Ya + sa (x - xa) = Yb + sb (x - xb), from xb on
            let ((xa, ya, sa), (xb, yb, sb)) = (pts[a], pts[b]);
            if sa > sb {
                xs.push(xb.max((yb - ya + sa * xa - sb * xb) / (sa - sb)));
            }
            if pts[a].2 > 0.0 {
                xs.push(pts[a].0 + (pts[b].1 - pts[a].1) / pts[a].2);
            }
        }
    }
    xs.retain(|x| x.is_finite() && *x >= 0.0);
    xs.sort_by(|a, b| a.total_cmp(b));
    xs.dedup_by(|a, b| (*a - *b).abs() <= 1e-9 * b.abs().max(1.0));
    let last = xs[xs.len() - 1];
    let tail = pts.iter().map(|p| p.2).fold(f64::INFINITY, f64::min);
    let ys: Vec<f64> = xs.iter().map(|&x| at(x)).collect();
    // past the last kink only the flattest line is left (every steeper one crossed it there)
    (ys.windows(2).all(|w| w[1] >= w[0] * (1.0 - 1e-12))).then(|| Env { x: xs, y: ys, tail, cap }).filter(|_| last.is_finite())
}

/// Why a moved pool's cycles of a length were not all evaluated (`Step::why_cov`).
const WHY: [&str; 5] = ["search cut", "unknown edge near", "candidate not reached", "shorter length unproven", "budget ended"];

#[derive(Default)]
pub struct Search {
    pub tid: FxMap<Address, u32>,
    pub tok: Vec<Address>,
    dec: Vec<u32>,
    pub edges: Vec<Edge>,
    /// each edge's other facts (`Fact`), by edge
    fx: Vec<Fact>,
    /// the output pieces of the edges that have them (`Prof`; written by `set` with the bound they belong to)
    prof: FxMap<u32, Prof>,
    /// per-edge read-word & metadata fingerprint of the last complete bound (skip unchanged re-bounds soundly)
    bcache: HashMap<u32, BoundCache>,
    /// reusable dense pool bar scratch table for `step` (initialized to +inf; only `ap` entries touched per level)
    pool_bar: Vec<f64>,
    primed: HashMap<u32, Was>,
    /// pools permanently excluded from `m.ctx` evaluation pre-test after any live audit violation
    pub mpre_bad: std::sync::RwLock<FxSet<u32>>,
    /// lock-free fast-path flag indicating whether `mpre_bad` is non-empty
    mpre_has_bad: std::sync::atomic::AtomicBool,
    /// cut counter for 1-in-64 live audit of `m.ctx` pre-test
    mpre_tick: std::sync::atomic::AtomicU64,
    /// live `m.ctx` pre-test counters (reset per minute in `m2.log`):
    /// [checked, cut_zero, cut_spot, cut_curve, cut_pieces, audited, violations]
    pub mpre_stat: [std::sync::atomic::AtomicU64; 7],
    /// precomputed `(kinks(&prof.1), cap_sum)` per edge with pieces (avoids allocating and sorting kinks per candidate)
    kinks: HashMap<u32, (Vec<Kink>, f64)>,
    /// the words the bounds applied read to watch, by pool, and the earliest block read (`deps`, `export`)
    dep_out: HashMap<u32, (u64, Vec<(Address, B256, B256)>)>,
    /// the edges whose state is unknown now (`unk`)
    unks: FxSet<u32>,
    of: FxMap<u32, Vec<u32>>,
    adj: Vec<Vec<u32>>,
    radj: Vec<Vec<u32>>,
    /// the edges from token a to token b (a 3-hop cycle's closing edges are looked up, not scanned)
    pair: FxMap<(u32, u32), Vec<u32>>,
    pub info: HashMap<u32, Info>,
    pub v4cap: FxMap<u32, [f64; 2]>,
    fam: FxMap<u32, Fam>,
    pub code: HashMap<Address, Code>,
    /// the pools whose port the builder learned on each account's code (`code_moved`: learned again where it moves)
    code_by: FxMap<Address, Vec<u32>>,
    pub queue: VecDeque<u32>,
    /// the pools to build that changed (`first`), built before `queue`; each pool at most once in each (`queued`): a
    /// pool not built that moves in every block was pushed again every block, 62.5M entries live 2026-11-24
    hot: VecDeque<u32>,
    queued: [FxSet<u32>; 2],
    pending: Vec<u32>,
    linked: Vec<u32>,
    pub warmed: bool,
    pub built: usize,
    starts: Vec<u32>,
    /// longest cycle searched (<= HOPS; M2_HOPS, default 3: 95% of the competition's arbitrages use 2-3 pools)
    hops: usize,
    /// threads evaluating candidates exactly (M2_EVAL, default 6)
    pub eval: usize,
    /// prices (wei per unit of each token, 0: unpriced), the widest tree they are read along ((edge in, its reverse) per
    /// token, tokens in tree order) and the steps until the tree is grown again (M2-PROOF.md section 8)
    pub price: Vec<f64>,
    /// whether each token may start a cycle (its tree path from WETH at least `start_wei` wide)
    elig: Vec<bool>,
    /// each token's width (the narrowest pool on its tree path from WETH, wei): a start token needs `start_wei` of it
    wide: Vec<f64>,
    start_wei: f64,
    ptree: Vec<(u32, u32)>,
    porder: Vec<u32>,
    pstale: u32,
    /// each edge's excess against the prices (M2-PROOF.md section 8; -inf: not searched) and whether its pool is exotic
    gx: Vec<f64>,
    exo: Vec<bool>,
    /// cycles must hold an exotic pool (m2.conf exotic=1, the default: the contested two-constant cycles are left out)
    need_exotic: bool,
    /// search steps per step at most (m2.conf quota_k, thousands)
    quota: u64,
    /// search steps each anchor edge took in the last search (approximate under threads; m2.log heavy anchors)
    pub heavy: std::sync::Mutex<Vec<(u32, u64)>>,
    /// pools whose curve was asked for while their largest liquidity was missing or loose, by every bound made (in a
    /// step's refresh, ahead for a second, while idle): the next step asks for it (`Step::needl`). Before 2026-11-19 only
    /// the refresh's own bounds asked, and pools bounded on the other paths never had a curve: 90% of all candidates went
    /// through edges without one (two share-keeping hook pools alone ~30k a minute)
    want_l: std::sync::Mutex<HashSet<u32>>,
    /// bounds of concentrated-liquidity pools that should get a curve, by pool: [a read failed (not live), no largest
    /// liquidity, no curve from the state, a curve] (m2.log `line-edge pools`)
    pub nocurve: std::sync::Mutex<HashMap<u32, [u32; 4]>>,
    /// native V3/V4 pools' largest liquidity over all ranges (M2-PROOF.md E4), and the last block with a liquidity
    /// event per pool (a scan from before it is stale)
    pub lmax: FxMap<u32, crate::quote::Lmax>,
    /// the block each pool last changed (or, for a clock reader, last crossed a second): a failed plan waits for one
    pub moved: FxMap<u32, u64>,
    /// pools off the hot path: marked (m2.conf off_marked: no curve bound), dust (dust_milli_eth: largest payout below
    /// it), quarantined. Not searched, not anchors; `noref` (marked, quarantined) are not bounded again either (dust ones
    /// are, so a pool that fills up comes back)
    pub off: HashSet<u32>,
    /// `off` as a bitmap by pool (the per-step excess loop asks for every edge)
    pub off_bits: Vec<bool>,
    /// the dust line (wei) and the pools off the hot path for their payout alone (both set each minute)
    pub dust: f64,
    pub dust_off: HashSet<u32>,
    pub noref: HashSet<u32>,
    /// a background-loop step: no refresh (the builder's own bounds, made when each pool was built or changed), so its
    /// budget holds the whole step
    pub bg: bool,
    /// edges whose model is not what our execution gets (from the evaluation threads): blocked (carry nothing)
    qedge: std::sync::Mutex<Vec<(u32, String)>>,
    /// refused transfers (token, payer, bits: 1 the payer cannot pay us the token, 2 we cannot pay it to the payer), from
    /// the evaluation threads; then `tokbad`, and the edges they disable (`blocked`: those carry nothing)
    badtok: std::sync::Mutex<Vec<(Address, Address, u8)>>,
    pub tokbad: HashMap<(Address, Address), u8>,
    blocked: HashSet<u32>,
    /// edges whose model is not what our execution gets (edge quarantine): unmodelled, open
    unmodelled: HashSet<u32>,
    /// pools whose `lmax` a liquidity event raised (a valid bound, not the scan's): a rescan is asked to tighten it
    pub loose: HashSet<u32>,
    pub liq_at: HashMap<u32, u64>,
    /// pools whose quotes read the block context (bit 0 the clock, bit 1 the gas price or base fee, bit 2 the output
    /// moves with the clock: bounded over the next block's contexts and again whenever the second or the L1 block
    /// changes), and the context last bounded
    pub reads: FxMap<u32, u8>,
    clock_at: (u64, u64),
    /// edges without any bound (M2-PROOF.md A2: no rate, no cap) left out of the search (m2.conf unbounded=0)
    skip_open: bool,
    /// M3's bid: the share of a plan's margin paid as tip (m3.conf share); every plan must also pay out at that tip
    pub share: f64,
    /// the same for a cycle of plain pools only (m3.conf share_plain; absent: `share`)
    pub share_plain: f64,
    /// why a pool's edge was last left unknown by a refresh: d its bound was not reached before the refresh's deadline, m it
    /// was made on a failed read or cut in flight (m2.log, with the pools whose unknown edge kept others short)
    pub unk_why: HashMap<u32, u8>,
    /// what each edge's bound took when last made (us): the refresh makes the cheapest first
    pub took: Vec<u32>,
    /// per moved pool an unknown edge kept short at the last step: the pools holding those edges (empty: not tracked)
    pub late: Vec<Vec<u32>>,
    /// m2.conf seen_floor (a share; 0 off): a cycle of up to 3 edges whose plan was priced three times costs at least
    /// that share of the least gas any plan of it used (`seen`: learned, not proven; runs 252-257 at 0.7: real gas under
    /// it in 5 of 10,000 priced plans, none of them netting over the threshold, 75-95% of the evaluation time left out).
    /// A candidate whose bound cannot pay that is left out, one in 64 evaluated all the same (`seen_n`: left out,
    /// evaluated, of those a plan costing under the floor, one netting over the threshold); its changed pools are
    /// covered at that length, never proven (the owner, 2026-11-12: such a pool may send)
    pub seen_share: f64,
    pub seen: std::sync::Mutex<HashMap<(u32, Vec<u32>), (u64, u32)>>,
    pub seen_n: [std::sync::atomic::AtomicU64; 4],
    /// Cycles (their hops: pool, in, out) whose own program failed when last priced, though no hop's model could be
    /// blamed (each exact alone, the whole reverts; or no plan can be built): the block from which each is priced again
    /// and its run of failures. One that runs is forgotten. `flops`: evaluations skipped so, failures recorded, and the
    /// rule's own check: every 32nd skip is priced all the same (audits), counted where its program then runs.
    pub flop: std::sync::Mutex<HashMap<Vec<(u32, u8, u8)>, (u64, u8)>>,
    flop_len: std::sync::atomic::AtomicUsize,
    pub flops: [std::sync::atomic::AtomicU64; 4],
    /// candidates the pieces' cut and the learned floor left out so far: each 64th is evaluated all the same
    pub audits: [std::sync::atomic::AtomicU64; 2],
    /// pools bounded while idle since the last step (`catch_up`), and those of their edges whose bound changed: that step
    /// bounds such a pool again only if its block moved it, and searches from the changed edges alone (as it does for
    /// any pool no block moved: run 225 took every such pool as an anchor, three times the candidates)
    pub fresh: HashSet<u32>,
    pub fresh_e: HashSet<u32>,
    /// the frontier walk instead of the margin join for 2- and 3-edge cycles (`graph dfsstat` COMPARE=1)
    pub nojoin: bool,
    /// the last search cut the cycles through edges without a rate bound
    pub ucut: std::sync::atomic::AtomicBool,
    /// least net profit sought (wei, m2.conf min_net_ueth): a cycle is searched for only if it can net more than this
    pub thresh: f64,
    /// Exact inclusive lower limit on an authorized FIFO winner's guaranteed net profit.
    pub fifo_profit_floor_wei: Option<u64>,
    /// profit stays in the executor until a plan brings its balance of the paid token to this much (wei of ETH, m2.conf
    /// sweep_wei): that plan sweeps it all to the owner
    pub sweep: f64,
    /// how far above a pool's best a cycle left unresolved may still net without keeping the pool from sending that best
    /// (m2.conf near_pct / 100; 0, the owner's rule: only the proven best is sent)
    pub near: f64,
    /// m2.conf send_solved (off: the owner's rule, only the proven best is sent): a changed pool's best plan is also
    /// sent where every candidate through it up to 3 edges was evaluated and none beat it, though a certificate for
    /// every other input of one is still open (the solver's optimum taken for the candidate's best)
    pub solved: bool,
    /// Continue to longer cycles after every shorter candidate was visited. Sending still uses its own proof rule.
    pub continue_covered: bool,
    /// Include unrated routes in the foreground quota, coverage denominator and winner checks.
    pub inclusive_routes: bool,
    /// m2.conf early=3: pools whose 3-hop work a newer block cut, newest first, at most 256
    cut_off: Vec<u32>,
    /// m2.conf send_solved = 2: with `solved`, no certificate is made at all (they decide nothing then: what they cost
    /// the step is measured against this)
    pub nocert: bool,
    /// pools no plan is sent through for now (M3's bench, set before each step): a cycle through one is evaluated only
    /// when a changed pool on it settles with a plan it may beat (that pool then sends nothing, as when the cycle was
    /// evaluated with the rest; run 257: a quarter of the evaluations went through the six frozen pools)
    pub frozen: HashSet<u32>,
    /// the share of the margin bid through a pool a race was lost on (M3's bench, set before each step), where it is
    /// over the cycle's own
    pub raised: HashMap<u32, f64>,
    /// the solver's verdict checked (one evaluation in sixteen): its cycle quoted at six other inputs; evaluations
    /// checked, those where an input grossed more than both the solver's best and the bar it was told, and the most
    /// such a one gained (wei of ETH)
    pub solv: [std::sync::atomic::AtomicU64; 3],
    /// the cycle of that most (its hops, `tag`), with its input over the solver's
    pub solv_at: std::sync::Mutex<(f64, String)>,
    /// evaluations of cycles of up to 3 edges this minute by their hops' families and models (`tag`): how many, the time
    /// they took (us), how many found no gain at all, and how many got a plan priced (m2.log each minute: where the
    /// evaluation time goes)
    pub evfam: std::sync::Mutex<HashMap<String, [u64; 4]>>,
    /// evaluation time by pool (each candidate's time shared among its pools): evaluations, microseconds
    pub evpool: std::sync::Mutex<HashMap<u32, [u64; 2]>>,
    pub solver_samples: [std::sync::atomic::AtomicU64; 2],
    /// A6 (m2.conf gas_floor; 0: off, the provable floor alone): a cycle is taken to cost, at every input, at least this
    /// share of what its plan costs at a thousandth of the planned input (gas does not fall as the size grows, up to
    /// the share). Counted: floors taken, plans seen costing less than their floor (the assumption broken), cycles
    /// priced at two more inputs to look for one, and the largest shortfall seen (millionths of the small plan's cost)
    pub gasfloor: f64,
    pub a6: [std::sync::atomic::AtomicU64; 4],
    /// cycles through pools without a rate bound searched too (m2.conf unrated=1; off until they are ported)
    pub unrated: bool,
    /// bounds v1 prune (m2.conf v1_prune=1): a cycle of up to 3 edges whose v1 bound cannot pass its need is dropped before
    /// envelopes and exact evaluation (ruled out, as the envelope bound rules out); 0 counts only
    pub prune: bool,
    /// proven only (m2.conf strict=1, M2's default): an edge whose bound is not proven is off the hot path (the background
    /// loop searches it), and sampled envelopes cannot prune candidates.
    pub strict: bool,
    /// the chain's minimum base fee (ArbGasInfo.getMinimumGasPrice; 0 unknown): the least the execution block can charge
    pub min_fee: u64,
    /// the block the current step searches, and whether the price table is due again (made in M2's idle time)
    blk: u64,
    pub price_due: bool,
    /// constant-product edges whose fee is to be checked again (`recheck_due`, `recheck_cp`)
    rcp: Vec<u32>,
    /// clock edges: new seconds in a row their bound and probe stayed bit-identical (30: the pool does not move with the
    /// clock, it is bounded again each second no more)
    calm: HashMap<u32, u16>,
    /// native pools whose last bound found them on a pinned template in a safe frame (`pinned`): only their curves are
    /// proven.
    pinok: HashSet<u32>,
    /// per search (prices fixed): every edge's key (with its eps), and per anchor tail the deep search's tables
    kc: std::sync::Mutex<Option<(f64, std::sync::Arc<Vec<f64>>)>>,
    dc: std::sync::Mutex<HashMap<u32, Tables>>,
    /// clock-moved edges bounded ahead for a coming (second, L1 block), while M2 was idle (`prebound`), and their sampled
    /// envelopes for it
    pre: HashMap<u32, ((u64, u64), Bound)>,
    /// bounds made ahead on a block's foretold writes (`foresee`), by edge, with the header and context they were made
    /// in, by pool the words its edges' bounds read, and the port registrations then (`ports::version`): a step in the same
    /// header and context, no port registered since, takes them as made (those the node's own block bore out: `foreseen`)
    told: (Hdr, Hdr, HashMap<u32, Bound>, HashMap<u32, Vec<(Address, B256)>>, u64),
    /// while steps run on a block's foretold writes before the node has it (`rest`): by pool, the words the bounds they
    /// applied read (`rested` sets them against the block's own writes)
    spec: Option<HashMap<u32, Vec<(Address, B256)>>>,
    /// the context the next step quotes in where it is not the block after its state's: a step on a block's first
    /// round, whose plans land in that same block's next round
    pub land: Option<Hdr>,
    /// prebound and clock-branch counters for m2.log (calls, bounded, stored, missed; branches on a second / an L1 block
    /// change; installs matched, entry for another context, no entry), reset each minute
    pub pre_stat: [u64; 10],
    /// evaluated candidates by outcome of the completion certificate (`certify`): unresolved for a hop without a proven bound
    /// (or an unpinned native), cut (time), resolved with no extra quote, resolved after residual quotes, unresolved with a
    /// residual left, no result or no bar, no price for the start token, undecided (an overflow or a failed quote); of
    /// those reaching the window, how many had a hop without a supporting line (no cycle line); a pool used twice
    pub nd: [std::sync::atomic::AtomicU64; 13],
    /// per minute: candidates left with a residual window, by the family and model of each hop without a provided line;
    /// and the first hop lines an exact output exceeded (nd 10: never trusted, the candidate stays open)
    pub lineless: std::sync::Mutex<HashMap<String, u64>>,
    pub lviol: std::sync::Mutex<Vec<String>>,
    /// candidates a certificate left a residual on, by whether a plan of theirs was priced (its net under the bar: only a
    /// cost above the floor rules it out) and their hops (`tag`), since the last summary
    pub resid: std::sync::Mutex<HashMap<String, u64>>,
    /// the second prebound works toward and the edges it already tried for it
    /// the clock edges still to bound ahead for that second (made once per second; idle work takes from the end)
    pre_tried: ((u64, u64), Vec<u32>),
    /// the port registrations `reprove` last followed (ports::GEN)
    reproved: u64,
    /// dfsstat FEAS what-ifs only (0 in the engine): 1 samples every edge as if concave (4x, E7); n > 1 samples every edge
    /// n percent apart (up to 400) and interpolates them, about the exact curve (not a bound)
    grow: u64,
    /// per pool, the last round's best cycle through it (start, edges): evaluated first when the pool changes again
    prev: HashMap<u32, (u32, Vec<u32>)>,
    /// m2.conf closed: the class-A edges with their segments (`pass1::Index`), and the pools whose segments were made on
    /// their state as it is (class A or not)
    p1: crate::pass1::Index,
    p1_known: FxSet<u32>,
    /// the pools whose last segments read the block context (clock, gas price, block number): made again each step
    p1_clock: FxSet<u32>,
    /// m2.conf closed: pools whose last build gave no form after more than a millisecond, and the block until which
    /// pass 1 leaves them (their cycles are pass 2's while they have no form: nothing is lost)
    p1_none: FxMap<u32, u64>,
    /// the pools whose last build missed a word (fetched for the next block): made again at the next step, once
    p1_retry: Vec<u32>,
    /// m2.conf qprobe: by family (and port kind), per probed edge its exact quote's ns, the cycles it would close, and
    /// whether its rate bound is proven (`Edge::pv`: the screen a quote-only hop needs)
    pub p1_q: HashMap<String, Vec<(u64, u64, bool)>>,
    /// the flat ETH fee (wei) a swap through each pool pays besides its curve (v3flat, `ports::flat_fee`)
    flat: FxMap<u32, f64>,
    /// m2.conf closed=1: by pool, the most net pass 1 sent through it, kept while it waits pending (`cut_off`) and
    /// until it moves: the bar of every later plan through it
    p1_bar: FxMap<u32, f64>,
}

#[derive(Default, Debug, Clone)]
pub struct Opp {
    /// Set only after full canonical foreground proof, for this exact program and input.
    pub proof_height: Option<u64>,
    pub(crate) fifo_net_tenths: Option<U256>,
    /// Revm-verified (paid token, worst-context proven gain) across m + all rollover contexts before band floor relaxation.
    pub proven: Option<(Address, u128)>,
    pub start: Address,
    pub path: Vec<(u32, u8, u8)>,
    pub x: U256,
    pub profit: f64,
    pub eth: f64,
    pub cost: f64,
    pub gas: u64,
    pub bytes: usize,
    pub sim_us: u64,
    pub x0: U256,
    pub iters: u8,
    /// profit the planned amounts guarantee: each hop's output at the worst of the predicted context and its rollovers
    /// (timestamp + 1, L1 block + 1, both)
    pub worst: f64,
    /// that profit in start units, kept where a sale counts `worst` in WETH (0: no exact amounts were taken): every
    /// hop's output is exact there, where `profit` is the solver's (a port's own model on a pool quoted by revm). A
    /// bound is checked against the larger of the two
    pub real: f64,
    /// the least any input of this cycle is taken to cost (A6, m2.conf gas_floor; 0: not taken): that share of what its
    /// plan costs at a thousandth of the planned input
    pub floor: f64,
    /// the executor program priced (gas, cost): what M3 sends
    pub prog: Vec<u8>,
    /// start-token units per wei
    pub per: f64,
    /// most gas the program uses in any context its DEADLINE allows (0: not checked; the program is cleared when it
    /// fails in one of them)
    pub gmax: u64,
    /// the timestamp the program was planned for (its DEADLINE's first second)
    pub ts: u64,
    /// the tip per gas (wei) the program was verified at in every deadline context (0: not verified); M3 bids exactly it
    pub tip: u64,
    /// contracts whose code read the gas price or base fee while the program ran at the bid (the cause of a why 4; a
    /// plan with any has no gas audit at base fee 0: their path differs there)
    pub readers: Vec<Address>,
    /// found through a changed pool whose search reached at least 3 edges (all its cycles that long evaluated or ruled
    /// out): only these are sent
    pub send: bool,
    /// when its evaluation ended, in microseconds after the step began (opps.tsv, against the fire: what sending a
    /// pool's plan as soon as that pool is done could save at most)
    pub at: u64,
    /// and when it was handed to the sender (0: not sent)
    pub fired: u64,
    /// why there is no program: 0 there is (or none was needed), 1 no guard for a hop, 2 no plan for a hop, 3 state the
    /// simulation needs is not mirrored yet (fetched for the next block), 4 it fails at the base fee and tip M3 bids (a
    /// pool or token reading the gas price or base fee)
    pub why: u8,
    /// a failed simulation's revert data (its first 68 bytes): an executor code (AUTH, HASH, LOSS, PART) or the pool's own
    pub rev: Vec<u8>,
    /// the candidate's bound of its gross (start units): what sent it to this evaluation
    pub bound: f64,
    /// the hops selling its gain for WETH in the same program (none from WETH: `exec::plan`)
    pub sale: Vec<(u32, u8, u8)>,
    /// a background find priced again by M2 (`Search::again`), sent outside the hot path's rules (opps.tsv, m3.tsv: bg)
    pub bg: bool,
}

impl Opp {
    /// Every pool its program trades in.
    pub fn pools(&self) -> impl Iterator<Item = u32> + '_ {
        self.path.iter().chain(&self.sale).map(|x| x.0)
    }
}

/// Edges above a search's excess threshold, by tail (`out`) and by head (`inn`), runs indexed by token and sorted by excess.
struct Hot {
    out_off: Vec<u32>,
    out: Vec<u32>,
    in_off: Vec<u32>,
    inn: Vec<u32>,
}

#[derive(Default, Debug)]
pub struct Step {
    pub refreshed: usize,
    pub unsure: usize,
    pub truncated: usize,
    pub cat: [usize; 3],
    pub found: [usize; 3],
    pub first: u64,
    pub ev: [[u64; 2]; 3],
    pub sim: [u64; 3],
    pub built: usize,
    pub cands: usize,
    pub evaluated: usize,
    pub t: [u64; 5],
    pub opps: Vec<Opp>,
    pub fetch: Fetch,
    pub unknown: usize,
    pub stale: Vec<u32>,
    pub needcap: Vec<u32>,
    pub bt: [u64; 4],
    pub slow: Vec<(u32, u8, u8, u64, u8)>,
    /// candidates whose sampled bound clears the gas floor, edges sampled, time (us) sampling edges and bounding cycles
    /// candidates left out before evaluation because their edges' summed excess is under what they need
    pub xcut: usize,
    /// and those left out because their pieces' composed bound is (one in 64 of them evaluated all the same)
    pub pcut: usize,
    /// cycles of up to 3 edges: candidates the join gave, those left after the cuts, those evaluated or skipped under a
    /// pool's best (the rest were not reached)
    pub c3: [usize; 3],
    /// candidates through a frozen pool (`Search::frozen`) set aside, and those of them evaluated
    pub iced: [usize; 2],
    /// moved pools an unknown edge kept short at the step before, and those of them reached at this one (`Search::late`)
    pub late: [usize; 2],
    pub tight: usize,
    pub sampled: usize,
    pub t_env: u64,
    pub t_ub: u64,
    /// time (us) pricing every token and every edge's excess
    pub t_price: u64,
    /// search time by length: 2, 3, 4, 5 or more edges (microseconds)
    pub t_len: [u64; 4],
    /// edges whose port tangent (E9) did not bound the port's own samples (pool, i, j)
    pub tangent_bad: Vec<(u32, u8, u8)>,
    /// pools quarantined this step and why
    pub quarantined: Vec<(u32, String)>,
    /// pools whose refresh the deadline cut: unknown, bounded when the caller's backlog admits them; edges bounded
    pub deferred: Vec<u32>,
    pub bounded: usize,
    /// tokens found refusing our transfers this step (token, payer)
    pub badtok: Vec<(Address, Address)>,
    /// the search found every cycle whose excess is above this many times its gas floor (1: all; infinite: none sure)
    pub level: f64,
    /// edges whose samples are not concave (no bound), and evaluated cycles that beat their bound (path, bound, profit)
    pub convex: Vec<(u32, u8, u8)>,
    pub viol: Vec<(Vec<(u32, u8, u8)>, f64, f64, String)>,
    /// the step may have missed the best cycle through a changed pool: the search was truncated, or a candidate with a rate
    /// bound on every edge was neither evaluated nor ruled out by the branch and bound (M2-PROOF.md, section 6)
    pub incomplete: bool,
    /// cycles through an edge without a rate bound: candidates left unevaluated, and whether their search was cut
    pub uleft: usize,
    pub ucut: bool,
    /// clock-moved edges whose bound was made ahead (`prebound`), and changed pools by the longest cycle length fully
    /// searched through them (index 0: not even 2)
    pub pre: usize,
    /// edges whose bound was made ahead on the block's foretold writes (`foresee`)
    pub told: usize,
    /// edges whose re-bound was skipped because every read word, contract bitmap gen, clock bit and metadata matched
    pub cached: usize,
    pub plev: [usize; 5],
    /// non-clock anchors (pools changed by the block or by our own bookkeeping, not only by a second or L1 block passing):
    /// how many, how many reached 3 edges, and whether any did not
    pub tx: [usize; 3],
    /// search coverage (owner 2026-11-09): non-clock changed pools every cycle of up to 3 edges through which was bounded out
    /// or evaluated in the budget (certified or not), and all of them; changed pools with an incumbent above the threshold
    /// (the ones that can send), those proven best up to 3 edges, and those not proven whose every candidate up to 3
    /// edges was evaluated (`Search::solved` sends these too)
    pub cov: [usize; 2],
    /// In a five-ready replay, keep each admitted anchor's covered and proven lengths.
    pub replay_levels: Vec<(u32, usize, usize)>,
    /// Pools whose current certified threshold decision changed (true means below in both directions).
    pub threshold_changes: Vec<(u32, bool)>,
    pub sendp: [usize; 3],
    /// each pool that can send but is not proven best (unproven.tsv): its incumbent's net, the length it completed, and
    /// what kept it there: the candidate through it left unresolved that could net the most (its hops' families and
    /// models, a * on those without a supporting line of their own; what it could net), or without one the code of
    /// `why_cov`
    pub block: Vec<(u32, f64, usize, String, f64)>,
    /// the same for every changed pool short of 3 edges, counted by what kept it there (m2.log, each minute)
    pub stall: HashMap<String, usize>,
    /// the pools whose unknown edge kept one there, with how many (m2.log, each minute: the bounds that are not ready)
    pub unk: HashMap<u32, usize>,
    /// of those moved pools not covered, why at the length they stopped: the search cut, an unknown edge near, a candidate
    /// through them not reached in the budget, not searched (a shorter length not proven), the budget ended before it
    pub why_cov: [usize; 5],
    /// the refresh's parts (us): the clock edges at a new second (prebound installs), the bounds' wall time, applying them
    pub t_ref: [u64; 3],
    /// the edges it had to bound, by why: a block moved the pool; the clock moved on with no bound made ahead; with one for
    /// another context, or stale; left by earlier steps (deferred, missed state, back on the hot path) or only watched
    pub rf: [usize; 4],
    /// the time of those bounds (us, summed over the edges): of the edges a block moved, of the rest
    pub rf_us: [u64; 2],
    /// its bounds by family and model (n native, p port, r revm): how many, their time (us), the longest
    pub rt: HashMap<(Fam, u8), [u64; 7]>,
    /// and per pool: edges bounded, us, of them in samples and in curves (m2.log each minute: the pools the refresh
    /// spends most on)
    pub rp: HashMap<u32, [u64; 4]>,
    /// tokens priced under what their tree path pays now: by a rate that rose, by an edge not priced both ways (`underpriced`)
    pub under: [usize; 2],
    /// bounds v1, 2-3 hop candidates: with a v1 edge, that v1 would cut, evaluated cycles above their v1 bound (a bug)
    pub cf: [usize; 3],
    pub cf_viol: Vec<(Vec<(u32, u8, u8)>, f64, f64, String)>,
    /// clock edges at a new second: unchanged (no anchor), changed (anchors)
    pub clk: [usize; 2],
    /// plans handed out when the proven lengths were done (the first `fired` of `opps`), and when (us from the step's start)
    pub fired: usize,
    pub t_proof: u64,
    /// m2.conf early 2, 3: 2-hop plans sent at the end of the 2-hop length, moved pools complete at 2 hops; (3) moved
    /// pools complete at 3 hops in the batches, pools cut, plans sent at a cut, pending pools searched, pending pools
    /// dropped (moved again, off the hot path or past the cap), plans sent from pending pools
    pub early: [u64; 8],
    /// evaluation CPU us by part: the optimizer (`exact`), the proof of the incumbent (`proven_net`), the certificate
    pub evt: [u64; 3],
    /// 2-3 hop candidates v1 does not cut, and their edges with no curvature (line bounds), by family and model (n/p/r)
    pub uncut: usize,
    /// candidates of up to 3 edges whose every edge has a curve (v1 or E3/E4 curvature), and how many of those v1 cuts
    pub curved: [usize; 2],
    pub gaps: HashMap<(Fam, u8), usize>,
    /// the same count by pool: which pools' edges without a curve let candidates through
    pub gapp: HashMap<u32, usize>,
    /// changed pools with no cycle in scope (every edge live and dead or without a rate bound): complete at every length
    pub vacuous: usize,
    /// microseconds making candidates from the search's cycles (all lengths)
    pub t_cand: u64,
    /// native V3/V4 pools in candidates whose largest liquidity is not known yet
    pub needl: Vec<u32>,
    /// search steps (edges looked at) over all start tokens
    pub visited: u64,
    /// the context candidates were evaluated in (the next block, at our clock's second)
    pub ctx: Hdr,
    /// m2.conf closed, pass 1 (`Search::pass1`): [pools whose segments were made, class-A pools moved, cycles, screened
    /// out, rotations optimised, pools whose best nets over the floor in closed form, plans priced exactly, of those
    /// netting over the floor, sent, differing from the closed form by more than its bound, class-A pools indexed, plans
    /// of the search over the floor on class-A cycles through a moved class-A pool, of those beating pass 1's best of
    /// that pool (a miss), plans compared with the closed form, plans not compared (an exact quote refused), pools walked
    /// whole for an optimum at the end of a walk cut short], its microseconds (0: not run) and its plans (`P1Row`, pass1.tsv)
    pub p1: [u64; 16],
    pub p1_us: u64,
    /// its microseconds making segments, finding the best cycles, bounding, pricing exactly; the slowest pool's best, the
    /// slowest pool's segments, and m2.conf qprobe's own time
    pub p1_t: [u64; 7],
    /// m2.conf p1_lane: lane cycles, screened out by their proven bounds, solved, solver rounds; and by the lane hop's
    /// family the microseconds its cycles took this step
    pub p1_q: [u64; 4],
    pub p1_lane: HashMap<String, u64>,
    /// and by family the microseconds its segments took to make this step (builds of 20 us or more)
    pub p1_seg: HashMap<String, u64>,
    pub p1_rows: Vec<P1Row>,
}

/// A pass-1 plan for pass1.tsv: the moved pool, its best cycle's hops and start, its closed-form net and input, the
/// exact plan's proven net (None: no executable plan), sent, and whether exact and closed form differ beyond the bound;
/// a search plan pass 1 missed has pool's best net in `cf` and the search plan in `path`/`exact` (`miss`)
#[derive(Debug, Clone)]
pub struct P1Row {
    pub pool: u32,
    pub path: Vec<(u32, u8, u8)>,
    pub start: Address,
    pub cf: f64,
    pub x: f64,
    pub exact: Option<f64>,
    pub sent: bool,
    pub differ: bool,
    pub miss: bool,
}

#[derive(Default, Debug)]
pub struct Fetch {
    pub got: FxMap<(Address, B256), B256>,
    pub code: HashMap<Address, Code>,
    pub missed: Vec<(Address, B256)>,
    /// missed words keyed by the execution block's number (`Mirror::numbered`)
    pub numbered: Vec<(Address, B256)>,
    pub missed_code: Vec<Address>,
}

impl Fetch {
    fn of(m: &Mirror) -> Fetch {
        Fetch { got: m.got.take(), code: m.new_code.take(), missed: m.missed.take(), numbered: m.numbered.take(), missed_code: m.missed_code.take() }
    }

    fn add(&mut self, o: Fetch) {
        self.got.extend(o.got);
        self.code.extend(o.code);
        self.missed.extend(o.missed);
        self.numbered.extend(o.numbered);
        self.missed_code.extend(o.missed_code);
    }
}

pub struct Built {
    pub p: u32,
    /// the block whose state the facts were made on
    pub at: u64,
    info: Info,
    decs: Vec<(Address, u32)>,
    /// every edge of the pool with its facts and output pieces (`set` installs them)
    facts: Vec<(Edge, Fact, Option<Prof>)>,
    /// the words its bounds read to watch (`deps`)
    pub dep: Vec<(Address, B256, B256)>,
    vc: Option<[f64; 2]>,
    lm: Option<crate::quote::Lmax>,
    /// a native pool on a pinned template in a safe frame when bounded
    pin: bool,
}

/// An edge's bound in a snapshot: pool and tokens follow from the graph.
impl crate::snap::Bin for Edge {
    fn put(&self, w: &mut Vec<u8>) {
        ((self.i, self.j), ((self.c, self.r), (self.k, self.q))).put(w);
        (((self.live, self.sure), (self.x0e, self.nosrc)), self.unk).put(w);
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let ((i, j), ((c, rr), (k, q))) = crate::snap::Bin::get(r)?;
        let (((live, sure), (x0e, nosrc)), unk) = crate::snap::Bin::get(r)?;
        Some(Edge { i, j, c, r: rr, k, q, live, sure, x0e, nosrc, unk, ..Default::default() })
    }
}

/// An edge's facts in a snapshot: `cpok` and `aud` (proofs of a run) are not kept.
impl crate::snap::Bin for Fact {
    fn put(&self, w: &mut Vec<u8>) {
        ((self.unk_at, (self.empty, (self.kinf, self.read))), (self.cf.map(|v| ((v[0], v[1]), (v[2], v[3]))), (self.probe.0, self.probe.1.map(B256::from)))).put(w);
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let ((unk_at, (empty, (kinf, read))), (cf, (x, y))): ((u64, (bool, (u8, u8))), (Option<((f64, f64), (f64, f64))>, (u8, Option<B256>))) = crate::snap::Bin::get(r)?;
        let cf = cf.map(|((a, b), (c, d))| [a, b, c, d]);
        Some(Fact { unk_at, empty, kinf, read, cf, probe: (x, y.map(|v| U256::from_be_bytes(v.0))), ..Default::default() })
    }
}

/// A bound just made (`bound`): the edge's bound and facts as they now are (`f`, `x`; only `set` installs them) and what
/// the step learns besides: state missed, the V4 cap read, a cap to ask for, laps (us), a tangent that failed its
/// samples, the native pin, the words to watch.
struct Bound {
    e: u32,
    /// the block whose state it read
    at: u64,
    f: Edge,
    x: Fact,
    miss: bool,
    vc: Option<[f64; 2]>,
    needcap: bool,
    need_l: bool,
    us: [u64; 4],
    tangent_bad: bool,
    pin: bool,
    /// its output pieces, where its model gives them (`Prof`)
    prof: Option<Prof>,
    /// the words it read that a change of would not mark its pool changed (`deps`)
    dep: Vec<(Address, B256, B256)>,
    /// every word it read (`foresee` keeps them by pool, to set against the node's own block)
    rd: Vec<(Address, B256, B256)>,
    full_rd: Vec<(Address, B256, B256)>,
    full_spans: Vec<((Address, B256), Option<(i64, i64)>)>,
    used_lists: bool,
    code_reads: Vec<(Address, Option<B256>)>,
    port_version: Option<u64>,
    /// full block-context read bitmask captured over the entire `bound_in` (`quote::clocked`)
    clk: u8,
    /// execution context the bound was computed for
    ctx: Hdr,
    dromos_fee: Option<(Address, [Option<u32>; 2])>,
}

/// Snapshot of every input a complete `bound_in` depended on; when all still match, re-running `bound_in` is bit-identical.
#[derive(Clone)]
struct BoundCache {
    need_l: bool,
    needcap: bool,
    /// sorted by contract (`groups`: each contract's run of it and its `contract_gen` when held)
    rd: Vec<(Address, B256, B256)>,
    groups: Vec<(Address, (u64, u64), u32, u32)>,
    full_rd: Vec<(Address, B256, B256)>,
    full_spans: Vec<((Address, B256), Option<(i64, i64)>)>,
    used_lists: bool,
    b73a_verified: bool,
    clk: u8,
    ctx: Hdr,
    addr_gen: (u64, u64),
    hub_gen: (u64, u64),
    port_version: Option<u64>,
    input_decimals: Option<u32>,
    strict: bool,
    code_reads: Vec<(Address, Option<B256>)>,
    pin: bool,
    info: (u8, (u64, u64), Address, bool, bool, bool, u8),
    lmax: Option<([u64; 3], [i32; 2])>,
    v4cap: Option<[u64; 2]>,
    loose: bool,
    reads_bit4: bool,
    dromos_fee: Option<(Address, [Option<u32>; 2])>,
}

/// Whether every read word of a held bound on contracts `keep` admits still holds its value in the replica (`BU_GEN`;
/// in tests both ways, asserted equal: every test of `bound_unchanged` checks them).
fn rd_same(c: &BoundCache, g: &Graph, keep: impl Fn(Address) -> bool) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    if cfg!(test) {
        let (old, new) = (rd_words(c, g, &keep), rd_by_gen(c, g, &keep));
        assert_eq!(old, new, "held-bound read words: by generation differs from word by word");
        return old;
    }
    match BU_GEN.load(Relaxed) {
        0 => rd_words(c, g, keep),
        1 => rd_by_gen(c, g, keep),
        _ => {
            let t = Instant::now();
            let old = rd_words(c, g, &keep);
            let t1 = Instant::now();
            let new = rd_by_gen(c, g, &keep);
            let t2 = Instant::now();
            let moved: u32 = c.groups.iter().filter(|&&(a, held, _, _)| keep(a) && held != g.contract_gen(a)).map(|&(_, _, s, e)| e - s).sum();
            let n = [1, (old != new) as u64, c.rd.iter().filter(|x| keep(x.0)).count() as u64, moved as u64, (t1 - t).as_nanos() as u64, (t2 - t1).as_nanos() as u64];
            n.iter().zip(&BU_GEN_N).for_each(|(v, a)| _ = a.fetch_add(*v, Relaxed));
            old
        }
    }
}

/// `rd_same` word by word: each word of `keep`'s contracts against the replica.
fn rd_words(c: &BoundCache, g: &Graph, keep: impl Fn(Address) -> bool) -> bool {
    c.rd.iter().all(|&(a, k, v)| !keep(a) || g.slots.get(&(a, k)).is_some_and(|x| x.0 == v))
}

/// `rd_same` by generation: a contract whose `contract_gen` is the one its words were held at (each word then compared
/// equal to the replica's, `cache_bound_full`) has them all; another's are compared word by word.
fn rd_by_gen(c: &BoundCache, g: &Graph, keep: impl Fn(Address) -> bool) -> bool {
    c.groups.iter().all(|&(a, held, s, e)| {
        !keep(a) || held == g.contract_gen(a) || c.rd[s as usize..e as usize].iter().all(|&(a, k, v)| g.slots.get(&(a, k)).is_some_and(|x| x.0 == v))
    })
}

/// Whether every bitmap word a held bound read whole (`full_rd`, absent: zero) still holds its value.
fn full_same(c: &BoundCache, g: &Graph) -> bool {
    let same = || c.full_rd.iter().all(|&(a, k, v)| g.slots.get(&(a, k)).map_or(B256::ZERO, |x| x.0) == v);
    if BU_GEN.load(std::sync::atomic::Ordering::Relaxed) != 2 {
        return same();
    }
    let t = Instant::now();
    let r = same();
    BU_GEN_N[6].fetch_add(c.full_rd.len() as u64, std::sync::atomic::Ordering::Relaxed);
    BU_GEN_N[10].fetch_add(t.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
    r
}

fn info_key(f: Option<&Info>) -> (u8, (u64, u64), Address, bool, bool, bool, u8) {
    let f = f.copied().unwrap_or_default();
    (f.shape, f.fee, f.aux, f.ok, f.native, f.port, f.lay)
}

fn lmax_key(l: Option<&crate::quote::Lmax>) -> Option<([u64; 3], [i32; 2])> {
    l.map(|l| ([l.all.to_bits(), l.side[0].to_bits(), l.side[1].to_bits()], l.at))
}

fn v4cap_key(c: Option<&[f64; 2]>) -> Option<[u64; 2]> {
    c.map(|c| [c[0].to_bits(), c[1].to_bits()])
}

/// `f` over items on `threads` threads, each with its own mirror of block `h` executing in `ctx`; threads take the next
/// item as they finish (costs vary by pool), results in item order.
#[allow(clippy::too_many_arguments)]
fn par<T: Sync, R: Send>(items: &[T], threads: usize, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, code: &HashMap<Address, Code>, defer: bool, f: impl Fn(&Mirror, &T) -> R + Sync) -> (Vec<R>, Fetch) {
    let (rs, fx) = par_until(items, threads, g, rpc, h, ctx, code, defer, Stop::default(), f);
    (rs.into_iter().map(|r| r.expect("every item without a stop")).collect(), fx)
}

static CPUS: std::sync::LazyLock<Vec<usize>> = std::sync::LazyLock::new(|| std::env::var("M2_CPUS").map(|v| v.split(',').filter_map(|c| c.trim().parse().ok()).collect()).unwrap_or_default());

fn pin_worker(cpu: usize) -> std::io::Result<()> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "M2 CPU outside affinity mask"));
    }
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set)
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// A scoped thread, working on the kind of state its parent does (`FORETOLD`), on one CPU of env M2_CPUS in turn where
/// set (e.g. 2,3,6,7). The host boots with isolcpus=2,3,6: the kernel spreads no threads over isolated CPUs, so a mask
/// of several of them left every thread of the engine on one CPU (found 2026-11-16); a thread there must be put there.
fn kid<'s, T: Send + 's>(sc: &'s std::thread::Scope<'s, '_>, f: impl FnOnce() -> T + Send + 's) -> std::thread::ScopedJoinHandle<'s, T> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let on = FORETOLD.get();
    let background = INHERIT_BG_AFFINITY.get();
    let m2 = crate::M2_COORDINATOR.get();
    sc.spawn(move || {
        crate::M2_COORDINATOR.set(m2);
        FORETOLD.set(on);
        INHERIT_BG_AFFINITY.set(background);
        if !CPUS.is_empty() {
            let cpu = CPUS[NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % CPUS.len()];
            // Linux already copied the parent's mask. Keep the existing round-robin assignment for every spawn.
            if !background && (!crate::split_stages() || m2) { let _ = pin_worker(cpu); }
        }
        f()
    })
}

thread_local! {
    static TEAM: std::cell::OnceCell<rayon_core::ThreadPool> = const { std::cell::OnceCell::new() };
}

/// Keep only M2's foreground workers alive between waves. Background jobs can change their
/// scheduling class and continue to run in fresh threads.
pub fn start_worker_team() {
    if std::env::var("M2_WORKER_TEAM").as_deref() != Ok("1") || CPUS.is_empty() { return; }
    let build = rayon_core::ThreadPoolBuilder::new()
        .num_threads(CPUS.len())
        .thread_name(|i| format!("m2-worker-{i}"))
        .spawn_handler(|worker| {
            let cpu = CPUS[worker.index()];
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::Builder::new().name(worker.name().unwrap().to_owned()).spawn(move || {
                crate::M2_COORDINATOR.set(true);
                let pinned = pin_worker(cpu);
                let ok = pinned.is_ok();
                if tx.send(pinned).is_ok() && ok { worker.run(); }
            })?;
            rx.recv().map_err(std::io::Error::other)?
        })
        .build();
    let pool = match build {
        Ok(pool) => pool,
        Err(e) => {
            eprintln!("M2 worker pool unavailable, continuing with scoped threads: {e}");
            return;
        }
    };
    TEAM.with(|slot| assert!(slot.set(pool).is_ok()));
}

/// `f` over `items` in chunks of `chunk` that `workers` workers take in turn (`last_first`: from the end, where a list
/// ordered cheapest first keeps its costly items); the results in the items' order.
fn shares<T: Sync, R: Send>(items: &[T], chunk: usize, workers: usize, last_first: bool, f: &(dyn Fn(&[T]) -> Vec<R> + Sync)) -> Vec<R> {
    let (next, n) = (std::sync::atomic::AtomicUsize::new(0), items.len().div_ceil(chunk.max(1)));
    let mut parts: Vec<(usize, Vec<R>)> = jobs(0..workers.min(n).max(1), false, |_| {
        let mut out = vec![];
        loop {
            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if k >= n {
                break out;
            }
            let i = if last_first { n - 1 - k } else { k };
            out.push((i, f(&items[i * chunk..((i + 1) * chunk).min(items.len())])));
        }
    }).into_iter().flatten().collect();
    parts.sort_unstable_by_key(|x| x.0);
    parts.into_iter().flat_map(|x| x.1).collect()
}

/// Run one foreground wave and return results in the caller's item order.
pub(super) fn jobs<I: Send, R: Send>(items: impl ExactSizeIterator<Item = I>, idle: bool, f: impl Fn(I) -> R + Sync) -> Vec<R> {
    // (m2.conf prof=1: each item's worker, CPU, times and units, on a step M2's coordinator records)
    let w = crate::prof::wave();
    let f = |i: I| {
        let _it = crate::prof::item(&w);
        f(i)
    };
    let out = TEAM.with(|team| {
        if let Some(pool) = team.get().filter(|_| !idle) {
            let foretold = FORETOLD.get();
            let mut results: Vec<Option<R>> = (0..items.len()).map(|_| None).collect();
            pool.in_place_scope(|scope| {
                let f = &f;
                for (item, result) in items.zip(&mut results) {
                    scope.spawn(move |_| {
                        let _activity = Gone(std::thread::current().id());
                        crate::quote::reset_worker_state();
                        crate::graph::node_failed();
                        FORETOLD.set(foretold);
                        *result = Some(f(item));
                    });
                }
            });
            results.into_iter().map(Option::unwrap).collect()
        } else {
            std::thread::scope(|scope| {
                let f = &f;
                let handles: Vec<_> = items.map(|item| kid(scope, move || f(item))).collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            })
        }
    });
    crate::prof::done(w);
    out
}

/// A background thread (M1's pool loads and measures, the builder's passes) keeps off the search's CPUs: on those of
/// env BG_CPUS (e.g. 5, one of the node's cores), in the idle class where `idle`. The host isolates CPUs 2,3,6: a
/// thread left with the process's mask 2,3,6,7 never leaves CPU 2 or 7, so the four measuring threads (EVM runs, a
/// core's worth) filled CPU 2 and the search worker pinned there got a fifth of it, and the builder's helpers ran on
/// CPU 7 beside M2's own thread (found 2026-11-17 at the US open: step 71 ms; freed: the same at three times the load).
/// One core, not the node's four: on four they took all the node's spare time and its answers slowed.
pub fn background(idle: bool) -> bool {
    let split = crate::split_stages();
    let cpus: Vec<usize> = if split {
        let (stage, bg) = if crate::M2_COORDINATOR.get() { ("M2_CPUS", "M2_BG_CPUS") } else { ("M1_CPUS", "M1_BG_CPUS") };
        let parse = |s: String| s.split(',').map(|v| v.trim().parse::<usize>().expect("invalid stage CPU")).collect::<Vec<_>>();
        let allowed = parse(std::env::var(stage).expect("missing stage CPUs"));
        let selected = std::env::var(bg).map(parse).unwrap_or_else(|_| allowed.clone());
        // (an idle-class thread may sit outside its stage, e.g. M1's pool loaders off the node's physical cores: any
        // other thread that wakes takes the CPU at once; one CPU each in turn, as the host's isolated CPUs never
        // balance a thread whose mask holds several)
        assert!(!selected.is_empty() && selected.iter().all(|cpu| *cpu < libc::CPU_SETSIZE as usize && (idle || allowed.contains(cpu))),
            "background CPU outside its stage");
        if idle && selected.iter().any(|cpu| !allowed.contains(cpu)) {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            vec![selected[NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % selected.len()]]
        } else { selected }
    } else {
        std::env::var("BG_CPUS").map(|v| v.split(',').filter_map(|c| c.trim().parse().ok()).collect()).unwrap_or_default()
    };
    if cpus.is_empty() {
        return false;
    }
    let pinned = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        cpus.iter().for_each(|&c| libc::CPU_SET(c, &mut set));
        libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set) == 0
    };
    if split { assert!(pinned, "setting background stage affinity: {}", std::io::Error::last_os_error()); }
    if pinned && (split || std::env::var("M2_RESPECT_BG_CPUS").as_deref() == Ok("1")) {
        INHERIT_BG_AFFINITY.set(true);
    }
    if idle {
        idle_class();
    }
    true
}

/// The calling thread takes only cores nothing else wants (SCHED_IDLE: any other thread that wakes takes the core at
/// once; a nice thread holds it up to a 2.8 ms slice, which M1 and the node waited behind), and so do the threads it
/// starts.
pub fn idle_class() {
    unsafe { libc::sched_setscheduler(0, libc::SCHED_IDLE, &libc::sched_param { sched_priority: 0 }) };
}

/// When parallel work takes no new item: past a deadline (a step's refresh), or once a block counter passes a block:
/// `HEAD` the one the work is for (idle work: a block never waits on it), `READY` the one before (bounds made ahead).
#[derive(Clone, Copy, Default)]
struct Stop {
    until: Option<Instant>,
    head: Option<(&'static std::sync::atomic::AtomicU64, u64)>,
    /// its threads take only cores nothing else wants (`idle_class`: bounds made ahead, while the node executes and
    /// traces the block; run 245: as busy threads on six cores they put the block 7 ms later in M2's hands)
    idle: bool,
    local_only: bool,
    /// an item in flight stops too, at its next quote (`Mirror::until`, `Mirror::head`): only where one cut short is
    /// retried or dropped, never where it would come back each step (a refresh: a slow bound cut at the cap, deferred,
    /// was cut again every step and held 85% of run 212's refreshes at their cap)
    cut: bool,
}

/// A search mirror reads the few words it lacks from the node itself (`Mirror::fetch`), READS a batch of work: an
/// oracle's ring walked by binary search, the next observation, a balance never asked for. Before, each was a miss:
/// its pool's edges unknown and its cycles a step late (2% of the moved pools' steps, bench n6). More than READS is
/// left to M1's batches, as all of it was.
/// (m2.conf reads sets it: a run behind the head, m2.conf every, gets M1's batches at the head's block, much later)
pub static READS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(16);

fn reads(m: &Mirror) {
    if m.defer && crate::quote::INLINE.load(std::sync::atomic::Ordering::Relaxed) {
        m.fetch.set(true);
        m.left.set(READS.load(std::sync::atomic::Ordering::Relaxed));
    }
}

impl Stop {
    fn now(&self) -> bool {
        self.until.is_some_and(|u| Instant::now() >= u) || self.head.is_some_and(|(at, b)| at.load(std::sync::atomic::Ordering::Relaxed) > b)
    }
}

/// `par` taking no new item once `stop` says so (and with `stop.cut` quoting no more in one in flight): None for the items
/// left (an item's own result tells whether it went late: `Mirror::late`).
#[allow(clippy::too_many_arguments)]
fn par_until<T: Sync, R: Send>(items: &[T], threads: usize, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, code: &HashMap<Address, Code>, defer: bool, stop: Stop, f: impl Fn(&Mirror, &T) -> R + Sync) -> (Vec<Option<R>>, Fetch) {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outs: Vec<(Vec<(usize, R)>, Fetch)> = jobs(0..threads.min(items.len()), stop.idle, |_| {
        if stop.idle {
            idle_class();
        }
        let mut m = Mirror::new(g, rpc, h, code);
        (m.defer, m.ctx, m.until, m.head) = (defer, ctx, stop.until.filter(|_| stop.cut), stop.head.filter(|_| stop.cut));
        if !stop.local_only {reads(&m); }
        let mut r = vec![];
        loop {
            if stop.now() {
                break;
            }
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= items.len() {
                break;
            }
            m.late.set(false);
            crate::prof::add(0, 1);
            r.push((i, f(&m, &items[i])));
        }
        (r, Fetch::of(&m))
    });
    let (mut rs, mut fx): (Vec<Option<R>>, Fetch) = ((0..items.len()).map(|_| None).collect(), Fetch::default());
    for (r, x) in outs {
        for (i, v) in r {
            rs[i] = Some(v);
        }
        fx.add(x);
    }
    (rs, fx)
}

impl Search {
    /// Our quotes (mirror: native, ports, revm) against revm on the node (eth_call) hop by hop: final amounts and the
    /// first hop that differs.
    pub fn verify(&self, g: &Graph, rpc: &Rpc, h: Hdr, o: &Opp) -> Option<(U256, U256, Option<usize>)> {
        let mut mn = Mirror::new(g, rpc, h, &self.code);
        mn.node = true;
        let (mut a, mut b, mut first) = (o.x, o.x, None);
        let m = Mirror::new(g, rpc, h, &self.code);
        for (k, &(p, i, j)) in o.path.iter().enumerate() {
            let f = self.info.get(&p)?;
            a = quote(&m, &g.pools[p as usize], f, i as usize, j as usize, a)?;
            b = quote(&mn, &g.pools[p as usize], &Info { native: false, port: false, ..*f }, i as usize, j as usize, b)?;
            if a != b && first.is_none() {
                first = Some(k);
            }
        }
        Some((a, b, first))
    }

    /// Audit of the optimizer: best exact profit at the gross optimum x0 moved by 0.01% to 10% either way, minus the
    /// profit at x0 (positive means the optimizer left profit behind).
    pub fn optimum(&self, g: &Graph, rpc: &Rpc, h: Hdr, o: &Opp) -> Option<f64> {
        let m = Mirror::new(g, rpc, h, &self.code);
        let pf = |x: U256| o.path.iter().try_fold(x, |a, &(p, i, j)| quote(&m, &g.pools[p as usize], self.info.get(&p)?, i as usize, j as usize, a)).map(|y| diff(y, x));
        let p0 = pf(o.x0)?;
        let best = [1e-4, 1e-3, 1e-2, 1e-1].iter().flat_map(|d| [1.0 + d, 1.0 - d]).filter_map(|f| pf(U256::from((fl(o.x0) * f) as u128))).fold(f64::NEG_INFINITY, f64::max);
        Some(best - p0)
    }

    /// Build pools that just changed before the rest of the backlog.
    pub fn first(&mut self, ps: &[u32]) {
        for &p in ps {
            if !self.of.contains_key(&p) && self.queued[0].insert(p) {
                self.hot.push_back(p);
            }
        }
    }

    pub fn fresh(&mut self, p: u32) {
        if !self.of.contains_key(&p) && self.queued[1].insert(p) {
            self.queue.push_back(p);
        }
    }

    pub fn new(pools: impl Iterator<Item = u32>) -> Self {
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        // FCFS chain (Robinhood 4663): default priority tip share = 0.0 (override via m3.conf share= if ever needed).
        let queue: VecDeque<u32> = pools.collect();
        let queued = [FxSet::default(), queue.iter().copied().collect()];
        let mut s = Search { queue, queued, hops: env("M2_HOPS", 3).clamp(2, HOPS), eval: env("M2_EVAL", 6).max(1), need_exotic: true, start_wei: 1e18, quota: 5_000_000, share: 0.0, share_plain: 0.0, sweep: 1e16, ..Default::default() };
        s.starts = STARTS.iter().map(|&a| s.id(a)).collect();
        s
    }

    fn id(&mut self, a: Address) -> u32 {
        let a = if ETHS.contains(&a) { WETH } else { a };
        if let Some(&i) = self.tid.get(&a) {
            return i;
        }
        self.tok.push(a);
        self.dec.push(u32::MAX);
        self.adj.push(vec![]);
        self.radj.push(vec![]);
        self.tid.insert(a, self.tok.len() as u32 - 1);
        self.tok.len() as u32 - 1
    }

    fn link(&mut self, g: &Graph, p: u32) -> Vec<u32> {
        let t: Vec<u32> = g.pools[p as usize].tokens.iter().take(8).map(|&a| self.id(a)).collect();
        let mut out = vec![];
        for i in 0..t.len() {
            for j in 0..t.len() {
                if i != j && t[i] != t[j] {
                    let e = self.edges.len() as u32;
                    self.edges.push(Edge { p, i: i as u8, j: j as u8, a: t[i], b: t[j], ..Default::default() });
                    self.fx.push(Fact::default());
                    self.adj[t[i] as usize].push(e);
                    self.radj[t[j] as usize].push(e);
                    self.pair.entry((t[i], t[j])).or_default().push(e);
                    out.push(e);
                }
            }
        }
        self.of.insert(p, out.clone());
        out
    }

    /// Edge e's bound (`bound_in`), with the words it read that a change of would not mark its pool changed (watched
    /// from now: `Graph::watch`).
    fn bound(&self, m: &Mirror, g: &Graph, e: u32) -> Bound {
        m.memo.borrow_mut().get_or_insert_with(Default::default);
        let port_version = crate::ports::pool_version(&g.pools[self.edges[e as usize].p as usize]);
        let (((mut b, clk), rd, full_rd, mut full_spans, used_lists), code_reads) =
            crate::quote::code_reads(|| crate::quote::logged_full(m, || clocked(|| self.bound_in(m, g, e, false))));
        b.rd = once(rd);
        b.full_rd = once(full_rd);
        full_spans.sort_unstable_by_key(|x| x.0);
        full_spans.dedup();
        b.full_spans = full_spans;
        b.used_lists = used_lists;
        b.code_reads = code_reads;
        b.port_version = port_version;
        b.dep = deps(m, g, b.f.p, &b.rd);
        b.clk = clk;
        b.ctx = m.ctx;
        if !b.miss && !b.tangent_bad {
            let pool = &g.pools[b.f.p as usize];
            if pool.fam == Fam::V3 {
                let roll = self.reads.get(&b.f.p).is_some_and(|r| r & 4 != 0);
                if let Some((hook, fees)) = crate::ports::dromos_fee_key(g, &self.code, pool, m.ctx, roll)
                    && b.dep.iter().all(|&(a, _, _)| a == hook)
                {
                    b.dromos_fee = Some((hook, fees));
                }
            }
        }
        b
    }

    fn bound_in(&self, m: &Mirror, g: &Graph, e: u32, full: bool) -> Bound {
        let ed = self.edges[e as usize];
        let _at = crate::quote::at(&g.pools[ed.p as usize]);
        let pool = &g.pools[ed.p as usize];
        doing(format!("bound {:?} {} {} {}->{}", pool.fam, pool.addr, pool.id, ed.i, ed.j));
        let f = self.info.get(&ed.p).copied().unwrap_or_default();
        // failed reads: in the samples, cap, certificate, proven curves, frame and pin they make the edge's state unknown;
        // in a refinement of an unproven bound (`part`) only that refinement is skipped
        let (f0, lost) = (m.fails.get(), std::cell::Cell::new(0u32));
        let (mut us, mut t) = ([0u64; 4], Instant::now());
        let _site = crate::quote::Site::enter(1);
        let mut lap = |k: usize, t: &mut Instant| {
            us[k] += t.elapsed().as_micros() as u64;
            *t = Instant::now();
            // (the part that follows, for the count of simulated port quotes: cap 2, certificate 3, curves 4, the end 6)
            crate::quote::Site::at([2, 3, 4, 6][k]);
        };
        // probe sizes from a millionth of a token to 100 tokens of the input (the last size found is the first tried): any
        // size gives a valid bound (E1), and larger ones only walk a thin pool's whole range, slowly
        let d = self.dec.get(ed.a as usize).copied().filter(|&d| d <= 36).unwrap_or(18);
        let (lo, hi) = (d.saturating_sub(6) as u8, (d + 2) as u8);
        // (a port whose quotes are revm's is checked against them below at one probe: 10^6 units or more in and 4 10^6
        // out, where a pip of fee is a unit of the input kept and four of the output; a second revm swap bought nothing)
        let checked = f.port && crate::ports::revm_quoted(pool);
        // an edge its audited curve bounded last time takes one sample, its probe in this context: the second size and
        // the other contexts' samples only make the sampled bound, which the curve replaces (seven quotes of nine for a
        // clock reader: half an Algebra bound's time, run 232); where the curve does not count this time, all over (`full`)
        // (not where a sample was once above the cap, `kinf` 4; and a family that pays from more than its own balance
        // keeps the second size: its cap is dropped where a sample exceeds it)
        let quick = !full && f.port && !checked && self.fx[e as usize].aud && self.fx[e as usize].kinf != 4;
        let mut x0e = ed.x0e.clamp(if checked { lo.max(6).min(hi) } else { lo }, hi);
        // the probe: the first size (100x apart) whose output reaches 10,000 units, else the largest; the sample is always
        // the pair (size, output) actually quoted. A second sample at 4x: the chord between them bounds the slope
        // whatever the pool takes from the input first (a flat fee, a minimum, coarse units)
        // a constant-product pair whose fee holds now: its proven E3 bound needs no samples (they price only the sampled E1
        // bound, unproven); a revm-priced pair's samples are full simulations (latency, run 166)
        let cp_first = (f.ok && pool.fam == Fam::V2 && f.shape == 2 && !f.native).then(|| cp(m, pool, &f, ed.i as usize, ed.j as usize)).flatten();
        let least = U256::from(if checked { 4_000_000u32 } else { 10_000 });
        let ((mut y0, mut y1), read) = if cp_first.is_some() { ((None, None), 0) } else { clocked(|| {
            let mut y0 = None;
            // A verified BrownFi port can quote a three-argument pair that failed generic V2 fee learning.
            if f.ok || f.port && crate::ports::brownfi(pool) {
                y0 = quote(m, pool, &f, ed.i as usize, ed.j as usize, U256::from(10u8).pow(U256::from(x0e)));
                while !y0.is_some_and(|y| y >= least) && x0e + 2 <= hi {
                    let y = quote(m, pool, &f, ed.i as usize, ed.j as usize, U256::from(10u8).pow(U256::from(x0e + 2)));
                    // past the pool's depth (100x the input buys under 10x the output) a larger probe only walks further
                    if y0.is_some_and(|a| y.is_none_or(|b| b < a * U256::from(10u8))) {
                        break;
                    }
                    (x0e, y0) = (x0e + 2, y);
                }
            }
            (y0, y0.filter(|_| !checked && (!quick || !pays_own(pool.fam))).and_then(|_| quote(m, pool, &f, ed.i as usize, ed.j as usize, U256::from(10u8).pow(U256::from(x0e)) << 2usize)))
        }) };
        let (x0, x1) = (U256::from(10u8).pow(U256::from(x0e)), U256::from(10u8).pow(U256::from(x0e)) << 2usize);
        // a quote reading the clock often does not depend on it (an oracle observation written on the way): where it can
        // fetch (the builder), the same quote a minute later tells; M2 keeps what was measured
        let mut read = read | if m.defer { self.reads.get(&ed.p).copied().unwrap_or(0) & 4 } else { 0 };
        if read & 1 != 0 && !m.defer && y0.is_some() {
            let mut later = Mirror::new(g, m.rpc, m.h, &self.code);
            later.ctx = Hdr { ts: m.ctx.ts + 60, l1: m.ctx.l1 + 5, ..m.ctx };
            if quote(&later, pool, &f, ed.i as usize, ed.j as usize, x0) != y0 {
                read |= 4;
            }
        }
        // an output that moves with the clock: the sample is the largest over every context the next block's transaction
        // can execute in (this second or the next, this L1 block or the next)
        let alts = if read & 4 != 0 && y0.is_some() { rollovers(g, m.rpc, m.h, &self.code, m) } else { vec![] };
        let fails = || m.fails.get() + alts.iter().map(|a| a.fails.get()).sum::<u32>();
        let here = if checked { vec![(x0, y0)] } else { vec![(x0, y0), (x1, y1)] };
        // (a port whose quotes are revm's is bounded by its checked curve or not at all: no samples in the other contexts,
        // a millisecond each)
        if !checked && !quick && let [next_ts, next_l1, both] = alts.as_slice() {
            fresh_rollover_samples(next_ts, next_l1, both, |a| {
                y0 = y0.max(quote(a, pool, &f, ed.i as usize, ed.j as usize, x0));
                y1 = y1.max(quote(a, pool, &f, ed.i as usize, ed.j as usize, x1));
            });
        }
        lap(0, &mut t);
        let (mut vc, mut needcap) = (None, false);
        // a hook port's proven cap (every source the hook pays from), read in this state: it moves with each swap
        let pcap = if pool.fam == Fam::V4 && f.port { crate::ports::cap(m, pool, ed.j as usize) } else { None };
        let mut k = if let Some(c) = pcap {
            c
        } else if pool.fam == Fam::V4 {
            // (a scan's range capacity is no cap for a pool whose port adds a position of its own: `caps` says so too)
            let c = self.v4cap.get(&ed.p).copied().filter(|_| !crate::ports::adds_liquidity(pool)).or_else(|| if m.defer { None } else { self.caps(m, g, ed.p) });
            needcap = c.is_none();
            vc = c;
            c.map_or(f64::INFINITY, |c| c[ed.j as usize])
        } else {
            cap(m, pool, &f, ed.j as usize)
        };
        let mut kinf = if k.is_finite() { 0 } else if pool.fam != Fam::V4 { 3 } else if needcap { 1 } else { 2 };
        // a V4 pool's ranges are the PoolManager's: a hookless pool pays at most what the manager holds, and ranges that add
        // up to more are not real depth; a hooked pool's accounting is its hook's unless its port proves a cap (neither is a
        // price source)
        let hooked = pool.fam == Fam::V4 && pool.args.len() > 2 && !pool.arg(2).is_zero();
        // the manager's held balance is no cap: under flash accounting an earlier hop of the same transaction can raise it
        // before this one takes (F1); the ranges' capacity covers the whole profile and stays
        let nosrc = hooked && pcap.is_none() && !crate::ports::shares_only(pool);
        lap(1, &mut t);
        let (sure, core) = certify(m, pool, ed.i < ed.j);
        lap(2, &mut t);
        // an edge is out of the search only while its state is unknown (it cannot be priced; fetched for the next block);
        // without an exact sample its output is bounded by its cap alone (a pool pays out at most what it holds)
        let live = fails() == f0;
        // a sample above the cap: a family whose swap pays only from the pool's own balance cannot pay it (the swap would
        // revert there; the quote is wrong, the cap stays); any other may pay from elsewhere (a vault, a gauge), so its cap
        // is dropped, never the sample (a larger bound is always sound)
        if y0.max(y1).is_some_and(|y| fl(y) > k) && !pays_own(pool.fam) {
            (k, kinf) = (f64::INFINITY, 4);
        }
        // E1 (M2-PROOF.md): two samples on the curve's concave part; the fee-free curve over 1 - phi for a Curve pool with
        // a dynamic fee capped at phi (E5); no rate bound for a family not provably concave (A2): its cap alone
        let phi = if self.a2(g, ed.p) { Some(0.0) } else { part(&fails, &lost, || fee_cap(m, pool)).filter(|&ph| ph < 1.0 && core.is_none()) };
        let (mut c, mut r) = match (y0, y1, phi) {
            (Some(y), Some(z), Some(ph)) if fl(y) > ROUND && z >= y && fl(x0) > 2.0 * ROUND && x1 > x0 => {
                // outward: samples converted up over 1 - phi rounded down, differences taken in integers
                let (zu, gap) = (up(fup(z) / dn(1.0 - ph)), dn(fdn(x1 - x0) - ROUND));
                let rise = if ph == 0.0 { fup(z - y) } else { up(zu - fdn(y)) };
                if gap > 0.0 { (up(zu + ROUND), up(up(rise + ROUND) / gap)) } else { (k, 0.0) }
            }
            _ => (k, 0.0),
        };
        if let (true, Some(cr)) = (y0.is_some(), core) {
            (c, r) = (0.0, cr * SAFE);
        }
        // a ported pool whose slope bounds every later rate (concave, or audited to give that supremum; E9): the tangent
        // just after the smallest input that executes bounds every larger one; kept only where it bounds the probe samples
        // too (else E1 stays and the edge is counted)
        let mut tangent_bad = false;
        // E10: a concave port's marginal at no input, the largest of its curve, read from the state alone (no sample, so
        // no rounding slack): f̂ ≤ f ≤ r x, c = 0; kept only where it bounds the probe samples too
        // (a clock reader's: the largest over the contexts the next block can execute in, as its samples are)
        let most = |v: &dyn Fn(&Mirror) -> Option<f64>| std::iter::once(m).chain(&alts).map(v).try_fold(0f64, |a, x| x.filter(|s| s.is_finite() && *s >= 0.0).map(|s| a.max(s)));
        let spot = if !quick && live && f.port && crate::ports::spot(pool) && y0.is_some() {
            part(&fails, &lost, || {
                most(&|a| {
                    crate::ports::slope_port(a, pool, ed.i as usize, ed.j as usize, U256::ZERO)
                        .flatten()
                        .or_else(|| crate::ports::reverts_all(a, pool, ed.i as usize, ed.j as usize).then_some(0.0))
                })
            })
        } else {
            None
        };
        if let Some(s0) = spot.filter(|&s0| [(x0, y0), (x1, y1)].iter().all(|&(x, y)| y.is_none_or(|y| fl(y) <= s0 * SAFE * fl(x)))) {
            (c, r) = (0.0, s0 * SAFE);
        } else if !quick
            && live
            && f.port
            // (not a port whose quotes are revm's: it has no slope to give, `slope_port`, and the quotes that looked for the
            // smallest input were swaps on revm in every context, 2-3 ms an edge for nothing; run 235, Dromos)
            && !checked
            && (phi == Some(0.0) || crate::ports::sup_slope(pool))
            && y0.is_some()
            && let Some((c1, r1)) = part(&fails, &lost, || {
                use std::sync::atomic::Ordering::Relaxed;
                let _site = crate::quote::Site::enter(5);
                let (skipped, quoted) = (std::cell::Cell::new(0u64), std::cell::Cell::new(0u64));
                let full = |x: U256| {
                    quoted.set(quoted.get() + 1);
                    quote(m, pool, &f, ed.i as usize, ed.j as usize, x)
                };
                let model = |x: U256| {
                    let y = crate::ports::model_prices(m, pool, ed.i as usize, ed.j as usize, x);
                    skipped.set(skipped.get() + !y as u64);
                    y
                };
                let mode = MODEL_FIRST.load(Relaxed);
                let (xs, ys) = first_priced(x0, (mode == 1).then_some(&model as &dyn Fn(U256) -> bool), &full);
                if mode == 2 && first_priced(x0, Some(&model), &|x| quote(m, pool, &f, ed.i as usize, ed.j as usize, x)) != (xs, ys) {
                    TANGENT[3].fetch_add(1, Relaxed);
                }
                (TANGENT[0].fetch_add(1, Relaxed), TANGENT[1].fetch_add(skipped.get(), Relaxed), TANGENT[2].fetch_add(quoted.get(), Relaxed));
                let ys = ys.and_then(|_| most(&|a| quote(a, pool, &f, ed.i as usize, ed.j as usize, xs).map(fup)))?;
                let sl = most(&|a| crate::ports::slope_port(a, pool, ed.i as usize, ed.j as usize, xs).flatten())?;
                Some((up(ys + up(ROUND * up(1.0 + 2.0 * sl))), up(sl * SAFE)))
            })
        {
            let holds = |x: U256, y: Option<U256>| y.is_none_or(|y| fl(y) <= c1 + r1 * fl(x));
            if holds(x0, y0) && holds(x1, y1) {
                (c, r) = (c1, r1);
            } else {
                tangent_bad = true;
            }
        }
        // (no cap of zero from a one-unit revert in both directions: `halted` is not a proof that every swap reverts)
        // a port's proven line over every input (a kinked, non-concave curve: Flaunch's inventory fill)
        if live && f.port && let Some((c1, r1)) = part(&fails, &lost, || crate::ports::line(m, pool, ed.i as usize, ed.j as usize)).filter(|x| x.0.is_finite() && x.1.is_finite()) {
            (c, r) = (up(c1 + up(ROUND * up(1.0 + 2.0 * r1))), up(r1 * SAFE));
        }
        // exact curvature where provable (M2-PROOF.md): E4 from a native V3/V4 pool's largest liquidity, E3 from a
        // constant-product pair's reserves and learned fee
        let (mut q, mut cpok) = (0.0, false);
        // a hooked V4 pool whose hook can only choose the fee or revert: the fee-free curve of its own ranges (E2)
        // and is no token of the graph: one could credit itself by storage writes alone (E2)
        let fee_only = !f.native && !f.port && hooked && !self.tid.contains_key(&Address::from_word(pool.arg(2))) && part(&fails, &lost, || Some(crate::quote::fee_only(m, Address::from_word(pool.arg(2))))).unwrap_or(false);
        // c = 0 (E2, E4): the bound is on the real-valued curve, which the rounded output never exceeds (A2)
        let mut prof = None;
        // (and a pool whose port only keeps shares of that same math, `ports::cl_shares`: out = b H(a x), H the fee-free
        // curve r1 z / (1 + q1 z), a the input kept (after the fee) and b the output kept, so r = r1 a b = the port's spot
        // rate and q = q1 a >= q1 r / r1; without a spot rate, H itself)
        let shares = f.port && crate::ports::cl_shares(pool);
        let fee_only = fee_only || shares;
        // (and a pool whose port adds a position of its own for the swap, fixed by the state, not by the input: the
        // manager's math on its ranges plus that position, `ports::jit_liquidity`; Equator's ~13k unbounded candidates a
        // minute, 2026-11-19)
        let jit = if live && f.port && crate::ports::adds_liquidity(pool) { part(&fails, &lost, || crate::ports::jit_liquidity(m, pool)) } else { None };
        let scan_pending = !self.lmax.contains_key(&ed.p) || self.loose.contains(&ed.p);
        let want_l = live && (f.native || fee_only || jit.is_some()) && scan_pending && matches!(pool.fam, Fam::V3 | Fam::V4);
        if want_l {
            self.want_l.lock().unwrap().insert(ed.p);
        }
        let wants = matches!(pool.fam, Fam::V3 | Fam::V4) && (f.native || fee_only || f.port && crate::ports::adds_liquidity(pool));
        let why = if !wants { None } else if !live { Some(0) } else if !self.lmax.contains_key(&ed.p) { Some(1) } else { None };
        if let Some(add) = jit
            && let Some((r1, q1)) = part(&fails, &lost, || crate::quote::curve_jit(m, pool, &f, ed.i < ed.j, self.lmax.get(&ed.p).copied(), add))
        {
            (c, r, q) = match spot.filter(|&s0| s0 > 0.0 && s0 <= r1) {
                Some(s0) => (0.0, s0 * SAFE, dn(q1 * dn(s0 / r1)) / SAFE),
                None => (0.0, r1 * SAFE, q1 / SAFE),
            };
            if r1 == 0.0 {
                k = 0.0;
            }
            // (no pieces: the pool's own ranges leave the added position out)
            if let Some(w) = why.or(Some(3)) {
                self.nocurve.lock().unwrap().entry(ed.p).or_default()[w] += 1;
            }
        } else if live && (f.native || fee_only) && let Some((r1, q1)) = curve(m, pool, &f, ed.i < ed.j, self.lmax.get(&ed.p).copied(), !fee_only) {
            if let Some(w) = why.or(Some(3)) {
                self.nocurve.lock().unwrap().entry(ed.p).or_default()[w] += 1;
            }
            (c, r, q) = match spot.filter(|&s0| shares && s0 > 0.0 && s0 <= r1) {
                Some(s0) => (0.0, s0 * SAFE, dn(q1 * dn(s0 / r1)) / SAFE),
                None => (0.0, r1 * SAFE, q1 / SAFE),
            };
            // no liquidity that way: it pays nothing
            if r1 == 0.0 {
                k = 0.0;
            }
            // its liquid ranges on the way, each with its own liquidity (E12): the excess they give is exact where E4's
            // takes the largest liquidity of any range from the current price on
            if r1 > 0.0 {
                prof = part(&fails, &lost, || crate::quote::cl_pieces(m, pool, &f, ed.i < ed.j, self.lmax.get(&ed.p).copied(), !fee_only, PIECES)).map(|v| (0.0, v));
                // (a port keeping shares of that math: out = b H(a x) <= sum of min(a b r z / (1 + r q z), k) over the fee-free
                // math's pieces [r, q, k] (q / b >= q and b k <= k stand), a b = its rate at no input over the fee-free one, as
                // its curve takes it; fee-free pieces left a learned 3% fee out of the bound, 2026-11-19)
                if shares && let Some(s0) = spot.filter(|&s0| s0 > 0.0 && s0 <= r1) && let Some((_, v)) = prof.as_mut() {
                    let k = up(up(s0 * (1.0 + 1e-12)) / dn(r1)).min(1.0);
                    v.iter_mut().for_each(|p| p[0] = up(p[0] * k));
                }
            }
        } else if live && pool.fam == Fam::V2 && f.shape == 2 && let Some((r1, q1, c1)) = cp_first.or_else(|| cp(m, pool, &f, ed.i as usize, ed.j as usize)) {
            (c, r, q, cpok) = (c1 * SAFE, r1 * SAFE, q1 / SAFE, true);
        } else if wants {
            self.nocurve.lock().unwrap().entry(ed.p).or_default()[why.unwrap_or(2)] += 1;
        }
        // a pool our executor can never swap (a gated hook), or a direction whose port is not what our execution gets,
        // carries nothing
        if f.port && crate::ports::never(pool) {
            (c, r, k) = (0.0, 0.0, 0.0);
        }
        if !k.is_finite() && r == 0.0 {
            (c, r) = (f64::INFINITY, f64::INFINITY);
        }
        // M2 bounds v1: a port's state-derived curve, the largest over every context the next block can execute in (a clock
        // reader's); none where reading it missed state
        // (Algebra's and the CL forks' pieces come from the curve's own walk: kept for the pieces below, one a context)
        let walks = std::cell::RefCell::new(vec![]);
        let rolled_zero = std::cell::Cell::new(0usize);
        let one = |x: &Mirror, allow_zero: bool| -> Option<Option<[f64; 4]>> {
            if let Some((v, p)) = crate::ports::shape(x, pool, ed.i as usize, ed.j as usize) {
                if let Some(p) = p {
                    walks.borrow_mut().push(p);
                }
                return (v[..3].iter().all(|z| z.is_finite()) && v[1] > 0.0 && v[2] >= 0.0).then_some(Some(v));
            }
            // A rollover context where the port proves every swap reverts pays 0: dominated by any live context's
            // curve and pieces (e.g. TideFi's 3-second oracle expiry at ts + 1).
            if allow_zero && crate::ports::reverts_all(x, pool, ed.i as usize, ed.j as usize) {
                rolled_zero.set(rolled_zero.get() + 1);
                return Some(None);
            }
            None
        };
        let (c0, cr) = if live && f.port { clocked(|| one(m, false).flatten()) } else { (None, 0) };
        // a curve that reads the clock: the largest over every context too, whether or not its quotes were seen to move
        // (a provider's quote can shift with the clock alone: Metric review 2026-11-07)
        let more = if c0.is_some() && cr & 1 != 0 && alts.is_empty() { rollovers(g, m.rpc, m.h, &self.code, m) } else { vec![] };
        // (one that read no clock is the same in every context: not made again there. Run 231: an Algebra pool's curve, a
        // walk of up to 256 ranges, was made four times because its quotes read the clock: 1.5 ms an edge. One that read
        // the second but no block number or hash is the same in the next L1 block: only the next second's is made, and
        // the one of both only where that one read a number. Run 245: a dozen fork pools whose fee is a module's, 4 ms an
        // edge in three walks of four)
        let (cf, cr) = match c0 {
            Some(v) if cr & 1 != 0 => {
                let wide = |a: [f64; 4], v: [f64; 4]| [a[0].max(v[0]), a[1].max(v[1]), a[2].min(v[2]), a[3].max(v[3])];
                let wide_opt = |a: [f64; 4], b: Option<[f64; 4]>| b.map_or(a, |u| wide(a, u));
                let ctxs = alts.iter().chain(&more).collect::<Vec<_>>();
                let (next, nr) = clocked(|| one(ctxs[0], true));
                let l1 = if cr & 32 != 0 { one(ctxs[1], true) } else { Some(Some(v)) };
                let both = if nr & 32 != 0 { one(ctxs[2], true) } else { next };
                (next.zip(l1).zip(both).map(|((a, b), c)| wide_opt(wide_opt(wide_opt(v, a), b), c)), cr | nr & 32)
            }
            c => (c, cr),
        };
        // a curve whose port has frame guards (Dromos) counts only where they hold now (the words they read are watched,
        // as every word a bound reads)
        // (without strict the curve counts unframed and unaudited: the search then prunes on every model's own bound, and a
        // plan is simulated before it is taken)
        let cf = cf.filter(|_| !self.strict || crate::ports::frame_ok(m, pool));
        // an audited curve bounds the edge: rate, curvature and cap from state (the sampled E1/E9 lines are
        // not proofs, so a port without one has no proven bound)
        let aud = crate::ports::audited(pool) && cf.is_some_and(|v| v[1] > 0.0 && v[1].is_finite() && v[2] >= 0.0);
        // a port whose quotes are revm's takes its curve's fee floor from its own model (Dromos: what the hook gives now,
        // E13): the curve counts only where revm's output at the probe shows the pool charging that floor (it pays less
        // than the model pays one pip under it), and the model pays exactly what revm paid there in this context
        let aud = aud
            && (!checked
                || here.iter().all(|&(x, y)| y.is_some_and(|y| y >= least) && part(&fails, &lost, || crate::ports::model_quote(m, pool, ed.i as usize, ed.j as usize, x)) == y)
                    && here.iter().any(|&(x, y)| y.is_some_and(|y| part(&fails, &lost, || crate::ports::floor_shown(m, pool, ed.i as usize, ed.j as usize, x, y)) == Some(true))));
        if quick && !aud {
            return self.bound_in(m, g, e, true);
        }
        if let Some(v) = cf.filter(|v| aud || !self.strict && v[1] > 0.0 && v[1].is_finite() && v[2] >= 0.0) {
            (c, r, q, k) = (v[0], v[1], dn(v[2] / up(v[1])), k.min(v[3]));
            // its pieces with it (E12): as the curve, the largest over every context where either reads the clock (piece by
            // piece: each then covers its own in every context); none where they read it and no other context was made
            prof = part(&fails, &lost, || {
                let w = walks.take();
                if !w.is_empty() {
                    let n = w.len();
                    return w.into_iter().reduce(|a, b| widest(a?, b?)).flatten().filter(|_| cr & 1 == 0 || n + rolled_zero.get() > 1);
                }
                let (first, read) = clocked(|| crate::ports::pieces(m, pool, ed.i as usize, ed.j as usize));
                if read & 1 == 0 {
                    return first;
                }
                let others = alts.iter().chain(&more);
                others.clone().try_fold(first.filter(|_| others.clone().next().is_some())?, |a: Prof, x| {
                    if let Some(b) = crate::ports::pieces(x, pool, ed.i as usize, ed.j as usize) {
                        widest(a, b)
                    } else if crate::ports::reverts_all(x, pool, ed.i as usize, ed.j as usize) {
                        Some(a)
                    } else {
                        None
                    }
                })
            });
        }
        lap(3, &mut t);
        // nothing executes at any probe size, the smallest included: an empty pool (payout 0 for the dust rule)
        let empty = live && f.ok && cp_first.is_none() && y0.is_none() && y1.is_none() && part(&fails, &lost, || Some([lo, lo + 3].iter().all(|&x| quote(m, pool, &f, ed.i as usize, ed.j as usize, U256::from(10u8).pow(U256::from(x))).is_none()))).unwrap_or(false);
        let pin = f.native && self.pinned(m, g, ed.p);
        let miss = fails() + more.iter().map(|a| a.fails.get()).sum::<u32>() - lost.get() > f0;
        alts.iter().chain(&more).for_each(|a| m.absorb(a));
        let mut fe = Edge { c, r, k, q, live: !miss, sure, x0e, nosrc, ..ed };
        // (bit 4: neither the samples nor the curve read a block number or hash, so the bound holds in every L1 block of
        // its second; a fact of an older run lacks the bit and counts as reading one)
        let read = read | cr & 32 | if aud && cr & 1 != 0 { 8 } else { 0 };
        let mut x = Fact { cpok, cf, aud, empty, kinf: if k.is_finite() { 0 } else { kinf }, read: if read & 32 == 0 { read | 16 } else { read & !16 }, probe: (x0e, y0), unk_at: 0 };
        // a direction whose port is not what our execution gets: no bound claimed, the curve's included; nor for a port
        // on revm's quotes whose curve does not count (its samples are this context's alone)
        if f.port && (crate::ports::bad_dir(pool, ed.i, ed.j) || checked && !aud) {
            unmodel(&mut fe, &mut x);
            prof = None;
        }
        Bound { e, at: m.h.n, f: fe, x, miss, vc, needcap, need_l: want_l || scan_pending && needs_lmax(pool, &f), us, tangent_bad, pin, prof, dep: vec![], rd: vec![], full_rd: vec![], full_spans: vec![], used_lists: false, code_reads: vec![], port_version: None, clk: 0, ctx: m.ctx, dromos_fee: None }
    }

    /// V4 output capacity per token: the liquidity of every range (M2-PROOF.md, E6), from the whole tick map (exact in the
    /// mirror inside spans). A hook that returns deltas pays from its own funds too: no cap.
    pub fn caps(&self, m: &Mirror, g: &Graph, p: u32) -> Option<[f64; 2]> {
        let pool = &g.pools[p as usize];
        let hook = U256::from_be_bytes(pool.arg(2).0);
        // (a hook that can pay from elsewhere has no cap here, unless its port shows it only keeps shares)
        if (hook.bit(3) || hook.bit(2) || crate::ports::adds_liquidity(pool)) && !crate::ports::shares_only(pool) {
            return Some([f64::INFINITY; 2]);
        }
        lmax(m, pool, self.info.get(&p)?).map(|x| x.1)
    }

    /// An edge's output bound from exact quotes at sizes growing 4x from its probe size while the average rate stays
    /// above 90% of the first (past the last sample the last chord bounds the slope). Pools priced by revm or uncertified
    /// keep the single-sample bound (every quote is a simulation). None where outputs are not concave or not monotone.
    fn env(&self, m: &Mirror, g: &Graph, e: u32) -> Option<Env> {
        self.env_with(m, g, e, self.edges[e as usize])
    }

    /// `env` for edge e bounded as `ed` (a bound made ahead, `prebound`).
    fn env_with(&self, m: &Mirror, g: &Graph, e: u32, ed: Edge) -> Option<Env> {
        let f = self.info.get(&ed.p).copied().unwrap_or_default();
        if !ed.r.is_finite() {
            return None;
        }
        // a port with an audited supremum slope, concave or not: E11, over every context the next block can execute in for a
        // clock reader
        let clock = self.reads.get(&ed.p).is_some_and(|r| r & 4 != 0);
        if self.grow == 0 && f.port && crate::ports::sup_slope(&g.pools[ed.p as usize]) && !self.a2(g, ed.p) {
            let alts = if clock { rollovers(g, m.rpc, m.h, &self.code, m) } else { vec![] };
            let ms: Vec<&Mirror> = std::iter::once(m).chain(&alts).collect();
            return Some(self.env_sup(&ms, g, ed).unwrap_or_else(|| Env::line(ed.c, ed.r, ed.k)));
        }
        // sampled envelopes need a concave hop (M2-PROOF.md E7, A2); any other keeps its edge bound
        if self.grow == 0 && (self.kind(g, e) != 0 || !self.a2(g, ed.p)) {
            return Some(Env::line(ed.c, ed.r, ed.k));
        }
        // a clock reader: one envelope per context the next block can execute in, and their pointwise largest
        let alts = if clock { rollovers(g, m.rpc, m.h, &self.code, m) } else { vec![] };
        let one = |m: &Mirror| -> Option<Option<Env>> {
            let (pool, mut x, mut s, mut last) = (&g.pools[ed.p as usize], U256::from(10u8).pow(U256::from(ed.x0e)), Vec::<(f64, f64)>::new(), U256::ZERO);
            for _ in 0..if self.grow < 2 { 24 } else { 400 } {
                let Some(y) = quote(m, pool, &f, ed.i as usize, ed.j as usize, x) else { break };
                let (xf, yf, py) = (fl(x), fl(y), s.last().map_or(0.0, |l| l.1));
                if yf < py {
                    return Some(None);
                }
                s.push((xf, yf));
                last = x;
                if yf == py || yf < 0.9 * xf * s[0].1 / s[0].0 {
                    break;
                }
                x = if self.grow < 2 { x * U256::from(4u8) } else { x + (x * U256::from(self.grow) / U256::from(100u8)).max(U256::from(1u8)) };
            }
            if self.grow >= 2 {
                // the samples joined (from 0), on at the last chord's slope
                let n = s.len();
                let tail = if n > 1 { (s[n - 1].1 - s[n - 2].1) / (s[n - 1].0 - s[n - 2].0) } else { s.first().map_or(0.0, |p| p.1 / p.0) };
                return (n > 0).then(|| Some(Env { x: std::iter::once(0.0).chain(s.iter().map(|p| p.0)).collect(), y: std::iter::once(0.0).chain(s.iter().map(|p| p.1)).collect(), tail, cap: ed.k * SAFE + ROUND }));
            }
            // a native CL swap rounds once per liquidity step: its largest sample takes the most steps of any
            let e = if f.native && !s.is_empty() {
                match crate::quote::cl_steps(m, pool, &f, ed.i < ed.j, last) {
                    Some(k) => ROUND + 3.0 * k as f64,
                    None => return Some(None),
                }
            } else {
                ROUND
            };
            (!s.is_empty()).then(|| Env::from_eps(&s, ed.k * SAFE + ROUND, e))
        };
        let mut best: Option<Env> = None;
        for m in std::iter::once(m).chain(&alts) {
            match one(m) {
                None => return Some(Env::line(ed.c, ed.r, ed.k)),
                Some(None) => return None,
                Some(Some(v)) => best = Some(best.map_or(v.clone(), |b| b.max(&v))),
            }
        }
        best
    }

    /// E11 (M2-PROOF.md): an envelope from exact quotes and the port's supremum slope at sizes growing 4x from the smallest
    /// power of ten that executes. At each size x the curve is at most Y = quote(x + ε) + ε (A2) and beyond x rises at
    /// most at s = slope(x); the output never falls as the input grows, so below the next size it is at most that size's Y.
    /// The bound is the least of those lines and that cap: piecewise linear, nondecreasing, its kinks where they cross.
    fn env_sup(&self, ms: &[&Mirror], g: &Graph, ed: Edge) -> Option<Env> {
        let (pool, f, (i, j)) = (&g.pools[ed.p as usize], self.info.get(&ed.p).copied()?, (ed.i as usize, ed.j as usize));
        // the largest over the contexts (None if any fails)
        let most = |v: &dyn Fn(&Mirror) -> Option<f64>| ms.iter().map(|m| v(m)).try_fold(0f64, |a, x| x.map(|x| a.max(x)));
        let m = ms[0];
        let mut x = U256::from(1u8);
        while quote(m, pool, &f, i, j, x + U256::from(ROUND as u8)).is_none() {
            x *= U256::from(10u8);
            if x > U256::from(10u8).pow(U256::from(ed.x0e)) {
                return None;
            }
        }
        // samples (x, Y, s)
        let mut pts: Vec<(f64, f64, f64)> = vec![];
        for _ in 0..24 {
            let (Some(y), Some(sl)) = (most(&|m| quote(m, pool, &f, i, j, x + U256::from(ROUND as u8)).map(fl)), most(&|m| crate::ports::slope_port(m, pool, i, j, x).flatten())) else { break };
            let (xf, yf) = (fl(x), y * SAFE + ROUND);
            if !sl.is_finite() || sl < 0.0 || pts.last().is_some_and(|p| yf < p.1) {
                return None;
            }
            pts.push((xf, yf, sl * SAFE));
            if pts.len() > 1 && yf >= ed.k {
                break;
            }
            x <<= 2usize;
        }
        sup_env(&pts, ed.k * SAFE + ROUND)
    }

    /// Whether applying `b` would change nothing: the edge's bound, facts, pieces and pin are bit for bit what it holds,
    /// its state is known, and `b` read no word not watched yet.
    fn holds(&self, b: &Bound) -> bool {
        let (d, x, bits) = (&self.edges[b.e as usize], &self.fx[b.e as usize], |v: f64| v.to_bits());
        let prof = match (self.prof.get(&b.e), &b.prof) {
            (None, None) => true,
            (Some(p), Some(q)) => p.0.to_bits() == q.0.to_bits() && p.1.len() == q.1.len() && p.1.iter().zip(&q.1).all(|(u, v)| u.map(bits) == v.map(bits)),
            _ => false,
        };
        prof && !b.miss && b.dep.is_empty() && b.vc.is_none() && !d.unk && b.pin == self.pinok.contains(&d.p)
            && [d.c, d.r, d.k, d.q].map(bits) == [b.f.c, b.f.r, b.f.k, b.f.q].map(bits)
            && (d.live, d.sure, d.x0e, d.nosrc) == (b.f.live, b.f.sure, b.f.x0e, b.f.nosrc)
            && (x.cpok, x.cf.map(|v| v.map(bits)), x.aud, x.empty, x.kinf, x.read, x.probe) == (b.x.cpok, b.x.cf.map(|v| v.map(bits)), b.x.aud, b.x.empty, b.x.kinf, b.x.read, b.x.probe)
    }

    fn apply(&mut self, b: Bound) {
        if let Some(r) = self.spec.as_mut() {
            r.entry(self.edges[b.e as usize].p).or_default().extend(b.rd.iter().map(|d| (d.0, d.1)));
        }
        if self.took.len() <= b.e as usize {
            self.took.resize(b.e as usize + 1, 0);
        }
        if !b.miss {
            self.took[b.e as usize] = b.us.iter().sum::<u64>().min(u32::MAX as u64) as u32;
        }
        if b.miss {
            self.unknown(b.e, b.at);
            return self.regx(b.e);
        }
        let p = b.f.p;
        if b.pin != self.pinok.contains(&p) {
            if b.pin {
                self.pinok.insert(p);
            } else {
                self.pinok.remove(&p);
            }
            // the pin is the pool's: every edge's proof follows it
            self.of.get(&p).cloned().unwrap_or_default().into_iter().for_each(|e| self.derive(e));
        }
        if let Some(c) = b.vc {
            self.v4cap.insert(p, c);
        }
        if !b.dep.is_empty() {
            let d = self.dep_out.entry(p).or_insert((b.at, vec![]));
            (d.0, _) = (d.0.min(b.at), d.1.extend(b.dep));
        }
        self.set(b.e, &b.f, &b.x, b.prof);
    }

    fn set_threshold_off(&mut self, p: u32, below: bool) {
        if below {
            // A separate explicit policy can own an off entry. Never remove it on threshold expiry.
            if !self.off.insert(p) { return; }
            self.dust_off.insert(p);
        } else if self.dust_off.remove(&p) {
            self.off.remove(&p);
        } else { return; }
        if below && self.off_bits.len() <= p as usize { self.off_bits.resize(p as usize + 1, false); }
        if let Some(bit) = self.off_bits.get_mut(p as usize) { *bit = below; }
        for e in self.of.get(&p).cloned().unwrap_or_default() { self.regx(e); }
    }

    /// An unrestricted ETH conversion upper bound is available for raw native/WETH, or a
    /// certified cap below one raw token unit. A market price, reserve ratio or chosen
    /// conversion route cannot cap every way a positive amount of another token sells.
    fn output_below(token: Address, cap: f64, threshold: f64) -> bool {
        threshold.is_finite() && threshold > 0.0 && cap.is_finite() && cap >= 0.0
            && (cap < 1.0 || ((token == WETH || ETHS.contains(&token)) && cap < threshold))
    }

    fn threshold_below(&self, g: &Graph, ctx: Hdr, p: u32) -> bool {
        if self.dust <= 0.0 || self.spec.is_some() || FORETOLD.get() || g.block != self.blk
            || !g.at.get(p as usize).is_some_and(|&at| at > 0 && at <= g.block) { return false; }
        let Some(pool) = g.pools.get(p as usize).filter(|x| x.tokens.len() == 2) else { return false };
        let Some(es) = self.of.get(&p).filter(|es| es.len()==2) else { return false };
        let Some(info)=self.info.get(&p) else { return false };
        es.iter().all(|&e| {
            let ed=&self.edges[e as usize];
            let fx=&self.fx[e as usize];
            if !ed.pv || !self.bcache.get(&e).is_some_and(|v| v.ctx==ctx)
                || !self.bound_unchanged(g,ctx,e) { return false; }
            // Use the intrinsic model upper bound, never a balance estimate or a zero inferred
            // from failed sample sizes. A strict port curve includes its frame check. Pinned native
            // CL and proved constant product constrain output through the asymptote of the curve.
            let cap = if fx.aud {
                if !self.strict { return false; }
                let Some(curve)=fx.cf else { return false };
                curve[3]
            } else if info.native && self.pinok.contains(&p) && matches!(pool.fam,Fam::V3|Fam::V4)
                && self.lmax.get(&p).is_some_and(|l| l.all==0.0) && !self.loose.contains(&p) {
                0.0
            } else if !fx.empty && ed.q>0.0 && (fx.cpok || info.native && self.pinok.contains(&p)) {
                at(ed.c,ed.r,f64::INFINITY,ed.q,f64::INFINITY)
            } else {
                return false;
            };
            Self::output_below(pool.tokens[ed.j as usize],cap,self.dust)
        })
    }

    /// Explicitly disabled edges remain unresolved. Current, two-direction threshold
    /// certificates remove a pool from the requested universe for this step.
    fn unknown_route_edges(&self) -> HashSet<u32> {
        let mut ue: HashSet<u32> = self.unks.iter().copied().filter(|&e| self.inclusive_routes ||
            !self.off_bits.get(self.edges[e as usize].p as usize).copied().unwrap_or(false) && !self.blocked.contains(&e) && !self.unmodelled.contains(&e)).collect();
        if self.inclusive_routes {
            ue.extend(self.blocked.iter().chain(&self.unmodelled).copied());
            ue.extend(self.off.difference(&self.dust_off).flat_map(|p| self.of.get(p).into_iter().flatten()).copied());
        }
        ue
    }

    fn fifo_accounts_for(&self, real: Option<&HashSet<u32>>, levels: &HashMap<u32,usize>) -> bool {
        self.off.is_subset(&self.dust_off) && real.is_some_and(|ps| ps.iter().all(|p| self.dust_off.contains(p) || levels.contains_key(p)))
    }

    /// The only writer of an edge's bound and facts (`f`, `x`, made by `bound` here or by the builder; its state known):
    /// then the overrides, the pool's read bits, proof and excess (`rules`).
    fn set(&mut self, e: u32, f: &Edge, x: &Fact, prof: Option<Prof>) {
        self.bcache.remove(&e);
        // a bound made ahead for the next second is of the state before this one: dropped, and due again (`prebound`
        // lists each clock edge once a second: without this an edge bounded in a step had none at the next second, was
        // bounded in that step too, deferred at its cap, bounded in the step after, and so on: a fifth of the clock
        // edges every second, run 213)
        if self.pre.remove(&e).is_some_and(|v| v.0 == self.pre_tried.0) {
            self.pre_tried.1.push(e);
        }
        self.unks.remove(&e);
        let ed = &mut self.edges[e as usize];
        *ed = Edge { p: ed.p, i: ed.i, j: ed.j, a: ed.a, b: ed.b, pv: ed.pv, unk: false, ..*f };
        self.fx[e as usize] = Fact { unk_at: 0, ..*x };
        match prof {
            Some(v) => {
                let kv = kinks(&v.1);
                let ks = v.1.iter().fold(v.0, |a, x| up(a + x[2]));
                self.kinks.insert(e, (kv, ks));
                self.prof.insert(e, v);
            }
            None => {
                self.prof.remove(&e);
                self.kinks.remove(&e);
            }
        }
        self.rules(e);
    }

    /// The overrides on an edge's facts (a transfer a token refuses carries nothing; a direction whose model is not our
    /// execution claims no bound), then its pool's read bits (every edge's), its proof and excess: after `set`, and
    /// whenever an override is added.
    fn rules(&mut self, e: u32) {
        if self.blocked.contains(&e) {
            self.edges[e as usize].k = 0.0;
        }
        if self.unmodelled.contains(&e) {
            unmodel(&mut self.edges[e as usize], &mut self.fx[e as usize]);
            self.prof.remove(&e);
            self.kinks.remove(&e);
        }
        let p = self.edges[e as usize].p;
        match self.of.get(&p).into_iter().flatten().fold(0, |r, &x| r | self.fx[x as usize].read) {
            0 => _ = self.reads.remove(&p),
            r => _ = self.reads.insert(p, r),
        }
        self.derive(e);
    }

    /// The edge's state is unknown from now (out of the search, its facts kept; since block `at`, if not already).
    /// A bound made ahead for it is dropped (made on state that changed since).
    fn unknown(&mut self, e: u32, at: u64) {
        self.bcache.remove(&e);
        self.pre.remove(&e);
        if !self.edges[e as usize].unk {
            (self.edges[e as usize].unk, self.fx[e as usize].unk_at) = (true, at);
            self.unks.insert(e);
        }
    }

    /// An edge's proof and excess from its facts (after `set`, or a change of a pool's pin, fee check or overrides).
    fn derive(&mut self, e: u32) {
        self.edges[e as usize].pv = self.proven_e(e);
        self.regx(e);
    }

    /// An edge's excess again once its bound or proof changed: the search reads it this step (the price table stays the
    /// last step's)
    fn regx(&mut self, e: u32) {
        if self.gx.len() > e as usize && !self.price.is_empty() {
            let ed = self.edges[e as usize];
            self.gx[e as usize] = if self.searched(&ed) { self.excess(e, &self.price) } else { f64::NEG_INFINITY };
        }
    }

    /// True when every input `bound_in(m, g, e, false)` depended on last time is bit-for-bit unchanged:
    /// every logged read word still holds the same value in `g.slots`, neither `pool.addr` nor `pool.hub` had
    /// any slot/bitmap mutation (`contract_gen`), every read clock/block/fee bit matches `ctx`, and all
    /// search/port metadata is identical.
    fn bound_unchanged(&self, g: &Graph, ctx: Hdr, e: u32) -> bool {
        if BU_GEN.load(std::sync::atomic::Ordering::Relaxed) != 2 {
            return self.bound_unchanged_in(g, ctx, e);
        }
        let t = Instant::now();
        let r = self.bound_unchanged_in(g, ctx, e);
        BU_GEN_N[7].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        BU_GEN_N[8].fetch_add(t.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
        r
    }

    fn bound_unchanged_in(&self, g: &Graph, ctx: Hdr, e: u32) -> bool {
        if self.spec.is_some() || self.blocked.contains(&e) || self.unmodelled.contains(&e) {
            return false;
        }
        let ed = &self.edges[e as usize];
        if ed.unk || !ed.live {
            return false;
        }
        let Some(c) = self.bcache.get(&e) else { return false };
        let pool = &g.pools[ed.p as usize];
        if c.port_version.is_none() || c.port_version != crate::ports::pool_version(pool)
            || c.input_decimals != self.dec.get(ed.a as usize).copied()
            || c.strict != self.strict
            || c.pin != self.pinok.contains(&ed.p)
            || c.loose != self.loose.contains(&ed.p)
            || c.reads_bit4 != self.reads.get(&ed.p).is_some_and(|r| r & 4 != 0)
            || c.info != info_key(self.info.get(&ed.p))
            || c.lmax != lmax_key(self.lmax.get(&ed.p))
            || c.v4cap != v4cap_key(self.v4cap.get(&ed.p))
            || c.b73a_verified != g.b73a_verified
        {
            return false;
        }
        let gen_ok = c.addr_gen == g.contract_gen(pool.addr) && c.hub_gen == g.contract_gen(pool.hub);
        if !gen_ok {
            // Shared V4 PoolManager (`g.home[addr] == NONE`) and shared Balancer V3 Vault (`pool.hub`)
            // never attach `nonzero`/`run` bitmap lists; every storage read went through `rd` or `full_rd` under `full_spans`.
            let v4_fine = pool.fam == Fam::V4
                && !c.used_lists
                && g.home.get(&pool.addr) == Some(&NONE)
                && c.addr_gen.0 == g.epoch()
                && (c.hub_gen == g.contract_gen(pool.hub)
                    || (pool.hub == pool.addr && c.hub_gen.0 == g.epoch()))
                && c.full_spans.iter().all(|&(k, sp)| g.full.get(&k).copied() == sp)
                && full_same(c, g);
            let balv3_fine = pool.fam == Fam::BalV3
                && !c.used_lists
                && c.addr_gen == g.contract_gen(pool.addr)
                && c.hub_gen.0 == g.epoch()
                && c.full_spans.iter().all(|&(k, sp)| g.full.get(&k).copied() == sp)
                && full_same(c, g);
            if !v4_fine && !balv3_fine {
                return false;
            }
        }
        if c.clk & 2 != 0 && ctx.fee != c.ctx.fee {
            return false;
        }
        if !c.code_reads.iter().all(|&(a, hash)| hash.is_some() && self.code.get(&a).map(|code| code.0) == hash) {
            return false;
        }
        let clk_changed = (c.clk & 1 != 0 && ctx.ts != c.ctx.ts)
            || (c.clk & 64 != 0 && ctx.n != c.ctx.n)
            || (c.clk & 32 != 0 && (ctx.l1 != c.ctx.l1 || ctx.n != c.ctx.n));
        if let Some((hook, cached_fees)) = c.dromos_fee {
            if !rd_same(c, g, |a| a != hook) {
                return false;
            }
            let hook_rd_ok = !clk_changed && rd_same(c, g, |a| a == hook);
            if hook_rd_ok {
                return true;
            }
            return crate::ports::dromos_fee_key(g, &self.code, pool, ctx, c.reads_bit4) == Some((hook, cached_fees));
        }
        if clk_changed || !rd_same(c, g, |_| true) {
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn cache_bound_full(
        &mut self, g: &Graph, e: u32, p: u32, need_l: bool, needcap: bool,
        rd: Vec<(Address, B256, B256)>, full_rd: Vec<(Address, B256, B256)>,
        full_spans: Vec<((Address, B256), Option<(i64, i64)>)>, used_lists: bool,
        code_reads: Vec<(Address, Option<B256>)>, port_version: Option<u64>, clk: u8, ctx: Hdr,
        dromos_fee: Option<(Address, [Option<u32>; 2])>,
    ) {
        if self.spec.is_some() || self.blocked.contains(&e) || self.unmodelled.contains(&e) {
            return;
        }
        if !rd.iter().all(|&(a, k, v)| g.slots.get(&(a, k)).is_some_and(|x| x.0 == v)) {
            return;
        }
        if !full_rd.iter().all(|&(a, k, v)| g.slots.get(&(a, k)).map_or(B256::ZERO, |x| x.0) == v) {
            return;
        }
        let pool = &g.pools[p as usize];
        // (each word held as the replica holds it now, just compared: a contract with no change since has them all)
        let mut rd = rd;
        rd.sort_unstable_by_key(|x| x.0);
        let mut groups: Vec<(Address, (u64, u64), u32, u32)> = vec![];
        for (k, &(a, _, _)) in rd.iter().enumerate() {
            match groups.last_mut() {
                Some(l) if l.0 == a => l.3 = k as u32 + 1,
                _ => groups.push((a, g.contract_gen(a), k as u32, k as u32 + 1)),
            }
        }
        self.bcache.insert(
            e,
            BoundCache {
                need_l,
                needcap,
                rd,
                groups,
                full_rd,
                full_spans,
                used_lists,
                b73a_verified: g.b73a_verified,
                clk,
                ctx,
                addr_gen: g.contract_gen(pool.addr),
                hub_gen: g.contract_gen(pool.hub),
                port_version,
                input_decimals: self.dec.get(self.edges[e as usize].a as usize).copied(),
                strict: self.strict,
                code_reads,
                pin: self.pinok.contains(&p),
                info: info_key(self.info.get(&p)),
                lmax: lmax_key(self.lmax.get(&p)),
                v4cap: v4cap_key(self.v4cap.get(&p)),
                loose: self.loose.contains(&p),
                reads_bit4: self.reads.get(&p).is_some_and(|r| r & 4 != 0),
                dromos_fee,
            },
        );
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn cache_bound(&mut self, g: &Graph, e: u32, p: u32, need_l: bool, rd: Vec<(Address, B256, B256)>, code_reads: Vec<(Address, Option<B256>)>, port_version: Option<u64>, clk: u8, ctx: Hdr) {
        self.cache_bound_full(g, e, p, need_l, false, rd, vec![], vec![], false, code_reads, port_version, clk, ctx, None);
    }

    fn apply_cached_bound(&mut self, g: &Graph, mut bound: Bound) {
        let can_cache = self.spec.is_none() && !bound.miss && !bound.tangent_bad && (bound.dep.is_empty() || bound.dromos_fee.is_some());
        let snap = can_cache.then(|| (
            bound.e, bound.f.p, bound.need_l, bound.needcap, std::mem::take(&mut bound.rd),
            std::mem::take(&mut bound.full_rd), std::mem::take(&mut bound.full_spans), bound.used_lists,
            std::mem::take(&mut bound.code_reads), bound.port_version, bound.clk, bound.ctx,
            bound.dromos_fee,
        ));
        self.apply(bound);
        if let Some((e, p, need_l, needcap, rd, full_rd, full_spans, used_lists, code_reads, port_version, clk, ctx, dromos_fee)) = snap {
            self.cache_bound_full(g, e, p, need_l, needcap, rd, full_rd, full_spans, used_lists, code_reads, port_version, clk, ctx, dromos_fee);
        }
    }

    /// Fill the bound cache before a burst arrives. The first sealed block still validates each
    /// cached dependency and compares against the original restored bound for anchor admission.
    pub fn prime_bounds(&mut self, g: &Graph, rpc: &Rpc, parent: Hdr, pools: &HashSet<u32>) -> Fetch {
        let mut edges: Vec<u32> = pools.iter().filter(|p| !self.noref.contains(p))
            .flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        edges.sort_unstable();
        let (bounds, fetch) = self.bounds_until(g, rpc, parent, Self::ctx(parent), &edges, self.eval, None);
        for bound in bounds.into_iter().flatten().filter(|b| !b.miss) {
            self.primed.insert(bound.e, self.was_of(bound.e));
            self.apply_cached_bound(g, bound);
        }
        fetch
    }

    fn bounds(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, es: &[u32], threads: usize, defer: bool) -> (Vec<Bound>, Fetch) {
        par(es, threads, g, rpc, h, ctx, &self.code, defer, |m, &e| self.bound(m, g, e))
    }

    /// `bounds` that starts no pool's edges once `until` has passed (None for those left).
    #[allow(clippy::too_many_arguments)]
    fn bounds_until(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, es: &[u32], threads: usize, until: Option<Instant>) -> (Vec<Option<Bound>>, Fetch) {
        self.bounds_by_pool(g, rpc, h, ctx, es, threads, Stop { until, head: None, cut: false, idle: false,local_only:false })
    }

    /// `bounds` for idle work: no pool's edges started or finished once M1 has a newer head, or past `until` (None for those).
    fn bounds_idle(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, es: &[u32], until: Option<Instant>) -> (Vec<Option<Bound>>, Fetch) {
        self.bounds_by_pool(g, rpc, h, ctx, es, self.eval, Stop { until, head: Some((&HEAD, self.blk)), cut: true, idle: false,local_only:false })
    }

    /// Bounds of `es` until `stop`, a pool's edges together on one mirror, the pools in the order they first come: what
    /// its edges ask in common (a pair's reserves and both balances, a pool's frame and fee) is then answered once, by
    /// the mirror's memo (run 239: a V2 pair's two edges took 0.23 ms each on whichever threads, 800 ms a minute). An
    /// edge that last took 1 ms or more goes alone: one after the other a slow pool's edges are what a refresh waits
    /// for (run 244: 4-5 ms an edge, 8-10 ms a pool, on a dozen pools).
    #[allow(clippy::too_many_arguments)]
    fn bounds_by_pool(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, es: &[u32], threads: usize, stop: Stop) -> (Vec<Option<Bound>>, Fetch) {
        let (mut at, mut pools): (HashMap<u32, usize>, Vec<Vec<usize>>) = Default::default();
        for (i, &e) in es.iter().enumerate() {
            let k = if self.took.get(e as usize).is_some_and(|&t| t >= 1000) { pools.len() } else { *at.entry(self.edges[e as usize].p).or_insert(pools.len()) };
            if k == pools.len() {
                pools.push(vec![]);
            }
            pools[k].push(i);
        }
        if threads > 1 && stop.until.is_none() && stop.head.is_none() {
            // Start expensive tasks while other workers can still take shorter ones.
            // Keep the original priority for refreshes which can run out of time.
            pools.sort_by_cached_key(|indices| std::cmp::Reverse(indices.iter().map(|&i| {
                u64::from(self.took.get(es[i] as usize).copied().unwrap_or_default())
            }).sum::<u64>()));
        }
        let (rs, fx) = par_until(&pools, threads, g, rpc, h, ctx, &self.code, true, stop, |m, is| { crate::prof::add(1, is.len() as u64); is.iter().map(|&i| Some(self.bound(m, g, es[i])).filter(|_| !stop.cut || !m.late.get())).collect::<Vec<_>>() });
        let mut out: Vec<Option<Bound>> = (0..es.len()).map(|_| None).collect();
        for (is, r) in pools.iter().zip(rs) {
            for (&i, b) in is.iter().zip(r.into_iter().flatten()) {
                out[i] = b;
            }
        }
        (out, fx)
    }

    /// The context a step on block `h` quotes in: the next block (block h.n is sealed; the words keyed by a block's
    /// number are held for that one), at the second and L1 number its plans land in. Those of the newest block open
    /// (`OPENED`: the clock may be in the second after by now, and a plan made for that one stops at its DEADLINE in
    /// this block); else the sequencer's second now.
    fn ctx(h: Hdr) -> Hdr {
        if ordered_fifo() {
            return Hdr { n: h.n + 1, ..h };
        }
        let o = *OPENED.lock().unwrap();
        if o.n > h.n { Hdr { n: h.n + 1, fee: h.fee, ..o } } else { Hdr { n: h.n + 1, ts: quote_second(h.ts), ..h } }
    }

    /// A pool a block's writes mark that is not bounded again for them: a native V4 pool reached only through a slot it
    /// shares (the PoolManager's, or a token's balance of it: it quotes from its own state alone, and its bound changes
    /// only where its cap is the manager's balance), or one with no rate bound possible while those are left out.
    /// (And a pool whose port only keeps shares of its own math, `ports::shares_only`: what such a model reads its bounds
    /// watch, `Graph::watched`; the other words a real swap of it once touched, a hook's accounting, the manager's ETH,
    /// a token's fee state, move none of its quotes. They marked 60-70 hook pools moved in every block.)
    pub fn skips(&self, g: &Graph, p: u32) -> bool {
        let pool = &g.pools[p as usize];
        let own = self.info.get(&p).is_some_and(|f| f.native && pool.fam == Fam::V4 || f.port && crate::ports::shares_only(pool));
        g.shared.contains(&p) && own && !self.of_pool(p).iter().any(|e| e.nosrc) || !self.unrated && self.unratable(g, p)
    }

    /// Bounds of the pools block h.n is foretold to move (`ps`), made on the replica `g` holding its foretold writes
    /// (`Graph::foretold`) while the node still executes it: until M1 has the block's own writes (`READY`), on whatever
    /// cores nothing else wants, the slowest first (a step's refresh waits for its slowest pool, and makes the quick ones in no time; run 244: cut short with
    /// the slow half left, a refresh still took 14.6 ms of 17.7). Kept by edge (`told`; one that missed state is not), and by pool the words its edges' bounds read, missed
    /// ones' too (what a pool's edges ask in common one of them reads, the others get from the mirror); how many edges
    /// there were, and how many bounds are kept.
    pub fn foresee(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32],local_only:bool) -> [usize; 2] {
        let (ctx, regs) = (Self::ctx(h), crate::ports::version());
        let mut es: Vec<u32> = ps.iter().filter(|p| !self.noref.contains(p)).flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        es.sort_by_key(|&e| std::cmp::Reverse(self.took.get(e as usize).copied().unwrap_or(0)));
        let (bo, _) = self.bounds_by_pool(g, rpc, h, ctx, &es, self.eval, Stop { until: None, head: Some((&READY, h.n - 1)), cut: true, idle: true,local_only });
        let mut rd: HashMap<u32, Vec<(Address, B256)>> = HashMap::new();
        for b in bo.iter().flatten() {
            rd.entry(b.f.p).or_default().extend(b.rd.iter().map(|d| (d.0, d.1)));
        }
        let n = es.len();
        self.told = (h, ctx, es.into_iter().zip(bo).filter_map(|(e, b)| Some((e, b.filter(|b| !b.miss)?))).collect(), rd, regs);
        [n, self.told.2.len()]
    }

    /// Whether the node's own block does not bear out pool p's bounds made on its foretelling: a word the two differ on
    /// (`off`, their contracts `at`) is one those bounds read (`rd`), or lies at the pool's own or hub contract (a
    /// bitmap's empty words are read there without a record), or a liquidity event came for it (`liq`: its scans changed).
    fn belied(g: &Graph, p: u32, rd: Option<&Vec<(Address, B256)>>, at: &HashSet<Address>, off: &HashSet<(Address, B256)>, liq: &HashSet<u32>) -> bool {
        let q = &g.pools[p as usize];
        at.contains(&q.addr) || at.contains(&q.hub) || liq.contains(&p) || rd.is_some_and(|r| r.iter().any(|k| off.contains(k)))
    }

    /// Of the bounds made ahead, those of the pools the node's own block bears out stay (`belied`). How many stay.
    pub fn foreseen(&mut self, g: &Graph, off: &HashSet<(Address, B256)>, liq: &HashSet<u32>) -> usize {
        let (at, rd): (HashSet<Address>, _) = (off.iter().map(|k| k.0).collect(), std::mem::take(&mut self.told.3));
        self.told.2.retain(|_, b| !Self::belied(g, b.f.p, rd.get(&b.f.p), &at, off, liq));
        self.told.2.len()
    }

    // Only native, pinned CL directions can use the event proof for implicit zero bitmap words.
    pub fn receipt_native(&self, g: &Graph, p: u32) -> bool {
        self.info.get(&p).is_some_and(|f| f.ok && f.native && !f.port && self.pinok.contains(&p)
            && self.reads.get(&p).copied().unwrap_or(0)&4==0 && match g.pools[p as usize].fam {
                Fam::V3 => f.lay==0,
                Fam::V4 => g.pools[p as usize].args.len()>=3 && g.pools[p as usize].arg(2).is_zero(),
                _=>false,
            })
    }

    // Lower bound from the confirmed search itself. Both directions must have actual
    // read sets recorded in this header and every changed input must have been derived.
    pub fn receipt_shadow(&self,g:&Graph,h:Hdr,ps:&HashSet<u32>,off:&HashSet<(Address,B256)>)->[usize;2]{
        let mut out=[0;2];
        for &p in ps {
            if !self.receipt_native(g,p){continue;}
            if self.of.get(&p).is_some_and(|es| es.len()==2 && es.iter().all(|e|self.bcache.get(e).is_some_and(|c|
                c.ctx==Self::ctx(h) && c.port_version.is_some() && c.port_version==crate::ports::pool_version(&g.pools[p as usize]) && c.clk==0 && !c.rd.is_empty() &&
                c.rd.iter().all(|&(a,k,_)|!off.contains(&(a,k)))))){
                out[usize::from(g.pools[p as usize].fam==Fam::V4)]+=1;
            }
        }
        out
    }

    // Check the reads of the bound actually computed at receipt time, including foreign
    // balances. Historical bcache reads alone cannot certify an input-dependent branch.
    pub fn confirm_receipt_bounds(&mut self, g:&Graph, models:&HashSet<u32>, liq:&[(u32,f64)]) -> (usize,usize) {
        let n=self.told.2.len();
        self.told.3.clear();
        self.told.2.retain(|_,b| models.contains(&b.f.p) && !liq.iter().any(|x|x.0==b.f.p)
            && b.pin && !b.miss && b.clk==0 && !b.rd.is_empty() && b.rd.iter().all(|&(a,k,v)| {
                g.slots.get(&(a,k)).map(|x|x.0)==Some(v)
            }));
        (self.told.2.len(),n-self.told.2.len())
    }

    /// From now the bounds steps apply rest on a foretelling: the words they read are kept by pool, until `rested`.
    pub fn rest(&mut self) {
        self.spec.get_or_insert_with(Default::default);
    }

    /// The node's own block is in: the pools whose bounds applied since `rest` it does not bear out (`belied`; all of
    /// them where `all`: its header was not the one foretold), to be bounded again on its state; the others' stand.
    pub fn rested(&mut self, g: &Graph, off: &HashSet<(Address, B256)>, liq: &HashSet<u32>, all: bool) -> Vec<u32> {
        let (at, rd): (HashSet<Address>, _) = (off.iter().map(|k| k.0).collect(), self.spec.take().unwrap_or_default());
        rd.iter().filter(|(p, r)| all || Self::belied(g, **p, Some(*r), &at, off, liq)).map(|x| *x.0).collect()
    }

    /// Of the pools bounded on this block's earlier rounds, those whose bounds read a word a later round writes
    /// (`keys`): no watch marks them (the watches of such bounds are held back), so that round bounds them again.
    pub fn rest_read(&self, keys: &HashSet<(Address, B256)>) -> Vec<u32> {
        self.spec.iter().flatten().filter(|(_, r)| r.iter().any(|k| keys.contains(k))).map(|x| *x.0).collect()
    }

    /// Whether steps rest on a foretelling now (`rest`).
    pub fn resting(&self) -> bool {
        self.spec.is_some()
    }

    /// Whether bounds made ahead wait for their step.
    pub fn ahead(&self) -> bool {
        !self.told.2.is_empty()
    }

    /// The bounds made ahead dropped (the replica or a pool's facts changed since by other than their block).
    pub fn unforesee(&mut self) {
        (self.told.2.clear(), self.told.3.clear());
    }

    pub fn busy(&self) -> bool {
        !self.hot.is_empty() || !self.queue.is_empty() || !self.pending.is_empty()
    }

    pub fn backlog(&self) -> usize {
        self.hot.len() + self.queue.len() + self.pending.len()
    }

    pub fn warm(&mut self, g: &Graph, rpc: &Rpc, h: Hdr) -> (Fetch, Vec<Built>) {
        if !self.pending.is_empty() {
            let es = std::mem::take(&mut self.pending);
            let (bs, fx) = self.bounds(g, rpc, h, h, &es, 8, false);
            for b in bs {
                self.apply(b);
            }
            let done = std::mem::take(&mut self.linked).into_iter().map(|p| self.export(g, p, h.n)).collect();
            return (fx, done);
        }
        let mut batch = vec![];
        while batch.len() < 256 {
            let Some((k, p)) = self.hot.pop_front().map(|p| (0, p)).or_else(|| self.queue.pop_front().map(|p| (1, p))) else { break };
            self.queued[k].remove(&p);
            if g.pools[p as usize].tokens.len() >= 2 && !self.of.contains_key(&p) && !skipped(g, p) && !batch.contains(&p) {
                batch.push(p);
            }
        }
        // a native V3/V4 pool's largest liquidity with it (curvature, E4; the V4 cap, E6) before its first bounds
        // under memory pressure a worker learns no further pool: those go back to the front of the queue
        let (learned, fx) = par(&batch, 8, g, rpc, h, h, &self.code, false, |m, &p| {
            if pressed() {
                return None;
            }
            let pool = &g.pools[p as usize];
            doing(format!("learn {:?} {} {}", pool.fam, pool.addr, pool.id));
            let _at = crate::quote::at(pool);
            let (f, cr) = crate::quote::code_reads(|| learn(m, pool));
            Some((f, pool.tokens.iter().take(8).map(|&t| dec_of(m, t)).collect::<Vec<u32>>(), needs_lmax(pool, &f).then(|| lmax(m, pool, &f)).flatten(), cr))
        });
        let mut back = vec![];
        for (&p, r) in batch.iter().zip(learned) {
            let Some((f, decs, lm, cr)) = r else {
                back.push(p);
                continue;
            };
            self.read_code(p, &cr);
            if let Some((l, c)) = lm {
                self.lmax.insert(p, l);
                if g.pools[p as usize].fam == Fam::V4 {
                    self.v4cap.insert(p, c);
                }
            }
            self.set_info(g, p, f);
            self.fam.insert(p, g.pools[p as usize].fam);
            for (&t, d) in g.pools[p as usize].tokens.iter().zip(decs) {
                let i = self.id(t) as usize;
                if self.dec[i] == u32::MAX {
                    self.dec[i] = d;
                }
            }
            let es = self.link(g, p);
            self.pending.extend(es);
            self.linked.push(p);
            self.built += 1;
        }
        for p in back.into_iter().rev() {
            if self.queued[0].insert(p) {
                self.hot.push_front(p);
            }
        }
        (fx, vec![])
    }

    /// Pool p as built here at block `at`, with the words its bounds made since the last export read (taken).
    fn export(&mut self, g: &Graph, p: u32, at: u64) -> Built {
        Built { dep: self.dep_out.remove(&p).map(|x| once(x.1)).unwrap_or_default(), ..self.built_of(g, p, at) }
    }

    fn built_of(&self, g: &Graph, p: u32, at: u64) -> Built {
        let decs = g.pools[p as usize].tokens.iter().map(|t| (*t, self.tid.get(if ETHS.contains(t) { &WETH } else { t }).map_or(u32::MAX, |&i| self.dec[i as usize]))).collect();
        let facts = self.of[&p].iter().map(|&e| (self.edges[e as usize], self.fx[e as usize], self.prof.get(&e).cloned())).collect();
        Built { p, at, info: self.info.get(&p).copied().unwrap_or_default(), decs, facts, dep: vec![], vc: self.v4cap.get(&p).copied(), lm: self.lmax.get(&p).copied(), pin: self.pinok.contains(&p) }
    }

    /// The words bounds made here read to watch, by pool (the earliest block they were read at): taken.
    pub fn deps(&mut self) -> HashMap<u32, (u64, Vec<(Address, B256, B256)>)> {
        std::mem::take(&mut self.dep_out).into_iter().map(|(p, (at, d))| (p, (at, once(d)))).collect()
    }

    /// A pool built (or built again) elsewhere: model, decimals, every edge's facts (through `set`), scans. Unknown until
    /// bounded again here: an edge whose state was unknown there, or never known, or that reads the clock (made at that
    /// block's second), or all where `stale` (the pool moved after the facts' block). Caps and curvature scanned before
    /// this pool's last liquidity event seen here are not taken (a mint adds capacity). Whether it needs bounding again.
    pub fn install(&mut self, g: &Graph, b: Built, stale: bool) -> bool {
        // (a pool that made the engine panic is never installed: the one point every build, restore and reset passes)
        if g.pools[b.p as usize].tokens.len() < 2 || skipped(g, b.p) {
            return false;
        }
        let fresh = !self.of.contains_key(&b.p);
        self.set_info(g, b.p, b.info);
        if b.pin {
            self.pinok.insert(b.p);
        } else {
            self.pinok.remove(&b.p);
        }
        self.fam.insert(b.p, g.pools[b.p as usize].fam);
        for (t, d) in b.decs {
            let i = self.id(t) as usize;
            if self.dec[i] == u32::MAX {
                self.dec[i] = d;
            }
        }
        // a scan not made there leaves this one's
        if self.liq_at.get(&b.p).is_none_or(|&l| l <= b.at) {
            if let Some(c) = b.vc {
                self.v4cap.insert(b.p, c);
            }
            if let Some(l) = b.lm {
                self.lmax.insert(b.p, l);
            }
        } else {
            self.loose.insert(b.p);
        }
        let (es, mut again) = (if fresh { self.link(g, b.p) } else { self.of[&b.p].clone() }, false);
        for e in es {
            let ed = self.edges[e as usize];
            if let Some((f, x, pr)) = b.facts.iter().find(|x| (x.0.i, x.0.j) == (ed.i, ed.j)) {
                self.set(e, f, x, pr.clone());
                if stale || f.unk || !f.live || x.read & 12 != 0 {
                    // (a snapshot's unknown edge counts from here: its old block is another run's)
                    self.unknown(e, if f.unk && b.at > 0 { x.unk_at } else { self.blk });
                    self.regx(e);
                    again = true;
                }
            }
        }
        self.built += fresh as usize;
        again
    }

    /// Whether a pool's output moves with the clock (read bit 2, on its every edge and so the pool's): measured by the
    /// builder or found calm here; true where that changed.
    pub fn moves(&mut self, p: u32, on: bool) -> bool {
        let mut r = 0;
        for &e in self.of.get(&p).into_iter().flatten() {
            let x = &mut self.fx[e as usize];
            x.read = if on { x.read | 4 } else { x.read & !4 };
            r |= x.read;
        }
        let was = self.reads.get(&p).copied().unwrap_or(0) & 4 != 0;
        match r {
            0 => _ = self.reads.remove(&p),
            r => _ = self.reads.insert(p, r),
        }
        was != on
    }

    /// A liquidity event at block n adding `add` (0: a removal; inf: unread) on pool p: the largest liquidity raised by it
    /// (a valid curvature bound, scanned again on next use) or dropped, the V4 cap dropped; older scans no longer count.
    pub fn liquidity(&mut self, p: u32, add: f64, n: u64) {
        self.v4cap.remove(&p);
        match self.lmax.get_mut(&p) {
            Some(l) if add.is_finite() => {
                // (no range gains more than was added: each of the three stays a bound)
                (l.all, l.side) = (up(l.all + add), [up(l.side[0] + add), up(l.side[1] + add)]);
                self.loose.insert(p);
            }
            _ => _ = self.lmax.remove(&p),
        }
        self.liq_at.insert(p, n);
    }

    /// After a restore, without quotes: pass 1 registers each port again from its parameters (validated ports live in
    /// memory only), proves each native pool's code again (same code, same model) and bounds modeled pools again with the
    /// current code; pass 2 gives a model to pools left on revm whose code a model was proven for (`quote::template`) and
    /// bounds every pool left on revm again. The pools bounded again, as Built records.
    pub fn rebuild(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32], second: bool) -> (Fetch, Vec<Built>) {
        let (fs, mut fx) = par(ps, 8, g, rpc, h, h, &self.code, false, |m, &p| crate::quote::code_reads(|| {
            let (pool, f) = (&g.pools[p as usize], self.info.get(&p).copied().unwrap_or_default());
            doing(format!("relearn {:?} {} {}", pool.fam, pool.addr, pool.id));
            let _at = crate::quote::at(pool);
            if second {
                return template(m, pool, &f);
            }
            seed(m, pool, &f);
            // every pool validated again under this code's rules (our own execution as the reference), both ways: a port
            // that no longer holds is dropped, and a pool on revm whose port now holds gets it (an earlier run's rules
            // may have dropped it wrongly)
            // (the port's `aux` with it: a pool under token transfer rules keeps them there)
            match (f.port, if f.port || !f.native { crate::ports::learn(m, pool, &f) } else { None }) {
                (true, None) => Some(Info { port: false, ..f }),
                (was, Some(aux)) if !was || aux != f.aux => Some(Info { port: true, aux, ..f }),
                _ => None,
            }
        }));
        for (&p, (f, cr)) in ps.iter().zip(fs) {
            self.read_code(p, &cr);
            if let Some(f) = f {
                self.set_info(g, p, f);
            }
        }
        // pass 1 bounds the modeled pools, pass 2 every pool left on revm (with or without a model now)
        let re: Vec<u32> = ps.iter().copied().filter(|p| second || self.info.get(p).is_some_and(|f| f.native || f.port || f.shape == 2 && self.fam.get(p) == Some(&Fam::V2))).collect();
        fx.add(self.rebound(g, rpc, h, &re, 8));
        (fx, re.iter().map(|&p| self.export(g, p, h.n)).collect())
    }

    /// Pool p's port was learned on these accounts' code (`quote::code_reads`), kept for `code_moved`.
    fn read_code(&mut self, p: u32, reads: &[(Address, Option<B256>)]) {
        for &(a, _) in reads {
            let v = self.code_by.entry(a).or_default();
            if !v.contains(&p) {
                v.push(p);
            }
        }
    }

    #[cfg(test)]
    pub fn code_by_for_test(&mut self, a: Address, p: u32) {
        self.read_code(p, &[(a, None)]);
    }

    /// Code read anew at a block (`m1_code`, `Ev::Code`): each account held here whose code moved is held anew. The
    /// accounts that moved, and the pools whose port was learned on one of them: the builder learns them again (`rebuild`,
    /// our own execution judging each direction on the new code), M2's held bounds that read one fail their check
    /// (`BoundCache::code_reads`).
    pub fn code_moved(&mut self, codes: &[(Address, Code)]) -> (Vec<Address>, Vec<u32>) {
        let moved: Vec<Address> = codes.iter().filter(|(a, c)| self.code.get(a).is_some_and(|h| h.0 != c.0)).map(|x| x.0).collect();
        for (a, c) in codes.iter().filter(|x| moved.contains(&x.0)) {
            self.code.insert(*a, c.clone());
        }
        let mut ps: Vec<u32> = moved.iter().flat_map(|a| self.code_by.get(a).into_iter().flatten().copied()).collect();
        (ps.sort_unstable(), ps.dedup());
        (moved, ps)
    }

    /// Every pool built, for a pass over all of them.
    pub fn pools(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.of.keys().copied().collect();
        v.sort_unstable();
        v
    }

    /// Snapshot of what was learned per pool (model, decimals, edge bounds, liquidity scans) and the pools still due a
    /// refresh, keyed by pool identity: indices differ between runs (snap.rs).
    pub fn save(&self, g: &Graph, due: &HashSet<u32>, path: &str) -> std::io::Result<()> {
        use crate::snap::Bin;
        let key = |p: u32| (g.pools[p as usize].addr, g.pools[p as usize].id);
        // due again after a restart: what the caller says, every pool with an edge of unknown state, every pool not bounded
        // again meanwhile (`noref`)
        let due: HashSet<u32> = due.iter().copied().chain(self.unks.iter().map(|&e| self.edges[e as usize].p)).chain(self.noref.iter().copied()).collect();
        crate::snap::save(path, b"V2SRCH04", |w| {
            (self.of.len() as u64).put(w);
            for &p in self.of.keys() {
                let b = self.built_of(g, p, 0);
                (key(p), (b.info, b.decs)).put(w);
                b.facts.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>().put(w);
                ((b.vc.map(|v| (v[0], v[1])), b.lm.map(|l| l.all)), self.liq_at.get(&p).copied()).put(w);
            }
            due.iter().map(|&p| key(p)).collect::<Vec<_>>().put(w);
        })
    }

    /// Installs a snapshot's pools (those `g` still has) as built; returns the pools it said were due a refresh. Proof
    /// marks of other runs are not taken: fees are checked again (`recheck_due`), audited curves re-marked (`reprove`).
    pub fn restore(&mut self, g: &Graph, path: &str) -> Option<Vec<u32>> {
        use crate::snap::Bin;
        type Rec = ((Address, B256), (Info, Vec<(Address, u32)>));
        type Tail = ((Option<(f64, f64)>, Option<f64>), Option<u64>);
        // (an edge unknown or made unknown here counts its 240 blocks from the graph's block)
        self.blk = g.block;
        let (recs, due): (Vec<(Rec, Vec<(Edge, Fact)>, Tail)>, Vec<(Address, B256)>) = crate::snap::load(path, b"V2SRCH04", |r| {
            let n = u64::get(r)?;
            let recs = (0..n).map(|_| Some((Rec::get(r)?, Vec::<(Edge, Fact)>::get(r)?, Tail::get(r)?))).collect::<Option<Vec<_>>>()?;
            Some((recs, Bin::get(r)?))
        })?;
        let at: HashMap<(Address, B256), u32> = g.pools.iter().enumerate().map(|(i, p)| ((p.addr, p.id), i as u32)).collect();
        for ((k, (info, decs)), facts, ((vc, lm), la)) in recs {
            let Some(&p) = at.get(&k) else { continue };
            // (a snapshot keeps no pieces, and of the liquidity scan the largest of all ranges only: an edge has its
            // pieces, a pool its sides, once bounded again; `rebuild` scans every native pool)
            let facts = facts.into_iter().map(|(f, x)| (f, x, None)).collect();
            let lm = lm.map(|all| crate::quote::Lmax { all, side: [all; 2], at: [0; 2] });
            self.install(g, Built { p, at: 0, info, decs, facts, dep: vec![], vc: vc.map(|v| [v.0, v.1]), lm, pin: false }, false);
            la.map(|l| self.liq_at.insert(p, l));
        }
        self.reprove(g);
        Some(due.iter().filter_map(|k| at.get(k).copied()).collect())
    }

    /// Pools whose quotes read the clock (`reclock` measures them again).
    pub fn clocked(&self) -> std::collections::VecDeque<u32> {
        self.reads.iter().filter(|x| x.1 & 1 != 0).map(|x| *x.0).collect()
    }

    /// Pools `ps` (reading the clock) bounded again where nodes can be asked (whether their output now moves with it is
    /// measured again: a ramp or a fee decay that started since): (pool, what its quotes read).
    pub fn reclock(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32]) -> (Vec<(u32, u8)>, Fetch) {
        let es: Vec<u32> = ps.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (bs, fx) = self.bounds(g, rpc, h, h, &es, 8, false);
        bs.into_iter().for_each(|b| self.apply(b));
        (ps.iter().map(|&p| (p, self.reads.get(&p).copied().unwrap_or(0))).collect(), fx)
    }

    pub fn capsof(&self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32]) -> (Vec<(u32, u64, [f64; 2])>, Fetch) {
        let (cs, fx) = par(ps, 8, g, rpc, h, h, &self.code, false, |m, &p| self.caps(m, g, p).map(|c| (p, h.n, c)));
        (cs.into_iter().flatten().collect(), fx)
    }

    /// The real swap path (revm, fetching) of pools `ps` both ways at each second of `ts`, so slots a swap or our transaction
    /// will touch (oracle observations, hook and TWAP state) are mirrored before they are needed: after a block every changed
    /// pool at the next block's second; on M2's request (`prefetch`) the pools whose bounds missed state. At most 100 ms a
    /// pass (edges left are not warmed): M2's fetch requests, which it waits on, are served between passes (it fell behind
    /// by 30-47 s a minute and starved them for minutes, run 209).
    pub fn warmnext(&self, g: &Graph, rpc: &Rpc, h: Hdr, ts: &[u64], ps: &[u32]) -> Fetch {
        let es: Vec<u32> = ps.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (until, mut fx) = (Instant::now() + std::time::Duration::from_millis(100), Fetch::default());
        for hn in ts.iter().filter(|_| !es.is_empty()).map(|&t| Hdr { ts: t, ..h }) {
            fx.add(par_until(&es, 8, g, rpc, hn, hn, &self.code, false, Stop { until: Some(until), head: None, cut: true, idle: false,local_only:false }, |m, &e| {
                let ed = self.edges[e as usize];
                if pressed() {
                    return None;
                }
                doing(format!("warmnext {:?} {} {} {}->{}", g.pools[ed.p as usize].fam, g.pools[ed.p as usize].addr, g.pools[ed.p as usize].id, ed.i, ed.j));
                let f = self.info.get(&ed.p).copied().unwrap_or_default();
                let x = U256::from(10u8).pow(U256::from(ed.x0e.max(1)));
                quote(m, &g.pools[ed.p as usize], &Info { native: false, port: false, ..f }, ed.i as usize, ed.j as usize, x)
            })
            .1);
        }
        fx
    }

    /// Exact models (native math, ports) against revm on the same state, every edge at 12 sizes from a millionth of a
    /// token up: (pool, i, j, x, model, revm, model and revm on node state) for each disagreement, and the number of
    /// sizes compared. The node-state pair (ports only; native math reads only the mirror) tells a wrong mirror (pair
    /// agrees) from a wrong model.
    #[allow(clippy::type_complexity)]
    pub fn audit(&self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32]) -> (Vec<(u32, u8, u8, U256, Option<U256>, Option<U256>, Option<(Option<U256>, Option<U256>)>)>, usize, Fetch) {
        let empty = Graph::default();
        let (rs, fx) = par(ps, 8, g, rpc, h, h, &self.code, false, |m, &p| {
            m.quota.set(1024);
            let (pool, f) = (&g.pools[p as usize], self.info.get(&p).copied().unwrap_or_default());
            let fr = Info { native: false, port: false, ..f };
            let (mut bad, mut n) = (vec![], 0);
            for &e in self.of.get(&p).into_iter().flatten() {
                let ed = self.edges[e as usize];
                let (i, j) = (ed.i as usize, ed.j as usize);
                let d = self.dec.get(ed.a as usize).copied().filter(|&d| d <= 36).unwrap_or(18);
                for k in 0..12 {
                    let x = U256::from(10u8).pow(U256::from((d + k).saturating_sub(6)));
                    let (a, b) = (quote(m, pool, &f, i, j, x), quote(m, pool, &fr, i, j, x));
                    n += 1;
                    if a != b {
                        let node = f.port.then(|| {
                            let mn = Mirror::new(&empty, rpc, h, &self.code);
                            mn.quota.set(4096);
                            (quote(&mn, pool, &f, i, j, x), quote(&mn, pool, &fr, i, j, x))
                        });
                        bad.push((p, ed.i, ed.j, x, a, b, node));
                    }
                }
            }
            (bad, n)
        });
        let n = rs.iter().map(|r| r.1).sum();
        (rs.into_iter().flat_map(|r| r.0).collect(), n, fx)
    }

    /// What M2 missed: slots, code, and the pools whose bounds missed state, their quotes run whole (`warmnext`) at the
    /// seconds its step quotes in (this one and the next): a walk over an oracle's observations otherwise finds one missing
    /// slot a round trip (run 210: one slot pair missed 303k times in a minute).
    pub fn prefetch(&self, g: &Graph, rpc: &Rpc, h: Hdr, keys: &[(Address, B256)], codes: &[Address], pools: &[u32]) -> Fetch {
        let chunks: Vec<&[(Address, B256)]> = keys.chunks(256).collect();
        let (_, mut fx) = par(&chunks, 8, g, rpc, h, h, &self.code, false, |m, ch| m.fetch_many(ch));
        fx.add(par(codes, 8, g, rpc, h, h, &self.code, false, |m, &a| m.fetch_code(a)).1);
        let t = quote_second(h.ts);
        fx.add(self.warmnext(g, rpc, h, &[t, t + 1], pools));
        fx
    }

    /// Pools per family priced natively / by a port / by revm.
    /// `graph boundtest`: learn one pool and compute every edge's bound exactly as a refresh does (classification,
    /// curvature, fee caps, capacity): (i, j, c, r, k, q, live).
    pub fn probe_pool(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, p: u32) -> Vec<(u8, u8, f64, f64, f64, f64, bool, [u64; 4])> {
        let code = HashMap::new();
        let m = Mirror::new(g, rpc, h, &code);
        let pool = &g.pools[p as usize];
        let f = learn(&m, pool);
        self.set_info(g, p, f);
        self.fam.insert(p, pool.fam);
        for &t in pool.tokens.iter().take(8) {
            let i = self.id(t) as usize;
            if self.dec[i] == u32::MAX {
                self.dec[i] = dec_of(&m, t);
            }
        }
        if let Some((l, _)) = needs_lmax(pool, &f).then(|| lmax(&m, pool, &f)).flatten() {
            self.lmax.insert(p, l);
        }
        let es = self.link(g, p);
        let (bs, _) = self.bounds(g, rpc, h, h, &es, 1, false);
        let out = bs.iter().map(|b| (b.f.i, b.f.j, b.f.c, b.f.r, b.f.k, b.f.q, b.f.live, b.us)).collect();
        bs.into_iter().for_each(|b| self.apply(b));
        out
    }

    /// Pool p's edge i -> j: its excess against the prices (pa, pb) of its two tokens, and with its bound alone (no
    /// pieces), for `graph opttest`.
    pub fn excess_of(&self, p: u32, i: u8, j: u8, pa: f64, pb: f64) -> Option<(f64, f64, usize)> {
        let e = *self.of.get(&p)?.iter().find(|&&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))?;
        let (ed, pr) = (&self.edges[e as usize], self.prof.get(&e));
        Some((self.excess_at(ed, pr, pa, pb), self.excess_at(ed, None, pa, pb), pr.map_or(0, |v| v.1.len())))
    }

    /// The line of the pieces of pool p's edge i -> j at input x (`piece_line`) and their number, for `graph curvetest`.
    pub fn piece_line_of(&self, p: u32, i: u8, j: u8, x: f64) -> Option<((f64, f64), usize)> {
        let e = self.of.get(&p)?.iter().find(|&&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))?;
        let v = self.prof.get(e)?;
        Some((piece_line(v, x)?, v.1.len()))
    }

    /// The probe size (exponent) of pool p's edge i -> j, for tests.
    pub fn edges_x0e(&self, p: u32, i: u8, j: u8) -> u8 {
        self.of.get(&p).into_iter().flatten().map(|&e| self.edges[e as usize]).find(|e| e.i == i && e.j == j).map_or(0, |e| e.x0e)
    }

    /// Grows the price tree: from WETH, the widest tree over pools priced both ways (a pool as wide as its finite depth in
    /// the token priced already, in wei), each token priced at its tree pool's mid price (the geometric mean of its two rates: the fee cancels). Any
    /// non-negative prices keep the excess bound sound (M2-PROOF.md section 8); these make it tight.
    pub fn grow_prices(&mut self) {
        let n = self.tok.len();
        let (mut price, mut wide, mut done) = (vec![0f64; n], vec![0f64; n], vec![false; n]);
        let (mut tree, mut order) = (vec![(u32::MAX, u32::MAX); n], vec![]);
        let mut heap = std::collections::BinaryHeap::new();
        heap.push((ordered(f64::INFINITY), self.starts[0], ordered(1.0), (u32::MAX, u32::MAX)));
        while let Some((w, t, pt, via)) = heap.pop() {
            if std::mem::replace(&mut done[t as usize], true) {
                continue;
            }
            // a token is as wide as its widest entry (the root, WETH, the numeraire: infinitely)
            (price[t as usize], tree[t as usize], wide[t as usize]) = (pt.0, via, w.0);
            order.push(t);
            for &e in &self.adj[t as usize] {
                let ed = &self.edges[e as usize];
                if done[ed.b as usize] || !self.priced(ed) {
                    continue;
                }
                let Some(&back) = self.of[&ed.p].iter().find(|&&x| self.edges[x as usize].a == ed.b && self.edges[x as usize].b == ed.a && self.two_way(ed, &self.edges[x as usize])) else { continue };
                // as wide as its finite depth in the token priced already (the virtual reserve 1/q at its price where
                // known, at most what it holds), valued at that price: a pool cannot widen itself by the price it implies
                // for the new token, and one of unknown depth is not a price source
                // (a pool with pieces is as deep as the first of them: the liquidity at its price, not the largest anywhere)
                let bk = &self.edges[back as usize];
                let q = self.prof.get(&back).and_then(|v| v.1.first()).map_or(bk.q, |x| x[1].max(bk.q));
                let (pu, depth) = (pt.0 / (ed.r / bk.r).sqrt(), if q > 0.0 { (1.0 / q).min(bk.k) } else { bk.k });
                let wu = w.0.min(depth * pt.0);
                if pu.is_finite() && pu > 0.0 && depth.is_finite() && wu > wide[ed.b as usize] {
                    wide[ed.b as usize] = wu;
                    heap.push((ordered(wu), ed.b, ordered(pu), (e, back)));
                }
            }
        }
        (self.price, self.wide, self.ptree, self.porder, self.pstale) = (price, wide, tree, order, 600);
        self.elig = self.wide.iter().map(|&w| w >= self.start_wei).collect();
    }

    /// Prices again along the tree from the edges' current rates (each step; the tree is grown again every 600 steps or
    /// when tokens were added). A tree edge no longer priced both ways keeps its token's last price. Idle work
    /// (`yielding`) stops once M1 has a newer head: prices and excesses then stay as they were, since every edge's excess
    /// must come from one price vector (the cycle bound's telescoping), and it returns false (still due).
    pub fn reprice(&mut self, g: &Graph, yielding: bool) -> bool {
        let was = (self.price.clone(), self.wide.clone(), self.ptree.clone(), self.porder.clone(), self.pstale, self.elig.clone());
        if self.pstale == 0 {
            self.grow_prices();
        }
        self.pstale -= 1;
        // tokens and edges added since the tree grew: unpriced, and exotic until the next growth (both only loosen)
        let n = self.tok.len();
        (self.price.resize(n, 0.0), self.wide.resize(n, 0.0), self.ptree.resize(n, (u32::MAX, u32::MAX)));
        let more: Vec<bool> = (self.exo.len()..self.edges.len()).map(|e| self.exotic(g, self.edges[e].p)).collect();
        self.exo.extend(more);
        for &t in &self.porder[1..] {
            let (e, back) = self.ptree[t as usize];
            let (ed, bk) = (&self.edges[e as usize], &self.edges[back as usize]);
            if self.two_way(ed, bk) {
                self.price[t as usize] = self.price[ed.a as usize] / (ed.r / bk.r).sqrt();
            }
        }
        self.elig.resize(n, false);
        // every edge's excess, split over the search threads (one thread took ~11 ms a step at 247k edges)
        let (ne, th, me, stop) = (self.edges.len(), self.eval.max(1), &*self, Stop { until: None, head: yielding.then_some((&HEAD, self.blk)), cut: false, idle: false,local_only:false });
        let gx: Option<Vec<f64>> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..th)
                .map(|k| {
                    kid(sc, move || {
                        let (lo, hi) = (k * ne / th, (k + 1) * ne / th);
                        let mut v = Vec::with_capacity(hi - lo);
                        for e in lo..hi {
                            if (e - lo) & 4095 == 0 && stop.now() {
                                return None;
                            }
                            v.push(if me.searched(&me.edges[e]) { me.excess(e as u32, &me.price) } else { f64::NEG_INFINITY });
                        }
                        Some(v)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect::<Option<Vec<Vec<f64>>>>().map(|v| v.concat())
        });
        match gx {
            Some(gx) => {
                self.gx = gx;
                true
            }
            None => {
                (self.price, self.wide, self.ptree, self.porder, self.pstale, self.elig) = was;
                false
            }
        }
    }

    /// Pool p's model (`info`) and its edges' exotic flags with it (whether a pool is exotic follows only from its model).
    fn set_info(&mut self, g: &Graph, p: u32, f: Info) {
        self.info.insert(p, f);
        // (a v3flat pool's flat ETH fee a swap pays: a fixed cost of the hop in every cycle's least cost)
        match crate::ports::flat_fee(&g.pools[p as usize]) {
            Some(x) => _ = self.flat.insert(p, fl(x)),
            None => _ = self.flat.remove(&p),
        }
        let x = self.exotic(g, p);
        if let Some(es) = self.of.get(&p) {
            for &e in es {
                if let Some(v) = self.exo.get_mut(e as usize) {
                    *v = x;
                }
            }
        }
    }

    /// Whether pool p is exotic: not exactly modeled as a two-constant pool (out = a x / (1 + b x) on each liquidity range;
    /// the pools the census found most contested).
    pub fn exotic(&self, g: &Graph, p: u32) -> bool {
        let pool = &g.pools[p as usize];
        self.info.get(&p).is_none_or(|f| !(f.native || pool.fam == Fam::V2 && f.shape == 2 || f.port && crate::ports::two_constant(pool)))
    }

    /// A pool priced both ways at its current price: the two rates multiply to at least 0.97 (a spread within its fees, not
    /// two liquid prices far apart around an empty range), so its mid price is the market's.
    fn two_way(&self, e: &Edge, back: &Edge) -> bool {
        self.priced(e) && self.priced(back) && !e.nosrc && !back.nosrc && e.r * back.r >= 0.97 && e.r * back.r <= 1.0
    }

    /// The tree path from WETH to token t: (pool, rate there, rate back, price after) per step (`graph dfsstat` TOKEN=).
    pub fn price_path(&self, g: &Graph, t: Address) -> Vec<String> {
        let Some(&(mut u)) = self.tid.get(&t) else { return vec![] };
        let mut out = vec![];
        while let Some(&(e, back)) = self.ptree.get(u as usize).filter(|x| x.0 != u32::MAX) {
            let (ed, bk) = (&self.edges[e as usize], &self.edges[back as usize]);
            out.push(format!("{:?} {} {}->{} r {:.4e} back {:.4e} k_back {:.3e} price {:.4e} width {:.3e}", g.pools[ed.p as usize].fam, g.pools[ed.p as usize].addr, self.tok[ed.a as usize], self.tok[ed.b as usize], ed.r, bk.r, bk.k, self.price[u as usize], self.wide[u as usize]));
            u = ed.a;
        }
        out
    }

    fn priced(&self, e: &Edge) -> bool {
        self.searched(e) && e.k > 0.0 && e.r > 0.0 && e.r.is_finite()
    }

    /// Tokens whose price (a step old) does not bound what their tree edge back now pays per unit at the parent's price
    /// (M2-PROOF.md section 6, item 5: a start token's gain is valued at its price and sold along that path): those whose
    /// rate back rose past it in this block (pricing again restores it: the mid is at least the rate back), and those
    /// whose tree edge is not priced both ways now, or carries a constant worth over 1000 wei. Counted for now (one step
    /// in 32, m2.log), not enforced.
    fn underpriced(&self) -> [usize; 2] {
        let mut n = [0; 2];
        for &t in self.porder.iter().skip(1) {
            let (e, back) = self.ptree[t as usize];
            let (ed, bk) = (&self.edges[e as usize], &self.edges[back as usize]);
            // (a constant under 1000 wei is rounding slack, inside the candidates' own margins)
            if !self.two_way(ed, bk) || bk.c * self.price[bk.b as usize] > 1e3 {
                n[1] += 1;
            } else if bk.r * self.price[bk.b as usize] > self.price[t as usize] {
                n[0] += 1;
            }
        }
        n
    }

    /// The most value edge e can create against prices p (ETH per unit): the supremum over inputs x of p_out x bound(x) -
    /// p_in x, at least 0 (x = 0). A cycle's profit valued at its start token's price is at most the sum of its edges'
    /// excesses, whatever the prices (M2-PROOF.md section 8).
    pub fn excess(&self, e: u32, p: &[f64]) -> f64 {
        let ed = &self.edges[e as usize];
        self.excess_at(ed, self.prof.get(&e), p[ed.a as usize], p[ed.b as usize])
    }

    /// The most a cycle can profit, valued, when edge e closes it at a start token: its capacity at that token's price (0
    /// when its output token may not start a cycle: no rotation ends there).
    fn cap_value(&self, e: &Edge) -> f64 {
        if self.elig.get(e.b as usize).copied().unwrap_or(false) { e.k * self.price[e.b as usize] } else { 0.0 }
    }

    /// (with the edge's pieces, the least of its bound's excess and theirs, E12: the constant's value plus what each
    /// piece can create by itself, the split of the input costing each its own share)
    fn excess_at(&self, e: &Edge, pieces: Option<&Prof>, pa: f64, pb: f64) -> f64 {
        if pb <= 0.0 || e.k <= 0.0 {
            return 0.0;
        }
        if !e.r.is_finite() {
            return f64::INFINITY;
        }
        if pa <= 0.0 {
            return pb * (e.c + hyp(e.r, e.q, f64::INFINITY)).min(e.k);
        }
        let g = gain(Bd { c: e.c * pb, r: e.r * pb / pa, k: e.k * pb, q: e.q / pb });
        // (a piece whose rate against the prices is at most 1 creates nothing: left out, as in `piece_line`)
        pieces.filter(|_| g > 0.0).map_or(g, |(c, v)| g.min(v.iter().filter(|x| up(x[0] * pb) > pa).fold(up(c * pb), |a, x| up(a + gain(Bd { c: 0.0, r: up(up(x[0] * pb) / pa), k: up(x[2] * pb), q: dn(x[1] / pb) })))))
    }

    /// Edges whose excess exceeds `theta` (wei; a share of a cycle's gas floor), by exotic and bound class, and the
    /// largest (m2.log, each minute).
    pub fn hot(&self, g: &Graph, theta: f64) -> String {
        let class = |e: &Edge| if e.r.is_infinite() { "open" } else if e.r == 0.0 { "cap" } else if e.q > 0.0 { "curve" } else if e.c == 0.0 { "core" } else { "e1" };
        let (mut by, mut top): (std::collections::BTreeMap<String, usize>, Vec<(f64, usize)>) = Default::default();
        for (i, &x) in self.gx.iter().enumerate().filter(|x| *x.1 > theta) {
            *by.entry(format!("{}-{}", if self.exo.get(i).copied().unwrap_or(true) { "exotic" } else { "2c" }, class(&self.edges[i]))).or_default() += 1;
            top.push((x, i));
        }
        top.sort_by(|a, b| b.0.total_cmp(&a.0));
        let show = |&(x, i): &(f64, usize)| {
            let (e, f) = (&self.edges[i], self.info.get(&self.edges[i].p).copied().unwrap_or_default());
            format!("{:?}{} {} {}->{} {:.2e} (c {:.2e} r {:.3e} k {:.2e} q {:.2e} pa {:.3e} via {} pb {:.3e})", g.pools[e.p as usize].fam, if f.native { "n" } else if f.port { "p" } else { "" }, g.pools[e.p as usize].addr, self.tok[e.a as usize], self.tok[e.b as usize], x / 1e18, e.c, e.r, e.k, e.q, self.price[e.a as usize], self.ptree.get(e.a as usize).filter(|t| t.1 != u32::MAX).map_or("-".into(), |t| {
                let (ed, bk) = (&self.edges[t.0 as usize], &self.edges[t.1 as usize]);
                let q = &g.pools[bk.p as usize];
                format!("{}{} r {:.3e}/{:.3e} q {:.2e} k {:.2e}", q.addr, if q.id.is_zero() { String::new() } else { format!(":{:.10}", q.id.to_string()) }, ed.r, bk.r, bk.q, bk.k)
            }), self.price[e.b as usize])
        };
        format!("[{}] top [{}]", by.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" "), top.iter().take(8).map(show).collect::<Vec<_>>().join("; "))
    }

    /// The audited-curve mark of every edge carrying a port curve, and its proof flag, again: a port registered since its
    /// curve was installed (after a restore the builder registers ports again) makes the curve count.
    pub fn reprove(&mut self, g: &Graph) {
        // only after a port registration since the last pass (every edge's mark stands otherwise)
        let regs = crate::ports::GEN.load(std::sync::atomic::Ordering::Relaxed);
        if regs == self.reproved {
            return;
        }
        self.reproved = regs;
        // (a bad or unmodelled direction carries no curve: `unmodel`)
        for e in 0..self.edges.len() as u32 {
            if let Some(v) = self.fx[e as usize].cf {
                let aud = crate::ports::audited(&g.pools[self.edges[e as usize].p as usize]) && v[1] > 0.0 && v[1].is_finite() && v[2] >= 0.0;
                if aud != self.fx[e as usize].aud {
                    self.fx[e as usize].aud = aud;
                    self.derive(e);
                }
            }
        }
    }

    /// Every restored port registered again from its parameters now (validated ports live in memory only): (registered,
    /// ports).
    pub fn register_ports(&self, g: &Graph, rpc: &Rpc, h: Hdr) -> (usize, usize) {
        let ps: Vec<u32> = self.info.iter().filter(|x| x.1.port).map(|x| *x.0).collect();
        let mut n = 0;
        // in chunks, each worker marked by pool, none started under memory pressure (the resume-time burst, run 157)
        for ch in ps.chunks(512) {
            while pressed() {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            let (ok, _) = par(ch, 8, g, rpc, h, h, &self.code, false, |m, &p| {
                doing(format!("register {:?} {} {}", g.pools[p as usize].fam, g.pools[p as usize].addr, g.pools[p as usize].id));
                !pressed() && self.info.get(&p).is_some_and(|f| crate::ports::register(m, &g.pools[p as usize], f))
            });
            n += ok.iter().filter(|&&x| x).count();
        }
        (n, ps.len())
    }

    /// Useful edges of pools on the hot path by bound proof (under strict only the proven ones are searched there): proven,
    /// and unproven per family and model (n native, p port).
    pub fn proofs(&self) -> String {
        let (mut pv, mut by) = (0usize, std::collections::BTreeMap::<String, usize>::new());
        for ed in self.edges.iter().filter(|e| e.useful() && !self.off_bits.get(e.p as usize).copied().unwrap_or(false)) {
            if ed.pv {
                pv += 1;
                continue;
            }
            let f = self.info.get(&ed.p).copied().unwrap_or_default();
            *by.entry(format!("{:?}{}", self.fam.get(&ed.p).copied().unwrap_or(Fam::V2), if f.native { "n" } else if f.port { "p" } else { "" })).or_default() += 1;
        }
        format!("proven {pv} unproven {} [{}]", by.values().sum::<usize>(), by.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" "))
    }

    /// Pool p's edges (inventory).
    /// Per pool: b'B' every useful edge's bound proven (`proven_e`), b'P' some, b'M' a model with none, b'S' simulated.
    pub fn status(&self) -> HashMap<u32, u8> {
        // native V3/V4: the family bound holds from state alone (the rate at the first liquid price; curvature once lmax is
        // scanned), so B whether or not lmax is in yet. A port: B with a proven rate bound on an edge (its v1 curve `cf`,
        // or a finite rate, which for a port only a proven rule sets: E1 on a concave port, E3, E5, E9, E10, a proven
        // line); M where every edge is cap-only or open. revm-priced: S (its concavity is the family's, unproven for its code)
        // b'P' partly proven: some edges proven (on the hot path), others not (off it under strict; the background loop
        // searches them); a model whose every useful edge is unproven is M
        self.info.iter().map(|(&p, f)| {
            // useful edges and the proven among them (an edge unknown for over 240 blocks is no proof)
            let (n, k) = self.of.get(&p).into_iter().flatten().map(|&e| (self.edges[e as usize], self.fx[e as usize].unk_at)).filter(|(e, _)| e.live && e.k > 0.0).fold((0, 0), |(n, k), (e, at)| (n + 1, k + (e.pv && !(e.unk && at + 240 < self.blk)) as usize));
            // a revm-priced pool with a proven bound (a constant-product pair whose fee held) counts like any model
            (p, if !f.native && !f.port && k == 0 { b'S' } else if n == 0 { if f.native || self.of.get(&p).is_some_and(|es| es.iter().any(|e| self.fx[*e as usize].aud || self.edges[*e as usize].q > 0.0)) { b'B' } else { b'M' } } else if k == n { b'B' } else if k > 0 { b'P' } else { b'M' })
        }).collect()
    }

    /// A failed simulation of a plan the models priced: the first hop whose model is not exactly what our own execution
    /// of that hop gets (`exact_for_us`, the same program builder as every plan; any family), on the same state, at its
    /// planned input. If one of the hop's tokens refuses a plain transfer to or from our executor, the token is at fault
    /// and every pool of it is unusable (`tokbad`); otherwise the pool's model is (quarantined). Nothing else flags: with
    /// every hop exact, or a hop not checkable (state not mirrored), nothing is blamed.
    fn quarantine(&self, m: &Mirror, g: &Graph, path: &[u32], am: &[U256]) {
        for (k, &e) in path.iter().enumerate() {
            let ed = &self.edges[e as usize];
            let (pool, f) = (&g.pools[ed.p as usize], self.info.get(&ed.p).copied().unwrap_or_default());
            if !(f.native || f.port) {
                continue;
            }
            let n0 = m.missed.borrow().len() + m.missed_code.borrow().len();
            let (i, j) = (ed.i as usize, ed.j as usize);
            let model = quote(m, pool, &f, i, j, am[k]);
            // untestable through our execution (the PoolManager lends less than the input): the revm reference
            let exact = crate::exec::exact_for_us(m, g, &self.info, (ed.p, ed.i, ed.j), am[k], model).unwrap_or_else(|| model == quote(m, pool, &Info { native: false, port: false, ..f }, i, j, am[k]));
            if m.missed.borrow().len() + m.missed_code.borrow().len() != n0 || exact {
                continue;
            }
            let holder = if pool.hub.is_zero() { pool.addr } else { pool.hub };
            // the transfers this hop needs: the payer paying us its output, our paying it the input
            let (out_bits, in_bits) = (crate::exec::token_refuses(m, pool.tokens[j], holder) & 1, crate::exec::token_refuses(m, pool.tokens[i], holder) & 2);
            if out_bits == 0 && in_bits == 0 {
                // the failing direction (edge), not the pool: its other direction may be exact
                self.qedge.lock().unwrap().push((e, format!("model {model:?} not what our execution gets at {} hop {k}", am[k])));
            } else {
                let mut b = self.badtok.lock().unwrap();
                if out_bits != 0 {
                    b.push((pool.tokens[j], holder, out_bits));
                }
                if in_bits != 0 {
                    b.push((pool.tokens[i], holder, in_bits));
                }
            }
            return;
        }
    }

    /// Refused transfers tested again: those that pass now are usable again (their edges no longer blocked). Returns the
    /// pools to bound again.
    pub fn retest_tokens(&mut self, g: &Graph, rpc: &Rpc, h: Hdr) -> Vec<u32> {
        let m = Mirror::new(g, rpc, h, &self.code);
        let ok: Vec<(Address, Address)> = self.tokbad.iter().filter(|((t, hd), bits)| crate::exec::token_refuses(&m, *t, *hd) & **bits == 0).map(|x| *x.0).collect();
        for k in &ok {
            self.tokbad.remove(k);
        }
        let es: Vec<u32> = self.blocked.iter().copied().filter(|&e| self.refused_edge(g, e).is_none()).collect();
        let mut ps: Vec<u32> = es.iter().map(|&e| self.edges[e as usize].p).collect();
        es.iter().for_each(|e| _ = self.blocked.remove(e));
        (ps.sort_unstable(), ps.dedup());
        ps
    }

    /// The refused transfer edge e needs, if any: its payer paying it its output token (bit 1) or taking its input (bit 2).
    fn refused_edge(&self, g: &Graph, e: u32) -> Option<()> {
        let ed = &self.edges[e as usize];
        let pool = g.pools.get(ed.p as usize)?;
        let holder = if pool.hub.is_zero() { pool.addr } else { pool.hub };
        let (tin, tout) = (*pool.tokens.get(ed.i as usize)?, *pool.tokens.get(ed.j as usize)?);
        (self.tokbad.get(&(tout, holder)).is_some_and(|b| b & 1 != 0) || self.tokbad.get(&(tin, holder)).is_some_and(|b| b & 2 != 0)).then_some(())
    }

    /// Which hop of a cycle broke its bound: each hop's exact output at its exact input (the largest over the contexts
    /// the block can execute in) against the bound used for it (the search's edge bound; with `v1`, its port curve).
    #[allow(clippy::too_many_arguments)]
    fn why_hop(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, es: &[u32], x0: U256, v1: bool) -> String {
        let mut m = Mirror::new(g, rpc, h, &self.code);
        (m.defer, m.ctx) = (true, ctx);
        let alts = rollovers(g, rpc, h, &self.code, &m);
        let mut x = x0;
        for &e in es {
            let ed = self.edges[e as usize];
            let (pool, f) = (&g.pools[ed.p as usize], self.info.get(&ed.p).copied().unwrap_or_default());
            let Some(y) = std::iter::once(&m).chain(&alts).filter_map(|a| quote(a, pool, &f, ed.i as usize, ed.j as usize, x)).max() else {
                return format!("{:?} {} {} quote none at {x}", pool.fam, pool.addr, pool.id);
            };
            let cf = self.fx[e as usize].cf.filter(|_| v1);
            let b = cf.map_or_else(|| eb(&ed), |v| Bd { c: v[0], r: v[1], k: v[3].min(ed.k), q: dn(v[2] / up(v[1])) });
            let hb = at(b.c, b.r, b.k, b.q, fl(x));
            if fl(y) > hb * (1.0 + 1e-9) + 1.0 {
                return format!("{:?} {} {} native {} port {} cf {} read {} x {x} out {y} bound {hb:.6e} c {:.4e} r {:.6e} q {:.4e} k {:.4e}", pool.fam, pool.addr, pool.id, f.native, f.port, cf.is_some(), self.reads.get(&ed.p).copied().unwrap_or(0), b.c, b.r, b.q, b.k);
            }
            x = y;
        }
        String::from("no hop above its bound")
    }

    /// Estimated payout using the pricing tree, for diagnostics and background prioritisation.
    /// Threshold exclusion uses current directional certificates in `threshold_below`.
    pub fn capv(&self) -> HashMap<u32, f64> {
        self.of.keys().map(|&p| (p, self.payout(p))).collect()
    }

    fn payout(&self, p: u32) -> f64 {
        self.of.get(&p).into_iter().flatten().map(|&e| {
            let ed = &self.edges[e as usize];
            let (pr, w) = (self.price.get(ed.b as usize).copied().unwrap_or(0.0), self.wide.get(ed.b as usize).copied().unwrap_or(0.0));
            if !ed.live || ed.unk { f64::INFINITY } else if ed.k <= 0.0 { 0.0 } else if pr > 0.0 && w >= 1e18 { ed.k * pr } else { f64::INFINITY }
        }).fold(0f64, f64::max)
    }

    /// Parent-only replay diagnostics: total directional models, usable known state, observed nonzero sample,
    /// proven zero capacity and sampled-only zero capacity. A usable bound does not certify a profitable route.
    pub(crate) fn registry_direction_counts(&self, pool: u32) -> [usize; 5] {
        let mut n = [0; 5];
        for &i in self.of.get(&pool).into_iter().flatten() {
            let e = &self.edges[i as usize];
            n[0] += 1;
            if e.live && !e.unk {
                let proven_zero = e.k == 0.0 && e.pv;
                n[1] += usize::from(e.k > 0.0 || proven_zero);
                n[2] += usize::from(self.fx[i as usize].probe.1.is_some_and(|y| !y.is_zero()));
                n[3] += usize::from(proven_zero);
                n[4] += usize::from(e.k == 0.0 && !e.pv);
            }
        }
        n
    }

    pub fn of_pool(&self, p: u32) -> Vec<Edge> {
        self.of.get(&p).into_iter().flatten().map(|&e| self.edges[e as usize]).collect()
    }

    /// Bounds every edge of pools `ps` again (after a change in how bounds are made), native pools' liquidity scans first
    /// (curvature E4, V4 capacity E6).
    pub fn rebound(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32], threads: usize) -> Fetch {
        let (ls, mut fx) = par(ps, threads, g, rpc, h, h, &self.code, false, |m, &p| self.info.get(&p).filter(|f| needs_lmax(&g.pools[p as usize], f)).and_then(|f| lmax(m, &g.pools[p as usize], f)));
        for (&p, l) in ps.iter().zip(ls) {
            if let Some((l, c)) = l {
                self.lmax.insert(p, l);
                if g.pools[p as usize].fam == Fam::V4 {
                    self.v4cap.insert(p, c);
                }
            }
        }
        let es: Vec<u32> = ps.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (bs, f2) = self.bounds(g, rpc, h, h, &es, threads, false);
        bs.into_iter().for_each(|b| self.apply(b));
        fx.add(f2);
        fx
    }

    /// `graph dfsstat`: the step's search through the edges of `changed` pools with `quota` steps (prices and excesses
    /// first): candidates as (bound in start units, start, edges), steps used, whether cut.
    #[allow(clippy::type_complexity)]
    pub fn dfsstat(&mut self, g: &Graph, changed: &[u32], fee: u64, quota: u64) -> (Vec<(f64, u32, Vec<u32>)>, u64, bool) {
        let th = self.thresh;
        let floor = move |hops: usize| (16_800 + 4_000 * hops as u64) as f64 * fee as f64 + th;
        self.reprice(g, false);
        let es: Vec<u32> = changed.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (c, n, cut, _) = self.cycles(&es, &floor, true, quota);
        (c.into_iter().map(|x| (x.0, x.1, x.2)).collect(), n, cut)
    }

    /// Whether pool p can have no rate bound whatever its state (priced by revm, not concave by family, not Curve) and has
    /// none now: left out of the search while cap-only pools are (m2.conf cap_only=0), so not bounded again either.
    pub fn unratable(&self, g: &Graph, p: u32) -> bool {
        let f = self.info.get(&p).copied().unwrap_or_default();
        !f.native && !f.port && !self.a2(g, p) && g.pools[p as usize].fam != Fam::Curve && self.of.get(&p).is_some_and(|es| es.iter().all(|&e| !(self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite())))
    }

    /// `graph dfsstat FEAS=1`: for the changed pools' candidates (at the floor plus T), each one's bound once every edge on it
    /// has its envelope (no time limit), how many still pass, the quantiles of their bounds (wei), and the exact gross of a
    /// sample of the survivors (wei): how far the bounds are from what the cycles pay.
    pub fn feasibility(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, changed: &[u32], l1u: f64) -> String {
        let (fee, th) = (h.fee as f64, self.thresh);
        self.reprice(g, false);
        let es: Vec<u32> = changed.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let sought = move |n: usize| (16_800 + 4_000 * n as u64) as f64 * fee + th;
        let (cands, _, _, _) = self.cycles(&es, &sought, true, self.quota);
        let need = |p: &[u32]| {
            let (gs, b) = least(&self.edges, &self.fam, &self.tok, p);
            gs * fee + l1u * 16.0 * b + th
        };
        let mut want: Vec<u32> = cands.iter().flat_map(|c| c.2.iter().copied()).collect();
        (want.sort_unstable(), want.dedup());
        let ctx = Hdr { n: h.n + 1, ..h };
        // every edge's envelope as the engine samples it, then dense (DENSE percent apart, default 10, up to 400 samples):
        // about the best any per-edge bound can do; build time per edge by model (native, port, revm)
        let model = |e: u32| self.info.get(&self.edges[e as usize].p).map_or('r', |f| if f.native { 'n' } else if f.port { 'p' } else { 'r' });
        let built = |me: &Self| {
            let t = Instant::now();
            let (got, _) = par(&want, me.eval, g, rpc, h, ctx, &me.code, false, |m, &e| {
                let t = Instant::now();
                (me.env(m, g, e), t.elapsed().as_micros() as u64)
            });
            (got, t.elapsed().as_millis())
        };
        let (got, ms_env) = built(self);
        self.grow = 1;
        let (cgot, ms_cert) = built(self);
        self.grow = std::env::var("DENSE").ok().and_then(|v| v.parse().ok()).unwrap_or(10).max(2);
        let (dgot, ms_dense) = built(self);
        self.grow = 0;
        let mut bt: std::collections::BTreeMap<(char, bool), (u64, u64)> = Default::default();
        for (k, ((_, a), (_, b))) in want.iter().zip(got.iter().zip(&dgot)) {
            for (d, us) in [(false, a), (true, b)] {
                let v = bt.entry((model(*k), d)).or_default();
                (v.0, v.1) = (v.0 + 1, v.1 + us);
            }
        }
        let envs: HashMap<u32, Option<Env>> = want.iter().copied().zip(got.into_iter().map(|x| x.0)).collect();
        let cert: HashMap<u32, Option<Env>> = want.iter().copied().zip(cgot.into_iter().map(|x| x.0)).collect();
        let dens: HashMap<u32, Option<Env>> = want.iter().copied().zip(dgot.into_iter().map(|x| x.0)).collect();
        fn pick<'a>(m: &'a HashMap<u32, Option<Env>>, p: &[u32]) -> Vec<Option<&'a Env>> {
            p.iter().map(|e| m.get(e).and_then(|v| v.as_ref())).collect()
        }
        // a cycle's bound (wei) with the given envelopes, the edge's own line where one has none
        let ubw = |c: &(f64, u32, Vec<u32>, f64), es: &[Option<&Env>]| -> f64 {
            let lines: Vec<Env> = c.2.iter().map(|&e| self.edges[e as usize]).map(|d| Env::line(d.c, d.r, d.k)).collect();
            let es: Vec<&Env> = es.iter().zip(&lines).map(|(v, l)| v.unwrap_or(l)).collect();
            (if c.2.iter().any(|&e| !self.edges[e as usize].r.is_finite()) { c.0 } else { ub(&es).min(c.0) }) / self.per(c.1).max(1e-300)
        };
        let lined = |m: &HashMap<u32, Option<Env>>, c: &(f64, u32, Vec<u32>, f64)| c.2.iter().any(|e| m.get(e).and_then(|v| v.as_ref()).is_none_or(|v| v.x.len() == 1));
        let t = Instant::now();
        let mut ok: Vec<(f64, &(f64, u32, Vec<u32>, f64))> = cands.iter().map(|c| (ubw(c, &pick(&envs, &c.2)), c)).filter(|(u, c)| *u > need(&c.2)).collect();
        let us_env = t.elapsed().as_micros() as f64 / cands.len().max(1) as f64;
        let t = Instant::now();
        let mut okd: Vec<(f64, &(f64, u32, Vec<u32>, f64))> = cands.iter().map(|c| (ubw(c, &pick(&dens, &c.2)), c)).filter(|(u, c)| *u > need(&c.2)).collect();
        let us_dense = t.elapsed().as_micros() as f64 / cands.len().max(1) as f64;
        let mut okc: Vec<(f64, &(f64, u32, Vec<u32>, f64))> = cands.iter().map(|c| (ubw(c, &pick(&cert, &c.2)), c)).filter(|(u, c)| *u > need(&c.2)).collect();
        okc.sort_by(|a, b| b.0.total_cmp(&a.0));
        let (ln_env, ln_dense) = (ok.iter().filter(|x| lined(&envs, x.1)).count(), okd.iter().filter(|x| lined(&dens, x.1)).count());
        ok.sort_by(|a, b| b.0.total_cmp(&a.0));
        okd.sort_by(|a, b| b.0.total_cmp(&a.0));
        let q = |v: &[(f64, &(f64, u32, Vec<u32>, f64))], p: f64| v.get(((v.len().max(1) - 1) as f64 * p) as usize).map_or(0.0, |x| x.0);
        let lab = |e: u32, m: &HashMap<u32, Option<Env>>| {
            let (ed, f) = (&self.edges[e as usize], self.info.get(&self.edges[e as usize].p).copied().unwrap_or_default());
            let cls = if ed.r == 0.0 { "cap" } else if ed.q > 0.0 { "curve" } else if ed.c == 0.0 { "core" } else { "e1" };
            let env = match m.get(&e) { Some(Some(v)) if v.x.len() > 1 => "", Some(Some(_)) => ":line", _ => ":none" };
            format!("{:?}{}:{cls}{env}{}", self.fam.get(&ed.p).copied().unwrap_or(Fam::V2), if f.native { "n" } else if f.port { "p" } else { "r" }, if self.a2(g, ed.p) { "" } else { ":nc" })
        };
        // up to 60 survivors spread over the order: exact gross (timed: what the engine spends on one below its bar), and
        // whether near-exact bounds resolve it, all edges or one alone (which)
        let m = Mirror::new(g, rpc, h, &self.code);
        let gas = |n: usize| (60_000 + 150_000 * n as u64) as f64 * fee;
        let step = (ok.len() / 60).max(1);
        let (mut paid, mut n, mut dres, mut ts) = (0usize, 0usize, 0usize, vec![]);
        let mut attr: std::collections::BTreeMap<String, usize> = Default::default();
        let mut slow = (0u64, String::new());
        for (_, c) in ok.iter().step_by(step).take(60) {
            n += 1;
            let t = Instant::now();
            let o = self.exact(&m, &[], g, c.1, &c.2, c.3, &gas, None, f64::NEG_INFINITY, None);
            let us = t.elapsed().as_micros() as u64;
            ts.push(us);
            if us > slow.0 {
                slow = (us, c.2.iter().map(|&e| lab(e, &envs)).collect::<Vec<_>>().join(" "));
            }
            let pays = o.is_some_and(|o| o.eth > need(&c.2));
            paid += pays as usize;
            let (pe, pd) = (pick(&envs, &c.2), pick(&dens, &c.2));
            let all = ubw(c, &pd) <= need(&c.2);
            dres += all as usize;
            let one = (0..c.2.len()).find(|&k| {
                let mut v = pe.clone();
                v[k] = pd[k];
                ubw(c, &v) <= need(&c.2)
            });
            let key = if pays {
                "pays".into()
            } else if let Some(k) = one {
                format!("one:{}", lab(c.2[k], &dens))
            } else if all {
                "all-dense".into()
            } else {
                format!("open:{}", c.2.iter().map(|&e| lab(e, &dens)).collect::<Vec<_>>().join("+"))
            };
            *attr.entry(key).or_default() += 1;
        }
        // BB=1: the branch and bound replayed in bound order, as the engine runs it: exact evaluations until every survivor
        // is resolved (net taken as exact gross less the offline gas estimate, which is above the real cost: conservative),
        // with the engine's envelopes and with dense ones; the evaluations and their single-thread ms
        let ch: HashSet<u32> = changed.iter().copied().collect();
        let bb = |v: &[(f64, &(f64, u32, Vec<u32>, f64))]| -> String {
            if std::env::var("BB").is_err() {
                return String::new();
            }
            let (mut best, mut n, t) = (HashMap::<u32, f64>::new(), 0usize, Instant::now());
            for (u, c) in v {
                let pools: Vec<u32> = c.2.iter().map(|&e| self.edges[e as usize].p).filter(|p| ch.contains(p)).collect();
                let left = u - (need(&c.2) - th);
                if !pools.is_empty() && pools.iter().all(|p| best.get(p).is_some_and(|&b| b >= left)) {
                    continue;
                }
                n += 1;
                if let Some(o) = self.exact(&m, &[], g, c.1, &c.2, c.3, &gas, None, f64::NEG_INFINITY, None) {
                    let net = o.eth - gas(c.2.len());
                    for p in &pools {
                        let b = best.entry(*p).or_insert(f64::NEG_INFINITY);
                        *b = b.max(net);
                    }
                }
            }
            format!("{n} evals {} ms (pools with a net > T: {})", t.elapsed().as_millis(), best.values().filter(|&&b| b > th).count())
        };
        let (bb_env, bb_cert, bb_dense) = (bb(&ok), bb(&okc), bb(&okd));
        // why an edge has no curve: per label, edges whose quote at the probe size fails / is zero / works (main mirror)
        let mut qf: std::collections::BTreeMap<String, [usize; 3]> = Default::default();
        for &e in &want {
            let ed = self.edges[e as usize];
            let (pool, f) = (&g.pools[ed.p as usize], self.info.get(&ed.p).copied().unwrap_or_default());
            let n0 = (m.missed.borrow().len(), m.missed_code.borrow().len());
            let y = quote(&m, pool, &f, ed.i as usize, ed.j as usize, U256::from(10u8).pow(U256::from(ed.x0e)));
            let miss = (m.missed.borrow().len(), m.missed_code.borrow().len()) != n0;
            let lb = lab(e, &envs);
            let lb = lb.split(':').next().unwrap_or("").to_string() + if ed.sure { "" } else { ":unsure" } + if miss { ":missed" } else { "" } + if ed.x0e == 0 { ":x0e0" } else { "" };
            qf.entry(lb).or_default()[match y { None => 0, Some(v) if v.is_zero() => 1, _ => 2 }] += 1;
        }
        ts.sort_unstable();
        let tq = |p: f64| ts.get(((ts.len().max(1) - 1) as f64 * p) as usize).copied().unwrap_or(0);
        let bts: Vec<String> = bt.iter().map(|((k, d), (c, us))| format!("{k}{}:{c}x{:.0}us", if *d { "D" } else { "" }, *us as f64 / (*c).max(1) as f64)).collect();
        format!(
            "candidates {} | env: survive {} (with a line edge {ln_env}) build {ms_env} ms ub {us_env:.1} us/cand | certified: survive {} (line {}) build {ms_cert} ms | exact curves: survive {} (line {ln_dense}) build {ms_dense} ms ub {us_dense:.1} us/cand | bound wei p10 {:.1e} p50 {:.1e} p90 {:.1e} | sample {n}: pays {paid} dense-resolves {dres} | exact us p50 {} p90 {} max {} sum {} slowest [{}] | per edge {} | bb env {bb_env} certified {bb_cert} exact {bb_dense} | probe quote [fail, zero, ok] {qf:?} | attr {attr:?}",
            cands.len(), ok.len(), okc.len(), okc.iter().filter(|x| lined(&cert, x.1)).count(), okd.len(), q(&ok, 0.9), q(&ok, 0.5), q(&ok, 0.1), tq(0.5), tq(0.9), tq(1.0), ts.iter().sum::<u64>(), slow.1, bts.join(" ")
        )
    }

    /// Whether the search treats pool p as concave (M2-PROOF.md A2), for tests.
    pub fn concave(&self, g: &Graph, p: u32) -> bool {
        self.a2(g, p)
    }

    /// Longest cycle, whether edges without a bound are searched and whether cycles must hold an exotic pool, changed while
    /// running (M2 reads them from m2.conf each minute).
    pub fn tune(&mut self, hops: usize, unbounded: bool, exotic: bool, start_eth: f64, quota: u64) -> usize {
        (self.hops, self.skip_open, self.need_exotic, self.start_wei, self.quota) = (hops.clamp(2, HOPS), !unbounded, exotic, start_eth * 1e18, quota.max(1));
        self.elig = self.wide.iter().map(|&w| w >= self.start_wei).collect();
        self.hops
    }

    /// An edge the search walks: useful, and bounded unless edges without a bound are searched too.
    pub(super) fn searched(&self, e: &Edge) -> bool {
        let open = self.inclusive_routes && e.live && !e.unk && !e.pv;
        (e.useful() || open) && !(self.skip_open && e.r.is_infinite()) && !self.off_bits.get(e.p as usize).copied().unwrap_or(false) && (e.pv || !self.strict || self.bg)
    }

    /// Live edges without a proven rate bound, per family: bounded by their cap alone / not bounded at all (never pruned).
    /// Cycles through them are evaluated exactly; their best input is not proven (the uncertified list to close).
    pub fn open(&self, g: &Graph) -> String {
        let mut c: std::collections::BTreeMap<String, [usize; 2]> = Default::default();
        let mut hooks: HashMap<Address, usize> = HashMap::new();
        for e in self.edges.iter().filter(|e| e.useful() && (e.r == 0.0 || e.r.is_infinite())) {
            c.entry(self.fam.get(&e.p).map_or("?".into(), |f| format!("{f:?}"))).or_default()[e.r.is_infinite() as usize] += 1;
            if e.r.is_infinite() && self.fam.get(&e.p) == Some(&Fam::V4) {
                *hooks.entry(Address::from_word(g.pools[e.p as usize].arg(2))).or_default() += 1;
            }
        }
        let mut hooks: Vec<(usize, Address)> = hooks.into_iter().map(|(a, n)| (n, a)).collect();
        hooks.sort_unstable_by(|a, b| b.cmp(a));
        let read = |b: u8| self.reads.values().filter(|&&x| x & b != 0).count();
        // pools whose quotes read the gas price or base fee (quotes run at the block's base fee and no tip, `Mirror::tx_fees`;
        // plans are checked at the bid)
        let mut unc: std::collections::BTreeMap<String, [usize; 2]> = Default::default();
        for (e, (ed, why)) in self.edges.iter().zip(self.fx.iter().map(|x| x.kinf)).enumerate().filter(|x| x.1.1 != 0) {
            if self.searched(ed) && ed.k.is_infinite() {
                let v = unc.entry(format!("{}:{why}", self.fam.get(&ed.p).map_or("?".into(), |f| format!("{f:?}")))).or_default();
                v[0] += 1;
                v[1] += self.gx.get(e as usize).is_some_and(|x| x.is_infinite()) as usize;
            }
        }
        let mut fee: Vec<String> = self.reads.iter().filter(|x| x.1 & 2 != 0).map(|(&p, _)| format!("{:?} {}", g.pools[p as usize].fam, g.pools[p as usize].addr)).collect();
        fee.sort_unstable();
        format!("[{}] open V4 edges by hook [{}] uncapped searched edges by family:cause (all/infinite excess) [{}] clock-read-pools {} clock-moved-pools {} fee-pools {} [{}]", c.iter().map(|(k, v)| format!("{k} {}/{}", v[0], v[1])).collect::<Vec<_>>().join(" "), hooks.iter().take(12).map(|(n, a)| format!("{a} {n}")).collect::<Vec<_>>().join(" "), unc.iter().map(|(k, v)| format!("{k} {}/{}", v[0], v[1])).collect::<Vec<_>>().join(" "), read(1), read(4), read(2), fee.join(", "))
    }

    pub fn census(&self) -> String {
        let mut c: std::collections::BTreeMap<String, [usize; 3]> = Default::default();
        for (p, f) in &self.info {
            c.entry(self.fam.get(p).map_or("?".into(), |f| format!("{f:?}"))).or_default()[if f.native { 0 } else if f.port { 1 } else { 2 }] += 1;
        }
        c.iter().map(|(k, v)| format!("{k} {}/{}/{}", v[0], v[1], v[2])).collect::<Vec<_>>().join(" ")
    }

    pub fn step(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, changed: &[u32], budget_ms: u64, l1u: f64) -> Step {
        self.step_with(g, rpc, h, changed, None, budget_ms, l1u, &mut |_| {})
    }

    /// `step`, its plans through cycles of up to 3 edges handed to `fire` as soon as those lengths are searched (the step
    /// goes on with longer cycles in its budget; `Step::fired` of `Step::opps` went out then).
    #[allow(clippy::too_many_arguments)]
    pub fn step_with(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, changed: &[u32], real: Option<&HashSet<u32>>, budget_ms: u64, l1u: f64, fire: &mut dyn FnMut(&[Opp])) -> Step {
        // (`real`: the pools a block moved; the rest of `changed` was left by earlier steps or reads the clock)
        let t0 = Instant::now();
        crate::prof::at("pre", 0);
        doing(format!("step block {} changed {}{}", h.n, changed.len(), if self.bg { " (bg)" } else { "" }));
        let ms = |t: Instant| t.elapsed().as_micros() as u64;
        self.blk = h.n;
        let fifo = proof_fifo() && !self.bg;
        let drain_all = ordered_fifo() && !self.bg;
        // Threshold decisions apply to one step only. An old decision must not hold a pool off
        // while its price, quote context or storage for the new height is still unknown.
        let old_threshold = self.dust_off.clone();
        for &p in &old_threshold { self.set_threshold_off(p,false); }
        let changed_with_threshold = (!old_threshold.is_empty()).then(|| {
            let mut all:Vec<_> = changed.iter().chain(&old_threshold).copied().collect();
            all.sort_unstable();
            all.dedup();
            all
        });
        let changed=changed_with_threshold.as_deref().unwrap_or(changed);
        let threshold_real=real.filter(|_|!old_threshold.is_empty()).map(|r|
            r.iter().chain(&old_threshold).copied().collect::<HashSet<_>>());
        let real=threshold_real.as_ref().or(real);
        let mut st = Step::default();
        let n0 = self.cut_off.len();
        self.cut_off.retain(|p| !changed.contains(p) && self.of.contains_key(p));
        st.early[6] += (n0 - self.cut_off.len()) as u64;
        let mut todo: Vec<u32> = vec![];
        let mut anchors0: Vec<u32> = vec![];
        for &p in changed.iter().filter(|p| self.bg || !self.noref.contains(p)) {
            // (a pool bounded while idle since the last step and not moved by this block: searched, its bounds stand)
            let fresh = !self.bg && self.fresh.contains(&p) && real.is_some_and(|r| !r.contains(&p));
            if let Some(es) = self.of.get(&p) {
                if self.bg {
                    anchors0.extend(es);
                } else if fresh {
                    anchors0.extend(es.iter().filter(|e| self.fresh_e.contains(e)));
                } else {
                    todo.extend(es);
                }
            }
            if !fresh {
                self.moved.insert(p, h.n);
            }
        }
        (self.fresh.clear(), self.fresh_e.clear());
        // predicted execution block: the next one (block h.n is sealed), at our clock's second, or the one told (`land`);
        // pools whose quotes read the clock are bounded again whenever that second or the L1 block changes
        let ctx = self.land.take().unwrap_or_else(|| Self::ctx(h));
        // a pool no block moved, bounded again: an anchor only where that changed its bound or probe (as a clock edge; its
        // bound before, recorded as it is made again)
        let moved = |p: u32| real.is_none_or(|r| r.contains(&p));
        let (mut anchors, mut clk_was): (Vec<u32>, Vec<(u32, Was)>) = (todo.iter().copied().filter(|&e| moved(self.edges[e as usize].p)).collect(), vec![]);
        anchors.extend(anchors0);
        if !self.bg && (ctx.ts, ctx.l1) != self.clock_at {
            let same_second = ctx.ts == self.clock_at.0;
            self.pre_stat[4] += (ctx.ts != self.clock_at.0) as u64;
            self.pre_stat[5] += (ctx.l1 != self.clock_at.1) as u64;
            self.clock_at = (ctx.ts, ctx.l1);
            // bounds made ahead for this second while idle are installed; the rest are made now
            let now: HashSet<u32> = todo.iter().copied().collect();
            let mut clock: Vec<u32> = self.reads.iter().filter(|x| x.1 & 12 != 0).flat_map(|(p, _)| self.of.get(p).into_iter().flatten().copied()).collect();
            (clock.sort_unstable(), clock.dedup());
            let clock: Vec<u32> = clock.into_iter().filter(|&e| !self.noref.contains(&self.edges[e as usize].p)).collect();
            for &e in &clock {
                self.moved.insert(self.edges[e as usize].p, h.n);
            }
            for e in clock {
                // (the L1 block alone moved on, and its bound read no block number: it holds, as the one made ahead does)
                if now.contains(&e) || same_second && self.fx[e as usize].read & 16 != 0 {
                    continue;
                }
                let got = self.pre.remove(&e);
                // a bound made ahead is this context's where made for it, or for its second having read no block number
                let fits = got.as_ref().is_some_and(|x| x.0 == self.clock_at || x.0.0 == self.clock_at.0 && x.1.x.read & 16 != 0);
                self.pre_stat[if fits { 6 } else if got.is_some() { 7 } else { 8 }] += 1;
                // (made on an older block: none of the words it read written since)
                match got {
                    Some((_, b)) if fits && !g.stale(&b.dep, b.at) => {
                        clk_was.push((e, self.was_of(e)));
                        // (99 in 100 are what the edge holds already: 2,600 of them took 4 ms of each new second's step)
                        if !self.holds(&b) {
                            self.apply(b);
                        }
                        st.pre += 1;
                    }
                    got => {
                        st.rf[1 + got.is_some() as usize] += 1;
                        todo.push(e);
                    }
                }
            }
            (todo.sort_unstable(), todo.dedup(), anchors.sort_unstable(), anchors.dedup());
            let at = self.clock_at;
            self.pre.retain(|_, v| v.0 > at);
        }
        // m2.conf closed: pass 1, before the refresh (`pass1`; not on a foretold state, nor before the search is warm)
        let p1_on = !self.bg && !fifo && self.warmed && self.spec.is_none() && CLOSED.load(std::sync::atomic::Ordering::Relaxed) > 0;
        let (p1_sent, p1_best) = if p1_on { self.pass1(g, rpc, h, ctx, changed, real, l1u, t0, &mut st, fire) } else { Default::default() };
        let p1_opps = st.opps.len();
        // (closed=1: pass 2 leaves the cycles wholly of class A to pass 1; a plan through a pool pass 1 sent through goes
        // only if it nets more than that, here or later while the pool waits pending: `p1_bar`, until the pool moves)
        let p1_skip = p1_on && CLOSED.load(std::sync::atomic::Ordering::Relaxed) == 1;
        if p1_on {
            for p in changed {
                self.p1_bar.remove(p);
            }
            self.p1_bar.extend(p1_sent.iter().map(|(&p, v)| (p, v.0)));
        }
        let bar1: FxMap<u32, f64> = if p1_skip { self.p1_bar.clone() } else { FxMap::default() };

        st.t_ref[0] = ms(t0);
        doing(format!("step block {} refresh {} edges", h.n, todo.len()));
        // the refresh has at most 3/5 of the budget (32 ms; 2/5 before run 233: a busy block's
        // step that left edges at 20 ms covered none of its pools, and the cuts before evaluation have since made room):
        // edges left are unknown this step (out
        // of the search, their last bound kept) and bounded at the next (`Step::deferred`), so a flood never stalls a block
        // (work in proportion to the edges, never a sort: a backlog must not eat the refresh's time)
        let (todo, rest): (Vec<u32>, Vec<u32>) = todo.into_iter().partition(|&e| moved(self.edges[e as usize].p));
        (st.rf[0], st.rf[3]) = (todo.len(), rest.len().saturating_sub(st.rf[1] + st.rf[2]));
        // (of the rest, those unknown for 8 blocks or more first, the longest first: a slow edge left over at the end of
        // every step was never bounded, and kept every pool near it short: three dead V2 pairs on revm, a seventh of the
        // stalls, run 220)
        let since = |e: &u32| self.fx[*e as usize].unk_at;
        let (mut old, mut rest): (Vec<u32>, Vec<u32>) = rest.into_iter().partition(|e| since(e) > 0 && since(e) + 8 <= h.n);
        old.sort_by_key(since);
        // (four a step: each gets its turn within seconds, and a quiet step's refresh stays short: served whole they cost
        // 2 ms a step, run 221, for pairs of a taxed token every transfer of which moves them all)
        rest.extend(old.split_off(old.len().min(4)));
        // (the cheapest first, by what each took when last bounded, a block's own first among equals: where the deadline
        // cuts, the edges left unknown are then the few slowest, not every edge behind them. Run 229: a dozen bounds of
        // 3 ms ahead left the pairs of a reflection token, moved by its every transfer, unknown beside each hub pool: two
        // thirds of the moved pools short of 3 edges)
        let class = |v: Vec<u32>| {
            let mut o: [Vec<u32>; 3] = Default::default();
            for e in v {
                o[match self.took.get(e as usize).copied().unwrap_or(0) { 0..150 => 0, 150..1000 => 1, _ => 2 }].push(e);
            }
            o
        };
        let ([a0, a1, a2], [b0, b1, b2]) = (class(todo), class(rest));
        let todo: Vec<u32> = a0.into_iter().chain(b0).chain(a1).chain(b1).chain(old).chain(a2).chain(b2).collect();
        let tb = Instant::now();
        // bounds made ahead on this block's foretold writes and borne out by its own (`foresee`, `foreseen`), in this very
        // header and context and on the port table as it still is, are taken as made; the rest are made now
        let told = std::mem::take(&mut self.told);
        let mut made = if self.spec.is_none() && (told.0, told.1, told.4) == (h, ctx, crate::ports::version()) { told.2 } else { HashMap::new() };
        crate::prof::at("cache", 0);
        let ahead: Vec<bool> = todo.iter().map(|e| made.contains_key(e)).collect();
        let pc = PAR_CACHE.load(std::sync::atomic::Ordering::Relaxed);
        if BU_GEN.load(std::sync::atomic::Ordering::Relaxed) == 2 {
            BU_GEN_N[9].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let check = |ch: &[(u32, bool)]| ch.iter().map(|&(e, a)| !a && self.bound_unchanged(g, ctx, e)).collect::<Vec<bool>>();
        let items: Vec<(u32, bool)> = todo.iter().copied().zip(ahead.iter().copied()).collect();
        let cached: Vec<bool> = if pc == 0 || self.eval < 2 || items.len() < 128 {
            check(&items)
        } else {
            // (the refresh list goes cheapest first: its costly edges, together at the end, are spread first; prof
            // 11-24 live: in 64s from the start one worker took them, 4.6 ms p50 of an 8.8 ms check at the barrier)
            let got = shares(&items, 8, self.eval, true, &check);
            PAR_CACHE_N[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if pc == 2 && got != check(&items) {
                PAR_CACHE_N[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            got
        };
        let need: Vec<u32> = todo.iter().zip(&ahead).zip(&cached).filter(|((_, a), c)| !**a && !**c).map(|((e, _), _)| *e).collect();
        st.told = ahead.iter().filter(|&&a| a).count();
        st.cached = cached.iter().filter(|&&c| c).count();
        crate::prof::at("bound", 0);
        // (m2.conf closed=1, ordered: the refresh stops once a newer block waits, so that block's pass 1 never waits behind
        // it; edges left are bounded at a later step, `Step::deferred`. Owner 2026-11-24: pass 2 runs only while no newer
        // block waits)
        let (bo, fx) = if drain_all && CLOSED.load(std::sync::atomic::Ordering::Relaxed) == 1 {
            self.bounds_by_pool(g, rpc, h, ctx, &need, self.eval, Stop { until: None, head: Some((&HEAD, self.blk)), cut: false, idle: false, local_only: false })
        } else {
            self.bounds_until(g, rpc, h, ctx, &need, self.eval, (!drain_all).then(|| t0 + std::time::Duration::from_millis((budget_ms * 3 / 5).min(if every() { u64::MAX } else { 32 }))))
        };
        crate::prof::at("apply", 0);
        let mut bo = bo.into_iter();
        let mut bs = Vec::with_capacity(todo.len());
        let mut skipped_unmoved = Vec::new();
        let mut cached_need_l = Vec::new();
        let mut cached_needcap = Vec::new();
        for ((&e, a), c) in todo.iter().zip(ahead).zip(cached) {
            if c {
                // bound_unchanged validated every dependency against this step's actual context.
                self.bcache.get_mut(&e).unwrap().ctx = ctx;
                if self.bcache[&e].need_l {
                    cached_need_l.push(self.edges[e as usize].p);
                }
                if self.bcache[&e].needcap {
                    cached_needcap.push(self.edges[e as usize].p);
                }
                if !moved(self.edges[e as usize].p) {
                    skipped_unmoved.push(e);
                }
                continue;
            }
            match if a { made.remove(&e) } else { bo.next().flatten() } {
                Some(b) => {
                    st.rf_us[!moved(b.f.p) as usize] += b.us.iter().sum::<u64>();
                    if b.miss {
                        self.unk_why.insert(self.edges[e as usize].p, b'm');
                    }
                    bs.push(b)
                }
                None => {
                    self.unk_why.insert(self.edges[e as usize].p, b'd');
                    self.unknown(e, h.n);
                    self.regx(e);
                    st.deferred.push(self.edges[e as usize].p);
                }
            }
        }
        st.t_ref[1] = ms(tb);
        (st.deferred.sort_unstable(), st.deferred.dedup());
        st.unknown = bs.iter().filter(|b| b.miss).count();
        st.tangent_bad = bs.iter().filter(|b| b.tangent_bad).map(|b| (self.edges[b.e as usize].p, self.edges[b.e as usize].i, self.edges[b.e as usize].j)).collect();
        st.stale = bs.iter().filter(|b| b.miss).map(|b| self.edges[b.e as usize].p).collect();
        st.needcap = bs.iter().filter(|b| b.needcap).map(|b| self.edges[b.e as usize].p).chain(cached_needcap).collect();
        // every native pool refreshed without its largest liquidity asks for it (curvature, E4: pruning depends on it)
        // (and every pool any bound since the last step wanted it for, `want_l`)
        let mut nl = std::mem::take(&mut *self.want_l.lock().unwrap());
        nl.extend(cached_need_l);
        nl.extend(bs.iter().map(|b| self.edges[b.e as usize].p).filter(|p| (!self.lmax.contains_key(p) || self.loose.contains(p)) && self.info.get(p).is_some_and(|f| needs_lmax(&g.pools[*p as usize], f))));
        st.needl = nl.into_iter().collect();
        st.slow = bs.iter().filter(|b| b.us[0] + b.us[1] > 20_000).map(|b| (self.edges[b.e as usize].p, self.edges[b.e as usize].i, self.edges[b.e as usize].j, b.us[0] + b.us[1], b.f.x0e)).collect();
        for b in &bs {
            for k in 0..4 {
                st.bt[k] += b.us[k];
            }
            let (f, us) = (self.info.get(&b.f.p).copied().unwrap_or_default(), b.us.iter().sum::<u64>());
            let t = st.rt.entry((g.pools[b.f.p as usize].fam, if f.native { b'n' } else if f.port { b'p' } else { b'r' })).or_default();
            *t = [t[0] + 1, t[1] + us, t[2].max(us), t[3] + b.us[0], t[4] + b.us[1], t[5] + b.us[2], t[6] + b.us[3]];
            let t = st.rp.entry(b.f.p).or_default();
            *t = [t[0] + 1, t[1] + us, t[2] + b.us[0], t[3] + b.us[3]];
        }
        st.bounded = bs.len();
        let mut primed = std::mem::take(&mut self.primed);
        for b in bs {
            if !moved(b.f.p) {
                clk_was.push((b.e, primed.remove(&b.e).unwrap_or_else(|| self.was_of(b.e))));
            }
            self.apply_cached_bound(g, b);
        }
        // Reused unmoved bounds still count toward calm. A primed bound may differ from the snapshot.
        for e in skipped_unmoved {
            clk_was.push((e, primed.remove(&e).unwrap_or_else(|| self.was_of(e))));
        }
        // a clock edge is an anchor at a new second only where it changed: its proven bound for the new second, or its probe
        // output (a fee decaying, an oracle drifting), bit for bit; one unchanged is as a pool no transaction touched (99% of
        // them: they read the clock without their output moving; run 171)
        for (e, w) in clk_was {
            let (d, now) = (self.edges[e as usize], self.was_of(e));
            if now != w {
                anchors.push(e);
            }
            st.clk[(now != w) as usize] += 1;
            // (a step on a foretold state counts nothing toward calm)
            if self.spec.is_some() {
                continue;
            }
            let c = self.calm.entry(e).or_insert(0);
            *c = if now == w { c.saturating_add(1) } else { 0 };
            let p = d.p;
            // a pool whose proven curve reads the clock is never calm: its bound holds for this second and the next only
            // (Curve 0x85bb's rate stepped after 30 quiet seconds: its stale bound sat under the output, run 182)
            if *c >= 30 && self.reads.get(&p).is_none_or(|r| r & 8 == 0) && self.of.get(&p).is_some_and(|es| es.iter().all(|x| self.calm.get(x).is_some_and(|&k| k >= 30))) {
                self.moves(p, false);
                for x in self.of.get(&p).cloned().unwrap_or_default() {
                    self.calm.remove(&x);
                }
            }
        }
        (anchors.sort_unstable(), anchors.dedup());
        st.fetch.add(fx);
        st.refreshed = todo.len();
        st.t_ref[2] = ms(t0).saturating_sub(st.t_ref[0] + st.t_ref[1]);
        st.t[0] = ms(t0);
        st.t[1] = st.t[0];
        if !self.warmed {
            st.threshold_changes.extend(old_threshold.into_iter().map(|p| (p,false)));
            st.incomplete |= fifo;
            st.t[4] = ms(t0);
            return st;
        }
        // Recheck both outputs after refresh and before joins. An unrefreshed, missing or
        // capped-out direction, an uncertain ETH conversion and exact equality all stay searchable.
        if !self.bg && self.dust > 0.0 {
            for &p in changed {
                if self.threshold_below(g,ctx,p) { self.set_threshold_off(p,true); }
            }
        }
        let t1 = Instant::now();
        crate::prof::at("price", 0);
        // the price table: the last step's, made after it (one value per token for this whole step, owner 2026-11-07)
        // (and whenever edges were added since: every edge has its excess before the search reads it)
        if self.price.is_empty() || self.gx.len() < self.edges.len() || fifo && self.inclusive_routes && self.price_due {
            self.reprice(g, false);
            self.price_due = false;
        }
        // (a pass over every priced token, 2.4 ms: one step in 32, for the count alone)
        if h.n % 32 == 0 {
            st.under = self.underpriced();
        }
        let mut pool_bar = std::mem::take(&mut self.pool_bar);
        if pool_bar.len() < g.pools.len() {
            pool_bar.resize(g.pools.len(), f64::INFINITY);
        }
        let (gas, sought, floor_c, cost, held, seen_c) = self.costs(h, l1u);
        st.t_price = ms(t1);
        st.ctx = ctx;
        let until = (!drain_all).then(|| t0 + std::time::Duration::from_millis(budget_ms));
        // per changed pool (an anchor's): the best guaranteed net of an executable plan through it, as held (`held`: net,
        // start, edges), and the longest length all of whose cycles through it were found and evaluated or ruled out (1: none
        // yet)
        anchors.retain(|&e| !self.dust_off.contains(&self.edges[e as usize].p));
        let mut ap: HashSet<u32> = anchors.iter().map(|&e| self.edges[e as usize].p).collect();
        if self.inclusive_routes {
            ap.extend(changed.iter().copied().filter(|p| !self.dust_off.contains(p) && real.is_none_or(|r| r.contains(p))));
        }
        // (m2.conf prof, a recorded step: what of its work lies in the main tier, `pclass`)
        let tier = crate::prof::recording();
        let ins = |p: u32| self.pclass(p) > 0;
        let inc = |c: &[u32]| self.cclass(c) & 1 != 0;
        if tier {
            crate::prof::count("anchor", 0, ap.iter().filter(|&&p| ins(p)).count(), ap.len());
        }
        let best: std::sync::Mutex<HashMap<u32, (f64, u32, Vec<u32>, U256)>> = Default::default();
        // (pass 1's plan sent through a changed pool is its incumbent: a later cycle must net more)
        best.lock().unwrap().extend(p1_sent.iter().filter(|x| ap.contains(x.0)).map(|(&p, v)| (p, v.clone())));
        let over1 = |o: &Opp| {
            let b = o.pools().filter_map(|p| bar1.get(&p)).fold(f64::NEG_INFINITY, |a, &x| a.max(x));
            b == f64::NEG_INFINITY || proven_net(o, &held).is_some_and(|v| v > b.max(self.thresh))
        };
        let mut lvl: HashMap<u32, usize> = ap.iter().map(|&p| (p, 1)).collect();
        // a pool whose every edge is live and carries nothing (cap 0), or has no rate bound while those are left out
        // (m2.conf unbounded=0, cap_only=0), is on no cycle the search may return: complete at every length
        for (p, l) in lvl.iter_mut() {
            let es = self.of.get(p).map_or(&[][..], |v| &v[..]);
            if !es.is_empty() && es.iter().all(|&e| {
                let ed = &self.edges[e as usize];
                ed.live && !ed.unk && (ed.k <= 0.0 && (!self.inclusive_routes || ed.pv) || ed.r.is_infinite() && self.skip_open || ed.r == 0.0 && !self.unrated)
            }) {
                *l = self.hops;
                st.vacuous += 1;
            }
        }
        let (mut cov, mut stuck) = (lvl.clone(), HashMap::<u32, usize>::new());
        self.heavy.lock().unwrap().clear();
        (*self.kc.lock().unwrap(), *self.dc.lock().unwrap()) = (None, HashMap::new());
        // last round's best cycle through each changed pool, evaluated first with an eighth of the budget from here (its
        // proven net bars later candidates; counted from the step's start, a long refresh left them no time); one not
        // reached is left for the search to find
        let mut tried_seeds: FxMap<u32, FxSet<Vec<u32>>> = FxMap::default();
        let mut once: HashSet<(u32, Vec<u32>)> = HashSet::new();
        let whole_a = |c: &[u32]| p1_skip && c.iter().all(|e| self.p1.hop.contains_key(e));
        let seeds: Vec<(u8, f64, u32, Vec<u32>, f64)> = ap.iter().filter_map(|p| self.prev.get(p)).filter(|(_, es)| !whole_a(es)).filter(|(s, es)| es.len() <= self.hops && es.iter().all(|&e| self.edges.get(e as usize).is_some_and(|x| self.searched(x))) && once.insert((*s, es.clone()))).map(|(s, es)| {
            if self.needs_fallback(es) {
                return (0, f64::INFINITY, *s, es.clone(), f64::INFINITY);
            }
            let b = es.iter().fold(ID, |b, &e| then(b, eb(&self.edges[e as usize])));
            (0, gain(b), *s, es.clone(), b.k)
        }).collect();
        let mut outs = vec![];
        // Per-worker `Mirror` caches reused across all evaluation waves of this single `(h, ctx)` step.
        let (scope_hops, fee_floor) = (self.hops, self.min_fee);
        let exact_net = |o: &Opp| fifo_net_tenths(o, h.fee, l1u, fee_floor, scope_hops);
        let mut ecache: Vec<EvalCache> = (0..self.eval.max(1)).map(|_| EvalCache::default()).collect();
        // every rated candidate evaluated (seeds too) with the most it can net: checked at each length against the pools' best
        // as it then is (an incumbent displaced later must then be under the new best)
        let mut res: Vec<(u32, Vec<u32>, f64)> = vec![];
        // m2.conf early=2 (`EARLY`), and the plans of `st.opps` handed to M3 in this step, at any length
        // (pass 1's plans, sent already, are the first of `st.opps`)
        let (mode, mut sent) = (if self.bg || fifo || !self.solved { 0 } else { EARLY.load(std::sync::atomic::Ordering::Relaxed) }, (0..p1_opps).collect::<HashSet<usize>>());
        // (early=3: the pending pools taken in this step, the pools its cut left)
        let (mut pend_at, mut pend_was, mut left_out) = (0usize, 0usize, Vec::<u32>::new());
        if !seeds.is_empty() {
            let su = until.map(|u| u.min(Instant::now() + std::time::Duration::from_millis(budget_ms / 8)));
            crate::prof::at("seed", 0);
            let (o, mut v, pend) = self.evaluate(g, rpc, h, ctx, t0, su, &seeds, &ap, &best, &floor_c, &gas, &cost, &held, &exact_net, &mut ecache);
            crate::prof::at("cert", 0);
            st.evt[2] += self.certify_deferred(g, rpc, h, ctx, su, &seeds, &pend, &mut v, &ap, &best);
            outs.push(o);
            for (c, v) in seeds.iter().zip(v) {
                if let Some(v) = v {
                    tried_seeds.entry(c.2).or_default().insert(c.3.clone());
                    res.push((c.2, c.3.clone(), v));
                }
            }
        }
        // proven edges on the hot path whose state is unknown (missed, deferred): cycles
        // through them no search saw. Up to 3 edges a changed pool is incomplete where one is its own, or closes a cycle
        // with one of its edges a -> b (u = b -> a; b -> c with a searched c -> a; c -> a with a searched b -> c), or, where
        // checking that would take over a million tests (a flood), where one touches its tokens (every such cycle's does);
        // past 3 wherever one is
        // (one searched were it known; one unknown for over 240 blocks leaves the hot path with its pool at the next status)
        crate::prof::at("unknown", 0);
        let ue = self.unknown_route_edges();
        let uk: Vec<Edge> = ue.iter().map(|&e| self.edges[e as usize]).collect();
        let (mut by, own): (HashMap<u32, Vec<Edge>>, HashSet<u32>) = (HashMap::new(), uk.iter().map(|u| u.p).collect());
        for u in &uk {
            by.entry(u.a).or_default().push(*u);
            by.entry(u.b).or_default().push(*u);
        }
        // (a closing edge searched, or unknown itself: a cycle of two unknown edges is unseen too)
        let joined = |x: u32, y: u32| self.pair.get(&(x, y)).is_some_and(|v| v.iter().any(|&e| ue.contains(&e) || self.searched(&self.edges[e as usize])));
        let at = |t: u32| by.get(&t).map_or(&[][..], |v| &v[..]);
        let ae: Vec<Edge> = ap.iter().flat_map(|p| self.of.get(p).into_iter().flatten()).map(|&e| self.edges[e as usize]).collect();
        let coarse = ae.iter().map(|d| at(d.a).len() + at(d.b).len()).sum::<usize>() > 1 << 20;
        // (the pool of the unknown edge found, for the stall count)
        let near = |d: &Edge| {
            if own.contains(&d.p) {
                Some(d.p)
            } else if coarse {
                at(d.a).iter().chain(at(d.b)).next().map(|u| u.p)
            } else {
                at(d.b).iter().chain(at(d.a)).find(|u| u.a == d.b && (u.b == d.a || joined(u.b, d.a)) || u.b == d.a && joined(d.b, u.a)).map(|u| u.p)
            }
        };
        let whose: HashMap<u32, u32> = ae.iter().filter_map(|d| near(d).map(|u| (d.p, u))).collect();
        let unknown: HashSet<u32> = whose.keys().copied().collect();
        // (every pool whose unknown edge keeps one short, for the count of pools reached a step late, `late`; none in a
        // flood)
        let mut holders: HashMap<u32, Vec<u32>> = HashMap::new();
        for d in ae.iter().filter(|d| !coarse && unknown.contains(&d.p)) {
            let v = holders.entry(d.p).or_default();
            v.extend(own.contains(&d.p).then_some(d.p));
            v.extend(at(d.b).iter().chain(at(d.a)).filter(|u| u.a == d.b && (u.b == d.a || joined(u.b, d.a)) || u.b == d.a && joined(d.b, u.a)).map(|u| u.p));
        }
        // the learned floor's part (`seen_share`): the changed pools a candidate it left out runs through (covered, not
        // proven), and the ones it sent to evaluation all the same with the gas it took for them (the audit)
        let (mut softp, mut saudit): (HashSet<u32>, HashMap<(Address, Vec<(u32, u8, u8)>), u64>) = Default::default();
        // the candidates through a frozen pool set aside so far (`frozen`)
        let (mut ice, mut iced): (Vec<(u8, f64, u32, Vec<u32>, f64)>, Vec<Option<usize>>) = (vec![], vec![]);
        // why the lengths ended, for pools not reached at one (`why_cov`): 3 none proven to reach it, 4 the budget
        let mut ended = 3;
        'len: for len in 2..=self.hops {
            // past 3 edges best-effort: never while a newer block waits
            if expired(until) || pressed() || (len > 3 && self.newer()) {
                ended = 4;
                break;
            }
            doing(format!("step block {} search {len} edges", h.n));
            // anchors of the pools still being completed, and of those past 3 edges (a deeper cycle can still beat theirs);
            // under the all-solved rule a length follows one whose every candidate was seen, proven or not (run 224: a
            // seventh of the pool-steps short of 3 edges had their 2-edge cycles all evaluated and were not searched on)
            let previous = if self.solved || self.continue_covered { &cov } else { &lvl };
            let es: Vec<u32> = anchors.iter().copied().filter(|e| self.inclusive_routes
                || previous.get(&self.edges[*e as usize].p).is_some_and(|&l| l + 1 == len || l >= 3)).collect();
            if es.is_empty() {
                break;
            }
            let ts = Instant::now();
            if !es.iter().any(|&e| (self.gx[e as usize] > f64::NEG_INFINITY
                || self.lacks_bound(e) && self.searched(&self.edges[e as usize])) && (self.unrated || self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite())) {
                break;
            }
            let quota = if fifo { u64::MAX / 2 } else { self.quota };
            let proven_len = len == 3.min(self.hops);
            // reached at this length: searched from its own edges (a pool not proven at a shorter length is not), not cut,
            // no unknown edge near, every candidate evaluated or ruled out
            let mut sp: HashSet<u32> = es.iter().map(|&e| self.edges[e as usize].p).collect();
            // early=3: the proven length in batches of pools (`batches`), each joined from every edge of its pools and kept
            // where the full join keeps it (`on`, `level_on`); a later batch leaves out the cycles an earlier one found
            // (`skip`: through an edge whose scan ran to its end). Then pending pools in spare time (`cut_off`)
            let mut batches: VecDeque<(Vec<u32>, bool)> = if proven_len && mode == 3 { self.batches(&es).into_iter().map(|b| (b, false)).collect() } else { VecDeque::new() };
            let whole = batches.is_empty();
            let mut on = vec![false; if whole { 0 } else { self.edges.len() }];
            es.iter().filter(|_| !whole).for_each(|&e| on[e as usize] = true);
            let (mut skip, mut miss, mut once) = (on.iter().map(|_| false).collect::<Vec<bool>>(), HashSet::<u32>::new(), whole);
            loop {
            let batch = if whole { if !std::mem::take(&mut once) { break } None } else {
                // (the step's own batches done and not cut: pending pools, four at a time)
                if batches.is_empty() {
                    let take: Vec<u32> = self.cut_off[pend_at..(pend_at + 4).min(self.cut_off.len())].to_vec();
                    (pend_was, pend_at) = (pend_at, pend_at + take.len());
                    for &p in &take {
                        (ap.insert(p), lvl.insert(p, 2), cov.insert(p, 2), sp.insert(p));
                    }
                    if !take.is_empty() {
                        batches.push_back((take, true));
                    }
                }
                let Some(b) = batches.pop_front() else { break };
                Some(b)
            };
            // a newer block waits: the 3-hop work stops (a pending batch is put back)
            if let Some((ps, pend)) = &batch && HEAD.load(std::sync::atomic::Ordering::Relaxed) > self.blk {
                if *pend {
                    pend_at = pend_was;
                } else {
                    crate::prof::at("cutoff", len);
                    left_out = ps.iter().copied().chain(batches.iter().flat_map(|b| b.0.iter().copied())).collect();
                    // (the best plan found so far of each pool not done goes, a 3-hop one not sent yet: exact, not proven best)
                    let b = best.lock().unwrap().clone();
                    self.collect(g, rpc, h, ctx, std::mem::take(&mut outs), &self.sendable(&lvl, &cov), &b, &mut st);
                    let now = t0.elapsed().as_micros() as u64;
                    let key = |x: &(f64, u32, Vec<u32>, U256)| (self.tok[x.1 as usize], x.2.iter().map(|&e| (self.edges[e as usize].p, self.edges[e as usize].i, self.edges[e as usize].j)).collect::<Vec<_>>(), x.3);
                    let keys: Vec<_> = left_out.iter().filter_map(|p| b.get(p)).filter(|x| x.2.len() == 3).map(key).collect();
                    let new: Vec<usize> = (0..st.opps.len()).filter(|&i| !sent.contains(&i) && keys.contains(&(st.opps[i].start, st.opps[i].path.clone(), st.opps[i].x)) && over1(&st.opps[i])).collect();
                    for &i in &new {
                        (st.opps[i].send, st.opps[i].fired) = (true, now);
                        sent.insert(i);
                    }
                    (st.early[3], st.early[4]) = (st.early[3] + left_out.len() as u64, st.early[4] + new.len() as u64);
                    if !new.is_empty() {
                        fire(&new.iter().map(|&i| st.opps[i].clone()).collect::<Vec<_>>());
                    }
                    ended = 4;
                }
                break 'len;
            }
            let ts = Instant::now();
            crate::prof::at("join", len);
            let h0 = self.heavy.lock().unwrap().len();
            let (cs, steps, open, ucut) = match &batch {
                None => self.level(&es, len, &sought, quota, until),
                // (a pending pool's cycles as though it alone moved: from its own edges)
                Some((ps, pend)) => self.level_on(&ps.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect::<Vec<_>>(), len, &sought, quota, until, (!*pend).then_some(&on[..])),
            };
            st.t_len[(len - 2).min(3)] += ms(ts);
            if tier {
                let hv = self.heavy.lock().unwrap();
                let hs = hv.get(h0..).unwrap_or(&[]);
                let (a, b) = (hs.iter().filter(|x| ins(self.edges[x.0 as usize].p)).map(|x| x.1).sum::<u64>(), hs.iter().map(|x| x.1).sum::<u64>());
                crate::prof::count("jstep", len, a as usize, b as usize);
                // (one cycle in 4, counted 4 times: the coordinator's own cost stays small)
                let b: Vec<u8> = cs.iter().step_by(4).map(|c| self.cclass(c)).collect();
                for (what, bit) in [("cyc", 1), ("cycN", 2), ("cycM", 4), ("cycP", 8)] {
                    crate::prof::count(what, len, 4 * b.iter().filter(|&&x| x & bit != 0).count(), 4 * b.len());
                }
            }
            (st.visited, st.truncated, st.ucut) = (st.visited + steps, st.truncated + !open.is_empty() as usize, st.ucut || ucut);
            // the budget ran out during this length's search: its cycles are not taken further (no pool completes it)
            if expired(until) {
                (st.t[2], ended) = (st.t[2] + ms(ts), 4);
                break 'len;
            }
            // a cycle is sought only if it can net more than the threshold and than the best found through one of its
            // changed pools: its bound must pass its own least cost plus that
            let bar: HashMap<u32, f64> = best.lock().unwrap().iter().map(|(&p, b)| (p, b.0)).collect();
            for &p in &ap {
                if let Some(slot) = pool_bar.get_mut(p as usize) {
                    *slot = bar.get(&p).copied().unwrap_or(f64::NEG_INFINITY);
                }
            }
            let pb = &pool_bar;
            let need = |es: &[u32]| floor_c(es) + self.thresh.max(es.iter().fold(f64::INFINITY, |m, &e| m.min(pb[self.edges[e as usize].p as usize])));
            // past 3 edges (best-effort), only within the budget: a length cut here completes no pool
            let tc = Instant::now();
            crate::prof::at("starts", len);
            // (on the search's threads where the join kept thousands, in the cycles' order)
            let dup = |c: &Vec<u32>| !whole && c.iter().any(|&e| skip[e as usize]);
            let pick = |part: &[Vec<u32>]| -> Vec<(f64, u32, Vec<u32>, f64)> {
                let v: Vec<_> = part.iter().take_while(|_| len <= 3 || !expired(until)).filter(|c| !dup(c) && !whole_a(c)).flat_map(|c| self.starts(c, &need)).collect();
                (crate::prof::add(0, part.len() as u64), crate::prof::add(1, v.len() as u64));
                v
            };
            let mut cands: Vec<(f64, u32, Vec<u32>, f64)> = if len > 3 || self.eval < 2 || cs.len() < 2048 {
                pick(&cs)
            } else {
                jobs(cs.chunks(cs.len().div_ceil(self.eval)), false, pick).into_iter().flatten().collect()
            };
            // An earlier length cannot contain a route of this length. Only
            // the seeded evaluations can duplicate candidates from this join.
            if !tried_seeds.is_empty() {
                cands.retain(|(_, start, path, _)| !tried_seeds.get(start).is_some_and(|paths| paths.contains(path.as_slice())));
            }
            if tier {
                crate::prof::count("cand", len, cands.iter().filter(|c| inc(&c.2)).count(), cands.len());
            }
            st.t_cand += ms(tc);
            if len > 3 && expired(until) {
                for &p in &ap {
                    if let Some(slot) = pool_bar.get_mut(p as usize) { *slot = f64::INFINITY; }
                }
                st.t[2] += ms(ts);
                break 'len;
            }
            st.cands += cands.len();
            st.c3[0] += if len <= 3 { cands.len() } else { 0 };
            // Model samples may rank a route. An unresolved upper bound cannot eliminate it.
            let (fallback, mut cands): (Vec<_>, Vec<_>) = if self.inclusive_routes {
                cands.into_iter().partition(|c| self.needs_fallback(&c.2))
            } else { (vec![], cands) };
            let mut audit: HashSet<Vec<u32>> = HashSet::new();
            if len <= 3 {
                let mut keep = Vec::with_capacity(cands.len());
                // (the learned floor under the all-solved rule and with the cuts on only: a pool it leaves unproven is
                // searched no further by the proven rule)
                let sn = (self.seen_share > 0.0 && self.solved && self.prune).then(|| self.seen.lock().unwrap());
                // Cheap cuts (`cf_bound` and `gx` sum) run BEFORE `piece_gain_bar`: candidates already ruled out by
                // cheap cuts skip golden-section piece evaluation completely when `self.prune` is enabled.
                crate::prof::at("cheap", len);
                let cheap: Vec<(bool, bool, bool, bool, f64)> = cands
                    .iter()
                    .map(|c| {
                        let nd = need(&c.2);
                        let bar = nd * self.per(c.1);
                        let dist = distinct(&self.edges, &c.2);
                        let covered = dist && c.2.iter().any(|&e| self.fx[e as usize].cf.is_some());
                        let under = gain(self.cf_bound(&c.2)) <= bar;
                        let cut = covered && under;
                        let low = c.2.iter().map(|&e| self.gx[e as usize]).sum::<f64>() <= nd;
                        (covered, under, cut, low, bar)
                    })
                    .collect();
                let need_pg: Vec<usize> = cheap
                    .iter()
                    .enumerate()
                    .filter(|&(_, &(_, _, cut, low, _))| !((cut || low) && self.prune))
                    .map(|(i, _)| i)
                    .collect();
                let pgf = |&idx: &usize| -> f64 {
                    let c = &cands[idx];
                    let bar = cheap[idx].4;
                    if distinct(&self.edges, &c.2) {
                        self.piece_gain_bar(&c.2, (bar * 1e-3).max(0.0), bar)
                    } else {
                        f64::INFINITY
                    }
                };
                let tpg = Instant::now();
                crate::prof::at("piece", len);
                if tier {
                    crate::prof::count("piece", len, need_pg.iter().filter(|&&i| inc(&cands[i].2)).count(), need_pg.len());
                }
                let pg_vals: Vec<f64> = if need_pg.len() < 64 {
                    need_pg.iter().map(pgf).collect()
                } else {
                    jobs(need_pg.chunks(need_pg.len().div_ceil(self.eval.max(1))), false, |ch| { crate::prof::add(0, ch.len() as u64); ch.iter().map(pgf).collect::<Vec<f64>>() }).into_iter().flatten().collect()
                };
                let mut pgs = vec![f64::INFINITY; cands.len()];
                for (&idx, val) in need_pg.iter().zip(pg_vals) {
                    pgs[idx] = val;
                }
                CAND_T[0].fetch_add(need_pg.len() as u64, std::sync::atomic::Ordering::Relaxed);
                CAND_T[1].fetch_add(tpg.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
                let tcut = Instant::now();
                crate::prof::at("cut", len);
                for ((mut c, pg), (covered, under, cut, low, bar)) in cands.into_iter().zip(pgs).zip(cheap) {
                    (st.cf[0], st.cf[1]) = (st.cf[0] + covered as usize, st.cf[1] + cut as usize);
                    if c.2.iter().all(|&e| self.fx[e as usize].cf.is_some() || self.edges[e as usize].q > 0.0) {
                        (st.curved[0], st.curved[1]) = (st.curved[0] + 1, st.curved[1] + under as usize);
                    }
                    if !cut {
                        st.uncut += 1;
                        for &e in c.2.iter().filter(|&&e| self.edges[e as usize].q == 0.0 && self.fx[e as usize].cf.is_none()) {
                            let (p, f) = (self.edges[e as usize].p, self.info.get(&self.edges[e as usize].p).copied().unwrap_or_default());
                            *st.gaps.entry((self.fam.get(&p).copied().unwrap_or(Fam::V2), if f.native { b'n' } else if f.port { b'p' } else { b'r' })).or_default() += 1;
                            *st.gapp.entry(p).or_default() += 1;
                        }
                    }
                    st.xcut += (low && !cut) as usize;
                    // and at most its pieces' composed bound: kept as the candidate's bound where it is the lower, so the
                    // exact gain of one evaluated is held against it; of those it leaves out one in 64 is evaluated all the
                    // same with that bound (the audit of this cut: a gain over it is a row of bound.tsv)
                    let thin = pg <= bar && !(cut || low);
                    st.pcut += thin as usize;
                    let check = thin && self.audits[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 64 == 63;
                    if check {
                        audit.insert(c.2.clone());
                    }
                    if check || !thin {
                        c.0 = c.0.min(pg);
                    }
                    // nor can it be, to the learned floor, where three plans of it were priced (one may be a costly one,
                    // with a sweep or many ticks crossed) and its bound cannot pay `seen_share` of the least gas seen for
                    // it; one in 64 of those evaluated all the same (the audit)
                    let seen = sn.as_ref().filter(|_| !(cut || low || thin)).and_then(|m| m.get(&(c.1, c.2.clone())).filter(|x| x.1 >= 3).map(|x| x.0));
                    let soft = seen.is_some_and(|g| c.0 <= (need(&c.2) - floor_c(&c.2) + seen_c(&c.2, g)) * self.per(c.1));
                    let check2 = soft && self.audits[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 64 == 63;
                    if soft {
                        self.seen_n[check2 as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if check2 {
                            saudit.insert((self.tok[c.1 as usize], c.2.iter().map(|&e| (self.edges[e as usize].p, self.edges[e as usize].i, self.edges[e as usize].j)).collect()), seen.unwrap_or(0));
                        } else {
                            softp.extend(c.2.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)));
                        }
                    }
                    if !((cut || low || thin && !check) && self.prune || soft && !check2) {
                        keep.push(c);
                    }
                }
                CAND_T[2].fetch_add(tcut.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
                cands = keep;
            }
            cands.extend(fallback);
            st.unsure += cands.iter().filter(|c| c.2.iter().any(|&e| !self.edges[e as usize].sure)).count();
            st.t[2] += ms(ts);
            // each candidate keeps its composed bound: the sampled envelopes (E7, E11) are refuted (a
            // jump the stored knots miss puts the envelope under an exact constant-product output), so none cuts anything
            crate::prof::at("order", len);
            let unrated = |p: &[u32]| p.iter().any(|&e| !(self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite()));
            let cands: Vec<(u8, f64, u32, Vec<u32>, f64)> = cands.into_iter().filter(|(u, s, p, _)| *u > need(p) * self.per(*s) || audit.contains(p) || self.needs_fallback(p)).map(|(u, s, p, k)| (p.iter().map(|&e| self.kind(g, e)).max().unwrap_or(0), u, s, p, k)).collect();
            for &p in &ap {
                if let Some(slot) = pool_bar.get_mut(p as usize) { *slot = f64::INFINITY; }
            }
            // those through a frozen pool wait apart (`frozen`; an unrated one, best-effort, is dropped): each in `res`
            // with the most it can net (`iced`: where, until it is evaluated), through the lengths to come too
            let (cold, mut cands): (Vec<_>, Vec<_>) = cands.into_iter().partition(|c| !fifo && !self.inclusive_routes && c.3.iter().any(|&e| self.frozen.contains(&self.edges[e as usize].p)));
            for c in cold.into_iter().filter(|c| !unrated(&c.3)) {
                iced.push(Some(res.len()));
                res.push((c.2, c.3.clone(), self.most(c.2, &c.3, c.1, &floor_c)));
                ice.push(c);
            }
            // (a candidate through an edge without a curve goes after the others: no bound can rank or rule it out, and on
            // 2026-11-18 such candidates were 68% of all, 88% of the evaluation time and none of the 32 wins; first in
            // the order they held the candidates that pay back by seconds in a burst)
            let lined = |p: &[u32]| p.iter().any(|&e| self.edges[e as usize].q == 0.0 && self.fx[e as usize].cf.is_none());
            cands.sort_by_cached_key(|c| (unrated(&c.3), lined(&c.3), c.0, std::cmp::Reverse(ordered(c.1))));
            if tier {
                crate::prof::count("kept", len, cands.iter().filter(|c| inc(&c.3)).count(), cands.len());
            }
            st.tight += cands.len();
            st.c3[1] += if len <= 3 { cands.len() } else { 0 };
            cands.iter().for_each(|c| st.cat[c.0 as usize] += 1);
            let tv = Instant::now();
            doing(format!("step block {} evaluate {} candidates of {len} edges", h.n, cands.len()));
            // at the proven length the candidates go pool by pool in up to three waves: after each, the pools no candidate
            // left touches are settled and their plans sent, so a pool done in the first milliseconds does not wait for the
            // others' evaluations (run 219: half the sends left 29 ms or more after the head, a tenth at the budget's end).
            // The pools with a plan in hand first, the most it nets first, then those the fewest candidates complete (the
            // order alone: run 257 ranked a pool by its largest bound, a loose one of a route that never gains as a rule,
            // and the budget ended on 15 of the 56 pool-steps that had a plan)
            let waves: Vec<usize> = if proven_len && whole && cands.len() > 16 {
                let b = best.lock().unwrap();
                let pools = |c: &(u8, f64, u32, Vec<u32>, f64)| c.3.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)).collect::<Vec<u32>>();
                let mut cnt: HashMap<u32, usize> = HashMap::new();
                cands.iter().for_each(|c| pools(c).into_iter().for_each(|p| *cnt.entry(p).or_default() += 1));
                let net = |p: &u32| b.get(p).map_or(f64::NEG_INFINITY, |x| x.0);
                let mut order: Vec<u32> = cnt.keys().copied().collect();
                order.sort_by(|x, y| net(y).total_cmp(&net(x)).then(cnt[x].cmp(&cnt[y])).then(x.cmp(y)));
                let inc = order.iter().take_while(|p| b.contains_key(p)).count();
                let rank: HashMap<u32, usize> = order.iter().enumerate().map(|(i, &p)| (p, i)).collect();
                let group = |c: &(u8, f64, u32, Vec<u32>, f64)| pools(c).iter().map(|p| rank[p]).min().unwrap_or(usize::MAX);
                // a wave ends where a pool's group ends: the pools with a plan (without any, those holding the first eighth
                // of the candidates), then those up to three eighths, then the rest; inside a wave the model-priced
                // candidates first, as before, and of those each pool's together
                let mut count: std::collections::BTreeMap<usize, usize> = Default::default();
                cands.iter().for_each(|c| *count.entry(group(c)).or_default() += 1);
                let (n, mut seen, mut wave, mut ends) = (cands.len(), 0, HashMap::<usize, u8>::new(), [0usize; 3]);
                for (&gr, &c) in &count {
                    let w = if gr < inc || inc == 0 && seen < (n / 8).max(8) { 0 } else if seen < (n * 3 / 8).max(8) { 1 } else { 2 };
                    wave.insert(gr, w as u8);
                    seen += c;
                    ends[w] = seen;
                }
                cands.sort_by_cached_key(|c| (wave[&group(c)], unrated(&c.3), lined(&c.3), c.0, group(c), std::cmp::Reverse(ordered(c.1))));
                ends.into_iter().filter(|&e| e > 0).collect::<std::collections::BTreeSet<usize>>().into_iter().chain([n]).collect::<std::collections::BTreeSet<usize>>().into_iter().collect()
            } else {
                vec![cands.len()]
            };
            let mut from = 0;
            let opn: HashSet<u32> = open.iter().map(|&e| self.edges[e as usize].p).collect();
            let unk: &HashSet<u32> = if len > 3 && !uk.is_empty() { &ap } else { &unknown };
            // (a batch settles its own pools only: every cycle through one was found by it or an earlier batch)
            let mine: Option<HashSet<u32>> = batch.as_ref().map(|b| b.0.iter().copied().filter(|p| !opn.contains(p)).collect());
            let settles = |p: &u32| mine.as_ref().is_none_or(|m| m.contains(p));
            for &to in &waves {
                let wave = &cands[from..to];
                // the candidates priced by models first, with their certificates, then the rest (revm quotes take a
                // millisecond each: a batch of them must not use up the time the first ones' certificates need). A
                // certificate made against the bar of the first part stands when the second raises it
                let cheap = wave.iter().position(|c| c.0 > 0 || unrated(&c.3)).unwrap_or(wave.len());
                let mut vals = Vec::with_capacity(wave.len());
                for part in [&wave[..cheap], &wave[cheap..]] {
                    if part.is_empty() {
                        continue;
                    }
                    crate::prof::at("eval", len);
                    let (out, mut v, pend) = self.evaluate(g, rpc, h, ctx, t0, until, part, &ap, &best, &floor_c, &gas, &cost, &held, &exact_net, &mut ecache);
                    crate::prof::at("cert", len);
                    st.evt[2] += self.certify_deferred(g, rpc, h, ctx, until, part, &pend, &mut v, &ap, &best);
                    for (_, o, _) in &out.0 {
                        let Some(seen) = saudit.remove(&(o.start, o.path.clone())) else { continue };
                        let priced = o.why == 0 && o.gas > 0 && o.gas != u64::MAX;
                        self.seen_n[2].fetch_add((priced && (o.gas as f64) < self.seen_share * seen as f64) as u64, std::sync::atomic::Ordering::Relaxed);
                        self.seen_n[3].fetch_add((priced && o.per > 0.0 && o.worst / o.per - o.cost > self.thresh) as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                    outs.push(out);
                    vals.extend(v);
                }
                crate::prof::at("settle", len);
                st.c3[2] += if len <= 3 { vals.iter().filter(|v| v.is_some()).count() } else { 0 };
                // An unfinished candidate may net anything. Legacy runs treated unrated cycles as best-effort.
                for (c, v) in wave.iter().zip(vals) {
                    if unrated(&c.3) {
                        st.uleft += v.is_none() as usize;
                        if !fifo && !self.inclusive_routes {
                            continue;
                        }
                    }
                    if v.is_none() {
                        miss.extend(c.3.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)));
                    }
                    res.push((c.2, c.3.clone(), v.unwrap_or(f64::INFINITY)));
                }
                // the pools a candidate still to come touches wait for it
                let (last, left): (bool, HashSet<u32>) = (to == cands.len(), cands[to..].iter().flat_map(|c| c.3.iter().map(|&e| self.edges[e as usize].p)).filter(|p| ap.contains(p)).collect());
                // the frozen cycles through the pools no candidate waits on, where one may beat the pool's plan: evaluated
                // now (one the budget leaves is a candidate not reached)
                let hot: Vec<usize> = {
                    let b = best.lock().unwrap();
                    (0..ice.len()).filter(|&i| iced[i].is_some_and(|r| ice[i].3.iter().map(|&e| self.edges[e as usize].p).any(|p| ap.contains(&p) && !left.contains(&p) && b.get(&p).is_some_and(|x| x.0 < res[r].2)))).collect()
                };
                if !hot.is_empty() {
                    let part: Vec<_> = hot.iter().map(|&i| ice[i].clone()).collect();
                    crate::prof::at("eval", len);
                    let (out, mut v, pend) = self.evaluate(g, rpc, h, ctx, t0, until, &part, &ap, &best, &floor_c, &gas, &cost, &held, &exact_net, &mut ecache);
                    crate::prof::at("cert", len);
                    st.evt[2] += self.certify_deferred(g, rpc, h, ctx, until, &part, &pend, &mut v, &ap, &best);
                    crate::prof::at("settle", len);
                    outs.push(out);
                    for (&i, v) in hot.iter().zip(v) {
                        match (v, iced[i]) {
                            (Some(v), Some(r)) => (res[r].2, iced[i], st.iced[1]) = (v, None, st.iced[1] + 1),
                            _ => miss.extend(ice[i].3.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p))),
                        }
                    }
                }
                // a pool completes this length when its search was not cut, no edge near it is unknown, and every cycle
                // through it up to this length but its incumbent can net no more than its best, or the threshold without
                // one (M2-PROOF.md 6)
                let mut bad: HashSet<u32> = opn.iter().chain(unk.iter()).chain(softp.iter()).copied().collect();
                {
                    let b = best.lock().unwrap();
                    for (_, path, v) in res.iter().filter(|x| x.1.len() <= len) {
                        for p in path.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)) {
                            let inc = b.get(&p);
                            if (fifo || self.inclusive_routes || !inc.is_some_and(|x| same(&x.2, path))) && *v > inc.map_or(self.thresh, |x| x.0 * (1.0 + self.near)) {
                                bad.insert(p);
                            }
                        }
                    }
                }
                for (p, l) in cov.iter_mut().filter(|x| *x.1 + 1 == len && !left.contains(x.0) && settles(x.0)) {
                    match (sp.contains(p), opn.contains(p), unk.contains(p), miss.contains(p)) {
                        (true, false, false, false) => *l = len,
                        why if len <= 3 && last => _ = stuck.insert(*p, if !why.0 { 3 } else if why.1 { 0 } else if why.2 { 1 } else { 2 }),
                        _ => {}
                    }
                }
                for (p, l) in lvl.iter_mut().filter(|x| *x.1 + 1 == len && !left.contains(x.0) && settles(x.0)) {
                    if !bad.contains(p) && (!self.inclusive_routes || sp.contains(p)) {
                        *l = len;
                    }
                }
                // the proven lengths done (3 edges) for these pools: their plans go out now, and those of an earlier wave
                // whose pool is done only now; longer cycles (best-effort) follow in the budget
                if proven_len && !fifo {
                    crate::prof::at("collect", len);
                    let (b, lv) = (best.lock().unwrap().clone(), self.sendable(&lvl, &cov));
                    self.collect(g, rpc, h, ctx, std::mem::take(&mut outs), &lv, &b, &mut st);
                    let now = t0.elapsed().as_micros() as u64;
                    // (one batch a wave: the sender takes the best disjoint ones of it)
                    let new: Vec<usize> = (0..st.opps.len()).filter(|i| !sent.contains(i) && (st.opps[*i].send || self.may_send(&st.opps[*i], &lv, &b)) && over1(&st.opps[*i])).collect();
                    for &i in &new {
                        (st.opps[i].send, st.opps[i].fired) = (true, now);
                        sent.insert(i);
                    }
                    if !new.is_empty() {
                        fire(&new.iter().map(|&i| st.opps[i].clone()).collect::<Vec<_>>());
                    }
                    st.early[7] += if batch.as_ref().is_some_and(|b| b.1) { new.len() as u64 } else { 0 };
                    if last {
                        (st.fired, st.t_proof) = (st.opps.len(), ms(t0));
                    }
                }
                from = to;
            }
            // early=2, the 2-hop level: each moved pool all of whose 2-hop cycles were resolved sends its best 2-hop plan
            // over the threshold now (one batch: M3 takes its best pool-disjoint set), no 3-hop work waited for
            if mode >= 2 && len == 2 {
                crate::prof::at("collect", len);
                let b = best.lock().unwrap().clone();
                self.collect(g, rpc, h, ctx, std::mem::take(&mut outs), &self.sendable(&lvl, &cov), &b, &mut st);
                let now = t0.elapsed().as_micros() as u64;
                let mut top: HashMap<u32, (f64, usize)> = HashMap::new();
                for (i, o) in st.opps.iter().enumerate().filter(|(_, o)| o.path.len() == 2) {
                    let Some(v) = proven_net(o, &held).filter(|&v| v > self.thresh) else { continue };
                    for p in o.path.iter().map(|x| x.0).filter(|p| ap.contains(p) && cov.get(p).is_some_and(|&l| l >= 2)) {
                        let t = top.entry(p).or_insert((v, i));
                        if v > t.0 {
                            *t = (v, i);
                        }
                    }
                }
                let mut new: Vec<usize> = top.values().map(|x| x.1).filter(|i| !sent.contains(i) && over1(&st.opps[*i])).collect();
                (new.sort_unstable(), new.dedup());
                for &i in &new {
                    (st.opps[i].send, st.opps[i].fired) = (true, now);
                    sent.insert(i);
                }
                (st.early[0], st.early[1]) = (st.early[0] + new.len() as u64, st.early[1] + ap.iter().filter(|p| cov.get(p).is_some_and(|&l| l >= 2)).count() as u64);
                if !new.is_empty() {
                    fire(&new.iter().map(|&i| st.opps[i].clone()).collect::<Vec<_>>());
                }
            }
            if let Some((ps, pend)) = &batch {
                // (the batch's pools done, and every cycle through an edge of theirs whose scan ended found)
                st.early[if *pend { 5 } else { 2 }] += ps.iter().filter(|p| cov.get(p).is_some_and(|&l| l >= len)).count() as u64;
                ps.iter().flat_map(|p| self.of.get(p).into_iter().flatten()).filter(|e| !open.contains(e)).for_each(|&e| skip[e as usize] = true);
            }
            st.t[3] += ms(tv);
            }
        }
        st.iced[0] = ice.len();
        crate::prof::at("tail", 0);
        // (the prices borrow the search: released before it changes below)
        drop((gas, sought, floor_c, cost, held, seen_c));
        // early=3: the pending pools searched leave the list (and their level, which counts this step's moved pools
        // only); what a cut left joins it, newest first
        if mode == 3 {
            for p in self.cut_off.drain(..pend_at) {
                if !changed.contains(&p) {
                    (lvl.remove(&p), cov.remove(&p));
                }
            }
            left_out.retain(|p| !self.cut_off.contains(p));
            self.cut_off.splice(0..0, left_out);
            st.early[6] += self.cut_off.len().saturating_sub(256) as u64;
            self.cut_off.truncate(256);
        }
        for &p in &ap {
            if let Some(slot) = pool_bar.get_mut(p as usize) { *slot = f64::INFINITY; }
        }
        self.pool_bar = pool_bar;
        let b = best.into_inner().unwrap();

        // an incumbent displaced after its pool completed a length: no cycle up to it but the final best may net more
        // (else the pool's level falls below that cycle's)
        for (_, path, v) in &res {
            for p in path.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)) {
                let inc = b.get(&p);
                if let Some(l) = lvl.get_mut(&p)
                    && path.len() <= *l
                    && (fifo || self.inclusive_routes || !inc.is_some_and(|x| same(&x.2, path)))
                    && *v > inc.map_or(self.thresh, |x| x.0 * (1.0 + self.near))
                {
                    *l = path.len() - 1;
                }
            }
        }
        self.collect(g, rpc, h, ctx, outs, &self.sendable(&lvl, &cov), &b, &mut st);
        for &p in &ap {
            match b.get(&p) {
                Some(x) => _ = self.prev.insert(p, (x.1, x.2.clone())),
                None => _ = self.prev.remove(&p),
            }
        }
        for l in lvl.values() {
            st.plev[(l - 1).min(4)] += 1;
        }
        for l in changed.iter().filter_map(|p| lvl.get(p)) {
            st.tx[0] += 1;
            st.tx[1] += (*l >= 3.min(self.hops)) as usize;
        }
        st.tx[2] = (st.tx[1] < st.tx[0]) as usize;
        // the moved pools an unknown edge kept short at the step before: reached now, a step late, where every pool that
        // held one is known again and complete at 3 edges (bounded while idle, it is an anchor of this step: its cycles
        // are searched from it, those through the pool it held with them)
        let done3 = |p: &u32| cov.get(p).is_some_and(|&l| l >= 3.min(self.hops));
        if crate::replay_five::RUN.get().is_some() && !self.bg {
            st.replay_levels.extend(cov.iter().map(|(&p, &c)| (p, c, lvl.get(&p).copied().unwrap_or(0))));
        }
        st.late = [self.late.len(), self.late.iter().filter(|v| !v.is_empty() && v.iter().all(done3)).count()];
        let mut late = vec![];
        // coverage of the changed pools a block moved (the tx counts), and the pools that can send: proven best or not
        for (&p, l) in changed.iter().filter_map(|p| cov.get(p).map(|l| (p, l))) {
            if real.is_none_or(|r| r.contains(&p)) {
                st.cov[1] += 1;
                st.cov[0] += (*l >= 3.min(self.hops)) as usize;
                // (no reason recorded: the lengths ended before that one, `ended`)
                if *l < 3.min(self.hops) {
                    st.why_cov[stuck.get(&p).copied().unwrap_or(ended)] += 1;
                    if stuck.get(&p) == Some(&1) {
                        late.push(holders.remove(&p).unwrap_or_default());
                    }
                }
            }
        }
        self.late = late;
        for (p, _) in b.iter().filter(|x| ap.contains(x.0) && x.1.0 > self.thresh) {
            st.sendp[0] += 1;
            st.sendp[1] += lvl.get(p).is_some_and(|&l| l >= 3.min(self.hops)) as usize;
            st.sendp[2] += (lvl.get(p).is_none_or(|&l| l < 3.min(self.hops)) && cov.get(p).is_some_and(|&l| l >= 3.min(self.hops))) as usize;
        }
        // what kept each changed pool short of 3 edges: the candidate through it left unresolved that could net the most
        // (over its incumbent's net, or the threshold), else why its search stopped
        for (&p, &l) in lvl.iter().filter(|x| *x.1 < 3.min(self.hops)) {
            let (net, bar) = (b.get(&p).map_or(0.0, |x| x.0), b.get(&p).map_or(self.thresh, |x| x.0 * (1.0 + self.near)));
            let worst = res.iter().filter(|x| x.1.len() == l + 1 && x.1.iter().any(|&e| self.edges[e as usize].p == p) && !b.get(&p).is_some_and(|i| same(&i.2, &x.1)) && x.2 > bar).max_by(|a, b| a.2.total_cmp(&b.2));
            let (what, v) = match worst {
                Some(x) => (x.1.iter().map(|&e| self.tag(g, e)).collect::<Vec<_>>().join(">"), x.2),
                None => {
                    let why = stuck.get(&p).copied().unwrap_or(ended);
                    if let Some(&q) = whose.get(&p).filter(|_| why == 1) {
                        *st.unk.entry(q).or_default() += 1;
                    }
                    let of = whose.get(&p).filter(|_| why == 1).map_or(String::new(), |q| format!(" ({:?}{})", self.fam.get(q).copied().unwrap_or(Fam::V2), if *q == p { " own" } else { "" }));
                    (format!("{}{of}", WHY[why]), 0.0)
                }
            };
            *st.stall.entry(what.clone()).or_default() += 1;
            // (under the all-solved rule a pool whose cycles were all evaluated sends: what holds a plan back there is
            // what kept them from being, `why_cov`, before the candidate that leaves it unproven)
            let c = cov.get(&p).copied().unwrap_or(0);
            if net > self.thresh && !(self.solved && c >= 3.min(self.hops)) {
                st.block.push(if self.solved { (p, net, c, format!("{} | {what}", WHY[stuck.get(&p).copied().unwrap_or(ended)]), v) } else { (p, net, l, what, v) });
            }
        }

        // refused transfers found by this step's evaluations: every edge needing one carries nothing from the next step
        let found = std::mem::take(&mut *self.badtok.lock().unwrap());
        for (t, holder, bits) in found {
            let was = self.tokbad.get(&(t, holder)).copied().unwrap_or(0);
            if was | bits != was {
                self.tokbad.insert((t, holder), was | bits);
                st.badtok.push((t, holder));
                let ps: Vec<u32> = self.of.keys().copied().filter(|&p| g.pools.get(p as usize).is_some_and(|q| q.tokens.contains(&t) && (if q.hub.is_zero() { q.addr } else { q.hub }) == holder)).collect();
                for p in ps {
                    for e in self.of[&p].clone() {
                        if self.refused_edge(g, e).is_some() && self.blocked.insert(e) {
                            self.rules(e);
                        }
                    }
                }
            }
        }
        // edges quarantined by this step's evaluations: carry nothing from the next step (the pool's other direction stays)
        let found = std::mem::take(&mut *self.qedge.lock().unwrap());
        for (e, why) in found {
            if self.unmodelled.insert(e) {
                self.rules(e);
                let ed = self.edges[e as usize];
                st.quarantined.push((ed.p, format!("{}->{} {why}", ed.i, ed.j)));
            }
        }
        st.level = lvl.values().min().map_or(f64::INFINITY, |&l| l as f64);
        // An evaluation can quarantine a model after the join. Previously skipped partners
        // then need a fresh search, even where the winning route itself never used that pool.
        let invalid: Vec<_> = self.dust_off.iter().copied().filter(|&p| !self.threshold_below(g,ctx,p)).collect();
        for &p in &invalid { self.set_threshold_off(p,false); }
        if !invalid.is_empty() {
            for (_,c,v) in &mut st.replay_levels { *c=(*c).min(1); *v=(*v).min(1); }
        }
        st.threshold_changes.extend(old_threshold.iter().filter(|p| !self.dust_off.contains(p)).map(|&p|(p,false)));
        st.threshold_changes.extend(self.dust_off.iter().filter(|p| !old_threshold.contains(p)).map(|&p|(p,true)));
        st.threshold_changes.sort_unstable();
        st.incomplete = !invalid.is_empty() || lvl.values().any(|&l| l < 3.min(self.hops));
        if fifo {
            let policy_ready = if self.inclusive_routes {
                !self.skip_open && self.unrated && self.start_wei == 0.0
            } else {
                !self.unrated
            };
            let covered = invalid.is_empty() && self.fifo_accounts_for(real,&lvl) && policy_ready &&
                self.warmed && !self.solved && !self.nocert && self.near == 0.0 && !self.need_exotic &&
                self.fifo_profit_floor_wei.is_some() && self.gasfloor == 0.0 && self.seen_share == 0.0 && self.noref.is_empty() &&
                st.stale.is_empty() && st.viol.is_empty() && st.cf_viol.is_empty() &&
                st.quarantined.is_empty() && st.tangent_bad.is_empty() && !pressed();
            let complete = fifo_complete(covered, self.hops, lvl.values().chain(cov.values()).copied(), st.truncated, st.ucut) &&
                (self.inclusive_routes || self.legacy_bounds_proven(&ap)) &&
                (b.is_empty() || self.registry_covers(g, h.n, &ap));
            // A sealed height where every actual notification is certified below has no
            // eligible work or winner. Do not use this case to authorize a send.
            let all_below = covered && ap.is_empty() && real.is_some_and(|ps| !ps.is_empty() && ps.is_subset(&self.dust_off));
            st.incomplete |= !(complete || all_below && st.truncated == 0 && !st.ucut);
            self.authorize_fifo(&mut st.opps, h.n, complete, &b);
        }
        st.t[4] = ms(t0);
        // m2.conf closed: the search's plans over the floor on cycles wholly of class A through a moved class-A pool, and
        // those netting more than pass 1's best of that pool in closed form (a miss: the closed form bounds them above)
        if p1_on {
            {
                let (_, _, _, _, held, _) = self.costs(h, l1u);
                let mut rows = vec![];
                for o in &st.opps[p1_opps.min(st.opps.len())..] {
                    let Some(net) = proven_net(o, &held).filter(|&n| n > self.thresh) else { continue };
                    let es: Option<Vec<u32>> = o.path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect();
                    if !es.is_some_and(|es| es.iter().all(|e| self.p1.hop.contains_key(e))) {
                        continue;
                    }
                    for &(p, _, _) in &o.path {
                        let Some(&b) = p1_best.get(&p) else { continue };
                        st.p1[11] += 1;
                        if net > b + 1e-6 * b.abs() + 1e9 {
                            st.p1[12] += 1;
                            rows.push(P1Row { pool: p, path: o.path.clone(), start: o.start, cf: b, x: fl(o.x), exact: Some(net), sent: o.send, differ: false, miss: true });
                        }
                    }
                }
                st.p1_rows.extend(rows);
                // (a plan the step's end would send under the bar of a pool pass 1 sent through is not sent)
                if p1_skip && !bar1.is_empty() {
                    let fired = st.fired.min(st.opps.len());
                    for o in st.opps[fired..].iter_mut().filter(|o| o.send) {
                        let b = o.pools().filter_map(|p| bar1.get(&p)).fold(f64::NEG_INFINITY, |a, &x| a.max(x));
                        if b > f64::NEG_INFINITY && !proven_net(o, &held).is_some_and(|v| v > b.max(self.thresh)) {
                            o.send = false;
                        }
                    }
                }
            }
            let keep: FxSet<u32> = self.cut_off.iter().chain(p1_sent.keys()).copied().collect();
            self.p1_bar.retain(|p, _| keep.contains(p));
        }
        // the next step's prices: in M2's idle time (no block waits on them); the builder's background search has none
        if self.bg {
            self.reprice(g, false);
        } else {
            self.price_due = true;
        }
        st
    }

    /// A step's prices at block h (L1 price l1u). The execution block's base fee lies between the chain's minimum and FEE_CAP
    /// times this block's (the most M3 signs for), its L1 price per byte between 0 and twice this block's (l1_cost_hi): costs
    /// and floors are both taken at the most of each, so every net compared is at one price (`held` keeps that order at any
    /// other). The solver's gas guess for n hops; the least any cycle of n hops costs (A3, and A4's 64 bytes) plus the least
    /// net sought (the floor of the search's own tests); a cycle's own least cost, its gas floor (A3′) and L1 bytes (A4); a
    /// plan's cost; and an incumbent's net as held against other cycles (M2-PROOF.md A5): its cost, plus what a cycle of up
    /// to `hops` edges could gain on it at a lower base fee or L1 price where that cycle's least gas or bytes exceed the
    /// plan's own (none for a real plan's bytes; on its gas a tenth of the fee on what it uses under 0.8 (21,000 + 20,200
    /// hops)).
    #[allow(clippy::type_complexity)]
    #[allow(clippy::type_complexity)]
    fn costs(&self, h: Hdr, l1u: f64) -> (impl Fn(usize) -> f64 + Sync, impl Fn(usize) -> f64 + Sync, impl Fn(&[u32]) -> f64 + Sync, impl Fn(u64, &[u8]) -> f64 + Sync, impl Fn(u64, &[u8]) -> f64 + Sync, impl Fn(&[u32], u64) -> f64 + Sync) {
        let fee = h.fee as f64;
        let (fee_lo, fee_hi, l1_hi) = (if self.min_fee > 0 { fee.min(self.min_fee as f64) } else { fee }, fee * crate::exec::FEE_CAP, 2.0 * l1u * 16.0);
        let (th, gs, bs) = (self.thresh, 0.8 * (21_000.0 + 20_200.0 * self.hops as f64), 64.0 + 20.0 * self.hops as f64);
        let flat = move |es: &[u32]| es.iter().map(|&e| self.flat.get(&self.edges[e as usize].p).copied().unwrap_or(0.0)).sum::<f64>();
        (
            move |hops: usize| gas_hi(hops) as f64 * fee + l1u * 16.0 * 400.0,
            move |hops: usize| (16_800 + 4_000 * hops as u64) as f64 * fee_hi + 64.0 * l1_hi + th,
            move |es: &[u32]| {
                let (g, b) = least(&self.edges, &self.fam, &self.tok, es);
                g * fee_hi + b * l1_hi + flat(es)
            },
            move |used: u64, prog: &[u8]| used as f64 * fee_hi + crate::exec::l1_cost_hi(prog, l1u) + crate::search::fl(crate::exec::value_of(prog)),
            move |used: u64, prog: &[u8]| {
                let (g, b) = (used as f64, crate::exec::l1_bytes_hi(prog));
                g * fee_hi + b * l1_hi + (fee_hi - fee_lo) * (gs - g).max(0.0) + l1_hi * (bs - b).max(0.0) + crate::search::fl(crate::exec::value_of(prog))
            },
            // the cycle's least cost with the learned floor: `seen_share` of the least gas `seen` of its plans
            move |es: &[u32], seen: u64| {
                let (g, b) = least(&self.edges, &self.fam, &self.tok, es);
                g.max(self.seen_share * seen as f64) * fee_hi + b * l1_hi + flat(es)
            },
        )
    }

    /// A background find (the builder's loop over pools off the hot path) priced again on this state as `evaluate` prices a
    /// candidate: the edges of its pools M2 does not bound on a move (marked, or back on the hot path and not bounded yet)
    /// bounded first (their caps bound the solver and the plan), then `exact` in every context of the next block and at the
    /// bid; to send where its proven net passes the threshold. Idle work: nothing is started or quoted once M1 has a newer
    /// head or past `until`. None where it cannot be priced here: its start unpriced, a pool not built or quarantined, an
    /// edge unmodelled or its state unknown, a newer block or `until` first.
    pub fn again(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, l1u: f64, find: &Opp, until: Instant) -> Option<Opp> {
        let s = *self.tid.get(&find.start).filter(|&&s| self.per(s) > 0.0)?;
        let es: Vec<u32> = find.path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect::<Option<_>>()?;
        if es.iter().any(|e| self.unmodelled.contains(e)) {
            return None;
        }
        let ctx = Self::ctx(h);
        let old: Vec<u32> = es.iter().copied().filter(|&e| self.off.contains(&self.edges[e as usize].p) && !self.dust_off.contains(&self.edges[e as usize].p)).collect();
        for b in self.bounds_idle(g, rpc, h, ctx, &old, Some(until)).0 {
            self.apply(b.filter(|b| !b.miss)?);
        }
        if !es.iter().all(|&e| self.edges[e as usize].useful()) {
            return None;
        }
        let (gas, _, floor_c, cost, held, _) = self.costs(h, l1u);
        let mut m = Mirror::new(g, rpc, h, &self.code);
        (m.defer, m.ctx, m.until, m.head) = (true, ctx, Some(until), Some((&HEAD, self.blk)));
        reads(&m);
        let mut alts = rollovers(g, rpc, h, &self.code, &m);
        alts.iter_mut().for_each(|a| (a.until, a.head) = (m.until, m.head));
        // (at most 20 ms, as a hot candidate; one cut short by a newer head or `until` is not priced)
        let (b, cut) = (es.iter().fold(ID, |b, &e| then(b, eb(&self.edges[e as usize]))), std::cell::Cell::new(false));
        let o = self.exact(&m, &alts, g, s, &es, b.k, &gas, Some(&cost), floor_c(&es) + self.thresh, Some((until.min(Instant::now() + std::time::Duration::from_millis(20)), &cut)));
        if std::iter::once(&m).chain(&alts).any(|a| a.late.get()) {
            return None;
        }
        let o = o.unwrap_or_else(|| Opp { start: find.start, path: find.path.clone(), ..Default::default() });
        let send = o.why == 0 && !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX && o.per > 0.0 && proven_net(&o, &held).is_some_and(|n| n > self.thresh);
        Some(Opp { bound: gain(b), send, bg: true, ..o })
    }

    /// M2's first pass (m2.conf closed=1/2; the owner's design, 2026-11-24), at the step's start before the refresh. The
    /// segments of the changed pools are made again on this state (`ports::segments`, mirrored words only: a pool is class
    /// A where every edge of it has them), with those of up to 128 pools not made yet (the index fills within minutes).
    /// Per moved class-A pool its best cycle of class-A pools (`pass1::Index::best`: closed form, valued at the price
    /// table, less the cycle's least cost), never cut, over the step's workers. Each pool's best over the floor is planned
    /// by the exact path alone (never sent on the closed form): the changed pools' edges on it bounded first (the plan
    /// reads their caps and facts), then `exact` from the closed-form optimum (integer quotes, program, simulation in every
    /// context of the next block), 20 ms at most a plan; with closed=1 sent at once where its proven net is over the floor.
    /// The winning cycle is priced from each start it may take, and the start whose plan nets most is the pool's.
    /// Counted in `st.p1`. Returns by pool the plan of most net sent through it (net, start, edges, input: the bar of
    /// later plans through it), and per moved class-A pool the most of its best closed-form net and that cycle's exact
    /// plan (-inf: no cycle).
    #[allow(clippy::too_many_arguments)]
    fn pass1(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, changed: &[u32], real: Option<&HashSet<u32>>, l1u: f64, t0: Instant, st: &mut Step, fire: &mut dyn FnMut(&[Opp])) -> (FxMap<u32, (f64, u32, Vec<u32>, U256)>, FxMap<u32, f64>) {
        use std::sync::atomic::Ordering::Relaxed;
        let (t, mode) = (Instant::now(), CLOSED.load(Relaxed));
        let ch: FxSet<u32> = changed.iter().copied().collect();
        let moved = |p: u32| real.is_none_or(|r| r.contains(&p));
        let (all, walk, lane_v, noseg_v) = (P1_FORMS.load(Relaxed), P1_WALK.load(Relaxed), P1_LANE.read().map(|v| v.clone()).unwrap_or_default(), P1_NOSEG.read().map(|v| v.clone()).unwrap_or_default());
        let (lane, noseg) = (&lane_v, &noseg_v);
        // (a concave pool's walk cut short at `steps` bitmap steps, 0: the full walk; its gain then concave, an optimum
        // inside the walked part is the optimum, one at its end has the pool walked eight times as far, then whole:
        // `Best::short`)
        let mk = |steps: usize| move |m: &Mirror, g: &Graph, me: &Search, p: u32| {
            let (pl, f, es) = (g.pools.get(p as usize)?, me.info.get(&p)?, me.of.get(&p)?);
            let fam = (!lane.is_empty() || !noseg.is_empty()).then(|| fam_key(g, &me.info, p)).unwrap_or_default();
            let seg = !noseg.iter().any(|x| *x == fam);
            let cut = steps > 0 && (me.a2(g, p) || f.port && crate::ports::cut_walk(pl));
            crate::native::segments::BUDGET.with(|b| b.set(if cut { steps } else { usize::MAX }));
            let v = es.iter().filter(|_| seg).map(|&e| {
                let d = &me.edges[e as usize];
                crate::ports::segments_with(m, pl, f, d.i as usize, d.j as usize, all || (pl.fam == Fam::Metric && P1_METRIC.load(Relaxed))).map(|s| (e, d.a, d.b, s))
            }).collect::<Option<Vec<_>>>().filter(|v| !v.is_empty());
            crate::native::segments::BUDGET.with(|b| b.set(usize::MAX));
            // (no form: a quote-only hop where its family is admitted and every edge's rate bound is proven)
            v.or_else(|| {
                let on = lane.iter().any(|l| l == "all" || *l == fam);
                (on && es.iter().all(|&e| me.edges[e as usize].pv && me.edges[e as usize].useful())).then(|| es.iter().map(|&e| (e, me.edges[e as usize].a, me.edges[e as usize].b, crate::native::segments::Segments::default())).collect())
            })
        };
        let (made, anchors, fx, slow, by) = self.p1_remake(g, rpc, h, ctx, changed, real, false, &mk(walk));
        st.p1_seg = by;
        (st.p1[0], st.p1[1], st.p1[10]) = (made as u64, anchors.len() as u64, self.p1.pool.len() as u64);
        st.fetch.add(fx);
        (st.p1_t[5], st.p1_t[0]) = (slow, t.elapsed().as_micros() as u64);
        if QPROBE.load(Relaxed) {
            let ps: Vec<u32> = changed.iter().copied().filter(|p| moved(*p) && self.of.contains_key(p) && !self.p1.pool.contains_key(p) && !self.noref.contains(p)).collect();
            let got = {
                let me = &*self;
                par_until(&ps, me.eval, g, rpc, h, ctx, &me.code, true, Stop { local_only: true, ..Default::default() }, |m, &p| {
                    let (pl, f) = (&g.pools[p as usize], me.info.get(&p).copied().unwrap_or_default());
                    let fam = fam_key(g, &me.info, p);
                    me.of.get(&p).into_iter().flatten().filter(|&&e| me.edges[e as usize].useful()).map(|&e| {
                        let d = me.edges[e as usize];
                        let x = me.initial_size(d.a) * U256::from(10_000u32);
                        let t = Instant::now();
                        let ok = crate::ports::shielded("qprobe", || quote(m, pl, &f, d.i as usize, d.j as usize, x)).is_some();
                        (fam.clone(), t.elapsed().as_nanos() as u64, me.p1.closing(d.a, d.b, p), ok, d.pv)
                    }).collect::<Vec<_>>()
                }).0
            };
            for (fam, ns, n, ok, pv) in got.into_iter().flatten().flatten() {
                if ok {
                    self.p1_q.entry(fam).or_default().push((ns, n, pv));
                }
            }
        }
        // (qprobe's time apart)
        st.p1_t[6] = t.elapsed().as_micros() as u64 - st.p1_t[0];
        // the moved quote-only pools' edges bounded on this state first: their bounds screen the lane's cycles (the
        // refresh then finds them held; an unmoved clock edge's bound before kept, as `prime_bounds` keeps it)
        let lane_es: Vec<u32> = anchors.iter().filter(|p| self.p1.pool.get(p).is_some_and(|es| es.iter().any(|e| self.p1.hop.get(e).is_some_and(|x| x.lane())))).flat_map(|p| self.of.get(p).cloned().unwrap_or_default()).collect();
        if !lane_es.is_empty() {
            let (bo, fx) = self.bounds_until(g, rpc, h, ctx, &lane_es, self.eval, None);
            st.fetch.add(fx);
            for b in bo.into_iter().flatten() {
                if !moved(b.f.p) {
                    let was = self.was_of(b.e);
                    self.primed.entry(b.e).or_insert(was);
                }
                self.apply_cached_bound(g, b);
            }
        }
        // each moved pool's best cycle; one cycle that is the best of several pools is planned once. Where one's optimum
        // is at the end of a walk cut short, that pool is walked eight times as far and the best found again; where it is
        // at that walk's end too, whole (a dense pool's whole walk, 2k ranges, its trim and self-check took 10+ ms
        // where the 8-fold walk takes about 1, 2026-11-25). Only a pool whose walk `steps` cut (`a2`, `ports::cut_walk`)
        // walks further:
        // another's segments ended where its form ends them, and a longer walk makes them again the same
        let mut found = self.p1_found(g, rpc, h, ctx, &anchors, l1u);
        for steps in [walk.saturating_mul(8), 0] {
            let again: Vec<usize> = (0..anchors.len()).filter(|&i| found[i].0.as_ref().and_then(|b| b.short).is_some_and(|e| walk > 0 && { let p = self.edges[e as usize].p; self.a2(g, p) || self.info.get(&p).is_some_and(|f| f.port) && crate::ports::cut_walk(&g.pools[p as usize]) })).collect();
            let mut ext: Vec<u32> = again.iter().filter_map(|&i| found[i].0.as_ref()?.short).map(|e| self.edges[e as usize].p).collect();
            (ext.sort_unstable(), ext.dedup());
            if ext.is_empty() {
                break;
            }
            st.p1[15] += ext.len() as u64;
            let (_, _, fx, _, by) = self.p1_remake(g, rpc, h, ctx, &ext, real, true, &mk(steps));
            st.fetch.add(fx);
            by.into_iter().for_each(|(f, us)| *st.p1_seg.entry(f).or_default() += us);
            let re = self.p1_found(g, rpc, h, ctx, &again.iter().map(|&i| anchors[i]).collect::<Vec<_>>(), l1u);
            for (i, r) in again.into_iter().zip(re) {
                let f = &mut found[i];
                (0..3).for_each(|k| f.1[k] += r.1[k]);
                (0..4).for_each(|k| f.3[k] += r.3[k]);
                (f.0, f.2) = (r.0, f.2 + r.2);
                f.4.extend(r.4);
            }
        }
        let mut best: FxMap<u32, f64> = FxMap::default();
        let mut wins: Vec<(Vec<u32>, crate::pass1::Best)> = vec![];
        let mut cand: Vec<(usize, crate::pass1::Best)> = vec![];
        {
            let me = &*self;
            let (_, _, floor_c, _, _, _) = me.costs(h, l1u);
            let wei = |s: u32| if me.wide.get(s as usize).is_some_and(|&w| w >= me.start_wei) { me.price.get(s as usize).copied().unwrap_or(0.0) } else { 0.0 };
            let sorted = |v: &[u32]| { let mut v = v.to_vec(); v.sort_unstable(); v };
            for (&p, (b, n, us, q, fam)) in anchors.iter().zip(found) {
                (0..3).for_each(|k| st.p1[2 + k] += n[k]);
                (0..4).for_each(|k| st.p1_q[k] += q[k]);
                for (f, us) in fam {
                    *st.p1_lane.entry(f).or_default() += us;
                }
                st.p1_t[4] = st.p1_t[4].max(us);
                best.insert(p, b.as_ref().map_or(f64::NEG_INFINITY, |b| b.net));
                let Some(b) = b.filter(|b| b.net > me.thresh) else { continue };
                // (one cycle, from whichever start, is planned once)
                match wins.iter_mut().find(|w| sorted(&w.1.path) == sorted(&b.path)) {
                    Some(w) => w.0.push(p),
                    None => wins.push((vec![p], b)),
                }
            }
            // each winning cycle from every start it may take: the exact plans decide the start
            for (k, w) in wins.iter().enumerate() {
                cand.extend(me.p1.starts(&w.1, &wei, &floor_c).into_iter().map(|b| (k, b)));
            }
        }
        st.p1_t[1] = t.elapsed().as_micros() as u64 - st.p1_t[0] - st.p1_t[6];
        st.p1[5] = wins.iter().map(|w| w.0.len() as u64).sum();
        // the changed pools' edges on them bounded on this state first (the refresh then finds them held); an unmoved
        // clock edge's bound before is kept for its anchor test, as `prime_bounds` keeps it
        let mut es: Vec<u32> = wins.iter().flat_map(|w| w.1.path.iter().copied()).filter(|&e| ch.contains(&self.edges[e as usize].p)).collect();
        (es.sort_unstable(), es.dedup());
        if !es.is_empty() {
            let (bo, fx) = self.bounds_until(g, rpc, h, ctx, &es, self.eval, None);
            st.fetch.add(fx);
            for b in bo.into_iter().flatten() {
                if !moved(b.f.p) {
                    let was = self.was_of(b.e);
                    self.primed.entry(b.e).or_insert(was);
                }
                self.apply_cached_bound(g, b);
            }
        }
        st.p1_t[2] = t.elapsed().as_micros() as u64 - st.p1_t[0] - st.p1_t[1] - st.p1_t[6];
        // the exact plans: of each cycle the start whose plan nets most
        let mut sent: FxMap<u32, (f64, u32, Vec<u32>, U256)> = FxMap::default();
        let priced: Vec<(Option<Opp>, Option<f64>, Option<bool>)> = {
            let me = &*self;
            let (gas, _, floor_c, cost, held, _) = me.costs(h, l1u);
            let ws: Vec<&crate::pass1::Best> = cand.iter().map(|c| &c.1).collect();
            shares(&ws, 1, me.eval, false, &|part: &[&crate::pass1::Best]| {
                let mut m = Mirror::new(g, rpc, h, &me.code);
                (m.defer, m.ctx) = (true, ctx);
                reads(&m);
                let alts = rollovers(g, rpc, h, &me.code, &m);
                part.iter().map(|w| me.p1_plan(&m, &alts, g, w, &gas, &cost, &floor_c, &held)).collect()
            })
        };
        st.p1_t[3] = t.elapsed().as_micros() as u64 - st.p1_t[0] - st.p1_t[1] - st.p1_t[2] - st.p1_t[6];
        let mut pick: Vec<Option<(crate::pass1::Best, (Option<Opp>, Option<f64>, Option<bool>))>> = (0..wins.len()).map(|_| None).collect();
        for ((k, b), r) in cand.into_iter().zip(priced) {
            st.p1[6] += r.0.is_some() as u64;
            // (the verify: the closed form against the exact quotes at the plan's input; an exact quote refused there, by
            // a family's rule or missing state, is not compared)
            // (a cycle with a quote-only hop has no closed form to compare)
            let lanec = b.path.iter().any(|e| self.p1.hop.get(e).is_some_and(|x| x.lane()));
            (st.p1[9], st.p1[13], st.p1[14]) = (st.p1[9] + (r.2 == Some(true)) as u64, st.p1[13] + r.2.is_some() as u64, st.p1[14] + (r.0.is_some() && r.2.is_none() && !lanec) as u64);
            let net = |x: &Option<(crate::pass1::Best, (Option<Opp>, Option<f64>, Option<bool>))>| x.as_ref().and_then(|x| x.1.1).unwrap_or(f64::NEG_INFINITY);
            let new = Some((b, r));
            if pick[k].is_none() || net(&new) > net(&pick[k]) {
                pick[k] = new;
            }
        }
        let now = t0.elapsed().as_micros() as u64;
        let mut out = vec![];
        for ((ps, _), p) in wins.into_iter().zip(pick) {
            let Some((w, (o, net, differ))) = p else { continue };
            let go = net.is_some_and(|n| n > self.thresh);
            st.p1[7] += go as u64;
            let hops: Vec<(u32, u8, u8)> = w.path.iter().map(|&e| (self.edges[e as usize].p, self.edges[e as usize].i, self.edges[e as usize].j)).collect();
            for &p in &ps {
                // (a search plan misses pass 1 only above both its closed form and its exact plan)
                if let (Some(v), Some(b)) = (net, best.get_mut(&p)) {
                    *b = b.max(v);
                }
                st.p1_rows.push(P1Row { pool: p, path: hops.clone(), start: self.tok[w.s as usize], cf: w.net, x: w.x, exact: net, sent: go && mode == 1, differ: differ == Some(true), miss: false });
            }
            if go && mode == 1 && let Some(o) = o {
                let v = net.unwrap();
                for &(p, _, _) in &hops {
                    if sent.get(&p).is_none_or(|x| v > x.0) {
                        sent.insert(p, (v, w.s, w.path.clone(), o.x));
                    }
                }
                out.push(Opp { send: true, at: now, fired: now, bound: w.gain, ..o });
            }
        }
        st.p1[8] = out.len() as u64;
        if !out.is_empty() {
            fire(&out);
            st.opps.extend(out);
            st.fired = st.opps.len();
        }
        // (pass 1's own time: qprobe's left out)
        st.p1_us = (t.elapsed().as_micros() as u64).saturating_sub(st.p1_t[6]).max(1);
        (sent, best)
    }

    /// Pass 1's segments made again on this state, exact by construction (`make`: `ports::segments` of every edge of a
    /// pool): those of the changed pools, of every pool whose last segments read the block context (`p1_clock`: made again
    /// at every step, they are few), and of up to 128 pools not made yet. Each build's reads outside its pool are watched
    /// as a bound's are (`dep_out`, then `Graph::watch`: a later write to one marks the pool changed, one written since
    /// already marks it at once), its use of the block context kept (`quote::clocked`). One whose build missed a word is
    /// made again at the next step, once (the word fetched for the next block: the returned `Fetch`); missing again, it
    /// waits until it changes. Returns how many pools were made, the anchors (made, of class A, and moved by the block,
    /// or made before and their segments now different), what the builds missed, and the slowest build (us).
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn p1_remake(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, changed: &[u32], real: Option<&HashSet<u32>>, only: bool, make: &(dyn Fn(&Mirror, &Graph, &Search, u32) -> Option<Vec<(u32, u32, u32, crate::native::segments::Segments)>> + Sync)) -> (usize, Vec<u32>, Fetch, u64, HashMap<String, u64>) {
        let ch: FxSet<u32> = changed.iter().copied().collect();
        if h.n % 1024 == 0 {
            // (pools gone from the search leave the index)
            let of = &self.of;
            self.p1_known.retain(|p| of.contains_key(p));
            self.p1_clock.retain(|p| of.contains_key(p));
            for p in self.p1.pool.keys().copied().filter(|p| !of.contains_key(p)).collect::<Vec<_>>() {
                self.p1.remove(p);
            }
        }
        // (`only`: those of `changed` alone)
        let retry = if only { vec![] } else { std::mem::take(&mut self.p1_retry) };
        let clock: Vec<u32> = if only { vec![] } else { self.p1_clock.iter().copied().collect() };
        let mut redo: Vec<u32> = changed.iter().chain(&clock).chain(&retry).copied().filter(|p| self.of.contains_key(p) && self.p1_none.get(p).is_none_or(|&u| u <= h.n)).collect();
        if !only && self.p1_known.len() < self.of.len() {
            let known = &self.p1_known;
            redo.extend(self.of.keys().copied().filter(|p| !known.contains(p) && !ch.contains(p)).take(128));
        }
        (redo.sort_unstable(), redo.dedup());
        type Made = (Option<Vec<(u32, u32, u32, crate::native::segments::Segments)>>, Vec<(Address, B256, B256)>, u8, bool, u64);
        let (made, fx): (Vec<Made>, Fetch) = {
            let me = &*self;
            let stop = Stop { local_only: true, ..Default::default() };
            let made = par_until(&redo, me.eval, g, rpc, h, ctx, &me.code, true, stop, |m, &p| {
                let (f0, tb) = (m.fails.get(), Instant::now());
                let ((v, rd), clk) = crate::quote::clocked(|| crate::quote::logged(m, || make(m, g, me, p)));
                (v, deps(m, g, p, &rd), clk, m.fails.get() != f0, tb.elapsed().as_micros() as u64)
            });
            (made.0.into_iter().map(|x| x.unwrap_or((None, vec![], 0, true, 0))).collect(), made.1)
        };
        let moved = |p: u32| real.is_none_or(|r| r.contains(&p));
        let (mut anchors, mut slow, mut by) = (vec![], 0u64, HashMap::<String, u64>::new());
        for (p, (v, dep, clk, missed, us)) in redo.iter().copied().zip(made) {
            slow = slow.max(us);
            // (a build over 10 ms names itself on stderr: the slowest builds set the segment phase's wall time)
            if us >= 10_000 {
                let pl = &g.pools[p as usize];
                let n = v.as_ref().map_or(0, |x| x.iter().map(|e| e.3.segs.len()).sum::<usize>());
                let whole = v.as_ref().is_some_and(|x| x.iter().all(|e| e.3.complete));
                eprintln!("pass1 slow segments: {us} us pool {p} {} {:?} {} segments {n} complete {whole} clock {clk} missed {missed}", fam_key(g, &self.info, p), pl.addr, pl.id);
            }
            // (each family's build time this step: m2.conf p1_noseg is chosen by it, m2.log `p1_seg`)
            if us >= 20 {
                *by.entry(fam_key(g, &self.info, p)).or_default() += us;
            }
            let same = match (self.p1.pool.get(&p), &v) {
                (Some(old), Some(new)) => old.len() == new.len() && old.iter().zip(new).all(|(e, n)| self.p1.hop.get(e).is_some_and(|x| x.s.segs == n.3.segs)),
                (None, None) => true,
                _ => false,
            };
            // (an anchor only where its segments changed: a pool the block wrote whose segments come out the same (a token-wide
            // balance update moves ~950 at once) has every cycle as before, and a cycle with a hop that did change is
            // searched from that hop; a moved pool seen the first time counts as changed)
            if v.is_some() && !self.noref.contains(&p) && !same && (ch.contains(&p) && moved(p) || self.p1_known.contains(&p)) {
                anchors.push(p);
            }
            if !dep.is_empty() {
                let o = self.dep_out.entry(p).or_insert((h.n, vec![]));
                (o.0, _) = (o.0.min(h.n), o.1.extend(dep));
            }
            if clk != 0 {
                self.p1_clock.insert(p);
            } else {
                self.p1_clock.remove(&p);
            }
            if missed && !retry.contains(&p) {
                self.p1_retry.push(p);
            }
            self.p1_known.insert(p);
            // (no form after a costly build: left 600 blocks, about a minute, as pass 2's)
            if v.is_none() && us >= 1_000 {
                self.p1_none.insert(p, h.n + 600);
            } else if v.is_some() {
                self.p1_none.remove(&p);
            }
            // (the hop's part of a cycle's cost for `pass1::dominates`, as `least` and `flat` count it)
            self.p1.cost.insert(p, (self.fam.get(&p).is_some_and(|&f| pays_own(f)), self.flat.get(&p).copied().unwrap_or(0.0)));
            match v {
                Some(v) => self.p1.set(p, v),
                None => self.p1.remove(p),
            }
        }
        self.p1.refront();
        (redo.len(), anchors, fx, slow, by)
    }

    /// Each pool's best cycle by closed form (`pass1::Index::best`, shielded) over the step's workers, with its counters
    /// and microseconds.
    /// A cycle with a quote-only hop (m2.conf p1_lane) is screened by its hops' proven bounds composed (`gain`: a
    /// class-A hop's rate at most `rmax`, its output at most its last segment's; a lane hop's own proven bound, made on
    /// this state first by `pass1`), then solved on exact quotes from every start it may take (`solve`: at most 40
    /// rounds, never cut); its microseconds go to the lane hop's family (`lane`). Counted in `n`: [cycles, screened out,
    /// rotations optimised] and in `q` lane [cycles, screened, solved, solver rounds].
    #[allow(clippy::type_complexity)]
    fn p1_found(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, ps: &[u32], l1u: f64) -> Vec<(Option<crate::pass1::Best>, [u64; 3], u64, [u64; 4], Vec<(String, u64)>)> {
        let (_, _, floor_c, _, _, _) = self.costs(h, l1u);
        let ok = |e: u32| self.edges.get(e as usize).is_some_and(|d| self.searched(d)) && !self.blocked.contains(&e) && !self.unmodelled.contains(&e);
        let wei = |s: u32| if self.wide.get(s as usize).is_some_and(|&w| w >= self.start_wei) { self.price.get(s as usize).copied().unwrap_or(0.0) } else { 0.0 };
        let stop = Stop { local_only: true, ..Default::default() };
        // (each pool's cycles in parts, `pass1::Index::parts`, so one hub pool's spread over the workers too; merged after)
        let tasks: Vec<(u32, crate::pass1::Part)> = ps.iter().flat_map(|&p| self.p1.parts(p).into_iter().map(move |x| (p, x))).collect();
        let done = par_until(&tasks, self.eval, g, rpc, h, ctx, &self.code, true, stop, |m, &(p, part)| {
            let (mut n, mut q, mut fam, tp) = ([0u64; 3], [0u64; 4], Vec::<(String, u64)>::new(), Instant::now());
            let mut mixed: Vec<Vec<u32>> = vec![];
            let mut b = crate::ports::shielded("best", || self.p1.best(p, part, &ok, &wei, &floor_c, self.thresh, &mut n, &mut |c| mixed.push(c.to_vec())));
            for c in &mixed {
                q[0] += 1;
                let tc = Instant::now();
                if let Some(x) = crate::ports::shielded("lane", || self.p1_solve(m, g, c, &wei, &floor_c, &mut q)) {
                    if b.as_ref().is_none_or(|b| x.net > b.net) {
                        b = Some(x);
                    }
                }
                let key = c.iter().find(|e| self.p1.hop.get(e).is_some_and(|x| x.lane())).map_or(String::new(), |&e| fam_key(g, &self.info, self.edges[e as usize].p));
                fam.push((key, tc.elapsed().as_micros() as u64));
            }
            (b, n, tp.elapsed().as_micros() as u64, q, fam)
        }).0;
        // (a pool's parts merged: the best by net, the first cut-short edge any part saw, the counts and time summed)
        let mut by: HashMap<u32, (Option<crate::pass1::Best>, [u64; 3], u64, [u64; 4], Vec<(String, u64)>)> = HashMap::new();
        for (&(p, _), x) in tasks.iter().zip(done) {
            let (b, n, us, q, fam) = x.unwrap_or((None, [0; 3], 0, [0; 4], vec![]));
            let e = by.entry(p).or_insert((None, [0; 3], 0, [0; 4], vec![]));
            let short = e.0.as_ref().and_then(|x| x.short).or(b.as_ref().and_then(|x| x.short));
            if b.as_ref().is_some_and(|b| e.0.as_ref().is_none_or(|o| b.net > o.net)) {
                e.0 = b;
            }
            if let Some(x) = e.0.as_mut() {
                x.short = short;
            }
            (0..3).for_each(|k| e.1[k] += n[k]);
            (0..4).for_each(|k| e.3[k] += q[k]);
            (e.2, _) = (e.2 + us, e.4.extend(fam));
        }
        ps.iter().map(|p| by.remove(p).unwrap_or((None, [0; 3], 0, [0; 4], vec![]))).collect()
    }

    /// A lane cycle's best start and input on exact quotes (`p1_found`), as a pass-1 best (its cap: the bounds' composed).
    fn p1_solve(&self, m: &Mirror, g: &Graph, c: &[u32], wei: &dyn Fn(u32) -> f64, floor_c: &(dyn Fn(&[u32]) -> f64 + Sync), q: &mut [u64; 4]) -> Option<crate::pass1::Best> {
        let hop = |e: u32, a: U256| -> Option<U256> {
            let ed = &self.edges[e as usize];
            quote(m, &g.pools[ed.p as usize], self.info.get(&ed.p)?, ed.i as usize, ed.j as usize, a)
        };
        let hopd = |e: u32, a: U256| -> Option<(U256, f64, f64)> {
            let ed = &self.edges[e as usize];
            Some(shape(a, crate::quote::quote_d_fast(m, &g.pools[ed.p as usize], self.info.get(&ed.p)?, ed.i as usize, ed.j as usize, a)?, &|b| hop(e, b)))
        };
        let bd = |e: u32| match self.p1.hop.get(&e) {
            Some(x) if !x.lane() => Bd { c: 0.0, r: x.rmax, k: x.s.value(x.s.cap).unwrap_or(f64::INFINITY), q: 0.0 },
            _ => if self.edges[e as usize].pv { eb(&self.edges[e as usize]) } else { OPEN },
        };
        let (l, mut best) = (c.len(), None::<crate::pass1::Best>);
        for r in 0..l {
            let rot: Vec<u32> = (0..l).map(|j| c[(r + j) % l]).collect();
            let s = self.edges[rot[0] as usize].a;
            let (w, per) = (wei(s), self.per(s));
            if !(w > 0.0 && per > 0.0) {
                continue;
            }
            let b = rot.iter().fold(ID, |b, &e| then(b, bd(e)));
            let bar = floor_c(&rot) + self.thresh;
            if gain(b) * w <= bar {
                q[1] += 1;
                continue;
            }
            q[2] += 1;
            let x0 = fl(self.initial_size(s));
            let caps: Vec<f64> = rot.iter().map(|&e| self.edges[e as usize].k).collect();
            let Some((pr, am, it)) = solve(x0, b.k.min(x0 * 1e15), &caps, &|n, a| hopd(rot[n], a), bar * per, None) else { continue };
            q[3] += it as u64;
            let net = pr * w - floor_c(&rot);
            if best.as_ref().is_none_or(|x| net > x.net) {
                best = Some(crate::pass1::Best { net, gain: pr, x: fl(am[0]), cap: b.k, s, path: rot, short: None });
            }
        }
        best
    }

    /// Pass 1's exact plan for a cycle (`pass1`): `exact` from its closed-form optimum, capped at the lesser of its
    /// bounds' cap and the segments' first cap; its proven net (None: no executable plan), and whether the closed form at
    /// the plan's input is off the exact quotes by more than the segments' error bounds (each hop's `bound` + `tol`
    /// above, `under` + `tol` below, carried through the later hops at most at their largest rates).
    #[allow(clippy::too_many_arguments)]
    fn p1_plan(&self, m: &Mirror, alts: &[Mirror], g: &Graph, w: &crate::pass1::Best, gas: &(dyn Fn(usize) -> f64 + Sync), cost: &(dyn Fn(u64, &[u8]) -> f64 + Sync), floor_c: &(dyn Fn(&[u32]) -> f64 + Sync), held: &(dyn Fn(u64, &[u8]) -> f64 + Sync)) -> (Option<Opp>, Option<f64>, Option<bool>) {
        let es = &w.path;
        if !es.iter().all(|&e| self.edges[e as usize].useful()) {
            return (None, None, None);
        }
        let b = es.iter().fold(ID, |b, &e| then(b, eb(&self.edges[e as usize])));
        let kmax = if b.k > 0.0 { b.k.min(w.cap) } else { w.cap };
        let cut = std::cell::Cell::new(false);
        let o = self.exact_seeded(m, alts, g, w.s, es, kmax, gas, Some(cost), floor_c(es) + self.thresh, Some((Instant::now() + std::time::Duration::from_millis(20), &cut)), None, Some(w.x.min(kmax)));
        let net = o.as_ref().filter(|o| o.why == 0 && !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX && o.per > 0.0).and_then(|o| proven_net(o, held));
        let differ = o.as_ref().filter(|o| !o.x.is_zero()).and_then(|o| crate::ports::shielded("differ", || {
            let (mut a, mut xm, mut above, mut below) = (o.x, fl(o.x), 0.0, 0.0);
            for &e in es {
                let (ed, hop) = (&self.edges[e as usize], self.p1.hop.get(&e)?);
                let (s, xe) = (&hop.s, fl(a));
                (above, below) = (above * hop.rmax + s.bound(xe) + s.tol(xe), below * hop.rmax + s.under(xe) + s.tol(xe));
                xm = s.value(if xm > s.cap && xm <= s.cap * (1.0 + 1e-9) { s.cap } else { xm })?;
                a = quote(m, &g.pools[ed.p as usize], self.info.get(&ed.p)?, ed.i as usize, ed.j as usize, a)?;
            }
            let e = fl(a);
            let d = xm - e > above || e - xm > below;
            if d {
                let id = |e: u32| { let (d, pl) = (&self.edges[e as usize], &g.pools[self.edges[e as usize].p as usize]); format!("{}:{}{}", if pl.fam == Fam::V4 { pl.id.to_string() } else { pl.addr.to_string() }, d.i, d.j) };
                eprintln!("pass1 differ: block {} {} x {} closed {:.6e} exact {:.6e} bound +{:.3e} -{:.3e} {}", self.blk, es.iter().map(|&e| self.tag(g, e)).collect::<Vec<_>>().join(">"), o.x, xm, e, above, below, es.iter().map(|&e| id(e)).collect::<Vec<_>>().join(","));
            }
            Some(d)
        }));
        (o, net, differ)
    }

    /// What a cycle grosses for input x on this state (start units), each hop quoted exactly on the mirror: the paper
    /// shadow's look at a trade on the blocks after its own. None where a hop has no quote (state not mirrored, or the swap
    /// fails).
    pub fn pays(&self, g: &Graph, rpc: &Rpc, h: Hdr, path: &[(u32, u8, u8)], x: U256) -> Option<f64> {
        let mut m = Mirror::new(g, rpc, h, &self.code);
        (m.defer, m.ctx) = (true, Self::ctx(h));
        reads(&m);
        Some(diff(*self.amounts(&m, &[], g, path, x)?.last()?, x))
    }

    /// A paper trade's own program on this block's state, in its planned second (as the node replays it): true when it
    /// runs to its end, false when a guard or its CHECK stops it (it returns the stopping op's offset) or it reverts.
    pub fn runs(&self, g: &Graph, rpc: &Rpc, h: Hdr, prog: &[u8], ts: u64) -> bool {
        let mut m = Mirror::new(g, rpc, h, &self.code);
        m.ctx = Hdr { ts, ..Self::ctx(h) };
        let (ok, _, out) = crate::exec::simulate(&m, prog, U256::ZERO);
        // (a read that failed was taken as zero: such a run proves nothing. The one paper win the archive rejected, $31
        // through a token that burns on transfer, ran here in a block of 100+ transactions)
        ok && out.len() != 32 && m.fails.get() == 0
    }

    /// The most a cycle grosses on this state, at the solver's best input (start units): a paper win's pools are held
    /// while this beats its cost, and it is what an on-chain sizer could take there. None where it cannot be priced.
    pub fn most_now(&self, g: &Graph, rpc: &Rpc, h: Hdr, start: Address, path: &[(u32, u8, u8)]) -> Option<f64> {
        let s = *self.tid.get(&start)?;
        let es: Vec<u32> = path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect::<Option<_>>()?;
        let mut m = Mirror::new(g, rpc, h, &self.code);
        (m.defer, m.ctx) = (true, Self::ctx(h));
        reads(&m);
        let b = es.iter().fold(ID, |b, &e| then(b, eb(&self.edges[e as usize])));
        self.exact(&m, &[], g, s, &es, b.k, &|_| 0.0, None, f64::NEG_INFINITY, None).map(|o| o.profit)
    }

    /// Exact evaluation of `cands` in order on M2's threads until `until`, with the branch and bound per changed pool: a
    /// candidate whose bound less its own least cost is at most the best net found through each changed pool on it is
    /// skipped (M2-PROOF.md 6), and every executable plan raises the best of the changed pools on it. Also whether each
    /// candidate was evaluated or skipped.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn evaluate(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, t0: Instant, until: Option<Instant>, cands: &[(u8, f64, u32, Vec<u32>, f64)], ap: &HashSet<u32>, best: &std::sync::Mutex<HashMap<u32, (f64, u32, Vec<u32>, U256)>>, floor_c: &(dyn Fn(&[u32]) -> f64 + Sync), gas: &(dyn Fn(usize) -> f64 + Sync), cost: &(dyn Fn(u64, &[u8]) -> f64 + Sync), held: &(dyn Fn(u64, &[u8]) -> f64 + Sync), exact_net: &(dyn Fn(&Opp) -> Option<U256> + Sync), ecache: &mut [EvalCache]) -> (Evald, Vec<Option<f64>>, Vec<Pend>) {
        let (next, thresh) = (std::sync::atomic::AtomicUsize::new(0), self.thresh);
        // Keep the existing proof waves. Within a large wave, adjacent paths can reuse
        // exact samples for the same first hop. Results still use the caller's indices.
        static PREFIX: std::sync::LazyLock<bool> = std::sync::LazyLock::new(||
            std::env::var_os("REPLAY").is_some() && std::env::var("REPLAY_M2_PREFIX_ORDER").as_deref() == Ok("1"));
        let order = (*PREFIX && cands.len() >= 64).then(|| {
            let mut order: Vec<usize> = (0..cands.len()).collect();
            order.sort_unstable_by(|&a, &b| cands[a].3.cmp(&cands[b].3).then(a.cmp(&b)));
            order
        });
        let (me, code) = (self, &self.code);
        let nt = me.eval.min(cands.len()).max(1).min(ecache.len());
        // (m2.conf prof, a recorded step: each candidate's tier, `cclass`)
        let cls: Option<Vec<u8>> = crate::prof::recording().then(|| cands.iter().map(|c| me.cclass(&c.3)).collect());
        let res: Vec<_> = jobs(ecache[..nt].iter_mut(), false, |cache| {
            doing("evaluate".into());
            let mut m = Mirror::new(g, rpc, h, code);
            (m.defer, m.ctx) = (true, ctx);
            reads(&m);
            // (reuse this worker's thread-local caches across all waves of this single `(h, ctx)` step)
            m.memo.replace(Some(std::mem::take(&mut cache.memo)));
            m.solver = Some(std::cell::RefCell::new(std::mem::take(&mut cache.solver)));
            static REPLAY_NEGATIVES: std::sync::LazyLock<bool> = std::sync::LazyLock::new(||
                std::env::var_os("REPLAY").is_some() && std::env::var("REPLAY_M2_REVERT_SAMPLES").as_deref() == Ok("1"));
            if *REPLAY_NEGATIVES { m.rejected_hops = Some(std::cell::RefCell::new(crate::quote::RejectedHops::for_replay())); }
            *m.memo32.borrow_mut() = std::mem::take(&mut cache.memo32);
            *m.memo_tf.borrow_mut() = std::mem::take(&mut cache.memo_tf);
            *m.memo_metric.borrow_mut() = std::mem::take(&mut cache.memo_metric);
            *m.fees.borrow_mut() = std::mem::take(&mut cache.fees);
            *m.raised.borrow_mut() = std::mem::take(&mut cache.raised);
            let mut alts = rollovers(g, rpc, h, code, &m);
            static RAW_REVEALS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(||
                std::env::var_os("REPLAY").is_some() && std::env::var("REPLAY_M2_RAW_REVEALS").as_deref() == Ok("1")
                && std::env::var_os("QDEBUG").is_none() && std::env::var_os("RDEBUG").is_none());
            if *RAW_REVEALS {
                for a in std::iter::once(&mut m).chain(alts.iter_mut()) {
                    a.raw_reveals = Some(std::cell::RefCell::new(crate::quote::RawReveals::for_replay()));
                }
            }
            let (mut out, mut n, mut viol, mut done, mut slow, mut evt, mut pend) = (vec![], [[0u64; 2]; 3], vec![], Vec::<(usize, f64)>::new(), vec![], [0u64; 3], Vec::<Pend>::new());
            let mut loc_fam: HashMap<[u32; 4], [u64; 4]> = HashMap::new();
            let mut loc_pool: HashMap<u32, [u64; 2]> = HashMap::new();
            static SIZE_GRID: std::sync::LazyLock<bool> = std::sync::LazyLock::new(||
                std::env::var_os("REPLAY").is_some() && std::env::var("REPLAY_M2_SIZE_GRID").as_deref() == Ok("1"));
            let grid_on = me.inclusive_routes && !me.bg && *SIZE_GRID;
            let mut grid_counts = [0u64; 7];
            let mut pools: Vec<u32> = Vec::with_capacity(4);
            loop {
                let position = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if position >= cands.len() || expired(until) || pressed() {
                    break;
                }
                let i = order.as_ref().map_or(position, |indices| indices[position]);
                if cands[i].3.len() > 3 && me.newer() {
                    continue;
                }
                let (k, u, s, path, kmax) = &cands[i];
                pools.clear();
                pools.extend(path.iter().map(|&e| me.edges[e as usize].p).filter(|p| ap.contains(p)));
                // skipped where its bound (start units, valued as the search values them) less its least cost cannot
                // beat the best of each changed pool on it: only a bound that composes (proven hops, distinct pools:
                // M2-PROOF F1), with an outward margin. Single `best` lock computes both skip and `bar`.
                let left = me.most(*s, path, *u, floor_c);
                let (skip, min_best) = if pools.is_empty() {
                    (false, f64::INFINITY)
                } else {
                    let b = best.lock().unwrap();
                    let mut all_ge = true;
                    let mut mb = f64::INFINITY;
                    for p in &pools {
                        match b.get(p) {
                            Some(x) => {
                                if x.0 < left {
                                    all_ge = false;
                                }
                                if x.0 < mb {
                                    mb = x.0;
                                }
                            }
                            None => {
                                all_ge = false;
                                mb = f64::NEG_INFINITY;
                            }
                        }
                    }
                    (all_ge, mb)
                };
                if skip {
                    crate::prof::add(1, 1);
                    done.push((i, left));
                    continue;
                }
                // a cycle whose program failed the last k times waits 2^k blocks, 64 at most.
                // Fast path when `me.flop` is empty avoids Vec key allocation and mutex acquisition.
                let flop = FLOP.load(std::sync::atomic::Ordering::Relaxed);
                let has_flop = flop && me.flop_len.load(std::sync::atomic::Ordering::Relaxed) > 0;
                let mut key: Option<Vec<(u32, u8, u8)>> = None;
                let waits = if has_flop {
                    let kvec: Vec<(u32, u8, u8)> = path.iter().map(|&e| (me.edges[e as usize].p, me.edges[e as usize].i, me.edges[e as usize].j)).collect();
                    let w = me.flop.lock().unwrap().get(&kvec).is_some_and(|f| me.blk < f.0);
                    key = Some(kvec);
                    w
                } else {
                    false
                };
                if waits && me.flops[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 32 != 31 {
                    done.push((i, left));
                    continue;
                }
                let ts = Instant::now();
                let bar = floor_c(path) + thresh.max(min_best);
                // at most 20 ms per candidate (m2.conf every: 5 s), and never past the step's end
                let cut = std::cell::Cell::new(false);
                let deadline = until.map(|u| u.min(ts + std::time::Duration::from_millis(if every() { 5000 } else { 20 })));
                let per_eth = me.per(*s);
                let pre = if !pools.is_empty() && per_eth > 0.0 && !me.needs_fallback(path) {
                    me.pretest_cycle(&m, g, path, bar * per_eth, &mut cache.m_pre)
                } else {
                    None
                };
                let audit_pre = if let Some((pg, reason)) = pre {
                    me.mpre_stat[reason].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let do_audit = me.mpre_tick.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 64 == 63;
                    if !do_audit {
                        crate::prof::add(2, 1);
                        done.push((i, (pg / per_eth - floor_c(path)).min(left)));
                        continue;
                    }
                    me.mpre_stat[5].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Some((pg, reason))
                } else {
                    None
                };
                let pricing_bar = if pools.is_empty() { f64::NEG_INFINITY } else { bar };
                (crate::prof::add(0, 1), crate::prof::add(3, (*k > 0) as u64));
                let mut o = me.exact(&m, &alts, g, *s, path, *kmax, gas, Some(cost), pricing_bar, deadline.map(|d| (d, &cut)));
                if grid_on && path.len() <= 3 && (me.needs_fallback(path) || path.iter().any(|&e| {
                    let p = me.edges[e as usize].p;
                    !me.a2(g, p) || matches!(g.pools[p as usize].fam, Fam::Dodo | Fam::Dodo1)
                })) {
                    grid_counts[0] += 1;
                    let initial = me.initial_size(*s).saturating_to::<u128>();
                    let max = kmax.min(fl(U256::from(initial)) * 1e15) as u128;
                    let mut score = o.as_ref().and_then(|p| grid_net(p, held));
                    let mut unavailable = false;
                    let stopped = || expired(deadline) || pressed();
                    let full = visit_size_grid(initial, max, |x| {
                        if stopped() { return false; }
                        let failures = || u64::from(m.fails.get()) + alts.iter().map(|a| u64::from(a.fails.get())).sum::<u64>();
                        let before = failures();
                        let mut amounts = vec![x];
                        let mut missing_info = false;
                        for &e in path {
                            if stopped() { return false; }
                            let ed = &me.edges[e as usize];
                            let Some(f) = me.info.get(&ed.p) else { missing_info = true; break };
                            let Some(y) = quote(&m, &g.pools[ed.p as usize], f, ed.i as usize, ed.j as usize,
                                *amounts.last().unwrap()) else { break };
                            amounts.push(y);
                        }
                        // Keep exact integer comparisons. A one-wei surplus is meaningful above 2^53.
                        if amounts.len() == path.len() + 1 && *amounts.last().unwrap() > x && !stopped() {
                            grid_counts[4] += 1;
                            if let Some(trial) = me.exact_seeded(&m, &alts, g, *s, path, *kmax, gas, Some(cost),
                                pricing_bar, deadline.map(|d| (d, &cut)), Some(amounts), None) {
                                if let Some(net) = grid_net(&trial, held) {
                                    if score.is_none_or(|prior| net > prior) {
                                        score = Some(net);
                                        o = Some(trial);
                                        grid_counts[5] += 1;
                                    }
                                } else if o.is_none() {
                                    // Preserve a diagnostic witness without displacing any earlier result.
                                    o = Some(trial);
                                }
                            }
                        }
                        grid_counts[3] += 1;
                        if missing_info || failures() != before {
                            grid_counts[6] += 1;
                            unavailable = true;
                        }
                        !stopped()
                    });
                    grid_counts[1] += full as u64;
                    grid_counts[2] += (!full) as u64;
                    // Grid completion describes only these input sizes. Certification still needs its independent bound.
                    // A timed-out or missing-state point cannot establish all-candidate coverage.
                    if !full || unavailable { cut.set(true); }
                }
                let o = o.map(|o| Opp { bound: *u, ..o });
                if let Some((pg, reason)) = audit_pre
                    && let Some(ref opp) = o
                    && opp.profit > pg * (1.0 + 1e-9) + 1.0
                {
                    me.mpre_stat[6].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(mut bad) = me.mpre_bad.write() {
                        for &e in path {
                            bad.insert(me.edges[e as usize].p);
                        }
                        me.mpre_has_bad.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    eprintln!("pretest violation (reason {reason}): exact {:.6e} > pre_bound {:.6e} on {:?}", opp.profit, pg, path.iter().map(|&e| me.tag(g, e)).collect::<Vec<_>>());
                }
                let t1 = Instant::now();
                evt[0] += (t1 - ts).as_micros() as u64;
                if flop && !cut.get() && let Some(o) = &o {
                    let ran = !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX;
                    // no plan (2), fails at its bid (4), its simulation failed here or in a context it may land in
                    let failed = o.why == 2 || o.why == 4 || o.why == 0 && (o.gas == u64::MAX || o.gas > 0 && o.prog.is_empty() && !o.rev.is_empty());
                    if waits {
                        me.flops[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        me.flops[3].fetch_add(ran as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                    if failed || (ran && has_flop) {
                        let kvec = key.unwrap_or_else(|| path.iter().map(|&e| (me.edges[e as usize].p, me.edges[e as usize].i, me.edges[e as usize].j)).collect());
                        let mut fl = me.flop.lock().unwrap();
                        if ran {
                            fl.remove(&kvec);
                        } else {
                            if fl.len() >= 300_000 {
                                fl.clear();
                            }
                            let k = fl.get(&kvec).map_or(0, |f| f.1).saturating_add(1).min(6);
                            fl.insert(kvec, (me.blk + (1u64 << k), k));
                            me.flops[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        me.flop_len.store(fl.len(), std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if me.seen_share > 0.0 && path.len() <= 3 && let Some(gs) = o.as_ref().filter(|o| o.why == 0 && o.gas > 0 && o.gas != u64::MAX).map(|o| o.gas) {
                    let mut sn = me.seen.lock().unwrap();
                    // (bounded: learned again within minutes)
                    if sn.len() >= 300_000 {
                        sn.clear();
                    }
                    sn.entry((*s, path.clone())).and_modify(|x| *x = (x.0.min(gs), x.1.saturating_add(1))).or_insert((gs, 1));
                }
                // an executable plan's net raises the best of the changed pools on it: its worst gain in WETH, proven by
                // its own program in every context (`proven_net`), less its costliest run's cost; tried only where it
                // could raise one
                let priced = o.as_ref().filter(|o| o.why == 0 && !o.prog.is_empty() && o.gas > 0 && o.gas != u64::MAX && o.per > 0.0).map(|o| (o.x, o.worst / o.per - o.cost));
                let could_raise = priced.is_some_and(|p| {
                    p.1 > thresh && !pools.is_empty() && {
                        let b = best.lock().unwrap();
                        pools.iter().any(|q| b.get(q).is_none_or(|x| p.1 > x.0 || p.1 == x.0 && path.len() < x.2.len()))
                    }
                });
                let mut o = o;
                let sure = if proof_fifo() && !me.bg {
                    o.as_mut().and_then(|o| {
                        o.fifo_net_tenths = exact_net(o);
                        o.fifo_net_tenths.map(fifo_lower_net)
                    })
                } else { o.as_ref().filter(|_| could_raise).and_then(|o| proven_net(o, held)) };
                let t2 = Instant::now();
                evt[1] += (t2 - t1).as_micros() as u64;
                // Update `best` (when `sure > thresh`) and read `rest` in a single lock acquisition.
                let (has_rest, l) = if pools.is_empty() {
                    (false, f64::INFINITY)
                } else {
                    let mut b = best.lock().unwrap();
                    if let Some(net) = sure.filter(|&net| net > thresh) {
                        for &p in &pools {
                            // a tie goes to the shorter cycle
                            if b.get(&p).is_none_or(|x| net > x.0 || net == x.0 && path.len() < x.2.len()) {
                                b.insert(p, (net, *s, path.clone(), o.as_ref().unwrap().x));
                            }
                        }
                    }
                    let mut any_rest = false;
                    let mut all_gt = true;
                    let mut min_r = f64::INFINITY;
                    for p in &pools {
                        match b.get(p) {
                            Some(x) if !proof_fifo() && !me.inclusive_routes && x.1 == *s && x.2 == *path => {}
                            x => {
                                any_rest = true;
                                let v = x.map_or(f64::NEG_INFINITY, |x| x.0);
                                if v <= thresh {
                                    all_gt = false;
                                }
                                if v < min_r {
                                    min_r = v;
                                }
                            }
                        }
                    }
                    (any_rest, if all_gt { min_r } else { f64::INFINITY })
                };
                // a priced input nets at most its priced net (its proven net is under it), which is at most the
                // threshold or the best of each pool it did not raise: never above `l`
                let x0 = o.as_ref().map(|o| o.x0);
                // A rival priced at a different start/size can still beat a rounded margin.
                // Retain that integer point in the residual unless the exact witness currently wins
                // every anchor on its path. All displaced exact winners are compared again at completion.
                let inc = if proof_fifo() && !me.bg {
                    o.as_ref().filter(|o| o.fifo_net_tenths.is_some() && {
                        let b = best.lock().unwrap();
                        !pools.is_empty() && pools.iter().all(|p| b.get(p).is_some_and(|w|
                            w.1 == *s && w.2 == *path && w.3 == o.x && Some(w.0) == sure))
                    }).map(|o| o.x)
                } else { priced.map(|p| p.0) };
                // the least any input costs: the cycle's floor, or its own measured one (A6, where on)
                let gc = floor_c(path).max(o.as_ref().map_or(0.0, |o| o.floor));
                let r = if cut.get() {
                    1
                } else if pools.is_empty() || !has_rest {
                    5
                } else if me.nocert {
                    12
                } else if !l.is_finite() {
                    pend.push((i, x0, inc, left, gc));
                    11
                } else {
                    me.certify(&m, g, *s, path, x0, inc, l, gc, deadline)
                };
                evt[2] += t2.elapsed().as_micros() as u64;
                if r == 4 {
                    me.left(g, path, inc.is_some());
                }
                // (one cut short, by its time or the step's, was not evaluated: its pools wait for it; before run 235
                // it counted as seen, and a pool could send with a candidate unfinished)
                if r != 1 {
                    done.push((i, if r == 2 || r == 3 { l.min(left) } else { left }));
                }
                me.nd[r].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                n[*k as usize][0] += 1;
                let us = ts.elapsed().as_micros() as u64;
                n[*k as usize][1] += us;
                if let Some(cb) = cls.as_ref().and_then(|v| v.get(i)).copied() {
                    crate::prof::add(6, us);
                    if cb & 1 != 0 {
                        (crate::prof::add(4, 1), crate::prof::add(5, us));
                    }
                    // (an all-native cycle's trade, one in 4: inside every hop's current tick range, or crossing one)
                    if cb & 2 != 0 && let Some(op) = o.as_ref() {
                        crate::prof::add(7, 1);
                        if crate::prof::NATIVE_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 4 == 0 {
                            let (mut a, mut crossed) = (Some(op.x), false);
                            for &e in path.iter() {
                                let (ed, Some(x)) = (&me.edges[e as usize], a) else { break };
                                let (pl, f) = (&g.pools[ed.p as usize], me.info.get(&ed.p).copied().unwrap_or_default());
                                crossed |= !cl_ticks(&m, pl, &f, ed.i == 0, x).is_empty();
                                a = quote(&m, pl, &f, ed.i as usize, ed.j as usize, x);
                            }
                            if a.is_some() {
                                (crate::prof::add(8, 1), crate::prof::add(9, crossed as u64));
                            }
                        }
                    }
                }
                if path.len() <= 3 {
                    let mut fkey = [path.len() as u32, 0, 0, 0];
                    for (idx, &e) in path.iter().enumerate() {
                        fkey[idx + 1] = e;
                    }
                    let v = loc_fam.entry(fkey).or_default();
                    *v = [v[0] + 1, v[1] + us, v[2] + o.is_none() as u64, v[3] + o.as_ref().is_some_and(|o| o.gas > 0) as u64];
                    let share = us / path.len() as u64;
                    for &e in path.iter() {
                        let v = loc_pool.entry(me.edges[e as usize].p).or_default();
                        *v = [v[0] + 1, v[1] + share];
                    }
                }
                if us > 5_000 {
                    slow.extend(path.iter().map(|&e| (me.edges[e as usize].p, us)));
                }
                if let Some(o) = o {
                    if o.profit.max(o.real) > *u {
                        viol.push((o.path.clone(), *u, o.profit.max(o.real), o.x));
                    }
                    out.push((*k, o, t0.elapsed().as_micros() as u64));
                }
            }
            if grid_counts[0] > 0 {
                eprintln!("size-grid {} candidates {} full {} interrupted {} points {} gross_positive {} improved_verified {} unknown_points {}",
                    h.n, grid_counts[0], grid_counts[1], grid_counts[2], grid_counts[3], grid_counts[4], grid_counts[5], grid_counts[6]);
            }
            if !loc_fam.is_empty() {
                let mut ef = me.evfam.lock().unwrap();
                for (fkey, add) in loc_fam {
                    let len = fkey[0] as usize;
                    let key = fkey[1..1 + len].iter().map(|&e| me.tag(g, e)).collect::<Vec<_>>().join(">");
                    let v = ef.entry(key).or_default();
                    for j in 0..4 {
                        v[j] += add[j];
                    }
                }
            }
            if !loc_pool.is_empty() {
                let mut ep = me.evpool.lock().unwrap();
                for (p, add) in loc_pool {
                    let v = ep.entry(p).or_default();
                    v[0] += add[0];
                    v[1] += add[1];
                }
            }
            if let Some(samples) = &m.solver {
                let mut sb = samples.borrow_mut();
                for (count, n) in me.solver_samples.iter().zip(sb.counts) {
                    count.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
                sb.counts = [0, 0];
            }
            if let Some(reverts) = &m.rejected_hops {
                let reverts = reverts.borrow();
                let hits = reverts.hits;
                if reverts.verify_every > 0 {
                    eprintln!("revert-verify {} checked {} mismatches {}", h.n, reverts.verified[0], reverts.verified[1]);
                }
                if hits > 0 && std::env::var_os("REPLAY_M2_REVERT_COUNTS").is_some() {
                    eprintln!("revert-sample-hits {} {}", h.n, hits);
                }
            }
            let verify = m.raw_reveals.as_ref().is_some_and(|t| t.borrow().verify_every > 0);
            if *RAW_REVEALS && (verify || std::env::var_os("REPLAY_M2_RAW_REVEAL_COUNTS").is_some()) {
                let (mut counts, mut helpers, mut verified) = ([0u64; 3], [0u64; 3], [0u64; 4]);
                for mirror in std::iter::once(&m).chain(alts.iter()) {
                    if let Some(table) = &mirror.raw_reveals {
                        let table = table.borrow();
                        for (n, add) in counts.iter_mut().zip(table.counts) { *n += add; }
                        for (n, add) in helpers.iter_mut().zip(table.helpers) { *n += add; }
                        for (n, add) in verified.iter_mut().zip(table.verified) { *n += add; }
                    }
                }
                eprintln!("raw-reveals {} hit {} miss {} stored {} helper_hit {} helper_miss {} helper_stored {}",
                    h.n, counts[0], counts[1], counts[2], helpers[0], helpers[1], helpers[2]);
                if verify {
                    eprintln!("raw-verify {} checked {} mismatches {} helper_checked {} helper_mismatches {}",
                        h.n, verified[0], verified[1], verified[2], verified[3]);
                }
            }
            cache.memo = m.memo.borrow_mut().take().unwrap_or_default();
            cache.solver = m.solver.take().map(|s| s.into_inner()).unwrap_or_default();
            cache.memo32 = std::mem::take(&mut *m.memo32.borrow_mut());
            cache.memo_tf = std::mem::take(&mut *m.memo_tf.borrow_mut());
            cache.memo_metric = std::mem::take(&mut *m.memo_metric.borrow_mut());
            cache.fees = std::mem::take(&mut *m.fees.borrow_mut());
            cache.raised = std::mem::take(&mut *m.raised.borrow_mut());
            let mut fx = Fetch::of(&m);
            alts.iter().for_each(|a| fx.add(Fetch::of(a)));
            (out, n, fx, viol, done, slow, evt, pend)
        });
        let mut seen: Vec<Option<f64>> = vec![None; cands.len()];
        let (mut out, mut n, mut fx, mut viol) = (vec![], [[0u64; 2]; 3], Fetch::default(), vec![]);
        let (mut slow, mut evt, mut pend) = (vec![], [0u64; 3], vec![]);
        for (o, k, f, v, d, sl, et, pd) in res {
            pend.extend(pd);
            slow.extend(sl);
            (0..3).for_each(|i| evt[i] += et[i]);
            d.into_iter().for_each(|(i, v)| seen[i] = Some(v));
            out.extend(o);
            for a in 0..3 {
                n[a][0] += k[a][0];
                n[a][1] += k[a][1];
            }
            fx.add(f);
            viol.extend(v);
        }
        ((out, n, fx, viol, slow, evt), seen, pend)
    }

    /// The certificates `evaluate` deferred, once its batch is done: each candidate against the least bar now of its changed
    /// pools (not those it is the incumbent of), an incumbent's net or else the threshold, where its bound is above that. On
    /// M2's threads until `until`. Returns the CPU time (us).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn certify_deferred(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, until: Option<Instant>, cands: &[(u8, f64, u32, Vec<u32>, f64)], pend: &[Pend], vals: &mut [Option<f64>], ap: &HashSet<u32>, best: &std::sync::Mutex<HashMap<u32, (f64, u32, Vec<u32>, U256)>>) -> u64 {
        let b = best.lock().unwrap().clone();
        let jobs: Vec<(usize, Option<U256>, Option<U256>, f64, f64, f64)> = pend
            .iter()
            .filter_map(|&(i, x0, inc, left, gc)| {
                let (_, _, s, path, _) = &cands[i];
                let l = path.iter().map(|&e| self.edges[e as usize].p).filter(|p| ap.contains(p)).filter_map(|p| match b.get(&p) {
                    Some(x) if !proof_fifo() && !self.inclusive_routes && x.1 == *s && x.2 == *path => None,
                    x => Some(x.map_or(self.thresh, |x| x.0)),
                }).fold(f64::INFINITY, f64::min);
                (l.is_finite() && left > l).then_some((i, x0, inc, left, l, gc))
            })
            .collect();
        if jobs.is_empty() {
            return 0;
        }
        let (rs, _) = par_until(&jobs, self.eval, g, rpc, h, ctx, &self.code, true, Stop { until, head: None, cut: true, idle: false,local_only:false }, |m, &(i, x0, inc, _, l, gc)| {
            let (t, (_, _, s, path, _)) = (Instant::now(), &cands[i]);
            // (one a quote past `until` left unfinished is cut, whatever it returned)
            let r = self.certify(m, g, *s, path, x0, inc, l, gc, until);
            if r == 4 {
                self.left(g, path, inc.is_some());
            }
            (if m.late.get() { 1 } else { r }, t.elapsed().as_micros() as u64)
        });
        let mut us = 0;
        for (&(i, _, _, left, l, _), r) in jobs.iter().zip(rs) {
            let Some((r, t)) = r else { continue };
            us += t;
            self.nd[r].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if r == 2 || r == 3 {
                vals[i] = Some(l.min(left));
            }
        }
        us
    }

    /// The evaluations' plans into the step (send flags from the pools' completed lengths), with their stats and the
    /// bound violations they show.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn collect(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, outs: Vec<Evald>, lvl: &HashMap<u32, usize>, best: &HashMap<u32, (f64, u32, Vec<u32>, U256)>, st: &mut Step) {
        for (out, n, fx, viol, sl, evt) in outs {
        (0..3).for_each(|i| st.evt[i] += evt[i]);
        // each pool of an evaluation over 5 ms: slow.tsv with x0e 254
        st.slow.extend(sl.into_iter().map(|(p, us)| (p, 0, 0, us, 254)));
        for k in 0..3 {
            st.evaluated += n[k][0] as usize;
            st.ev[k][0] += n[k][0];
            st.ev[k][1] += n[k][1];
        }
        for (k, mut o, t) in out {
            o.at = t;
            if o.gas > 0 {
                st.sim[if o.gas == u64::MAX { 1 } else { 0 }] += 1;
                st.sim[2] += o.sim_us;
            }
            if o.eth > o.cost && (st.first == 0 || t < st.first) {
                st.first = t;
            }
            // sent only through a changed pool whose cycles up to 3 edges were all searched (and evaluated or ruled out)
            // sent only as the proven best of a changed pool whose cycles up to 3 edges were all resolved: its incumbent (that
            // start and that cycle)
            o.send = self.may_send(&o, lvl, best);
            // bounds v1 must hold: an exact gross above a cycle's v1 bound is a bug in the bound
            if o.profit > 0.0 && o.path.len() <= 3 {
                let es: Option<Vec<u32>> = o.path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect();
                if let Some(es) = es.filter(|es| es.iter().any(|&e| self.fx[e as usize].cf.is_some()) && distinct(&self.edges, es)) {
                    let u = gain(self.cf_bound(&es));
                    if o.profit.max(o.real) > u * (1.0 + 1e-9) + 1.0 {
                        st.cf[2] += 1;
                        let why = self.why_hop(g, rpc, h, ctx, &es, o.x, true);
                        st.cf_viol.push((o.path.clone(), u, o.profit.max(o.real), why));
                    }
                }
            }
            st.found[k as usize] += 1;
            st.opps.push(o);
        }
        st.fetch.add(fx);
        // a search bound below an exact profit: which hop broke its edge bound
        for (path, u, pf, x) in viol {
            let es: Option<Vec<u32>> = path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect();
            let why = es.map_or_else(|| String::from("edges gone"), |es| self.why_hop(g, rpc, h, ctx, &es, x, false));
            st.viol.push((path, u, pf, why));
        }
    }
    }

    /// Exhaustive check of a step (M2-PROOF.md, section 6): every cycle through the changed pools, enumerated with no
    /// bound at all (up to 20M search steps per start token) and evaluated exactly in the step's context. Returns the
    /// cycles, whether enumeration was cut, the best net profit (wei) with its cycle, and every cycle whose exact gross
    /// profit is above the search's bound for it (path, bound, profit).
    #[allow(clippy::type_complexity)]
    pub fn exhaustive(&self, g: &Graph, rpc: &Rpc, h: Hdr, ctx: Hdr, changed: &[u32], l1u: f64) -> (usize, bool, Option<(f64, Vec<(u32, u8, u8)>)>, Vec<(Vec<(u32, u8, u8)>, f64, f64)>) {
        let es: Vec<u32> = changed.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (mut cands, _, mut cut, _) = self.cycles(&es, &|_| f64::NEG_INFINITY, false, 5_000_000);
        cands.retain(|c| !c.2.iter().any(|&e| self.frozen.contains(&self.edges[e as usize].p)));
        // the 5,000 largest bounds valued in wei (more: the audit is cut)
        cands.sort_by(|a, b| (b.0 / self.per(b.1).max(1e-300)).total_cmp(&(a.0 / self.per(a.1).max(1e-300))));
        cut |= cands.len() > 5_000;
        cands.truncate(5_000);
        let gas = |hops: usize| (60_000 + 150_000 * hops as u64) as f64 * h.fee as f64 + l1u * 16.0 * 400.0;
        let cost = |used: u64, prog: &[u8]| used as f64 * h.fee as f64 * crate::exec::FEE_CAP + crate::exec::l1_cost_hi(prog, l1u);
        let (next, me, code) = (std::sync::atomic::AtomicUsize::new(0), self, &self.code);
        let (gas, cost, cands_ref) = (&gas, &cost, &cands);
        #[allow(clippy::type_complexity)]
        let outs: Vec<(Option<(f64, Vec<(u32, u8, u8)>)>, Vec<(Vec<(u32, u8, u8)>, f64, f64)>)> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..me.eval)
                .map(|_| {
                    let next = &next;
                    kid(sc, move || {
                        let mut m = Mirror::new(g, rpc, h, code);
                        (m.defer, m.ctx) = (true, ctx);
                        let alts = rollovers(g, rpc, h, code, &m);
                        let (mut best, mut viol): (Option<(f64, Vec<(u32, u8, u8)>)>, Vec<_>) = (None, vec![]);
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some((u, s, path, kmax)) = cands_ref.get(i) else { break };
                            let Some(o) = me.exact(&m, &alts, g, *s, path, *kmax, gas, Some(cost), f64::NEG_INFINITY, None) else { continue };
                            let pf = o.profit.max(o.real);
                            if pf > *u {
                                viol.push((o.path.clone(), *u, pf));
                            }
                            // bounds v1 over every cycle of the audit, pruned or not (logged with the bound negated)
                            if path.len() <= 3 && o.profit > 0.0 && path.iter().any(|&e| me.fx[e as usize].cf.is_some()) && distinct(&me.edges, path) {
                                let u1 = gain(me.cf_bound(path));
                                if pf > u1 * (1.0 + 1e-9) + 1.0 {
                                    viol.push((o.path.clone(), -u1, pf));
                                }
                            }
                            let net = o.eth - o.cost;
                            if o.gas > 0 && o.gas != u64::MAX && best.as_ref().is_none_or(|b| net > b.0) {
                                best = Some((net, o.path));
                            }
                        }
                        (best, viol)
                    })
                })
                .collect();
            hs.into_iter().map(|x| x.join().unwrap()).collect()
        });
        let mut best: Option<(f64, Vec<(u32, u8, u8)>)> = None;
        let mut viol = vec![];
        for (b, v) in outs {
            if let Some(b) = b.filter(|b| best.as_ref().is_none_or(|x| b.0 > x.0)) {
                best = Some(b);
            }
            viol.extend(v);
        }
        (cands.len(), cut, best, viol)
    }

    /// Units of token s per wei at its price (0: unpriced).
    /// A path's composed bound with each edge's bounds v1 where it has one (its edge bound elsewhere).
    fn cf_bound(&self, path: &[u32]) -> Bd {
        path.iter().fold(ID, |b, &e| {
            let ed = &self.edges[e as usize];
            then(b, self.fx[e as usize].cf.map_or_else(|| eb(ed), |v| Bd { c: v[0], r: v[1], k: v[3].min(ed.k), q: dn(v[2] / up(v[1])) }))
        })
    }

    fn lacks_bound(&self, e: u32) -> bool {
        let ed = &self.edges[e as usize];
        self.inclusive_routes && (!ed.pv || self.per(ed.a) == 0.0 || self.per(ed.b) == 0.0)
    }

    fn needs_fallback(&self, path: &[u32]) -> bool {
        self.inclusive_routes && path.iter().any(|&e| self.lacks_bound(e))
    }

    fn per(&self, s: u32) -> f64 {
        self.price.get(s as usize).filter(|&&p| p > 0.0).map_or(0.0, |p| 1.0 / p)
    }

    /// A cycle's gross at most (start units) from its edges' pieces (E12): an edge pays at most the least of its bound
    /// and its pieces' line at that input (`piece_line`: their tangent where the input is split best among them, so the
    /// most they pay over every split, each piece's own curvature in), and their constant plus caps. Each is concave and
    /// nondecreasing in its input, so along distinct pools the cycle's output is concave in its input and a golden-section
    /// search brackets the gain's maximum; in the bracket [a, b] the gain is at most the largest seen plus b - a (the
    /// output does not fall). Reviewed 2026-11-11. (Run 226: the one-piece bound stood 100 to 7,000 times over the exact
    /// gain of the cycles evaluated most: thin top ranges, and return hops that lose. Run 229: the pieces at their top
    /// rates, with no curvature, stood 5 times over where a thin first range bends by more than the cycle's margin.)
    fn piece_gain(&self, path: &[u32]) -> f64 {
        self.piece_gain_within(path, 0.0)
    }

    /// `piece_gain`, its search stopped once the bracket is under `tol` (start units): the bound is then at most `tol`
    /// looser, never lower (the bracket's width is added all the same). The candidate stage asks a thousandth of the
    /// candidate's own bar: 60 golden-section steps (180 piece lines a 3-hop cycle) were 1.7-3.1 s of steps a minute,
    /// 2026-11-19.
    fn piece_gain_within(&self, path: &[u32], tol: f64) -> f64 {
        self.piece_gain_bar(path, tol, f64::NEG_INFINITY)
    }

    /// `piece_gain_within`, returning early as soon as the sound bracket upper bound proves gain `<= bar`
    /// (zero allocations for cycles of up to 4 hops via precomputed `self.kinks`).
    fn piece_gain_bar(&self, path: &[u32], tol: f64, bar: f64) -> f64 {
        let mut stack = [(ID, None, None); 4];
        let heap;
        let fs: &[(Bd, Option<(&Prof, &[Kink])>, Option<f64>)] = if path.len() <= 4 {
            for (slot, &e) in stack.iter_mut().zip(path) {
                *slot = self.piece_hop(e);
            }
            &stack[..path.len()]
        } else {
            heap = path.iter().map(|&e| self.piece_hop(e)).collect::<Vec<_>>();
            &heap
        };
        piece_gain_bar_hops(fs, tol, bar)
    }

    /// Lazily compute a tighter, single-context (`m.ctx`) upper bound for edge `e` (without rollover widening)
    /// once per worker per step. Returns `None` if no tighter sound bound is available at `m.ctx`.
    fn m_pre_edge(&self, m: &Mirror, g: &Graph, e: u32, cache: &mut FxMap<u32, Option<MPre>>) -> bool {
        if let Some(v) = cache.get(&e) {
            return v.is_some();
        }
        let res = (|| -> Option<MPre> {
            let ed = &self.edges[e as usize];
            if !ed.live || self.blocked.contains(&e) || self.unmodelled.contains(&e) {
                return None;
            }
            if self.mpre_has_bad.load(std::sync::atomic::Ordering::Relaxed)
                && self.mpre_bad.read().ok().is_some_and(|b| b.contains(&ed.p))
            {
                return None;
            }
            let f = self.info.get(&ed.p)?;
            if !f.port {
                return None;
            }
            let pool = &g.pools[ed.p as usize];
            let fx = &self.fx[e as usize];
            let f0 = m.fails.get();
            // 1) Clock-reading ported edges whose stored bound/pieces were widened over rollover contexts:
            //    evaluate `ports::shape` (or proven `reverts_all`) at `m.ctx` alone.
            let mut m_bd: Option<Bd> = None;
            let mut m_prof: Option<(Prof, Vec<Kink>, f64)> = None;
            let mut tighter = false;
            if fx.read & 1 != 0 && (!crate::ports::revm_quoted(pool) || fx.aud) {
                if fx.cf.is_some() {
                    match crate::ports::shape(m, pool, ed.i as usize, ed.j as usize) {
                        Some((v, p)) => {
                            if m.fails.get() == f0
                                && v[..3].iter().all(|z| z.is_finite())
                                && v[1] > 0.0
                                && v[2] >= 0.0
                                && (!self.strict || crate::ports::frame_ok(m, pool))
                            {
                                let mut bd = Bd { c: v[0], r: v[1], k: ed.k.min(v[3]), q: dn(v[2] / up(v[1])) };
                                let pr = match p {
                                    Some(pr) => pr,
                                    None if self.prof.contains_key(&e) => crate::ports::pieces(m, pool, ed.i as usize, ed.j as usize),
                                    None => None,
                                };
                                if m.fails.get() == f0 {
                                    if let Some(pr) = pr {
                                        let ks = pr.1.iter().fold(pr.0, |a, x| up(a + x[2]));
                                        bd.k = bd.k.min(ks);
                                        let kk = kinks(&pr.1);
                                        if self.prof.get(&e).is_none_or(|old| old != &pr) {
                                            tighter = true;
                                        }
                                        m_prof = Some((pr, kk, ks));
                                    }
                                    let base = self.piece_hop(e).0;
                                    if bd.r < base.r || bd.c < base.c || bd.k < base.k || bd.q > base.q {
                                        tighter = true;
                                    }
                                    m_bd = Some(bd);
                                }
                            }
                        }
                        None => {
                            if m.fails.get() == f0 && crate::ports::reverts_all(m, pool, ed.i as usize, ed.j as usize) && m.fails.get() == f0 {
                                return Some(MPre::Zero);
                            }
                        }
                    }
                } else if crate::ports::reverts_all(m, pool, ed.i as usize, ed.j as usize) && m.fails.get() == f0 {
                    return Some(MPre::Zero);
                }
            }
            // 2) Concave `c == 0` port edges: cap linear slope by exact `m.ctx` spot rate (`out(x) <= s0 * SAFE * x`).
            let cur_bd = m_bd.unwrap_or_else(|| self.piece_hop(e).0);
            let mut spot_cap: Option<f64> = None;
            if cur_bd.c == 0.0
                && !crate::ports::revm_quoted(pool)
                && crate::ports::spot(pool)
                && !matches!(pool.fam, Fam::Dodo | Fam::Dodo1)
            {
                let f1 = m.fails.get();
                if let Some(s0) = crate::ports::slope_port(m, pool, ed.i as usize, ed.j as usize, U256::ZERO).flatten() {
                    if m.fails.get() == f1 && s0.is_finite() && s0 >= 0.0 {
                        let sr = up(s0 * SAFE);
                        if sr < cur_bd.r {
                            spot_cap = Some(sr);
                            tighter = true;
                        }
                    }
                } else if m.fails.get() == f1 && crate::ports::reverts_all(m, pool, ed.i as usize, ed.j as usize) && m.fails.get() == f1 {
                    return Some(MPre::Zero);
                }
            }
            tighter.then_some(MPre::Bound(cur_bd, m_prof, spot_cap))
        })();
        let hit = res.is_some();
        cache.insert(e, res);
        hit
    }

    /// Sound single-context (`m.ctx`) pre-test for a cycle before calling `exact()` (`solve()`).
    /// Returns `Some((pre_gain, reason))` whenever at least one hop has a tighter `m.ctx` bound and the composed
    /// `m.ctx` upper bound proves `exact_gain(m) <= sbar` (`reason`: 1=zero, 2=spot_prod, 3=curve, 4=pieces).
    fn pretest_cycle(&self, m: &Mirror, g: &Graph, path: &[u32], sbar: f64, cache: &mut FxMap<u32, Option<MPre>>) -> Option<(f64, usize)> {
        if path.is_empty() || !distinct(&self.edges, path) {
            return None;
        }
        let mut any = false;
        for &e in path {
            if self.m_pre_edge(m, g, e, cache) {
                any = true;
            }
        }
        if !any {
            return None;
        }
        self.mpre_stat[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let bar = sbar.max(0.0);
        // Fast check 1: any hop proven to revert for all inputs at `m.ctx` -> exact gain is 0.
        for &e in path {
            if matches!(cache.get(&e), Some(Some(MPre::Zero))) {
                return Some((0.0, 1));
            }
        }
        let build_hop = |e: u32| -> (Bd, Option<(&Prof, &[Kink])>, Option<f64>) {
            match cache.get(&e).and_then(|v| v.as_ref()) {
                Some(MPre::Bound(bd, pm, sc)) => {
                    let pr = match pm {
                        Some((p, kk, _)) => Some((p, kk.as_slice())),
                        None => self.prof.get(&e).zip(self.kinks.get(&e)).map(|(p, x)| (p, x.0.as_slice())),
                    };
                    let k = bd.k.min(pr.map_or(f64::INFINITY, |(p, _)| p.1.iter().fold(p.0, |a, x| up(a + x[2]))));
                    (Bd { k, ..*bd }, pr, *sc)
                }
                _ => self.piece_hop(e),
            }
        };
        let mut stack = [(ID, None, None); 4];
        let heap;
        let fs: &[(Bd, Option<(&Prof, &[Kink])>, Option<f64>)] = if path.len() <= 4 {
            for (slot, &e) in stack.iter_mut().zip(path) {
                *slot = build_hop(e);
            }
            &stack[..path.len()]
        } else {
            heap = path.iter().map(|&e| build_hop(e)).collect::<Vec<_>>();
            &heap
        };
        pretest_hops(fs, bar)
    }

    /// Edge e as `piece_gain` takes it: its bound (its curve where it has one) under its pieces' constant plus caps, and
    /// its pieces with their precomputed kinks.
    fn piece_hop(&self, e: u32) -> (Bd, Option<(&Prof, &[Kink])>, Option<f64>) {
        let (ed, p) = (&self.edges[e as usize], self.prof.get(&e));
        let b = self.fx[e as usize].cf.map_or_else(|| eb(ed), |v| Bd { c: v[0], r: v[1], k: v[3].min(ed.k), q: dn(v[2] / up(v[1])) });
        let ks = self.kinks.get(&e);
        let k = b.k.min(ks.map_or(f64::INFINITY, |x| x.1));
        (Bd { k, ..b }, p.zip(ks).map(|(p, x)| (p, x.0.as_slice())), None)
    }

    /// `graph opttest`: a cycle's `piece_gain` against its exact quotes: each hop's bound, curve and pieces, the bounds' and
    /// the exact rates at a tiny input, then at inputs around the exact optimum each hop's exact output against its bound
    /// (b) and against what `piece_gain` takes it to pay (p).
    pub fn piece_report(&self, m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)]) {
        let es: Vec<u32> = path.iter().filter_map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect();
        if es.len() != path.len() {
            return println!("  piece report: an edge is missing");
        }
        let hops: Vec<_> = es.iter().map(|&e| self.piece_hop(e)).collect();
        let comp = gain(es.iter().fold(ID, |b, &e| then(b, eb(&self.edges[e as usize]))));
        println!("  piece_gain {:.6e} composed gain {comp:.6e} cf gain {:.6e}", self.piece_gain(&es), gain(self.cf_bound(&es)));
        for (&e, h) in es.iter().zip(&hops) {
            let ed = &self.edges[e as usize];
            println!("  edge {e} {} -> {} {ed:?} -> Bd {:?} cf {:?} prof {:?}", self.tok[ed.a as usize], self.tok[ed.b as usize], h.0, self.fx[e as usize].cf, self.prof.get(&e));
        }
        let chain = |x: f64| -> Option<Vec<f64>> {
            let (mut v, mut a) = (vec![x], U256::from(x as u128));
            for &(p, i, j) in path {
                a = quote(m, &g.pools[p as usize], info.get(&p)?, i as usize, j as usize, a)?;
                v.push(fl(a));
            }
            Some(v)
        };
        let ex = |x: f64| chain(x).map_or(f64::NEG_INFINITY, |v| v[path.len()] - x);
        let pc = |x: f64| hops.iter().fold(x, |z, h| piece_out(h, z)) - x;
        let best = |f: &dyn Fn(f64) -> f64| {
            let mut x = (40..=300).map(|e| 10f64.powf(e as f64 / 10.0)).max_by(|a, b| f(*a).total_cmp(&f(*b))).unwrap_or(1.0);
            for k in 0..60 {
                let h = 1.0 + 0.3 * 0.9f64.powi(k);
                x = [x / h, x, x * h].into_iter().max_by(|a, b| f(*a).total_cmp(&f(*b))).unwrap_or(x);
            }
            x
        };
        let (xs, xp) = (best(&ex), best(&pc));
        println!("  exact optimum x {xs:.6e} gain {:.6e}; pieces' optimum x {xp:.6e} gain {:.6e} ({:.4}x)", ex(xs), pc(xp), pc(xp) / ex(xs));
        if let Some(v) = chain(xs * 1e-3) {
            let (mut pb, mut px) = (1.0, 1.0);
            for (n, h) in hops.iter().enumerate() {
                let (rb, rx) = (piece_out(h, v[n]) / v[n], v[n + 1] / v[n]);
                (pb, px) = (pb * rb, px * rx);
                println!("    rate of hop {n} at {:.3e}: bound {rb:.9e} exact {rx:.9e} ratio {:.9}", v[n], rb / rx);
            }
            println!("    rate product: bound {pb:.9} exact {px:.9}");
        }
        for f in [1e-2, 0.1, 0.5, 1.0, 2.0, 4.0, 10.0, 100.0, 1e3, xp / xs] {
            let x = xs * f;
            let Some(v) = chain(x) else {
                println!("    x {x:.4e}: exact reverts");
                continue;
            };
            let mut s = format!("    x {x:.4e} ({f:.3}x): exact gain {:.4e}", v[path.len()] - x);
            for (n, h) in hops.iter().enumerate() {
                s += &format!(" | hop {n} in {:.4e} out {:.4e} b/out {:.4} p/out {:.4}", v[n], v[n + 1], at(h.0.c, h.0.r, h.0.k, h.0.q, v[n]) / v[n + 1], piece_out(h, v[n]) / v[n + 1]);
            }
            println!("{s} | pieces' gain {:.4e}", pc(x));
        }
    }

    /// Every simple cycle of at most `hops` edges through an anchor edge (a changed pool's), holding an exotic edge where
    /// required, whose summed excess exceeds its gas floor `fl` (wei): any cycle that can pay its floor does (M2-PROOF.md
    /// section 8); with `prune` false every such cycle without the excess test (the audit). Each with its composed bound
    /// from every start token on it (a token at least `start_wei` wide): (bound in start units, start, edges from the
    /// start, capacity). Also the search steps used and whether `quota` cut it.
    #[allow(clippy::type_complexity)]
    fn cycles(&self, anchors: &[u32], fl: &(dyn Fn(usize) -> f64 + Sync), prune: bool, quota: u64) -> (Vec<(f64, u32, Vec<u32>, f64)>, u64, bool, f64) {
        let mut by: HashMap<u32, Vec<u32>> = HashMap::new();
        for &e in anchors {
            if self.gx.get(e as usize).is_some_and(|&x| x > f64::NEG_INFINITY) {
                by.entry(self.edges[e as usize].a).or_default().push(e);
            }
        }
        let (groups, left): (Vec<(u32, Vec<u32>)>, _) = (by.into_iter().collect(), std::sync::atomic::AtomicU64::new(quota));
        let (mut found, mut level, mut used) = (vec![], f64::INFINITY, 0u64);
        self.heavy.lock().unwrap().clear();
        (*self.kc.lock().unwrap(), *self.dc.lock().unwrap()) = (None, HashMap::new());
        self.ucut.store(false, std::sync::atomic::Ordering::Relaxed);
        if prune && !self.nojoin {
            // the margin join, one length at a time (its work does not grow with the excess above the floor)
            let es: Vec<u32> = groups.iter().flat_map(|g| g.1.iter().copied()).collect();
            let mut cut = false;
            for len in 2..=self.hops {
                let (cs, n, open, ucut) = self.level(&es, len, fl, quota, None);
                (used, cut) = (used + n, cut || !open.is_empty());
                self.ucut.fetch_or(ucut, std::sync::atomic::Ordering::Relaxed);
                found.extend(cs);
            }
            if !cut {
                level = 1.0;
            }
            let cands = found.iter().flat_map(|c| self.starts(c, &|p| fl(p.len()))).collect();
            return (cands, used, cut, level);
        }
        let hot = self.hot_lists(fl(3) / 4.0);
        // the floor raised 10^4, 10^3, 10^2, 10 times, then as is: each pass finds every cycle above its level, so a cut
        // search has found the cycles above the last level it finished (`level`)
        let mut heavy = HashMap::<u32, u64>::new();
        for mult in if prune { vec![1e4, 1e3, 1e2, 1e1, 1.0] } else { vec![1.0] } {
            let flm = |n: usize| fl(n) * mult;
            let (pass, u) = self.pass(&groups, &flm, fl(3), &hot, prune, &left);
            found.extend(pass);
            u.into_iter().for_each(|(e, n)| *heavy.entry(e).or_default() += n);
            if left.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                break;
            }
            level = mult;
        }
        let cut = left.load(std::sync::atomic::Ordering::Relaxed) == 0;
        let mut seen = HashSet::new();
        found.retain(|c| {
            let k = (0..c.len()).min_by_key(|&i| c[i]).unwrap_or(0);
            seen.insert(c[k..].iter().chain(&c[..k]).copied().collect::<Vec<u32>>())
        });
        let cands = found.iter().flat_map(|c| self.starts(c, &|p| if prune { fl(p.len()) } else { f64::NEG_INFINITY })).collect();
        *self.heavy.lock().unwrap() = heavy.into_iter().collect();
        (cands, quota - left.load(std::sync::atomic::Ordering::Relaxed), cut, level)
    }

    /// One pass of `cycles` at the floor `fl`: per anchor tail a, the tables of the most excess one or two more edges back
    /// to a can add, then the walk from each anchor.
    #[allow(clippy::too_many_arguments)]
    fn pass(&self, groups: &[(u32, Vec<u32>)], fl: &(dyn Fn(usize) -> f64 + Sync), base3: f64, hot: &Hot, prune: bool, left: &std::sync::atomic::AtomicU64) -> (Vec<Vec<u32>>, Vec<(u32, u64)>) {
        // a 3-hop search from an anchor whose excess is at most half the base floor: the threshold join (`tri`)
        let joined = |e0: u32| prune && self.hops == 3 && self.gx[e0 as usize] <= base3 / 2.0;
        let (n, next) = (self.tok.len(), std::sync::atomic::AtomicUsize::new(0));
        std::thread::scope(|sc| {
            let hs: Vec<_> = (0..self.eval.min(groups.len()).max(1))
                .map(|_| {
                    let next = &next;
                    kid(sc, move || {
                        // x[0], x[1]: the most excess one edge back to a can add (any / exotic); x[2], x[3]: two edges;
                        // x[4], x[5]: the largest closing capacity (`cap_value`) on one / two edges back to a
                        let (mut x, mut mark, mut touched): ([Vec<f64>; 6], _, _) = (std::array::from_fn(|_| vec![f64::NEG_INFINITY; n]), vec![false; n], vec![]);
                        let (mut out, mut used) = (vec![], vec![]);
                        while let Some((a, es)) = groups.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                            for t in touched.drain(..) {
                                mark[t as usize] = false;
                                x.iter_mut().for_each(|v| v[t as usize] = f64::NEG_INFINITY);
                            }
                            if prune && es.iter().any(|&e0| !joined(e0)) {
                                fn set(x: &mut [Vec<f64>; 6], mark: &mut [bool], touched: &mut Vec<u32>, k: usize, t: u32, v: f64) {
                                    if !std::mem::replace(&mut mark[t as usize], true) {
                                        touched.push(t);
                                    }
                                    x[k][t as usize] = x[k][t as usize].max(v);
                                }
                                for &e in &self.radj[*a as usize] {
                                    let (ed, ge) = (&self.edges[e as usize], self.gx[e as usize]);
                                    if ge > f64::NEG_INFINITY {
                                        set(&mut x, &mut mark, &mut touched, 0, ed.a, ge);
                                        set(&mut x, &mut mark, &mut touched, 4, ed.a, self.cap_value(ed));
                                        if self.exo[e as usize] {
                                            set(&mut x, &mut mark, &mut touched, 1, ed.a, ge);
                                        }
                                    }
                                }
                                for i in 0..touched.len() {
                                    let u = touched[i];
                                    let (x0, x1, k1) = (x[0][u as usize], x[1][u as usize], x[4][u as usize]);
                                    if x0 == f64::NEG_INFINITY {
                                        continue;
                                    }
                                    for &e in &self.radj[u as usize] {
                                        let (ed, ge) = (&self.edges[e as usize], self.gx[e as usize]);
                                        if ge > f64::NEG_INFINITY {
                                            set(&mut x, &mut mark, &mut touched, 2, ed.a, ge + x0);
                                            set(&mut x, &mut mark, &mut touched, 3, ed.a, ge + if self.exo[e as usize] { x0 } else { x1 });
                                            set(&mut x, &mut mark, &mut touched, 5, ed.a, self.cap_value(ed).max(k1));
                                        }
                                    }
                                }
                            }
                            for &e0 in es {
                                let ed = &self.edges[e0 as usize];
                                let g0 = self.gx[e0 as usize];
                                let (arc, cut) = if self.elig.get(ed.b as usize).copied().unwrap_or(false) { (0.0, self.cap_value(ed) - g0) } else { (g0, f64::INFINITY) };
                                let l0 = left.load(std::sync::atomic::Ordering::Relaxed);
                                if joined(e0) {
                                    self.tri(*a, e0, hot, fl, &mut out, left);
                                } else {
                                    self.walk(*a, ed.b, (g0, self.cap_value(ed), arc, cut), self.exo[e0 as usize], &x, fl, prune, &mut vec![e0], &mut out, left);
                                }
                                used.push((e0, l0.saturating_sub(left.load(std::sync::atomic::Ordering::Relaxed))));
                            }
                        }
                        (out, used)
                    })
                })
                .collect();
            let (mut out, mut used) = (vec![], vec![]);
            for h in hs {
                let (o, u) = h.join().unwrap();
                (out.extend(o), used.extend(u));
            }
            (out, used)
        })
    }

    /// Edges whose excess exceeds `tau`, by tail and by head, each run sorted by excess descending (a `tri` scan stops at the
    /// first edge below its threshold).
    fn hot_lists(&self, tau: f64) -> Hot {
        let n = self.tok.len();
        let mut hot: Vec<u32> = (0..self.edges.len() as u32).filter(|&e| self.gx[e as usize] > tau).collect();
        hot.sort_unstable_by(|&x, &y| self.gx[y as usize].total_cmp(&self.gx[x as usize]));
        let index = |key: &dyn Fn(u32) -> u32| {
            let mut off = vec![0u32; n + 1];
            for &e in &hot {
                off[key(e) as usize + 1] += 1;
            }
            for t in 0..n {
                off[t + 1] += off[t];
            }
            let (mut at, mut list) = (off.clone(), vec![0u32; hot.len()]);
            for &e in &hot {
                let t = key(e) as usize;
                list[at[t] as usize] = e;
                at[t] += 1;
            }
            (off, list)
        };
        let ((out_off, out), (in_off, inn)) = (index(&|e| self.edges[e as usize].a), index(&|e| self.edges[e as usize].b));
        Hot { out_off, out, in_off, inn }
    }

    /// Every 2- and 3-edge cycle a -> b (anchor e0) -> [c ->] a the walk would accept, by a threshold join (M2-PROOF.md
    /// section 5): an accepted cycle has g0 + g1 + g2 > floor (its cut is never positive and its capacity term only
    /// lowers the bound), so g1 or g2 exceeds half of R = floor - g0. Out of b only edges above R/2 are scanned, and into
    /// a only those; the other edge of each pair is looked up between its two tokens. Each pair is then put to the walk's
    /// own test (`close`). Needs g0 <= base floor / 2, so R/2 >= the hot lists' threshold.
    fn tri(&self, a: u32, e0: u32, hot: &Hot, fl: &(dyn Fn(usize) -> f64 + Sync), out: &mut Vec<Vec<u32>>, left: &std::sync::atomic::AtomicU64) {
        let (b, p0, g0) = (self.edges[e0 as usize].b, self.edges[e0 as usize].p, self.gx[e0 as usize]);
        let step = || left.try_update(std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed, |v| v.checked_sub(1)).is_ok();
        let live = |e: u32| self.gx[e as usize] > f64::NEG_INFINITY;
        for &e1 in self.pair.get(&(b, a)).into_iter().flatten() {
            if step() && live(e1) && self.edges[e1 as usize].p != p0 && self.close(&[e0, e1], fl) {
                out.push(vec![e0, e1]);
            }
        }
        let half = (fl(3) - g0) / 2.0;
        let (ro, ri) = (hot.out_off[b as usize] as usize..hot.out_off[b as usize + 1] as usize, hot.in_off[a as usize] as usize..hot.in_off[a as usize + 1] as usize);
        for &e1 in hot.out[ro].iter().take_while(|&&e| self.gx[e as usize] > half) {
            let (c, p1) = (self.edges[e1 as usize].b, self.edges[e1 as usize].p);
            if c == a || p1 == p0 {
                continue;
            }
            for &e2 in self.pair.get(&(c, a)).into_iter().flatten() {
                let p2 = self.edges[e2 as usize].p;
                if !step() {
                    return;
                }
                if live(e2) && p2 != p0 && p2 != p1 && self.close(&[e0, e1, e2], fl) {
                    out.push(vec![e0, e1, e2]);
                }
            }
        }
        for &e2 in hot.inn[ri].iter().take_while(|&&e| self.gx[e as usize] > half) {
            let (c, p2) = (self.edges[e2 as usize].a, self.edges[e2 as usize].p);
            if c == b || p2 == p0 {
                continue;
            }
            for &e1 in self.pair.get(&(b, c)).into_iter().flatten() {
                let p1 = self.edges[e1 as usize].p;
                if !step() {
                    return;
                }
                // a pair whose first edge is above R/2 was found by the scan out of b
                if live(e1) && self.gx[e1 as usize] <= half && p1 != p0 && p1 != p2 && self.close(&[e0, e1, e2], fl) {
                    out.push(vec![e0, e1, e2]);
                }
            }
        }
    }

    /// Edge e's join key (M2-PROOF.md section 9): its log margin ln(r p_b / p_a) against the prices, or +inf where the margin
    /// rule does not hold it (no finite positive rate, an unpriced end, a constant worth more than `eps`, a margin above
    /// MU_W). A margin below the floats' range is taken as their least (larger keys only keep more).
    fn key(&self, e: &Edge, eps: f64) -> f64 {
        let (pa, pb) = (self.price.get(e.a as usize).copied().unwrap_or(0.0), self.price.get(e.b as usize).copied().unwrap_or(0.0));
        if !(e.r > 0.0 && e.r.is_finite() && pa > 0.0 && pb > 0.0 && e.c * pb <= eps) {
            return f64::INFINITY;
        }
        let m = (e.r * pb / pa).ln().max(-1e300);
        if m > MU_W || m.is_nan() { f64::INFINITY } else { m }
    }

    /// Bounds clock-moved edges ahead for the next second (same L1 block) while M2 is idle, a batch per call: `step`
    /// installs them when that second comes unless the edge was bounded again since (`apply` drops them).
    pub fn prebound(&mut self, g: &Graph, rpc: &Rpc, h: Hdr) -> Fetch {
        let next = (self.clock_at.0 + 1, self.clock_at.1);
        if self.clock_at.0 == 0 || !self.warmed || self.newer() {
            return Fetch::default();
        }
        let ctx = Hdr { n: h.n + 1, ts: next.0, l1: next.1, ..h };
        // exactly the edges the step bounds again at that second (pools off the hot path are not), listed once per second
        // and each tried once: an edge whose bound misses state is not retried ahead of the rest (it is bounded in the step)
        if self.pre_tried.0 != next {
            let mut clock: Vec<u32> = self.reads.iter().filter(|x| x.1 & 12 != 0 && !self.noref.contains(x.0)).flat_map(|(p, _)| self.of.get(p).into_iter().flatten().copied()).collect();
            (clock.sort_unstable(), clock.dedup());
            clock.retain(|e| self.pre.get(e).is_none_or(|v| v.0 != next && !(v.0.0 == next.0 && v.1.x.read & 16 != 0)));
            self.pre_tried = (next, clock);
        }
        // as many as 64 per search thread a call: it takes no new edge once a newer block is ready
        let es = self.pre_tried.1.split_off(self.pre_tried.1.len().saturating_sub(64 * self.eval.max(1)));
        self.pre_stat[0] += 1;
        if !es.is_empty() {
            let (bs, fx) = self.bounds_idle(g, rpc, h, ctx, &es, None);
            for (&e, b) in es.iter().zip(bs) {
                // (not reached before a newer head: back to the list, for the next idle moment)
                let Some(b) = b else {
                    self.pre_tried.1.push(e);
                    continue;
                };
                self.pre_stat[1] += 1;
                if b.miss {
                    self.pre_stat[3] += 1;
                } else {
                    self.pre_stat[2] += 1;
                    self.pre.insert(b.e, (next, b));
                }
            }
            return fx;
        }
        Fetch::default()
    }

    /// Bounds, while M2 is idle, pools a step's refresh left at its deadline (`ps`, from the backlog) on the state that
    /// step ran on and in its context: those all of whose edges come back known are `fresh` (the next step searches them
    /// and bounds only what its block moved); the others are returned, for a step's refresh as before (it fetches what
    /// they miss). Run 224: 55% of the refresh's bound time went to edges no block had moved, at the head of every step,
    /// and 71% of the pool-steps an unknown edge blocked were for edges not reached before the deadline.
    pub fn catch_up(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, ps: &[u32]) -> Vec<u32> {
        if self.clock_at.0 == 0 || !self.warmed || self.newer() {
            return ps.to_vec();
        }
        let ctx = Hdr { n: h.n + 1, ts: self.clock_at.0, l1: self.clock_at.1, ..h };
        let es: Vec<u32> = ps.iter().filter(|p| !self.noref.contains(p)).flat_map(|p| self.of.get(p).into_iter().flatten().copied()).collect();
        let (bs, _) = self.bounds_idle(g, rpc, h, ctx, &es, None);
        let mut left: HashSet<u32> = HashSet::new();
        for (&e, b) in es.iter().zip(bs) {
            match b {
                Some(b) if !b.miss => {
                    let w = self.was_of(e);
                    self.apply(b);
                    if self.was_of(e) != w {
                        self.fresh_e.insert(e);
                    }
                }
                _ => _ = left.insert(self.edges[e as usize].p),
            }
        }
        self.fresh.extend(ps.iter().copied().filter(|p| !left.contains(p)));
        ps.iter().copied().filter(|p| left.contains(p)).collect()
    }

    /// A cycle's rotations from every start token at least `start_wei` wide whose composed bound exceeds `need` (wei, of
    /// that rotation's edges) at its price: (bound in start units, start, edges from the start, capacity).
    fn starts<'a>(&'a self, c: &'a [u32], need: &dyn Fn(&[u32]) -> f64)
        -> impl Iterator<Item = (f64, u32, Vec<u32>, f64)> + use<'a>
    {
        // (`need` and the summed excess are the cycle's, the same from every start: once a cycle, and no path is
        // allocated for a rotation that fails. A burst block's join passes tens of thousands of cycles of which a few
        // hundred pass here: 34-92 ms of a 130-270 ms step, 2026-11-19)
        let priced = (!self.needs_fallback(c)).then(|| {
            (need(c), c.iter().map(|&e| self.gx.get(e as usize).copied().unwrap_or(f64::INFINITY)).sum::<f64>())
        });
        (0..c.len())
            .filter_map(move |k| {
                let s = self.edges[c[k] as usize].a;
                let rotation = || c[k..].iter().chain(&c[..k]).copied().collect();
                let Some((n, sum)) = priced else {
                    return Some((f64::INFINITY, s, rotation(), f64::INFINITY));
                };
                if self.wide.get(s as usize).is_none_or(|&w| w < self.start_wei) {
                    return None;
                }
                // valued at its price a rotation gains at most the edges' summed excess, whatever the prices (Theorem 5):
                // the bound is the lesser of that and the composed one; skip composition when the excess sum already fails
                let per = self.per(s);
                let sum_cap = (per > 0.0 && sum >= 0.0).then(|| up(sum * per) * SAFE);
                if let Some(sc) = sum_cap && n != f64::NEG_INFINITY && !(sc > n * per) {
                    return None;
                }
                let b = c[k..].iter().chain(&c[..k]).fold(ID, |b, &e| then(b, eb(&self.edges[e as usize])));
                let u = match sum_cap {
                    Some(sc) => gain(b).min(sc),
                    None => gain(b),
                };
                (n == f64::NEG_INFINITY || u > n * per).then(|| (u, s, rotation(), b.k))
            })
    }

    /// Every cycle of `len` edges through an anchor that the margin join keeps: tier P (rated edges) on `quota` steps and,
    /// up to 3 edges, tier U (through an unrated edge), each once by its rotation from its least edge. Inclusive search
    /// gives tier U the same quota and reports cuts in either tier against their anchor. Legacy runs allocate 1/500 to U.
    #[allow(clippy::type_complexity)]
    fn level(&self, anchors: &[u32], len: usize, fl: &(dyn Fn(usize) -> f64 + Sync), quota: u64, until: Option<Instant>) -> (Vec<Vec<u32>>, u64, HashSet<u32>, bool) {
        self.level_on(anchors, len, fl, quota, until, None)
    }

    /// `level` from edges that need not be anchors (`on`: the anchors, by edge): a cycle is kept where the join from
    /// one of its anchors keeps it (m2.conf early=3).
    #[allow(clippy::type_complexity)]
    fn level_on(&self, anchors: &[u32], len: usize, fl: &(dyn Fn(usize) -> f64 + Sync), quota: u64, until: Option<Instant>, on: Option<&[bool]>) -> (Vec<Vec<u32>>, u64, HashSet<u32>, bool) {
        if self.inclusive_routes && self.unrated && len > 3 {
            return self.inclusive_long_level(anchors, len, quota, until);
        }
        let unrated_quota = if self.inclusive_routes { quota } else { quota / 500 };
        let (left, lu) = (std::sync::atomic::AtomicU64::new(quota), std::sync::atomic::AtomicU64::new(unrated_quota));
        let (a, used) = if len <= 4 { self.join(anchors, len, fl, &left, false, until, on) } else { self.deep(anchors, len, fl, &left, until) };
        // cycles through pools without a rate bound only when asked (m2.conf unrated=1): until they are ported, nothing
        // ranks them
        let (b, uused) = if len <= 3 && self.unrated { self.join(anchors, len, fl, &lu, true, until, on) } else { (vec![], vec![]) };
        crate::prof::at("dedup", len);
        let mut open: HashSet<u32> = used.iter().filter(|x| !x.2).map(|x| x.0).collect();
        if self.inclusive_routes {
            open.extend(uused.iter().filter(|x| !x.2).map(|x| x.0));
        }
        let ucut = uused.iter().any(|x| !x.2);
        let mut heavy = self.heavy.lock().unwrap();
        heavy.extend(used.iter().chain(&uused).map(|x| (x.0, x.1)));
        drop(heavy);
        let joined = a.chunks_exact(len).chain(b.chunks_exact(len));
        let out = if len <= 3 { unique_join_cycles::<3>(joined) } else { unique_join_cycles::<HOPS>(joined) };
        let steps = (quota - left.load(std::sync::atomic::Ordering::Relaxed)) + (unrated_quota - lu.load(std::sync::atomic::Ordering::Relaxed));
        (out, steps, open, ucut)
    }

    /// The fast four-hop and longer joins need rate keys. A configured inclusive search
    /// must also reach unpriced paths. Walk simple paths and charge every inspected edge.
    fn inclusive_long_level(&self, anchors: &[u32], len: usize, quota: u64, until: Option<Instant>) -> (Vec<Vec<u32>>, u64, HashSet<u32>, bool) {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
        let next = AtomicUsize::new(0);
        let remaining = AtomicU64::new(quota);
        let workers = self.eval.max(1).min(anchors.len());
        let results = jobs(0..workers, false, |_| {
            let mut emitted = Vec::new();
            let mut unfinished = HashSet::new();
            let mut path = Vec::with_capacity(len);
            // Each frame is the next neighbor of the last edge in the current path.
            let mut offsets = Vec::with_capacity(len);
            while let Some(&anchor) = anchors.get(next.fetch_add(1, Relaxed)) {
                let first = &self.edges[anchor as usize];
                if !self.searched(first) || first.a == first.b { continue; }
                path.clear();
                offsets.clear();
                path.push(anchor);
                offsets.push(0usize);
                while let Some(index) = offsets.last_mut() {
                    let tail = &self.edges[*path.last().unwrap() as usize];
                    let Some(&edge) = self.adj[tail.b as usize].get(*index) else {
                        offsets.pop();
                        path.pop();
                        continue;
                    };
                    if until.is_some_and(|end| Instant::now() >= end) || pressed()
                        || remaining.fetch_update(Relaxed, Relaxed, |n| n.checked_sub(1)).is_err() {
                        unfinished.insert(anchor);
                        break;
                    }
                    *index += 1;
                    let e = &self.edges[edge as usize];
                    let closes = path.len() + 1 == len;
                    if !self.searched(e) || e.a == e.b || (e.b == first.a) != closes
                        || path.iter().any(|&prior| {
                            let p = &self.edges[prior as usize];
                            p.p == e.p || !closes && p.a == e.b
                        }) { continue; }
                    path.push(edge);
                    if closes {
                        let mut cycle = path.clone();
                        let start = cycle.iter().enumerate().min_by_key(|(_, e)| **e).unwrap().0;
                        cycle.rotate_left(start);
                        emitted.push(cycle);
                        path.pop();
                    } else {
                        offsets.push(0);
                    }
                }
            }
            (emitted, unfinished)
        });
        let mut cycles = Vec::new();
        let mut open = HashSet::new();
        for (found, unfinished) in results {
            cycles.extend(found);
            open.extend(unfinished);
        }
        cycles.sort_unstable();
        cycles.dedup();
        let cut = !open.is_empty();
        (cycles, quota - remaining.load(Relaxed), open, cut)
    }

    /// Every edge's join key (tier P; -inf where not searched), made once per search on the threads; None if `until` passes.
    fn keys(&self, eps: f64, until: Option<Instant>) -> Option<std::sync::Arc<Vec<f64>>> {
        if let Some((_, k)) = self.kc.lock().unwrap().as_ref().filter(|x| x.0 == eps) {
            return Some(k.clone());
        }
        let live = |e: u32| self.gx[e as usize] > f64::NEG_INFINITY && self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite();
        let ids: Vec<u32> = (0..self.edges.len() as u32).collect();
        let chunks: Vec<&[u32]> = ids.chunks(ids.len().div_ceil(self.eval.max(1)).max(1)).collect();
        let parts: Vec<Option<Vec<f64>>> = jobs(chunks.into_iter(), false, |ch| {
            let mut v = Vec::with_capacity(ch.len());
            for (n, &e) in ch.iter().enumerate() {
                if n & 8191 == 0 && until.is_some_and(|x| Instant::now() >= x) {
                    return None;
                }
                v.push(if live(e) { self.key(&self.edges[e as usize], eps) } else { f64::NEG_INFINITY });
            }
            Some(v)
        });
        let k = std::sync::Arc::new(parts.into_iter().collect::<Option<Vec<Vec<f64>>>>()?.concat());
        *self.kc.lock().unwrap() = Some((eps, k.clone()));
        Some(k)
    }

    /// Every `len`-edge cycle (len >= 5) through an anchor edge that `close` accepts and the margin rule keeps (M2-PROOF.md
    /// 9.4): a depth-first walk out of the anchor's head, cut where the keys so far plus D[m][t], the largest key sum of
    /// any m-edge walk from t back to the anchor's tail (tokens and pools may repeat in it, so it bounds every simple
    /// path), are at most -TOL. D is built per anchor tail by m rounds over every searched edge.
    #[allow(clippy::type_complexity)]
    fn deep(&self, anchors: &[u32], len: usize, fl: &(dyn Fn(usize) -> f64 + Sync), left: &std::sync::atomic::AtomicU64, until: Option<Instant>) -> (Vec<u32>, Vec<(u32, u64, bool)>) {
        let eps = (2..=self.hops.max(3)).map(|n| fl(n) / (n as f64 * ((n - 1) as f64 * MU_W).exp() * SAFE)).fold(f64::INFINITY, f64::min);
        let live = |e: u32| self.gx[e as usize] > f64::NEG_INFINITY && self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite();
        let mut es: Vec<u32> = anchors.iter().copied().filter(|&e| live(e)).collect();
        (es.sort_unstable(), es.dedup());
        if es.is_empty() {
            return (vec![], vec![]);
        }
        let Some(keys) = self.keys(eps, until) else { return (vec![], es.iter().map(|&e| (e, 0, false)).collect()) };
        let keys = &keys[..];
        es.sort_by(|x, y| keys[*y as usize].total_cmp(&keys[*x as usize]));
        let tails: Vec<u32> = es.iter().map(|&e| self.edges[e as usize].a).collect::<HashSet<u32>>().into_iter().collect();
        let n = self.tok.len();
        // per tail a: d[m][t] for m = 0 ..= len - 2, extended from the last length's (one round per length)
        let mut kept: Vec<(u32, Tables)> = {
            let mut dc = self.dc.lock().unwrap();
            tails.iter().map(|&a| (a, dc.remove(&a).unwrap_or_default())).collect()
        };
        std::thread::scope(|sc| {
            let hs: Vec<_> = kept.chunks_mut(tails.len().div_ceil(self.eval.max(1)).max(1)).map(|ch| {
                kid(sc, move || {
                    for (a, (d, x)) in ch.iter_mut() {
                        if d.is_empty() {
                            let mut v = vec![f64::NEG_INFINITY; n];
                            v[*a as usize] = 0.0;
                            d.push(v);
                            x.push(vec![f64::NEG_INFINITY; n]);
                        }
                        // d[m][t]: the most key m edges from t back to a can add; x[m][t]: the same over those holding an
                        // exotic edge (m2.conf exotic=1: a path without one so far must still take one)
                        'rounds: while d.len() < len - 1 {
                            let m = d.len();
                            let (mut v, mut w) = (vec![f64::NEG_INFINITY; n], vec![f64::NEG_INFINITY; n]);
                            for (e, ed) in self.edges.iter().enumerate() {
                                if e & 32767 == 0 && (until.is_some_and(|x| Instant::now() >= x) || self.newer()) {
                                    break 'rounds;
                                }
                                let (db, xb) = (d[m - 1][ed.b as usize], if self.exo[e] { d[m - 1][ed.b as usize] } else { x[m - 1][ed.b as usize] });
                                if keys[e] > f64::NEG_INFINITY && db > f64::NEG_INFINITY {
                                    v[ed.a as usize] = v[ed.a as usize].max(keys[e] + db);
                                    w[ed.a as usize] = w[ed.a as usize].max(keys[e] + xb);
                                }
                            }
                            (d.push(v), x.push(w));
                        }
                    }
                })
            }).collect();
            hs.into_iter().for_each(|h| h.join().unwrap());
        });
        let tables: HashMap<u32, Tables> = kept.into_iter().collect();
        let (next, es, tr) = (std::sync::atomic::AtomicUsize::new(0), &es, &tables);
        let late = std::sync::atomic::AtomicBool::new(false);
        let late = &late;
        let res = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..self.eval.min(es.len()).max(1))
                .map(|_| {
                    let next = &next;
                    kid(sc, move || {
                        let (mut out, mut used, mut cnt) = (vec![], vec![], 0u32);
                        while let Some(&e0) = es.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                            let l0 = left.load(std::sync::atomic::Ordering::Relaxed);
                            let a = self.edges[e0 as usize].a;
                            // a table cut short by the deadline: this anchor's search is not done
                            let Some((d, x)) = tr.get(&a).filter(|d| d.0.len() >= len - 1) else {
                                used.push((e0, 0, false));
                                continue;
                            };
                            // (token, keys so far, next edge index into its adjacency), path of edges
                            let mut path = vec![e0];
                            let mut stack = vec![(self.edges[e0 as usize].b, keys[e0 as usize], 0usize, self.exo[e0 as usize] || !self.need_exotic)];
                            let mut done = true;
                            while let Some(&mut (t, sum, ref mut i, ex)) = stack.last_mut() {
                                let Some(&e) = self.adj[t as usize].get(*i) else {
                                    stack.pop();
                                    path.pop();
                                    continue;
                                };
                                *i += 1;
                                cnt = cnt.wrapping_add(1);
                                if cnt & 1023 == 0 && (until.is_some_and(|x| Instant::now() >= x) || self.newer()) {
                                    late.store(true, std::sync::atomic::Ordering::Relaxed);
                                }
                                if late.load(std::sync::atomic::Ordering::Relaxed) || left.try_update(std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed, |v| v.checked_sub(1)).is_err() {
                                    done = false;
                                    break;
                                }
                                let (k, ed) = (keys[e as usize], &self.edges[e as usize]);
                                if k == f64::NEG_INFINITY || path.iter().any(|&q| self.edges[q as usize].p == ed.p) {
                                    continue;
                                }
                                let (s2, rest) = (sum + k, len - path.len() - 1);
                                if rest == 0 {
                                    if ed.b == a && s2 > -TOL {
                                        path.push(e);
                                        if self.close(&path, fl) {
                                            out.extend_from_slice(&path);
                                        }
                                        path.pop();
                                    }
                                    continue;
                                }
                                let ex2 = ex || self.exo[e as usize];
                                if ed.b == a || path.iter().any(|&q| self.edges[q as usize].a == ed.b) || s2 + (if ex2 { d } else { x })[rest][ed.b as usize] <= -TOL {
                                    continue;
                                }
                                path.push(e);
                                stack.push((ed.b, s2, 0, ex2));
                            }
                            used.push((e0, l0.saturating_sub(left.load(std::sync::atomic::Ordering::Relaxed)), done));
                        }
                        (out, used)
                    })
                })
                .collect();
            let (mut out, mut used) = (vec![], vec![]);
            for h in hs {
                let (o, u) = h.join().unwrap();
                (out.extend(o), used.extend(u));
            }
            (out, used)
        });
        // the tables back for the next length
        self.dc.lock().unwrap().extend(tables);
        res
    }

    /// Every `len`-edge cycle (2, 3 or 4) through an anchor edge that `close` accepts and the margin rule keeps
    /// (M2-PROOF.md section 5b): a cycle all of whose keys are finite has its keys summing to the log of its rates'
    /// product, and if that sum is at most -TOL no rotation's composed bound reaches its floor. So for a kept cycle with
    /// anchor key k0, an infinite key or k1 + ... > -k0 - TOL: one of the len - 1 other keys exceeds
    /// tau = (-k0 - TOL)/(len - 1). 3 edges: out of b only edges keyed above tau, into a only those, the other edge looked
    /// up between its tokens. 4 edges: the first hot (above tau), then the same 2-edge split on the rest; else the last
    /// hot, the same split before it; else the middle one hot (Theorem 9.3). Tier `u` false: edges with a rate bound;
    /// true: cycles through an edge without one, which no bound prunes: there an unbounded edge keys +inf and every other
    /// edge never qualifies (-1e300). Returns the cycles (flat, `len` edges each, from the anchor) and per anchor (edge,
    /// steps, finished: not cut by `left` or `until`).
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn join(&self, anchors: &[u32], len: usize, fl: &(dyn Fn(usize) -> f64 + Sync), left: &std::sync::atomic::AtomicU64, u: bool, until: Option<Instant>, on: Option<&[bool]>) -> (Vec<u32>, Vec<(u32, u64, bool)>) {
        // the largest constant a keyed edge may carry: n such constants, each grown by at most n - 1 margins of MU_W on the
        // way to the start, stay below the floor of n edges
        let eps = (2..=self.hops.max(3)).map(|n| fl(n) / (n as f64 * ((n - 1) as f64 * MU_W).exp() * SAFE)).fold(f64::INFINITY, f64::min);
        let rated = |e: u32| !self.lacks_bound(e) && self.edges[e as usize].r > 0.0 && self.edges[e as usize].r.is_finite();
        let edge_key = |e: u32| if !u { self.key(&self.edges[e as usize], eps) } else if rated(e) { -1e300 } else { f64::INFINITY };
        let eligible = |e: u32| (if self.inclusive_routes { self.searched(&self.edges[e as usize]) }
            else { self.gx[e as usize] > f64::NEG_INFINITY }) && (u || rated(e));
        let mut es: Vec<(u32, f64)> = anchors.iter().filter(|&&e| eligible(e)).map(|&e| (e, edge_key(e))).collect();
        (es.sort_unstable_by_key(|x| x.0), es.dedup_by_key(|x| x.0));
        if es.is_empty() {
            return (vec![], vec![]);
        }
        // Thousands of routes reuse the same edges at a hub. The graph and
        // prices are immutable for this join, including its active-edge policy.
        let cached = (es.len() >= 64 && (len == 3 || self.inclusive_routes && len == 2)).then(|| {
            (0..self.edges.len() as u32).map(|e| eligible(e).then(|| edge_key(e))).collect::<Vec<_>>()
        });
        let key = |e: u32| cached.as_ref().map_or_else(|| edge_key(e), |keys| keys[e as usize].unwrap_or(f64::NEG_INFINITY));
        let live = |e: u32| cached.as_ref().map_or_else(|| eligible(e), |keys| keys[e as usize].is_some());
        // the most mispriced anchors first (a search the deadline cuts has done those)
        es.sort_by(|x, y| y.1.total_cmp(&x.1));
        let ed = |e: u32| &self.edges[e as usize];
        let list = |l: &[u32], th: f64| {
            let mut v: Vec<(f64, u32)> = l.iter().filter(|&&e| live(e)).map(|&e| (key(e), e)).filter(|x| x.0 > th).collect();
            v.sort_unstable_by(|x, y| y.0.total_cmp(&x.0));
            v
        };
        // per token, its searched edges out / in by key descending: for 3 edges only anchor heads (out) and tails (in), above
        // the lowest tau scanned there; for 4 edges every token's, whole
        // for 4 edges every token's lists, made the first time a scan reaches the token, from the search's keys
        let k4 = if len == 4 && !u { self.keys(eps, until) } else { None };
        if len == 4 && k4.is_none() {
            return (vec![], es.iter().map(|x| (x.0, 0, false)).collect());
        }
        let lazy: [Vec<std::sync::OnceLock<Vec<(f64, u32)>>>; 2] = std::array::from_fn(|_| if len == 4 { (0..self.tok.len()).map(|_| std::sync::OnceLock::new()).collect() } else { vec![] });
        let by = |k: &[f64], l: &[u32]| {
            let mut v: Vec<(f64, u32)> = l.iter().map(|&e| (k[e as usize], e)).filter(|x| x.0 > f64::NEG_INFINITY).collect();
            v.sort_unstable_by(|x, y| y.0.total_cmp(&x.0));
            v
        };
        // (3 edges only: 2 edges close through `pair` alone, and their lists cost every step 5 ms of keys over the hubs'
        // edges, run 220; each token's list is made by the first scan that reaches it, so the hubs' are made side by side)
        type Lz = std::sync::OnceLock<Vec<(f64, u32)>>;
        let (outs, ins): (HashMap<u32, (f64, Lz)>, HashMap<u32, (f64, Lz)>) = if len != 3 {
            (HashMap::new(), HashMap::new())
        } else {
            let (mut th_out, mut th_in) = (HashMap::<u32, f64>::new(), HashMap::<u32, f64>::new());
            for &(e0, k0) in &es {
                let tau = (-k0 - TOL) / (len - 1) as f64;
                let o = th_out.entry(ed(e0).b).or_insert(f64::INFINITY);
                *o = o.min(tau);
                let i = th_in.entry(ed(e0).a).or_insert(f64::INFINITY);
                *i = i.min(tau);
            }
            (th_out.into_iter().map(|(t, th)| (t, (th, Lz::new()))).collect(), th_in.into_iter().map(|(t, th)| (t, (th, Lz::new()))).collect())
        };
        let none: Vec<(f64, u32)> = vec![];
        let (next, es, outs, ins, key, none, lazy, k4, by, list) = (std::sync::atomic::AtomicUsize::new(0), &es, &outs, &ins, &key, &none, &lazy, &k4, &by, &list);
        let pair = |x: u32, y: u32| self.pair.get(&(x, y)).map_or(&[][..], |v| &v[..]);
        let late = std::sync::atomic::AtomicBool::new(false);
        let late = &late;
        let parts = jobs(0..self.eval.min(es.len()).max(1), false, |_| {
            let (mut out, mut used, mut n) = (vec![], vec![], 0u32);
            // Thread-local step quota chunk (256 steps at a time) eliminates 4-core CAS bouncing on `left`.
            const CHUNK: u64 = 256;
            let (mine, spent) = (std::cell::Cell::new(0u64), std::cell::Cell::new(0u64));
            // one search step (`pay`), or a combination skipped without one, which still counts toward the clock:
            // false once the quota or the deadline is spent, and past 3 edges (best-effort) once a newer block
            // waits. (Skips took no step at all before: a level through a hub, its cycles nearly all without an
            // exotic edge, ran 100-700 ms past the budget and held the next block, run 214)
            let mut step = |pay: bool| {
                n = n.wrapping_add(1);
                if n & 1023 == 0 && (pressed() || until.is_some_and(|d| Instant::now() >= d) || len > 3 && self.newer()) {
                    late.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                if late.load(std::sync::atomic::Ordering::Relaxed) {
                    return false;
                }
                if pay {
                    let mut m = mine.get();
                    if m == 0 {
                        let mut got = 0u64;
                        let _ = left.try_update(std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed, |v| {
                            let take = v.min(CHUNK);
                            got = take;
                            (take > 0).then(|| v - take)
                        });
                        if got == 0 {
                            return false;
                        }
                        m = got;
                    }
                    mine.set(m - 1);
                    spent.set(spent.get() + 1);
                }
                true
            };
            let o = |t: u32| match &k4 {
                Some(k) => &lazy[0][t as usize].get_or_init(|| by(k, &self.adj[t as usize]))[..],
                None => outs.get(&t).map_or(&none[..], |x| &x.1.get_or_init(|| list(&self.adj[t as usize], x.0))[..]),
            };
            let i = |t: u32| match &k4 {
                Some(k) => &lazy[1][t as usize].get_or_init(|| by(k, &self.radj[t as usize]))[..],
                None => ins.get(&t).map_or(&none[..], |x| &x.1.get_or_init(|| list(&self.radj[t as usize], x.0))[..]),
            };
            while let Some(&(e0, k0)) = es.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                let s0 = spent.get();
                let (a, b, p0) = (ed(e0).a, ed(e0).b, ed(e0).p);
                let tau = (-k0 - TOL) / (len - 1) as f64;
                // m2.conf exotic=1: a cycle without an exotic edge is never kept, so its last edge costs no search step
                let excl = |c: &[u32]| self.need_exotic && !c.iter().any(|&e| self.exo[e as usize]);
                // (from an edge that need not be an anchor, `on`: kept where a turn of it from one of its anchors passes,
                // as the join from that anchor keeps it; the excess sum, k, is the same from every edge)
                let closes = |c: &[u32]| match on {
                    None => self.close(c, fl),
                    Some(on) => (0..c.len()).any(|i| on[c[i] as usize] && {
                        let mut r = [0u32; 4];
                        (0..c.len()).for_each(|j| r[j] = c[(i + j) % c.len()]);
                        self.close(&r[..c.len()], fl)
                    }),
                };
                let keep = |c: &[u32], k: f64, out: &mut Vec<u32>| {
                    if k > -TOL && ((u && self.needs_fallback(c)) || closes(c)) {
                        out.extend_from_slice(c);
                    }
                };
                let done = 'anchor: {
                    if len == 2 {
                        for &e1 in pair(b, a) {
                            if excl(&[e0, e1]) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                continue;
                            }
                            if !step(true) {
                                break 'anchor false;
                            }
                            if live(e1) && ed(e1).p != p0 {
                                keep(&[e0, e1], k0 + key(e1), &mut out);
                            }
                        }
                    } else if len == 3 {
                        for &(k1, e1) in o(b).iter().take_while(|x| x.0 > tau) {
                            if !step(false) {
                                break 'anchor false;
                            }
                            let (c, p1) = (ed(e1).b, ed(e1).p);
                            if c == a || p1 == p0 {
                                continue;
                            }
                            for &e2 in pair(c, a) {
                                if excl(&[e0, e1, e2]) {
                                    if !step(false) {
                                        break 'anchor false;
                                    }
                                    continue;
                                }
                                if !step(true) {
                                    break 'anchor false;
                                }
                                let p2 = ed(e2).p;
                                if live(e2) && p2 != p0 && p2 != p1 {
                                    keep(&[e0, e1, e2], k0 + k1 + key(e2), &mut out);
                                }
                            }
                        }
                        for &(k2, e2) in i(a).iter().take_while(|x| x.0 > tau) {
                            if !step(false) {
                                break 'anchor false;
                            }
                            let (c, p2) = (ed(e2).a, ed(e2).p);
                            if c == b || p2 == p0 {
                                continue;
                            }
                            for &e1 in pair(b, c) {
                                if excl(&[e0, e1, e2]) {
                                    if !step(false) {
                                        break 'anchor false;
                                    }
                                    continue;
                                }
                                if !step(true) {
                                    break 'anchor false;
                                }
                                let (p1, k1) = (ed(e1).p, key(e1));
                                // a pair whose first edge is keyed above tau was found by the scan out of b
                                if live(e1) && p1 != p0 && p1 != p2 && k1 <= tau {
                                    keep(&[e0, e1, e2], k0 + k1 + k2, &mut out);
                                }
                            }
                        }
                    } else {
                        let ok = |ps: &[u32], p: u32| !ps.contains(&p);
                        // case 1: e1 hot; then e2 above half the rest, else e3 above it (e2 at most)
                        for &(k1, e1) in o(b).iter().take_while(|x| x.0 > tau) {
                            if !step(false) {
                                break 'anchor false;
                            }
                            let (c, p1) = (ed(e1).b, ed(e1).p);
                            if c == a || p1 == p0 {
                                continue;
                            }
                            let h = (-k0 - k1 - TOL) / 2.0;
                            for &(k2, e2) in o(c).iter().take_while(|x| x.0 > h) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                let (d, p2) = (ed(e2).b, ed(e2).p);
                                if d == a || d == b || !ok(&[p0, p1], p2) {
                                    continue;
                                }
                                for &e3 in pair(d, a) {
                                    if excl(&[e0, e1, e2, e3]) {
                                        if !step(false) {
                                            break 'anchor false;
                                        }
                                        continue;
                                    }
                                    if !step(true) {
                                        break 'anchor false;
                                    }
                                    if live(e3) && ok(&[p0, p1, p2], ed(e3).p) {
                                        keep(&[e0, e1, e2, e3], k0 + k1 + k2 + key(e3), &mut out);
                                    }
                                }
                            }
                            for &(k3, e3) in i(a).iter().take_while(|x| x.0 > h) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                let (d, p3) = (ed(e3).a, ed(e3).p);
                                if d == b || d == c || !ok(&[p0, p1], p3) {
                                    continue;
                                }
                                for &e2 in pair(c, d) {
                                    if excl(&[e0, e1, e2, e3]) {
                                        if !step(false) {
                                            break 'anchor false;
                                        }
                                        continue;
                                    }
                                    if !step(true) {
                                        break 'anchor false;
                                    }
                                    let (p2, k2) = (ed(e2).p, key(e2));
                                    if live(e2) && ok(&[p0, p1, p3], p2) && k2 <= h {
                                        keep(&[e0, e1, e2, e3], k0 + k1 + k2 + k3, &mut out);
                                    }
                                }
                            }
                        }
                        // case 2: e1 not hot, e3 hot; then e1 above half the rest, else e2 above it (e1 at most)
                        for &(k3, e3) in i(a).iter().take_while(|x| x.0 > tau) {
                            if !step(false) {
                                break 'anchor false;
                            }
                            let (d, p3) = (ed(e3).a, ed(e3).p);
                            if d == b || p3 == p0 {
                                continue;
                            }
                            let h = (-k0 - k3 - TOL) / 2.0;
                            for &(k1, e1) in o(b).iter().skip_while(|x| x.0 > tau).take_while(|x| x.0 > h) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                let (c, p1) = (ed(e1).b, ed(e1).p);
                                if c == a || c == d || !ok(&[p0, p3], p1) {
                                    continue;
                                }
                                for &e2 in pair(c, d) {
                                    if excl(&[e0, e1, e2, e3]) {
                                        if !step(false) {
                                            break 'anchor false;
                                        }
                                        continue;
                                    }
                                    if !step(true) {
                                        break 'anchor false;
                                    }
                                    if live(e2) && ok(&[p0, p1, p3], ed(e2).p) {
                                        keep(&[e0, e1, e2, e3], k0 + k1 + key(e2) + k3, &mut out);
                                    }
                                }
                            }
                            for &(k2, e2) in i(d).iter().take_while(|x| x.0 > h) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                let (c, p2) = (ed(e2).a, ed(e2).p);
                                if c == a || c == b || !ok(&[p0, p3], p2) {
                                    continue;
                                }
                                for &e1 in pair(b, c) {
                                    if excl(&[e0, e1, e2, e3]) {
                                        if !step(false) {
                                            break 'anchor false;
                                        }
                                        continue;
                                    }
                                    if !step(true) {
                                        break 'anchor false;
                                    }
                                    let (p1, k1) = (ed(e1).p, key(e1));
                                    if live(e1) && ok(&[p0, p2, p3], p1) && k1 <= tau && k1 <= h {
                                        keep(&[e0, e1, e2, e3], k0 + k1 + k2 + k3, &mut out);
                                    }
                                }
                            }
                        }
                        // case 3: e1 and e3 not hot, the middle edge hot
                        for &(k1, e1) in o(b).iter().skip_while(|x| x.0 > tau) {
                            if !step(false) {
                                break 'anchor false;
                            }
                            let (c, p1) = (ed(e1).b, ed(e1).p);
                            if c == a || p1 == p0 {
                                continue;
                            }
                            for &(k2, e2) in o(c).iter().take_while(|x| x.0 > tau) {
                                if !step(false) {
                                    break 'anchor false;
                                }
                                let (d, p2) = (ed(e2).b, ed(e2).p);
                                if d == a || d == b || !ok(&[p0, p1], p2) {
                                    continue;
                                }
                                for &e3 in pair(d, a) {
                                    if excl(&[e0, e1, e2, e3]) {
                                        if !step(false) {
                                            break 'anchor false;
                                        }
                                        continue;
                                    }
                                    if !step(true) {
                                        break 'anchor false;
                                    }
                                    let (p3, k3) = (ed(e3).p, key(e3));
                                    if live(e3) && ok(&[p0, p1, p2], p3) && k3 <= tau {
                                        keep(&[e0, e1, e2, e3], k0 + k1 + k2 + k3, &mut out);
                                    }
                                }
                            }
                        }
                    }
                    true
                };
                used.push((e0, spent.get() - s0, done));
            }
            if mine.get() > 0 {
                left.fetch_add(mine.get(), std::sync::atomic::Ordering::Relaxed);
            }
            (crate::prof::add(0, used.len() as u64), crate::prof::add(1, spent.get()), crate::prof::add(2, (out.len() / len) as u64));
            (out, used)
        });
        let (mut out, mut used) = (Vec::new(), Vec::new());
        for (cycles, finished) in parts {
            out.extend(cycles);
            used.extend(finished);
        }
        (out, used)
    }

    /// The walk's test for a closed path: its excess, its checkpoint cut (at each start token entered, what came in since
    /// the last one is at most that edge's capacity) and its largest closing capacity, against the floor of its length;
    /// with an exotic edge where required.
    fn close(&self, es: &[u32], fl: &(dyn Fn(usize) -> f64 + Sync)) -> bool {
        let (mut s, mut arc, mut cut, mut k, mut ex) = (0.0, 0.0, f64::INFINITY, 0.0f64, false);
        for &e in es {
            let (ed, ge) = (&self.edges[e as usize], self.gx[e as usize]);
            (s, arc, k, ex) = (s + ge, arc + ge, k.max(self.cap_value(ed)), ex || self.exo[e as usize]);
            if self.elig.get(ed.b as usize).copied().unwrap_or(false) {
                (cut, arc) = (cut.min(self.cap_value(ed) - arc), 0.0);
            }
        }
        (ex || !self.need_exotic) && (s + cut.min(0.0)).min(k) > fl(es.len())
    }

    /// The cycles' walk from token t with `path` taken (its first edge an anchor leaving a), `sum` its excess and `ex`
    /// whether it holds an exotic edge: an edge is taken only if some completion back to a can still reach the floor (x:
    /// the most excess one or two more edges back to a can add).
    #[allow(clippy::too_many_arguments)]
    fn walk(&self, a: u32, t: u32, (sum, kp, arc, cut): (f64, f64, f64, f64), ex: bool, x: &[Vec<f64>; 6], fl: &(dyn Fn(usize) -> f64 + Sync), prune: bool, path: &mut Vec<u32>, out: &mut Vec<Vec<u32>>, left: &std::sync::atomic::AtomicU64) {
        let d = path.len();
        for &e in &self.adj[t as usize] {
            if left.try_update(std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed, |v| v.checked_sub(1)).is_err() {
                return;
            }
            let (ed, ge) = (&self.edges[e as usize], self.gx[e as usize]);
            if ge == f64::NEG_INFINITY || path.iter().any(|&q| self.edges[q as usize].p == ed.p) {
                continue;
            }
            let (s2, ex2, k2) = (sum + ge, ex || self.exo[e as usize], kp.max(self.cap_value(ed)));
            // entering a start token closes an arc: what came in since the last one can bring at most this edge's capacity
            let (mut arc2, mut cut2) = (arc + ge, cut);
            if self.elig.get(ed.b as usize).copied().unwrap_or(false) {
                (cut2, arc2) = (cut.min(self.cap_value(ed) - arc2), 0.0);
            }
            let cut2 = cut2.min(0.0);
            if ed.b == a {
                if (ex2 || !self.need_exotic) && (!prune || (s2 + cut2).min(k2) > fl(d + 1)) {
                    let mut c = path.clone();
                    c.push(e);
                    out.push(c);
                }
                continue;
            }
            if d + 1 >= self.hops || path.iter().any(|&q| self.edges[q as usize].a == ed.b) {
                continue;
            }
            // a completion of m more edges adds at most x excess, and the cycle profits at most the largest capacity it
            // closes on at a start token (`cap_value`)
            let need = |m: usize| (s2 + cut2 + x[2 * (m - 1) + (!ex2 && self.need_exotic) as usize][ed.b as usize]).min(k2.max(x[3 + m][ed.b as usize]));
            if prune && !(1..=(self.hops - d - 1).min(2)).any(|m| need(m) > fl(d + 1 + m)) {
                continue;
            }
            path.push(e);
            self.walk(a, ed.b, (s2, k2, arc2, cut2), ex2, x, fl, prune, path, out, left);
            path.pop();
        }
    }

    /// Whether a pool's output is provably concave in its input: its family keeps the fee fixed, or rising, within a
    /// swap (M2-PROOF.md, A2). V4 only without a hook that runs before the swap (it may move the price or set the fee)
    /// or returns deltas; V3-signature pools only when our native model matched them.
    fn a2(&self, g: &Graph, p: u32) -> bool {
        let (pool, f) = (&g.pools[p as usize], self.info.get(&p).copied().unwrap_or_default());
        if f.port {
            return crate::ports::concave(pool);
        }
        match pool.fam {
            Fam::V3 => f.native,
            Fam::V4 => pool.args.get(2).is_some_and(|a| {
                let hook = U256::from_be_bytes(a.0);
                !(hook.bit(7) || hook.bit(3) || hook.bit(2))
            }),
            Fam::V2 | Fam::Kyber | Fam::Trident | Fam::Dodo | Fam::Dodo1 | Fam::Lb | Fam::Maverick | Fam::Izi | Fam::Llamma | Fam::Saddle | Fam::Woofi | Fam::Psm3 => true,
            _ => false,
        }
    }

    /// Whether edge e's bound is a proof: an audited port's curve, a pinned native pool's curve (c = 0; a sampled bound has c > 0), or
    /// a constant-product pair's (E3); never an edge carried to zero by a refused transfer or a halt (not all-size proofs).
    fn proven_e(&self, e: u32) -> bool {
        let (ed, x) = (&self.edges[e as usize], &self.fx[e as usize]);
        let Some(f) = self.info.get(&ed.p) else { return false };
        // an audited curve counts only where it is the edge's bound (a restored edge may carry another)
        let aud = x.aud && ed.k > 0.0 && x.cf.is_some_and(|v| ed.c == v[0] && ed.r == v[1]);
        // a constant-product pair's bound (E3) only where its fee held when bounded, its model revm's or the plain port's
        let (nat, cp) = (f.native && self.pinok.contains(&ed.p) && ed.c == 0.0 && (ed.r > 0.0 || ed.k == 0.0), x.cpok && !f.native && ed.q > 0.0);
        ed.live && !self.blocked.contains(&e) && !self.unmodelled.contains(&e) && (aud || nat || cp)
    }

    /// The most a candidate from `s` along `path` with bound `u` (start units) can net: the bound, valued as the search
    /// values it, less the cycle's least cost, where the bound composes (proven hops, distinct pools: M2-PROOF F1), with
    /// an outward margin; anything where it does not.
    fn most(&self, s: u32, path: &[u32], u: f64, floor_c: &dyn Fn(&[u32]) -> f64) -> f64 {
        let per = self.per(s);
        if per > 0.0 && distinct(&self.edges, path) && path.iter().all(|&e| self.edges[e as usize].pv) { u / per * (1.0 + 1e-9) - floor_c(path) } else { f64::INFINITY }
    }

    fn authorize_fifo(&self, opps: &mut [Opp], height: u64, complete: bool, winners: &HashMap<u32, (f64,u32,Vec<u32>,U256)>) {
        let minimum = self.fifo_profit_floor_wei.map(|wei| U256::from(wei) * U256::from(10));
        let maximum = minimum.and_then(|floor| opps.iter().filter_map(|o| o.fifo_net_tenths)
            .filter(|&net| !net.is_zero() && net >= floor).max());
        for o in opps {
            let net = o.fifo_net_tenths.map(fifo_lower_net);
            let selected = complete && maximum.is_some() && o.fifo_net_tenths == maximum &&
                o.path.iter().filter_map(|x| winners.get(&x.0)).any(|entry| {
                    self.fifo_witness(o, net, entry)
                });
            o.send = selected;
            o.proof_height = selected.then_some(height);
        }
    }

    fn fifo_witness(&self, o: &Opp, guaranteed: Option<f64>, winner: &(f64, u32, Vec<u32>, U256)) -> bool {
        guaranteed == Some(winner.0) && o.x == winner.3 && o.start == self.tok[winner.1 as usize] &&
            winner.2.iter().map(|&e| { let e = self.edges[e as usize]; (e.p, e.i, e.j) }).eq(o.path.iter().copied())
    }

    /// The opening policy can use sampled rates. A sampled rate cannot support a best-result
    /// certificate if its direction could be part of a cycle through an admitted anchor.
    fn legacy_bounds_proven(&self, anchors: &HashSet<u32>) -> bool {
        let rated = |e: u32| {
            let edge = &self.edges[e as usize];
            self.gx[e as usize] > f64::NEG_INFINITY && edge.r > 0.0 && edge.r.is_finite()
        };
        let connects = |a, b| self.pair.get(&(a,b)).is_some_and(|es| es.iter().copied().any(rated));
        !anchors.iter().flat_map(|p| self.of.get(p).into_iter().flatten().copied()).filter(|&e| rated(e)).any(|e| {
            let edge = &self.edges[e as usize];
            !edge.pv ||
                self.adj[edge.b as usize].iter().copied().filter(|&e| rated(e)).any(|e| {
                    let next = &self.edges[e as usize];
                    !next.pv && (next.b == edge.a || self.hops >= 3 && connects(next.b, edge.a))
                }) ||
                self.hops >= 3 && self.radj[edge.a as usize].iter().copied().filter(|&e| rated(e)).any(|e| {
                    let last = &self.edges[e as usize];
                    !last.pv && connects(edge.b, last.a)
                })
        })
    }

    /// Any other edge in a simple 2/3-hop cycle shares an endpoint with its changed pool.
    /// Class 0/2 and probe failures carry no current negative eligibility proof. An absent
    /// model for a possible partner must withhold a send even if it never moved at this height.
    fn registry_covers(&self, g: &Graph, height: u64, anchors: &HashSet<u32>) -> bool {
        let norm = |t: Address| if ETHS.contains(&t) { WETH } else { t };
        let endpoints: HashSet<_> = anchors.iter().flat_map(|&p| g.pools[p as usize].tokens.iter().copied()).map(norm).collect();
        !endpoints.is_empty() && g.pools.iter().enumerate().filter(|(_, p)| p.born <= height).all(|(i, pool)| {
            let tracked = g.at.get(i).is_some_and(|&at| at > 0 && at <= height) &&
                pool.tokens.len() <= 8 && self.of.get(&(i as u32)).is_some_and(|edges| !edges.is_empty());
            tracked || fifo_unrelated(pool, &endpoints)
        })
    }

    /// Whether a plan is the best of a changed pool on it that is done up to 3 edges (`sendable`): that start and cycle.
    fn may_send(&self, o: &Opp, lvl: &HashMap<u32, usize>, best: &HashMap<u32, (f64, u32, Vec<u32>, U256)>) -> bool {
        let es: Option<Vec<u32>> = o.path.iter().map(|&(p, i, j)| self.of.get(&p)?.iter().copied().find(|&e| (self.edges[e as usize].i, self.edges[e as usize].j) == (i, j))).collect();
        es.is_some_and(|es| o.path.iter().any(|x| lvl.get(&x.0).is_some_and(|&l| l >= 3.min(self.hops)) && best.get(&x.0).is_some_and(|b| self.tok[b.1 as usize] == o.start && same(&b.2, &es))))
    }

    /// The length each changed pool's best plan may be sent at: proven (`lvl`), or with `solved` on every candidate
    /// evaluated (`cov`).
    fn sendable(&self, lvl: &HashMap<u32, usize>, cov: &HashMap<u32, usize>) -> HashMap<u32, usize> {
        lvl.iter().map(|(&p, &l)| (p, if self.solved { l.max(cov.get(&p).copied().unwrap_or(0)) } else { l })).collect()
    }

    /// An edge by family and model (n native, p port, r revm), with a * where it has no supporting line of its own.
    fn tag(&self, g: &Graph, e: u32) -> String {
        let (q, f) = (self.edges[e as usize].p, self.info.get(&self.edges[e as usize].p).copied().unwrap_or_default());
        let own = f.native || self.prof.contains_key(&e) || f.port && crate::ports::supported(&g.pools[q as usize]) || self.fam.get(&q) == Some(&Fam::V2) && f.shape == 2 && self.fx[e as usize].cpok && !self.fx[e as usize].aud;
        format!("{:?}{}{}", self.fam.get(&q).copied().unwrap_or(Fam::V2), if f.native { "n" } else if f.port { "p" } else { "r" }, if own { "" } else { "*" })
    }

    /// Counts a candidate whose certificate left a residual (`resid`).
    fn left(&self, g: &Graph, path: &[u32], priced: bool) {
        let k = format!("{} {}", if priced { "priced" } else { "unpriced" }, path.iter().map(|&e| self.tag(g, e)).collect::<Vec<_>>().join(">"));
        *self.resid.lock().unwrap().entry(k).or_default() += 1;
    }

    /// A hop's global supporting line (a, d) of its output at input x: a pinned native CL pool's
    /// geometric anchor, a constant-product pair's tangent, an LB port's upper hull, a proven edge's pieces' tangent (E12);
    /// else, for an edge whose bound is proven, that bound's own tangent at x (the generic fallback). The second value:
    /// whether one of the first gave it.
    fn hop_line(&self, m: &Mirror, g: &Graph, e: u32, x: U256) -> Option<((f64, f64), bool)> {
        let (ed, fx) = (&self.edges[e as usize], &self.fx[e as usize]);
        let (pool, f) = (&g.pools[ed.p as usize], self.info.get(&ed.p)?);
        let _at = crate::quote::at(pool);
        let own = if f.native {
            self.pinned(m, g, ed.p).then(|| crate::quote::cl_line(m, pool, f, ed.i < ed.j, x)).flatten()
        } else if pool.fam == Fam::V2 && f.shape == 2 && fx.cpok && !fx.aud {
            // a constant-product pair (revm-priced or its plain port) whose fee held when bounded
            cp_line(m, pool, f, ed.i as usize, ed.j as usize, x)
        } else if f.port {
            crate::ports::supported(pool).then(|| crate::ports::support(m, pool, ed.i as usize, ed.j as usize, x)).flatten()
        } else {
            None
        };
        // (a proven edge with pieces: their tangent, the tightest line its bound gives)
        let pieces = || self.prof.get(&e).zip(self.kinks.get(&e)).filter(|_| ed.pv).and_then(|(v, kv)| line_at(v, &kv.0, fl(x)));
        own.or_else(pieces).map(|l| (l, true)).or_else(|| ed.pv.then(|| tangent(ed, fl(x))).flatten().map(|l| (l, false)))
    }

    /// Whether a native pool runs a pinned template (`quote::pinned_cl`, remembered per pool) in a safe frame
    /// (`quote::frame_cl`, read each time).
    fn pinned(&self, m: &Mirror, g: &Graph, p: u32) -> bool {
        let Some(f) = self.info.get(&p).filter(|f| f.native) else { return false };
        let pool = &g.pools[p as usize];
        let key = (pool.addr, pool.id, f.lay, f.fee);
        let known = TPL.read().unwrap().get(&key).copied();
        // a verdict is kept only where both codes were in the mirror (an unknown code is no "not pinned")
        let v = known.or_else(|| {
            let v = crate::quote::pinned_cl(m, pool, f)?;
            TPL.write().unwrap().insert(key, v);
            Some(v)
        });
        v == Some(true) && crate::quote::frame_cl(m, pool, f)
    }

    /// An edge's bound (bit for bit) and probe: what a bound made again without new state is compared by.
    fn was_of(&self, e: u32) -> Was {
        let d = self.edges[e as usize];
        ((d.c.to_bits(), d.r.to_bits(), d.q.to_bits(), d.k.to_bits()), self.fx[e as usize].probe, d.unk)
    }

    /// Native pools not pinned now (for the log: their templates to pin next).
    /// Why a pool's edges are not proven (coverage.tsv), per unproven edge "ij:reason": the first missing piece of
    /// `proven_e` (state, a native pin, an audited port curve that is the bound, a verified constant-product fee, a model).
    pub fn why(&self, g: &Graph, p: u32) -> String {
        self.of.get(&p).into_iter().flatten().filter(|&&e| !self.edges[e as usize].pv).map(|&e| {
            let ed = &self.edges[e as usize];
            format!("{}{}:{}", ed.i, ed.j, self.unproven_reason(g, e))
        }).collect::<Vec<_>>().join(",")
    }

    fn unproven_reason(&self, g: &Graph, e: u32) -> &'static str {
        let ed = &self.edges[e as usize];
        let p = ed.p;
        let (pool, f) = (&g.pools[p as usize], self.info.get(&p).copied().unwrap_or_default());
        if !ed.live || ed.unk {
            "state unknown"
        } else if ed.k <= 0.0 {
            "pays nothing"
        } else if self.blocked.contains(&e) || self.unmodelled.contains(&e) {
            "blocked or unmodelled"
        } else if f.native {
            if !self.pinok.contains(&p) { "native unpinned" } else { "native bound not c=0" }
        } else if f.port {
            if !crate::ports::audited(pool) {
                "port curve not audited"
            } else if self.fx[e as usize].cf.is_none() {
                "audited curve none here"
            } else {
                "audited curve not the bound"
            }
        } else if pool.fam == Fam::V2 && f.shape == 2 {
            if self.fx[e as usize].cpok { "cp curvature 0" } else { "cp fee unverified" }
        } else {
            "revm only (no model)"
        }
    }

    pub fn unpinned(&self) -> Vec<u32> {
        self.info.iter().filter(|x| x.1.native && !self.pinok.contains(x.0)).map(|x| *x.0).collect()
    }

    /// Every native pool's pin again from its code and frame now (a restored run's: pins live in memory only), in chunks,
    /// none started under memory pressure: (pinned, natives).
    pub fn repin(&mut self, g: &Graph, rpc: &Rpc, h: Hdr) -> (usize, usize) {
        let ps: Vec<u32> = self.info.iter().filter(|x| x.1.native).map(|x| *x.0).collect();
        let mut ok = vec![];
        for ch in ps.chunks(512) {
            while pressed() {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            let (r, _) = par(ch, 8, g, rpc, h, h, &self.code, false, |m, &p| !pressed() && self.pinned(m, g, p));
            ok.extend(ch.iter().zip(r).filter(|x| x.1).map(|x| *x.0));
        }
        let n = ok.len();
        self.pinok.extend(ok);
        for p in &ps {
            for e in self.of.get(p).cloned().unwrap_or_default() {
                self.edges[e as usize].pv = self.proven_e(e);
                self.regx(e);
            }
        }
        (n, ps.len())
    }

    /// The constant-product edges whose fee is checked again (a restored run's: the marks live in memory only), where the
    /// bound is still a cp bound (q > 0): queued for `recheck_cp`.
    pub fn recheck_due(&mut self) -> usize {
        self.rcp = (0..self.edges.len() as u32).filter(|&e| {
            let ed = &self.edges[e as usize];
            !self.fx[e as usize].cpok && ed.q > 0.0 && self.fam.get(&ed.p) == Some(&Fam::V2) && self.info.get(&ed.p).is_some_and(|f| f.shape == 2 && !f.native)
        }).collect();
        self.rcp.len()
    }

    /// A newer block than the one searched waits (best-effort work yields to it).
    pub fn newer(&self) -> bool {
        !every() && HEAD.load(std::sync::atomic::Ordering::Relaxed) > self.blk
    }

    pub fn hops(&self) -> usize {
        self.hops
    }

    pub fn rechecking(&self) -> bool {
        !self.rcp.is_empty()
    }

    /// Up to n queued fees checked now, at block h of the replica (M2's idle moments, a few at a time: no step waits):
    /// (held, checked) and the words read from the node, for the mirrors to keep (the next check of these pairs reads them).
    pub fn recheck_cp(&mut self, g: &Graph, rpc: &Rpc, h: Hdr, n: usize) -> (usize, usize, Vec<((Address, B256), B256)>) {
        if pressed() {
            return (0, 0, vec![]);
        }
        let es: Vec<u32> = self.rcp.drain(self.rcp.len().saturating_sub(n)..).collect();
        // a fee held: the edge's bound proven from now, the words the check read watched with it (idle work: none started
        // once M1 has a newer head, those left go back to the queue)
        let (r, fx) = par_until(&es, 8, g, rpc, h, h, &self.code, false, Stop { until: None, head: Some((&HEAD, self.blk)), cut: true, idle: false,local_only:false }, |m, &e| {
            let ed = &self.edges[e as usize];
            let (ok, rd) = logged(m, || self.info.get(&ed.p).is_some_and(|f| fee_holds(m, &g.pools[ed.p as usize], f, ed.i as usize, ed.j as usize)));
            // (a check a newer head cut short is not a failed one: back to the queue)
            Some(ok.then(|| deps(m, g, ed.p, &once(rd)))).filter(|_| !m.late.get())
        });
        let (mut ok, mut checked): (Vec<(u32, Vec<(Address, B256, B256)>)>, usize) = (vec![], 0);
        for (&e, d) in es.iter().zip(r.into_iter().map(Option::flatten)) {
            match d {
                None => self.rcp.push(e),
                Some(d) => {
                    checked += 1;
                    if let Some(d) = d {
                        ok.push((e, d));
                    }
                }
            }
        }
        let n = ok.len();
        for (e, d) in ok {
            let p = self.edges[e as usize].p;
            let o = self.dep_out.entry(p).or_insert((h.n, vec![]));
            (o.0, _) = (o.0.min(h.n), o.1.extend(d));
            self.fx[e as usize].cpok = true;
            self.rules(e);
        }
        (n, checked, fx.got.into_iter().collect())
    }

    /// Whether an evaluated candidate is resolved: no integer input can net more than `l` (the threshold, or the least
    /// incumbent through its changed pools) at cost at least `gc`. The start token is worth 1 / `per`
    /// WETH per unit, as the search values it everywhere (its price tree: one objective, review 2026-11-07). `done` is a
    /// priced input (its net is at most `l`). The outcome, as the index into `nd`: 0 a hop without a proven bound (or an
    /// unpinned native), 1 cut, 2 resolved with no extra quote, 3 resolved after residual quotes, 4 a residual left, 5 no
    /// result or no bar, 6 no price for the start, 7 undecided (an overflow, a failed quote), 9 a pool twice.
    #[allow(clippy::too_many_arguments)]
    fn certify(&self, m: &Mirror, g: &Graph, s: u32, path: &[u32], x0: Option<U256>, done: Option<U256>, l: f64, gc: f64, until: Option<Instant>) -> usize {
        // residual quotes only for a candidate the solver gave an input for; one it found no profit for is probed where the
        // solver starts (a millionth of a token)
        let quotes = if x0.is_some() { QUOTES } else { 0 };
        let x0 = x0.unwrap_or_else(|| U256::from(10u8).pow(U256::from(self.dec.get(s as usize).copied().filter(|&d| d <= 36).unwrap_or(18).saturating_sub(6))));
        // a native hop counts only on a pinned template (its bound, anchor and quote rest on that code)
        let info = |e: u32| self.info.get(&self.edges[e as usize].p).copied().unwrap_or_default();
        let pin = |e: u32| self.pinned(m, g, self.edges[e as usize].p);
        if !distinct(&self.edges, path) {
            return 9;
        }
        if let Some(&e) = path.iter().find(|&&e| !self.proven_e(e) || info(e).native && !pin(e)) {
            // Preserve the certificate's short-circuit order and record just the first failing hop.
            if !self.bg && let Some(run) = crate::replay_five::RUN.get()
                && m.h.n > run.parent && let Some(gaps) = &run.gaps {
                let ed = &self.edges[e as usize];
                let reason = if self.proven_e(e) { "native execution context unpinned" } else { self.unproven_reason(g, e) };
                *gaps.lock().unwrap().entry((m.h.n, ed.p, ed.i, ed.j, reason)).or_default() += 1;
            }
            return 0;
        }
        // the bar in start units: a gross G nets more than l only if G / per - gc > l
        let per = self.per(s);
        if !(per > 0.0 && per.is_finite()) {
            return 6;
        }
        if !(l >= 0.0 && gc >= 0.0) {
            return 5;
        }
        // h = floor((l + gc) per) + 1 with every factor shaved down by a billionth (a smaller h only widens the window)
        let sh = |v: f64| v - v.abs() * 1e-9;
        let t = sh(sh(sh(l) + sh(gc)) * sh(per));
        let (Some((false, h)), true) = (Q::of(t.floor() + 1.0).and_then(|q| q.floor()), t >= 0.0) else { return 5 };
        let b = self.cf_bound(path);
        let bd = [b.c, b.r, b.q].iter().all(|v| v.is_finite()).then_some(b);
        let hop = |k: usize, a: U256| {
            let ed = &self.edges[path[k] as usize];
            quote(m, &g.pools[ed.p as usize], self.info.get(&ed.p)?, ed.i as usize, ed.j as usize, a)
        };
        let line = |k: usize, a: U256| self.hop_line(m, g, path[k], a).map(|l| l.0);
        let provided = |e: u32| {
            let (f, pool) = (info(e), &g.pools[self.edges[e as usize].p as usize]);
            f.native || f.port && crate::ports::supported(pool) || pool.fam == Fam::V2 && f.shape == 2 && self.fx[e as usize].cpok && !self.fx[e as usize].aud || self.prof.contains_key(&e)
        };
        if !path.iter().all(|&e| provided(e)) {
            self.nd[8].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // a quote removes an input from the window only where it is the actual output: a pinned native pool's
        // or revm's, never a port's
        let exact = path.iter().all(|&e| info(e).native || !info(e).port || crate::ports::revm_quoted(&g.pools[self.edges[e as usize].p as usize]));
        // residual quotes only for a priced candidate: on the others they rarely close a window and cost the step its budget
        let viol = |(k, x, y, l): (usize, U256, U256, (f64, f64))| {
            let ed = &self.edges[path[k] as usize];
            let mut v = self.lviol.lock().unwrap();
            if v.len() < 8 {
                v.push(format!("{:?} {} {} {}{} in {x} out {y} line {:.6e} + {:.6e} x", g.pools[ed.p as usize].fam, g.pools[ed.p as usize].addr, g.pools[ed.p as usize].id, ed.i, ed.j, l.0, l.1));
            }
        };
        let r = close(bd, h, path.len(), &hop, &line, x0, done.as_slice(), until, quotes, exact, &viol);
        if r == 2 {
            let mut fams: Vec<String> = path.iter().filter(|&&e| !provided(e)).map(|&e| {
                let (f, p) = (info(e), self.edges[e as usize].p);
                format!("{:?}{}", self.fam.get(&p).copied().unwrap_or(Fam::V2), if f.native { "n" } else if f.port { "p" } else { "r" })
            }).collect();
            (fams.sort_unstable(), fams.dedup());
            let mut ll = self.lineless.lock().unwrap();
            for k in fams {
                *ll.entry(k).or_default() += 1;
            }
        }
        match r {
            0 => 2,
            1 => 3,
            2 => 4,
            4 => 1,
            5 => 10,
            _ => 7,
        }
    }

    /// How an edge's quotes are made, for the order of evaluation: 0 a model (native math, a port, a constant-product
    /// pair), 1 revm (a pool without a model, and a port whose quotes are revm's: a millisecond each), 2 not sure.
    /// m2.conf prof: a pool's tier class: 1 V3/V4 native, 2 V3/V4 port, 3 Metric port, 0 any other (simulated or another
    /// family); and a cycle's, as bits: 1 main (every hop 1-3), 2 all native, 4 a Metric port hop, 8 a V3/V4 port hop
    fn pclass(&self, p: u32) -> u8 {
        crate::prof::class(p, || {
            let f = self.info.get(&p).copied().unwrap_or_default();
            match (self.fam.get(&p), f.native, f.port) {
                (Some(Fam::V3 | Fam::V4), true, _) => 1,
                (Some(Fam::V3 | Fam::V4), false, true) => 2,
                (Some(Fam::Metric), false, true) => 3,
                _ => 0,
            }
        })
    }

    pub fn prof_main(&self, p: u32) -> bool {
        self.pclass(p) > 0
    }

    fn cclass(&self, c: &[u32]) -> u8 {
        let (mut main, mut native, mut bits) = (true, true, 0u8);
        for &e in c {
            let k = self.pclass(self.edges[e as usize].p);
            (main, native, bits) = (main && k > 0, native && k == 1, bits | [0, 0, 8, 4][k as usize & 3]);
        }
        if main { 1 | if native { 2 } else { 0 } | bits } else { 0 }
    }

    fn kind(&self, g: &Graph, e: u32) -> u8 {
        let ed = &self.edges[e as usize];
        let f = self.info.get(&ed.p).copied().unwrap_or_default();
        let model = f.native || f.port && !crate::ports::revm_quoted(&g.pools[ed.p as usize]) || matches!(f.shape, 1 | 2) && self.fam.get(&ed.p) == Some(&Fam::V2) || matches!(self.fam.get(&ed.p), Some(Fam::Kyber | Fam::Virtu));
        if !ed.sure { 2 } else if model { 0 } else { 1 }
    }

    #[allow(clippy::too_many_arguments)]
    /// Hop amounts planned from input x: each hop's output at the worst of the predicted context (`m`) and the
    /// rollovers (`alts`: next second, next L1 block, both), so every next hop is payable whichever executes (any surplus
    /// stays with us). None where a hop has no quote.
    fn amounts(&self, m: &Mirror, alts: &[Mirror], g: &Graph, path: &[(u32, u8, u8)], x: U256) -> Option<Vec<U256>> {
        let mut am = vec![x];
        for &(p, i, j) in path {
            let (pool, f, a) = (&g.pools[p as usize], self.info.get(&p)?, am[am.len() - 1]);
            am.push(std::iter::once(m).chain(alts).map(|c| quote(c, pool, f, i as usize, j as usize, a)).min()??);
        }
        Some(am)
    }

    fn initial_size(&self, s: u32) -> U256 {
        U256::from(10u8).pow(U256::from(self.dec.get(s as usize).copied().filter(|&d| d <= 36).unwrap_or(18).saturating_sub(6)))
    }

    #[allow(clippy::too_many_arguments)]
    fn exact(&self, m: &Mirror, alts: &[Mirror], g: &Graph, s: u32, path: &[u32], kmax: f64, gas: &dyn Fn(usize) -> f64, cost: Option<&dyn Fn(u64, &[u8]) -> f64>, bar: f64, until: Option<(Instant, &std::cell::Cell<bool>)>) -> Option<Opp> {
        self.exact_seeded(m, alts, g, s, path, kmax, gas, cost, bar, until, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn exact_seeded(&self, m: &Mirror, alts: &[Mirror], g: &Graph, s: u32, path: &[u32], kmax: f64, gas: &dyn Fn(usize) -> f64, cost: Option<&dyn Fn(u64, &[u8]) -> f64>, bar: f64, until: Option<(Instant, &std::cell::Cell<bool>)>, grid_amounts: Option<Vec<U256>>, from: Option<f64>) -> Option<Opp> {
        let hop = |e: u32, a: U256| -> Option<U256> {
            let ed = &self.edges[e as usize];
            quote(m, &g.pools[ed.p as usize], self.info.get(&ed.p)?, ed.i as usize, ed.j as usize, a)
        };
        let hopd = |e: u32, a: U256| -> Option<(U256, f64, f64)> {
            let ed = &self.edges[e as usize];
            let info = self.info.get(&ed.p)?;
            if !info.native && !info.port && crate::quote::solver_empty_v4(m, &g.pools[ed.p as usize]) { return None; }
            let sample = || Some(shape(a, crate::quote::quote_d_fast(m, &g.pools[ed.p as usize], info, ed.i as usize, ed.j as usize, a)?, &|b| hop(e, b)));
            if info.native || info.port { sample() } else { crate::quote::solver_sample(m, e, a, sample) }
        };
        let grid_point = grid_amounts.is_some();
        let per_eth = self.per(s);
        // (a gross under `bar` is never priced: the solver stops once a concave profit cannot reach it)
        let sbar = if bar > f64::NEG_INFINITY && per_eth > 0.0 && !self.needs_fallback(path) { bar * per_eth } else { f64::NEG_INFINITY };
        let (p, amounts, iters) = if let Some(amounts) = grid_amounts {
            (diff(*amounts.last()?, *amounts.first()?), amounts, 0)
        } else {
            // (pass 1: the solver starts at the closed-form optimum `from`)
            let x0 = from.unwrap_or_else(|| fl(self.initial_size(s)));
            let caps: Vec<f64> = path.iter().map(|&e| if self.lacks_bound(e) { f64::INFINITY } else { self.edges[e as usize].k }).collect();
            let (mut p, mut am, iters) = solve(x0, kmax.min(x0 * 1e15), &caps, &|n, a| hopd(path[n], a), sbar, until)?;
            if p > 0.0 && path.iter().any(|&e| self.info.get(&self.edges[e as usize].p).is_some_and(|f| f.native)) {
                let mut ex = Vec::with_capacity(path.len() + 1);
                ex.push(am[0]);
                let mut ok = true;
                for &e in path {
                    if let Some(y) = hop(e, *ex.last().unwrap()) { ex.push(y); } else { ok = false; break; }
                }
                if ok {
                    p = diff(ex[path.len()], ex[0]);
                    am = ex;
                } else {
                    p = 0.0;
                }
            }
            (p, am, iters)
        };
        // (idle work, `again`: its mirrors stop at a newer head, so a failure there may be the cut's; it blames, counts and
        // reads from the node nothing)
        let idle = m.head.is_some();
        // (nor is anything blamed on a foretold state: a model at odds with it may be the foretelling's fault)
        let blame = !idle && self.spec.is_none();
        // the solver's answer against six inputs around it, a quarter to four times: where the profit is not concave (a
        // DODO pool's target, a switch of legs) one of them can pay more, and the best is taken, up to three times over
        // (run 231: 0.7% of the answers were beaten so, by up to 27 uETH). Only an answer within a quarter of `bar` (the
        // six cycle quotes double an evaluation's cost, run 234); every such cycle of up to 3 edges, one in 16 beyond
        let (mut p, mut amounts) = (p, amounts);
        let past = || until.is_some_and(|(u, _)| Instant::now() >= u);
        // (hops priced by models only: a revm quote is a millisecond, and 18 cycles of them outlast the candidate's time.
        // For a distinct-pool cycle of strictly concave hops where the solver converged (`iters < 40`, not cut), the
        // composite profit is unimodal so the 6-point probe around `amounts[0]` cannot beat the converged optimum; keep
        // a 1-in-64 self-audit so live `solv` counters continue proving zero missed gains.)
        let converged = iters < 40 && !until.is_some_and(|(_, c)| c.get());
        let concave_cycle = converged
            && distinct(&self.edges, path)
            && path.iter().all(|&e| {
                let p = self.edges[e as usize].p;
                self.a2(g, p) && !matches!(g.pools[p as usize].fam, Fam::Dodo | Fam::Dodo1)
            });
        let probe_due = if concave_cycle { amounts[0].as_limbs()[0] & 63 == 0 } else { path.len() <= 3 || amounts[0].as_limbs()[0] & 15 == 0 };
        if !grid_point && !idle && p >= 0.25 * sbar && probe_due && path.iter().all(|&e| self.kind(g, e) == 0) {
            let at = |x: U256| -> Option<(f64, Vec<U256>)> {
                if x.is_zero() || fl(x) > kmax {
                    return None;
                }
                let mut am = vec![x];
                for &e in path {
                    am.push(hop(e, *am.last()?)?);
                }
                Some((diff(am[path.len()], x), am))
            };
            self.solv[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let was = p.max(sbar);
            for _ in 0..3 {
                if past() {
                    break;
                }
                let Some((q, am)) = [(1u8, 4u8), (1, 2), (4, 5), (5, 4), (2, 1), (4, 1)].iter().filter_map(|&(a, b)| at(amounts[0] * U256::from(a) / U256::from(b))).max_by(|x, y| x.0.total_cmp(&y.0)).filter(|x| x.0 > p) else { break };
                (p, amounts) = (q, am);
            }
            let over = (p - was * (1.0 + 1e-9) - 1.0) / per_eth.max(1e-300);
            if over > 0.0 {
                self.solv[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.solv[2].fetch_max(over as u64, std::sync::atomic::Ordering::Relaxed);
                let mut w = self.solv_at.lock().unwrap();
                if over > w.0 {
                    *w = (over, format!("{} bar {:.3e} solver {:.3e}", path.iter().map(|&e| self.tag(g, e)).collect::<Vec<_>>().join(">"), sbar, was));
                }
            }
        }
        // a model paying more than its pool holds (a family paying from its own balance: the cap is a proof) is wrong:
        // that edge is quarantined, the plan dropped (DeltaSwap pairs in the replica, runs 174-176)
        for (n, &e) in path.iter().enumerate() {
            let ed = &self.edges[e as usize];
            let pl = &g.pools[ed.p as usize];
            if !pays_own(pl.fam) { continue; }
            let y = *amounts.get(n + 1)?;
            let replaced = self.inclusive_routes && ed.k == 0.0 && self.blocked.contains(&e);
            let cap_violation = own_payout_violation(y, ed.k, replaced, || own_payout_balance(m, pl, ed.j as usize))?;
            if let Some(physical) = cap_violation {
                if !blame {
                    return None;
                }
                // which word the mirror has wrong: the quote again, each word it read against the node at this block (once
                // per edge and step: every candidate through it is dropped the same way)
                {
                    let mut q = self.qedge.lock().unwrap();
                    if q.iter().any(|x| x.0 == e) {
                        return None;
                    }
                    q.push((e, String::new()));
                }
                let (_, reads) = logged(m, || hop(e, amounts[n]));
                let wrong: Vec<String> = reads.iter().filter_map(|&(a, k, v)| {
                    let node = m.rpc.call("eth_getStorageAt", serde_json::json!([a, k, crate::graph::hexn(m.h.n)])).ok()?;
                    let nv = B256::from(U256::from_str_radix(node.as_str()?.trim_start_matches("0x"), 16).ok()?);
                    (nv != v).then(|| format!("{a}:{} mirror {v} node {nv}", U256::from_be_bytes(k.0)))
                }).collect();
                let why = format!("model pays {} above its cap {:.4e} at {}; words differing from the node: {}", amounts[n + 1], physical, amounts[n], wrong.join(", "));
                if let Some(x) = self.qedge.lock().unwrap().iter_mut().find(|x| x.0 == e) {
                    x.1 = why;
                }
                return None;
            }
        }
        let xu = amounts[0];
        let opath: Vec<(u32, u8, u8)> = path.iter().map(|&e| (self.edges[e as usize].p, self.edges[e as usize].i, self.edges[e as usize].j)).collect();
        let eth = if per_eth.is_finite() && per_eth > 0.0 { p / per_eth } else { 0.0 };
        let mut o = Opp { start: self.tok[s as usize], x: xu, x0: xu, profit: p, eth, cost: gas(path.len()), iters, per: per_eth, ts: m.ctx.ts, ..Default::default() };
        // no plan where the exact gross at the predicted context, less the cycle's least cost (`bar` includes it), cannot
        // beat what the caller needs: the plan's net is at most that (its worst context profits at most as much, and costs more)
        let Some(cost) = cost.filter(|_| per_eth.is_finite() && per_eth > 0.0 && p > 0.0 && eth > bar) else {
            o.path = opath;
            return Some(o);
        };
        let t = Instant::now();
        // (from here the program's own reads count: what the mirror lacks is read from the node, in every context)
        let _fetching = crate::quote::Fetching::on(std::iter::once(m).chain(alts));
        let fails = || m.fails.get() + alts.iter().map(|a| a.fails.get()).sum::<u32>();
        // exact gas and cost of executing these amounts: None if a guard or plan is unavailable or state is missing
        // (gas, cost, program); a failed plan is gas u64::MAX, and out of gas (it needs more than a transaction may use)
        // is told apart because a smaller input can still fit
        let (oog, why, rev) = (std::cell::Cell::new(false), std::cell::Cell::new(0u8), std::cell::RefCell::new(Vec::new()));
        // a cycle from another token than WETH sells its gain for WETH in the same program, along the token's price tree
        // path (M2-PROOF.md section 6, item 5): every plan's gain is then counted in WETH, whatever its start
        let sale = if KEPT.contains(&self.tok[s as usize]) { Some(vec![]) } else { self.sale(s) };
        // the executor's balance of the paid token on this state: a plan that brings it to `sweep` or more sweeps it
        let paid = if sale.as_ref().is_some_and(|v| !v.is_empty()) { WETH } else { crate::exec::erc(self.tok[s as usize]) };
        let held = view(m, paid, cd("balanceOf(address)", &[aw(crate::exec::executor())])).map_or(0.0, |r| fl(wd(&r, 0)));
        let less = |v: U256, part: u64| v - v.div_ceil(U256::from(part));
        // past the caller's deadline nothing more is planned or simulated: the candidate ends unpriced (cut), not failed
        // (run 214: plans in flight at the budget's end ran their simulations out, 10-25 ms past it)
        // (and past a mirror's own stop: idle work)
        let late = || m.past() || until.is_some_and(|(u, cut)| Instant::now() >= u && { cut.set(true); true });
        let price = |am: &[U256]| -> Option<(u64, f64, Vec<u8>)> {
            if late() {
                return None;
            }
            let n0 = fails();
            // the planned gross less a trillionth (rounded down) is kept: checked (CHECK: a run gaining less reverts with
            // LOSS, so each run that succeeds proves it, `proven_net`), or sold, each sale hop planned at its worst context
            // as the cycle's are. A sale is checked at a fiftieth under what it is planned to pay and carries no guard: its
            // pool is its token's widest and trades in most blocks, so a guard would stop the program for a price that moved
            // at all, where only a move of 2% within the block costs anything (a revert), and that only on the gain
            let keep = less(am[am.len() - 1].saturating_sub(am[0]), 1_000_000_000_000);
            let sold = match &sale {
                Some(sl) if !sl.is_empty() => self.amounts(m, alts, g, sl, keep),
                Some(_) => Some(vec![]),
                None => None,
            };
            let Some((sl, sold)) = sale.as_ref().zip(sold) else {
                why.set(if fails() != n0 { 3 } else { 2 });
                return None;
            };
            // (m2.conf guards=0, the band executor: no guard; first verify exact planned gain `proof_min` in revm across m + alts,
            // then relax to tight on-chain gas floor `band_min` once proven)
            let band = !GUARDS.load(std::sync::atomic::Ordering::Relaxed);
            let Some(head) = (if band { Some(vec![]) } else { crate::exec::guards(m, g, &opath, false) }) else {
                why.set(1);
                return None;
            };
            let min = sold.last().map_or(keep, |&w| less(w, 50));
            let sweep = paid == crate::exec::USDG || (held + fl(min)) / (if paid == WETH { 1.0 } else { per_eth }) >= self.sweep;
            let Some(prog) = crate::exec::plan(m, g, &self.info, &opath, am, min, sl, &sold, &head, &[], sweep) else {
                why.set(2);
                return None;
            };
            let (ok, used, out) = crate::exec::simulate(m, &prog, U256::ZERO);
            oog.set(!ok && used >= GAS - GAS / 100);
            if !ok {
                *rev.borrow_mut() = out.iter().take(196).copied().collect();
            }
            // (a read that failed: cut where the time ran out under it, else state the node did not give)
            if fails() != n0 {
                why.set(if late() { 0 } else { 3 });
                return None;
            }
            Some(if ok { (used, cost(used, &prog), prog) } else { (u64::MAX, f64::INFINITY, prog) })
        };
        let Some((mut final_ra, (used, c, prog))) = self.amounts(m, alts, g, &opath, xu).and_then(|ra| price(&ra).map(|pr| (ra, pr))) else {
            (o.path, o.why) = (opath, why.get());
            return Some(o);
        };
        (o.gas, o.cost, o.bytes, o.worst) = (used, if used == u64::MAX { o.cost } else { c }, prog.len(), diff(final_ra[path.len()], xu));
        o.prog = prog;
        o.rev = rev.take();
        if blame && used == u64::MAX && !oog.get() && !o.prog.is_empty() {
            self.quarantine(m, g, path, &final_ra);
        }
        // too much gas for one transaction: the largest input whose plan fits (bisection; fewer crossings, less gas)
        if used == u64::MAX && oog.get() {
            let (mut lo, mut hi, mut fit) = (U256::ZERO, xu, None);
            for _ in 0..30 {
                let mid = (lo + hi) >> 1usize;
                if mid <= lo {
                    break;
                }
                if let Some((_, cut)) = until.filter(|u| Instant::now() >= u.0) {
                    cut.set(true);
                    break;
                }
                match self.amounts(m, alts, g, &opath, mid).and_then(|ra| price(&ra).map(|pr| (ra, pr))) {
                    Some((ra, pr)) if pr.0 != u64::MAX => (lo, fit) = (mid, Some((ra, pr))),
                    Some(_) if oog.get() => hi = mid,
                    _ => break,
                }
            }
            if let Some((ra, (u, cc, pg))) = fit {
                let y = path.iter().try_fold(lo, |a, &e| hop(e, a));
                o.x = lo;
                o.profit = y.map_or(f64::NEG_INFINITY, |y| diff(y, lo));
                (o.eth, o.gas, o.cost, o.bytes, o.worst) = (o.profit / per_eth, u, cc, pg.len(), diff(ra[path.len()], lo));
                o.prog = pg;
                final_ra = ra;
            }
        }
        // best extractable value: just below a tick crossing the cycle can net more, since each crossing costs gas
        let mut cmin = c;
        if used != u64::MAX && o.eth > o.cost {
            let mut best = (o.worst - c * per_eth, amounts.clone(), final_ra, used, c, std::mem::take(&mut o.prog));
            'cross: for (k, &e) in path.iter().enumerate() {
                let ed = &self.edges[e as usize];
                let Some(f) = self.info.get(&ed.p).filter(|f| f.native) else { continue };
                // gas is a step function of the input (a step per tick crossed): the net optimum is the gross optimum or
                // just below one of the crossings under it (M2-PROOF.md, section 6), so try every one
                for th in cl_cross(m, &g.pools[ed.p as usize], f, ed.i < ed.j, amounts[k]) {
                    if let Some((_, cut)) = until.filter(|u| Instant::now() >= u.0) {
                        cut.set(true);
                        break 'cross;
                    }
                    let (mut lo, mut hi, mut it) = (U256::ZERO, xu, 0);
                    while hi - lo > U256::from(1u8) && it < 60 {
                        if let Some((_, cut)) = until.filter(|u| Instant::now() >= u.0) {
                            cut.set(true);
                            break 'cross;
                        }
                        it += 1;
                        let mid = (lo + hi) >> 1usize;
                        let ak = path[..k].iter().try_fold(mid, |a, &q| hop(q, a));
                        if ak.is_some_and(|a| a < th) { lo = mid } else { hi = mid }
                    }
                    let mut am = vec![lo];
                    for &q in path {
                        match hop(q, am[am.len() - 1]) {
                            Some(y) => am.push(y),
                            None => break,
                        }
                    }
                    if lo.is_zero() || am.len() != path.len() + 1 {
                        continue;
                    }
                    let Some(ra) = self.amounts(m, alts, g, &opath, lo) else { continue };
                    if let Some((u, cc, pg)) = price(&ra).filter(|x| x.0 != u64::MAX) {
                        cmin = cmin.min(cc);
                        let net = diff(ra[path.len()], lo) - cc * per_eth;
                        if net > best.0 {
                            best = (net, am, ra, u, cc, pg);
                        }
                    }
                }
            }
            let (_, am, ra, u, cc, pg) = best;
            o.x = am[0];
            o.profit = diff(am[path.len()], am[0]);
            o.worst = diff(ra[path.len()], am[0]);
            (o.eth, o.gas, o.cost, o.bytes, o.prog) = (o.profit / per_eth, u, cc, pg.len(), pg);
            final_ra = ra;
        }
        // A6: the cycle's own cost floor, from its plan at a thousandth of the input (none where that does not execute, or
        // where a plan priced here cost less: counted)
        let at = |x: U256| self.amounts(m, alts, g, &opath, x).and_then(|ra| price(&ra)).filter(|x| x.0 != u64::MAX);
        if !idle && self.gasfloor > 0.0 && used != u64::MAX && let Some((us, _, ps)) = at(o.x >> 10usize) {
            // the small plan's least cost over the contexts the next block can execute in (a first swap of a second or of
            // an L1 block costs more: the floor is the cheapest of them)
            let cs = cost(alts.iter().map(|a| crate::exec::simulate(a, &ps, U256::ZERO)).filter(|r| r.0).map(|r| r.1).fold(us, u64::min), &ps);
            // (one cycle in eight is priced at two more inputs between: the assumption's own check)
            if o.x.as_limbs()[0] & 7 == 0 {
                cmin = [3usize, 6].iter().filter_map(|&k| at(o.x >> k)).map(|x| x.1).fold(cmin, f64::min);
                self.a6[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let broken = cmin < cs * self.gasfloor;
            self.a6[broken as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if broken {
                self.a6[3].fetch_max(((1.0 - cmin / cs) * 1e6) as u64, std::sync::atomic::Ordering::Relaxed);
            } else {
                o.floor = cs * self.gasfloor;
            }
        }
        // the program must also run in every context its DEADLINE allows (next second, next L1 block, both): token
        // rounding and per-second state differ there; the most gas it needs bounds the tip and the gas limit
        if late() {
            o.prog.clear();
        }
        let f0 = fails();
        if !o.prog.is_empty() && o.gas != u64::MAX && o.eth > o.cost {
            let (mut runs, read): (Vec<(bool, u64, Vec<u8>)>, u8) = clocked(|| alts.iter().map(|a| crate::exec::simulate(a, &o.prog, U256::ZERO)).collect());
            // (a plan made for the block being built lands in the next one when it comes late, and its DEADLINE holds
            // the second and the L1 number alone: one that read a block number must run there too)
            if read & 32 != 0 && m.ctx.n == m.h.n {
                runs.extend(slips(g, m.rpc, m.h, &self.code, m).iter().map(|a| crate::exec::simulate(a, &o.prog, U256::ZERO)));
            }
            o.gmax = runs.iter().map(|r| r.1).fold(o.gas, u64::max);
            if runs.iter().any(|r| !r.0) {
                // (not a plan: it fails in a context it may land in, `rev` says how; or a read failed there, why 3)
                o.rev = runs.iter().find(|r| !r.0).map_or(vec![], |r| r.2.iter().take(196).copied().collect());
                o.prog.clear();
                if fails() != f0 && !late() {
                    o.why = 3;
                }
            }
        }
        o.sim_us = t.elapsed().as_micros() as u64;
        o.path = opath;
        // the profit's value in ETH: KEPT tokens (USDG) are kept directly with no sale fee; other tokens value via realize()
        if o.profit > 0.0 {
            if KEPT.contains(&self.tok[s as usize]) {
                o.eth = if per_eth.is_finite() && per_eth > 0.0 { o.profit / per_eth } else { 0.0 };
                o.per = if o.eth > 0.0 { per_eth } else { 0.0 };
            } else {
                o.eth = self.realize(m, g, s, U256::from(o.profit as u128)).map_or(0.0, fl);
                o.per = if o.eth > 0.0 { o.profit / o.eth } else { 0.0 };
            }
        }
        o.real = o.worst;
        // o.prog has passed m + all rollover contexts at exact proof_min: capture revm-proven gain before band relaxation
        o.proven = crate::exec::checked_amount(&o.prog);
        // a plan with a sale is counted in WETH from here on: what its proven CHECK/SELL guarantees
        if o.start != WETH && let Some((_, w)) = o.proven.filter(|x| x.0 == WETH) {
            (o.worst, o.per, o.sale) = (w as f64, 1.0, sale.clone().unwrap_or_default());
        }
        // and at the tip M3 bids (send.rs fire: `share` of the margin over the most gas): a pool or token reading the gas
        // price can pay differently there (everything else runs at the base fee and no tip, `Mirror::tx_fees`)
        let net = if o.per > 0.0 && o.gas > 0 && o.gmax >= o.gas { o.worst / o.per - o.cost * o.gmax as f64 / o.gas as f64 } else { 0.0 };
        // (a plan not run at its bid is no plan: M3 would bid a tip it was never verified at)
        if late() {
            o.prog.clear();
            o.proven = None;
        }
        if !o.prog.is_empty() && net > 0.0 {
            // In band mode (guards=0), lower on-chain min from proof_min to exact tight worst-case gas+L1 cost (+2% slack)
            // so moved pools still settle profitably on-chain while never allowing a net-negative WIN.
            if !GUARDS.load(std::sync::atomic::Ordering::Relaxed) {
                let scale = if paid == WETH { 1.0 } else { o.per };
                let c_max = cost(o.gmax, &o.prog);
                let proof_cap = o.proven.map_or(u128::MAX, |x| x.1);
                let band_min = U256::from(((c_max * 1.02 * scale).ceil().max(1.0) as u128).min(proof_cap));
                let keep = less(final_ra[final_ra.len() - 1].saturating_sub(final_ra[0]), 1_000_000_000_000);
                let sold_opt = match &sale {
                    Some(sl) if !sl.is_empty() => self.amounts(m, alts, g, sl, keep),
                    Some(_) => Some(vec![]),
                    None => None,
                };
                if let Some((sl, sold)) = sale.as_ref().zip(sold_opt) {
                    let sweep = paid == crate::exec::USDG || (held + fl(band_min)) / scale.max(1e-300) >= self.sweep;
                    if let Some(bp) = crate::exec::plan(m, g, &self.info, &o.path, &final_ra, band_min, sl, &sold, &[], &[], sweep) {
                        o.bytes = bp.len();
                        o.prog = bp;
                    }
                }
            }
            let fee = m.ctx.fee;
            let share = if o.path.iter().any(|h| self.exotic(g, h.0)) { self.share } else { self.share_plain };
            let share = o.path.iter().filter_map(|h| self.raised.get(&h.0)).fold(share, |a, &b| a.max(b));
            let tip = (share * net / o.gmax as f64) as u64;
            crate::quote::fee_readers();
            let runs: Vec<(bool, u64, Vec<u8>)> = std::iter::once(m).chain(alts).map(|a| {
                a.price.set(Some((fee, fee + tip)));
                let r = crate::exec::simulate(a, &o.prog, U256::ZERO);
                a.price.set(None);
                r
            }).collect();
            (o.gmax, o.readers) = (runs.iter().map(|r| r.1).fold(o.gmax, u64::max), crate::quote::fee_readers());
            if runs.iter().any(|r| !r.0) {
                (o.prog, o.proven, o.why) = (vec![], None, 4);
            } else {
                if let Some(r0) = runs.first() {
                    o.gas = r0.1;
                }
                o.tip = tip;
            }
        }
        Some(o)
    }

    /// The hops selling token s for WETH: its price tree path (none for WETH itself).
    /// m2.conf early=3: the pools searched at the proven length in batches of 8, 16, 32 .. pools, the most mispriced
    /// first (the largest excess of one of its anchor edges).
    fn batches(&self, es: &[u32]) -> Vec<Vec<u32>> {
        let mut top: HashMap<u32, f64> = HashMap::new();
        for &e in es {
            let t = top.entry(self.edges[e as usize].p).or_insert(f64::NEG_INFINITY);
            *t = t.max(self.gx[e as usize]);
        }
        let mut ps: Vec<(f64, u32)> = top.into_iter().map(|(p, x)| (x, p)).collect();
        ps.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let (mut out, mut n, mut it) = (vec![], 8, ps.into_iter().map(|x| x.1).peekable());
        while it.peek().is_some() {
            out.push(it.by_ref().take(n).collect());
            n *= 2;
        }
        out
    }

    fn sale(&self, s: u32) -> Option<Vec<(u32, u8, u8)>> {
        let (mut t, mut v) = (s, vec![]);
        while t != self.starts[0] {
            let (_, back) = *self.ptree.get(t as usize).filter(|x| x.1 != u32::MAX)?;
            let ed = &self.edges[back as usize];
            v.push((ed.p, ed.i, ed.j));
            t = ed.b;
        }
        Some(v)
    }

    /// WETH (wei) for selling `amount` of token s along its price tree path, quoted exactly hop by hop.
    fn realize(&self, m: &Mirror, g: &Graph, s: u32, amount: U256) -> Option<U256> {
        self.sale(s)?.into_iter().try_fold(amount, |a, (p, i, j)| quote(m, &g.pools[p as usize], self.info.get(&p)?, i as usize, j as usize, a))
    }
}

/// An incumbent's proven net (review 2026-11-07): its program's CHECK is on WETH, at its planned worst gain (rounded down:
/// the cycle's gross from WETH, what the sale of that gross pays from another token), or on a kept start token (KEPT) at
/// its gross there, valued at the price ranking uses (`per`); `exact` ran it in every context the next block can execute
/// in, with no tip and with the tip M3 bids (a plan it priced above nothing, so it ran them all), so the token gains at
/// least that much over the executor's balance at the start in each (a hop paying less than its quote reverts: each is
/// paid its planned input, and the executor's balance of every stock token it pays on is checked, `exec::plan`); less
/// `cost` of the costliest run (an incumbent's: `held`). None where the program does not end in such a check.
/// The guaranteed WETH CHECK less the search's held cost, in exact tenths of wei.
fn fifo_net_tenths(o: &Opp, fee: u64, l1u: f64, min_fee: u64, hops: usize) -> Option<U256> {
    if o.prog.is_empty() { return None; }
    let (token, amount) = o.proven.or_else(|| crate::exec::checked_amount(&o.prog))?;
    if token != WETH || o.why != 0 || o.gas == 0 || o.gas == u64::MAX || o.gmax < o.gas ||
        !o.per.is_finite() || o.per <= 0.0 || !(o.worst / o.per - o.cost * o.gmax as f64 / o.gas as f64 > 0.0) ||
        !(0.0..(1u64 << 53) as f64).contains(&l1u) || l1u.fract() != 0.0 || (crate::exec::FEE_CAP * 10.0).fract() != 0.0 {
        return None;
    }
    let fee_hi = U256::from(fee) * U256::from((crate::exec::FEE_CAP * 10.0) as u64);
    let floor = if min_fee > 0 { fee.min(min_fee) } else { fee };
    let fee_lo = U256::from(floor) * U256::from(10);
    let l1 = U256::from(l1u as u64) * U256::from(320);
    let bytes = crate::exec::l1_bytes_hi(&o.prog) as u64;
    let gas_slack = (16_800 + 16_160 * hops as u64).saturating_sub(o.gmax);
    let byte_slack = (64 + 20 * hops as u64).saturating_sub(bytes);
    let held = U256::from(o.gmax) * fee_hi + U256::from(bytes) * l1 +
        U256::from(gas_slack) * (fee_hi - fee_lo) + U256::from(byte_slack) * l1 +
        crate::exec::value_of(&o.prog) * U256::from(10);
    (U256::from(amount) * U256::from(10)).checked_sub(held)
}

fn fifo_lower_net(tenths: U256) -> f64 {
    // Enumeration takes an f64 cutoff. Rounding down twice can only admit additional rivals.
    fdn(tenths / U256::from(10))
}

fn fifo_unrelated(pool: &Pool, endpoints: &HashSet<Address>) -> bool {
    // A discovery row for a multilateral pool may omit another token until it is probed.
    if !matches!(pool.fam, Fam::V2 | Fam::V3 | Fam::V4) { return false; }
    let [a,b] = pool.tokens.as_slice() else { return false; };
    let norm = |t: &Address| if ETHS.contains(t) { WETH } else { *t };
    let (a,b)=(norm(a),norm(b));
    a != b && !endpoints.contains(&a) && !endpoints.contains(&b)
}

fn fifo_complete(covered: bool, hops: usize, levels: impl IntoIterator<Item = usize>, truncated: usize, unbounded_cut: bool) -> bool {
    let mut levels = levels.into_iter().peekable();
    covered && (2..=3).contains(&hops) && truncated == 0 && !unbounded_cut &&
        levels.peek().is_some() && levels.all(|l| l >= hops)
}

fn proven_net(o: &Opp, cost: &(dyn Fn(u64, &[u8]) -> f64 + Sync)) -> Option<f64> {
    if o.prog.is_empty() { return None; }
    o.proven.or_else(|| crate::exec::checked_amount(&o.prog))
        .filter(|x| x.0 == WETH || x.0 == o.start && KEPT.contains(&x.0) && o.per > 0.0)
        .map(|x| x.1 as f64 / (if x.0 == WETH { 1.0 } else { o.per }) - cost(o.gmax, &o.prog))
}

// Rank complete executor witnesses using the same guaranteed net as the incumbent update. Worst-context
// predicted realized net breaks equal checklist payouts. A failing larger gross cannot displace a verified plan.
fn grid_net(o: &Opp, held: &(dyn Fn(u64, &[u8]) -> f64 + Sync)) -> Option<(f64, f64)> {
    if o.why != 0 || o.prog.is_empty() || o.gas == 0 || o.gas == u64::MAX || o.gmax < o.gas || !(o.per > 0.0) {
        return None;
    }
    // A nonpositive margin after worst-context gas skips bid validation in exact_seeded.
    let gross = o.worst / o.per;
    if !(gross - o.cost * o.gmax as f64 / o.gas as f64 > 0.0) { return None; }
    let guaranteed = proven_net(o, held)?;
    let net = gross - held(o.gmax, &o.prog);
    (guaranteed.is_finite() && net.is_finite()).then_some((guaranteed, net))
}

// Bounded witness search over the existing sizing domain. Include its two integer endpoints and the
// original seed. A factor of 256 covers 128 bits in at most 16 intervals; sample the nearer fee tier
// at seed * 16 and seed / 16 too. No quote on this grid rules out a different integer input.
fn visit_size_grid(initial: u128, max: u128, mut visit: impl FnMut(U256) -> bool) -> bool {
    if max == 0 { return true; }
    let seed = initial.clamp(1, max);
    if !visit(U256::from(seed)) { return false; }
    let mut x = seed;
    for step in [16, 16].into_iter().chain(std::iter::repeat(256)) {
        if x == max { break; }
        x = x.saturating_mul(step).min(max);
        if !visit(U256::from(x)) { return false; }
    }
    x = seed;
    for step in [16, 16].into_iter().chain(std::iter::repeat(256)) {
        if x == 1 { break; }
        x = (x / step).max(1);
        if !visit(U256::from(x)) { return false; }
    }
    true
}

/// Pieces covering two contexts' pieces of one pool, piece by piece (the larger rate and cap, the smaller curvature): each
/// then covers its own in both; None where their counts differ.
fn widest(a: Prof, v: Prof) -> Option<Prof> {
    (a.1.len() == v.1.len()).then(|| (a.0.max(v.0), a.1.iter().zip(&v.1).map(|(p, q)| [p[0].max(q[0]), p[1].min(q[1]), p[2].max(q[2])]).collect()))
}

/// `f`'s result, or None where it missed state (its misses fetched still): a refinement of an unproven bound is skipped
/// then, the edge's state stays known (`lost` counts them out of the edge's misses; `fails` is every mirror's count).
fn part<T>(fails: &dyn Fn() -> u32, lost: &std::cell::Cell<u32>, f: impl FnOnce() -> Option<T>) -> Option<T> {
    let n = fails();
    let r = f();
    let d = fails() - n;
    lost.set(lost.get() + d);
    r.filter(|_| d == 0)
}

/// The words a bound of pool p read (`logged`) that a write to would not mark p changed: not its own slots, nor watched
/// for it already. An account's balance is never one: every account revm loads reads one, so a payment to any (WETH
/// takes some each block) would bound every pool again (a pool pricing from its ETH balance writes storage as it swaps).
/// Words read, each once.
fn once(mut d: Vec<(Address, B256, B256)>) -> Vec<(Address, B256, B256)> {
    d.sort_unstable_by_key(|x| (x.0, x.1));
    d.dedup_by_key(|x| (x.0, x.1));
    d
}

/// ArbOS words neither (they change no pool: Graph::apply; their readers read the clock), nor a span's absent word
/// read as zero (`Mirror::foreign`: there is no word to keep).
fn deps(m: &Mirror, g: &Graph, p: u32, rd: &[(Address, B256, B256)]) -> Vec<(Address, B256, B256)> {
    rd.iter().copied().filter(|&(a, k, _)| k != BAL && a != ARBOS && !m.foreign(a, k) && g.slots.get(&(a, k)).is_none_or(|x| x.1 != p) && !g.dep.get(&(a, k)).is_some_and(|v| v.contains(&p))).collect()
}

/// Mirrors of the contexts `cs` on `m`'s state and fetch mode.
fn mirrors<'a>(g: &'a Graph, rpc: &'a Rpc, h: Hdr, code: &'a HashMap<Address, Code>, m: &Mirror, cs: &[Hdr]) -> Vec<Mirror<'a>> {
    cs.iter()
        .map(|&c| {
            let mut a = Mirror::new(g, rpc, h, code);
            (a.defer, a.ctx) = (m.defer, c);
            (a.fetch.set(m.fetch.get()), a.left.set(m.left.get()));
            *a.log.borrow_mut() = m.log.borrow().as_ref().map(|_| vec![]);
            *a.full_rd.borrow_mut() = m.full_rd.borrow().as_ref().map(|_| vec![]);
            *a.full_spans.borrow_mut() = m.full_spans.borrow().as_ref().map(|_| vec![]);
            *a.memo.borrow_mut() = m.memo.borrow().as_ref().map(|_| Default::default());
            a
        })
        .collect()
}

/// These three sibling mirrors have just been constructed on the same graph. A complete local
/// probe at ts+1 that never read L1 must follow the same path at ts+1/l1+1. Inline reads
/// may be enabled, provided the probe actually used only the shared graph and code. Its
/// dependencies are already collected by the caller. The original mirror may hold
/// fetched words that none of its siblings can see, so always probe the l1-only sibling.
fn fresh_rollover_samples(ts: &Mirror, l1: &Mirror, both: &Mirror, mut sample: impl FnMut(&Mirror)) {
    let before = ts.fails.get();
    let (_, bits) = clocked(|| sample(ts));
    sample(l1);
    let local = !ts.fetch.get() || ts.log.borrow().as_ref().is_some_and(|reads| {
        reads.iter().all(|&(addr, key, value)| ts.graph().slots.get(&(addr, key)).is_some_and(|word| word.0 == value))
    });
    if !ts.defer || !local || !ts.got.borrow().is_empty() || !ts.new_code.borrow().is_empty()
        || ts.fails.get() != before || ts.late.get() || bits & 32 != 0
    {
        sample(both);
    }
}

/// Mirrors of the contexts a plan must also survive besides `m`'s (the executor's DEADLINE allows exactly these): its
/// execution rolling to the next second, the next L1 block, or both (same state and fetch mode).
fn rollovers<'a>(g: &'a Graph, rpc: &'a Rpc, h: Hdr, code: &'a HashMap<Address, Code>, m: &Mirror) -> Vec<Mirror<'a>> {
    let c = m.ctx;
    mirrors(g, rpc, h, code, m, &[Hdr { ts: c.ts + 1, ..c }, Hdr { l1: c.l1 + 1, ..c }, Hdr { ts: c.ts + 1, l1: c.l1 + 1, ..c }])
}

/// And of those four contexts one block on (`m`'s and its rollovers): where a plan made for the block being built
/// runs if it lands a block late.
fn slips<'a>(g: &'a Graph, rpc: &'a Rpc, h: Hdr, code: &'a HashMap<Address, Code>, m: &Mirror) -> Vec<Mirror<'a>> {
    let c = Hdr { n: m.ctx.n + 1, ..m.ctx };
    mirrors(g, rpc, h, code, m, &[c, Hdr { ts: c.ts + 1, ..c }, Hdr { l1: c.l1 + 1, ..c }, Hdr { ts: c.ts + 1, l1: c.l1 + 1, ..c }])
}

/// Debug (`graph opttest`): every solver evaluation on a fixed path, then the exact amounts and profit around its answer.
pub fn trace(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], x0: f64) {
    let hop = |n: usize, a: U256| {
        let (p, i, j) = path[n];
        quote(m, &g.pools[p as usize], info.get(&p)?, i as usize, j as usize, a)
    };
    let hopd = |n: usize, a: U256| -> Option<(U256, f64, f64)> {
        let (p, i, j) = path[n];
        let r = quote_d(m, &g.pools[p as usize], info.get(&p)?, i as usize, j as usize, a).map(|t| shape(a, t, &|b| hop(n, b)));
        println!("  hop {n} in {a} -> {r:?}");
        r
    };
    // each hop at x0 and 1000 x0: our model on the mirror against revm on the node (eth_call), same inputs
    let code = HashMap::new();
    let mut mn = Mirror::new(g, m.rpc, m.h, &code);
    mn.node = true;
    for x in [x0, x0 * 1e3] {
        let mut a = U256::from(x as u128);
        for (n, &(p, i, j)) in path.iter().enumerate() {
            let f = info.get(&p).copied().unwrap_or_default();
            let (ours, node) = (hop(n, a), quote(&mn, &g.pools[p as usize], &Info { native: false, port: false, ..f }, i as usize, j as usize, a));
            println!("  node check hop {n} {:?} native {} port {} in {a}: ours {ours:?} node {node:?}{}", g.pools[p as usize].fam, f.native, f.port, if ours == node { "" } else { "  <-- DIFFERS" });
            let Some(y) = ours else { break };
            a = y;
        }
    }
    let caps: Vec<f64> = path.iter().map(|&(p, _, j)| info.get(&p).map_or(f64::INFINITY, |f| cap(m, &g.pools[p as usize], f, j as usize))).collect();
    let r = solve(x0, x0 * 1e15, &caps, &hopd, f64::NEG_INFINITY, None);
    println!("caps {caps:?} -> {:?}", r.as_ref().map(|r| (r.0, r.1[0], r.2)));
    let Some((_, am, _)) = r else { return };
    for f in [0.9, 0.99, 0.999, 0.9999, 1.0, 1.0001, 1.001, 1.01, 1.1] {
        let x = U256::from((fl(am[0]) * f) as u128);
        let mut a = vec![x];
        while a.len() <= path.len() && let Some(y) = hop(a.len() - 1, a[a.len() - 1]) {
            a.push(y);
        }
        println!("  x*{f}: {a:?} profit {}", if a.len() > path.len() { diff(a[path.len()], x) } else { f64::NAN });
    }
}

/// A hop's exact output with its shape; without an exact slope, the slope from a central difference of exact quotes q,
/// wide enough to move the output ~2^24 units (rounding error ~1e-7): units of the output's own quantum, the common
/// divisor of the three outputs where it is 16 or more (a pool counting in coarser units pays in multiples of them: Fluid's
/// 12 decimals are 10^6 wei, and a step 2^24 wei wide read its rate 5% off at every size, run 215).
fn shape(a: U256, (y, s, k): (U256, f64, f64), q: &dyn Fn(U256) -> Option<U256>) -> (U256, f64, f64) {
    if s.is_finite() {
        return (y, s, k);
    }
    let h = (a.saturating_mul(U256::from(1u32 << 24)) / y.max(U256::from(1u8))).max(U256::from(1u8)).min(a >> 1usize);
    if h.is_zero() {
        return (y, s, k);
    }
    let at = |h: U256| q(a + h).zip(q(a - h)).map(|(u, d)| (u, d, diff(u, d) / (2.0 * fl(h))));
    let gcd = |mut a: U256, mut b: U256| {
        while !b.is_zero() {
            (a, b) = (b, a % b);
        }
        a
    };
    let Some((u, d, s1)) = at(h) else { return (y, f64::NAN, k) };
    let g = gcd(gcd(u, d), y);
    let wide = h.saturating_mul(g).min(a >> 1usize);
    (y, if g >= U256::from(16u8) && wide > h { at(wide).map_or(s1, |x| x.2) } else { s1 }, k)
}

/// Optimal input of a cycle: solves F'(x) = 1 for the cycle map F, starting at x0, never above hi.
/// Each hop gives its exact output with its local shape y + s d / (1 + k d) (k NaN where unknown). Shapes compose in
/// closed form (S = product of slopes, K = sum of each k times the slopes before it) with optimum d = (sqrt S - 1) / K:
/// exact within the current ranges of constant-product and concentrated-liquidity hops, a Newton step for the others
/// (their k from their last two slopes, first from a constant-product pool holding the hop's output capacity cap).
/// A bracket F'(lo) > 1 > F'(hi) guards every step: a step leaving it takes the secant of F' between its ends where both
/// slopes are known (well inside it), else halves it. Done when the step or the model's remaining gain is negligible, or
/// when a concave profit can gain no more than that inside the bracket (under the tangents at its ends) or cannot reach
/// `bar` there (the caller prices nothing below it).
/// Returns the best exact profit seen, its hop amounts and the iterations used.
fn solve(x0: f64, mut hi: f64, caps: &[f64], hopd: &dyn Fn(usize, U256) -> Option<(U256, f64, f64)>, bar: f64, until: Option<(Instant, &std::cell::Cell<bool>)>) -> Option<(f64, Vec<U256>, u8)> {
    let (n, mut lo, mut x) = (caps.len(), 0.0, x0);
    let mut last = vec![(0.0, f64::NAN); n];
    let mut best: Option<(f64, Vec<U256>)> = None;
    let (mut iters, mut fin) = (0u8, false);
    // profit and slope of F at the bracket's ends (slope NaN: none yet, or the upper end reverted)
    let (mut el, mut eh) = ((0.0, f64::NAN), (0.0, f64::NAN));
    while iters < 40 && x <= hi {
        // out of time: the caller learns the optimum is not established
        if let Some((_, cut)) = until.filter(|u| Instant::now() >= u.0) {
            cut.set(true);
            break;
        }
        iters += 1;
        let mut am = vec![U256::from(x as u128)];
        let (mut sl, mut kk) = (1.0, 0.0);
        for (h, l) in last.iter_mut().enumerate() {
            let Some((y, s1, k1)) = hopd(h, am[h]) else { break };
            let (a, (pa, ps)) = (fl(am[h]), *l);
            let k1 = if k1.is_finite() {
                k1
            } else if ps > 0.0 && s1 > 0.0 && (pa - a).abs() > a * 1e-9 {
                ((s1 / ps).sqrt() - 1.0) / (pa - a)
            } else if caps[h] > 0.0 && caps[h].is_finite() {
                s1 / caps[h]
            } else {
                let u = fl(y) / (a * s1);
                (u - 1.0) / (a * u)
            };
            *l = (a, s1);
            (sl, kk) = (sl * s1, kk + k1.max(0.0) * sl);
            am.push(y);
        }
        let ok = am.len() > n;
        let pr = if ok { diff(am[n], am[0]) } else { f64::NAN };
        if ok && best.as_ref().is_none_or(|b| pr > b.0) {
            best = Some((pr, am));
        }
        if !ok || !(sl >= 0.0) {
            // a hop reverted (or would just above): too large once a smaller input worked, else too small to come out
            if lo > 0.0 {
                (hi, eh) = (x, (0.0, f64::NAN));
                x = if hi > 4.0 * lo { (lo * hi).sqrt() } else { 0.5 * (lo + hi) };
            } else {
                x *= 16.0;
            }
            continue;
        }
        if sl <= 1.0 && lo == 0.0 {
            fin = true;
            break;
        }
        if sl > 1.0 { (lo, el) = (x, (pr, sl)) } else { (hi, eh) = (x, (pr, sl)) }
        let d = if kk > 0.0 { (sl.sqrt() - 1.0) / kk } else { 15.0 * x };
        let mut nx = x + d;
        if !(nx > lo && nx < hi) {
            let (w, s) = (hi - lo, lo + (el.1 - 1.0) / (el.1 - eh.1) * (hi - lo));
            nx = if s > lo + w / 64.0 && s < hi - w / 64.0 { s } else if hi > 4.0 * lo { (lo * hi).sqrt() } else { 0.5 * (lo + hi) };
        }
        // done when the step is below a billionth of x, or the model's remaining gain or the bracket's (where the end
        // tangents meet; the lower one alone below a reverted end) below a billionth of the profit, or under `bar`
        let b = best.as_ref().map_or(0.0, |b| b.0);
        let gain = if kk > 0.0 { (sl.sqrt() - 1.0).powi(2) / kk } else { f64::INFINITY };
        let (a, c) = (el.1 - 1.0, 1.0 - eh.1);
        let top = if lo == 0.0 { f64::INFINITY } else if c > 0.0 { el.0 + a * ((eh.0 - el.0 + c * (hi - lo)) / (a + c)).clamp(0.0, hi - lo) } else { el.0 + a * (hi - lo) };
        if (nx - x).abs() <= (x * 1e-9).max(1.0) || gain.min(top - b) <= (b * 1e-9).max(1.0) || top < bar {
            fin = true;
            break;
        }
        x = nx;
    }
    // stopped by the iteration limit: not converged, so not established either
    if let Some((_, cut)) = until.filter(|_| iters >= 40 && !fin) {
        cut.set(true);
    }
    best.filter(|b| b.0 > 0.0).map(|(p, am)| (p, am, iters))
}

fn certify(m: &Mirror, p: &Pool, zf: bool) -> (bool, Option<f64>) {
    if p.fam != Fam::V4 {
        return (true, None);
    }
    let (fee, hook) = (wd(&p.arg(0).0, 0), U256::from_be_bytes(p.arg(2).0));
    if hook.bit(3) || hook.bit(2) {
        return (false, None);
    }
    if fee != U256::from(0x800000u32) || !hook.bit(7) {
        return (true, None);
    }
    // the fee-free rate at the first liquid price on the way (the hook sets only the fee, E2); 0 with no liquidity that way
    match curve(m, p, &Info::default(), zf, None, false) {
        Some((r, _)) => (true, Some(r)),
        None => (false, None),
    }
}

/// The largest fee a dynamic-fee Curve pool can take, as a fraction of the output (M2-PROOF.md, E5): `out_fee` of a
/// cryptoswap pool, `fee x offpeg_fee_multiplier` of a stableswap-NG pool (its dynamic fee peaks there). None otherwise.
/// The size a port's tangent is taken at (E9) and its exact output there: the smallest of 1, 10, 100.. units up to `x0`
/// that has one. Any size with an exact output gives a sound tangent (the output only grows up to it, and the slope
/// there bounds every later rate), so where the port's own model prices a size (`model`), that one alone is quoted in
/// full (`full`): each smaller size the model does not price would cost a simulation to learn that it does not execute
/// (Balancer V3 under its minimum trade: up to six an edge, ~1 ms, and what the simulation read then tied the edge to
/// words every swap in the Vault writes). Where the model prices none, or its size has no full quote: one by one as before.
fn first_priced(x0: U256, model: Option<&dyn Fn(U256) -> bool>, full: &dyn Fn(U256) -> Option<U256>) -> (U256, Option<U256>) {
    let ten = U256::from(10u8);
    if let Some(model) = model {
        let mut xs = U256::from(1u8);
        while xs <= x0 && !model(xs) {
            xs *= ten;
        }
        if xs <= x0 && let Some(y) = full(xs) {
            return (xs, Some(y));
        }
    }
    let (mut xs, mut ys) = (U256::from(1u8), None);
    while xs <= x0 && ys.is_none() {
        ys = full(xs);
        if ys.is_none() {
            xs *= ten;
        }
    }
    (xs, ys)
}

fn fee_cap(m: &Mirror, p: &Pool) -> Option<f64> {
    if p.fam != Fam::Curve {
        return None;
    }
    let u = |sig: &str| view(m, p.addr, cd(sig, &[])).filter(|r| r.len() >= 32).map(|r| fl(wd(&r, 0)));
    if let Some(o) = u("out_fee()") {
        return Some(o / 1e10);
    }
    Some(u("fee()")? * u("offpeg_fee_multiplier()")?.max(1e10) / 1e20)
}

/// Exact integers for the completion certificate: 2048 bits, every product and sum checked, 2000 bits at most.
type W = alloy_primitives::ruint::Uint<2048, 32>;

fn w(x: U256) -> W {
    W::from_limbs_slice(x.as_limbs())
}

fn mulw(a: W, b: W) -> Option<W> {
    a.checked_mul(b).filter(|p| p.bit_len() <= 2000)
}

fn addw(a: W, b: W) -> Option<W> {
    a.checked_add(b).filter(|p| p.bit_len() <= 2000)
}

/// An exact dyadic rational (-1)^n m 2^e (a float's value, or a sum or product of them).
#[derive(Clone, Copy)]
struct Q {
    n: bool,
    m: W,
    e: i32,
}

impl Q {
    fn mk(n: bool, m: W, e: i32) -> Q {
        Q { n: n && !m.is_zero(), m, e }
    }
    fn of(v: f64) -> Option<Q> {
        let (b, ex) = (v.to_bits(), ((v.to_bits() >> 52) & 0x7ff) as i32);
        let fr = b & ((1u64 << 52) - 1);
        v.is_finite().then(|| if ex == 0 { Q::mk(v < 0.0, W::from(fr), -1074) } else { Q::mk(v < 0.0, W::from(fr | 1 << 52), ex - 1075) })
    }
    fn int(m: W) -> Q {
        Q::mk(false, m, 0)
    }
    fn shl(&self, k: i32) -> Option<W> {
        let k = k.max(0) as usize;
        if self.m.is_zero() { Some(W::ZERO) } else { (self.m.bit_len() + k <= 2000).then(|| self.m << k) }
    }
    fn mul(self, o: Q) -> Option<Q> {
        Some(Q::mk(self.n != o.n, mulw(self.m, o.m)?, self.e + o.e))
    }
    fn add(self, o: Q) -> Option<Q> {
        if self.m.is_zero() || o.m.is_zero() {
            return Some(if self.m.is_zero() { o } else { self });
        }
        let e = self.e.min(o.e);
        let (a, b) = (self.shl(self.e - e)?, o.shl(o.e - e)?);
        Some(if self.n == o.n { Q::mk(self.n, addw(a, b)?, e) } else if a >= b { Q::mk(self.n, a - b, e) } else { Q::mk(o.n, b - a, e) })
    }
    fn sub(self, o: Q) -> Option<Q> {
        self.add(Q::mk(!o.n, o.m, o.e))
    }
    /// floor as (negative, magnitude)
    fn floor(self) -> Option<(bool, W)> {
        if self.e >= 0 {
            return Some((self.n, self.shl(self.e)?));
        }
        let k = (-self.e) as usize;
        let (q, rem) = if k >= 2048 { (W::ZERO, !self.m.is_zero()) } else { (self.m >> k, (self.m >> k) << k != self.m) };
        let m = if self.n && rem { addw(q, W::from(1u8))? } else { q };
        Some((self.n && !m.is_zero(), m))
    }
}

/// The values as integers over a common power of two: (negative, magnitude).
fn align<const N: usize>(q: [Q; N]) -> Option<[(bool, W); N]> {
    let e = q.iter().filter(|x| !x.m.is_zero()).map(|x| x.e).min().unwrap_or(0);
    let mut out = [(false, W::ZERO); N];
    for (o, x) in out.iter_mut().zip(q) {
        *o = (x.n, x.shl(x.e - e)?);
    }
    Some(out)
}

fn sadd((n1, m1): (bool, W), (n2, m2): (bool, W)) -> Option<(bool, W)> {
    Some(if n1 == n2 { (n1, addw(m1, m2)?) } else if m1 >= m2 { (n1 && m1 != m2, m1 - m2) } else { (n2, m2 - m1) })
}

/// The integers x >= 1 left by the constraints so far: lo <= x <= hi (no hi: unbounded).
struct Win {
    lo: W,
    hi: Option<W>,
    empty: bool,
}

impl Win {
    fn cut_hi(&mut self, v: W) {
        self.hi = Some(self.hi.map_or(v, |h| h.min(v)));
    }
    /// m x >= n
    fn lin(&mut self, m: Q, n: Q) -> Option<()> {
        let [(mn, mm), (nn, nm)] = align([m, n])?;
        if mm.is_zero() {
            self.empty |= !nm.is_zero() && !nn;
        } else if !mn {
            if !nn && !nm.is_zero() {
                self.lo = self.lo.max(addw(nm, mm - W::from(1u8))? / mm);
            }
        } else if !nn && !nm.is_zero() {
            self.empty = true;
        } else {
            self.cut_hi(nm / mm);
        }
        Some(())
    }
    /// a x^2 + b x + c <= 0 with a >= 0: exactly the integers between the roots (4 a P(x) = (2 a x + b)^2 - D,
    /// and an integer's square is at most D iff its absolute value is at most isqrt(D))
    fn quad(&mut self, a: Q, b: Q, c: Q) -> Option<()> {
        let [(_, am), (bn, bm), (cn, cm)] = align([a, b, c])?;
        if am.is_zero() {
            return self.lin(Q::mk(!b.n, b.m, b.e), c);
        }
        let (bb, ac) = (mulw(bm, bm)?, mulw(mulw(am, cm)?, W::from(4u8))?);
        let dl = if cn {
            addw(bb, ac)?
        } else if bb < ac {
            self.empty = true;
            return Some(());
        } else {
            bb - ac
        };
        let (j, den, nb) = (dl.root(2), addw(am, am)?, (!bn && !bm.is_zero(), bm));
        let (hi, lo) = (sadd(nb, (false, j))?, sadd(nb, (true, j))?);
        if hi.0 {
            self.empty = true;
        } else {
            self.cut_hi(hi.1 / den);
        }
        if !lo.0 && !lo.1.is_zero() {
            self.lo = self.lo.max(addw(lo.1, den - W::from(1u8))? / den);
        }
        Some(())
    }
}

/// The could-beat window of integer inputs x >= 1 whose gross output less x may reach h: the composed
/// Moebius bound min(c + r x / (1 + r q x), k) and every composed line alpha + beta x (output at most that). None: an
/// exact computation overflowed (unknown, never a rejection).
fn win(bd: Option<Bd>, ln: &[(f64, f64)], h: W) -> Option<Win> {
    // an upper bound loses nothing sound by rounding its constants up (q down) to a multiple of 2^-k: a subnormal constant
    // would widen every exact integer below by a thousand bits
    let (fine, coarse) = (|v: f64, k: i32| (v * 2f64.powi(k)).ceil() / 2f64.powi(k), |v: f64, k: i32| (v * 2f64.powi(k)).floor() / 2f64.powi(k));
    let mut v = Win { lo: W::from(1u8), hi: None, empty: false };
    let (hq, one) = (Q::int(h), Q::int(W::from(1u8)));
    if let Some(b) = bd {
        let (r, q) = (fine(b.r, 100), coarse(b.q, 200));
        let (a, bb, d) = (Q::of(r)?, Q::of(r)?.mul(Q::of(q)?)?, hq.sub(Q::of(fine(b.c, 64))?)?);
        v.quad(bb, one.add(bb.mul(d)?)?.sub(a)?, d)?;
        if b.k.is_finite() {
            let (n, m) = Q::of(b.k)?.sub(hq)?.floor()?;
            if n { v.empty = true } else { v.cut_hi(m) }
        }
    }
    for &(al, be) in ln {
        v.lin(Q::of(fine(be, 100))?.sub(one)?, hq.sub(Q::of(fine(al, 64))?)?)?;
    }
    Some(v)
}

/// The hop lines (a, d) composed from the first hop: alpha <- a + d alpha, beta <- d beta from (0, 1); a bound of the
/// whole cycle's output alpha + beta x (nonnegative slopes), rounded up.
fn compose(hops: &[(f64, f64)]) -> Option<(f64, f64)> {
    let (mut al, mut be) = (0.0, 1.0);
    for &(a, d) in hops {
        (al, be) = (up(a + mul_up(d, al)), mul_up(d, be));
    }
    (al.is_finite() && be.is_finite()).then_some((al, be))
}

/// The integers of lo..=hi that are none of ex, as intervals.
fn holes(lo: W, hi: W, ex: &mut [W]) -> Vec<(W, W)> {
    ex.sort_unstable();
    let (mut out, mut a) = (vec![], lo);
    for &x in ex.iter().filter(|&&x| x >= lo && x <= hi) {
        if x > a {
            out.push((a, x - W::from(1u8)));
        }
        a = x + W::from(1u8);
    }
    if a <= hi {
        out.push((a, hi));
    }
    out
}

/// The integer intervals still possible: None unknown (overflow), Some(None) an unbounded window, else the intervals.
fn left(bd: Option<Bd>, ln: &[(f64, f64)], h: W, ex: &mut [W]) -> Option<Option<Vec<(W, W)>>> {
    let v = win(bd, ln, h)?;
    Some(match v.hi {
        _ if v.empty => Some(vec![]),
        None => None,
        Some(hi) => Some(if v.lo > hi { vec![] } else { holes(v.lo, hi, ex) }),
    })
}

/// Extra quotes a candidate's residual queue may take.
const QUOTES: usize = 12;

/// Completion by the integer window: a cycle of `n` hops (`hop` quotes one, `line` gives its supporting
/// line at an input) cannot beat gross h at any integer input x >= 1 but those in `done` (inputs exactly evaluated with a
/// net at most the bar). The window of the Moebius bound `bd` and the lines through the quote at `x0` is cut; what is left
/// is quoted at midpoints (at most `extra` quotes before `until`), each exact point removed if its gross is under h and
/// each quote adding a line. 0: closed with no extra quote, 1: after extra quotes, 2: a residual left, 3: not decided (an
/// overflow, a failed quote), 4: out of time, 5: a hop line below that hop's exact output (`viol` told). An unknown is
/// never a rejection.
#[allow(clippy::too_many_arguments)]
fn close(bd: Option<Bd>, h: W, n: usize, hop: &dyn Fn(usize, U256) -> Option<U256>, line: &dyn Fn(usize, U256) -> Option<(f64, f64)>, x0: U256, done: &[U256], until: impl Into<Option<Instant>>, extra: usize, exact: bool, viol: &dyn Fn((usize, U256, U256, (f64, f64)))) -> u8 {
    let until = until.into();
    let (mut lines, mut ex): (Vec<(f64, f64)>, Vec<W>) = (vec![], done.iter().map(|&x| w(x)).collect());
    // the quote at x: its gross under h removes x, its hop lines (each hop having one) compose to a cycle line
    // a hop line its own exact output exceeds is wrong (its proof does not hold here): the window is never closed by it
    // an exact input (not one evaluated already) whose gross meets h stays in the window for good: no quote can close it
    let (bad, stuck) = (std::cell::Cell::new(None), std::cell::Cell::new(false));
    let probe = |x: U256, lines: &mut Vec<(f64, f64)>, ex: &mut Vec<W>| -> Option<()> {
        let (mut am, mut hl, mut all) = (vec![x], vec![], true);
        for k in 0..n {
            am.push(hop(k, am[k])?);
            match line(k, am[k]) {
                Some(l) => {
                    if fdn(am[k + 1]) > up(l.0 + mul_up(l.1, fup(am[k]))) {
                        bad.set(Some((k, am[k], am[k + 1], l)));
                    }
                    hl.push(l)
                }
                None => all = false,
            }
        }
        if exact && w(am[n]) < w(x) + h {
            ex.push(w(x));
        } else if exact && !done.contains(&x) {
            stuck.set(true);
        }
        lines.extend(compose(&hl).filter(|_| all));
        Some(())
    };
    match left(bd, &lines, h, &mut ex) {
        None => return 3,
        Some(Some(v)) if v.is_empty() => return 0,
        _ => {}
    }
    _ = probe(x0, &mut lines, &mut ex);
    if let Some(b) = bad.get() {
        viol(b);
        return 5;
    }
    if stuck.get() {
        return 2;
    }
    let mut cur = match left(bd, &lines, h, &mut ex) {
        None => return 3,
        Some(Some(v)) if v.is_empty() => return 0,
        Some(v) => v,
    };
    for _ in 0..extra {
        let Some(v) = cur else { return 2 };
        if expired(until) {
            return 4;
        }
        let Some(&(lo, hi)) = v.iter().max_by_key(|(a, b)| *b - *a) else { return 1 };
        let x = lo + (hi - lo) / W::from(2u8);
        if x.bit_len() > 256 {
            return 2;
        }
        let x = U256::from_limbs(x.as_limbs()[..4].try_into().unwrap());
        if probe(x, &mut lines, &mut ex).is_none() {
            return 3;
        }
        if let Some(b) = bad.get() {
            viol(b);
            return 5;
        }
        if stuck.get() {
            return 2;
        }
        cur = match left(bd, &lines, h, &mut ex) {
            None => return 3,
            Some(Some(v)) if v.is_empty() => return 1,
            Some(v) => v,
        };
    }
    2
}

/// A constant-product pair's output bound (M2-PROOF.md, E3): spot rate after the learned fee and curvature 1/reserve
/// out; the pair counts any excess balance of the input token as input for the next swap, worth at most rate x excess.
/// `cp` for the curve test (`graph curvetest`): (rate, curvature, constant) where the pair's fee held.
pub fn cp_test(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize) -> Option<(f64, f64, f64)> {
    cp(m, p, f, i, j)
}

/// Per constant-product direction (pair, i, j, fee): the words its swap read and did not write where its fee last held
/// (its configuration: a fee, a fee manager, a factory switch; not reserves, accumulators, lock, token storage). While
/// every one is unchanged its K check, the code's, holds again: no new simulation.
static V2FEE: std::sync::LazyLock<std::sync::RwLock<HashMap<(Address, u8, u8, (u64, u64)), Vec<(Address, B256, B256)>>>> = std::sync::LazyLock::new(Default::default);

/// Whether the pair's fee holds now: its configuration words unchanged since it last held, else `v2fee_holds` again.
fn fee_holds(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize) -> bool {
    let _at = crate::quote::at(p);
    let key = (p.addr, i as u8, j as u8, f.fee);
    if let Some(w) = V2FEE.read().unwrap().get(&key) {
        let was = m.miss.replace(false);
        let same = w.iter().all(|&(a, k, v)| m.read(a, k) == U256::from_be_bytes(v.0));
        let missed = m.miss.get();
        m.miss.set(was || missed);
        // a word not mirrored yet (fetched for the next block): undecided, no simulation (it would miss too)
        if missed || same {
            return same && !missed;
        }
    }
    let ((held, wr), reads) = logged(m, || written(|| v2fee_holds(m, p, i, j, f.fee)));
    // undecided (state missed): the configuration it last held under stays; failed: dropped
    if held != Some(true) {
        if held == Some(false) {
            V2FEE.write().unwrap().remove(&key);
        }
        return false;
    }
    let wr: HashSet<(Address, B256)> = wr.into_iter().map(|w| (w.0, w.1)).collect();
    let mut cfg: Vec<(Address, B256, B256)> = reads.into_iter().filter(|x| !p.tokens.contains(&x.0) && x.1 != BAL && !wr.contains(&(x.0, x.1))).collect();
    (cfg.sort_unstable(), cfg.dedup());
    V2FEE.write().unwrap().insert(key, cfg);
    true
}

fn cp(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize) -> Option<(f64, f64, f64)> {
    fee_holds(m, p, f, i, j).then_some(())?;
    let (r, q, e, o) = cp_raw(m, p, f, i, j)?;
    Some((r, q, up(mul_up(e, r) + o)))
}

/// The pair's rate (up), curvature (down), excess input balance (up) and excess output balance (up): out(z) <= o +
/// 1 / (1 / (r (z + e)) + q). The K check counts an output-side surplus as input of that token, so at most it more is paid
/// out (review 2026-11-07).
fn cp_raw(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let rs = view(m, p.addr, cd("getReserves()", &[]))?;
    let (ri, ro) = (wd(&rs, i), wd(&rs, j));
    let bal = |t: usize| {
        let (ok, b, _) = exec(m, DEAD, *p.tokens.get(t)?, &cd("balanceOf(address)", &[aw(p.addr)]), &[]);
        (ok && b.len() >= 32).then(|| wd(&b, 0))
    };
    let (bi, bo) = (bal(i)?, bal(j)?);
    if ri.is_zero() || ro.is_zero() || f.fee.1 == 0 {
        return None;
    }
    // outward: rate up, curvature down, and the prefunded surpluses taken in integers before conversion
    let r = up(up(up(f.fee.0 as f64 / f.fee.1 as f64) * fup(ro)) / fdn(ri));
    Some((r, dn(1.0 / fup(ro)), fup(bi.saturating_sub(ri)), fup(bo.saturating_sub(ro))))
}

/// The tangent at input u of the pair's bound M(s) = r s / (1 + r q s), taken for input x with excess e: a + d z bounds
/// M(z + e) for every z >= 0 (a concave M lies below each tangent): d = r / (1 + r q u)^2, a = r u (r q u) / (1 + r q u)^2 + d e,
/// u = x + e. Positive terms only, rounded up (denominator down).
fn cp_tan(r: f64, q: f64, e: f64, x: f64) -> (f64, f64) {
    let u = up(x + e);
    let den = dn(1.0 + dn(dn(r * q) * u));
    let den2 = dn(den * den);
    let d = up(r / den2);
    (up(up(up(up(r * u) * up(up(r * q) * u)) / den2) + up(d * e)), d)
}

/// The tangent at t >= 0 of a proven bound min(c + r z / (1 + b z), k), b = r q: a line a + d z above it for every z >= 0
/// (a = c + r b t^2 / (1 + b t)^2, d = r / (1 + b t)^2), rounded up (the denominator down).
fn tangent(e: &Edge, t: f64) -> Option<(f64, f64)> {
    // b below in the denominators, above in a's numerator (b t^2 / (1 + b t)^2 is not monotone in b): each term outward
    let (bd, bu) = (dn(e.r * e.q), up(e.r * e.q));
    let den2 = dn(dn(1.0 + dn(bd * t)) * dn(1.0 + dn(bd * t)));
    let d = up(e.r / den2);
    let a = up(e.c + up(up(up(e.r * bu) * up(t * t)) / den2));
    (t >= 0.0 && e.q >= 0.0 && a.is_finite() && d.is_finite() && den2 > 0.0).then_some((a, d))
}

/// A constant-product pair's global supporting line at input x (cp_tan on its reserves and learned fee).
fn cp_line(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<(f64, f64)> {
    let (r, q, e, o) = cp_raw(m, p, f, i, j)?;
    let (a, d) = cp_tan(r, q, e, fl(x));
    Some((up(a + o), d)).filter(|t| t.0.is_finite() && t.1.is_finite())
}

fn cap(m: &Mirror, p: &Pool, f: &Info, j: usize) -> f64 {
    if p.fam == Fam::BalV2 || p.fam == Fam::BalV3 {
        let r = if p.fam == Fam::BalV2 { exec(m, DEAD, p.hub, &cd("getPoolTokens(bytes32)", &[p.id.0]), &[]) } else { exec(m, DEAD, p.hub, &cd("getPoolTokenInfo(address)", &[aw(p.addr)]), &[]) };
        return if r.0 { arr(&r.1, if p.fam == Fam::BalV2 { 1 } else { 2 }).get(j).map(|&b| fup(b)).unwrap_or(f64::INFINITY) } else { f64::INFINITY };
    }
    // a Trident pool pays from its own BentoBox balance (f.aux, the BentoBox): at most its shares' worth, elastic/base
    // rounded up
    if p.fam == Fam::Trident {
        let t = p.tokens[j];
        let (sh, tot) = (view(m, f.aux, cd("balanceOf(address,address)", &[aw(t), aw(p.addr)])), view(m, f.aux, cd("totals(address)", &[aw(t)])));
        return match (sh, tot) {
            (Some(sh), Some(tot)) if sh.len() >= 32 && tot.len() >= 64 && !wd(&tot, 1).is_zero() => up(up(up(fup(wd(&sh, 0)) * fup(wd(&tot, 0))) / fdn(wd(&tot, 1))) * SAFE) + 1.0,
            _ => f64::INFINITY,
        };
    }
    let t = p.tokens[j];
    let holder = match p.fam {
        Fam::PcsCl | Fam::PcsBin => f.aux,
        // PSM3 pays USDC from its pocket (transferFrom) and every other asset from itself
        Fam::Psm3 => match (view(m, p.addr, cd("usdc()", &[])), view(m, p.addr, cd("pocket()", &[]))) {
            (Some(u), Some(k)) if u.len() >= 32 && k.len() >= 32 => if wa(&u, 0) == t { wa(&k, 0) } else { p.addr },
            _ => return f64::INFINITY,
        },
        // a Wombat pool pays each token from that token's Asset contract (transferUnderlyingToken)
        Fam::Wombat => match view(m, p.addr, cd("addressOfAsset(address)", &[aw(t)])) {
            Some(a) if a.len() >= 32 => wa(&a, 0),
            _ => return f64::INFINITY,
        },
        Fam::Fluid => return f64::INFINITY,
        _ => p.addr,
    };
    if ETHS.contains(&t) {
        return fup(m.balance(holder));
    }
    let (ok, r, _) = exec(m, DEAD, t, &cd("balanceOf(address)", &[aw(holder)]), &[]);
    // a pool may hold its WETH side as ether and wrap it to pay (Curve ETH pools: exchange with use_eth false): both count
    let eth = if t == WETH { fup(m.balance(holder)) } else { 0.0 };
    if ok && r.len() >= 32 { up(fup(wd(&r, 0)) + eth) } else { f64::INFINITY }
}

// A blocked direction's stored zero comes from a rejected transfer at a sampled amount. It is not
// its physical output balance. Only the families accepted by pays_own may use this check.
fn own_payout_balance(m: &Mirror, pool: &Pool, j: usize) -> Option<U256> {
    let token = *pool.tokens.get(j)?;
    let failed = m.fails.get();
    let amount = if ETHS.contains(&token) {
        m.balance(pool.addr)
    } else {
        let answer = view(m, token, cd("balanceOf(address)", &[aw(pool.addr)]))?;
        let balance = wd(&answer, 0);
        if token == WETH { balance.saturating_add(m.balance(pool.addr)) } else { balance }
    };
    (m.fails.get() == failed).then_some(amount)
}

// None means a physical balance was required and could not be established. An inner Some is the
// observed cap violated by this positive quote. No result from here modifies an edge's proof or cap.
fn own_payout_violation(y: U256, stored_cap: f64, replaced: bool,
    physical_balance: impl FnOnce() -> Option<U256>) -> Option<Option<f64>> {
    if replaced && !y.is_zero() {
        let balance = physical_balance()?;
        return Some((y > balance).then(|| fup(balance)));
    }
    // A confirmed physical balance below one raw token unit cannot pay any positive integer.
    let exceeds = !y.is_zero() && (stored_cap < 1.0 || fl(y) > stored_cap * (1.0 + 1e-9) + 1.0);
    Some(exceeds.then_some(stored_cap))
}

/// Families whose swap, as our executor calls it, pays the output only from the pool's own balance (a transfer from the
/// pool; ether it holds is wrapped for WETH): the pair or pool contract for V2, V3 forks and Algebra, Kyber Elastic,
/// iZiSwap, LB, DODO, Maverick, Basin, WooPP and GridEx; Curve, Saddle and LLAMMA through exchange or exchange_received (never
/// exchange_underlying, exec.rs). Vault- and manager-based families and families not reviewed are left out.
fn pays_own(f: Fam) -> bool {
    matches!(f, Fam::V2 | Fam::V3 | Fam::Kyber | Fam::Izi | Fam::Curve | Fam::Saddle | Fam::Llamma | Fam::Lb | Fam::Dodo | Fam::Dodo1 | Fam::Maverick | Fam::Well | Fam::Woofi | Fam::Grid)
}

/// Whether a pool's curve needs its largest liquidity (E4): native concentrated-liquidity math, a port keeping shares of
/// that math, or one adding a position of its own to it. (Until 2026-11-19 only native pools had it scanned when built:
/// share-keeping and just-in-time hook pools that no block moved kept a straight-line bound, and 90% of all candidates
/// went through their edges.)
fn needs_lmax(pool: &Pool, f: &Info) -> bool {
    matches!(pool.fam, Fam::V3 | Fam::V4) && (f.native || f.port && (crate::ports::cl_shares(pool) || crate::ports::adds_liquidity(pool)))
}

/// A cycle's least cost (M2-PROOF.md A3', A4): the gas any plan of the cycle `es` uses at least (A3's intrinsic gas and one
/// pool state write per hop, plus for each hop on a pool paying from its own balance that pool's first call and its balance
/// slot in each of its two ERC20 tokens, and each such token's first call; refunds return at most a fifth), and the bytes
/// its transaction posts to L1 at least (the signature's 64 and the 20-byte address of each such pool, none compressible).
fn least(edges: &[Edge], fam: &FxMap<u32, Fam>, tok: &[Address], es: &[u32]) -> (f64, f64) {
    let (mut g, mut b, mut toks, mut ntoks) = (21_000.0 + 5_000.0 * es.len() as f64, 64.0, [0u32; 32], 0usize);
    for &e in es {
        let ed = &edges[e as usize];
        if !fam.get(&ed.p).is_some_and(|&f| pays_own(f)) {
            continue;
        }
        (g, b) = (g + 2_600.0, b + 20.0);
        for t in [ed.a, ed.b] {
            if tok.get(t as usize).is_some_and(|a| !ETHS.contains(a)) {
                g += 5_000.0;
                if !toks[..ntoks].contains(&t) {
                    if ntoks < toks.len() {
                        toks[ntoks] = t;
                        ntoks += 1;
                    }
                    g += 2_600.0;
                }
            }
        }
    }
    (0.8 * g, b)
}

/// The same cycle (edge set; a rotation from another start included).
fn same(a: &[u32], b: &[u32]) -> bool {
    a.len() == b.len() && a.iter().all(|e| b.contains(e))
}

/// Whether the edges of a cycle are on distinct pools.
fn distinct(edges: &[Edge], es: &[u32]) -> bool {
    es.iter().enumerate().all(|(k, &e)| es[..k].iter().all(|&d| edges[d as usize].p != edges[e as usize].p))
}

pub fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// a - b exactly before rounding to f64 (amounts above 2^53 lose low digits in f64)
/// The most gas a cycle of `hops` swaps is taken to burn where no program was priced (the estimate every candidate's cost
/// starts from, and the paper shadow's worst case).
pub fn gas_hi(hops: usize) -> u64 {
    60_000 + 150_000 * hops as u64
}

pub fn diff(a: U256, b: U256) -> f64 {
    if a >= b { fl(a - b) } else { -fl(b - a) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_tangent_is_taken_at_the_first_size_the_model_prices_without_simulating_the_smaller_ones() {
        use std::cell::RefCell;
        let u = |x: u64| U256::from(x);
        // a pool with a minimum trade of 1,000,000 units: nothing smaller executes, the full quote says so by a simulation
        let asked = RefCell::new(vec![]);
        let full = |x: U256| {
            asked.borrow_mut().push(x);
            (x >= u(1_000_000)).then(|| x / u(2))
        };
        let model = |x: U256| x >= u(1_000_000);
        // as before: seven full quotes, six of them simulations for nothing
        assert_eq!(first_priced(u(100_000_000), None, &full), (u(1_000_000), Some(u(500_000))));
        assert_eq!(asked.borrow().len(), 7);
        asked.borrow_mut().clear();
        // model first: the same size and output from one full quote
        assert_eq!(first_priced(u(100_000_000), Some(&model), &full), (u(1_000_000), Some(u(500_000))));
        assert_eq!(*asked.borrow(), vec![u(1_000_000)]);
        // a model that prices nothing leaves the search as it was, size by size
        asked.borrow_mut().clear();
        assert_eq!(first_priced(u(100_000_000), Some(&|_| false), &full), (u(1_000_000), Some(u(500_000))));
        assert_eq!(asked.borrow().len(), 7);
        // a size the model prices but the full quote does not (a read that failed): the search as it was
        asked.borrow_mut().clear();
        assert_eq!(first_priced(u(100_000_000), Some(&|x| x >= u(100)), &full), (u(1_000_000), Some(u(500_000))));
        assert_eq!(asked.borrow()[0], u(100));
        assert_eq!(asked.borrow().len(), 8);
        // nothing executes up to the probe: no tangent either way, the size past the probe
        let none = |_: U256| None;
        assert_eq!(first_priced(u(1000), None, &none), (u(10_000), None));
        assert_eq!(first_priced(u(1000), Some(&model), &none), (u(10_000), None));
        // where a simulation would price a size the model does not, the model's larger size is taken: still a size with
        // an exact output (sound), not the one before
        let sim = |x: U256| (x >= u(10)).then(|| x / u(2));
        assert_eq!(first_priced(u(100_000_000), None, &sim), (u(10), Some(u(5))));
        assert_eq!(first_priced(u(100_000_000), Some(&model), &sim), (u(1_000_000), Some(u(500_000))));
    }
    use super::*;

    #[test]
    fn band_mode_proven_net_and_usdg_kept_and_zero_tip_default() {
        let s = Search::new(std::iter::empty());
        assert_eq!(s.share, 0.0);
        assert_eq!(s.share_plain, 0.0);
        assert!(KEPT.contains(&crate::exec::USDG));
        // Build a synthetic USDG SWEEP program whose tail min is a small band_min (1000) while o.proven is 5_000_000 USDG units
        let mut prog = vec![0x22];
        prog.extend_from_slice(&1u64.to_be_bytes());
        prog.extend_from_slice(&1u64.to_be_bytes());
        prog.push(0x23);
        prog.extend_from_slice(crate::exec::USDG.as_slice());
        prog.extend_from_slice(&1_000u128.to_be_bytes());
        assert_eq!(crate::exec::checked_amount(&prog), Some((crate::exec::USDG, 1_000)));
        // (m3.conf deadline=0: the same program without its DEADLINE op guarantees the same)
        assert_eq!(crate::exec::checked_amount(&prog[17..]), Some((crate::exec::USDG, 1_000)));
        let o = Opp {
            start: crate::exec::USDG,
            prog,
            proven: Some((crate::exec::USDG, 5_000_000)),
            per: 2e-9, // 2000 USDG/ETH -> 5e6 units = 2.5e15 wei
            gas: 250_000,
            gmax: 250_000,
            ..Default::default()
        };
        let cost = |_g: u64, _p: &[u8]| 5e12;
        let net = proven_net(&o, &cost).expect("band mode proven_net must succeed for KEPT USDG");
        assert!((net - (2.5e15 - 5e12)).abs() < 1e9, "unexpected net {net}");
        // Also verify 0x2d SELL checked_amount parsing
        let mut sell_prog = vec![0x22];
        sell_prog.extend_from_slice(&1u64.to_be_bytes());
        sell_prog.extend_from_slice(&1u64.to_be_bytes());
        sell_prog.push(0x2d);
        sell_prog.extend_from_slice(crate::exec::SALE.as_slice());
        sell_prog.push(1);
        sell_prog.extend_from_slice(WETH.as_slice());
        sell_prog.extend_from_slice(&123_456u128.to_be_bytes());
        assert_eq!(crate::exec::checked_amount(&sell_prog), Some((WETH, 123_456)));
        // And 0x2c VALUE prefix + 0x2d SELL tail
        let mut val_prog = vec![0x2c];
        val_prog.extend_from_slice(&777u128.to_be_bytes());
        val_prog.extend_from_slice(&sell_prog);
        assert_eq!(crate::exec::checked_amount(&val_prog), Some((WETH, 123_456)));
        // Runtime bytecode carries 9 caller words (576 hex chars after Executor.hex)
        let rt = crate::exec::runtime();
        let raw_len = include_str!("../contract/Executor.hex").trim().len();
        assert_eq!(rt.len(), 2 + raw_len + 9 * 64);
    }

    #[test]
    fn proof_fifo_requires_every_anchor_and_the_full_configured_horizon() {
        assert!(fifo_complete(true, 3, [3, 3], 0, false));
        assert!(!fifo_complete(true, 3, [3, 2], 0, false));
        assert!(!fifo_complete(true, 4, [3, 3], 0, false));
        assert!(!fifo_complete(true, 3, [], 0, false));
        assert!(!fifo_complete(true, 3, [3, 3], 1, false));
        assert!(!fifo_complete(true, 3, [3, 3], 0, true));
        assert!(!expired(None));
        assert!(expired(Some(Instant::now())));
    }

    #[test]
    fn proof_fifo_rejects_unseen_registry_partners_and_unknown_identity() {
        let mut g = Graph::default();
        let mut s = Search::new(std::iter::empty());
        let t = |n| Address::repeat_byte(n);
        let pool = |i, tokens: Vec<Address>| Pool { fam: Fam::V2, addr: t(i), hub: t(30), id: B256::ZERO,
            tokens, args: vec![], born: 10 };
        g.add(pool(1, vec![WETH,t(7)]));
        s.link(&g,0);
        g.at[0] = 10;
        let moved = HashSet::from([0]);
        assert!(s.registry_covers(&g,10,&moved));
        g.add(pool(2,vec![t(8),t(9)]));
        assert!(s.registry_covers(&g,10,&moved));
        g.pools[1].fam = Fam::Curve;
        assert!(!s.registry_covers(&g,10,&moved));
        g.pools[1].fam = Fam::V2;
        g.pools[1].tokens = vec![t(8),t(8)];
        assert!(!s.registry_covers(&g,10,&moved));
        g.pools[1].tokens = vec![WETH,t(9)];
        assert!(!s.registry_covers(&g,10,&moved));
        g.pools[1].tokens.clear();
        assert!(!s.registry_covers(&g,10,&moved));
        g.pools[1].born = 11;
        assert!(s.registry_covers(&g,10,&moved));
    }

    #[test]
    fn proof_fifo_ranks_adjacent_large_wei_checks_without_float_ties() {
        let make = |amount: u128| {
            let mut prog = vec![0x22, 0x0c];
            prog.extend_from_slice(WETH.as_slice());
            prog.extend_from_slice(&amount.to_be_bytes());
            Opp { prog, gas: 1, gmax: 1, per: 1.0, worst: amount as f64, ..Opp::default() }
        };
        let low = make(1 << 54);
        let high = make((1 << 54) + 1);
        assert_eq!(crate::exec::checked(&low.prog), crate::exec::checked(&high.prog));
        let low = fifo_net_tenths(&low, 1, 0.0, 0, 2).unwrap();
        let high = fifo_net_tenths(&high, 1, 0.0, 0, 2).unwrap();
        assert_eq!(high - low, U256::from(10));
        assert!(fifo_lower_net(high) <= fdn(high / U256::from(10)));
    }

    #[test]
    fn proof_fifo_only_marks_the_unique_exact_winner_on_complete_input() {
        let mut s = Search::default();
        s.fifo_profit_floor_wei = Some(0);
        s.tok.push(WETH);
        s.edges.push(Edge { p: 7, i: 0, j: 1, ..Edge::default() });
        let low = U256::from(1u64 << 55) * U256::from(10);
        let high = low + U256::from(10);
        assert_eq!(fifo_lower_net(low), fifo_lower_net(high));
        let candidate = |x, net| Opp { x: U256::from(x), start: WETH, path: vec![(7,0,1)],
            fifo_net_tenths: Some(net), ..Opp::default() };
        let mut plans = vec![candidate(2u64,low), candidate(3u64,high)];
        let mut winners = HashMap::from([(7, (fifo_lower_net(high),0,vec![0],U256::from(3)))]);
        s.authorize_fifo(&mut plans, 9, true, &winners);
        assert_eq!(plans.iter().map(|o| o.proof_height).collect::<Vec<_>>(), vec![None,Some(9)]);
        s.authorize_fifo(&mut plans, 9, false, &winners);
        assert!(plans.iter().all(|o| !o.send && o.proof_height.is_none()));
        winners.get_mut(&7).unwrap().3 = U256::from(2);
        s.authorize_fifo(&mut plans, 9, true, &winners);
        assert!(plans.iter().all(|o| !o.send));
    }

    #[test]
    fn proof_fifo_uses_the_final_program_size_start_route_and_guaranteed_net() {
        let mut s = Search::default();
        s.tok.push(WETH);
        s.edges.push(Edge { p: 7, i: 0, j: 1, ..Edge::default() });
        let winner = (123.0, 0, vec![0], U256::from(128));
        let mut o = Opp { x: U256::from(128), start: WETH, path: vec![(7,0,1)], ..Opp::default() };
        assert!(s.fifo_witness(&o, Some(123.0), &winner));
        assert!(!s.fifo_witness(&o, Some(122.0), &winner));
        o.x += U256::from(1);
        assert!(!s.fifo_witness(&o, Some(123.0), &winner));
        o.x = winner.3;
        o.path[0].2 = 2;
        assert!(!s.fifo_witness(&o, Some(123.0), &winner));
    }

    #[test]
    fn proof_fifo_enforces_the_profit_floor_in_exact_tenths_of_a_wei() {
        let minimum = 488_000_000_000_000;
        let mut search = Search::default();
        search.fifo_profit_floor_wei = Some(minimum);
        search.tok.push(WETH);
        search.edges.push(Edge { p: 7, i: 0, j: 1, ..Edge::default() });
        let floor = U256::from(minimum) * U256::from(10);
        for (net, eligible) in [(floor - U256::ONE, false), (floor, true), (floor + U256::ONE, true)] {
            let mut opportunities = [Opp { x: U256::ONE, start: WETH, path: vec![(7, 0, 1)],
                fifo_net_tenths: Some(net), ..Opp::default() }];
            let winners = HashMap::from([(7, (fifo_lower_net(net), 0, vec![0], U256::ONE))]);
            search.authorize_fifo(&mut opportunities, 9, true, &winners);
            assert_eq!(opportunities[0].send, eligible);
            assert_eq!(opportunities[0].proof_height, eligible.then_some(9));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_workers_inherit_explicit_background_affinity() {
        fn mask() -> Vec<usize> {
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set) }, 0);
            (0..libc::CPU_SETSIZE as usize).filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) }).collect()
        }
        fn descendants() -> [(Vec<usize>, bool); 2] {
            std::thread::scope(|s| kid(s, || {
                let parent = (mask(), INHERIT_BG_AFFINITY.get());
                let child = std::thread::scope(|s| kid(s, || (mask(), INHERIT_BG_AFFINITY.get())).join().unwrap());
                [parent, child]
            }).join().unwrap())
        }
        const CHILD: &str = "M2_TEST_BG_AFFINITY_CHILD";
        if let Ok(mode) = std::env::var(CHILD) {
            let fg = CPUS.to_vec();
            for (actual, mark) in descendants() {
                assert_eq!(actual, fg);
                assert!(!mark);
            }
            assert!(background(false));
            let enabled = mode == "1";
            let bg = mask();
            let requested: Vec<usize> = std::env::var("BG_CPUS").unwrap().split(',').map(|v| v.parse().unwrap()).collect();
            assert_eq!(bg, requested);
            let expected = if enabled { bg } else { fg };
            for (actual, mark) in descendants() {
                assert_eq!(actual, expected);
                assert_eq!(mark, enabled);
            }
            return;
        }
        // Set process-wide environment only in private children. Pick CPUs from the actual test cpuset.
        let allowed = mask();
        let foreground = allowed.last().unwrap();
        let background = &allowed[..allowed.len().saturating_sub(1).clamp(1, 2)];
        let bg = background.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
        for mode in ["0", "1"] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "search::tests::scoped_workers_inherit_explicit_background_affinity", "--test-threads=1"])
                .env("M2_CPUS", foreground.to_string()).env("BG_CPUS", &bg)
                .env("M2_RESPECT_BG_CPUS", mode).env(CHILD, mode).output().unwrap();
            let stdout = String::from_utf8_lossy(&result.stdout);
            assert!(result.status.success() && stdout.contains("1 passed"), "{stdout} {}", String::from_utf8_lossy(&result.stderr));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn split_background_helpers_and_descendants_stay_in_their_stage() {
        fn allowed() -> Vec<usize> {
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set) }, 0);
            (0..libc::CPU_SETSIZE as usize).filter(|&c| unsafe { libc::CPU_ISSET(c, &set) }).collect()
        }
        const CHILD: &str = "M2_TEST_SPLIT_ROLE";
        if let Ok(role) = std::env::var(CHILD) {
            let m2 = role == "M2";
            crate::M2_COORDINATOR.set(m2);
            crate::cores(0);
            let expected = std::env::var(format!("{role}_CPUS")).unwrap().parse::<usize>().unwrap();
            assert_eq!(allowed(), vec![expected]);
            for background_job in [false, true] {
                if background_job { assert!(background(false)); }
                std::thread::scope(|s| kid(s, || {
                    assert_eq!(crate::M2_COORDINATOR.get(), m2);
                    assert_eq!(allowed(), vec![expected]);
                }).join().unwrap());
            }
            return;
        }
        let available = allowed();
        let first = available[0];
        let topology = |cpu| std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")).unwrap();
        let Some(&second) = available.iter().find(|&&cpu| topology(cpu) != topology(first)) else { return };
        for role in ["M1", "M2"] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "search::tests::split_background_helpers_and_descendants_stay_in_their_stage", "--test-threads=1"])
                .env("M2_SPLIT_STAGES", "1").env("M1_CPUS", first.to_string()).env("M2_CPUS", second.to_string())
                .env("M1_BG_CPUS", first.to_string()).env("M2_BG_CPUS", second.to_string())
                .env("BG_CPUS", second.to_string()).env(CHILD, role).output().unwrap();
            assert!(result.status.success(), "{} {}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
        }
    }

    #[test]
    fn persistent_workers_keep_order_and_reset_foretold() {
        // Give this coordinator a single worker so each wave necessarily reuses the same thread.
        std::thread::spawn(|| {
            TEAM.with(|team| assert!(team.set(rayon_core::ThreadPoolBuilder::new().num_threads(1).build().unwrap()).is_ok()));
            FORETOLD.set(true);
            let ids = jobs(0..7, false, |i| {
                assert!(FORETOLD.get());
                (i, std::thread::current().id())
            });
            FORETOLD.set(false);
            let again = jobs(0..7, false, |i| {
                assert!(!FORETOLD.get());
                (i, std::thread::current().id())
            });
            assert_eq!(ids, again);
            assert_eq!(ids.iter().map(|(i, _)| *i).collect::<Vec<_>>(), (0..7).collect::<Vec<_>>());
            assert_ne!(jobs(0..1, true, |_| std::thread::current().id())[0], ids[0].1);
        }).join().unwrap();
    }

    /// Proven only: under strict an edge whose bound is not proven is not searched on the hot path (the background loop
    /// searches it); a pool with proven and unproven edges is P, with only proven ones B, with none M.
    #[test]
    fn fresh_rollovers_match_full_sampling_and_keep_missing_reads() {
        let mut g = Graph::default();
        let addr = Address::repeat_byte(0x55);
        let key = B256::repeat_byte(0x11);
        let rpc = Rpc::new("http://localhost:1");
        let code = HashMap::new();
        let h = Hdr { n: 100, ts: 1000, l1: 50, fee: 1 };
        g.slots.insert((addr, key), (B256::from(U256::from(17)), 0));
        for mode in 0..6 {
            let mut m = Mirror::new(&g, &rpc, h, &code);
            m.defer = true;
            m.fetch.set(mode >= 4);
            // A value retrieved by an earlier operation is absent from all fresh siblings.
            m.got.borrow_mut().insert((addr, B256::ZERO), B256::from(U256::from(91)));
            let run = |skip: bool| {
                let alts = rollovers(&g, &rpc, h, &code, &m);
                for a in &alts { a.log.replace(Some(Vec::new())); }
                let mut calls = 0;
                let mut peak = 0;
                let mut sample = |a: &Mirror| {
                    calls += 1;
                    crate::quote::clock_read();
                    let ts_branch = a.ctx.ts != h.ts;
                    if mode == 5 && ts_branch {
                        a.got.borrow_mut().insert((addr, B256::ZERO), B256::from(U256::from(91)));
                    }
                    let value = match mode {
                        1 if ts_branch => { crate::quote::number_read(); a.ctx.l1 },
                        2 if ts_branch => a.read(addr, B256::ZERO).saturating_to(),
                        3 if !ts_branch => a.read(addr, B256::ZERO).saturating_to(),
                        _ => a.read(addr, key).saturating_to(),
                    };
                    peak = u64::max(peak, value);
                };
                let (_, bits) = clocked(|| {
                    if skip { fresh_rollover_samples(&alts[0], &alts[1], &alts[2], &mut sample); }
                    else { alts.iter().for_each(&mut sample); }
                });
                let misses: std::collections::BTreeSet<_> = alts.iter().flat_map(|a| a.missed.borrow().clone()).collect();
                let reads: std::collections::BTreeSet<_> = alts.iter().flat_map(|a| a.log.borrow_mut().take().unwrap()).collect();
                let failed: u32 = alts.iter().map(|a| a.fails.get()).sum();
                ((peak, bits, reads, misses, failed), calls)
            };
            let (reference, _) = run(false);
            let (actual, calls) = run(true);
            assert_eq!(actual, reference, "mode {mode}");
            assert_eq!(calls, if matches!(mode, 0 | 3 | 4) { 2 } else { 3 });
        }
    }

    #[test]
    fn configured_four_hop_search_visits_unpriced_routes_and_accounts_for_cuts() {
        let mut s = Search::new(std::iter::empty());
        (s.eval, s.inclusive_routes, s.unrated, s.need_exotic) = (2, true, true, false);
        let t: Vec<_> = (10..14).map(|v| s.id(Address::with_last_byte(v))).collect();
        for (i, &(a,b,p)) in [(0,1,10), (1,2,11), (2,3,12), (3,0,13), (2,1,14), (3,0,10)].iter().enumerate() {
            s.edges.push(Edge { p, a:t[a], b:t[b], r:f64::INFINITY, k:f64::INFINITY, live:true, ..Default::default() });
            s.adj[t[a] as usize].push(i as u32);
        }
        let (found, _, open, cut) = s.level(&[0,2],4,&|_| 0.0,100,None);
        assert_eq!(found, vec![vec![0,1,2,3]]);
        assert!(open.is_empty() && !cut);
        let (found, steps, open, cut) = s.level(&[0,2],4,&|_| 0.0,1,None);
        assert!(found.is_empty() && cut);
        assert_eq!(steps, 1);
        assert_eq!(open, HashSet::from([0,2]));
    }

    #[test]
    fn inclusive_quota_finds_unrated_routes_and_reports_unfinished_anchors() {
        let mut s = Search::new(std::iter::empty());
        (s.eval, s.unrated, s.need_exotic) = (1, true, false);
        let (a, b) = (s.starts[0], s.id(Address::with_last_byte(9)));
        s.price = vec![1.0; s.tok.len()];
        s.elig = vec![true; s.tok.len()];
        for (p, from, to, r) in [(0, a, b, f64::INFINITY), (1, b, a, 2.0), (2, b, a, 2.0)] {
            s.edges.push(Edge { p, a: from, b: to, r, k: 100.0, live: true, ..Default::default() });
            s.pair.entry((from, to)).or_default().push(p);
            s.gx.push(10.0);
            s.exo.push(false);
        }
        let floor = |_: usize| 1.0;
        let (legacy, _, open, cut) = s.level(&[0], 2, &floor, 2, None);
        assert!(legacy.is_empty() && open.is_empty() && cut);
        s.inclusive_routes = true;
        let (partial, _, open, cut) = s.level(&[0], 2, &floor, 1, None);
        assert_eq!(partial, vec![vec![0, 1]]);
        assert_eq!(open, HashSet::from([0]));
        assert!(cut);
        let (complete, _, open, cut) = s.level(&[0], 2, &floor, 2, None);
        assert_eq!(complete, vec![vec![0, 1], vec![0, 2]]);
        assert!(open.is_empty() && !cut);
    }

    #[test]
    fn inclusive_search_keeps_routes_with_only_sampled_bounds() {
        let mut s = Search::new(std::iter::empty());
        (s.eval, s.unrated, s.inclusive_routes, s.need_exotic) = (1, true, true, false);
        let (a, b) = (s.starts[0], s.id(Address::with_last_byte(9)));
        s.price = vec![1.0; s.tok.len()];
        s.wide = vec![0.0; s.tok.len()];
        s.elig = vec![true; s.tok.len()];
        for (p, from, to, proven) in [(0, a, b, true), (1, b, a, false)] {
            s.edges.push(Edge { p, a: from, b: to, r: 0.1, k: if proven { 1.0 } else { 0.0 }, live: true, pv: proven, ..Default::default() });
            s.pair.entry((from, to)).or_default().push(p);
            s.gx.push(0.0);
            s.exo.push(false);
        }
        let floor = |_: usize| 100.0;
        let (routes, _, open, cut) = s.level(&[0], 2, &floor, 10, None);
        assert_eq!(routes, vec![vec![0, 1]]);
        assert!(open.is_empty() && !cut);
        let rotations = s.starts(&routes[0], &|_| 100.0).collect::<Vec<_>>();
        assert_eq!(rotations.len(), 2);
        assert!(rotations.iter().all(|c| c.0.is_infinite() && c.3.is_infinite()));
        s.edges[1].pv = true;
        assert!(s.level(&[0], 2, &floor, 10, None).0.is_empty());
    }

    #[test]
    fn strict_keeps_unproven_edges_off_the_hot_path() {
        let mut s = Search::new(std::iter::empty());
        let (w, x) = (s.starts[0], s.id(Address::with_last_byte(9)));
        for (p, pvs) in [(0u32, [true, false]), (1, [true, true]), (2, [false, false])] {
            s.info.insert(p, Info { port: true, ..Default::default() });
            for ((a, b), pv) in [(w, x), (x, w)].into_iter().zip(pvs) {
                let i = s.edges.len() as u32;
                s.edges.push(Edge { p, a, b, r: 1.0, k: 1e20, live: true, pv, ..Default::default() });
                s.fx.push(Fact::default());
                s.of.entry(p).or_default().push(i);
            }
        }
        assert!(s.searched(&s.edges[1]), "off strict every edge is searched");
        s.strict = true;
        assert!(s.searched(&s.edges[0]) && !s.searched(&s.edges[1]));
        s.bg = true;
        assert!(s.searched(&s.edges[1]), "the background loop searches unproven edges");
        let st = s.status();
        assert_eq!((st[&0], st[&1], st[&2]), (b'P', b'B', b'M'));
    }

    /// The fallback line: the tangent of a proven bound min(c + r z / (1 + r q z), k) at t lies above the bound at
    /// every input, and touches it at t.
    #[test]
    fn tangent_of_a_bound_bounds_it_everywhere() {
        for (c, r, q, t) in [(0.0, 2.0, 1e-6, 0.0), (5.0, 0.5, 1e-9, 3e8), (1e3, 1e-9, 1e-3, 7.0), (0.0, 1e12, 1e-20, 1e8)] {
            let e = Edge { c, r, q, k: f64::INFINITY, live: true, ..Default::default() };
            let (a, d) = tangent(&e, t).unwrap();
            let u = |z: f64| c + r * z / (1.0 + r * q * z);
            assert!(a + d * t >= u(t) && (a + d * t - u(t)) <= 1e-9 * u(t).max(1.0), "touches at t");
            for z in [0.0, t / 3.0, t * 2.0, t * 1e3 + 1.0, 1e30] {
                assert!(a + d * z >= u(z) * (1.0 - 1e-12), "above at {z}: {} < {}", a + d * z, u(z));
            }
        }
    }

    /// `call_free`: a CALL-family byte inside push data or the trailing compiler metadata is data, not code; one as an
    /// opcode (CALL, DELEGATECALL, CREATE2, SELFDESTRUCT) is not call-free; STATICCALL is.
    #[test]
    fn call_free_reads_opcodes_only() {
        use crate::quote::call_free;
        assert!(call_free(&[0x60, 0xf1, 0x7f].iter().copied().chain([0xf1; 32]).chain([0xfa, 0x00]).collect::<Vec<u8>>()));
        assert!(!call_free(&[0x60, 0x01, 0xf1, 0x00]));
        assert!(!call_free(&[0xf4]) && !call_free(&[0xf5]) && !call_free(&[0xff]) && !call_free(&[0xf0]) && !call_free(&[0xf2]));
        // code, then metadata a2 .. (5 bytes) and its length 0x0005: the f1 inside it is data
        assert!(call_free(&[0x00, 0xa2, 0xf1, 0xf1, 0xf1, 0xf1, 0x00, 0x05]));
        assert!(!call_free(&[0xf1, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x00, 0x05]));
        // a tail reachable by a jump to a JUMPDEST in it, or by falling into it, is code (review 2026-11-07); empty code
        // and 0xEF code (a delegation, Stylus) are not call-free
        assert!(!call_free(&alloy_primitives::hex!("60065600a1005b5f5f5f5f5f5f5af100000c")));
        assert!(!call_free(&alloy_primitives::hex!("6000808080a2600080808080335af100000b")));
        assert!(!call_free(&[]) && !call_free(&alloy_primitives::hex!("ef0100c31e54c7a869b9fcbecc14363cf510d1c41fa443")));
    }

    /// An audited curve proves an edge only where it is the edge's bound (a restored edge may carry another).
    #[test]
    fn audited_curve_proves_only_its_own_bound() {
        let mut s = Search::new(std::iter::empty());
        let (w, x) = (s.starts[0], s.id(Address::with_last_byte(9)));
        s.info.insert(0, Info { port: true, ..Default::default() });
        s.edges.push(Edge { p: 0, a: w, b: x, c: 3.0, r: 2.0, k: 1e20, live: true, ..Default::default() });
        s.fx.push(Fact::default());
        (s.fx[0].cf, s.fx[0].aud) = (Some([3.0, 2.0, 1e-20, 1e21]), true);
        assert!(s.proven_e(0));
        s.edges[0].c = 5.0;
        assert!(!s.proven_e(0), "another bound next to an audited curve is not proven");
    }

    /// The price tree's root (WETH) may start a cycle, and a token priced through one pool is as wide as its depth.
    #[test]
    fn weth_root_starts_cycles() {
        let mut s = Search::new(std::iter::empty());
        let (w, x) = (s.starts[0], s.id(Address::with_last_byte(7)));
        for (a, b, r) in [(w, x, 2.0), (x, w, 0.499)] {
            let i = s.edges.len() as u32;
            s.edges.push(Edge { p: 0, a, b, r, k: 1e21, q: 1e-21, live: true, sure: true, ..Default::default() });
            s.fx.push(Fact::default());
            s.adj[a as usize].push(i);
            s.radj[b as usize].push(i);
            s.of.entry(0).or_default().push(i);
        }
        s.grow_prices();
        assert!(s.wide[w as usize].is_infinite() && s.elig[w as usize]);
        assert!(s.wide[x as usize] > 1e18 && s.wide[x as usize].is_finite() && s.elig[x as usize]);
        let c = [0u32, 1];
        assert!(s.starts(&c, &|_| f64::NEG_INFINITY).any(|r| r.1 == w), "a cycle through WETH has a WETH rotation");
    }

    fn cp(ri: f64, ro: f64, x: U256) -> Option<(U256, f64, f64)> {
        let (ri, ro, xin) = (U256::from(ri as u128), U256::from(ro as u128), x * U256::from(997u16));
        let y = xin * ro / (ri * U256::from(1000u16) + xin);
        let d = fl(ri) * 1000.0 + fl(x) * 997.0;
        Some((y, 997.0 * fl(ro) * fl(ri) * 1000.0 / (d * d), 997.0 / d))
    }

    /// Best exact profit by brute force: a dense log scan, then golden section around the best point.
    fn brute(n: usize, hopd: &dyn Fn(usize, U256) -> Option<(U256, f64, f64)>, lo: f64, hi: f64) -> f64 {
        let pf = |x: f64| (0..n).try_fold(U256::from(x as u128), |a, h| hopd(h, a).map(|t| t.0)).map_or(f64::NEG_INFINITY, |y| diff(y, U256::from(x as u128)));
        let xs: Vec<f64> = (0..=4000).map(|i| lo * (hi / lo).powf(i as f64 / 4000.0)).collect();
        let bi = (0..xs.len()).max_by(|&a, &b| pf(xs[a]).total_cmp(&pf(xs[b]))).unwrap();
        let (mut a, mut b) = (xs[bi.saturating_sub(1)], xs[(bi + 1).min(xs.len() - 1)]);
        let mut best = pf(xs[bi]);
        for _ in 0..200 {
            let (c, d) = (b - 0.618 * (b - a), a + 0.618 * (b - a));
            let (fc, fd) = (pf(c), pf(d));
            best = best.max(fc).max(fd);
            if fc > fd { b = d } else { a = c }
        }
        best
    }

    /// The exact integer a nonnegative finite f64 at or above 1 stands for, rounded down (exact for integers).
    fn int_of(x: f64) -> U256 {
        let (e, m) = (((x.to_bits() >> 52) & 0x7ff) as i64 - 1075, (x.to_bits() & ((1 << 52) - 1)) | (1 << 52));
        if e >= 0 { U256::from(m) << e as usize } else { U256::from(m >> (-e).min(63) as u64) }
    }

    /// Rounding regression cases: upward conversion, and the evaluation, composition and gain underbounds.
    #[test]
    fn outward_rounding_regressions() {
        let mut ns: Vec<U256> = vec![U256::ZERO, U256::from(1u8), U256::MAX, (U256::from(1u8) << 55) + U256::from(2u8)];
        for b in 1..256usize {
            for d in 0..4u8 {
                let p = U256::from(1u8) << b;
                ns.extend([p + U256::from(d), p.saturating_sub(U256::from(d))]);
            }
        }
        let mut z = 0x9e3779b97f4a7c15u64;
        for _ in 0..10_000 {
            z = z.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let w = (z >> 56) as usize;
            ns.push(U256::from_limbs([z, z.rotate_left(17), z.rotate_left(29), z.rotate_left(41)]) >> (255 - w));
        }
        // x >= 2^256 is above every U256 (int_of would overflow)
        let ge = |x: f64, n: U256| x >= 2f64.powi(256) || int_of(x) >= n;
        for n in ns {
            let (u, d) = (fup(n), fdn(n));
            assert!(if n.is_zero() { u == 0.0 } else { ge(u, n) && !ge(u.next_down(), n) }, "fup {n}");
            assert!(if n < U256::from(1u64 << 53) { d == n.to::<u64>() as f64 } else { int_of(d) <= n && (d.next_up() >= 2f64.powi(256) || int_of(d.next_up()) > n) }, "fdn {n}");
        }
        // at: r = 0.997, q = 1e-18, x = 2^60 pays exactly 534767464749483807
        assert!(at(0.0, 0.997, f64::INFINITY, 1e-18, 2f64.powi(60)) >= fup(U256::from(534767464749483807u64)));
        // then: r 0.997 twice, q 1e-30 then 1e-18, x = 2^100: exact composition 999999999998203303
        let (h1, h2) = (Bd { c: 0.0, r: 0.997, k: 2f64.powi(125), q: 1e-30 }, Bd { c: 0.0, r: 0.997, k: 2f64.powi(125), q: 1e-18 });
        let b = then(h1, h2);
        assert!(at(b.c, b.r, b.k, b.q, 2f64.powi(100)) >= fup(U256::from(999999999998203303u64)));
        // gain: c 0, r 1 + 2^-52, q 2^-120, k 2^120 makes 16383 at x = 2^67
        assert!(gain(Bd { c: 0.0, r: 1.0 + f64::EPSILON, k: 2f64.powi(120), q: 2f64.powi(-120) }) >= 16383.0);
        // outward gain is never below the exact optimum on random bounds (scan of x with exact rationals is too slow:
        // compare against a dense f64 scan, which can only under-estimate the optimum by rounding)
        for t in 0..20_000u64 {
            z = z.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407 + t);
            let f = |k: u32| ((z >> k) & 0xffff) as f64 / 65536.0;
            let b = Bd { c: f(0) * 10.0, r: 0.5 + 2.0 * f(16), k: if f(32) < 0.2 { f64::INFINITY } else { 1e3 * f(32) }, q: if f(48) < 0.2 { 0.0 } else { 1e-3 * f(48) } };
            let g = gain(b);
            let best = (0..=20_000).map(|i| 1e6 * i as f64 / 20_000.0).map(|x| at(b.c, b.r, b.k, b.q, x) - x).fold(f64::NEG_INFINITY, f64::max);
            assert!(g >= best * (1.0 - 1e-12) - 1e-9, "{b:?}: gain {g} below scanned {best}");
        }
    }

    #[test]
    fn inclusive_synthetic_zero_checks_actual_integer_output_balance() {
        let p = Pool { fam: Fam::V3, addr: Address::with_last_byte(0xa1), hub: Address::ZERO, id: B256::ZERO,
            tokens: vec![Address::ZERO], args: vec![], born: 0 };
        let (mut g, code, rpc) = (Graph::default(), HashMap::new(), Rpc::new("http://localhost:1"));
        let raw = (U256::from(1u8) << 160usize) + U256::from(7u8);
        for observed in [Some(raw), Some(U256::ZERO), None] {
            if let Some(value) = observed { g.slots.insert((p.addr, BAL), (B256::from(value), 0)); }
            else { g.slots.remove(&(p.addr, BAL)); }
            let mut m = Mirror::new(&g, &rpc, Hdr::default(), &code);
            m.defer = true;
            let read = || own_payout_balance(&m, &p, 0);
            let y = U256::from(1u8);
            match observed {
                Some(v) if !v.is_zero() => {
                    assert_eq!(own_payout_violation(v, 0.0, true, read), Some(None));
                    assert_eq!(own_payout_violation(v + y, 0.0, true, read), Some(Some(fup(v))));
                }
                Some(_) => assert_eq!(own_payout_violation(y, 0.0, true, read), Some(Some(0.0))),
                None => assert_eq!(own_payout_violation(y, 0.0, true, read), None),
            }
        }
        let no_read = || panic!("unnecessary balance read");
        assert_eq!(own_payout_violation(U256::from(1u8), 0.0, false, no_read), Some(Some(0.0)));
        assert_eq!(own_payout_violation(U256::ZERO, 0.0, true, no_read), Some(None));
        assert_eq!(own_payout_violation(U256::from(20u8), 10.0, false, no_read), Some(Some(10.0)));
    }

    #[test]
    fn inclusive_size_grid_reaches_initial_reverts_and_a_larger_rebate() {
        let token = U256::from(1u8);
        // The original seed loses money at marginal slope 0.5. The larger tier gives 9 more
        // output units. Both a first quote that succeeds and one that reverts must reach it.
        for revert_seed in [false, true] {
            let quote = |x: U256| {
                if x == token && revert_seed { None }
                else if x >= U256::from(16u8) && x < U256::from(256u16) { Some((x + U256::from(9u8), 1.0, 0.0)) }
                else { Some((x / U256::from(2u8), 0.5, 0.0)) }
            };
            if !revert_seed {
                assert!(solve(1.0, 1024.0, &[1024.0], &|_, x| quote(x), f64::NEG_INFINITY, None).is_none());
            }
            let mut best = U256::ZERO;
            assert!(visit_size_grid(1, 1024, |x| {
                if let Some((y, _, _)) = quote(x) { best = best.max(y.saturating_sub(x)); }
                true
            }));
            assert_eq!(best, U256::from(9u8));
        }
    }

    #[test]
    fn inclusive_size_grid_prefers_verified_net_over_gross_or_reverted_execution() {
        let held = |gas: u64, _: &[u8]| gas as f64;
        let plan = |gain: u128, gas: u64, why| {
            let mut prog = vec![0x22, 0x0c];
            prog.extend_from_slice(WETH.as_slice());
            prog.extend_from_slice(&gain.to_be_bytes());
            Opp { prog, gas, gmax: gas, cost: gas as f64, per: 1.0, worst: gain as f64, why, ..Default::default() }
        };
        let best = grid_net(&plan(80, 10, 0), &held).unwrap();
        let larger_gross = grid_net(&plan(110, 60, 0), &held).unwrap();
        assert!(best > larger_gross);
        assert!(grid_net(&plan(1000, 10, 4), &held).is_none());
        assert!(grid_net(&plan(5, 10, 0), &held).is_none());
        assert!(grid_net(&plan(80, 0, 0), &held).is_none());
        assert!(grid_net(&plan(95, 15, 0), &held).unwrap() > best);
    }

    #[test]
    fn inclusive_size_grid_uses_exact_bounds_and_signals_interruptions() {
        for (seed, max) in [(1, 0), (5, 1), (1, 17), (5, 4096), (1, u128::MAX), (u128::MAX, u128::MAX)] {
            let mut seen = std::collections::BTreeSet::new();
            assert!(visit_size_grid(seed, max, |x| { assert!(seen.insert(x)); true }));
            assert!(seen.len() <= 21);
            if max > 0 {
                assert_eq!(seen.first(), Some(&U256::from(1u8)));
                assert_eq!(seen.last(), Some(&U256::from(max)));
                assert!(seen.contains(&U256::from(seed.clamp(1, max))));
            } else { assert!(seen.is_empty()); }
        }
        let mut visits = 0;
        assert!(!visit_size_grid(17, u128::MAX, |_| { visits += 1; visits < 3 }));
        assert_eq!(visits, 3);
        // A complete grid cannot certify a size between adjacent points.
        assert!(visit_size_grid(1, 100, |x| { assert_ne!(x, U256::from(7u8)); true }));
    }

    #[test]
    fn solver_finds_the_exact_optimum() {
        let e18 = 1e18;
        let w = |wp: i32| match wp {
            -1 => (U256::from(1u8) << 246usize) | (U256::from(1u8) << 236usize),
            0 => (U256::from(1u8) << 10usize) | (U256::from(1u8) << 20usize),
            _ => U256::ZERO,
        };
        let net = |t: i32| match t {
            -600 => 5e20 as i128,
            -1200 => 3e20 as i128,
            600 => -4e20 as i128,
            1200 => -3e20 as i128,
            _ => 0,
        };
        let cl = crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(1e21 as u128), fee: 3000, ts: 60, v4: false, word: &w, net: &net , gap: None };
        let asinh = |x: U256| -> Option<(U256, f64, f64)> {
            let (c, b) = (1.04, 3e20);
            Some((U256::from((c * b * (fl(x) / b).asinh()) as u128), c / (1.0 + (fl(x) / b).powi(2)).sqrt(), f64::NAN))
        };
        let nan = |t: Option<(U256, f64, f64)>| t.map(|(y, s, _)| (y, s, f64::NAN));
        // two-coin Curve stableswap in integers: A = 100, balances 1e24 each, 0.04% fee on the output
        let stable = |x: U256| -> Option<U256> {
            let (u, bal, ann) = (|v: u64| U256::from(v), U256::from(10u8).pow(U256::from(24u8)), U256::from(200u8));
            let (mut d, s) = (bal + bal, bal + bal);
            for _ in 0..255 {
                let dp = d * d / (bal * u(2)) * d / (bal * u(2));
                let prev = d;
                d = (ann * s + dp * u(2)) * d / ((ann - u(1)) * d + u(3) * dp);
                if d.abs_diff(prev) <= u(1) {
                    break;
                }
            }
            let xn = bal + x;
            let (c, b) = (d * d / (xn * u(2)) * d / (ann * u(2)), xn + d / ann);
            let mut y = d;
            for _ in 0..255 {
                let prev = y;
                y = (y * y + c) / (u(2) * y + b - d);
                if y.abs_diff(prev) <= u(1) {
                    break;
                }
            }
            let dy = bal.checked_sub(y + u(1))?;
            Some(dy - dy * u(4) / u(10_000))
        };
        type H<'a> = Box<dyn Fn(usize, U256) -> Option<(U256, f64, f64)> + 'a>;
        let cases: Vec<(&str, Vec<f64>, H)> = vec![
            ("cp-cp exact shapes", vec![3e11, 1e20], Box::new(|h, a| if h == 0 { cp(100.0 * e18, 300_000e6, a) } else { cp(290_000e6, 100.0 * e18, a) })),
            ("cp-cp Newton shapes", vec![3e11, 1e20], Box::new(|h, a| nan(if h == 0 { cp(100.0 * e18, 300_000e6, a) } else { cp(290_000e6, 100.0 * e18, a) }))),
            ("cl crossing ticks then cp", vec![1e21, 1.3e21], Box::new(|h, a| if h == 0 { crate::native::local(&cl, true, a) } else { cp(1e21, 1.3e21, a) })),
            ("cl Newton shapes then cp", vec![1e21, 1.3e21], Box::new(|h, a| if h == 0 { nan(crate::native::local(&cl, true, a)) } else { cp(1e21, 1.3e21, a) })),
            ("cl one-for-zero crossing ticks then cp", vec![1e21, 1.3e21], Box::new(|h, a| if h == 0 { crate::native::local(&cl, false, a) } else { cp(1e21, 1.3e21, a) })),
            ("cp then asinh curve", vec![5e20, f64::INFINITY], Box::new(|h, a| if h == 0 { cp(5e20, 5e20, a) } else { asinh(a) })),
            ("cp-cp quotes only", vec![3e11, 1e20], Box::new(|h, a| {
                let q = |b: U256| if h == 0 { cp(100.0 * e18, 300_000e6, b) } else { cp(290_000e6, 100.0 * e18, b) };
                Some(shape(a, nan(q(a)).map(|(y, _, k)| (y, f64::NAN, k))?, &|b| q(b).map(|t| t.0)))
            })),
            ("cp then stableswap quotes only", vec![1.004e24, 1e24], Box::new(|h, a| {
                if h == 0 { cp(1e24, 1.004e24, a) } else { Some(shape(a, (stable(a)?, f64::NAN, f64::NAN), &stable)) }
            })),
            ("three hops", vec![3e11, 1e24, 1e20], Box::new(|h, a| match h { 0 => cp(100.0 * e18, 300_000e6, a), 1 => cp(300_000e6, 1e24, a), _ => cp(0.96e24, 100.0 * e18, a) })),
            // flat, then a wall (a stable pool near depletion): far from any Moebius shape
            ("cp then a wall, quotes only", vec![1e24, 1e24], Box::new(|h, a| {
                let wall = |x: U256| Some(U256::from((1e24 * (fl(x) * 1.01 / 1e24).powi(8).tanh().powf(0.125)) as u128));
                if h == 0 { cp(1e26, 1e26, a) } else { Some(shape(a, (wall(a)?, f64::NAN, f64::NAN), &wall)) }
            })),
        ];
        for (name, caps, f) in &cases {
            let n = caps.len();
            let (p, am, it) = solve(1e12, 1e27, caps, f.as_ref(), f64::NEG_INFINITY, None).expect(name);
            let b = brute(n, f.as_ref(), 1e12, 1e26);
            // integer outputs make profit a staircase: one unit of an intermediate token, valued in the start token
            let steps: f64 = (1..n).map(|h| 2.0 * fl(am[0]) / fl(am[h])).sum();
            println!("{name}: solver {p:.0} at {} in {it} iterations, brute force {b:.0}, staircase {steps:.0}", am[0]);
            assert!(p >= b - steps - (b.abs() * 1e-9).max(4.0), "{name}: solver {p} below brute force {b}");
            // converged (not stopped by the iteration limit), so a concave cycle's evaluation resolves it
            let cut = std::cell::Cell::new(false);
            solve(1e12, 1e27, caps, f.as_ref(), f64::NEG_INFINITY, Some((Instant::now() + std::time::Duration::from_secs(60), &cut)));
            assert!(!cut.get(), "{name}: not converged in 40 iterations");
            // a bar above the optimum stops it early, never with more than the optimum; one below it changes nothing
            let (q, _, iq) = solve(1e12, 1e27, caps, f.as_ref(), 2.0 * b.abs() + 1.0, None).expect(name);
            assert!(q <= p * (1.0 + 1e-9) + 1.0 && iq <= it, "{name}: bar {q} in {iq}");
            assert!(solve(1e12, 1e27, caps, f.as_ref(), 0.5 * b, None).expect(name).0 == p, "{name}: bar under the optimum");
        }
        let cut = std::cell::Cell::new(false);
        let _ = solve(1e12, 1e27, &cases[0].1, cases[0].2.as_ref(), f64::NEG_INFINITY, Some((Instant::now(), &cut)));
        assert!(cut.get(), "a passed deadline cuts the solver");
    }

    /// M2-PROOF.md sections 5 and 7 on random graphs: the frontier-pruned search keeps every cycle the unpruned search
    /// finds above the gas floor of its length (2 to 4 hops, rates, capacities and curvatures over many decades).
    #[test]
    fn excess_search_never_drops_a_cycle_above_its_floor() {
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        };
        let (mut kept, mut total, mut examined, mut walk_steps) = (0usize, 0usize, 0usize, 0usize);
        for t in 0..800 {
            let (nt, hops) = (5 + (rnd() * 8.0) as usize, 2 + t % 6);
            let mut s = Search { hops, eval: 2, need_exotic: t % 2 == 0, start_wei: 0.0, ..Default::default() };
            for k in 0..nt {
                s.id(Address::with_last_byte(k as u8 + 1));
            }
            // any prices (the bound holds for all); half the cases near-fair rates against them (margins within a few
            // percent: the margin join's thresholds bite), some constants worth more than the join's eps
            let price: Vec<f64> = (0..nt).map(|_| if rnd() < 0.1 { 0.0 } else { 10f64.powf(2.0 * rnd() - 1.0) }).collect();
            for p in 0..(nt * 3) as u32 {
                let (a, b) = ((rnd() * nt as f64) as u32, (rnd() * nt as f64) as u32);
                if a == b {
                    continue;
                }
                let k = 10f64.powf(14.0 + 10.0 * rnd());
                let fair = t % 4 >= 2 && price[a as usize] > 0.0 && price[b as usize] > 0.0;
                let r = if fair { price[a as usize] / price[b as usize] * (0.98 + 0.03 * rnd()) } else { 0.9 + 0.2 * rnd() };
                let c = if rnd() < 0.15 { 10f64.powf(6.0 + 10.0 * rnd()) } else { rnd() * 1e3 };
                // edges without a rate bound: a cap alone (E6), or none at all (no cap either, as `bound` makes them)
                let (c, r, k) = match rnd() { u if u < 0.08 => (k, 0.0, k), u if u < 0.1 => (f64::INFINITY, f64::INFINITY, f64::INFINITY), _ => (c, r, k) };
                let e = Edge { p, a, b, c, r, k, q: if rnd() < 0.5 { 0.0 } else { 1.0 / (k * (1.0 + 10.0 * rnd())) }, live: true, sure: true, ..Default::default() };
                let i = s.edges.len() as u32;
                s.edges.push(e);
                s.fx.push(Fact::default());
                s.adj[a as usize].push(i);
                s.radj[b as usize].push(i);
                s.pair.entry((a, b)).or_default().push(i);
                s.of.entry(p).or_default().push(i);
            }
            // any exotic pools, every edge an anchor; tokens are start tokens or not (only those start a cycle, and only
            // their capacities cap a cycle's profit)
            s.price = price;
            s.wide = (0..nt).map(|_| if rnd() < 0.5 { f64::INFINITY } else { 0.0 }).collect();
            s.elig = s.wide.iter().map(|&w| w > 0.0).collect();
            s.exo = s.edges.iter().map(|_| rnd() < 0.3).collect();
            s.gx = (0..s.edges.len() as u32).map(|e| s.excess(e, &s.price)).collect();
            let fee = 10f64.powf(9.0 + 4.0 * rnd());
            let fl = |n: usize| (16_800 + 4_000 * n as u64) as f64 * fee;
            let anchors: Vec<u32> = (0..s.edges.len() as u32).filter(|_| rnd() < 0.4).collect();
            // cycles through an edge without a rate bound are searched only when asked (m2.conf cap_only=1, up to 3 edges):
            // checked with them half the time there, without them otherwise
            s.unrated = hops <= 3 && t % 2 == 1;
            let rated = |c: &Vec<u32>| s.unrated || c.iter().all(|&e| s.edges[e as usize].r > 0.0 && s.edges[e as usize].r.is_finite());
            let (mut all, _, _, _) = s.cycles(&anchors, &fl, false, u64::MAX);
            all.retain(|c| rated(&c.2));
            let (pruned, steps, _, level) = s.cycles(&anchors, &fl, true, u64::MAX);
            assert_eq!(level, 1.0, "an uncut search finishes every level");
            let found: HashSet<(u32, Vec<u32>)> = pruned.into_iter().map(|c| (c.1, c.2)).collect();
            // (a rotation's bound is the lesser of its composed bound and the excess sum, so it is finite through an edge
            // with no bound at all into an unpriced token; `close` adds the capacity and checkpoint cuts to the excess sum,
            // and every cycle both keep must be found)
            for c in all.iter().filter(|c| s.wide[c.1 as usize] > 0.0 && s.price[c.1 as usize] > 0.0 && c.0 * s.price[c.1 as usize] > fl(c.2.len()) && s.close(&c.2, &fl)) {
                assert!(found.contains(&(c.1, c.2.clone())), "case {t}: cycle {:?} from {} with bound gain {} above its floor {} was pruned", c.2, c.1, c.0, fl(c.2.len()));
                total += 1;
            }
            (kept, examined) = (kept + found.len(), examined + steps as usize);
            // the walk on the same case keeps the same cycles (both are exact; the join only skips work)
            s.nojoin = true;
            let (walked, wsteps, _, _) = s.cycles(&anchors, &fl, true, u64::MAX);
            let walked: HashSet<(u32, Vec<u32>)> = walked.into_iter().filter(|c| rated(&c.2)).map(|c| (c.1, c.2)).collect();
            s.nojoin = false;
            // (the walk looks at most two edges ahead: exact up to 4 edges only)
            assert!(hops > 4 || walked == found, "case {t}: join and walk keep different cycles: {:?} / {:?}", found.difference(&walked).collect::<Vec<_>>(), walked.difference(&found).collect::<Vec<_>>());
            walk_steps += wsteps as usize;
        }
        println!("excess search kept {kept} candidates covering all {total} cycles above their floors ({examined} steps; the walk {walk_steps})");
    }

    /// M2-PROOF.md section 3 on random inputs: composed bounds hold over random constant-product chains (E3 exact,
    /// E1 single-sample), gain is the true maximum of the bound minus its input, rest bounds are monotone, OPEN spreads.
    #[test]
    fn curvature_bounds_compose_and_gain_is_exact() {
        let mut seed = 0x2545f4914f6cdd1du64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        };
        let u = |b: Bd, x: f64| (b.c + hyp(b.r, b.q, x)).min(b.k);
        for t in 0..3000 {
            // a 2-4 hop constant-product chain, the last pool scaled so the cycle's spot product is 0.98-1.05
            let n = 2 + (rnd() * 3.0) as usize;
            let mut pools: Vec<(f64, f64)> = (0..n).map(|_| { let ri = 10f64.powf(2.0 + 6.0 * rnd()); (ri, ri * 10f64.powf(6.0 * rnd() - 3.0)) }).collect();
            let spot: f64 = pools.iter().map(|&(ri, ro)| 0.997 * ro / ri).product();
            let tgt = 0.98 + 0.07 * rnd();
            pools[n - 1].1 *= tgt / spot;
            let cp = |&(ri, ro): &(f64, f64), x: f64| 0.997 * x * ro / (ri + 0.997 * x);
            // E3 for every hop, except one hop bounded by E1 from a sample at x0 (linear, as for families without curvature)
            let lin = (rnd() * n as f64) as usize;
            let bs: Vec<Bd> = pools.iter().enumerate().map(|(h, p)| if h == lin { let x0 = p.0 * 1e-6; let y0 = cp(p, x0); Bd { c: y0, r: y0 / x0, k: p.1, q: 0.0 } } else { Bd { c: 0.0, r: 0.997 * p.1 / p.0, k: p.1, q: 1.0 / p.1 } }).collect();
            let b = bs[1..].iter().fold(bs[0], |a, &x| then(a, x));
            let mut best = 0f64;
            for i in 0..4000 {
                let x = pools[0].0 * 10f64.powf(-9.0 + 11.0 * i as f64 / 4000.0);
                let y = pools.iter().fold(x, |a, p| cp(p, a));
                assert!(u(b, x) >= y * (1.0 - 1e-12), "case {t}: composed bound {} below the chain's output {y} at {x}", u(b, x));
                best = best.max(y - x);
            }
            assert!(gain(b) >= best * (1.0 - 1e-9), "case {t}: gain {} below the chain's best {best}", gain(b));
            // Theorem 2: loosening the rest never tightens the composition
            let rest = bs[1..].iter().fold(ID, |a, &x| then(a, x));
            let loose = Bd { c: rest.c * 1.5 + 1.0, r: rest.r * 1.1, k: rest.k * 2.0, q: rest.q * 0.5 };
            let (a1, a2) = (then(bs[0], rest), then(bs[0], loose));
            assert!(a2.c >= a1.c && a2.r >= a1.r && a2.k >= a1.k && a2.q <= a1.q && gain(a2) >= gain(a1), "case {t}: then not monotone in the rest");
        }
        // Theorem 4: the closed form against a dense scan of the bound itself, with and without curvature and caps
        for t in 0..20000 {
            let b = Bd { c: 10f64.powf(-3.0 + 4.0 * rnd()) * (rnd() < 0.8) as u8 as f64, r: 0.5 + 1.0 * rnd(), k: if rnd() < 0.3 { f64::INFINITY } else { 10f64.powf(1.0 + 5.0 * rnd()) }, q: if rnd() < 0.3 { 0.0 } else { 10f64.powf(-7.0 + 5.0 * rnd()) } };
            if b.q == 0.0 && b.k.is_infinite() && b.r > 1.0 {
                assert!(gain(b).is_infinite());
                continue;
            }
            let (mut best, mut arg) = (u(b, 0.0), 0.0);
            let hi = if b.q > 0.0 { 50.0 / (b.r * b.q) } else { b.k.min(1e12) * 2.0 };
            for i in 0..=200_000 {
                let x = hi * i as f64 / 200_000.0;
                if u(b, x) - x > best {
                    (best, arg) = (u(b, x) - x, x);
                }
            }
            let g = gain(b);
            assert!(g >= best * (1.0 - 1e-9) - 1e-12, "case {t} {b:?}: gain {g} below the scan's {best} at {arg}");
            assert!(g <= best * (1.0 + 1e-6) + hi * 2e-5 + 1e-9, "case {t} {b:?}: gain {g} far above the scan's {best} at {arg}");
        }
        // an unbounded hop anywhere leaves the cycle unbounded
        let any = Bd { c: 1.0, r: 1.01, k: 1e6, q: 1e-4 };
        assert!(gain(then(any, OPEN)).is_infinite() && gain(then(OPEN, any)).is_infinite());
    }

    /// E11 on random nondecreasing curves, concave or not (rates that rise and fall from piece to piece): the envelope from
    /// samples at sizes growing 4x, each with the supremum slope after it, is never below the curve and meets every sample.
    #[test]
    fn supremum_envelope_bounds_any_nondecreasing_curve() {
        let mut seed = 0x51ed2701f3a9b4c3u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        };
        for t in 0..500 {
            // pieces (end, slope): breakpoints spread over decades, slopes up and down
            let mut ps: Vec<(f64, f64)> = vec![];
            let mut x = 0.0;
            for _ in 0..(2 + (rnd() * 20.0) as usize) {
                x += 10f64.powf(rnd() * 8.0);
                ps.push((x, 10f64.powf(rnd() * 4.0 - 2.0) * if rnd() < 0.2 { 0.0 } else { 1.0 }));
            }
            let f = |x: f64| {
                let (mut y, mut a) = (0.0, 0.0);
                for &(b, s) in &ps {
                    if x <= b {
                        return y + s * (x - a);
                    }
                    (y, a) = (y + s * (b - a), b);
                }
                y + ps.last().unwrap().1 * (x - a)
            };
            let sup = |x: f64| ps.iter().enumerate().filter(|(k, p)| p.0 > x || *k == ps.len() - 1).map(|(_, p)| p.1).fold(0f64, f64::max);
            let mut pts = vec![];
            let mut z = 1.0 + rnd() * 10.0;
            while z < 4.0 * x {
                pts.push((z, f(z), sup(z)));
                z *= 4.0;
            }
            let e = sup_env(&pts, f64::INFINITY).expect("an envelope");
            // the larger of it and the envelope of the same curve sampled from elsewhere bounds both everywhere
            let o = sup_env(&pts[pts.len() / 2..], f64::INFINITY).expect("an envelope");
            let mx = e.max(&o);
            for _ in 0..200 {
                let x = 10f64.powf(rnd() * 10.0);
                assert!(mx.at(x) >= e.at(x).max(o.at(x)) * (1.0 - 1e-12), "case {t}: max {} below {} or {} at {x}", mx.at(x), e.at(x), o.at(x));
            }
            for &(z, y, _) in &pts {
                assert!((e.at(z) - y).abs() <= 1e-9 * y.max(1.0), "case {t}: envelope {} at sample {z} where the curve is {y}", e.at(z));
            }
            for _ in 0..400 {
                let x = 10f64.powf(rnd() * 10.0) * if rnd() < 0.05 { 0.0 } else { 1.0 };
                assert!(e.at(x) >= f(x) * (1.0 - 1e-9) - 1e-9, "case {t}: envelope {} below the curve {} at {x}", e.at(x), f(x));
            }
        }
    }

    #[test]
    fn sampled_bounds_hold_and_bound_the_cycle() {
        // constant product with fee, integer outputs; concentrated liquidity crossing ticks
        let cpf = |ri: f64, ro: f64| move |x: f64| (x * 997.0 * ro / (ri * 1000.0 + x * 997.0)).floor();
        let cl = crate::native::Cl {
            sqrt: U256::from(1u8) << 96usize,
            tick: 0,
            liq: U256::from(1e21 as u128),
            fee: 3000,
            ts: 60,
            v4: false,
            word: &|wp: i32| if wp == 0 { (U256::from(1u8) << 10usize) | (U256::from(1u8) << 20usize) } else { U256::ZERO },
            net: &|t: i32| match t {
                600 => -4e20 as i128,
                1200 => -3e20 as i128,
                _ => 0,
            },
            gap: None,
        };
        let clf = |x: f64| crate::native::local(&cl, false, U256::from(x as u128)).map_or(f64::NAN, |t| fl(t.0));
        let fs: Vec<(&str, Box<dyn Fn(f64) -> f64>)> = vec![("cp", Box::new(cpf(1e20, 3e11))), ("cp deep", Box::new(cpf(3e11, 1.01e20))), ("cl", Box::new(clf))];
        let mut envs = vec![];
        for (name, f) in &fs {
            let mut s = vec![];
            let mut x = 1e6;
            while s.len() < 24 {
                let y = f(x);
                if !y.is_finite() {
                    break;
                }
                s.push((x, y));
                if y < 0.9 * x * s[0].1 / s[0].0 {
                    break;
                }
                x *= 4.0;
            }
            let e = Env::from(&s, f64::INFINITY).expect(name);
            // never below the function, at 4000 sizes from below the first sample to far past the last
            for i in 0..4000 {
                let x = 1e5 * 1.01f64.powi(i);
                let y = f(x);
                if y.is_finite() {
                    assert!(e.at(x) >= y, "{name}: bound {} below output {y} at {x}", e.at(x));
                }
                assert!(e.inv(e.at(x)) <= x * (1.0 + 1e-9) + 1.0, "{name}: inverse at {x}: at {} inv {} env {e:?}", e.at(x), e.inv(e.at(x)));
            }
            envs.push(e);
        }
        // a two-hop cycle (sell 1e20-unit token for 3e11-unit token, buy back 1% richer): bound >= brute-force best
        let (f0, f1) = (cpf(1e20, 3e11), cpf(3e11, 1.01e20));
        let best = (0..20000).map(|i| 1e10 * 1.001f64.powi(i)).map(|x| f1(f0(x)) - x).fold(0.0, f64::max);
        let u = ub(&[&envs[0], &envs[1]]);
        println!("cycle: best {best:.4e}, sampled bound {u:.4e}");
        assert!(u >= best && u < 10.0 * best, "bound {u} vs best {best}");
        // tiny inputs: no more than rounding (the bound below the first sample follows the curve down)
        assert!(envs[1].at(envs[0].at(0.0)) < 1e4 * 3.4e8, "bound at zero input {}", envs[1].at(envs[0].at(0.0)));
        // an unprofitable cycle (fees above the mispricing) stays near rounding
        let (g0, g1) = (cpf(1e20, 3e11), cpf(3e11, 1.004e20));
        let ue = |f: &dyn Fn(f64) -> f64| {
            let s: Vec<(f64, f64)> = (0..12).map(|k| 1e6 * 4f64.powi(k)).map(|x| (x, f(x))).collect();
            Env::from(&s, f64::INFINITY).unwrap()
        };
        let (e0, e1) = (ue(&g0), ue(&g1));
        let lose = ub(&[&e0, &e1]);
        println!("unprofitable cycle: sampled bound {lose:.4e} (a profitable one {u:.4e})");
        assert!(lose < 1e-3 * u, "unprofitable cycle bound {lose}");
        // samples that are not concave give no bound
        assert!(Env::from(&[(1e6, 1e6), (4e6, 4e6), (1.6e7, 2e7)], f64::INFINITY).is_none());
        // the single-sample line
        assert_eq!(Env::line(5.0, 2.0, 100.0).at(10.0), 25.0);
        assert_eq!(Env::line(5.0, 2.0, 100.0).at(1e9), 100.0);
    }

    /// The outside review's counterexamples (2026-11-05): rounding on both ends of a chord, an unknown flat input fee
    /// before the first sample, and a cycle bound whose constant makes the most at input 0.
    #[test]
    fn envelope_holds_on_review_counterexamples() {
        // curve 100 x, realized 700 floor(x / 7) (input rounding 7 < ε); the third sample reverted
        let q = |x: f64| 700.0 * (x / 7.0).floor();
        let e = Env::from(&[(1e5, q(1e5)), (4e5, q(4e5))], f64::INFINITY).unwrap();
        for x in [5e4, 1e5, 2e5, 4e5, 1e6, 1_499_995.0, 1e7] {
            assert!(e.at(x) >= q(x), "rounding: bound {} below {} at {x}", e.at(x), q(x));
        }
        // 100 (x - 99)+: a flat input fee below the first sample
        let f = |x: f64| (100.0 * (x - 99.0)).max(0.0);
        let s: Vec<(f64, f64)> = (0..8).map(|k| 100.0 * 4f64.powi(k)).map(|x| (x, f(x))).collect();
        let e = Env::from(&s, f64::INFINITY).unwrap();
        for i in 0..2000 {
            let x = 50.0 * 1.01f64.powi(i);
            assert!(e.at(x) >= f(x), "flat fee: bound {} below {} at {x}", e.at(x), f(x));
        }
        // U1 = min(100 + x / 2, 10^4), U2 = min(x, 10^4): the bound's profit is 100 - x / 2, the most (100) at 0
        let u = ub(&[&Env::line(100.0, 0.5, 1e4), &Env::line(0.0, 1.0, 1e4)]);
        assert!(u >= 100.0, "input 0: bound {u}");
        // a CL pool with 200 initialized ticks: samples taken as the engine takes them, rounding 3 units per step
        let all = (U256::from(1u8) << 201usize) - U256::from(2u8);
        let cl = crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(1e21 as u128), fee: 3000, ts: 10, v4: false, word: &|wp: i32| if wp == 0 { all } else { U256::ZERO }, net: &|t: i32| if t % 10 == 0 && (10..=2000).contains(&t) { -2e18 as i128 } else { 0 }, gap: None };
        let f = |x: f64| crate::native::swap(&cl, false, U256::from(x as u128)).map_or(f64::NAN, fl);
        let (mut s, mut x) = (vec![], 1e12);
        while s.len() < 24 && f(x).is_finite() {
            s.push((x, f(x)));
            if f(x) < 0.9 * x * s[0].1 / s[0].0 {
                break;
            }
            x *= 4.0;
        }
        let k = crate::native::steps(&cl, false, U256::from(s[s.len() - 1].0 as u128)).unwrap();
        assert!(k > 50, "the samples cross many ticks ({k} steps)");
        let e = Env::from_eps(&s, f64::INFINITY, ROUND + 3.0 * k as f64).unwrap();
        for i in 0..6000 {
            let x = 1e11 * 1.005f64.powi(i);
            if f(x).is_finite() {
                assert!(e.at(x) >= f(x), "many crossings: bound {} below {} at {x}", e.at(x), f(x));
            }
        }
    }

    #[test]
    fn bounds_compose_and_never_lose_a_profitable_cycle() {
        let thin = Bd { c: 1.0, r: 1.0, k: 1e5, q: 0.0 };
        let q = Bd { c: 0.0, r: 1.0 / 0.85, k: f64::INFINITY, q: 0.0 };
        assert!(gain(then(thin, q)) >= 89.0, "the deep-liquidity counterexample keeps a bound above the true 89 X profit");
        let open = then(Bd { c: 0.0, r: 2.0, k: f64::INFINITY, q: 0.0 }, Bd { c: 0.0, r: 1.0, k: f64::INFINITY, q: 0.0 });
        assert!(gain(open).is_infinite() && !gain(open).is_nan(), "uncapped cycle with rate above 1 is never pruned");
        assert_eq!(gain(Bd { c: 3.0, r: 0.5, k: 10.0, q: 0.0 }), 3.0 * SAFE, "rate below 1 leaves only the dust constant");
        let a = Bd { c: 1.0, r: 2.0, k: 50.0, q: 0.0 };
        let b = Bd { c: 2.0, r: 3.0, k: 40.0, q: 0.0 };
        let c = then(a, b);
        for x in [0.0, 1.0, 5.0, 30.0, 1e6] {
            let fa = (a.c + a.r * x).min(a.k);
            let fb = (b.c + b.r * fa).min(b.k);
            assert!((c.c + c.r * x).min(c.k) >= fb - 1e-9, "composite bound dominates the composed bounds at x={x}");
        }
    }

    fn v2o(ri: u128, ro: u128, x: u128) -> u128 {
        997 * x * ro / (1000 * ri + 997 * x)
    }

    /// (r, q) of a 0.3% pair as the engine bounds it (outward), and its bound as an edge's.
    fn v2rq(ri: u128, ro: u128) -> (f64, f64) {
        (up(up(up(997.0 / 1000.0) * ro as f64) / ri as f64), dn(1.0 / ro as f64))
    }

    fn v2bd(ri: u128, ro: u128) -> Bd {
        let (r, q) = v2rq(ri, ro);
        Bd { c: 0.0, r: r * SAFE, k: ro as f64, q: q / SAFE }
    }

    struct Rng(u64);

    impl Rng {
        fn n(&mut self, m: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % m
        }
    }

    /// Every h around the best gross: a candidate `close` resolves has no integer input of gross h or more (but the done), and
    /// h at the best gross is never resolved while its input is not done. The solver's input is x0, or the best's plus `off`.
    /// Returns (closed 0, closed 1, left) over the h tried, and the best gross.
    #[allow(clippy::too_many_arguments)]
    fn audit(name: &str, bd: Option<Bd>, hop: &dyn Fn(usize, U256) -> Option<U256>, line: &dyn Fn(usize, U256) -> Option<(f64, f64)>, n: usize, xmax: u64, x0: Result<u64, u64>, best: Option<i128>) -> ([usize; 3], i128) {
        let gt: Vec<i128> = (1..=xmax).map(|x| (0..n).try_fold(U256::from(x), |a, k| hop(k, a)).map_or(i128::MIN, |y| y.to::<i128>() - x as i128)).collect();
        let max_but = |skip: &[u64]| gt.iter().enumerate().filter(|(i, _)| !skip.contains(&(*i as u64 + 1))).map(|(_, &g)| g).max().unwrap();
        let (g, xs) = (max_but(&[]), gt.iter().position(|&g| g == max_but(&[])).unwrap() as u64 + 1);
        assert!(best.is_none_or(|b| b == g), "{name}: best gross {g}");
        let x0 = x0.unwrap_or_else(|off| (xs + off).max(1));
        let mut c = [0; 3];
        for h in (g - 2).max(1)..=g + 2 {
            for done in [vec![], vec![xs]] {
                let r = close(bd, W::from(h as u64), n, hop, line, U256::from(x0), &done.iter().map(|&x| U256::from(x)).collect::<Vec<_>>(), Instant::now() + std::time::Duration::from_secs(60), QUOTES, true, &|_| {});
                if r <= 1 {
                    assert!(max_but(&done) < h, "{name}: h {h} resolved ({r}) but another input has gross {} (done {done:?})", max_but(&done));
                    c[r as usize] += 1;
                } else {
                    c[2] += 1;
                }
                if h <= g && done.is_empty() {
                    assert!(r > 1, "{name}: h {h} <= the best gross {g} resolved ({r})");
                }
            }
        }
        (c, g)
    }

    fn cp_hops<'a>(rs: &'a [(u128, u128)]) -> (impl Fn(usize, U256) -> Option<U256> + 'a, impl Fn(usize, U256) -> Option<(f64, f64)> + 'a, Bd) {
        let bd = rs.iter().fold(ID, |b, &(ri, ro)| then(b, v2bd(ri, ro)));
        (move |k, a: U256| Some(U256::from(v2o(rs[k].0, rs[k].1, a.to::<u128>()))), move |k, a: U256| { let (r, q) = v2rq(rs[k].0, rs[k].1); Some(cp_tan(r, q, 0.0, fl(a))) }, bd)
    }

    #[test]
    fn window_does_not_close_the_solver_counterexample() {
        // two 0.3% pairs (2284, 2235), (70, 1549): the solver stops at 255 (gross 923), 254 has gross 924
        let rs = [(2284, 2235), (70, 1549)];
        let (hop, line, bd) = cp_hops(&rs);
        let g = |x: u64| (0..2).try_fold(U256::from(x), |a, k| hop(k, a)).unwrap().to::<u64>() - x;
        assert_eq!((g(255), g(254)), (923, 924));
        let ok = |h: u64, done: &[U256]| close(Some(bd), W::from(h), 2, &hop, &line, U256::from(255u8), done, Instant::now() + std::time::Duration::from_secs(60), QUOTES, true, &|_| {});
        assert!(ok(924, &[]) > 1, "bar 923: resolved though 254 gives 924");
        assert!(ok(924, &[U256::from(255u8)]) > 1, "the priced 255 does not hide 254");
        assert!(ok(925, &[]) <= 1, "bar 924: closed");
        println!("window: bar 923 not resolved, bar 924 resolved ({})", ok(925, &[]));
    }

    #[test]
    fn window_closes_v2_regressions() {
        // r13/l5/results.json cp_closing: reserves (Ri1, Ro1, Ri2, Ro2), the solver's input, the exact best gross
        let v: [([u128; 4], u64, i128); 8] = [([2284, 2235, 70, 1549], 255, 924), ([2400, 1655, 314, 2193], 458, 543), ([468, 547, 758, 1149], 89, 29), ([448, 2863, 1418, 2737], 373, 933), ([1796, 2355, 2950, 2445], 0, 1), ([252, 2555, 2262, 973], 128, 139), ([2820, 2331, 870, 2629], 444, 255), ([1100, 1107, 766, 1629], 207, 95)];
        let mut tot = [0; 3];
        for (r, x0, g) in v {
            let rs = [(r[0], r[1]), (r[2], r[3])];
            let (hop, line, bd) = cp_hops(&rs);
            let (c, _) = audit(&format!("{r:?}"), Some(bd), &hop, &line, 2, 8000, Ok(x0), Some(g));
            let one = close(Some(bd), W::from(g as u64 + 1), 2, &hop, &line, U256::from(x0), &[], Instant::now() + std::time::Duration::from_secs(60), QUOTES, true, &|_| {});
            assert!(one <= 1, "{r:?}: bar {g} not closed ({one})");
            (0..3).for_each(|i| tot[i] += c[i]);
        }
        println!("window regressions: closed with no extra quote {} after quotes {} left {}", tot[0], tot[1], tot[2]);
    }

    #[test]
    fn window_resolved_means_no_better_input_cp_cycles() {
        let mut rng = Rng(99);
        let mut tot = [0; 3];
        for case in 0..160 {
            let n = 2 + case % 2;
            let (a, b) = (200 + rng.n(2800) as u128, 200 + rng.n(2800) as u128);
            let mut rs = vec![(a, b)];
            for k in 1..n {
                let ri = rs[k - 1].1 * (900 + rng.n(240) as u128) / 1000;
                rs.push((ri.max(50), if k == n - 1 { a * (900 + rng.n(260) as u128) / 1000 } else { 200 + rng.n(2800) as u128 }));
            }
            let (hop, line, bd) = cp_hops(&rs);
            let (c, _) = audit(&format!("{rs:?}"), Some(bd), &hop, &line, n, 8000, Err(rng.n(30)), None);
            (0..3).for_each(|i| tot[i] += c[i]);
        }
        assert!(tot[0] + tot[1] > 100, "closed too rarely to mean anything: {tot:?}");
        println!("random cp cycles: closed with no extra quote {} after quotes {} left {}", tot[0], tot[1], tot[2]);
    }

    fn net_of(nets: &[i64; 40], t: i32) -> i128 {
        let k = t / 60;
        if t % 60 != 0 { 0 } else if (1..=20).contains(&k) { nets[(k - 1) as usize] as i128 } else if (-20..=-1).contains(&k) { nets[(40 + k) as usize] as i128 } else { 0 }
    }

    fn word_of(wp: i32) -> U256 {
        match wp {
            0 => U256::from((1u64 << 21) - 2),
            -1 => U256::from((1u32 << 20) - 1) << 236usize,
            _ => U256::ZERO,
        }
    }

    fn rand_nets(rng: &mut Rng, liq: u64) -> [i64; 40] {
        std::array::from_fn(|_| rng.n(liq / 20 + 1) as i64 - (liq / 40) as i64)
    }

    #[test]
    fn native_anchor_bounds_every_output() {
        let mut rng = Rng(5);
        let xs: Vec<u64> = (0..).map(|t| 1.15f64.powi(t) as u64).take_while(|&x| x < 4_000_000_000_000).collect();
        let (mut n, mut closest) = (0u64, 0.0f64);
        for case in 0..30 {
            let liq = 1_000 + rng.n(5_000_000);
            let nets = rand_nets(&mut rng, liq);
            let (w, nt) = (|wp: i32| word_of(wp), |t: i32| net_of(&nets, t));
            let cl = crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(liq), fee: [500, 3000, 10_000][case % 3], ts: 60, v4: case % 2 == 1, word: &w, net: &nt , gap: None };
            for zf in [true, false] {
                for &rx in xs.iter().step_by(3) {
                    let Some((a, d)) = crate::native::anchor(&cl, zf, U256::from(rx)) else { continue };
                    for &z in &xs {
                        if let Some(y) = crate::native::swap(&cl, zf, U256::from(z)) {
                            let line = up(a + up(d * z as f64));
                            assert!(fdn(y) <= line, "case {case} zf {zf} ref {rx} z {z}: out {y} above the line {a} + {d} z");
                            closest = closest.max(fl(y) / line);
                            n += 1;
                        }
                    }
                }
            }
        }
        println!("native anchor: {n} outputs under their lines, closest ratio {closest:.6}");
    }

    /// E12 on one pool and direction: every exact output under the pieces' line of each slope tried, and no input creating
    /// more value against the prices tried than the pieces' excess. Returns (outputs checked, the closest to its line, the
    /// most value over the excess); None without pieces.
    fn pieces_hold(cl: &crate::native::Cl, zf: bool, lm: f64, n: usize, xs: &[u64], rng: &mut Rng, what: &str) -> Option<(u64, f64, f64)> {
        let prof: Prof = (0.0, crate::native::pieces(cl, zf, Some(lm), true, n)?);
        let (s, mut cnt, mut closest, mut tight) = (Search::default(), 0u64, 0.0f64, 0.0f64);
        let outs: Vec<(u64, U256)> = xs.iter().filter_map(|&z| crate::native::swap(cl, zf, U256::from(z)).map(|y| (z, y))).collect();
        for &rx in xs.iter().step_by(4) {
            let Some((a, d)) = piece_line(&prof, rx as f64) else { continue };
            for &(z, y) in &outs {
                let line = up(a + up(d * z as f64));
                assert!(fdn(y) <= line, "{what} zf {zf} ref {rx} z {z}: out {y} above the line {a} + {d} z");
                (cnt, closest) = (cnt + 1, closest.max(fl(y) / line));
            }
        }
        // prices around the pool's own rate at its price
        let p0 = {
            let q = fl(cl.sqrt) / 2f64.powi(96);
            if zf { q * q } else { 1.0 / (q * q) }
        };
        for t in 0..12 {
            let (pa, pb) = (p0, 0.8 + 0.04 * t as f64 + rng.n(1000) as f64 / 1e5);
            let ex = s.excess_at(&Edge { r: 1e30, k: 1e300, ..Default::default() }, Some(&prof), pa, pb);
            let mut best = 0.0f64;
            for &(z, y) in &outs {
                let val = pb * fl(y) - pa * z as f64;
                assert!(val <= ex * (1.0 + 1e-12) + 1e-6, "{what} zf {zf} prices {pa} {pb} z {z}: value {val} above the excess {ex}");
                best = best.max(val);
            }
            if ex > 1e3 {
                tight = tight.max(best / ex);
            }
        }
        Some((cnt, closest, tight))
    }

    #[test]
    fn native_pieces_bound_every_output() {
        // E12 on random tick ladders: every exact output lies under the pieces' line of any slope, and creates no more value
        // against any prices than the pieces' excess (which a price inside the ranges held reaches)
        let mut rng = Rng(11);
        let xs: Vec<u64> = (0..).map(|t| 1.15f64.powi(t) as u64).take_while(|&x| x < 4_000_000_000_000).collect();
        let (mut n, mut closest, mut tight, mut made) = (0u64, 0.0f64, 0.0f64, 0);
        for case in 0..60 {
            let liq = 1_000 + rng.n(5_000_000);
            let nets = rand_nets(&mut rng, liq);
            let (w, nt) = (|wp: i32| word_of(wp), |t: i32| net_of(&nets, t));
            let cl = crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(liq), fee: [500, 3000, 10_000][case % 3], ts: 60, v4: case % 2 == 1, word: &w, net: &nt , gap: None };
            // the largest liquidity of any range (what the scan gives): the running sum of the nets each way
            let (mut lm, mut l) = (liq as i128, liq as i128);
            for k in 1..=20 {
                l += nt(60 * k);
                lm = lm.max(l);
            }
            l = liq as i128;
            for k in 1..=20 {
                l -= nt(-60 * k);
                lm = lm.max(l);
            }
            for zf in [true, false] {
                let Some(r) = pieces_hold(&cl, zf, lm as f64, [1, 2, PIECES][case % 3], &xs, &mut rng, &format!("case {case}")) else { continue };
                (made, n, closest, tight) = (made + 1, n + r.0, closest.max(r.1), tight.max(r.2));
            }
        }
        println!("native pieces: {made} ladders, {n} outputs under their lines (closest ratio {closest:.6}); the most value over the excess {tight:.6}");
        assert!(made > 40 && n > 100_000);
    }

    #[test]
    fn piece_line_takes_the_best_slope() {
        // `piece_line`'s slope against 4,000 others on random pieces (curved, nearly straight as a tail of 2^128 - 1
        // liquidity, straight, capped, uncapped, caps the curvature never fills): at its own input no other line is lower
        let mut rng = Rng(31);
        let mut n = 0;
        for case in 0..60 {
            let v: Vec<[f64; 3]> = (0..1 + rng.n(7))
                .map(|_| {
                    let (r, q) = (0.5 + rng.n(1000) as f64 / 1000.0, [0.0, 1e-38, 10f64.powi(-(rng.n(9) as i32)), 10f64.powi(-(rng.n(9) as i32))][rng.n(4) as usize]);
                    [r, q, [f64::INFINITY, 10f64.powi(rng.n(10) as i32) * (1.0 + rng.n(9) as f64), 2.0 / q.max(1e-300)][rng.n(3) as usize]]
                })
                .collect();
            let prof: Prof = (rng.n(3) as f64, v);
            let top = prof.1.iter().map(|p| p[0]).fold(0.0, f64::max);
            for t in 0..40 {
                let z = 10f64.powf(t as f64 / 3.0 - 1.0);
                let Some((a, d)) = piece_line(&prof, z) else { continue };
                let line = a + d * z;
                for k in 0..4000 {
                    let e = top * 10f64.powf(-12.0 * k as f64 / 4000.0);
                    let o = prof.1.iter().filter(|p| p[0] > e).fold(prof.0, |a, p| up(a + gain(Bd { c: 0.0, r: up(p[0] / e), k: p[2], q: p[1] }))) + e * z;
                    assert!(line <= o * (1.0 + 1e-9), "case {case} z {z}: line {a} + {d} z = {line} above the slope {e}'s {o} ({prof:?})");
                }
                n += 1;
            }
        }
        println!("piece lines at their best slope: {n}");
        assert!(n > 1500);
    }

    #[test]
    fn piece_gain_bounds_every_cycle() {
        // `piece_gain` on cycles through one or two native ladders (a thin current range or not; one in three: three ranges
        // of a hundredth of the depth, seven of dust, a gap, then the deep ones, so groups mix dust, gap and depth) and a
        // pair priced 0 to 6% richer: never under the best exact gain over a dense scan of inputs; how close it comes
        let mut rng = Rng(37);
        let (mut made, mut ratios) = (0, vec![]);
        for case in 0..120usize {
            let hops = 1 + case % 2;
            let ladders: Vec<(u64, [i64; 40])> = (0..hops)
                .map(|_| {
                    let liq = 10_000_000 + rng.n(1_000_000_000);
                    let mut nets = rand_nets(&mut rng, liq);
                    // a thin current range: its neighbours on both sides hold 300 times more
                    let now = if rng.n(2) == 0 { liq / 300 } else { liq };
                    (nets[0], nets[39]) = (nets[0] + (liq - now) as i64, nets[39] - (liq - now) as i64);
                    if rng.n(3) == 0 {
                        // the liquidity of the k-th range out each way, and the nets that make it
                        let d = 1 + rng.n(liq / 10_000) as i64;
                        let lv = |k: usize| [liq as i64 / 100, d * (1 + k as i64 % 3), 0, liq as i64, 0][[3, 10, 13, 20, 21].iter().position(|&e| k < e).unwrap()];
                        return (lv(0) as u64, std::array::from_fn(|s| if s < 20 { lv(s + 1) - lv(s) } else { lv(39 - s) - lv(40 - s) }));
                    }
                    (now, nets)
                })
                .collect();
            let words = |wp: i32| word_of(wp);
            let nts: Vec<_> = ladders.iter().map(|l| move |t: i32| net_of(&l.1, t)).collect();
            let fee = [500u32, 3000, 100][case % 3];
            let cls: Vec<crate::native::Cl> = (0..hops).map(|h| crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(ladders[h].0), fee, ts: 60, v4: false, word: &words, net: &nts[h] , gap: None }).collect();
            let zf: Vec<bool> = (0..hops).map(|_| rng.n(2) == 0).collect();
            let ri = 100_000 + rng.n(100_000_000) as u128;
            let ro = ri * (1000 + rng.n(60) as u128) / 1000;
            let mut s = Search::default();
            for h in 0..hops {
                // E4 from the largest liquidity of any range, and the pieces of the ladder
                let (mut l, mut lm) = (ladders[h].0 as i128, ladders[h].0 as i128);
                for k in 1..=20 {
                    l += nts[h](60 * k);
                    lm = lm.max(l);
                }
                l = ladders[h].0 as i128;
                for k in 1..=20 {
                    l -= nts[h](-60 * k);
                    lm = lm.max(l);
                }
                let g = up(1.0 - dn(fee as f64 / 1e6));
                s.edges.push(Edge { p: h as u32, r: up(g) * SAFE, k: f64::INFINITY, q: dn(1.0 / up(lm as f64)) / SAFE, ..Default::default() });
                s.fx.push(Fact::default());
                let pr = (0.0, crate::native::pieces(&cls[h], zf[h], Some(lm as f64), true, PIECES).expect("pieces"));
                let ks = pr.1.iter().fold(pr.0, |a, x| up(a + x[2]));
                s.kinks.insert(h as u32, (kinks(&pr.1), ks));
                s.prof.insert(h as u32, pr);
            }
            let b = v2bd(ri, ro);
            s.edges.push(Edge { p: hops as u32, c: b.c, r: b.r, k: b.k, q: b.q, ..Default::default() });
            s.fx.push(Fact::default());
            let path = (0..=hops as u32).collect::<Vec<u32>>();
            let pg = s.piece_gain(&path);
            let cycle = |x: u64| (0..hops).try_fold(U256::from(x), |a, h| crate::native::swap(&cls[h], zf[h], a)).map(|y| v2o(ri, ro, y.to::<u128>()) as f64 - x as f64);
            let best = (0..3000).filter_map(|t| cycle(1.01f64.powi(t) as u64)).fold(0.0, f64::max);
            assert!(best <= pg, "case {case}: exact gain {best} above the pieces' bound {pg}");
            for tol in [1.0, best * 0.001, pg, f64::INFINITY] {
                assert!(best <= s.piece_gain_within(&path, tol), "case {case}: early bracket at tolerance {tol} lost exact gain {best}");
            }
            if best > 1e3 {
                ratios.push(pg / best);
            }
            made += 1;
        }
        ratios.sort_by(f64::total_cmp);
        println!("piece_gain: {made} cycles, {} profitable: bound over exact gain p50 {:.4} p90 {:.4} max {:.4}", ratios.len(), ratios[ratios.len() / 2], ratios[ratios.len() * 9 / 10], ratios[ratios.len() - 1]);
        assert!(made == 120 && ratios.len() > 30);
    }

    #[test]
    fn each_side_of_the_scan_bounds_the_ranges_a_swap_enters() {
        // `quote::sides` against the walk itself: on random positions, from ticks inside and outside them, every liquid
        // range a swap going down or up enters holds at most its side's largest liquidity, and one holds exactly it
        let mut rng = Rng(17);
        let (mut made, mut tight) = (0, 0);
        for case in 0..400 {
            // up to 6 positions between ticks of the 60-grid from -1200 to 1200 (the fixture's bitmap)
            let mut nets = [0i64; 40];
            let slot = |k: i32| if k > 0 { (k - 1) as usize } else { (40 + k) as usize };
            for _ in 0..1 + rng.n(6) {
                let (a, b) = (rng.n(40) as i32 - 20, rng.n(40) as i32 - 20);
                let (lo, hi) = (a.min(b), a.max(b));
                if lo == hi || lo == 0 || hi == 0 {
                    continue;
                }
                let l = 1 + rng.n(5_000_000) as i64;
                (nets[slot(lo)], nets[slot(hi)]) = (nets[slot(lo)] + l, nets[slot(hi)] - l);
            }
            let (w, nt) = (|wp: i32| word_of(wp), |t: i32| net_of(&nets, t));
            let ticks: Vec<i64> = (-20..=20).filter(|&k| k != 0).map(|k| 60 * k as i64).collect();
            let nv: Vec<i128> = ticks.iter().map(|&t| nt(t as i32)).collect();
            let tick = 60 * (rng.n(44) as i32 - 22) + rng.n(60) as i32;
            let liq: i128 = ticks.iter().zip(&nv).filter(|x| *x.0 <= tick as i64).map(|x| *x.1).sum();
            let (side, at) = crate::quote::sides(&ticks, &nv, tick).unwrap();
            assert!(at[0] <= tick && tick < at[1], "case {case}: tick {tick} outside its range {at:?}");
            let cl = crate::native::Cl { sqrt: crate::native::sqrt_at(tick) + U256::from(1u8), tick, liq: U256::from(liq as u128), fee: 3000, ts: 60, v4: case % 2 == 1, word: &w, net: &nt , gap: None };
            for (zf, most) in [(true, side[0]), (false, side[1])] {
                // (every position lies within 40 ticks: the walk meets them all before its 64 steps end)
                let (v, _) = crate::native::ladder(&cl, zf).unwrap();
                made += 1;
                let top = v.iter().map(|x| x.2).max().unwrap_or_default();
                assert!(top <= U256::from(most as u128), "case {case} zf {zf} tick {tick}: a range of {top} above its side {most}");
                tight += (top == U256::from(most as u128)) as usize;
            }
        }
        println!("scan sides: {made} walks, the side's largest met in {tight}");
        assert!(made == 800 && tight * 20 > made * 19);
    }

    #[test]
    fn native_pieces_hold_at_the_ladder_edges() {
        // what the random ladders never meet (review 2026-11-10): ranges apart with nothing between, a start exactly on an
        // initialized tick (both ticks a pool can show there), a ladder cut after 64 steps inside a range and inside an
        // empty stretch, one that ends at the price limit, and dust ranges out to a gap before a deep one (grouped)
        let mut rng = Rng(3);
        let xs: Vec<u64> = (0..).map(|t| 1.2f64.powi(t) as u64).take_while(|&x| x < 4_000_000_000_000_000).collect();
        let l = 1_000_000_000_000i128;
        // (name, tick spacing, tick, liquidity now, ticks (tick, net), largest liquidity, what its ladder must show both ways)
        type Case = (&'static str, i32, i32, i128, Vec<(i32, i128)>, i128);
        let apart: Vec<(i32, i128)> = vec![(-2000, 5 * l), (-1000, -5 * l), (-200, l), (200, -l), (1000, 3 * l), (3000, -3 * l)];
        let cases: Vec<Case> = vec![
            ("ranges apart", 10, 0, l, apart.clone(), 5 * l),
            ("on a tick, inside", 10, -200, l, apart.clone(), 5 * l),
            ("on a tick, below", 10, -201, 0, apart.clone(), 5 * l),
            ("a long range", 1, 0, l, vec![(-100, l), (40_000, -l)], l),
            ("a long gap", 1, 0, l, vec![(-100, l), (100, -l), (30_000, 2 * l), (30_100, -2 * l)], 2 * l),
            ("to the price limit", 16_384, 0, l, vec![(-16_384, l), (16_384, -l)], l),
            // ten dust ranges each way (1,000 to 1,045), nothing from 100 ticks out to 300, then a range of l to 500
            ("dust before a gap", 10, 0, 1_000, (1..=9).flat_map(|k| [(10 * k, k as i128), (-10 * k, -(k as i128))]).chain([(100, -1045), (-100, 1045), (300, l), (500, -l), (-300, -l), (-500, l)]).collect(), l),
        ];
        let (mut n, mut seen) = (0u64, [false; 5]);
        for (name, ts, tick, liq, ticks, lm) in &cases {
            let w = |wp: i32| ticks.iter().filter(|t| t.0.div_euclid(*ts) >> 8 == wp).fold(U256::ZERO, |a, t| a | U256::from(1u8) << (t.0.div_euclid(*ts) & 255) as usize);
            let nt = |t: i32| ticks.iter().find(|x| x.0 == t).map_or(0, |x| x.1);
            // on a tick: the price is that tick's own
            let sqrt = if name.starts_with("on a tick") { crate::native::sqrt_at(-200) } else { U256::from(1u8) << 96usize };
            for v4 in [false, true] {
                let cl = crate::native::Cl { sqrt, tick: *tick, liq: U256::from(*liq as u128), fee: 3000, ts: *ts, v4, word: &w, net: &nt , gap: None };
                for zf in [true, false] {
                    let (v, rest) = crate::native::ladder(&cl, zf).expect(name);
                    // a cut inside a range (the range held to the last word read, the rest from there), inside a gap (one
                    // range, the rest from the last word read past it), an end at the limit (no rest), ranges with a gap
                    // between them
                    seen[0] |= v.len() == 1 && v[0].0 == sqrt && rest == Some(v[0].1) && *name == "a long range";
                    seen[1] |= v.len() == 1 && rest.is_some_and(|r| r != v[0].1) && *name == "a long gap";
                    seen[2] |= rest.is_none();
                    seen[3] |= v.len() >= 2 && v[0].1 != v[1].0;
                    seen[4] |= v.len() > PIECES + 2 && *name == "dust before a gap";
                    for k in [1, 2, PIECES] {
                        n += pieces_hold(&cl, zf, *lm as f64, k, &xs, &mut rng, name).expect(name).0;
                    }
                }
            }
        }
        assert!(seen.iter().all(|&x| x), "a ladder edge was not met: {seen:?}");
        println!("native pieces at the ladder edges: {n} outputs under their lines");
        assert!(n > 20_000);
    }

    #[test]
    fn window_resolved_means_no_better_input_cl_cycles() {
        let mut rng = Rng(21);
        let (mut tot, mut profitable) = ([0; 3], 0);
        for case in 0..40usize {
            let liq = 300_000 + rng.n(2_000_000);
            let nets = rand_nets(&mut rng, liq);
            let (w, nt) = (|wp: i32| word_of(wp), |t: i32| net_of(&nets, t));
            let (fee, zf) = ([500u32, 3000, 10_000][case % 3], case % 2 == 0);
            let cl = crate::native::Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(liq), fee, ts: 60, v4: case % 4 >= 2, word: &w, net: &nt , gap: None };
            // the largest liquidity of any range, either way
            let (mut l, mut lmax) = (liq as i128, liq as i128);
            for k in 1..=20 { l += net_of(&nets, 60 * k); lmax = lmax.max(l) }
            l = liq as i128;
            for k in 1..=20 { l -= net_of(&nets, -60 * k); lmax = lmax.max(l) }
            // a pair priced 1 to 6% richer than the pool's price 1
            let ri = 20_000 + rng.n(200_000) as u128;
            let ro = ri * (1000 + rng.n(60) as u128) / 1000;
            let g = up(1.0 - dn(fee as f64 / 1e6));
            let bd_cl = Bd { c: 0.0, r: up(g) * SAFE, k: f64::INFINITY, q: dn(1.0 / up(lmax as f64)) / SAFE };
            let rs = (ri, ro);
            let bd = then(bd_cl, v2bd(rs.0, rs.1));
            let hop = |k: usize, a: U256| if k == 0 { crate::native::swap(&cl, zf, a) } else { Some(U256::from(v2o(rs.0, rs.1, a.to::<u128>()))) };
            let line = |k: usize, a: U256| if k == 0 { crate::native::anchor(&cl, zf, a) } else { let (r, q) = v2rq(rs.0, rs.1); Some(cp_tan(r, q, 0.0, fl(a))) };
            for x in [1u64, 10, 1000, 100_000, 3_000_000] {
                let y = crate::native::swap(&cl, zf, U256::from(x)).map_or(0.0, fl);
                assert!(at(bd_cl.c, bd_cl.r, bd_cl.k, bd_cl.q, x as f64) >= y, "case {case}: the fixture's own bound {bd_cl:?} is below {y} at {x}");
            }
            let (c, gm) = audit(&format!("cl case {case} zf {zf}"), Some(bd), &hop, &line, 2, 100_000, Err(rng.n(5)), None);
            profitable += (gm > 0) as usize;
            (0..3).for_each(|i| tot[i] += c[i]);
        }
        assert!(tot[0] + tot[1] > 20 && tot[2] > 20 && profitable > 20, "vacuous: {tot:?} profitable {profitable}");
        println!("cl cycles ({profitable} of 40 profitable): closed with no extra quote {} after quotes {} left {}", tot[0], tot[1], tot[2]);
    }

    #[test]
    fn cp_tangent_bounds_every_output() {
        let mut rng = Rng(3);
        let mut n = 0;
        for _ in 0..300 {
            let (ri, ro) = (20 + rng.n(5000) as u128, 20 + rng.n(5000) as u128);
            let (r, q) = v2rq(ri, ro);
            let e = rng.n(40) as u128;
            for x in [0u128, 1, 3, 17, 100, 777, 4000, 20_000] {
                let (a, d) = cp_tan(r, q, e as f64, x as f64);
                for z in (0..30_000u128).step_by(7).chain([1, 2, 3]) {
                    let out = v2o(ri, ro, z + e) as f64;
                    assert!(out <= up(a + up(d * z as f64)), "({ri},{ro}) e {e} ref {x} z {z}: {out} above {a} + {d} z");
                    n += 1;
                }
            }
        }
        println!("cp tangent: {n} outputs under their lines");
    }

    #[test]
    fn exact_window_arithmetic() {
        // the window of random parameters holds every integer that beats h (checked in floats with a margin)
        let mut rng = Rng(8);
        for _ in 0..400 {
            let (c, r, q) = (rng.n(50) as f64, (1 + rng.n(60)) as f64 / 16.0, rng.n(40) as f64 / 64.0);
            let h = 1 + rng.n(60);
            let k = if rng.n(2) == 0 { f64::INFINITY } else { (10 + rng.n(300)) as f64 };
            let v = win(Some(Bd { c, r, k, q }), &[], W::from(h)).unwrap();
            for x in 1..400u64 {
                // c + r x / (1 + r q x) - x >= h, capped by k - x >= h, in exact rationals: scale by 64 * 16
                let (xf, hf) = (x as f64, h as f64);
                let m = c + r * xf / (1.0 + r * q * xf);
                let beats = m - xf >= hf + 1e-6 && k - xf >= hf;
                let inside = !v.empty && W::from(x) >= v.lo && v.hi.is_none_or(|u| W::from(x) <= u);
                if beats {
                    assert!(inside, "c {c} r {r} q {q} k {k} h {h}: x {x} beats h but is outside the window");
                }
            }
        }
    }

    #[test]
    fn threshold_uses_strict_inequality_and_fails_open_for_conversion_and_missing_evidence() {
        let line=100_000_000_000_000_000f64;
        let foreign=Address::repeat_byte(0x66);
        for t in [WETH, Address::ZERO, ETHS[1]] {
            assert!(Search::output_below(t,line.next_down(),line));
            assert!(!Search::output_below(t,line,line));
            assert!(!Search::output_below(t,line.next_up(),line));
            for cap in [-1.0,f64::NAN,f64::INFINITY] { assert!(!Search::output_below(t,cap,line)); }
        }
        assert!(Search::output_below(foreign,0.999,line));
        assert!(!Search::output_below(foreign,1.0,line));
    }

    #[test]
    fn threshold_requires_two_current_directional_proofs_and_expires_without_new_evidence() {
        let mut g=Graph::default();
        let addr=Address::repeat_byte(0x47);
        let p=g.add(Pool { fam:Fam::V3, addr, hub:addr, id:B256::ZERO,
            tokens:vec![WETH,Address::repeat_byte(0x48)],args:vec![],born:0 });
        let dep=(Address::repeat_byte(3),B256::repeat_byte(4));
        g.slots.insert(dep,(B256::ZERO,p));
        let mut s=Search::new(std::iter::empty());
        let es=s.link(&g,p);
        g.block=41;
        g.at[p as usize]=41;
        s.blk=41;
        s.dust=1e17;
        s.strict=true;
        s.info.insert(p,Info {port:true, ..Default::default()});
        let ctx=Hdr {n:42,..Default::default()};
        for &e in &es {
            s.edges[e as usize].live=true;
            s.edges[e as usize].pv=true;
            s.fx[e as usize].aud=true;
            s.fx[e as usize].cf=Some([0.0,1.0,1.0,0.0]);
            s.cache_bound(&g,e,p,false,vec![(dep.0,dep.1,B256::ZERO)],vec![],Some(0),0,ctx);
        }
        assert!(s.threshold_below(&g,ctx,p));
        s.set_threshold_off(p,true);
        assert!(s.off.contains(&p));
        s.set_threshold_off(p,false);
        assert!(!s.off.contains(&p));
        g.poke(dep,(B256::repeat_byte(7),p));
        assert!(!s.threshold_below(&g,ctx,p));
        g.poke(dep,(B256::ZERO,p));
        assert!(!s.threshold_below(&g,Hdr{n:43,..ctx},p));
        s.edges[es[0] as usize].unk=true;
        assert!(!s.threshold_below(&g,ctx,p));
    }

    #[test]
    fn threshold_fifo_exempts_only_certified_anchors_and_partners() {
        let a=Address::repeat_byte(0x51);
        let pair=|addr|Pool { fam:Fam::V2,addr,hub:addr,id:B256::ZERO,tokens:vec![WETH,a],args:vec![],born:1 };
        let mut g=Graph::default();
        let small=g.add(pair(Address::repeat_byte(0x52)));
        let other=g.add(pair(Address::repeat_byte(0x53)));
        let mut s=Search::new(std::iter::empty());
        let small_edges=s.link(&g,small);
        let other_edges=s.link(&g,other);
        g.block=17; g.at.fill(17);
        s.blk=17; s.inclusive_routes=true; s.strict=true; s.dust=1e17;
        s.info.insert(small,Info {port:true,..Default::default()});
        let ctx=Hdr {n:18,..Default::default()};
        for &e in &small_edges {
            s.edges[e as usize].live=true; s.edges[e as usize].pv=true;
            s.fx[e as usize].aud=true; s.fx[e as usize].cf=Some([0.0,1.0,1.0,0.0]);
            s.cache_bound(&g,e,small,false,vec![],vec![],Some(0),0,ctx);
        }
        assert!(s.threshold_below(&g,ctx,small));
        s.set_threshold_off(small,true);
        let raw=HashSet::from([small,other]);
        let levels=HashMap::from([(other,3)]);
        assert!(s.fifo_accounts_for(Some(&raw),&levels));
        assert!(!s.fifo_accounts_for(Some(&raw),&HashMap::new()));
        assert!(s.unknown_route_edges().is_empty());
        assert!(s.registry_covers(&g,17,&HashSet::from([other])));
        g.add(pair(Address::repeat_byte(0x54)));
        assert!(!s.registry_covers(&g,17,&HashSet::from([other])));
        s.off.insert(other);
        assert!(!s.fifo_accounts_for(Some(&raw),&levels));
        assert_eq!(s.unknown_route_edges(),other_edges.into_iter().collect());
        s.off.remove(&other);
        s.blocked.insert(small_edges[0]);
        assert!(!s.threshold_below(&g,ctx,small));
        assert!(s.unknown_route_edges().contains(&small_edges[0]));
        s.set_threshold_off(small,false);
        assert!(!s.fifo_accounts_for(Some(&raw),&levels));
    }

    /// `rd_by_gen` against `rd_words` (m2.conf bu_gen=1 against 0) on bounds held over a random replica, after each way
    /// the replica moves a word: block writes (`apply`: new values, the same values, new words of a pool's contract),
    /// reads settled (`settle`), merged (`merge`) and watched (`watch`), per-block words and their drop 64 blocks on
    /// (`number`), a foretold block and its undo (`foretold`, `untell`), a reset; each held bound's words of every
    /// contract, of all but one and of that one alone (`bound_unchanged`'s split for a Dromos hook). Bounds are held
    /// again as the replica moves. Printed: comparisons, how many found unchanged, how many contracts' words were passed
    /// by generation.
    #[test]
    fn held_reads_by_generation_are_word_by_word() {
        struct R(u64);
        impl R {
            fn n(&mut self, k: u64) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0 % k.max(1)
            }
        }
        let mut r = R(0xb0_9e4);
        let (mut g, mut s) = (Graph::default(), Search::new(std::iter::empty()));
        let cs: Vec<Address> = (1..=8u8).map(Address::repeat_byte).collect();
        let key = |i: u64| B256::from(U256::from(i));
        let val = |r: &mut R| B256::from(U256::from(r.n(4)));
        // (contracts 0-3 are pools' own, their new words kept by `apply`; 4-7 others: tokens, oracles, a hook)
        let mut es = vec![];
        for (i, &a) in cs.iter().take(4).enumerate() {
            let p = g.add(Pool { fam: Fam::V3, addr: a, hub: a, id: B256::ZERO, tokens: vec![WETH, Address::repeat_byte(0x90 + i as u8)], args: vec![], born: 0 });
            g.home.insert(a, p);
            for e in s.link(&g, p) {
                (s.edges[e as usize].live, s.edges[e as usize].unk) = (true, false);
                es.push((e, p));
            }
        }
        for &a in &cs {
            for k in 0..12 {
                g.slots.insert((a, key(k)), (B256::from(U256::from(k % 3)), 0));
            }
        }
        g.block = 10;
        let ctx = Hdr::default();
        let hold = |g: &Graph, s: &mut Search, r: &mut R, e: u32, p: u32| {
            let rd: Vec<(Address, B256, B256)> = (0..1 + r.n(20)).filter_map(|_| {
                let (a, k) = (cs[r.n(8) as usize], key(r.n(14)));
                g.slots.get(&(a, k)).map(|x| (a, k, x.0))
            }).collect();
            s.cache_bound(g, e, p, false, rd, vec![], Some(0), 0, ctx);
        };
        for &(e, p) in &es {
            hold(&g, &mut s, &mut r, e, p);
        }
        let (mut n, mut same, mut passed) = (0u64, 0u64, 0u64);
        for round in 0..20_000u64 {
            let b = g.block;
            match r.n(9) {
                0..=2 => {
                    let w: Vec<Slot> = (0..1 + r.n(4)).map(|_| (cs[r.n(8) as usize], key(r.n(14)), val(&mut r))).collect();
                    g.apply(b + 1, &w);
                }
                3 => g.settle(b, cs[r.n(8) as usize], key(14 + r.n(4)), val(&mut r)),
                4 => {
                    let reads: Vec<Slot> = (0..1 + r.n(3)).map(|_| (cs[r.n(4) as usize], key(r.n(18)), val(&mut r))).collect();
                    g.merge(es[r.n(es.len() as u64) as usize].1, b, &reads, &mut vec![], &mut vec![]);
                }
                5 => {
                    let d: Vec<(Address, B256, B256)> = vec![(cs[4 + r.n(4) as usize], key(r.n(18)), val(&mut r))];
                    g.watch(es[r.n(es.len() as u64) as usize].1, b, &d);
                }
                6 => g.number(b + r.n(80), &[((cs[r.n(8) as usize], key(20 + r.n(4))), val(&mut r))]),
                7 => {
                    let w: Vec<Slot> = (0..1 + r.n(3)).map(|_| (cs[r.n(8) as usize], key(r.n(14)), val(&mut r))).collect();
                    let (_, undo) = g.foretold(b + 1, &w, &[((cs[r.n(8) as usize], key(30)), val(&mut r))]);
                    g.untell(b + 1, undo);
                }
                _ if r.n(50) == 0 => {
                    g.reset(b + 1);
                    for &a in &cs {
                        for k in 0..12 {
                            g.slots.insert((a, key(k)), (B256::from(U256::from(k % 3)), 0));
                        }
                    }
                }
                _ => {}
            }
            for &(e, _) in &es {
                let Some(c) = s.bcache.get(&e) else { continue };
                let x = c.groups.first().map_or(Address::ZERO, |x| x.0);
                for keep in [&(|_: Address| true) as &dyn Fn(Address) -> bool, &|a| a != x, &|a| a == x] {
                    let (old, new) = (rd_words(c, &g, keep), rd_by_gen(c, &g, keep));
                    assert_eq!(old, new, "round {round} edge {e}");
                    (n, same) = (n + 1, same + old as u64);
                    passed += c.groups.iter().filter(|&&(a, held, _, _)| keep(a) && held == g.contract_gen(a)).count() as u64;
                }
            }
            // (some bounds held again on the replica as it now is)
            if round % 7 == 0 {
                let (e, p) = es[r.n(es.len() as u64) as usize];
                hold(&g, &mut s, &mut r, e, p);
            }
        }
        eprintln!("held reads: {n} comparisons by generation and word by word the same, {same} unchanged, {passed} contracts' words passed by generation");
        assert!(same > 10_000 && passed > 10_000 && n - same > 10_000);
    }

    #[test]
    fn bound_cache_invalidates_when_lmax_tick_interval_moves() {
        let mut g = Graph::default();
        let addr = Address::repeat_byte(0x47);
        let p = g.add(Pool { fam: Fam::V3, addr, hub: addr, id: B256::ZERO,
            tokens: vec![WETH, Address::repeat_byte(0x48)], args: vec![], born: 0 });
        g.home.insert(addr, p);
        let mut s = Search::new(std::iter::empty());
        let e = s.link(&g, p)[0];
        s.edges[e as usize].live = true;
        s.edges[e as usize].unk = false;
        let lim = crate::quote::Lmax { all: 8.0, side: [2.0, 8.0], at: [-2, 2] };
        let ctx = Hdr::default();
        s.lmax.insert(p, lim);
        s.cache_bound(&g, e, p, false, vec![], vec![], Some(0), 0, ctx);
        assert!(s.bound_unchanged(&g, ctx, e));
        for (at, tick) in [([0, 2], -1), ([-2, 1], 1)] {
            let moved = crate::quote::Lmax { at, ..lim };
            assert_eq!(lim.toward(true, tick), 2.0);
            assert_eq!(moved.toward(true, tick), 8.0);
            s.lmax.insert(p, moved);
            assert!(!s.bound_unchanged(&g, ctx, e));
        }
    }

    #[test]
    fn cached_refresh_repeats_pending_liquidity_scan() {
        let mut g = Graph::default();
        let addr = Address::repeat_byte(0x47);
        let p = g.add(Pool { fam: Fam::V3, addr, hub: addr, id: B256::ZERO,
            tokens: vec![WETH, Address::repeat_byte(0x48)], args: vec![], born: 0 });
        g.home.insert(addr, p);
        g.at[p as usize] = 100;
        let mut s = Search::new(std::iter::empty());
        s.set_info(&g, p, Info { native: true, ok: true, ..Default::default() });
        let edges = s.link(&g, p);
        let h = Hdr { n: 300, ts: 3000, l1: 100, fee: 1 };
        let ctx = Search::ctx(h);
        let rpc = Rpc::new("http://localhost:1");
        s.eval = 1;
        for e in edges.iter().copied() {
            s.edges[e as usize].live = true;
            s.edges[e as usize].unk = false;
            s.cache_bound(&g, e, p, true, vec![], vec![], Some(0), 0, ctx);
        }
        for n in [300, 301] {
            let st = s.step(&g, &rpc, Hdr { n, ..h }, &[p], 500, 0.0);
            assert_eq!(st.cached, edges.len());
            assert_eq!(st.needl, vec![p]);
        }
    }

    #[test]
    fn pass1_segments_made_again_when_only_a_word_outside_the_pool_changes() {
        use crate::native::segments::{Segments, SwapSegment};
        let mut g = Graph::default();
        let addr = Address::repeat_byte(0x51);
        let p = g.add(Pool { fam: Fam::V3, addr, hub: addr, id: B256::ZERO, tokens: vec![WETH, Address::repeat_byte(0x52)], args: vec![], born: 0 });
        g.home.insert(addr, p);
        // a word of another contract (a hook's fee), no pool's own
        let (hook, key) = (Address::repeat_byte(0x53), B256::from(U256::from(9u8)));
        let fee = |f: u32| B256::from(U256::from(f));
        g.slots.insert((hook, key), (fee(3000), NONE));
        let mut s = Search::new(std::iter::empty());
        s.set_info(&g, p, Info { native: true, ok: true, ..Default::default() });
        let edges = s.link(&g, p);
        let rpc = Rpc::new("http://localhost:1");
        let h = Hdr { n: 300, ts: 3000, l1: 100, fee: 1 };
        // segments whose rate follows the hook's word
        let make = |m: &Mirror, _: &Graph, me: &Search, p: u32| -> Option<Vec<(u32, u32, u32, Segments)>> {
            let f = m.read(hook, key).to::<u64>() as f64;
            Some(me.of.get(&p)?.iter().map(|&e| {
                let (d, mut z) = (&me.edges[e as usize], Segments::default());
                z.segs = vec![SwapSegment { input_start: 0.0, input_end: 1e18, output_start: 0.0, p: 1.0 - f / 1e6, q: 1e-18 }];
                (e, d.a, d.b, z)
            }).collect())
        };
        let rate = |s: &Search| s.p1.hop.get(&edges[0]).map(|x| x.rmax);
        let (n, a1, _, _, _) = s.p1_remake(&g, &rpc, h, Search::ctx(h), &[p], None, false, &make);
        assert_eq!((n, a1), (1, vec![p]));
        assert_eq!(rate(&s), Some(1.0 - 3000.0 / 1e6));
        // the word is watched as a bound's: written, it changes the pool
        let d = s.deps();
        let (at, words) = d.get(&p).expect("the hook word is a dependency");
        assert!(words.contains(&(hook, key, fee(3000))));
        assert!(!g.watch(p, *at, words));
        let changed = g.apply(h.n + 1, &[(hook, key, fee(10_000))]);
        assert!(changed.contains(&p), "a write to the watched word changes the pool");
        // left out of the changed pools the segments stay; in them they are made again, and the pool is an anchor
        let h2 = Hdr { n: h.n + 1, ..h };
        let (n, a2, _, _, _) = s.p1_remake(&g, &rpc, h2, Search::ctx(h2), &[], None, false, &make);
        assert_eq!((n, a2, rate(&s)), (0, vec![], Some(1.0 - 3000.0 / 1e6)));
        let (_, a3, _, _, _) = s.p1_remake(&g, &rpc, h2, Search::ctx(h2), &changed, None, false, &make);
        assert_eq!((a3, rate(&s)), (vec![p], Some(1.0 - 10_000.0 / 1e6)));
        // segments that read the clock are made again at every step, the pool an anchor where they changed
        let tick = |m: &Mirror, g: &Graph, me: &Search, p: u32| { crate::quote::clock_read(); make(m, g, me, p) };
        let (_, a4, _, _, _) = s.p1_remake(&g, &rpc, h2, Search::ctx(h2), &changed, None, false, &tick);
        // (written again, its segments the same as the step before: every cycle through it is as it was, no anchor)
        assert_eq!(a4, Vec::<u32>::new());
        assert!(s.p1_clock.contains(&p));
        let (n, a5, _, _, _) = s.p1_remake(&g, &rpc, h2, Search::ctx(h2), &[], None, false, &tick);
        assert_eq!((n, a5), (1, vec![]), "made again though unchanged; same segments: no anchor");
    }

    #[test]
    fn build_queue_holds_each_pool_once() {
        let mut s = Search::new([1u32, 2].into_iter());
        // changed pools go first, each once, though they change in every block
        (s.first(&[3, 3, 1]), s.first(&[3]));
        (s.fresh(2), s.fresh(4), s.fresh(4));
        assert_eq!((s.hot.len(), s.queue.len(), s.backlog()), (2, 3, 5));
    }

    #[test]
    fn bound_cache_invalidates_on_every_dependency() {
        let mut g = Graph::default();
        let pool_a = Address::repeat_byte(0x11);
        let ext_a = Address::repeat_byte(0x22);
        let p = g.add(Pool { fam: Fam::V3, addr: pool_a, hub: pool_a, id: B256::ZERO, tokens: vec![WETH, Address::repeat_byte(0x33)], args: vec![], born: 0 });
        g.home.insert(pool_a, p);
        let k_pool = B256::ZERO;
        let k_ext = B256::from(U256::from(7u8));
        let k_other = B256::from(U256::from(99u8));
        g.slots.insert((pool_a, k_pool), (B256::from(U256::from(10u8)), p));
        g.slots.insert((ext_a, k_ext), (B256::from(U256::from(20u8)), NONE));
        let mut s = Search::new(std::iter::empty());
        let es = s.link(&g, p);
        let e = es[0];
        s.edges[e as usize].live = true;
        s.edges[e as usize].unk = false;
        let ctx = Hdr { n: 100, ts: 1000, l1: 50, fee: 100 };
        let rd: Vec<_> = (10..22u8).map(|i| {
            let k = B256::from(U256::from(i));
            g.slots.entry((ext_a, k)).or_insert((B256::from(U256::from(i + 1)), NONE));
            (ext_a, k, B256::from(U256::from(i + 1)))
        }).chain([(pool_a, k_pool, B256::from(U256::from(10u8))), (ext_a, k_ext, B256::from(U256::from(20u8)))]).collect();
        let original_code = crate::quote::raw(vec![0]);
        let code_hash = original_code.0;
        s.code.insert(pool_a, original_code);
        s.cache_bound(&g, e, p, false, rd, vec![(pool_a, Some(code_hash))], Some(0), 0, ctx);
        // Unchanged state + different second when clk == 0 -> still valid (skip!)
        assert!(s.bound_unchanged(&g, Hdr { ts: 1001, ..ctx }, e));
        // Measure check cost over 100k checks
        let t0 = Instant::now();
        let mut hits = 0usize;
        for _ in 0..100_000 {
            hits += usize::from(std::hint::black_box(s.bound_unchanged(&g, ctx, e)));
        }
        assert_eq!(hits, 100_000);
        println!("bound_unchanged (14 read words): {:.1} ns/check", t0.elapsed().as_nanos() as f64 / 100_000.0);
        // Unrelated contract write -> still valid
        g.apply(101, &[(Address::repeat_byte(0x99), k_other, B256::from(U256::from(1u8)))]);
        s.code.insert(ext_a, crate::quote::raw(vec![1]));
        assert!(s.bound_unchanged(&g, ctx, e));
        s.code.insert(pool_a, crate::quote::raw(vec![1]));
        assert!(!s.bound_unchanged(&g, ctx, e));
        // Any unlogged slot write on pool_a (e.g. empty bitmap word turning nonzero) -> invalidated via contract_gen
        g.apply(102, &[(pool_a, k_other, B256::from(U256::from(1u8)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        // Re-cache with clock bit 1 -> invalidates on ts change
        s.cache_bound(&g, e, p, false, vec![(ext_a, k_ext, B256::from(U256::from(20u8)))], vec![], Some(0), 1, ctx);
        assert!(s.bound_unchanged(&g, ctx, e));
        assert!(!s.bound_unchanged(&g, Hdr { ts: ctx.ts + 1, ..ctx }, e));
        // Mutating read word on ext_a -> invalidated
        g.apply(103, &[(ext_a, k_ext, B256::from(U256::from(21u8)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        // Mutating lmax or strict -> invalidated
        g.apply(104, &[(ext_a, k_ext, B256::from(U256::from(20u8)))]);
        assert!(s.bound_unchanged(&g, ctx, e));
        s.strict = !s.strict;
        assert!(!s.bound_unchanged(&g, ctx, e));
    }

    #[test]
    fn v4_bound_cache_fine_grained_soundness() {
        let mut g = Graph::default();
        let pm = Address::repeat_byte(0x83);
        let id_a = B256::repeat_byte(0xaa);
        let id_b = B256::repeat_byte(0xbb);
        let p_a = g.add(Pool { fam: Fam::V4, addr: pm, hub: pm, id: id_a, tokens: vec![WETH, Address::repeat_byte(0x31)], args: vec![], born: 0 });
        let _p_b = g.add(Pool { fam: Fam::V4, addr: pm, hub: pm, id: id_b, tokens: vec![WETH, Address::repeat_byte(0x32)], args: vec![], born: 0 });
        g.home.insert(pm, NONE);
        let base_a = B256::from(U256::from(100u8));
        g.full.insert((pm, base_a), (-10, 10));
        let slot0_a = B256::from(U256::from(500u16));
        let bm_nonzero_a = word_key(base_a, 1);
        let bm_zero_a = word_key(base_a, 2);
        let other_pool_slot = B256::from(U256::from(9999u16));
        g.slots.insert((pm, slot0_a), (B256::from(U256::from(42u8)), p_a));
        g.slots.insert((pm, bm_nonzero_a), (B256::from(U256::from(7u8)), p_a));
        // bm_zero_a is absent from g.slots (implicit zero inside g.full)
        let mut s = Search::new(std::iter::empty());
        let e = s.link(&g, p_a)[0];
        s.edges[e as usize].live = true;
        s.edges[e as usize].unk = false;
        let ctx = Hdr { n: 100, ts: 1000, l1: 50, fee: 100 };
        let rpc = Rpc::new("http://localhost:1");
        let m = Mirror::new(&g, &rpc, ctx, &s.code);
        let (_, rd, full_rd, full_spans, used_lists) = crate::quote::logged_full(&m, || {
            let _ = m.read(pm, slot0_a);
            assert_eq!(m.word(pm, U256::from(100u8), 1), U256::from(7u8));
            assert_eq!(m.word(pm, U256::from(100u8), 2), U256::ZERO);
        });
        assert!(!used_lists);
        assert_eq!(full_rd.len(), 2);
        s.cache_bound_full(&g, e, p_a, false, true, rd, full_rd, full_spans, used_lists, vec![], Some(0), 0, ctx, None);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 1. Unrelated V4 pool write on the SAME PoolManager -> STILL VALID!
        g.apply(101, &[(pm, other_pool_slot, B256::from(U256::from(123u8)))]);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 2. Implicit-zero bitmap word of pool A turns non-zero -> MUST INVALIDATE!
        g.apply(102, &[(pm, bm_zero_a, B256::from(U256::from(1u8)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        // Revert bm_zero_a back to 0 -> valid again
        g.apply(103, &[(pm, bm_zero_a, B256::ZERO)]);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 3. Non-zero bitmap word of pool A mutates -> MUST INVALIDATE!
        g.apply(104, &[(pm, bm_nonzero_a, B256::from(U256::from(8u8)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        g.apply(105, &[(pm, bm_nonzero_a, B256::from(U256::from(7u8)))]);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 4. g.full span changes -> MUST INVALIDATE!
        g.full.insert((pm, base_a), (-10, 11));
        assert!(!s.bound_unchanged(&g, ctx, e));
        g.full.insert((pm, base_a), (-10, 10));
        assert!(s.bound_unchanged(&g, ctx, e));
        // 5. v4cap installed -> MUST INVALIDATE!
        s.v4cap.insert(p_a, [1e18, 1e18]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        s.v4cap.remove(&p_a);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 6. g.reset() -> MUST INVALIDATE!
        g.reset(200);
        assert!(!s.bound_unchanged(&g, ctx, e));
    }

    #[test]
    fn balv3_bound_cache_fine_grained_soundness() {
        let mut g = Graph::default();
        let vault = Address::repeat_byte(0xBA);
        let pool_a = Address::repeat_byte(0xA1);
        let tok0 = Address::repeat_byte(0x10);
        let tok1 = Address::repeat_byte(0x20);
        let p_a = g.add(Pool { fam: Fam::BalV3, addr: pool_a, hub: vault, id: B256::ZERO, tokens: vec![tok0, tok1], args: vec![], born: 0 });
        let bal_slot_a = B256::from(U256::from(11u8));
        let other_pool_vault_slot = B256::from(U256::from(99u8));
        let pool_own_slot = B256::from(U256::from(6u8));
        g.slots.insert((vault, bal_slot_a), (B256::from(U256::from(500u64)), p_a));
        g.slots.insert((pool_a, pool_own_slot), (B256::from(U256::from(1000u64)), p_a));
        let mut s = Search::new(std::iter::empty());
        let e = s.link(&g, p_a)[0];
        s.edges[e as usize].live = true;
        s.edges[e as usize].unk = false;
        let ctx = Hdr { n: 100, ts: 1_700_000_000, l1: 10, fee: 100_000_000 };
        let rd = vec![(vault, bal_slot_a, B256::from(U256::from(500u64))), (pool_a, pool_own_slot, B256::from(U256::from(1000u64)))];
        s.cache_bound_full(&g, e, p_a, false, false, rd, vec![], vec![], false, vec![], Some(0), 0, ctx, None);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 1. Unrelated BalV3 pool write on the SAME Vault -> STILL VALID even when Vault cgen bumps!
        g.slots.insert((vault, other_pool_vault_slot), (B256::ZERO, NONE));
        g.apply(101, &[(vault, other_pool_vault_slot, B256::from(U256::from(777u64)))]);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 2. Pool A's own Vault slot mutates -> MUST INVALIDATE!
        g.apply(102, &[(vault, bal_slot_a, B256::from(U256::from(501u64)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        g.apply(103, &[(vault, bal_slot_a, B256::from(U256::from(500u64)))]);
        assert!(s.bound_unchanged(&g, ctx, e));
        // 3. Pool A's own contract slot mutates -> MUST INVALIDATE via addr_gen!
        g.apply(104, &[(pool_a, pool_own_slot, B256::from(U256::from(1001u64)))]);
        assert!(!s.bound_unchanged(&g, ctx, e));
        // 4. g.reset() -> MUST INVALIDATE!
        g.reset(200);
        assert!(!s.bound_unchanged(&g, ctx, e));
    }

    #[test]
    fn cached_refresh_repeats_needcap() {
        let mut g = Graph::default();
        let pm = Address::repeat_byte(0x84);
        let p = g.add(Pool { fam: Fam::V4, addr: pm, hub: pm, id: B256::repeat_byte(0x11), tokens: vec![WETH, Address::repeat_byte(0x49)], args: vec![], born: 0 });
        g.home.insert(pm, NONE);
        g.at[p as usize] = 100;
        let mut s = Search::new(std::iter::empty());
        let edges = s.link(&g, p);
        let h = Hdr { n: 300, ts: 3000, l1: 100, fee: 1 };
        let ctx = Search::ctx(h);
        let rpc = Rpc::new("http://localhost:1");
        s.eval = 1;
        for e in edges.iter().copied() {
            s.edges[e as usize].live = true;
            s.edges[e as usize].unk = false;
            s.cache_bound_full(&g, e, p, false, true, vec![], vec![], vec![], false, vec![], Some(0), 0, ctx, None);
        }
        let st = s.step(&g, &rpc, h, &[p], 500, 0.0);
        assert_eq!(st.cached, edges.len());
        assert_eq!(st.needcap.len(), edges.len());
        assert!(st.needcap.iter().all(|&x| x == p));
    }

    #[test]
    fn piece_gain_bar_early_exit_is_sound_and_fast() {
        let mut s = Search::new(std::iter::empty());
        let mut rng = Rng(42);
        let mut cycles: Vec<(Vec<u32>, f64)> = Vec::new();
        for c in 0..40u32 {
            let mut path = Vec::new();
            for h in 0..3u32 {
                let e = c * 3 + h;
                let n_pcs = 6usize;
                let mut pcs = Vec::with_capacity(n_pcs);
                let base_r = if h == 2 { 0.995 } else { 1.001 };
                for k in 0..n_pcs {
                    let r = base_r * (1.0 - 0.004 * k as f64) * (1.0 + (rng.n(100) as f64 - 50.0) * 1e-5);
                    let q = 1e-18 * (1.0 + k as f64);
                    let cap = 1e16 * (1.0 + k as f64);
                    pcs.push([r, q, cap]);
                }
                let pr = (0.0, pcs);
                let ks = pr.1.iter().fold(pr.0, |a, x| up(a + x[2]));
                s.edges.push(Edge { p: e, r: pr.1[0][0], k: ks, q: pr.1[0][1], live: true, ..Default::default() });
                s.fx.push(Fact::default());
                s.kinks.insert(e, (kinks(&pr.1), ks));
                s.prof.insert(e, pr);
                path.push(e);
            }
            let exact_pg = s.piece_gain_within(&path, 0.0);
            let bar = exact_pg.max(1e12) * 2.0; // unprofitable candidate under bar
            let early = s.piece_gain_bar(&path, bar * 1e-3, bar);
            assert!(early >= exact_pg * (1.0 - 1e-12) && early <= bar, "exact {exact_pg:e} early {early:e} bar {bar:e}");
            cycles.push((path, bar));
        }
        // Microbenchmark: full 60-iter (with recomputed kinks) vs precomputed kinks + bar early exit
        let reps = 500usize;
        let t_old = Instant::now();
        let mut sum_old = 0.0;
        for _ in 0..reps {
            for (path, bar) in &cycles {
                // Simulate old per-call kinks(&p.1) allocation + 60-iter without bar early exit
                let _alloc: Vec<_> = path.iter().map(|e| kinks(&s.prof[e].1)).collect();
                sum_old += std::hint::black_box(s.piece_gain_within(path, bar * 1e-3));
            }
        }
        let us_old = t_old.elapsed().as_nanos() as f64 / (reps * cycles.len()) as f64;
        let t_new = Instant::now();
        let mut sum_new = 0.0;
        for _ in 0..reps {
            for (path, bar) in &cycles {
                sum_new += std::hint::black_box(s.piece_gain_bar(path, bar * 1e-3, *bar));
            }
        }
        let us_new = t_new.elapsed().as_nanos() as f64 / (reps * cycles.len()) as f64;
        std::hint::black_box((sum_old, sum_new));
        println!("piece_gain (3-hop, 6 pieces/hop): old {us_old:.0} ns/cand -> new (precomputed kinks + bar early exit) {us_new:.0} ns/cand ({:.2}x faster)", us_old / us_new);
        assert!(us_new < us_old);
    }

    #[test]
    fn m_ctx_pretest_sound_and_cuts_rollover_widened_cycles() {
        let mut rng = Rng(1337);
        let (mut cut_spot, mut cut_curve, mut cut_pieces, mut kept_prof) = (0usize, 0usize, 0usize, 0usize);
        for case in 0..120usize {
            let mut ris = [0.0f64; 3];
            let mut ros = [0.0f64; 3];
            let mut bds_m = [ID; 3];
            let mut spots = [None; 3];
            for h in 0..3 {
                let ri = 10f64.powf(17.0 + (rng.n(1_000_000) as f64 / 1e6) * 3.0);
                let ro = 10f64.powf(17.0 + (rng.n(1_000_000) as f64 / 1e6) * 3.0);
                ris[h] = ri;
                ros[h] = ro;
                let r_exact = 0.997 * ro / ri;
                let q_exact = 1.0 / ro;
                if case % 3 == 2 && h == 0 {
                    ros[h] *= 1.03;
                    let r_b = 0.997 * ros[h] / ris[h];
                    bds_m[h] = Bd { c: 0.0, r: up(r_b * SAFE), k: up(ros[h]), q: dn(1.0 / up(ros[h])) };
                    spots[h] = Some(up(r_b * SAFE));
                } else if case % 3 == 0 {
                    bds_m[h] = Bd { c: 0.0, r: up(r_exact * 1.015), k: up(ro), q: dn(q_exact) };
                    spots[h] = Some(up(r_exact * SAFE));
                } else {
                    bds_m[h] = Bd { c: 0.0, r: up(r_exact * SAFE), k: up(ro), q: dn(q_exact) };
                }
            }
            let exact_gain = {
                let mut best = 0.0f64;
                for t in 0..400 {
                    let x = 10f64.powf(12.0 + t as f64 * 0.02);
                    let y = (0..3).fold(x, |z, h| (0.997 * z * ros[h]) / (ris[h] + 0.997 * z));
                    best = best.max(y - x);
                }
                best
            };
            let hops: [(Bd, Option<(&Prof, &[Kink])>, Option<f64>); 3] = [
                (bds_m[0], None, spots[0]),
                (bds_m[1], None, spots[1]),
                (bds_m[2], None, spots[2]),
            ];
            let bar = if exact_gain > 1e13 { exact_gain * 0.5 } else { 1e14 };
            match pretest_hops(&hops, bar) {
                Some((pg, reason)) => {
                    assert!(exact_gain <= pg * (1.0 + 1e-9) + 1.0, "case {case}: exact {exact_gain:e} > pretest {pg:e} (reason {reason})");
                    assert!(exact_gain <= bar * (1.0 + 1e-9) + 1.0, "case {case}: cut profitable cycle exact {exact_gain:e} > bar {bar:e}");
                    match reason {
                        2 => cut_spot += 1,
                        3 => cut_curve += 1,
                        4 => cut_pieces += 1,
                        _ => {}
                    }
                }
                None => {
                    if exact_gain > bar {
                        kept_prof += 1;
                    }
                }
            }
        }
        println!("m_ctx pretest: cut_spot {cut_spot} cut_curve {cut_curve} cut_pieces {cut_pieces} kept_profitable {kept_prof}");
        assert!(cut_spot > 0 && (cut_curve + cut_pieces) > 0 && kept_prof > 0);
    }

    /// m2.conf early=3: a batch's join from every edge of its pools, anchors or not (`level_on`), finds exactly the full
    /// join's cycles through those pools, on random graphs whose checkpoint cut keeps a cycle from some turns only.
    #[test]
    fn a_join_from_some_pools_finds_the_full_joins_cycles_through_them() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        };
        let (mut some_turns, mut through) = (0, 0);
        for round in 0..300 {
            let mut s = Search::new(std::iter::empty());
            (s.eval, s.need_exotic) = (2, false);
            let t: Vec<u32> = (0..6).map(|v| s.id(Address::with_last_byte(10 + v))).collect();
            s.price = vec![1.0; s.tok.len()];
            s.elig = (0..s.tok.len()).map(|_| rnd() < 0.5).collect();
            for p in 0..16u32 {
                let (x, y) = ((rnd() * 6.0) as usize, (rnd() * 6.0) as usize);
                if x == y {
                    continue;
                }
                for (a, b) in [(t[x], t[y]), (t[y], t[x])] {
                    let e = s.edges.len() as u32;
                    s.edges.push(Edge { p, a, b, r: 0.97 + 0.06 * rnd(), k: 10.0 * rnd(), live: true, pv: true, ..Default::default() });
                    s.gx.push(4.0 * rnd() - 1.0);
                    s.exo.push(false);
                    s.adj[a as usize].push(e);
                    s.radj[b as usize].push(e);
                    s.pair.entry((a, b)).or_default().push(e);
                }
            }
            let n = s.edges.len() as u32;
            let anchors: Vec<u32> = (0..n).filter(|_| rnd() < 0.4).collect();
            let mut on = vec![false; n as usize];
            anchors.iter().for_each(|&e| on[e as usize] = true);
            let fl = |_: usize| 0.5;
            let (mut full, _, open, _) = s.level(&anchors, 3, &fl, u64::MAX / 2, None);
            assert!(open.is_empty());
            let ps: Vec<u32> = (0..16).filter(|_| rnd() < 0.3).collect();
            let mine: Vec<u32> = (0..n).filter(|&e| ps.contains(&s.edges[e as usize].p)).collect();
            let (mut part, _, open, _) = s.level_on(&mine, 3, &fl, u64::MAX / 2, None, Some(&on));
            assert!(open.is_empty());
            full.retain(|c| c.iter().any(|&e| ps.contains(&s.edges[e as usize].p)));
            (full.sort(), part.sort());
            assert_eq!(part, full, "round {round}");
            through += full.len();
            some_turns += full.iter().filter(|c| (0..3).filter(|&i| s.close(&[c[i], c[(i + 1) % 3], c[(i + 2) % 3]], &fl)).count() < 3).count();
        }
        // (the case the anchors' turns matter in: a cycle the checkpoint cut keeps from some edges and not others)
        assert!(through > 100 && some_turns > 10, "{through} {some_turns}");
    }

    /// m2.conf early=3: batches of 8, 16, 32 .. pools, the most mispriced first, every pool once.
    #[test]
    fn prof_off_records_nothing_and_recording_changes_no_result() {
        // (m2.conf prof: a join and the parallel starts as a step makes them, not recorded, then recorded: the same
        // cycles, steps and candidates; only a recorded step leaves rows)
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        };
        let mut s = Search::new(std::iter::empty());
        (s.eval, s.need_exotic) = (4, false);
        let t: Vec<u32> = (0..8).map(|v| s.id(Address::with_last_byte(10 + v))).collect();
        (s.price, s.wide) = (vec![1.0; s.tok.len()], vec![f64::INFINITY; s.tok.len()]);
        s.elig = vec![true; s.tok.len()];
        for p in 0..60u32 {
            let (x, y) = ((rnd() * 8.0) as usize, (rnd() * 8.0) as usize);
            if x == y {
                continue;
            }
            for (a, b) in [(t[x], t[y]), (t[y], t[x])] {
                let e = s.edges.len() as u32;
                s.edges.push(Edge { p, a, b, r: 0.97 + 0.06 * rnd(), k: 10.0 * rnd(), live: true, pv: true, ..Default::default() });
                s.gx.push(4.0 * rnd() - 1.0);
                s.exo.push(false);
                s.adj[a as usize].push(e);
                s.radj[b as usize].push(e);
                s.pair.entry((a, b)).or_default().push(e);
            }
        }
        let anchors: Vec<u32> = (0..s.edges.len() as u32).collect();
        let (fl, need) = (|_: usize| 0.5, |_: &[u32]| 0.0);
        // (the join's order follows its workers' timing: compared as sets)
        let run = |s: &Search| {
            let (mut cs, steps, open, _) = s.level(&anchors, 3, &fl, u64::MAX / 2, None);
            let c: Vec<Vec<(u64, u32, Vec<u32>)>> = jobs(cs.chunks(cs.len().div_ceil(4).max(1)), false, |part| part.iter().flat_map(|c| s.starts(c, &need).map(|x| (x.0.to_bits(), x.1, x.2))).collect());
            let mut c: Vec<(u64, u32, Vec<u32>)> = c.into_iter().flatten().collect();
            (cs.sort_unstable(), c.sort_unstable());
            (cs, steps, open.len(), c)
        };
        let off = run(&s);
        assert!(!off.0.is_empty() && !off.3.is_empty());
        assert!(crate::prof::wave().is_none() && !crate::prof::recording());
        crate::prof::begin(7);
        crate::prof::at("join", 3);
        let on = run(&s);
        crate::prof::end("test=1");
        assert_eq!(off, on);
        let rows = crate::prof::drain();
        assert!(rows.lines().any(|l| l.starts_with("S\t") && l.contains("\t7\ttest=1\t") && l.contains("marks=join:3:")));
        // (the join's wave of four workers, then the starts' wave, each item with its worker, times and units)
        let w: Vec<Vec<&str>> = rows.lines().filter(|l| l.starts_with("W\t") && l.split('\t').nth(2) == Some("7")).map(|l| l.split('\t').collect()).collect();
        assert!(w.len() >= 2 && w[0][4] == "join" && w[0][8].split(';').count() == 4);
        assert!(w.iter().all(|l| l[8].split(';').all(|i| i.split(':').count() == 15)));
        assert!(!crate::prof::recording() && crate::prof::wave().is_none());
    }

    #[test]
    fn shares_taken_in_turn_keep_the_items_order() {
        let items: Vec<u32> = (0..1000).collect();
        let f = |c: &[u32]| c.iter().filter(|x| *x % 3 != 0).map(|x| x * 2).collect::<Vec<u32>>();
        let want = f(&items);
        for chunk in [1, 7, 64, 5000] {
            for workers in [1, 3, 4] {
                assert_eq!(shares(&items, chunk, workers, false, &f), want);
                assert_eq!(shares(&items, chunk, workers, true, &f), want);
            }
        }
        assert_eq!(shares(&[] as &[u32], 32, 4, true, &f), Vec::<u32>::new());
    }

    #[test]
    fn par_cache_finds_the_same_held_bounds_as_the_coordinator() {
        // (m2.conf par_cache: 160 V4 edges, a third of their cached bounds made for another context; two equal searches
        // stepped on the same block, the check on the coordinator and on the workers (2: both, compared): the same held
        // bounds, no mismatch)
        use std::sync::atomic::Ordering::Relaxed;
        let mut g = Graph::default();
        let pm = Address::repeat_byte(0x84);
        g.home.insert(pm, NONE);
        let ps: Vec<u32> = (0..80u8).map(|i| {
            let p = g.add(Pool { fam: Fam::V4, addr: pm, hub: pm, id: B256::repeat_byte(i + 1), tokens: vec![WETH, Address::repeat_byte(0x49)], args: vec![], born: 0 });
            g.at[p as usize] = 100;
            p
        }).collect();
        let h = Hdr { n: 300, ts: 3000, l1: 100, fee: 1 };
        let ctx = Search::ctx(h);
        let rpc = Rpc::new("http://localhost:1");
        let make = || {
            let mut s = Search::new(std::iter::empty());
            s.eval = 4;
            for &p in &ps {
                for e in s.link(&g, p) {
                    s.edges[e as usize].live = true;
                    s.edges[e as usize].unk = false;
                    let c = if e % 3 == 0 { Hdr { fee: 2, ..ctx } } else { ctx };
                    s.cache_bound_full(&g, e, p, false, false, vec![], vec![], vec![], false, vec![], Some(0), 2, c, None);
                }
            }
            s
        };
        let (mut a, mut b) = (make(), make());
        let before = PAR_CACHE_N.each_ref().map(|x| x.load(Relaxed));
        let serial = a.step(&g, &rpc, h, &ps, 500, 0.0).cached;
        PAR_CACHE.store(2, Relaxed);
        let par = b.step(&g, &rpc, h, &ps, 500, 0.0).cached;
        PAR_CACHE.store(0, Relaxed);
        assert!(serial > 0 && serial < 160, "{serial}");
        assert_eq!(par, serial);
        assert!(PAR_CACHE_N[0].load(Relaxed) > before[0]);
        assert_eq!(PAR_CACHE_N[1].load(Relaxed), before[1]);
    }

    #[test]
    fn batches_go_most_mispriced_first_and_double() {
        let mut s = Search::new(std::iter::empty());
        let (w, x) = (s.starts[0], s.id(Address::with_last_byte(9)));
        for p in 0..30u32 {
            s.edges.push(Edge { p, a: w, b: x, ..Default::default() });
            s.gx.push(p as f64);
        }
        let b = s.batches(&(0..30).collect::<Vec<u32>>());
        assert_eq!(b.iter().map(|v| v.len()).collect::<Vec<_>>(), vec![8, 16, 6]);
        assert_eq!(b[0], (22..30).rev().collect::<Vec<u32>>());
    }
}
