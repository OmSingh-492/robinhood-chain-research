#![allow(dead_code)] // (not wired into the search yet: the first pass will call it)
//! A native V3/V4 pool's exact-input swap as `SwapSegment`s (profitability.rs: on [input_start, input_end] the output is
//! output_start + p d / (1 + q d), d = input - input_start). One segment per liquid range the swap meets, in the order and
//! with the integer prices `walk` steps through (empty ranges are crossed for free). In real numbers a range entered at
//! sqrt price a (= P / 2^96) and left at b with liquidity L is a constant product on its virtual reserves X = L / a,
//! Y = L a, the fee g = 1 - fee / 1e6 on the input: zf p = g a^2, q = g a / L; else p = g / a^2, q = g / (L a); its width
//! is the real gross input that moves the price from a to b (net / g). p of the first segment is the rate at zero input.
//!
//! What is proven (tests/diff.rs checks each on random states and the ports' recorded pool states):
//! - Anchors: the integer swap of `ends[k].0` (each range's rounded-up boundary input plus its rounded-up fee, summed
//!   over the ranges of segments 0..=k) pays exactly `ends[k].1` (each range's floored output, summed): equal to the unit.
//! - Upper bound: the model M(x) >= the exact output E(x) (every rounding of the pool goes against the swapper and the
//!   exact swap enters each range with no more input left than the model), less `under(x)` (the output of the dust ranges
//!   left out so far, each under 2^-46 of the sums: `DUST`) and f64 rounding `tol(x)`.
//! - Error: M(x) - E(x) <= `bound(x)` = (j + 1) + s_j + p_j (j (2/g + 1) + 3/g) + dust, j the range the exact swap of x
//!   ends in: j floored outputs and the partial one; s_j the output of one unit of the Q96 price there (zf L / 2^96 + 1,
//!   else L 2^96 / P_j^2 + 2); p_j times the input the exact swap is behind the model (each crossed range costs at most
//!   2/g + 1 more than its real gross input: two ceilings of the boundary input, one of the fee) and the partial step's
//!   floor. In units, so at extreme prices (p_j or s_j huge: one input unit or one Q96 price unit worth 1e13+ output
//!   units) the bound is large at dust sizes; measured |M - E| / E <= 5e-8 wherever x and E >= 1e9 units.
//! - `cap`: where `complete`, the input that moves the price to the swap's limit (MIN_SQRT + 1 / MAX_SQRT - 1): no swap
//!   takes more (a larger exact input is a partial fill, None), a proven execution cap. Else the walk's step budget ran out
//!   first and `cap` is the last range's end: a cap the caller imposes (no larger trade is sent).
//! Not covered: a V3 swap whose rounded price lands exactly on a range end before its input reaches the boundary input
//! (`walk` answers None there, a unit or two below `ends[k].0`); the gas of tick crossings (`ends.len()` counts them).
use super::{Cl, MAX_TICK, MIN_TICK, amount0, amount1, boundary_input, max_sqrt, min_sqrt, muldiv_up, next_tick, skip, sqrt_at};
use crate::search::fl;
use alloy_primitives::U256;

const Q96: f64 = 79228162514264337593543950336.0;
/// A range must move the input and the output by this share at least to be a segment of its own (so that `kept`'s scaling
/// cannot make it a non-increasing one); a smaller one is left out (`segments`).
const DUST: f64 = 1.0 / (1u64 << 46) as f64;

/// profitability.rs's segment, field for field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwapSegment {
    pub input_start: f64,
    pub input_end: f64,
    pub output_start: f64,
    pub p: f64,
    pub q: f64,
}

/// One liquid range of the walk: entry and exit sqrt prices (Q96), liquidity, the integer gross input that crosses it
/// (boundary input rounded up plus the fee on it rounded up) and its floored output.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    pub from: U256,
    pub to: U256,
    pub liq: U256,
    pub input: U256,
    pub output: U256,
}

#[derive(Clone, Debug, Default)]
pub struct Segments {
    pub segs: Vec<SwapSegment>,
    /// exact (input, output) of the integer swap through the end of each segment
    pub ends: Vec<(U256, U256)>,
    pub complete: bool,
    /// `complete` with no liquidity left past the last tick: the liquidity profile on the swap's side adds up (a pool's
    /// own bookkeeping keeps it so; a state where it does not is no pool's)
    pub closed: bool,
    pub cap: f64,
    pub rate0: f64,
    /// per range: its integer start input (f64), its p, its bound, and the output of the ranges left out up to it
    at: Vec<[f64; 4]>,
    /// 1 - the shares of input and output kept around the pool (`kept`; [1, 1]: none), and how many rounded parts each
    kept: [f64; 2],
    round: [f64; 2],
    /// a rebate on the output (`rebated`): its multiplier on the error and its own rounding in units
    post: [f64; 2],
}

/// `walk`'s ranges to the price limit or until `budget` bitmap steps (walk's 10,000), whether the limit was reached, and
/// the liquidity left there (0 on every consistent state: past its last tick each position is closed).
pub fn ranges(c: &Cl, zf: bool, budget: usize) -> Option<(Vec<Range>, bool, U256)> {
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut p, mut tick, mut l, mut left, mut v) = (c.sqrt, c.tick, c.liq, budget, Vec::new());
    while left > 0 && p != limit {
        // (the steps exactly as `walk` takes them, so the same ticks are crossed and the same budget spent)
        let (nt, init) = if l.is_zero() {
            let (nt, init, t, k) = skip(c, tick, zf, left);
            (tick, left) = (t, left - (k - 1));
            (nt, init)
        } else {
            let (nt, init) = next_tick(c, tick, zf);
            (nt.clamp(MIN_TICK, MAX_TICK), init)
        };
        left -= 1;
        let sn = sqrt_at(nt);
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        if !l.is_zero() && tgt != p {
            let full = boundary_input(p, tgt, l)?;
            let fee = muldiv_up(full, U256::from(c.fee), U256::from(1_000_000 - c.fee))?;
            let output = if zf { amount1(tgt, p, l, false)? } else { amount0(p, tgt, l, false)? };
            v.push(Range { from: p, to: tgt, liq: l, input: full.checked_add(fee)?, output });
        }
        p = tgt;
        if p == sn {
            if init {
                let d = if zf { -(c.net)(nt) } else { (c.net)(nt) };
                l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    Some((v, p == limit, l))
}

fn end(s: &SwapSegment) -> f64 {
    let d = s.input_end - s.input_start;
    s.output_start + s.p * d / (1.0 + s.q * d)
}

thread_local! {
    /// The most bitmap steps a walk takes on this thread, below the caller's budget (M2's first pass, search.rs
    /// `p1_remake`: a concave pool's walk cut short, `complete` then false, and walked whole when a cycle's optimum
    /// reaches its end)
    pub static BUDGET: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// The swap's segments in direction `zf`; None without liquidity that way, a fee of 100%, or a tick that does not hold the
/// price (sqrt_at(tick) <= sqrt <= sqrt_at(tick + 1): what every swap and initialization leaves).
pub fn segments(c: &Cl, zf: bool, budget: usize) -> Option<Segments> {
    let budget = budget.min(BUDGET.with(|b| b.get()));
    // (a tick that does not hold the price, as no pool's swap leaves it, is no state these segments are proven for)
    if c.tick <= MIN_TICK || c.tick >= MAX_TICK || !(sqrt_at(c.tick) <= c.sqrt && c.sqrt <= sqrt_at(c.tick + 1)) {
        return None;
    }
    let (rs, complete, rest) = ranges(c, zf, budget)?;
    let g = (1_000_000 - c.fee) as f64 / 1e6;
    if rs.is_empty() || !(g > 0.0) {
        return None;
    }
    let mut z = Segments { complete, closed: complete && rest.is_zero(), kept: [1.0, 1.0], round: [1.0, 1.0], post: [1.0, 0.0], ..Default::default() };
    let (mut xin, mut xout, mut dust) = (U256::ZERO, U256::ZERO, 0.0);
    for (j, r) in rs.iter().enumerate() {
        let (a, b, l) = (fl(r.from) / Q96, fl(r.to) / Q96, fl(r.liq));
        let d = fl(if zf { r.from - r.to } else { r.to - r.from }) / Q96;
        let (net, dy, p, q, s) = if zf { (l * d / (a * b), l * d, g * a * a, g * a / l, l / Q96 + 1.0) } else { (l * d, l * d / (a * b), g / (a * a), g / (l * a), l / (a * a * Q96) + 2.0) };
        z.at.push([fl(xin), p, (j + 1) as f64 + s + p * (j as f64 * (2.0 / g + 1.0) + 3.0 / g) + dust, dust]);
        (xin, xout) = (xin.checked_add(r.input)?, xout.checked_add(r.output)?);
        let (x0, y0) = z.segs.last().map_or((0.0, 0.0), |t| (t.input_end, end(t)));
        let seg = SwapSegment { input_start: x0, input_end: x0 + net / g, output_start: y0, p, q };
        if seg.input_end > x0 * (1.0 + DUST) && end(&seg) > y0 * (1.0 + DUST) && seg.p.is_finite() && seg.q.is_finite() {
            z.segs.push(seg);
            z.ends.push((xin, xout));
        } else {
            // (a range that moves the input or the output by under DUST of the sums so far is left out: the model then
            // meets the later ranges its width early, which changes their output by under the slope at its end times its
            // width, at most its own output dy (concave); `bound` and `under` add every such dy from here on)
            dust += dy;
            z.at[j][3] = dust;
            if let Some(e) = z.ends.last_mut() {
                *e = (xin, xout);
            }
        }
    }
    let first = z.segs.first()?;
    (z.rate0, z.cap) = (first.p, z.segs.last()?.input_end);
    Some(z)
}

/// `segments` of ranges another walk found (a fork's tick table in its own layout, a linked tick list): `Range`s as
/// `ranges` makes them, with V3's rounding (each one's boundary input and its fee in pips rounded up, its output floored),
/// in swap order, each one's prices monotone in the swap's direction; `complete` and `closed` as `segments` sets them. The
/// same segments and bound as `segments` (equal to it on `ranges`' own: the forks' tests/segments.rs check it). None for a
/// fee of 100% or more, prices out of order, or no liquid range.
pub fn from_ranges(rs: &[Range], zf: bool, fee: u32, complete: bool, closed: bool) -> Option<Segments> {
    let g = (1_000_000 - fee.min(1_000_000)) as f64 / 1e6;
    if !(g > 0.0) {
        return None;
    }
    let ps = rs.iter().enumerate().map(|(j, r)| {
        let (a, b, l) = (fl(r.from) / Q96, fl(r.to) / Q96, fl(r.liq));
        let d = fl(if zf { r.from.checked_sub(r.to)? } else { r.to.checked_sub(r.from)? }) / Q96;
        let (net, dy, p, q, s) = if zf { (l * d / (a * b), l * d, g * a * a, g * a / l, l / Q96 + 1.0) } else { (l * d, l * d / (a * b), g / (a * a), g / (l * a), l / (a * a * Q96) + 2.0) };
        Some(Piece { input: r.input, output: r.output, width: net / g, p, q, dy, bound: (j + 1) as f64 + s + p * (j as f64 * (2.0 / g + 1.0) + 3.0 / g) })
    });
    assemble(&ps.collect::<Option<Vec<_>>>()?, complete, closed)
}

/// One piece of a swap as its own walk prices it (`assemble`; `from_ranges` makes them of V3 ranges, a fork's crate of its
/// bins or its own price format): the integer gross input that crosses it and the integer output it pays, the real gross
/// input it takes (`width`), its rate p and curvature q where the swap enters it, the most it pays in real numbers (`dy`),
/// and `bound`: the walk's proven M - E for a swap whose exact input ends in it, before the dust left out.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Piece {
    pub input: U256,
    pub output: U256,
    pub width: f64,
    pub p: f64,
    pub q: f64,
    pub dy: f64,
    pub bound: f64,
}

/// Segments of a walk's pieces in swap order, as `segments` makes them of its ranges: a segment each, contiguous from
/// (0, 0); one that moves the input or the output by under `DUST` of the sums so far left out (its `dy` added to `bound`
/// and `under` from there on: the model meets the later pieces its width early, which changes their output by under the
/// rate there times its width, at most its own `dy`, where the rates only fall); the anchors the pieces' integer sums.
/// What else is proven is the walk's: each piece's `bound`, M >= E but for the dust, `cap`, `complete`, `closed`. None
/// without a piece that is a segment.
pub fn assemble(ps: &[Piece], complete: bool, closed: bool) -> Option<Segments> {
    let mut z = Segments { complete, closed: complete && closed, kept: [1.0, 1.0], round: [1.0, 1.0], ..Default::default() };
    let (mut xin, mut xout, mut dust) = (U256::ZERO, U256::ZERO, 0.0);
    for (j, r) in ps.iter().enumerate() {
        z.at.push([fl(xin), r.p, r.bound + dust, dust]);
        (xin, xout) = (xin.checked_add(r.input)?, xout.checked_add(r.output)?);
        let (x0, y0) = z.segs.last().map_or((0.0, 0.0), |t| (t.input_end, end(t)));
        let seg = SwapSegment { input_start: x0, input_end: x0 + r.width, output_start: y0, p: r.p, q: r.q };
        if seg.input_end > x0 * (1.0 + DUST) && end(&seg) > y0 * (1.0 + DUST) && seg.p.is_finite() && seg.q.is_finite() {
            z.segs.push(seg);
            z.ends.push((xin, xout));
        } else {
            dust += r.dy;
            z.at[j][3] = dust;
            if let Some(e) = z.ends.last_mut() {
                *e = (xin, xout);
            }
        }
    }
    let first = z.segs.first()?;
    (z.rate0, z.cap) = (first.p, z.segs.last()?.input_end);
    Some(z)
}

impl Segments {
    /// The model's output at input x (None beyond `cap`).
    pub fn value(&self, x: f64) -> Option<f64> {
        let s = self.segs.get(self.segs.partition_point(|s| s.input_end < x))?;
        let d = (x - s.input_start).max(0.0);
        Some(s.output_start + s.p * d / (1.0 + s.q * d))
    }

    /// The range the exact swap of x ends in (by integer starts) and its neighbours.
    fn near(&self, x: f64) -> std::ops::RangeInclusive<usize> {
        let j = self.at.partition_point(|a| a[0] <= x).saturating_sub(1);
        j.saturating_sub(1)..=(j + 1).min(self.at.len() - 1)
    }

    /// Proven M(x) - E(x) <= bound(x) in output units (module doc), before f64 rounding.
    pub fn bound(&self, x: f64) -> f64 {
        self.slack(x).0
    }

    /// The f64 rounding of M(x) and of its comparison with E(x): 8 (k + 6) eps (M + p x), k the ranges up to x.
    pub fn tol(&self, x: f64) -> f64 {
        let r = self.near(x * self.kept[0]);
        let p = r.clone().map(|k| self.at[k][1]).fold(0.0, f64::max);
        8.0 * (*r.end() + 6) as f64 * f64::EPSILON * (self.value(x.min(self.cap)).unwrap_or(0.0) + p * x)
    }

    /// How far the exact output may exceed the model: the ranges left out (`DUST`) and, with `kept`, the shares' rounding.
    pub fn under(&self, x: f64) -> f64 {
        self.slack(x).1
    }

    /// The same swap behind shares kept by a hook or a token (Zia, Statics, Nftx, DynFee, LaunchFee, Sentry, Pons, the v4h
    /// share hooks, v4h_take's learned forms, `Port::Ruled`): a of the input before the pool (floored or ceiled), b of
    /// its output after it. Real numbers: M'(x) = (1 - b) M((1 - a) x), segment by segment p' = (1-a)(1-b) p, q' = (1-a) q,
    /// inputs / (1 - a), outputs * (1 - b). Each rounded share moves the input by under a unit (output p_j) and the output
    /// by under one: -((1-b) p_j + 1) <= M' - E <= (1 - b) (bound + p_j) + 1. The last end moves a unit in, so the
    /// rounded share never takes the pool past its cap.
    pub fn kept(self, a: f64, b: f64) -> Option<Segments> {
        self.kept_n(a, b, 1, 1)
    }

    /// `kept` where the input's share is taken as `na` separately rounded parts and the output's as `nb` (a hook fee and a
    /// creator tax, each floored): each part moves its amount by under a unit, so the slack is na input units (times p_j)
    /// and nb output units.
    pub fn kept_n(mut self, a: f64, b: f64, na: usize, nb: usize) -> Option<Segments> {
        let (ka, kb) = (1.0 - a, 1.0 - b);
        if !(a >= 0.0 && a < 1.0 && b >= 0.0 && b < 1.0) || self.kept != [1.0, 1.0] {
            return None;
        }
        self.round = [na as f64, nb as f64];
        let last = self.segs.last_mut()?;
        if last.input_end - 1.0 > last.input_start {
            last.input_end -= 1.0;
        }
        for s in &mut self.segs {
            (s.input_start, s.input_end, s.output_start, s.p, s.q) = (s.input_start / ka, s.input_end / ka, s.output_start * kb, s.p * ka * kb, s.q * ka);
        }
        let mut y = 0.0;
        for s in &mut self.segs {
            s.output_start = y;
            y = end(s);
        }
        (self.rate0, self.cap, self.kept) = (self.rate0 * ka * kb, self.segs.last()?.input_end, [ka, kb]);
        Some(self)
    }

    /// The same segments up to input x (a cap of another kind: a token's max transaction, a hook's price guard): the
    /// segment holding x ends there. None at or below 0.
    pub fn upto(mut self, x: f64) -> Option<Segments> {
        let k = self.segs.partition_point(|s| s.input_end < x).min(self.segs.len() - 1);
        self.segs.truncate(k + 1);
        let s = self.segs.last_mut()?;
        s.input_end = s.input_end.min(x);
        (s.input_end > s.input_start).then_some(())?;
        (self.cap, self.complete) = (s.input_end, false);
        self.ends.truncate(k + 1);
        Some(self)
    }

    /// The same segments up to output y (a cap on the pool's payment: what it holds of the output token): they end at the
    /// input whose model output is y (the exact output there is at most that, up to `under`). Unchanged where the model
    /// never pays y; None where it pays y at once.
    pub fn upto_out(self, y: f64) -> Option<Segments> {
        let Some(s) = self.segs.iter().find(|s| end(s) >= y).copied() else { return Some(self) };
        let dy = y - s.output_start;
        let d = s.p - s.q * dy;
        if !(dy > 0.0 && d > 0.0) {
            return self.upto(s.input_start);
        }
        self.upto(s.input_start + dy / d)
    }

    /// The same segments as far as the pool's own exact quote fills them (`fills(x)`: the port pays at input x, in the
    /// segments' own input units, after `kept`): what the model does not see (a pool's bookkeeping refusing a crossing,
    /// as Slipstream's checked staked liquidity; a hook's or token's cap on the trade, the price or a balance; a step budget)
    /// ends them at the largest input that fills, found by halving between the last segment end that fills and the first
    /// that does not, to 2^-40 of the input (the fills taken to be a prefix of the inputs: caps are). One call where the
    /// whole domain fills, about 40 + log2(segments) otherwise; None where nothing fills.
    pub fn trim(self, fills: impl Fn(U256) -> bool) -> Option<Segments> {
        let int = |x: f64| if x < 1.7e38 { U256::from(x as u128) } else { U256::from((x / 2f64.powi(64)) as u128) << 64usize };
        let end = |k: usize| int(self.segs[k].input_end);
        let n = self.segs.len();
        if fills(end(n - 1)) {
            return Some(self);
        }
        // (the first segment whose end fails: every end before it fills)
        let (mut a, mut b) = (0usize, n - 1);
        while a < b {
            let m = (a + b) / 2;
            if fills(end(m)) { a = m + 1 } else { b = m }
        }
        let (mut lo, mut hi) = (if a == 0 { U256::ZERO } else { end(a - 1) }, end(a));
        while hi - lo > U256::ONE && hi - lo > lo >> 40usize {
            let m = lo + (hi - lo) / U256::from(2u8);
            if fills(m) { lo = m } else { hi = m }
        }
        if lo.is_zero() {
            return None;
        }
        self.upto(crate::search::fdn(lo))
    }

    /// `trim` for a walk that drained every range on the way (`complete` and `closed`: the price limit reached with no
    /// liquidity left; no shares kept, so the anchors are the port's own inputs). Past the last anchor every input is a
    /// partial fill, which a port of the same math refuses; where the port fills that anchor, it fills every input below
    /// but 0 (`trim`'s own prefix): `trim`'s probes are then answered by the anchor, one quote in all. Where the model's last
    /// end overshoots the anchor by its f64 rounding (most such walks, a few hundred units at 1e18-1e20), `trim` halves
    /// on the port: 36-40 quotes, the first walking every empty bitmap word to the price limit (3k+ at spacing 1): most
    /// of a build's 30-50 ms on the slow PancakeSwap CL pools, 2026-11-25. The same answer as `trim` wherever the port
    /// fills up to the anchor and nothing past it (ports/pcsinf/tests/segments.rs `drained_trim_is_trim`).
    pub fn trim_drained(self, fills: impl Fn(U256) -> bool) -> Option<Segments> {
        match (self.complete && self.closed && self.kept == [1.0, 1.0] && self.post == [1.0, 0.0]).then(|| self.ends.last().map(|e| e.0)).flatten() {
            Some(d) if fills(d) => self.trim(|x| !x.is_zero() && x <= d),
            _ => self.trim(fills),
        }
    }

    /// Every exact anchor at or below the cap fills (`fills`, the port's own quote): the guard of a port whose refusals are
    /// not shown to be a prefix of the inputs (clpools' crossings: tests/segments.rs there). None where one does not. One
    /// call per anchor kept.
    pub fn checked(self, fills: impl Fn(U256) -> bool) -> Option<Segments> {
        let cap = if self.cap < 1.7e38 { U256::from(self.cap as u128) } else { U256::MAX };
        self.ends.iter().filter(|e| e.0 <= cap).all(|e| fills(e.0)).then_some(self)
    }

    /// The segments against the port's own quote (`quote`) at the cap and at a tenth, a hundredth, ... of it (to 1e-8 of
    /// it, never under a unit of input): each inside -under - tol <= M - E <= bound + tol. A refusal counts only where the
    /// model pays more than a couple of units (less is dust a fee's rounding takes). None where one is not: a form read
    /// otherwise than its port reads it never reaches the first pass. Nine port quotes at most.
    pub fn validated(self, quote: impl Fn(U256) -> Option<U256>) -> Option<Segments> {
        let int = |x: f64| if x < 1.7e38 { U256::from(x as u128) } else { U256::from((x / 2f64.powi(64)) as u128) << 64usize };
        for k in 0..9 {
            let x = int(self.cap * 10f64.powi(-k));
            if x.is_zero() {
                break;
            }
            let xf = fl(x);
            let m = self.value(xf.min(self.cap))?;
            let e = match quote(x) {
                Some(e) => fl(e),
                // (dust: an input the parts' roundings can eat whole, or an output that rounds to nothing)
                None if m <= (2.0 + self.round[0]) * (1.0 + self.rate0) + self.round[1] + self.post[1] => continue,
                None => return None,
            };
            let (b, u, t) = (self.bound(xf), self.under(xf), self.tol(xf));
            if !(m - e >= -u - t && m - e <= b + t) {
                return None;
            }
        }
        Some(self)
    }

    /// Segments made elsewhere in this module's layout (the Liquidity Book port's: ports/lb/src/segments.rs): per range
    /// its integer start input, rate, bound and dust (as `at`), no shares kept.
    pub fn assembled(segs: Vec<SwapSegment>, ends: Vec<(U256, U256)>, complete: bool, at: Vec<[f64; 4]>) -> Option<Segments> {
        let (first, last) = (segs.first()?, segs.last()?);
        let (rate0, cap) = (first.p, last.input_end);
        (!at.is_empty() && ends.len() == segs.len()).then_some(Segments { segs, ends, complete, closed: complete, cap, rate0, at, kept: [1.0, 1.0], round: [1.0, 1.0], post: [1.0, 0.0] })
    }

    fn slack(&self, x: f64) -> (f64, f64) {
        let [ka, kb] = self.kept;
        let r = self.near(x * ka);
        let (b, p, d) = r.map(|k| (self.at[k][2], self.at[k][1], self.at[k][3])).fold((0.0, 0.0, 0.0), |a, v| (f64::max(a.0, v.0), f64::max(a.1, v.1), f64::max(a.2, v.2)));
        let ([na, nb], [g, e]) = (self.round, self.post);
        let (b, u) = if self.kept == [1.0, 1.0] { (b, d) } else { (kb * (b + na * p) + nb, kb * (na * p + d) + nb) };
        (g * b + e, g * u + e)
    }

    /// The same swap with a rebate on its output: out + min(floor(out r), cap) (RebateHook: its rebateBps up to the
    /// pool's reserve). Real numbers: (1 + r) M below the output M = cap / r, M + cap above it, the segment holding that
    /// output split there (its tail restarts at the split with its own p and q); the error grows by 1 + r and the
    /// rebate's floor adds a unit.
    pub fn rebated(mut self, r: f64, cap: f64) -> Option<Segments> {
        if !(r >= 0.0 && r < 1.0 && cap >= 0.0) || self.post != [1.0, 0.0] {
            return None;
        }
        let y = if r > 0.0 { cap / r } else { f64::INFINITY };
        if let Some(k) = self.segs.iter().position(|s| end(s) > y && s.output_start < y) {
            let s = self.segs[k];
            let dy = y - s.output_start;
            let d = dy / (s.p - s.q * dy);
            if d > 0.0 && s.input_start + d < s.input_end {
                let den = 1.0 + s.q * d;
                let tail = SwapSegment { input_start: s.input_start + d, input_end: s.input_end, output_start: y, p: s.p / (den * den), q: s.q / den };
                self.segs[k].input_end = tail.input_start;
                self.segs.insert(k + 1, tail);
            }
        }
        let mut out = 0.0;
        for t in &mut self.segs {
            let below = t.output_start < y;
            t.output_start = out;
            if below {
                t.p *= 1.0 + r;
            }
            out = end(t);
        }
        (self.rate0, self.post) = (self.segs.first()?.p, [1.0 + r, 1.0]);
        Some(self)
    }
}

/// One affine segment out = rate x (floored) on [0, cap]: a 1:1 wrapper's (rate 1, exact) or any other constant-rate
/// swap's. 0 <= M - E < 1 (+ tol).
pub fn affine(rate: f64, cap: U256) -> Option<Segments> {
    let seg = SwapSegment { input_start: 0.0, input_end: fl(cap), output_start: 0.0, p: rate, q: 0.0 };
    (seg.input_end > 0.0 && rate > 0.0 && rate.is_finite()).then(|| Segments { segs: vec![seg], ends: vec![(cap, U256::from(fl(cap) * rate))], complete: true, closed: true, cap: seg.input_end, rate0: rate, at: vec![[0.0, rate, 1.0, 0.0]], kept: [1.0, 1.0], round: [1.0, 1.0], post: [1.0, 0.0] })
}

/// A constant-product pair at fee a / b on the input (Uniswap form floor(x a ro / (ri b + x a)), `ports::plain`, the
/// v2 port's (f, D) form with a = D - f, b = D): one segment p = a ro / (b ri), q = a / (b ri), and E = floor(M):
/// 0 <= M - E < 1 (+ tol). cap: the largest input that keeps the input reserve at most `max_reserve` (UniswapV2's
/// uint112 check: 2^112 - 1) and x a ro within 256 bits (the port's checked product): a proven cap.
pub fn constant_product(ri: U256, ro: U256, a: u64, b: u64, max_reserve: U256) -> Option<Segments> {
    if ri.is_zero() || ro.is_zero() || a == 0 || a > b || ri > max_reserve {
        return None;
    }
    let cap = (max_reserve - ri).min(U256::MAX / U256::from(a) / ro);
    let y = (cap * U256::from(a)).checked_mul(ro)?.checked_div(ri.checked_mul(U256::from(b))?.checked_add(cap * U256::from(a))?)?;
    let (g, r, s) = (a as f64 / b as f64, fl(ri), fl(ro));
    let seg = SwapSegment { input_start: 0.0, input_end: fl(cap), output_start: 0.0, p: g * s / r, q: g / r };
    (seg.input_end > 0.0 && end(&seg) > 0.0).then(|| Segments { segs: vec![seg], ends: vec![(cap, y)], complete: true, closed: true, cap: seg.input_end, rate0: seg.p, at: vec![[0.0, seg.p, 1.0, 0.0]], kept: [1.0, 1.0], round: [1.0, 1.0], post: [1.0, 0.0] })
}
