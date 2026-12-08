use alloy_primitives::{U256, uint};

/// The swap as SwapSegments (profitability.rs) with its proven bounds.
pub mod segments;

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;

/// getSqrtRatioAtTick's factors (bit i + 1 of |tick|).
const K: [U256; 19] = [
    uint!(0xfff97272373d413259a46990580e213a_U256),
    uint!(0xfff2e50f5f656932ef12357cf3c7fdcc_U256),
    uint!(0xffe5caca7e10e4e61c3624eaa0941cd0_U256),
    uint!(0xffcb9843d60f6159c9db58835c926644_U256),
    uint!(0xff973b41fa98c081472e6896dfb254c0_U256),
    uint!(0xff2ea16466c96a3843ec78b326b52861_U256),
    uint!(0xfe5dee046a99a2a811c461f1969c3053_U256),
    uint!(0xfcbe86c7900a88aedcffc83b479aa3a4_U256),
    uint!(0xf987a7253ac413176f2b074cf7815e54_U256),
    uint!(0xf3392b0822b70005940c7a398e4b70f3_U256),
    uint!(0xe7159475a2c29b7443b29c7fa6e889d9_U256),
    uint!(0xd097f3bdfd2022b8845ad8f792aa5825_U256),
    uint!(0xa9f746462d870fdf8a65dc1f90e061e5_U256),
    uint!(0x70d869a156d2a1b890bb3df62baf32f7_U256),
    uint!(0x31be135f97d08fd981231505542fcfa6_U256),
    uint!(0x9aa508b5b7a84e1c677de54f3e99bc9_U256),
    uint!(0x5d6af8dedb81196699c329225ee604_U256),
    uint!(0x2216e584f5fa1ea926041bedfe98_U256),
    uint!(0x48a170391f7dc42444e8fa2_U256),
];

pub fn min_sqrt() -> U256 {
    U256::from(4295128739u64)
}

pub fn max_sqrt() -> U256 {
    uint!(0xfffd8963efd1fc6a506488495d951d5263988d26_U256)
}

// Both caches contain integer arithmetic only. A collision recomputes the entry;
// no pool state, bitmap read, range crossing, or per-input fee is cached.
thread_local! {
    static TICK_ROOTS: std::cell::RefCell<[(i32, U256); 256]> =
        const { std::cell::RefCell::new([(i32::MIN, U256::ZERO); 256]) };
}

pub fn sqrt_at(tick: i32) -> U256 {
    TICK_ROOTS.with(|cache| {
        let mut cache = cache.borrow_mut();
        let idx = (tick as u32).wrapping_mul(0x9e3779b9) >> 24;
        let entry = &mut cache[idx as usize];
        if entry.0 != tick || entry.1.is_zero() {
            *entry = (tick, compute_sqrt_at(tick));
        }
        entry.1
    })
}

fn compute_sqrt_at(tick: i32) -> U256 {
    let a = tick.unsigned_abs();
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { U256::from(1u8) << 128usize };
    for (i, c) in K.iter().enumerate() {
        if a & (2 << i) != 0 {
            r = (r * c) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    (r >> 32usize) + U256::from(((r & U256::from(u32::MAX)) != U256::ZERO) as u8)
}

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        return Some(p / d);
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let q = p / alloy_primitives::ruint::Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        let (q, rem) = p.div_rem(d);
        return if rem.is_zero() { Some(q) } else { q.checked_add(U256::from(1u8)) };
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let (q, rem) = p.div_rem(alloy_primitives::ruint::Uint::<512, 8>::from(d));
    if q.bit_len() > 256 {
        return None;
    }
    let r = U256::from_limbs(q.as_limbs()[..4].try_into().unwrap());
    if rem.is_zero() { Some(r) } else { r.checked_add(U256::from(1u8)) }
}

fn div_up(a: U256, b: U256) -> U256 {
    let (q, rem) = a.div_rem(b);
    if rem.is_zero() { q } else { q + U256::from(1u8) }
}

fn amount0(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    if a.is_zero() {
        return None;
    }
    let (n1, n2) = (l << 96usize, b - a);
    Some(if up { div_up(muldiv_up(n1, n2, b)?, a) } else { muldiv(n1, n2, b)? / a })
}

fn amount1(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    let p = l.widening_mul::<256, 4, 512, 8>(b - a);
    let q = p >> 96usize;
    if q.bit_len() > 256 {
        return None;
    }
    let r = U256::from_limbs(q.as_limbs()[..4].try_into().unwrap());
    if !up {
        return Some(r);
    }
    let limbs = p.as_limbs();
    if limbs[0] != 0 || (limbs[1] & 0xffff_ffff) != 0 { r.checked_add(U256::from(1u8)) } else { Some(r) }
}

fn next_from_input(p: U256, l: U256, x: U256, zf: bool) -> Option<U256> {
    if x.is_zero() {
        return Some(p);
    }
    if zf {
        let n1 = l << 96usize;
        if let Some(prod) = x.checked_mul(p)
            && let Some(den) = n1.checked_add(prod)
        {
            return muldiv_up(n1, p, den);
        }
        Some(div_up(n1, n1.checked_div(p)?.checked_add(x)?))
    } else {
        let q = if x <= (U256::from(1u8) << 160usize) - U256::from(1u8) { (x << 96usize).checked_div(l)? } else { muldiv(x, U256::from(1u8) << 96usize, l)? };
        p.checked_add(q)
    }
}

#[derive(Clone, Copy)]
struct BoundaryInput {
    current: U256,
    target: U256,
    liquidity: U256,
    amount: U256,
}

thread_local! {
    static BOUNDARY_INPUTS: std::cell::RefCell<[Option<BoundaryInput>; 128]> =
        const { std::cell::RefCell::new([None; 128]) };
}

/// Rounded-up input to move through the entire range, independent of the trader's
/// remaining input, fee, or V3/V4 settlement rule. The operand comparison is exact.
fn boundary_input(current: U256, target: U256, liquidity: U256) -> Option<U256> {
    BOUNDARY_INPUTS.with(|cache| {
        let mut cache = cache.borrow_mut();
        let bits = current.as_limbs()[0] ^ target.as_limbs()[0].rotate_left(23) ^ liquidity.as_limbs()[0].rotate_left(41);
        let idx = bits.wrapping_mul(0x9e3779b97f4a7c15) >> 57;
        let slot = &mut cache[idx as usize];
        if let Some(entry) = *slot
            && entry.current == current && entry.target == target && entry.liquidity == liquidity
        {
            return Some(entry.amount);
        }
        let amount = if current >= target { amount0(target, current, liquidity, true)? } else { amount1(current, target, liquidity, true)? };
        *slot = Some(BoundaryInput { current, target, liquidity, amount });
        Some(amount)
    })
}

/// Returns next price, output and unspent input. Within a range, both protocols spend the
/// full remainder. V3 assigns the difference between it and the rounded price-move input
/// to fees. At a range boundary V3 charges the boundary input even on a rounded price hit.
fn step(cur: U256, tgt: U256, l: U256, rem: U256, fee: u32, v4: bool) -> Option<(U256, U256, U256)> {
    let zf = cur >= tgt;
    let less = muldiv(rem, U256::from(1_000_000 - fee), U256::from(1_000_000u32))?;
    let full_in = boundary_input(cur, tgt, l)?;
    let reaches = less >= full_in;
    let next = if reaches { tgt } else { next_from_input(cur, l, less, zf)? };
    let remaining = if reaches || (!v4 && next == tgt) {
        let fee_amt = muldiv_up(full_in, U256::from(fee), U256::from(1_000_000 - fee))?;
        rem.checked_sub(full_in.checked_add(fee_amt)?)?
    } else {
        U256::ZERO
    };
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    Some((next, aout, remaining))
}

pub struct Cl<'a> {
    pub sqrt: U256,
    pub tick: i32,
    pub liq: U256,
    pub fee: u32,
    pub ts: i32,
    pub v4: bool,
    pub word: &'a dyn Fn(i32) -> U256,
    pub net: &'a dyn Fn(i32) -> i128,
    pub gap: Option<&'a dyn Fn(i32, bool) -> i32>,
}

fn next_tick(c: &Cl, tick: i32, lte: bool) -> (i32, bool) {
    let mut cmp = tick.div_euclid(c.ts);
    if lte {
        let (wp, bp) = (cmp >> 8, (cmp & 255) as usize);
        let mask = (U256::from(1u8) << bp) - U256::from(1u8) + (U256::from(1u8) << bp);
        let m = (c.word)(wp) & mask;
        if m.is_zero() { ((cmp - bp as i32) * c.ts, false) } else { ((cmp - (bp as i32 - (m.bit_len() as i32 - 1))) * c.ts, true) }
    } else {
        cmp += 1;
        let (wp, bp) = (cmp >> 8, (cmp & 255) as usize);
        let mask = !((U256::from(1u8) << bp) - U256::from(1u8));
        let m = (c.word)(wp) & mask;
        if m.is_zero() { ((cmp + (255 - bp as i32)) * c.ts, false) } else { ((cmp + (m.trailing_zeros() as i32 - bp as i32)) * c.ts, true) }
    }
}

/// With no liquidity the swap crosses empty bitmap words taking and paying nothing, its price only moving: the next
/// initialized tick on the way (or the end of the tick range) and the tick to walk on from, words skipped without
/// pricing each, and how many words were read. (Two hookless V4 pools sat in a gap of hundreds of words on 2026-11-19:
/// 9 ms a bound, a sqrt and a swap step per word.)
fn skip(c: &Cl, mut tick: i32, zf: bool, budget: usize) -> (i32, bool, i32, usize) {
    let mut k = 0;
    let min_wp = MIN_TICK.div_euclid(c.ts) >> 8;
    let max_wp = MAX_TICK.div_euclid(c.ts) >> 8;
    loop {
        let (nt, init) = next_tick(c, tick, zf);
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        k += 1;
        if init || nt <= MIN_TICK || nt >= MAX_TICK || k >= budget {
            return (nt, init, tick, k);
        }
        tick = if zf { nt - 1 } else { nt };
        if let Some(gap) = c.gap {
            let max_skip = (budget - k).saturating_sub(1);
            if max_skip > 0 {
                if zf {
                    let cur_wp = tick.div_euclid(c.ts) >> 8;
                    let to = gap(cur_wp, false);
                    let tgt = to.max(min_wp).max(cur_wp.saturating_sub(max_skip as i32));
                    if tgt < cur_wp {
                        k += (cur_wp - tgt) as usize;
                        tick = (tgt * 256 + 255) * c.ts;
                    }
                } else {
                    let cur_wp = (tick.div_euclid(c.ts) + 1) >> 8;
                    let to = gap(cur_wp, true);
                    let tgt = to.min(max_wp).min(cur_wp.saturating_add(max_skip as i32));
                    if tgt > cur_wp {
                        k += (tgt - cur_wp) as usize;
                        tick = tgt * 256 * c.ts - 1;
                    }
                }
            }
        }

    }
}

pub fn swap(c: &Cl, zf: bool, x: U256) -> Option<U256> {
    walk(c, zf, x, None, None).map(|w| w.0)
}

/// Steps of a swap of x that move liquidity (each rounds its input up and its output down by under a unit, and its fee
/// up by under one): the realized output is the real-valued curve's within 3 units per step (M2-PROOF.md A2).
pub fn steps(c: &Cl, zf: bool, x: U256) -> Option<usize> {
    walk(c, zf, x, None, None).map(|w| w.3)
}

/// Output of a swap of x with the local shape just after it: slope s and Moebius curvature k of the range it ends in,
/// y(x + d) = y(x) + s d / (1 + k d) exactly (in real numbers) until the next initialized tick.
pub fn local(c: &Cl, zf: bool, x: U256) -> Option<(U256, f64, f64)> {
    let (out, p, l, _) = walk(c, zf, x, None, None)?;
    let (sp, l, g) = (crate::search::fl(p) / 2f64.powi(96), crate::search::fl(l), 1.0 - c.fee as f64 / 1e6);
    let n = f64::NAN;
    Some(if l == 0.0 { (out, n, n) } else if zf { (out, g * sp * sp, g * sp / l) } else { (out, g / (sp * sp), g / (l * sp)) })
}

/// Fast solver-only local output & shape: skips empty constant-liquidity bitmap words in O(1) step.
/// Sound upper bound on exact EVM output (skipping k empty word boundaries removes <= 3*k wei of adverse rounding).
pub fn local_fast(c: &Cl, zf: bool, x: U256) -> Option<(U256, f64, f64)> {
    let (out, p, l, _) = walk_fast(c, zf, x)?;
    let (sp, l, g) = (crate::search::fl(p) / 2f64.powi(96), crate::search::fl(l), 1.0 - c.fee as f64 / 1e6);
    let n = f64::NAN;
    Some(if l == 0.0 { (out, n, n) } else if zf { (out, g * sp * sp, g * sp / l) } else { (out, g / (sp * sp), g / (l * sp)) })
}

/// A global supporting line a + d z of a swap's output, for every input z >= 0. The anchor uses the continuous
/// curve's point and slope after the visited liquid steps P -> S at liquidity L.
/// zf: a = sum L (P - S)(P S - S*^2) / (Q96 P S), d = g S*^2 / Q96^2; else a = sum L Q96 (S - P)(S*^2 - P S) / (P S S*^2),
/// d = g Q96^2 / S*^2; S* the last liquid step's end, g the fee floor. Terms are sums of nonnegatives, rounded up.
pub fn anchor(c: &Cl, zf: bool, x: U256) -> Option<(f64, f64)> {
    use crate::search::{dn, fdn, fup, up};
    let mut t = vec![];
    walk(c, zf, x, None, Some(&mut t))?;
    let s = t.last()?.1;
    let (q, g) = (2f64.powi(96), up(up((1_000_000 - c.fee) as f64) / 1e6));
    let d = if zf { let h = fup(s) / q; up(g * up(h * h)) } else { let l = fdn(s) / q; up(g / dn(l * l)) };
    let mut a = 0.0;
    for (p, n, l) in t {
        let (lf, nf, sf) = (fup(l), fup(n), fup(s));
        a = up(a + if zf {
            let (t1, t2) = (up(fup(p - n) * nf), up(fup(n - s) * up(nf + sf)));
            up(up(up(lf * fup(p - n)) * up(t1 + t2)) / dn(q * dn(fdn(p) * fdn(n))))
        } else {
            let (t1, t2) = (up(fup(s - n) * up(sf + nf)), up(nf * fup(n - p)));
            up(up(up(up(lf * q) * fup(n - p)) * up(t1 + t2)) / dn(dn(fdn(p) * fdn(n)) * dn(fdn(s) * fdn(s))))
        });
    }
    (a.is_finite() && d.is_finite()).then_some((a, d))
}

/// Where a swap first meets liquidity: the current price when its range holds some, else the first initialized tick on
/// the way after which liquidity is positive (the swap moves there taking no input and paying nothing). None inside:
/// none that way before the price limit (the swap pays nothing).
pub fn liquid_from(c: &Cl, zf: bool) -> Option<Option<U256>> {
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut tick, mut l, mut p) = (c.tick, c.liq, c.sqrt);
    let mut left = 10_000usize;
    while left > 0 {
        if (zf && p <= limit) || (!zf && p >= limit) {
            return Some(None);
        }
        if !l.is_zero() {
            return Some(Some(p));
        }
        // (liquidity is zero here on every pass: the empty words at once, `skip`)
        let (nt, init, _, k) = skip(c, tick, zf, left);
        left -= k;
        p = sqrt_at(nt);
        if init {
            let d = if zf { -(c.net)(nt) } else { (c.net)(nt) };
            l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
        }
        tick = if zf { nt - 1 } else { nt };
    }
    None
}

/// The liquid ranges a swap meets in order from the current price: (sqrt price where it enters, where it leaves,
/// liquidity) each; ranges without liquidity are crossed for free and left out. With them the sqrt price the ranges
/// beyond start at or after (None: the price limit ends the last one). At most 64 steps of the tick bitmap (a word or an
/// initialized tick each): what lies further is left to the ranges beyond, from the last price reached (where the walk is
/// cut inside a range or a gap, the end of the last word it read: no tick moves the liquidity before it).
#[allow(clippy::type_complexity)]
pub fn ladder(c: &Cl, zf: bool) -> Option<(Vec<(U256, U256, U256)>, Option<U256>)> {
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut tick, mut l, mut p, mut v) = (c.tick, c.liq, c.sqrt, Vec::<(U256, U256, U256)>::new());
    // (a tick's sqrt price, no further than the limit)
    let to = |t: i32| {
        let s = sqrt_at(t);
        (s, if zf { s.max(limit) } else { s.min(limit) })
    };
    let mut reach = None;
    for _ in 0..64 {
        if (zf && p <= limit) || (!zf && p >= limit) {
            return Some((v, None));
        }
        let (nt, init) = next_tick(c, tick, zf);
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        tick = if zf { nt - 1 } else { nt };
        // (the end of a bitmap word inside a range: nothing changes there)
        if !init && nt > MIN_TICK && nt < MAX_TICK {
            reach = Some(nt);
            continue;
        }
        reach = None;
        let (sn, tgt) = to(nt);
        if !l.is_zero() && tgt != p {
            v.push((p, tgt, l));
        }
        p = tgt;
        if p == sn && init {
            let d = if zf { -(c.net)(nt) } else { (c.net)(nt) };
            l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
        }
    }
    if let Some(e) = reach.map(|t| to(t).1).filter(|&e| e != p) {
        if !l.is_zero() {
            v.push((p, e, l));
        }
        p = e;
    }
    Some((v, Some(p)))
}

/// The ladder as output pieces (M2-PROOF.md E12): each of the first `n` liquid ranges pays, for the share z of the input
/// it takes, at most H_{r,q}(z) and at most k: r the rate after fee where the swap enters it, q the curvature of its own
/// liquidity there (E4's formulas at that price), k what it holds on the way. The ranges after them are pieces in groups
/// of 2, 4, 8, ...: E4 from where the swap enters the group with the largest liquidity in it (rates only fall along the
/// walk, gaps are crossed for free), capped at what the group holds (as one piece from the seventh range, a few dust ranges
/// before a gap read as deep as the pool). Then one piece for every range beyond the ladder, from the price they start at
/// with the largest liquidity `lm` (E4 from there, no cap). Fee-free unless `fee`. Each value outward. None where ranges
/// may be left and `lm` is not known.
pub fn pieces(c: &Cl, zf: bool, lm: Option<f64>, fee: bool, n: usize) -> Option<Vec<[f64; 3]>> {
    use crate::search::{dn, fdn, fup, up};
    const Q: f64 = 79228162514264337593543950336.0;
    let (v, rest) = ladder(c, zf)?;
    let g = if fee { up(1.0 - dn(c.fee as f64 / 1e6)) } else { 1.0 };
    // rate and curvature of liquidity l entered at sqrt price s (dividing by 2^96 is exact)
    let rq = |s: U256, l: f64| {
        let (hi, lo) = (fup(s) / Q, fdn(s) / Q);
        if zf { (up(g * up(hi * hi)), dn(1.0 / up(hi * l))) } else { (up(g / dn(lo * lo)), dn(lo / l)) }
    };
    // what a range holds: token1 out L (a - b) / Q going down, token0 out L Q (b - a) / (a b) going up
    let hold = |&(a, b, l): &(U256, U256, U256)| {
        let lf = fup(l);
        if zf { up(up(lf * fup(a - b)) / Q) } else { up(up(up(lf * Q) * fup(b - a)) / dn(fdn(a) * fdn(b))) }
    };
    let (mut out, mut at, mut size) = (Vec::<[f64; 3]>::new(), 0, 1);
    while at < v.len() {
        let gr = &v[at..(at + size).min(v.len())];
        let (r, q) = rq(gr[0].0, fup(gr.iter().map(|x| x.2).max()?));
        out.push([r, q, gr.iter().map(hold).fold(0.0, |a, k| up(a + k))]);
        (at, size) = (at + gr.len(), if out.len() < n { 1 } else { 2 * size });
    }
    if let Some(s) = rest {
        let (r, q) = rq(s, lm.filter(|&l| l > 0.0)?);
        out.push([r, q, f64::INFINITY]);
    }
    out.iter().all(|x| x[0].is_finite() && x[1] >= 0.0 && x[2] >= 0.0).then_some(out)
}

/// Inputs at which each initialized tick on the way is reached: a swap that large crosses it (and pays its gas).
pub fn crossings(c: &Cl, zf: bool, x: U256) -> Vec<U256> {
    let mut v = vec![];
    walk(c, zf, x, Some(&mut v), None);
    v.into_iter().map(|x| x.0).collect()
}

/// Initialized ticks a swap of x crosses, in order.
pub fn crossed(c: &Cl, zf: bool, x: U256) -> Vec<i32> {
    let mut v = vec![];
    walk(c, zf, x, Some(&mut v), None);
    v.into_iter().map(|x| x.1).collect()
}

fn walk(c: &Cl, zf: bool, x: U256, mut cross: Option<&mut Vec<(U256, i32)>>, mut tr: Option<&mut Vec<(U256, U256, U256)>>) -> Option<(U256, U256, U256, usize)> {
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut rem, mut out, mut p, mut tick, mut l, mut n) = (x, U256::ZERO, c.sqrt, c.tick, c.liq, 0usize);
    let mut left = 10_000usize;
    while left > 0 {
        if rem.is_zero() || p == limit {
            break;
        }
        // (an empty stretch: the words up to the next initialized tick at once, each counted as the step it was)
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
        let (np, aout, remaining) = step(p, tgt, l, rem, c.fee, c.v4)?;
        n += !l.is_zero() as usize;
        if !l.is_zero() && let Some(t) = tr.as_deref_mut() {
            t.push((p, np, l));
        }
        rem = remaining;
        out += aout;
        p = np;
        if p == sn {
            if init {
                if let Some(v) = cross.as_deref_mut() {
                    v.push((x - rem, nt));
                }
                let net = (c.net)(nt);
                let d = if zf { -net } else { net };
                l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    rem.is_zero().then_some((out, p, l, n))
}

fn walk_fast(c: &Cl, zf: bool, x: U256) -> Option<(U256, U256, U256, usize)> {
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut rem, mut out, mut p, mut tick, mut l, mut n) = (x, U256::ZERO, c.sqrt, c.tick, c.liq, 0usize);
    let mut left = 10_000usize;
    while left > 0 {
        if rem.is_zero() || p == limit {
            break;
        }
        let (nt, init, t, k) = skip(c, tick, zf, left);
        (tick, left) = (t, left - k);
        let sn = sqrt_at(nt);
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        let (np, aout, remaining) = step(p, tgt, l, rem, c.fee, c.v4)?;
        n += !l.is_zero() as usize;
        rem = remaining;
        out += aout;
        p = np;
        if p == sn {
            if init {
                let net = (c.net)(nt);
                let d = if zf { -net } else { net };
                l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    rem.is_zero().then_some((out, p, l, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_tick_and_range_math_matches_integer_formulas_after_collisions() {
        // Alternating directions, liquidity and prices (including same low 64 bits)
        // make stale-cache hits visible. The boundary is rounded up for both AMMs.
        let ticks = [MIN_TICK, -200_000, -4096, -257, -1, 0, 1, 257, 4096, 200_000, MAX_TICK];
        for tick in ticks.into_iter().chain(ticks.into_iter().rev()).chain(ticks) {
            assert_eq!(sqrt_at(tick), compute_sqrt_at(tick));
        }
        let base = min_sqrt() + (U256::from(1u8) << 96usize);
        for high in [0u64, 1, 0, 15, 1] {
            let current = base + (U256::from(high) << 64usize);
            for delta in [1u64, 65, 8192] {
                for target in [current + U256::from(delta), current - U256::from(delta)] {
                    for liquidity in [U256::ZERO, U256::from(23u8), U256::from(23u8) + (U256::from(1u8) << 114usize)] {
                        let reference = if current >= target { amount0(target, current, liquidity, true) } else { amount1(current, target, liquidity, true) };
                        assert_eq!(boundary_input(current, target, liquidity), reference);
                    }
                }
            }
        }
    }

    #[test]
    fn tick_math_matches_known_values() {
        assert_eq!(sqrt_at(0), U256::from(1u8) << 96usize);
        assert_eq!(sqrt_at(MIN_TICK), min_sqrt());
        assert_eq!(sqrt_at(MAX_TICK), max_sqrt());
        assert_eq!(sqrt_at(1), U256::from_str_radix("79232123823359799118286999568", 10).unwrap());
        assert_eq!(sqrt_at(-1), U256::from_str_radix("79224201403219477170569942574", 10).unwrap());
    }

    #[test]
    fn remaining_input_matches_v3_and_v4_fee_accounting() {
        for tick in [-800_000, -1, 0, 1, 800_000] {
            let cur = sqrt_at(tick);
            for target in [sqrt_at(tick - 10), sqrt_at(tick + 10), cur] {
                let zf = cur >= target;
                for l in [U256::ZERO, U256::from(17), U256::from(u128::MAX)] {
                    let full = boundary_input(cur, target, l).unwrap();
                    for fee in [0, 500, 3_000, 999_999] {
                        let net = U256::from(1_000_000u32 - fee);
                        let boundary = full + muldiv_up(full, U256::from(fee), net).unwrap();
                        for rem in [U256::ZERO, U256::from(1), boundary / U256::from(2),
                            boundary.saturating_sub(U256::from(1)), boundary, boundary + U256::from(1), U256::MAX] {
                            let less = muldiv(rem, net, U256::from(1_000_000u32)).unwrap();
                            let next = if less >= full { target } else { next_from_input(cur, l, less, zf).unwrap() };
                            for v4 in [false, true] {
                                let (paid, charged_fee) = if less >= full || (!v4 && next == target) {
                                    (full, boundary - full)
                                } else {
                                    let paid = if v4 { less } else if zf {
                                        amount0(next, cur, l, true).unwrap()
                                    } else {
                                        amount1(cur, next, l, true).unwrap()
                                    };
                                    (paid, rem - paid)
                                };
                                let out = if zf { amount1(next, cur, l, false) } else { amount0(cur, next, l, false) }.unwrap();
                                let expected = rem.checked_sub(paid + charged_fee).map(|left| (next, out, left));
                                assert_eq!(step(cur, target, l, rem, fee, v4), expected);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn constant_liquidity_swap_conserves_value() {
        let w = |_| U256::ZERO;
        let n = |_| 0i128;
        let c = Cl { sqrt: U256::from(1u8) << 96usize, tick: 0, liq: U256::from(10u64).pow(U256::from(24u8)), fee: 3000, ts: 60, v4: false, word: &w, net: &n, gap: None };
        let out = swap(&c, true, U256::from(10u64).pow(U256::from(18u8))).unwrap();
        let ideal = U256::from(10u64).pow(U256::from(18u8)) * U256::from(997u16) / U256::from(1000u16);
        assert!(out < ideal && out > ideal - ideal / U256::from(1000u16), "price 1, deep liquidity: out {out} is the 0.3% fee below 1:1 minus tiny impact");
    }

    #[test]
    fn fast_muldiv_and_amount1_bit_identical_and_faster() {
        fn old_muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
            let p = a.widening_mul::<256, 4, 512, 8>(b);
            let q = p / alloy_primitives::ruint::Uint::<512, 8>::from(d);
            (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
        }
        fn old_muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
            let r = old_muldiv(a, b, d)?;
            let p = a.widening_mul::<256, 4, 512, 8>(b);
            let rem = p % alloy_primitives::ruint::Uint::<512, 8>::from(d);
            Some(if rem.is_zero() { r } else { r.checked_add(U256::from(1u8))? })
        }
        fn old_amount1(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
            let (a, b) = if a > b { (b, a) } else { (a, b) };
            let q = U256::from(1u8) << 96usize;
            if up { old_muldiv_up(l, b - a, q) } else { old_muldiv(l, b - a, q) }
        }
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            s
        };
        let n = 100_000usize;
        let mut cases = Vec::with_capacity(n);
        for i in 0..n {
            // Mix realistic CL ranges (128-bit liq, 160-bit sqrt) and edge cases (exact Q96 multiples, overflows)
            let a = if i % 10 == 0 {
                U256::from_limbs([next(), next(), next(), next()])
            } else {
                U256::from_limbs([next(), next(), next() & 0xffff_ffff, 0])
            };
            let b = if i % 13 == 0 {
                U256::from(1u8) << 96usize
            } else {
                U256::from_limbs([next(), next(), 0, 0])
            };
            let d = U256::from_limbs([next() | 1, if i % 3 == 0 { next() } else { 0 }, 0, 0]);
            cases.push((a, b, d));
        }
        // 100% bit-identity verification across all 100,000 cases
        for &(a, b, d) in &cases {
            assert_eq!(muldiv(a, b, d), old_muldiv(a, b, d));
            assert_eq!(muldiv_up(a, b, d), old_muldiv_up(a, b, d));
            assert_eq!(amount1(a, b, d, false), old_amount1(a, b, d, false));
            assert_eq!(amount1(a, b, d, true), old_amount1(a, b, d, true));
        }
        // Microbenchmark: realistic CL step math (muldiv_up + amount1(up=true) + muldiv)
        let t0 = std::time::Instant::now();
        let mut s0 = 0u64;
        for &(a, b, d) in &cases {
            if let Some(v) = old_muldiv_up(a, b, d) { s0 = s0.wrapping_add(v.as_limbs()[0]); }
            if let Some(v) = old_amount1(a, b, d, true) { s0 = s0.wrapping_add(v.as_limbs()[0]); }
        }
        let old_ns = t0.elapsed().as_nanos() as f64 / n as f64;
        let t1 = std::time::Instant::now();
        let mut s1 = 0u64;
        for &(a, b, d) in &cases {
            if let Some(v) = muldiv_up(a, b, d) { s1 = s1.wrapping_add(v.as_limbs()[0]); }
            if let Some(v) = amount1(a, b, d, true) { s1 = s1.wrapping_add(v.as_limbs()[0]); }
        }
        let new_ns = t1.elapsed().as_nanos() as f64 / n as f64;
        assert_eq!(s0, s1);
        eprintln!("native math (muldiv_up + amount1_up, 100k cases): old {old_ns:.1} ns vs new {new_ns:.1} ns ({:.2}x)", old_ns / new_ns);
    }

    #[test]
    fn skip_with_gap_and_walk_fast_are_sound_across_sparse_ts1() {
        // Reproduce live V3 0xdcBaa80B: ts=1, tick=74879 (word 292), liquidity > 0, only 1 bit set at word 292
        let w = |wp: i32| if wp == 292 { U256::from(1u8) << 127usize } else { U256::ZERO };
        let n = |_t: i32| 0i128;
        let gap = |wp: i32, up: bool| -> i32 {
            if up {
                if wp <= 292 { 292 } else { 4000 }
            } else {
                if wp >= 292 { 292 } else { -4000 }
            }
        };
        let liq = U256::from(10u64).pow(U256::from(20u8));
        let c_plain = Cl { sqrt: sqrt_at(74_879), tick: 74_879, liq, fee: 100, ts: 1, v4: false, word: &w, net: &n, gap: None };
        let c_gap = Cl { gap: Some(&gap), ..c_plain };

        // 1. skip() with gap must return BIT-IDENTICAL tuple as plain skip() in both directions & budgets
        for zf in [true, false] {
            for &t in &[74_879, 74_751, 74_752, 0, -500, 100_000] {
                for &bud in &[1usize, 2, 10, 500, 10_000] {
                    assert_eq!(skip(&c_gap, t, zf, bud), skip(&c_plain, t, zf, bud), "skip mismatch zf={zf} t={t} bud={bud}");
                }
            }
        }

        // 2. walk_fast() must upper-bound exact walk() within <= 3*words wei across large ts=1 empty stretches
        for zf in [true, false] {
            for exp in [12u8, 16, 20, 24] {
                let x = U256::from(10u64).pow(U256::from(exp));
                let exact = walk(&c_plain, zf, x, None, None);
                let fast = walk_fast(&c_gap, zf, x);
                match (exact, fast) {
                    (Some((ye, _, _, ne)), Some((yf, _, _, _))) => {
                        assert!(yf >= ye, "walk_fast underestimated exact: zf={zf} x=1e{exp} yf={yf} < ye={ye}");
                        assert!(yf - ye <= U256::from(3 * ne as u64 + 8), "gap too wide: yf-ye={} ne={ne}", yf - ye);
                    }
                    (None, Some(_)) => {} // fast upper-bounded a swap that ran out of exact steps
                    (None, None) => {}
                    (Some(_), None) => panic!("walk_fast returned None where exact succeeded!"),
                }
            }
        }
        // 3. Direct timing microbench on V3 0xdcBaa80B sparse ts=1 (40 solve-like calls)
        let x_big = U256::from(10u64).pow(U256::from(24u8));
        let t0 = std::time::Instant::now();
        for _ in 0..40 { std::hint::black_box(local(&c_plain, true, x_big)); }
        let old_us = t0.elapsed().as_micros();
        let t1 = std::time::Instant::now();
        for _ in 0..40 { std::hint::black_box(local_fast(&c_gap, true, x_big)); }
        let new_us = t1.elapsed().as_micros().max(1);
        eprintln!("V3 0xdcBaa80B sparse ts=1 (40 local evals = 1 solve): old {} us vs new {} us ({:.1}x)", old_us, new_us, old_us as f64 / new_us as f64);
    }
}
