//! GridEx (Gridex Protocol "Grid" pools): bit-exact port of Grid.swap for exact input (SwapMath.computeSwapStepForExactIn,
//! BoundaryBitmap.nextInitializedBoundary, BoundaryMath prices), against the executor's call
//! swap(recipient, zeroForOne, +x, priceLimit, data) with priceLimit 989315 (token0 in) / MAX_RATIO - 1 (token1 in).
//! Storage read: slot 0 (priceX96 | boundary | blockTimestamp | unlocked), boundaries0/1 (slots 1/2, high 128 bits =
//! makerAmountRemaining) and boundaryBitmaps0/1 (slots 3/4) of the counter side. No external calls in `quote`.
use alloy_primitives::ruint::Uint;
use std::cell::Cell;
use alloy_primitives::{Address, B256, U256, keccak256, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// Word `k` of the bitmap mapping (int16 => uint256) at slot `base`. The engine may answer words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        self.slot(a, mapkey(k, base))
    }
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Immutables of the pool: token0 < token1, resolution (boundary step) and takerFee in pips (1e-6).
pub struct Params {
    pub token0: Address,
    pub token1: Address,
    pub resolution: i32,
    pub fee: u32,
}

const Q96: U256 = uint!(0x1000000000000000000000000_U256);
const Q97: U256 = uint!(0x2000000000000000000000000_U256);
const Q192: U256 = uint!(0x1000000000000000000000000000000000000000000000000_U256);
const M160: U256 = uint!(0xffffffffffffffffffffffffffffffffffffffff_U256);
const U128: U256 = uint!(0xffffffffffffffffffffffffffffffff_U256);
const LIM0: U256 = uint!(989315_U256);
const LIM1: U256 = uint!(1461300573427867316570072651998408279850435624080_U256);
const MIN_B: i32 = -527400;
const MAX_B: i32 = 443635;
const E6: u32 = 1_000_000;

const K: [U256; 20] = [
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
    uint!(0x149b34ee7ac263_U256),
];

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
}

/// Storage key of mapping[k] (k an int sign-extended to 256 bits) at slot `base`.
pub fn mapkey(k: i64, base: U256) -> B256 {
    let mut b = [if k < 0 { 0xff } else { 0 }; 64];
    b[24..32].copy_from_slice(&k.to_be_bytes());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    keccak256(b)
}

/// BoundaryMath.getPriceX96AtBoundary: 1.0001^boundary in Q96, rounded up.
pub fn price_at(b: i32) -> U256 {
    let a = b.unsigned_abs();
    let mut r = if a & 1 != 0 { K[0] } else { U256::ONE << 128usize };
    for (i, k) in K.iter().enumerate().skip(1) {
        if a & (1 << i) != 0 {
            r = r.wrapping_mul(*k) >> 128usize;
        }
    }
    if b > 0 {
        r = U256::MAX / r;
    }
    (r.wrapping_add(U256::from(0xffff_ffffu32)) >> 32usize) & M160
}

/// OpenZeppelin Math.mulDiv (floor, 512-bit intermediate): None where it reverts (zero denominator, result >= 2^256).
fn mul_div(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        return Some(p / d);
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn mul_div_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = mul_div(a, b, d)?;
    if a.mul_mod(b, d).is_zero() { Some(r) } else { r.checked_add(U256::ONE) }
}

#[derive(Clone, Copy)]
enum Kind {
    Part { cur: U256, bp: U256, maker: U256, inp: U256 },
    Full,
    Limit,
}

#[derive(Clone, Copy)]
struct Step {
    next: U256,
    input: U256,
    out: U256,
    fee: U256,
    kind: Kind,
}

/// SwapMath._computeAmountInAndFeeAmount
fn in_and_fee(zfo: bool, cur: U256, next: U256, out: U256, up: bool, fee: u32) -> Option<(U256, U256)> {
    let acc = cur + next + U256::from(up as u8);
    let avg = (acc >> 1usize) & M160;
    let input = if zfo { mul_div_up(out, Q96, avg)? } else { mul_div_up(avg, out, Q96)? };
    let f = mul_div_up(U256::from(fee), input, U256::from(E6 - fee))?;
    (f <= U128).then_some((input, f))
}

/// SwapMath._computePriceNextX96
fn price_next(zfo: bool, cur: U256, delta: U256, out: U256, maker: U256) -> Option<U256> {
    let r = mul_div_up(delta, out, maker)?;
    let n = if zfo { cur.wrapping_sub(r) } else { cur.wrapping_add(r) };
    (n <= M160).then_some(n)
}

/// SwapMath._computeSwapStepForExactOut
fn exact_out(cur: U256, bp: U256, out: U256, maker: U256, fee: u32) -> Option<Step> {
    let zfo = cur >= bp;
    let delta = if zfo { cur.wrapping_sub(bp) } else { bp.wrapping_sub(cur) } & M160;
    let next = price_next(zfo, cur, delta, out, maker)?;
    let (input, fee) = in_and_fee(zfo, cur, next, out, !zfo, fee)?;
    Some(Step { next, input, out, fee, kind: Kind::Limit })
}

/// SwapMath._computeSwapStepForExactIn
fn plain(cur: U256, bp: U256, rem: U256, maker: U256, fee: u32) -> Option<Step> {
    let zfo = cur >= bp;
    let inp = mul_div(rem, U256::from(E6 - fee), U256::from(E6))?;
    let delta = if zfo { cur.wrapping_sub(bp) } else { bp.wrapping_sub(cur) } & M160;
    let two = U256::from(2u8).checked_mul(inp)?;
    let out = if zfo {
        let den = mul_div_up(delta, inp, maker)?;
        two.checked_mul(cur)? / Q97.checked_add(den)?
    } else {
        let num = two.checked_mul(Q192.checked_div(cur)?)?;
        let rev = (Q192 - U256::ONE).checked_div(cur)?.checked_add(U256::ONE)?.checked_sub(Q192.checked_div(bp)?)?;
        num / Q97.checked_add(mul_div_up(rev, inp, maker)?)?
    };
    if out > maker {
        let (input, fee) = in_and_fee(zfo, cur, bp, maker, false, fee)?;
        return Some(Step { next: bp, input, out: maker, fee, kind: Kind::Full });
    }
    let next = price_next(zfo, cur, delta, out, maker)?;
    let fee = rem - inp;
    (fee <= U128).then_some(Step { next, input: inp, out, fee, kind: Kind::Part { cur, bp, maker, inp } })
}

/// SwapMath.computeSwapStepForExactIn (with the price limit branch)
fn step(cur: U256, bp: U256, lim: U256, rem: U256, maker: U256, fee: u32) -> Option<Step> {
    let in_range = if cur >= bp { lim > bp && lim <= cur } else { lim >= cur && lim < bp };
    if !in_range {
        return plain(cur, bp, rem, maker, fee);
    }
    let (ld, md) = if lim >= cur { (lim - cur, bp.wrapping_sub(cur) & M160) } else { (cur - lim, cur.wrapping_sub(bp) & M160) };
    let t = if ld.is_zero() { U256::ZERO } else { ((ld << 96usize) - U256::ONE).checked_div(md)? + U256::ONE };
    let avail = mul_div_up(t, maker, Q96)?;
    if avail > U128 {
        return None;
    }
    let st = exact_out(cur, bp, avail, maker, fee)?;
    if st.input.checked_add(st.fee)? > rem { plain(cur, bp, rem, maker, fee) } else { Some(st) }
}

/// One side of a pool's book. The last bitmap word read and the last boundary price computed are kept: consecutive searches
/// hit the same word (the bit of the boundary just emptied lies behind the search, so a flip never matters) and adjacent
/// boundaries share a price.
struct Book<'a> {
    s: &'a dyn State,
    a: Address,
    bm: U256,
    bd: U256,
    w: Cell<(i32, U256)>,
    p: Cell<(i32, U256)>,
}

impl Book<'_> {
    fn new<'a>(s: &'a dyn State, a: Address, zfo: bool) -> Book<'a> {
        Book { s, a, bm: U256::from(if zfo { 4u8 } else { 3 }), bd: U256::from(if zfo { 2u8 } else { 1 }), w: Cell::new((i32::MIN, U256::ZERO)), p: Cell::new((i32::MIN, U256::ZERO)) }
    }
    fn word(&self, k: i32) -> U256 {
        let (ck, cv) = self.w.get();
        if ck == k {
            return cv;
        }
        let v = self.s.word(self.a, self.bm, k as i64);
        self.w.set((k, v));
        v
    }
    fn price(&self, b: i32) -> U256 {
        let (ck, cv) = self.p.get();
        if ck == b {
            return cv;
        }
        let v = price_at(b);
        self.p.set((b, v));
        v
    }
    fn maker(&self, b: i32) -> U256 {
        self.s.slot(self.a, mapkey(b as i64, self.bd)) >> 128usize
    }
    /// BoundaryBitmap.nextInitializedBoundaryWithinOneWord
    fn within_word(&self, boundary: i32, res: i32, lte: bool) -> (i32, bool) {
        let mut c = boundary / res;
        if lte {
            let bit = ((c - 1) & 255) as usize;
            let m = self.word((c - 1) >> 8) & (U256::MAX >> (255 - bit));
            if m.is_zero() { ((c - 1 - bit as i32) * res, false) } else { ((c - 1 - (bit as i32 - (255 - m.leading_zeros() as i32))) * res, true) }
        } else {
            if boundary < 0 && boundary % res != 0 {
                c -= 1;
            }
            let bit = ((c + 1) & 255) as usize;
            let m = self.word((c + 1) >> 8) & (U256::MAX << bit);
            if m.is_zero() { ((c + 1 + (255 - bit as i32)) * res, false) } else { ((c + 1 + (m.trailing_zeros() as i32 - bit as i32)) * res, true) }
        }
    }
    /// BoundaryBitmap.nextInitializedBoundary: (boundary, initialized, lower price, upper price)
    fn next(&self, boundary: i32, price: U256, cur_init: bool, res: i32, lower: i32, lte: bool) -> Option<(i32, U256, U256)> {
        let upper = lower + res;
        if cur_init {
            if lte {
                let lp = self.price(lower);
                if lp < price {
                    return Some((lower, lp, self.price(upper)));
                }
            } else {
                let up = self.price(upper);
                if up > price {
                    return Some((lower, self.price(lower), up));
                }
            }
        }
        let mut b = if !lte && upper == boundary { lower } else { boundary };
        while (MIN_B..=MAX_B).contains(&b) {
            let (next, init) = self.within_word(b, res, lte);
            if init {
                // the price computed last is the one the next boundary shares
                let (lp, up) = if lte {
                    let up = self.price(next + res);
                    (self.price(next), up)
                } else {
                    let lp = self.price(next);
                    (lp, self.price(next + res))
                };
                return Some((next, lp, up));
            }
            b = next;
        }
        None
    }
}

struct Walk {
    out: U256,
    crossed: usize,
    zfo: bool,
    tail: Kind,
    price: U256,
    boundary: i32,
}

fn walk(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Walk> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    let zfo = if (ti, tj) == (p.token0, p.token1) { true } else if (ti, tj) == (p.token1, p.token0) { false } else { return None };
    if x.is_zero() || x.bit(255) {
        return None;
    }
    let w0 = s.slot(pool.address, B256::ZERO);
    let (mut cp, unlocked) = (w0 & M160, (w0 >> 216usize).as_limbs()[0] & 0xff != 0);
    let mut cb = ((((w0 >> 160usize).as_limbs()[0] & 0xff_ffff) as i32) << 8) >> 8;
    let lim = if zfo { LIM0 } else { LIM1 };
    if !unlocked || !(if zfo { lim < cp } else { lim > cp }) {
        return None;
    }
    let bk = Book::new(s, pool.address, zfo);
    let res = p.resolution;
    let mut lower = cb - ((cb % res + res) % res);
    let (mut rem, mut out, mut crossed, mut left, mut tail) = (x, U256::ZERO, 0, None::<(i32, U256)>, Kind::Full);
    while !rem.is_zero() {
        let maker_of = |b: i32| match left {
            Some((lb, m)) if lb == b => m,
            _ => bk.maker(b),
        };
        let (next, lp, up) = bk.next(cb, cp, !maker_of(lower).is_zero(), res, lower, zfo)?;
        let (bp, pr) = if zfo { (lp, up.min(cp)) } else { (up, lp.max(cp)) };
        let hit = if zfo { pr <= lim } else { pr >= lim };
        if hit {
            return None;
        }
        let maker = maker_of(next);
        let st = step(pr, bp, lim, rem, maker, p.fee)?;
        if st.out.is_zero() || st.input > U128 {
            return None;
        }
        rem = rem.checked_sub(st.input.checked_add(st.fee)?)?;
        out = out.checked_add(st.out)?;
        let m = maker - st.out;
        crossed += m.is_zero() as usize;
        (cp, cb, lower, left, tail) = (st.next, next, next, Some((next, m)), st.kind);
    }
    Some(Walk { out, crossed, zfo, tail, price: cp, boundary: cb })
}

/// Immutables token0(), token1(), resolution(), takerFee() of a Grid pool (one eth_call each).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let get = |sig: &str| s.call(p.address, &sel(sig)).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
    let addr = |sig: &str| get(sig).filter(|v| *v >> 160usize == U256::ZERO).map(|v| Address::from_word(B256::from(v)));
    let (token0, token1) = (addr("token0()")?, addr("token1()")?);
    let (res, fee) = (get("resolution()")?, get("takerFee()")?);
    if p.tokens.len() != 2 || !p.tokens.contains(&token0) || !p.tokens.contains(&token1) || res.is_zero() || res > U256::from(8388607u32) || fee >= U256::from(E6) {
        return None;
    }
    Some(Params { token0, token1, resolution: res.to::<i32>(), fee: fee.to::<u32>() })
}

/// Exact output of swap(recipient, zeroForOne, +x, limit, data); None if it reverts or does not consume exactly x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    walk(p, s, pool, i, j, x).map(|w| w.out)
}

/// Number of boundaries the swap of x empties completely.
pub fn crossed(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<usize> {
    walk(p, s, pool, i, j, x).map(|w| w.crossed)
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// d(out)/d(in) just after x. Inside a boundary the output is 2 i P / (2 Q + dP i / m) of the fee-less input i = x (1 - fee),
/// whose derivative P / Q / (1 + dP i / (2 m Q))^2 falls with i; where the boundary ends the rate is (P + P_lo)^2 / 4 P Q,
/// at least P_lo / Q (AM-GM), and the next boundary starts at P_lo or lower. So the real output is concave in x and this is
/// its right-derivative, taken at the swap's integer state (which has paid at least the real cost of every boundary it
/// emptied, so it is never below the real value); 0 when no liquidity is left after x. Same with 2^192 / P for token1 in.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let w = walk(p, s, pool, i, j, x)?;
    let g = (E6 - p.fee) as f64 / 1e6;
    let q = fl(Q96);
    let rate = |zfo: bool, cur: U256, bp: U256, maker: U256, inp: U256| {
        let (pq, d) = if zfo {
            (fl(cur) / q, fl(cur - bp))
        } else {
            (q / fl(cur), fl((Q192 - U256::ONE) / cur + U256::ONE - Q192 / bp))
        };
        let t = d * fl(inp) / (fl(maker) * 2.0 * q);
        g * pq / ((1.0 + t) * (1.0 + t))
    };
    match w.tail {
        Kind::Part { cur, bp, maker, inp } => Some(rate(w.zfo, cur, bp, maker, inp)),
        Kind::Limit => Some(0.0),
        Kind::Full => {
            let bk = Book::new(s, pool.address, w.zfo);
            let Some((_, lp, up)) = bk.next(w.boundary, w.price, false, p.resolution, w.boundary, w.zfo) else { return Some(0.0) };
            let (bp, pr) = if w.zfo { (lp, up.min(w.price)) } else { (up, lp.max(w.price)) };
            let hit = if w.zfo { pr <= LIM0 } else { pr >= LIM1 };
            Some(if hit { 0.0 } else { rate(w.zfo, pr, bp, U256::ONE, U256::ZERO) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_match_boundary_math_constants() {
        assert_eq!(price_at(0), Q96);
        assert_eq!(price_at(MIN_B), uint!(989314_U256));
        assert_eq!(price_at(MAX_B), uint!(1461300573427867316570072651998408279850435624081_U256));
        assert_eq!(price_at(1), uint!(79236085330515764027303304732_U256));
    }
}
