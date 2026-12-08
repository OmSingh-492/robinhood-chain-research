//! Flat-fee Uniswap V3 pools (EIP-1167 clones of UniswapV3Pool 0x2239c6d8.., factory 0xca8152ab.. on Robinhood Chain):
//! the V3 tick walk with no percentage fee (`computeSwapStep(.., 0)`) and a fixed fee in native ETH on every swap:
//! `swap` is payable and requires `msg.value == flatFeeWei` (= fee() microether * 1e12, written once at initialization).
use alloy_primitives::{Address, B256, U256, keccak256, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a tick bitmap). The engine answers words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        self.slot(a, key(k, base))
    }
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

pub struct Params {
    ts: i32,
    flat: U256,
}

// Storage: 1 token0, 2 token1 | fee << 160 | tickSpacing << 184, 4 flatFeeWei, 5 slot0, 9 liquidity,
// 10 feeGrowthGlobalEthX128, 11 protocolEthFees, 14 ticks, 15 tickBitmap.
const SLOT0: u8 = 5;
const LIQ: u8 = 9;
const TICKS: u8 = 14;
const BITMAP: u8 = 15;

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const Q96: U256 = uint!(0x1000000000000000000000000_U256);
const ONE: U256 = U256::ONE;
const M24: U256 = uint!(0xffffff_U256);
const M128: U256 = uint!(0xffffffffffffffffffffffffffffffff_U256);
const M160: U256 = uint!(0xffffffffffffffffffffffffffffffffffffffff_U256);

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

/// keccak256(abi.encode(int256(k), base)): the slot of entry k of the mapping at `base`.
fn key(k: i64, base: U256) -> B256 {
    let kw = if k < 0 { !U256::from(!k as u64) } else { U256::from(k as u64) };
    keccak256([kw.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat())
}

fn at(s: &dyn State, a: Address, k: u8) -> U256 {
    s.slot(a, B256::from(U256::from(k)))
}

fn s24(x: U256) -> i32 {
    ((x.as_limbs()[0] as u32) << 8) as i32 >> 8
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Learned once per pool: the family's own getters (flatFeeWei == fee * 1e12, feeGrowthGlobalEthX128, protocolEthFees)
/// and the Uniswap V3 ones, each equal to the storage word `quote` reads or the engine relies on.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let view = |sig: &str| s.call(a, &keccak256(sig)[..4]).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
    let (w2, flat) = (at(s, a, 2), at(s, a, 4));
    let (fee, ts) = ((w2 >> 160usize) & M24, s24(w2 >> 184usize));
    let ok = p.tokens.len() == 2
        && p.tokens[0] == Address::from_word(at(s, a, 1).into())
        && p.tokens[1] == Address::from_word((w2 & M160).into())
        && ts > 0
        && ts < 16384
        && flat == fee * uint!(1000000000000_U256)
        && view("flatFeeWei()")? == flat
        && view("fee()")? == fee
        && view("tickSpacing()")? == U256::from(ts)
        && view("slot0()")? == at(s, a, SLOT0) & M160
        && view("liquidity()")? == at(s, a, LIQ)
        && view("feeGrowthGlobalEthX128()")? == at(s, a, 10)
        && view("protocolEthFees()")? == at(s, a, 11);
    ok.then_some(Params { ts, flat })
}

/// Wei of native ETH every swap must carry, either direction and any size (`msg.value == flatFeeWei`, else 'FEE'):
/// a cost of each hop through the pool, on top of its gas.
pub fn flat_fee(p: &Params) -> U256 {
    p.flat
}

/// What the engine's native V3 walk needs to price this pool's swap (`walk` is V3's at fee 0; tests/segments.rs): its
/// slot0 word and liquidity, the mapping bases of its ticks and bitmap, its tick spacing. None while locked (every swap
/// reverts). The flat fee is no part of it: a fixed cost of the hop (`flat_fee`).
pub struct View {
    pub s0: U256,
    pub liq: U256,
    pub ticks: U256,
    pub bm: U256,
    pub ts: i32,
}

pub fn native_view(p: &Params, s: &dyn State, pool: &Pool) -> Option<View> {
    let w0 = at(s, pool.address, SLOT0);
    w0.bit(240).then(|| View { s0: w0, liq: at(s, pool.address, LIQ) & M128, ticks: U256::from(TICKS), bm: U256::from(BITMAP), ts: p.ts })
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j] by a call carrying `flat_fee`; None where the swap reverts
/// (x = 0, locked, price already at the limit, liquidity over/underflow) or stops at the executor's price limit
/// (MIN_SQRT_RATIO + 1 / MAX_SQRT_RATIO - 1) before using all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if i + j != 1 || x.is_zero() || x.bit(255) {
        return None;
    }
    walk(p, s, pool.address, i == 0, x, false).map(|w| w.0)
}

/// Supremum of d(out)/d(in) over every input >= x: the curve is concave (no percentage fee; rates only fall along the
/// walk), so the rate at the price where the next unit trades, past any range without liquidity (0 if none is left).
/// The flat fee is no rate: it is `flat_fee` per swap.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    if i + j != 1 || x.bit(255) {
        return None;
    }
    let (_, pr, l) = walk(p, s, pool.address, i == 0, x, true)?;
    if l.is_zero() {
        return (!x.is_zero()).then_some(0.0);
    }
    let r = f64_of(pr) / f64_of(Q96);
    Some(if i == 0 { r * r } else { 1.0 / (r * r) })
}

/// UniswapV3Pool.swap, exact input, feePips 0, at the executor's price limit: (output, final sqrt price, liquidity).
/// With `probe` it goes on through ranges without liquidity after x is used up.
fn walk(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, probe: bool) -> Option<(U256, U256, U256)> {
    let w0 = at(s, a, SLOT0);
    let (mut pr, mut tick) = (w0 & M160, s24(w0 >> 160usize));
    let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
    if !w0.bit(240) || (zf && pr <= limit) || (!zf && pr >= limit) {
        return None;
    }
    let (mut l, mut rem, mut out) = (at(s, a, LIQ) & M128, x, U256::ZERO);
    while (!rem.is_zero() || (probe && l.is_zero())) && pr != limit {
        let (nt, init) = next_tick(p, s, a, tick, zf);
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        let sn = sqrt_at(nt);
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        let (np, ain, aout, fee) = step(pr, tgt, l, rem)?;
        rem -= ain + fee;
        out += aout;
        pr = np;
        if pr == sn {
            if init {
                let net = (s.slot(a, key(nt as i64, U256::from(TICKS))) >> 128usize).to::<u128>() as i128;
                l = add_delta(l, if zf { net.wrapping_neg() } else { net })?;
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    rem.is_zero().then_some((out, pr, l))
}

/// TickBitmap.nextInitializedTickWithinOneWord.
fn next_tick(p: &Params, s: &dyn State, a: Address, tick: i32, lte: bool) -> (i32, bool) {
    let c = tick.div_euclid(p.ts) + !lte as i32;
    let (wp, bp) = (c >> 8, (c & 255) as usize);
    let w = s.word(a, U256::from(BITMAP), wp as i64);
    if lte {
        let m = w & (U256::MAX >> (255 - bp));
        if m.is_zero() { ((c - bp as i32) * p.ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * p.ts, true) }
    } else {
        let m = w & (U256::MAX << bp);
        if m.is_zero() { ((c + (255 - bp as i32)) * p.ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * p.ts, true) }
    }
}

/// LiquidityMath.addDelta on a uint128 ('LS' / 'LA').
fn add_delta(l: U256, d: i128) -> Option<U256> {
    let r = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l + U256::from(d as u128) };
    (r <= M128).then_some(r)
}

/// SwapMath.computeSwapStep, exact input, feePips 0: (next price, in, out, fee). A step that stops short of its target
/// keeps the rounding remainder as fee, so it uses all of `rem`.
fn step(cur: U256, tgt: U256, l: U256, rem: U256) -> Option<(U256, U256, U256, U256)> {
    let zf = cur >= tgt;
    let full = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let next = if rem >= full { tgt } else { next_from_input(cur, l, rem, zf)? };
    let ain = if next == tgt { full } else if zf { amount0(next, cur, l, true)? } else { amount1(cur, next, l, true)? };
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    let fee = if next == tgt { U256::ZERO } else { rem.checked_sub(ain)? };
    Some((next, ain, aout, fee))
}

/// TickMath.getSqrtRatioAtTick.
fn sqrt_at(tick: i32) -> U256 {
    let a = tick.unsigned_abs();
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { ONE << 128usize };
    for (i, c) in K.iter().enumerate() {
        if a & (2 << i) != 0 {
            r = (r * c) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    (r >> 32usize) + U256::from(!(r & U256::from(u32::MAX)).is_zero() as u8)
}

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    let q = a.widening_mul::<256, 4, 512, 8>(b) / alloy_primitives::ruint::Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    Some(if a.mul_mod(b, d).is_zero() { r } else { r.checked_add(ONE)? })
}

fn div_up(a: U256, b: U256) -> U256 {
    a / b + U256::from(!(a % b).is_zero() as u8)
}

/// SqrtPriceMath.getAmount0Delta (reverts on a zero price).
fn amount0(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    if a.is_zero() {
        return None;
    }
    let (n1, n2) = (l << 96usize, b - a);
    Some(if up { div_up(muldiv_up(n1, n2, b)?, a) } else { muldiv(n1, n2, b)? / a })
}

/// SqrtPriceMath.getAmount1Delta.
fn amount1(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    if up { muldiv_up(l, b - a, Q96) } else { muldiv(l, b - a, Q96) }
}

/// SqrtPriceMath.getNextSqrtPriceFromInput (amount > 0, liquidity > 0 here).
fn next_from_input(p: U256, l: U256, x: U256, zf: bool) -> Option<U256> {
    if zf {
        let n1 = l << 96usize;
        if let Some(prod) = x.checked_mul(p)
            && let Some(den) = n1.checked_add(prod)
        {
            return muldiv_up(n1, p, den);
        }
        Some(div_up(n1, (n1 / p).checked_add(x)?))
    } else {
        let q = if x <= M160 { (x << 96usize) / l } else { muldiv(x, Q96, l)? };
        p.checked_add(q).filter(|r| *r <= M160)
    }
}

// ---------- curve: v3forks' proven bound (`path`, `envelope`, `pieces_of`) on this layout, fee floor 0 ----------

/// The walk's steps (bitmap words) and liquid ranges: every word to the price limit (693 a side at tick spacing 10), a deep
/// pool's prefix cut at 48 ranges, as v3forks.
const MAX_STEPS: usize = 8192;
const MAX_SEGS: usize = 48;

type Seg = (U256, U256, U256);

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input x, as (c, r, b, k), c = 0: the
/// fee-free real curve of the exact known prefix of the swap path (every executed step pays at most its range's fee-free
/// output for at least its input: input rounded up, output and the short step's price rounded against the swapper, a short
/// step's remainder kept by the pool), then a range of 2^128 - 1 liquidity to the price limit (`addDelta` keeps liquidity
/// in uint128) where the prefix is cut, nothing where it ends at the limit (the swap stops there and our executor reverts).
/// None: locked, price at the limit, a crossing out of uint128, nothing to pay.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (segs, end) = path(p, s, pool.address, i, j)?;
    envelope(i == 0, &segs, end)
}

/// The same path as output pieces [r, q, k] (v3forks::pieces' contract: at most r z / (1 + r q z) of the share z of the
/// input each takes, and at most k), the first `n` liquid ranges one piece each.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (segs, end) = path(p, s, pool.address, i, j)?;
    pieces_of(i == 0, &segs, end, n)
}

/// Both from one walk.
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (segs, end) = path(p, s, pool.address, i, j)?;
    Some((envelope(i == 0, &segs, end)?, pieces_of(i == 0, &segs, end, n)))
}

/// `walk`'s path for any input: the liquid ranges (from, to, L) in swap order and where the known prefix ends (None: the limit).
fn path(p: &Params, s: &dyn State, a: Address, i: usize, j: usize) -> Option<(Vec<Seg>, Option<U256>)> {
    if i + j != 1 {
        return None;
    }
    let zf = i == 0;
    let w0 = at(s, a, SLOT0);
    let (mut cur, mut tick) = (w0 & M160, s24(w0 >> 160usize));
    let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
    if !w0.bit(240) || (zf && cur <= limit) || (!zf && cur >= limit) {
        return None;
    }
    let (mut l, mut segs, mut steps) = (at(s, a, LIQ) & M128, Vec::<Seg>::new(), 0);
    let end = loop {
        if cur == limit {
            break None;
        }
        if steps >= MAX_STEPS || segs.len() >= MAX_SEGS {
            break Some(cur);
        }
        steps += 1;
        let (nt, init) = next_tick(p, s, a, tick, zf);
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        let sn = sqrt_at(nt);
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        if (zf && tgt > cur) || (!zf && tgt < cur) {
            return None;
        }
        if !l.is_zero() && tgt != cur {
            match segs.last_mut() {
                Some(e) if e.2 == l && e.1 == cur => e.1 = tgt,
                _ => segs.push((cur, tgt, l)),
            }
        }
        cur = tgt;
        if cur == sn {
            if init {
                let net = (s.slot(a, key(nt as i64, U256::from(TICKS))) >> 128usize).to::<u128>() as i128;
                l = add_delta(l, if zf { net.wrapping_neg() } else { net })?;
            }
            tick = if zf { nt - 1 } else { nt };
        }
    };
    Some((segs, end))
}

fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    let top = (n >> s).to::<u64>();
    (top + (n != U256::from(top) << s) as u64) as f64 * f64::from_bits((1023 + s as u64) << 52)
}

fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    (n >> s).to::<u64>() as f64 * f64::from_bits((1023 + s as u64) << 52)
}

fn up(x: f64) -> f64 {
    if x == 0.0 { 0.0 } else { x.next_up() }
}

fn dn(x: f64) -> f64 {
    if x == 0.0 { 0.0 } else { x.next_down() }
}

/// Outward interval [lo, hi] around an exact real; NaN means unknown and fails every later comparison.
#[derive(Clone, Copy)]
struct Iv(f64, f64);

const NAN2: Iv = Iv(f64::NAN, f64::NAN);

impl Iv {
    fn n(x: U256) -> Iv {
        Iv(fdn(x), fup(x))
    }
    fn p(x: f64) -> Iv {
        Iv(x, x)
    }
    fn add(self, o: Iv) -> Iv {
        Iv(dn(self.0 + o.0), up(self.1 + o.1))
    }
    fn sub(self, o: Iv) -> Iv {
        Iv(dn(self.0 - o.1), up(self.1 - o.0))
    }
    fn hull(c: [f64; 4]) -> Iv {
        if c.iter().any(|v| v.is_nan()) {
            return NAN2;
        }
        Iv(dn(c.iter().copied().fold(f64::INFINITY, f64::min)), up(c.iter().copied().fold(f64::NEG_INFINITY, f64::max)))
    }
    // a nonzero product or quotient rounded to zero is unknown
    fn mul(self, o: Iv) -> Iv {
        let ab = [(self.0, o.0), (self.0, o.1), (self.1, o.0), (self.1, o.1)];
        let c = ab.map(|(a, b)| a * b);
        if ab.iter().zip(c).any(|(&(a, b), v)| v == 0.0 && a != 0.0 && b != 0.0) {
            return NAN2;
        }
        Iv::hull(c)
    }
    fn div(self, o: Iv) -> Iv {
        if !(o.0 > 0.0) {
            return NAN2;
        }
        let ab = [(self.0, o.0), (self.0, o.1), (self.1, o.0), (self.1, o.1)];
        let c = ab.map(|(a, b)| a / b);
        if ab.iter().zip(c).any(|(&(a, _), v)| v == 0.0 && a != 0.0) {
            return NAN2;
        }
        Iv::hull(c)
    }
}

/// One Moebius piece of the real reference curve: origins (x, f), rate rho, curvature beta, gross length t.
struct Pc {
    x: Iv,
    f: Iv,
    rho: Iv,
    beta: Iv,
    t: Iv,
}

/// W(z) = W0 + W1 z + W2 z^2 >= 0 on [0, t] (z = input past the piece origin) iff H(r, b) >= the piece, from outward intervals.
fn certify(c: &Pc, d: Iv, r: f64, b: f64) -> bool {
    let (rv, bv) = (Iv::p(r), Iv::p(b));
    let a = c.f.mul(c.beta).add(c.rho);
    let w0 = d.sub(bv.mul(c.x).mul(c.f));
    let w1 = rv.sub(c.rho).add(c.beta.mul(d)).sub(bv.mul(c.f.add(c.x.mul(a))));
    let w2 = rv.mul(c.beta).sub(bv.mul(a));
    let wt = w0.add(c.t.mul(w1.add(c.t.mul(w2))));
    let ends = w0.0 >= 0.0 && wt.0 >= 0.0;
    if w2.1 <= 0.0 {
        ends
    } else if w2.0 >= 0.0 && w1.0 >= 0.0 {
        w0.0 >= 0.0
    } else if w2.0 >= 0.0 && w1.add(Iv::p(2.0).mul(w2).mul(c.t)).1 <= 0.0 {
        wt.0 >= 0.0
    } else {
        w2.0 > 0.0 && ends && Iv::p(4.0).mul(w2).mul(w0).sub(w1.mul(w1)).0 >= 0.0
    }
}

/// v3forks::envelope with retained fraction 1 and the finite tail: per range F(z) = y + rho z / (1 + beta z) (rho the rate
/// P^2 / Q^2 or Q^2 / P^2 where the swap enters it, beta = 1 / (L u)); r the largest rate, b the largest curvature
/// certified under every piece, k the output capacity (the prefix plus, where cut, the deepest range a pool can hold).
fn envelope(zf: bool, segs: &[Seg], end: Option<U256>) -> Option<(f64, f64, f64, f64)> {
    let q = Iv::p(2f64.powi(96));
    let (mut pcs, mut x, mut f) = (Vec::new(), Iv::p(0.0), Iv::p(0.0));
    for &(p, t, l) in segs {
        let (pp, tt, ll, dd) = (Iv::n(p), Iv::n(t), Iv::n(l), Iv::n(p.abs_diff(t)));
        let (i, j, rho, beta) = if zf {
            (ll.mul(q).mul(dd).div(pp.mul(tt)), ll.mul(dd).div(q), pp.mul(pp).div(q.mul(q)), pp.div(ll.mul(q)))
        } else {
            (ll.mul(dd).div(q), ll.mul(q).mul(dd).div(pp.mul(tt)), q.mul(q).div(pp.mul(pp)), q.div(ll.mul(pp)))
        };
        pcs.push(Pc { x, f, rho, beta, t: i });
        x = x.add(i);
        f = f.add(j);
    }
    let mut cap = f;
    match end {
        None if pcs.is_empty() => return None,
        None => {}
        Some(s) => {
            let (ss, m) = (Iv::n(s), Iv::n(M128));
            let (rho, beta, y, z) = if zf {
                let ds = Iv::n(s.checked_sub(MIN_SQRT)?);
                (ss.mul(ss).div(q.mul(q)), ss.div(m.mul(q)), m.mul(ds).div(q), m.mul(q).mul(ds).div(ss.mul(Iv::n(MIN_SQRT))))
            } else {
                let ds = Iv::n(MAX_SQRT.checked_sub(s)?);
                (q.mul(q).div(ss.mul(ss)), q.div(m.mul(ss)), m.mul(q).mul(ds).div(ss.mul(Iv::n(MAX_SQRT))), m.mul(ds).div(q))
            };
            pcs.push(Pc { x, f, rho, beta, t: z });
            cap = f.add(y);
        }
    }
    let r = pcs.iter().map(|c| c.rho.1).fold(0.0, f64::max);
    let k = up(cap.1);
    if !(r.is_finite() && r > 0.0 && k >= 0.0) {
        return None;
    }
    // cancellation-free deficit d = r x - f at each piece origin (all terms nonnegative since r >= rho)
    let rv = Iv::p(r);
    let (mut d, mut ds) = (Iv::p(0.0), Vec::new());
    for c in &pcs {
        ds.push(d);
        let a = rv.sub(c.rho);
        let a = Iv(a.0.max(0.0), a.1);
        d = d.add(a.mul(c.t)).add(c.rho.mul(c.beta).mul(c.t).mul(c.t).div(Iv::p(1.0).add(c.beta.mul(c.t))));
    }
    // the largest feasible b: minimum of phi at both ends and at the interior critical point of every piece
    let mid = |v: Iv| (v.0 + v.1) / 2.0;
    let mut b0 = f64::INFINITY;
    for (c, d) in pcs.iter().zip(&ds) {
        let (xx, ff, rho, be, t, dd) = (mid(c.x), mid(c.f), mid(c.rho), mid(c.beta), mid(c.t), mid(*d));
        let a = ff * be + rho;
        let phi = |z: f64| (dd + ((r - rho) + be * dd) * z + r * be * z * z) / ((xx + z) * (ff + a * z));
        if xx > 0.0 || ff > 0.0 {
            b0 = b0.min(phi(0.0));
        } else if r <= rho {
            b0 = b0.min(be);
        }
        b0 = b0.min(phi(t));
        let sq = (r * rho).sqrt();
        if a != sq {
            let zc = (sq * xx - ff) / (a - sq);
            if zc > 0.0 && zc < t {
                b0 = b0.min(phi(zc));
            }
        }
    }
    let ok = |b: f64| pcs.iter().zip(&ds).all(|(c, d)| certify(c, *d, r, b));
    let b = if b0.is_finite() && b0 > 0.0 {
        [0.0, 2f64.powi(-40), 2f64.powi(-34), 2f64.powi(-28), 2f64.powi(-22), 2f64.powi(-16), 2f64.powi(-10), 2f64.powi(-6)].iter().map(|s| dn(b0 * (1.0 - s))).find(|&b| b >= 0.0 && ok(b)).unwrap_or(0.0)
    } else {
        0.0
    };
    (b.is_finite() && b >= 0.0).then_some((0.0, r, b, k))
}

/// v3forks::pieces_of with retained fraction 1 and the finite tail: the first `n` ranges one piece each (rate up where the
/// swap enters, curvature of its own liquidity down, what it holds up), the rest in groups of 2, 4, 8, ... at the group's
/// largest liquidity from where the swap enters it; where the prefix is cut, a tail of 2^128 - 1 liquidity, no cap.
fn pieces_of(zf: bool, segs: &[Seg], end: Option<U256>, n: usize) -> Option<Vec<[f64; 3]>> {
    if end.is_none() && segs.is_empty() {
        return None;
    }
    let q = Iv::p(2f64.powi(96));
    let rq = |s: U256, l: Iv| {
        let ss = Iv::n(s);
        if zf { (ss.mul(ss).div(q.mul(q)).1, q.div(l.mul(ss)).0) } else { (q.mul(q).div(ss.mul(ss)).1, ss.div(l.mul(q)).0) }
    };
    let hold = |&(a, b, l): &Seg| {
        let (ll, dd) = (Iv::n(l), Iv::n(a.abs_diff(b)));
        if zf { ll.mul(dd).div(q).1 } else { ll.mul(q).mul(dd).div(Iv::n(a).mul(Iv::n(b))).1 }
    };
    let (mut out, mut at, mut size) = (Vec::<[f64; 3]>::new(), 0, 1);
    while at < segs.len() {
        let gr = &segs[at..(at + size).min(segs.len())];
        let (r, c) = rq(gr[0].0, Iv::n(gr.iter().map(|x| x.2).max()?));
        out.push([r, c, gr.iter().map(hold).fold(0.0, |a, k| up(a + k))]);
        (at, size) = (at + gr.len(), if out.len() < n { 1 } else { 2 * size });
    }
    if let Some(from) = end {
        let (r, c) = rq(from, Iv::n(M128));
        out.push([r, c, f64::INFINITY]);
    }
    out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0).then_some(out)
}
