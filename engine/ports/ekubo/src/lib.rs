//! Ekubo core swap (exact input) for concentrated-liquidity and stableswap/full-range pools (bit-exact), run as
//! lock() -> swap_6269342730 with skipAhead 0x7fffffff. Pools whose extension hooks the swap are not ported.
//! Source: the Sourcify-verified Core (EkuboProtocol/evm-contracts src/Core.sol, solc 0.8.33): swap_6269342730,
//! math/{sqrtRatio,ticks,delta,fee,tickBitmap}.sol, types/{sqrtRatio,poolState,poolConfig,swapParameters}.sol,
//! libraries/CoreStorageLayout.sol.
use alloy_primitives::{Address, B256, U256, keccak256, ruint::Uint};

type U512 = Uint<512, 8>;

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

/// `address` is the Core; `id` is the PoolId (keccak256 of token0, token1, config); `tokens` are sorted (token0, token1).
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Pool config (fee, type) and the storage bases of its state, tick bitmaps and tick infos.
pub struct Params {
    fee: u64,
    kind: Kind,
    id: U256,
    bitmaps: U256,
    ticks: U256,
}

/// Concentrated liquidity (tick spacing, liquidity from the tick bitmaps) or stableswap (all liquidity active between
/// `lower` and `upper`, a full-range pool when `full`).
#[derive(Clone, Copy)]
enum Kind {
    Cl(u32),
    Stable { full: bool, lower: i32, upper: i32 },
}

const MIN_TICK: i32 = -88722835;
const MAX_TICK: i32 = 88722835;
const MIN_RAW: u128 = 4611797791050542631; // MIN_SQRT_RATIO
const MAX_RAW: u128 = 79227682466138141934206691491; // MAX_SQRT_RATIO
const MAX96: u128 = (1 << 96) - 1; // SqrtRatio sentinel for "beyond the container": always hits the limit
const BIT_MASK: u128 = 3 << 94; // region bits of the compressed SqrtRatio
const BITMAP_INDEX_OFFSET: i64 = 89421695;
const FPL_TICKS: &str = "435a5eb89a296820174331cf5a3902d9fca683928d56726d8e7acd6efb28c568"; // CoreStorageLayout.TICKS_OFFSET
const FPL_BITMAPS: &str = "3def450d0010a2fef515ce5eba4b363b5a0f42fdd4c53e1c737975db05a2e3a5"; // BITMAPS_OFFSET

// (bit of |tick|, Q128 multiplier), in the order of tickToSqrtRatio; generated from math/ticks.sol.
const TICK_MULS: [(u32, u128); 26] = [
    (0x2, 0xffffef390978c398134b4ff3764fe410),
    (0x4, 0xffffde72140b00a354bd3dc828e976c9),
    (0x8, 0xffffbce42c7be6c998ad6318193c0b18),
    (0x10, 0xffff79c86a8f6150a32d9778eceef97c),
    (0x20, 0xfffef3911b7cff24ba1b3dbb5f8f5974),
    (0x40, 0xfffde72350725cc4ea8feece3b5f13c8),
    (0x80, 0xfffbce4b06c196e9247ac87695d53c60),
    (0x100, 0xfff79ca7a4d1bf1ee8556cea23cdbaa5),
    (0x200, 0xffef3995a5b6a6267530f207142a5764),
    (0x400, 0xffde7444b28145508125d10077ba83b8),
    (0x800, 0xffbceceeb791747f10df216f2e53ec57),
    (0x1000, 0xff79eb706b9a64c6431d76e63531e929),
    (0x2000, 0xfef41d1a5f2ae3a20676bec6f7f9459a),
    (0x4000, 0xfde95287d26d81bea159c37073122c73),
    (0x8000, 0xfbd701c7cbc4c8a6bb81efd232d1e4e7),
    (0x10000, 0xf7bf5211c72f5185f372aeb1d48f937e),
    (0x20000, 0xefc2bf59df33ecc28125cf78ec4f167f),
    (0x40000, 0xe08d35706200796273f0b3a981d90cfd),
    (0x80000, 0xc4f76b68947482dc198a48a54348c4ed),
    (0x100000, 0x978bcb9894317807e5fa4498eee7c0fa),
    (0x200000, 0x59b63684b86e9f486ec54727371ba6ca),
    (0x400000, 0x1f703399d88f6aa83a28b22d4a1f56e3),
    (0x800000, 0x3dc5dac7376e20fc8679758d1bcdcfc),
    (0x1000000, 0xee7e32d61fdb0a5e622b820f681d0),
    (0x2000000, 0xde2ee4bc381afa7089aa84bb66),
    (0x4000000, 0xc0d55d4d7152c25fb139),
];


const B0: u128 = 0x8637b66cd638344daef276cd7c5; // ratio multiplier for bit 0 of |tick|

fn bitmaps_off() -> U256 {
    U256::from_str_radix(FPL_BITMAPS, 16).unwrap()
}

fn ticks_off() -> U256 {
    U256::from_str_radix(FPL_TICKS, 16).unwrap()
}

fn sl(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k.to_be_bytes::<32>()))
}

fn tick_off(t: i32) -> U256 {
    if t < 0 { U256::ZERO.wrapping_sub(U256::from(t.unsigned_abs())) } else { U256::from(t as u32) }
}

fn big(x: U256) -> U512 {
    let mut l = [0u64; 8];
    l[..4].copy_from_slice(x.as_limbs());
    U512::from_limbs(l)
}

fn fit128(x: U512) -> Option<u128> {
    let l = x.as_limbs();
    (l[2..].iter().all(|&v| v == 0)).then(|| l[0] as u128 | (l[1] as u128) << 64)
}

fn to_f64(x: U256) -> f64 {
    let l = x.as_limbs();
    l[0] as f64 + l[1] as f64 * 2f64.powi(64) + l[2] as f64 * 2f64.powi(128) + l[3] as f64 * 2f64.powi(192)
}

/// SqrtRatio (compressed 96 bits) -> 64.128 fixed point (toFixed).
fn to_fixed(r: u128) -> U256 {
    let shift = 2 + ((r & BIT_MASK) >> 89) as usize;
    U256::from(r & !BIT_MASK) << shift
}

/// 64.128 fixed point -> compressed SqrtRatio, rounded up or down to its 94-bit mantissa (toSqrtRatio).
fn to_raw(f: U256, up: bool) -> Option<u128> {
    let pad = |k: usize| if up { (U256::from(1u8) << k) - U256::from(1u8) } else { U256::ZERO };
    let v = f.checked_add(pad(2))?;
    if v < U256::from(1u8) << 96 {
        return Some((v >> 2usize).to::<u128>());
    }
    let v = f.checked_add(pad(34))?;
    if v < U256::from(1u8) << 128 {
        return Some((1u128 << 94) | (v >> 34usize).to::<u128>());
    }
    let v = f.checked_add(pad(66))?;
    if v < U256::from(1u8) << 160 {
        return Some((1u128 << 95) | (v >> 66usize).to::<u128>());
    }
    let v = f.checked_add(pad(98))?;
    if v < U256::from(1u8) << 192 {
        return Some((3u128 << 94) | (v >> 98usize).to::<u128>());
    }
    None
}

/// tickToSqrtRatio: sqrt(1.000001^tick) as a compressed SqrtRatio.
fn tick_to_raw(tick: i32) -> Option<u128> {
    let t = tick.unsigned_abs();
    if t > MAX_TICK as u32 {
        return None;
    }
    let mut r: U256 = if t & 1 != 0 { (U256::from(1u8) << 128usize) - U256::from(B0) } else { U256::from(1u8) << 128usize };
    for (bit, m) in TICK_MULS {
        if t & bit != 0 {
            r = r.wrapping_mul(U256::from(m)) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    to_raw(r, false)
}

/// Compressed SqrtRatio of a tick (what initializePool stores); None outside [MIN_TICK, MAX_TICK].
pub fn tick_to_sqrt_ratio(tick: i32) -> Option<u128> {
    tick_to_raw(tick)
}

/// Bitmap word and bit index of a tick (floor division by spacing, offset so that every tick is positive).
fn word_index(tick: i64, spacing: u32) -> (u64, u32) {
    let raw = tick.div_euclid(spacing as i64) + BITMAP_INDEX_OFFSET;
    ((raw >> 8) as u64, (raw & 255) as u32)
}

fn tick_of(word: u64, index: u32, spacing: u32) -> i32 {
    let raw = ((word << 8) + index as u64) as i64;
    ((raw - BITMAP_INDEX_OFFSET) * spacing as i64) as i32
}

/// Bitmap.geSetBit: lowest set bit at or above `i`, one-based (0 if none).
fn ge_set_bit(bm: U256, i: u32) -> u32 {
    let m = bm & !((U256::from(1u8) << i as usize) - U256::from(1u8));
    if m.is_zero() { 0 } else { m.trailing_zeros() as u32 + 1 }
}

/// Bitmap.leSetBit: highest set bit at or below `i`, one-based (0 if none).
fn le_set_bit(bm: U256, i: u32) -> u32 {
    let m = if i == 255 { bm } else { bm & ((U256::from(1u8) << (i as usize + 1)) - U256::from(1u8)) };
    m.bit_len() as u32
}

/// One bitmap word of findNextInitializedTick (`up`) or findPrevInitializedTick from `tick`: the initialized tick found
/// in it, else the word's last tick that way.
fn word_tick(s: &dyn State, a: Address, p: &Params, sp: u32, tick: i32, up: bool) -> (i32, bool) {
    let (w, i) = word_index(tick as i64 + if up { sp as i64 } else { 0 }, sp);
    let bm = sl(s, a, p.bitmaps.wrapping_add(U256::from(w)));
    let n = if up { ge_set_bit(bm, i) } else { le_set_bit(bm, i) };
    if n != 0 { (tick_of(w, n - 1, sp), true) } else { (tick_of(w, if up { 255 } else { 0 }, sp), false) }
}

/// findNextInitializedTick with unlimited skipAhead (the executor passes 0x7fffffff).
fn next_tick(s: &dyn State, a: Address, p: &Params, sp: u32, tick: i32) -> (i32, bool) {
    let mut t = tick;
    loop {
        let (nt, init) = word_tick(s, a, p, sp, t, true);
        if init {
            return (nt, true);
        }
        if nt >= MAX_TICK {
            return (MAX_TICK, false);
        }
        t = nt;
    }
}

/// findPrevInitializedTick with unlimited skipAhead.
fn prev_tick(s: &dyn State, a: Address, p: &Params, sp: u32, tick: i32) -> (i32, bool) {
    let mut t = tick;
    loop {
        let (nt, init) = word_tick(s, a, p, sp, t, false);
        if init {
            return (nt, true);
        }
        if nt <= MIN_TICK {
            return (MIN_TICK, false);
        }
        t = nt - 1;
    }
}

/// liquidityDelta of an initialized tick: the low 128 bits of its TickInfo word, signed.
fn liq_delta(s: &dyn State, a: Address, p: &Params, tick: i32) -> i128 {
    let v = sl(s, a, p.ticks.wrapping_add(tick_off(tick)));
    (v & U256::from(u128::MAX)).to::<u128>() as i128
}

/// computeFee: ceil(amount * fee / 2^64).
fn compute_fee(amount: U256, fee: u64) -> U256 {
    (amount * U256::from(fee) + U256::from(u64::MAX)) >> 64usize
}

/// amountBeforeFee: ceil(after * 2^64 / (2^64 - fee)); None when it does not fit 128 bits (revert).
fn before_fee(after: U256, fee: u64) -> Option<U256> {
    let v = after << 64usize;
    let d = (U256::from(1u8) << 64usize) - U256::from(fee);
    let q = v / d + U256::from((v % d != U256::ZERO) as u8);
    (q.bit_len() <= 128).then_some(q)
}

fn sorted(a: U256, b: U256) -> (U256, U256) {
    if a <= b { (a, b) } else { (b, a) }
}

/// amount0DeltaSorted: L * 2^128 * (hi - lo) / (hi * lo), floor or ceil (the Solidity two-step division is equal).
fn amount0(lo: U256, hi: U256, liq: u128, up: bool) -> Option<u128> {
    let num = (big(U256::from(liq)) << 128usize) * big(hi - lo);
    let den = big(hi) * big(lo);
    let q = num / den;
    let q = if up && !(num % den).is_zero() { q + U512::from(1u8) } else { q };
    fit128(q)
}

/// amount1DeltaSorted: (hi - lo) * L / 2^128, floor or ceil.
fn amount1(lo: U256, hi: U256, liq: u128, up: bool) -> Option<u128> {
    let num = big(hi - lo) * big(U256::from(liq));
    let q = num >> 128usize;
    let r = num & ((U512::from(1u8) << 128usize) - U512::from(1u8));
    let q = if up && !r.is_zero() { q + U512::from(1u8) } else { q };
    fit128(q)
}

/// nextSqrtRatioFromAmount0 for exact input (price moves down); amount 0 keeps the price.
fn from_amount0(sq: u128, liq: u128, amount: U256) -> Option<u128> {
    if amount.is_zero() {
        return Some(sq);
    }
    let l = U256::from(liq) << 128usize;
    let f = to_fixed(sq);
    let den = l / f + amount;
    let r = l / den + U256::from((l % den != U256::ZERO) as u8);
    to_raw(r, true)
}

/// nextSqrtRatioFromAmount1 for exact input (price moves up). Overflow returns the sentinel that hits any limit.
fn from_amount1(sq: u128, liq: u128, amount: U256) -> Option<u128> {
    let f = to_fixed(sq);
    let q = (amount << 128usize) / U256::from(liq);
    let Some(sum) = f.checked_add(q) else { return Some(MAX96) };
    if sum > (U256::from(1u8) << 192) - U256::from(1u8) {
        return Some(MAX96);
    }
    to_raw(sum, false)
}

/// The exact-input swap of Core.swap_6269342730 from a pool in state `(sq, tick, liq)`. `Some((out, final sqrt, live))` only
/// when all of `x` is consumed (the output may be 0 when the input is all fee); `cross` collects the input at which each initialized
/// tick is crossed. `probe` (slope only: quote must not read more than the swap) goes on with zero input over ranges without
/// liquidity, so the final price is the first liquid one; `live` = some liquidity is left there.
fn walk(p: &Params, s: &dyn State, a: Address, i: usize, j: usize, x: U256, mut cross: Option<&mut Vec<U256>>, probe: bool) -> Option<(U256, u128, bool)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit_len() > 127 {
        return None;
    }
    let zf = i == 0;
    let st = sl(s, a, p.id);
    if st.is_zero() {
        return None;
    }
    let mut sq = (st >> 160usize).to::<u128>();
    let mut tick = ((st >> 128usize) & U256::from(u32::MAX)).to::<u32>() as i32;
    let mut liq = (st & U256::from(u128::MAX)).to::<u128>();
    let limit = if zf { MIN_RAW } else { MAX_RAW };
    let up = !zf;
    if (limit < sq) == up {
        return None;
    }
    let (mut rem, mut out) = (x, U256::ZERO);
    let idle = |tick: i32, liq: u128| liq == 0 || matches!(p.kind, Kind::Stable { full: false, lower, upper } if tick < lower || tick >= upper);
    for _ in 0..100_000 {
        if sq == limit || (rem.is_zero() && !(probe && idle(tick, liq))) {
            break;
        }
        let (nt, init, step) = match p.kind {
            Kind::Cl(sp) => {
                let (nt, init) = if up { next_tick(s, a, p, sp, tick) } else { prev_tick(s, a, p, sp, tick) };
                (nt, init, liq)
            }
            Kind::Stable { full: true, .. } => (if up { MAX_TICK } else { MIN_TICK }, false, liq),
            Kind::Stable { lower, upper, .. } if tick >= lower && tick < upper => (if up { upper } else { lower }, false, liq),
            Kind::Stable { lower, .. } if tick < lower => if up { (lower, false, 0) } else { (MIN_TICK, false, 0) },
            Kind::Stable { upper, .. } => if up { (MAX_TICK, false, 0) } else { (upper, false, 0) },
        };
        let nsq = tick_to_raw(nt)?;
        let lim = if up { nsq.min(limit) } else { nsq.max(limit) };
        let next = if step == 0 {
            lim
        } else {
            let impact = rem - compute_fee(rem, p.fee);
            let from = if zf { from_amount0(sq, step, impact)? } else { from_amount1(sq, step, impact)? };
            let hit = if up { from > lim } else { from < lim };
            if hit {
                let (lo, hi) = sorted(to_fixed(lim), to_fixed(sq));
                let (spec, calc) = if zf {
                    (amount0(lo, hi, step, true)?, amount1(lo, hi, step, false)?)
                } else {
                    (amount1(lo, hi, step, true)?, amount0(lo, hi, step, false)?)
                };
                rem = rem.checked_sub(before_fee(U256::from(spec), p.fee)?)?;
                out += U256::from(calc);
                lim
            } else if from != sq {
                let (lo, hi) = sorted(to_fixed(from), to_fixed(sq));
                let calc = if zf { amount1(lo, hi, step, false)? } else { amount0(lo, hi, step, false)? };
                out += U256::from(calc);
                rem = U256::ZERO;
                from
            } else {
                rem = U256::ZERO;
                sq
            }
        };
        if next == nsq {
            sq = next;
            tick = if up { nt } else { nt - 1 };
            if init {
                let d = liq_delta(s, a, p, nt);
                liq = liq.wrapping_add_signed(if up { d } else { d.wrapping_neg() });
                if let Some(v) = cross.as_deref_mut() {
                    v.push(x - rem);
                }
            }
        } else if sq != next {
            sq = next; // only after the loop's exit conditions: nothing more is consumed from here
        }
    }
    if !rem.is_zero() {
        return None;
    }
    // Core clamps calculatedAmount to int128.min (observed on chain: an output above 2^127 is paid as 2^127)
    Some((out.min(U256::from(1u8) << 127usize), sq, sq != limit && !idle(tick, liq)))
}

/// The first price with active liquidity in the swap direction, as `walk` reaches it with no input left (idle ranges
/// crossed at no cost): the current one where liquidity is active. None at the limit or with none that way.
fn first_liquid(p: &Params, s: &dyn State, a: Address, zf: bool) -> Option<u128> {
    let st = sl(s, a, p.id);
    if st.is_zero() {
        return None;
    }
    let (mut sq, mut tick, mut liq) = ((st >> 160usize).to::<u128>(), ((st >> 128usize) & U256::from(u32::MAX)).to::<u32>() as i32, (st & U256::from(u128::MAX)).to::<u128>());
    let (limit, up) = (if zf { MIN_RAW } else { MAX_RAW }, !zf);
    if (limit < sq) == up {
        return None;
    }
    let idle = |tick: i32, liq: u128| liq == 0 || matches!(p.kind, Kind::Stable { full: false, lower, upper } if tick < lower || tick >= upper);
    for _ in 0..100_000 {
        if sq == limit {
            return None;
        }
        if !idle(tick, liq) {
            return Some(sq);
        }
        let (nt, init) = match p.kind {
            Kind::Cl(sp) => if up { next_tick(s, a, p, sp, tick) } else { prev_tick(s, a, p, sp, tick) },
            Kind::Stable { full: true, .. } => (if up { MAX_TICK } else { MIN_TICK }, false),
            Kind::Stable { lower, upper, .. } if tick >= lower && tick < upper => (if up { upper } else { lower }, false),
            Kind::Stable { lower, .. } if tick < lower => (if up { lower } else { MIN_TICK }, false),
            Kind::Stable { upper, .. } => (if up { MAX_TICK } else { upper }, false),
        };
        let nsq = tick_to_raw(nt)?;
        let lim = if up { nsq.min(limit) } else { nsq.max(limit) };
        if lim == nsq {
            sq = nsq;
            tick = if up { nt } else { nt - 1 };
            if init {
                let d = liq_delta(s, a, p, nt);
                liq = liq.wrapping_add_signed(if up { d } else { d.wrapping_neg() });
            }
        } else {
            sq = lim;
        }
    }
    None
}

/// The liquid ranges a swap meets in order from the current price, each (entry, exit, liquidity) with the sqrt ratios in
/// 2^128 fixed point; ranges without liquidity are crossed at no cost and left out. At most 64 steps of the tick
/// structure (a bitmap word or an initialized tick each; a stableswap range's ends): with them the sqrt ratio the walk
/// stopped at, short of whatever lies beyond (None: it reached the price limit, nothing does). None where `walk` is for
/// every input, and where a step would move the price against the swap.
fn ladder(p: &Params, s: &dyn State, a: Address, zf: bool) -> Option<(Vec<(U256, U256, u128)>, Option<U256>)> {
    let st = sl(s, a, p.id);
    let (mut sq, mut tick, mut liq) = ((st >> 160usize).to::<u128>(), ((st >> 128usize) & U256::from(u32::MAX)).to::<u32>() as i32, (st & U256::from(u128::MAX)).to::<u128>());
    let (limit, up) = (if zf { MIN_RAW } else { MAX_RAW }, !zf);
    if st.is_zero() || (limit < sq) == up || to_fixed(sq).is_zero() {
        return None;
    }
    let mut v = vec![];
    for _ in 0..64 {
        if sq == limit {
            break;
        }
        let (nt, init, step) = match p.kind {
            Kind::Cl(sp) => {
                let (nt, init) = word_tick(s, a, p, sp, tick, up);
                // (the end of a bitmap word inside a range: nothing changes there)
                if !init && nt > MIN_TICK && nt < MAX_TICK {
                    tick = if up { nt } else { nt - 1 };
                    continue;
                }
                (if init { nt } else if up { MAX_TICK } else { MIN_TICK }, init, liq)
            }
            Kind::Stable { full: true, .. } => (if up { MAX_TICK } else { MIN_TICK }, false, liq),
            Kind::Stable { lower, upper, .. } if tick >= lower && tick < upper => (if up { upper } else { lower }, false, liq),
            Kind::Stable { lower, .. } if tick < lower => (if up { lower } else { MIN_TICK }, false, 0),
            Kind::Stable { upper, .. } => (if up { MAX_TICK } else { upper }, false, 0),
        };
        let nsq = tick_to_raw(nt)?;
        let lim = if up { nsq.min(limit) } else { nsq.max(limit) };
        let (f, t) = (to_fixed(sq), to_fixed(lim));
        if if up { t < f } else { t > f } {
            return None;
        }
        if step != 0 && t != f {
            v.push((f, t, step));
        }
        sq = lim;
        if lim == nsq {
            tick = if up { nt } else { nt - 1 };
            if init {
                let d = liq_delta(s, a, p, nt);
                liq = liq.wrapping_add_signed(if up { d } else { d.wrapping_neg() });
            }
        }
    }
    Some((v, (sq != limit).then(|| to_fixed(sq))))
}

/// The least f64 at or above n.
fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let sh = b - 53;
    let top = (n >> sh).to::<u64>();
    (top + (n != U256::from(top) << sh) as u64) as f64 * f64::from_bits((1023 + sh as u64) << 52)
}

/// The greatest f64 at or below n.
fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let sh = b - 53;
    (n >> sh).to::<u64>() as f64 * f64::from_bits((1023 + sh as u64) << 52)
}

/// Rate g u^2 (rounded up) and curvature 1 / (l u) (down) of liquidity `l` entered at the sqrt ratio `f` (2^128 fixed
/// point): u = P for token0 in, 1 / P for token1 in (P = f / 2^128), g = 1 - fee / 2^64 the share of the input kept.
fn rq(p: &Params, zf: bool, f: U256, l: u128) -> (f64, f64) {
    let (lo, hi, l) = (fdn(f) / 2f64.powi(128), fup(f) / 2f64.powi(128), fup(U256::from(l)));
    let keep = (1.0 - (p.fee as f64 / 2f64.powi(64)).next_down()).next_up();
    if zf { ((keep * (hi * hi).next_up()).next_up(), (1.0 / (l * hi).next_up()).next_down()) } else { ((keep / (lo * lo).next_down()).next_up(), (lo / l).next_down()) }
}

/// Proven bound out <= r x over every input (E10 form; review 2026-11-07): concentrated-liquidity output is concave in the
/// input (each range's curve, prices only worsening along the walk, idle ranges crossed at no output, outputs rounded
/// down), so the marginal at no input at the first liquid price bounds every later one: (1 - f) P^2 token0 in, (1 - f) / P^2
/// token1 in (P the sqrt ratio / 2^128, f = fee / 2^64), rounded up. (0, r, 0, inf): the engine caps it.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let f = to_fixed(first_liquid(p, s, pool.address, i == 0)?);
    let r = rq(p, i == 0, f, 1).0;
    (r.is_finite() && r > 0.0 && !f.is_zero()).then_some((0.0, r, 0.0, f64::INFINITY))
}

/// Output pieces (the engine's M2-PROOF.md E12, c = 0): for every input `quote` executes, the output is at most the sum,
/// over some split of the input among the pieces (r, q, k), of min(r z / (1 + r q z), k) at each one's share z.
/// `ladder`'s first `n` liquid ranges are one piece each: entered at u (the square root of the fee-free rate) with
/// liquidity L and left at v, a range pays L (u - u') for the fee-free input w that moves u to u' = 1 / (1 / u + w / L),
/// which is r z / (1 + r q z) at z = w / g with r = g u^2, q = 1 / (L u), and at most k = L (u - v). The swap takes the
/// fee from the input rounded up (`compute_fee`, `before_fee`: w <= g z), rounds a step's input up and its output and
/// price move down, and clamps the sum. The ranges after them are pieces in groups of 2, 4, 8, ...: the same from where
/// the swap enters the group with the largest liquidity in it (its prices are no better and 1 / u grows by at least
/// w / L along it, gaps crossed for free), capped at what the group holds. Past a walk that stopped short, one piece
/// with no cap for any ranges at all (2^128 - 1) from the last price reached. Values outward. None where `ladder` is, and
/// with nothing on the way.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let (zf, one) = (i == 0, 2f64.powi(128));
    let (segs, end) = ladder(p, s, pool.address, zf)?;
    // token1 out L (Pa - Pb) going down, token0 out L (1 / Pa - 1 / Pb) going up
    let hold = |&(a, b, l): &(U256, U256, u128)| {
        let l = fup(U256::from(l));
        if zf { (l * fup(a - b)).next_up() / one } else { ((l * one * fup(b - a)).next_up() / (fdn(a) * fdn(b)).next_down()).next_up() }
    };
    let (mut out, mut at, mut size) = (Vec::<[f64; 3]>::new(), 0, 1);
    while at < segs.len() {
        let gr = &segs[at..(at + size).min(segs.len())];
        let (r, q) = rq(p, zf, gr[0].0, gr.iter().map(|x| x.2).max()?);
        out.push([r, q, gr.iter().map(hold).fold(0.0, |a, k| (a + k).next_up())]);
        (at, size) = (at + gr.len(), if out.len() < n { 1 } else { 2 * size });
    }
    if let Some(from) = end {
        let (r, q) = rq(p, zf, from, u128::MAX);
        out.push([r, q, f64::INFINITY]);
    }
    (!out.is_empty() && out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] > 0.0 && x[1].is_finite() && x[2] > 0.0)).then_some(out)
}

/// The most bitmap words and steps `swap_pieces` reads (as the engine's native walk's step budget).
const PIECE_STEPS: usize = 10_000;

/// The compressed SqrtRatio's resolution at 64.128 fixed point `f`, as a real sqrt price: `to_raw` keeps f to 2^2, 2^34,
/// 2^66 or 2^98 units of 2^-128 by its region.
fn grid(f: U256) -> f64 {
    let sh = match f.bit_len() {
        0..=96 => 2,
        97..=128 => 34,
        129..=160 => 66,
        _ => 98,
    };
    2f64.powi(sh - 128)
}

/// The swap of tokens[i] -> tokens[j] as the engine's pieces (`native::segments::assemble`): each liquid step `walk`
/// takes to its end (an initialized tick, a stableswap range's end, the price limit; empty ranges are crossed for free),
/// in swap order, as (the integer input that crosses it, its floored output, [real gross width, p, q, real output,
/// bound]), false (no proven `complete`: the cap below), and whether the walk reached the price limit. In real numbers a step entered at
/// sqrt price a (`to_fixed` / 2^128) and left at b with liquidity L is a constant product with the input's kept share g =
/// 1 - fee / 2^64: token0 in p = g a^2, q = g a / L; token1 in p = g / a^2, q = g / (L a); width = net / g. Proven
/// (tests/segments.rs checks each on random states):
/// - Anchors: a step crossed charges `before_fee` of its rounded-up input and pays its floored output; the integer swap of
///   the inputs' sum pays the outputs' sum, or less by under what one grid unit of the price pays: the Core crosses a step
///   only once the price would pass its end by a grid unit (`to_raw` rounds against the swapper), so a swap of exactly
///   the crossing input may stop on it, its input all taken there. M - E there stays inside the bound (tests/segments.rs).
/// - M >= E: every rounding of the walk (the fee's ceiling, each amount's, the price `to_raw` keeps) goes against the
///   swapper, and the exact swap enters each step with no more input left than the model.
/// - M - E <= (k + 1) + s_k + p_k (k (2 / g + 1) + 3 / g), k the step the exact swap of x ends in: k floored outputs and
///   the partial one; s_k twice what one grid unit of the price there pays (token0 in 2 L grid + 1, token1 in 2 L grid /
///   a^2 + 2, the most of it over the steps so far: the price rounded to the grid, also where a size under a grid unit's
///   input past a step's end finds the price stopped on it and is taken whole there); p_k times the input the exact swap is behind (each crossed step
///   charges under 1 / g + 1 more than its real width: one ceiling of its amount, one of `before_fee`) and the partial
///   step's fee ceiling and price floor.
/// - cap: the input that moves the price to the limit (a larger one under a grid unit's worth more still fills, stopped on
///   the grid's last point and paying no more; past that a partial fill, None), or the first step `PIECE_STEPS` reads do
///   not reach, or that would take the input or the output to 2^127 (the Core's int128 amounts; it clamps the output
///   there): caps we impose, so never `complete`; the second flag says whether the walk reached the limit.
/// None where every swap is (the pool not initialized, the price at the limit) and for a fee of 100%.
#[allow(clippy::type_complexity)]
pub fn swap_pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Vec<(U256, U256, [f64; 5])>, bool, bool)> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let (zf, a) = (i == 0, pool.address);
    let st = sl(s, a, p.id);
    let (mut sq, mut tick, mut liq) = ((st >> 160usize).to::<u128>(), ((st >> 128usize) & U256::from(u32::MAX)).to::<u32>() as i32, (st & U256::from(u128::MAX)).to::<u128>());
    let (limit, up, g) = (if zf { MIN_RAW } else { MAX_RAW }, !zf, 1.0 - p.fee as f64 / 2f64.powi(64));
    if st.is_zero() || (limit < sq) == up || !(g > 0.0) {
        return None;
    }
    let (q, top) = (2f64.powi(128), U256::from(1u8) << 127usize);
    let (mut v, mut left, mut xin, mut xout, mut smax) = (vec![], PIECE_STEPS, U256::ZERO, U256::ZERO, 0f64);
    while sq != limit {
        let (nt, init, step) = match p.kind {
            Kind::Cl(sp) => {
                // (`next_tick` / `prev_tick`, a word at a time)
                let mut t = tick;
                loop {
                    if left == 0 {
                        return Some((v, false, false));
                    }
                    left -= 1;
                    let (nt, init) = word_tick(s, a, p, sp, t, up);
                    match () {
                        _ if init => break (nt, true, liq),
                        _ if up && nt >= MAX_TICK => break (MAX_TICK, false, liq),
                        _ if !up && nt <= MIN_TICK => break (MIN_TICK, false, liq),
                        _ => t = if up { nt } else { nt - 1 },
                    }
                }
            }
            Kind::Stable { full: true, .. } => (if up { MAX_TICK } else { MIN_TICK }, false, liq),
            Kind::Stable { lower, upper, .. } if tick >= lower && tick < upper => (if up { upper } else { lower }, false, liq),
            Kind::Stable { lower, .. } if tick < lower => if up { (lower, false, 0) } else { (MIN_TICK, false, 0) },
            Kind::Stable { upper, .. } => if up { (MAX_TICK, false, 0) } else { (upper, false, 0) },
        };
        let nsq = tick_to_raw(nt)?;
        let lim = if up { nsq.min(limit) } else { nsq.max(limit) };
        if step != 0 && lim != sq {
            let (lo, hi) = sorted(to_fixed(lim), to_fixed(sq));
            let amounts = if zf { amount0(lo, hi, step, true).zip(amount1(lo, hi, step, false)) } else { amount1(lo, hi, step, true).zip(amount0(lo, hi, step, false)) };
            let Some((input, out)) = amounts.and_then(|(spec, out)| Some((before_fee(U256::from(spec), p.fee)?, U256::from(out)))).filter(|&(x, y)| xin + x < top && xout + y < top) else {
                return Some((v, false, false));
            };
            let (pa, l, d) = (to_f64(to_fixed(sq)) / q, step as f64, to_f64(hi - lo) / q);
            let (pb, res, k) = (to_f64(to_fixed(lim)) / q, grid(hi), v.len() as f64);
            let (net, dy, pk, qk, sk) = if zf { (l * d / (pa * pb), l * d, g * pa * pa, g * pa / l, 2.0 * l * res + 1.0) } else { (l * d, l * d / (pa * pb), g / (pa * pa), g / (l * pa), 2.0 * l * res / (pa * pa) + 2.0) };
            smax = smax.max(sk);
            v.push((input, out, [net / g, pk, qk, dy, (k + 1.0) + smax + pk * (k * (2.0 / g + 1.0) + 3.0 / g)]));
            (xin, xout) = (xin + input, xout + out);
        }
        if lim == nsq {
            tick = if up { nt } else { nt - 1 };
            if init {
                let d = liq_delta(s, a, p, nt);
                liq = liq.wrapping_add_signed(if up { d } else { d.wrapping_neg() });
            }
        }
        sq = lim;
    }
    Some((v, false, true))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    walk(p, s, pool.address, i, j, x, None, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x: (1 - fee) times the price (token1 per token0) for token0 in, at the
/// first price with liquidity (the final price when it has some, else the first liquid tick on the way); 0 when none is left.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let (_, sq, live) = walk(p, s, pool.address, i, j, x, None, true)?;
    if !live {
        return Some(0.0);
    }
    Some(fill_rate(p, sq, i == 0))
}

fn fill_rate(p: &Params, sq: u128, zero_for_one: bool) -> f64 {
    let pr = to_f64(to_fixed(sq)) / 2f64.powi(128);
    let k = 1.0 - p.fee as f64 / 2f64.powi(64);
    if zero_for_one { k * pr * pr } else { k / (pr * pr) }
}

/// The same full-input output as quote, with its marginal when still inside active liquidity.
pub fn local(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    let (out, sq, live) = walk(p, s, pool.address, i, j, x, None, false)?;
    // Core saturates the paid output at 2^127. At that boundary a finite difference handles the kink.
    let rate = if live && out < U256::from(1u8) << 127usize { fill_rate(p, sq, i == 0) } else { f64::NAN };
    Some((out, rate, f64::NAN))
}

/// Whether every swap reverts for lack of liquidity: one unit in is not consumed in either direction (all ranges empty).
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    walk(p, s, pool.address, 0, 1, U256::from(1u8), None, false).is_none() && walk(p, s, pool.address, 1, 0, U256::from(1u8), None, false).is_none()
}

/// Input sizes at which a swap of `x` crosses an initialized tick (for tests at tick boundaries).
pub fn crossings(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Vec<U256> {
    let mut v = vec![];
    walk(p, s, pool.address, i, j, x, Some(&mut v), false);
    v
}

/// The pool's config is not in chain state (it lives only in the PoolInitialized log), so this cannot learn it: use
/// `params_cfg` with the config word of that log.
pub fn params(_s: &dyn State, _p: &Pool) -> Option<Params> {
    None
}

/// Learned once per pool from the PoolInitialized config word (extension 160 bits | fee 64 bits | type 32 bits). Checks that
/// (token0, token1, config) hash to `p.id`. None for a pool whose extension is called on swaps (address bit 0x40 beforeSwap or
/// 0x20 afterSwap in its first byte): TWAMM executes virtual orders, forward-only extensions revert direct swaps or add fees.
pub fn params_cfg(p: &Pool, config: B256) -> Option<Params> {
    if p.tokens.len() != 2 || p.tokens[0] >= p.tokens[1] {
        return None;
    }
    let mut key = [0u8; 96];
    key[12..32].copy_from_slice(p.tokens[0].as_slice());
    key[44..64].copy_from_slice(p.tokens[1].as_slice());
    key[64..96].copy_from_slice(config.as_slice());
    if keccak256(key) != p.id {
        return None;
    }
    if config[0] & 0x60 != 0 {
        return None;
    }
    let c = U256::from_be_bytes(config.0);
    let tc = (c & U256::from(u32::MAX)).to::<u32>();
    let kind = if tc >> 31 == 1 {
        let spacing = tc & 0x7fff_ffff;
        if spacing == 0 || spacing > 698605 {
            return None;
        }
        Kind::Cl(spacing)
    } else {
        let amp = (tc >> 24) & 0x7f;
        let center = (((tc & 0xff_ffff) << 8) as i32 >> 8) as i64 * 16;
        if amp > 26 || center < MIN_TICK as i64 || center > MAX_TICK as i64 {
            return None;
        }
        let width = (MAX_TICK >> amp) as i64;
        Kind::Stable { full: tc == 0, lower: (center - width).max(MIN_TICK as i64) as i32, upper: (center + width).min(MAX_TICK as i64) as i32 }
    };
    let fee = ((c >> 32usize) & U256::from(u64::MAX)).to::<u64>();
    let id = U256::from_be_bytes(p.id.0);
    Some(Params { fee, kind, id, bitmaps: id.wrapping_add(bitmaps_off()), ticks: id.wrapping_add(ticks_off()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mock(HashMap<(Address, B256), U256>);

    impl State for Mock {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.get(&(a, k)).copied().unwrap_or_default()
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn number(&self) -> u64 {
            0
        }
        fn l1_number(&self) -> u64 {
            0
        }
        fn timestamp(&self) -> u64 {
            0
        }
    }

    const CORE: Address = Address::repeat_byte(0xc0);
    const BIG: u128 = 10_000_000_000_000_000_000; // deep liquidity; the price grid above 1.0 (2^-62) moves outputs by < 3 units
    const FEE: f64 = 0.003;

    fn key(k: U256) -> (Address, B256) {
        (CORE, B256::from(k.to_be_bytes::<32>()))
    }

    /// A pool that never existed: config type `tc`, price just above `tick`, `liq` active, `ticks` = (tick, liquidityDelta).
    fn pool(tc: u32, tick: i32, liq: u128, ticks: &[(i32, i128)]) -> (Mock, Params, Pool) {
        let mut cfg = [0u8; 32];
        cfg[20..28].copy_from_slice(&((FEE * 2f64.powi(64)) as u64).to_be_bytes());
        cfg[28..].copy_from_slice(&tc.to_be_bytes());
        let mut k = [0u8; 96];
        k[12..32].copy_from_slice(Address::repeat_byte(1).as_slice());
        k[44..64].copy_from_slice(Address::repeat_byte(2).as_slice());
        k[64..].copy_from_slice(&cfg);
        let pl = Pool { address: CORE, hub: Address::ZERO, id: keccak256(k), tokens: vec![Address::repeat_byte(1), Address::repeat_byte(2)] };
        let p = params_cfg(&pl, B256::from(cfg)).unwrap();
        let mut m = HashMap::new();
        let sq = tick_to_raw(tick).unwrap() + (1 << 30); // a hair above the tick price
        m.insert(key(p.id), (U256::from(sq) << 160usize) | (U256::from(tick as u32) << 128usize) | U256::from(liq));
        if let Kind::Cl(sp) = p.kind {
            for &(t, d) in ticks {
                m.insert(key(p.ticks.wrapping_add(tick_off(t))), U256::from(d as u128));
                let (w, i) = word_index(t as i64, sp);
                *m.entry(key(p.bitmaps.wrapping_add(U256::from(w)))).or_default() |= U256::from(1u8) << i as usize;
            }
        }
        (Mock(m), p, pl)
    }

    /// Concentrated pool (spacing 100) with positions (lower, upper, liquidity).
    fn cl(tick: i32, pos: &[(i32, i32, u128)]) -> (Mock, Params, Pool) {
        cls(100, tick, pos)
    }

    /// Concentrated pool of tick spacing `sp` with positions (lower, upper, liquidity).
    fn cls(sp: u32, tick: i32, pos: &[(i32, i32, u128)]) -> (Mock, Params, Pool) {
        let mut d = vec![];
        for &(lo, hi, l) in pos {
            d.extend([(lo, l as i128), (hi, -(l as i128))]);
        }
        let live = pos.iter().filter(|q| q.0 <= tick && tick < q.1).map(|q| q.2).sum();
        let mut net: Vec<(i32, i128)> = vec![];
        for (t, v) in d {
            match net.iter_mut().find(|e| e.0 == t) {
                Some(e) => e.1 += v,
                None => net.push((t, v)),
            }
        }
        pool(0x8000_0000 | sp, tick, live, &net)
    }

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    /// (1 - fee) times the price at `tick`, or its inverse for token1 in.
    fn rate(tick: i32, down: bool) -> f64 {
        let r = to_f64(to_fixed(tick_to_raw(tick).unwrap())) / 2f64.powi(128);
        let k = ((FEE * 2f64.powi(64)) as u64) as f64 / 2f64.powi(64);
        if down { (1.0 - k) * r * r } else { (1.0 - k) / (r * r) }
    }

    fn q(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> Option<U256> {
        let out = quote(p, s, pl, i, 1 - i, x);
        let combined = local(p, s, pl, i, 1 - i, x);
        assert_eq!(combined.map(|v| v.0), out);
        if let Some((_, rate, _)) = combined.filter(|v| v.1.is_finite()) {
            assert_eq!(Some(rate), slope(p, s, pl, i, 1-i, x));
        }
        out
    }

    /// Smallest of 1, 10, 100, ... the pool quotes.
    fn x1(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        (0..30).map(ten).find(|&x| q(p, s, pl, i, x).is_some()).expect("some input fills")
    }

    /// slope(x) must be Some and bound every later increment of the exact quote; returns it.
    fn bound(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> f64 {
        let sl = slope(p, s, pl, i, 1 - i, x).expect("slope");
        let q1 = q(p, s, pl, i, x).expect("quote");
        for e in 0..=24 {
            for m in [1u64, 2, 5] {
                let d = ten(e) * U256::from(m);
                if let Some(q2) = q(p, s, pl, i, x + d) {
                    let dq = to_f64(q2.checked_sub(q1).expect("monotone"));
                    assert!(dq <= sl * to_f64(d) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {dq} above slope {sl}");
                }
            }
        }
        sl
    }

    /// Forward difference of the exact quotes over d.
    fn fd(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256, d: U256) -> f64 {
        to_f64(q(p, s, pl, i, x + d).unwrap() - q(p, s, pl, i, x).unwrap()) / to_f64(d)
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!(((a - b) / b).abs() <= tol, "{a} vs {b}");
    }

    /// Smallest input whose swap crosses an initialized tick.
    fn first_cross(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        let (mut lo, mut hi) = (U256::ZERO, U256::from(1u8) << 126usize);
        assert!(!crossings(p, s, pl, i, 1 - i, hi).is_empty());
        while hi - lo > U256::from(1u8) {
            let m = (lo + hi) >> 1usize;
            if crossings(p, s, pl, i, 1 - i, m).is_empty() { lo = m } else { hi = m }
        }
        hi
    }

    /// (A) current range empty: the first unit trades at the first liquid price, not at the current one.
    #[test]
    fn empty_current_range() {
        let (m, p, pl) = cl(0, &[(-20000, -10000, BIG), (10000, 20000, BIG)]);
        for (i, first) in [(0, -10000), (1, 10000)] {
            let (x, d) = (x1(&p, &m, &pl, i), ten(11));
            let sl = bound(&p, &m, &pl, i, x);
            close(sl, rate(first, i == 0), 1e-9);
            close(sl, fd(&p, &m, &pl, i, x, d), 1e-6);
            assert!(sl < rate(0, i == 0) * 0.995, "{sl} not below the current rate");
        }
    }

    /// The grid of square-root prices is coarse, so several inputs can end exactly at the same tick price: the first one
    /// from `x` on that no longer fills.
    fn first_none(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> U256 {
        (1..16).map(|k| x + U256::from(k as u8)).find(|&y| q(p, s, pl, i, y).is_none()).expect("a partial fill soon")
    }

    /// (B) a swap that ends exactly on the first tick, with a liquid neighbour, an empty gap, or nothing beyond.
    #[test]
    fn tick_boundary() {
        for up in [false, true] {
            let i = up as usize;
            let sg = if up { 1 } else { -1 };
            for (name, beyond, next) in [("adjacent", Some((10000, 20000)), 10000), ("gap", Some((20000, 30000)), 20000), ("none", None, 0)] {
                let mut pos = vec![(-10000, 10000, BIG)];
                pos.extend(beyond.map(|(a, b)| if up { (a, b, 3 * BIG) } else { (-b, -a, 3 * BIG) }));
                let (m, p, pl) = cl(0, &pos);
                let xb = first_cross(&p, &m, &pl, i);
                assert_eq!(crossings(&p, &m, &pl, i, 1 - i, xb), vec![xb], "{name}: ends right after the crossing");
                close(bound(&p, &m, &pl, i, xb - U256::from(1u8)), rate(10000 * sg, !up), 1e-9);
                close(bound(&p, &m, &pl, i, xb / U256::from(2u8)), fd(&p, &m, &pl, i, xb / U256::from(2u8), ten(11)), 1e-6);
                if beyond.is_some() {
                    let want = rate(next * sg, !up);
                    for x in [xb, xb + U256::from(1u8), xb + U256::from(2u8), xb + ten(6)] {
                        close(bound(&p, &m, &pl, i, x), want, 1e-9);
                    }
                    close(slope(&p, &m, &pl, i, 1 - i, xb).unwrap(), fd(&p, &m, &pl, i, xb, ten(11)), 1e-6);
                } else {
                    let end = first_none(&p, &m, &pl, i, xb);
                    let mut x = xb;
                    while x < end {
                        assert_eq!(slope(&p, &m, &pl, i, 1 - i, x), Some(0.0), "{name}: liquidity ends at {x}");
                        x += U256::from(1u8);
                    }
                    assert_eq!(slope(&p, &m, &pl, i, 1 - i, end), None, "{name}: nothing fills {end}");
                }
            }
        }
    }

    /// Stableswap range: out of range at the start, and a swap ending exactly at the end of the range.
    #[test]
    fn stable_range() {
        let tc = 12 << 24; // amplification 12: ticks -21660 .. 21660
        let (lo, hi) = (-21660, 21660);
        for (i, start, first) in [(0, 40000, hi), (1, -40000, lo)] {
            let (m, p, pl) = pool(tc, start, BIG, &[]);
            let (x, d) = (x1(&p, &m, &pl, i), ten(11));
            let sl = bound(&p, &m, &pl, i, x);
            close(sl, rate(first, i == 0), 1e-9);
            close(sl, fd(&p, &m, &pl, i, x, d), 1e-6);
            assert!(sl < rate(start, i == 0) * 0.99);
        }
        let (m, p, pl) = pool(0, 0, BIG, &[]); // full range
        for i in 0..2 {
            close(bound(&p, &m, &pl, i, ten(12)), fd(&p, &m, &pl, i, ten(12), ten(11)), 1e-6);
        }
        for (i, edge) in [(0, lo), (1, hi)] {
            let (m, p, pl) = pool(tc, 0, BIG, &[]);
            let end = tick_to_raw(edge).unwrap();
            let past = |x: U256| walk(&p, &m, CORE, i, 1 - i, x, None, false).is_none_or(|w| w.1 == end);
            let (mut a, mut b) = (U256::ZERO, U256::from(1u8) << 126usize);
            while b - a > U256::from(1u8) {
                let c = (a + b) >> 1usize;
                if past(c) { b = c } else { a = c }
            }
            let end = first_none(&p, &m, &pl, i, b);
            for x in (0..).map(|k| b + U256::from(k as u8)).take_while(|&x| x < end) {
                assert_eq!(slope(&p, &m, &pl, i, 1 - i, x), Some(0.0));
            }
            assert_eq!(slope(&p, &m, &pl, i, 1 - i, end), None);
            close(bound(&p, &m, &pl, i, b - U256::from(1u8)), rate(edge, i == 0), 1e-9);
        }
    }

    /// (C) nothing to trade against in the swap direction: quote and slope are both None.
    #[test]
    fn no_liquidity() {
        let one = U256::from(1_000_000u32);
        for (m, p, pl) in [cl(0, &[]), cl(0, &[(10000, 20000, BIG)]), pool(12 << 24, 0, 0, &[]), pool(0, 0, 0, &[])] {
            assert_eq!((q(&p, &m, &pl, 0, one), slope(&p, &m, &pl, 0, 1, one)), (None, None));
        }
        let (m, p, pl) = cl(0, &[(-20000, -10000, BIG)]);
        assert_eq!((q(&p, &m, &pl, 1, one), slope(&p, &m, &pl, 1, 0, one)), (None, None));
        assert_eq!((q(&p, &m, &pl, 0, U256::ZERO), slope(&p, &m, &pl, 0, 1, U256::ZERO)), (None, None));
    }

    /// Moves the pool's price exactly onto tick `t`'s, its tick and liquidity as they are.
    fn onto(m: &mut Mock, p: &Params, t: i32) {
        let w = m.0.get_mut(&key(p.id)).unwrap();
        *w = (*w & ((U256::from(1u8) << 160usize) - U256::from(1u8))) | (U256::from(tick_to_raw(t).unwrap()) << 160usize);
    }

    /// The most of min(r z / (1 + r q z), k) - d z over z >= 0, rounded up: nothing at a rate of d or less; else the free
    /// optimum (sqrt r - sqrt d)^2 / (r q) at z* = (sqrt(r / d) - 1) / (r q), or k - d z_k where the cap is certainly
    /// met first (z_k = k / (r (1 - q k)) <= z*); at d = 0 the least of 1 / q and k.
    fn over(p: &[f64; 3], d: f64) -> f64 {
        let (r, q, k) = (p[0], p[1], p[2]);
        if r <= d {
            return 0.0;
        }
        if d == 0.0 {
            return (1.0 / q).next_up().min(k);
        }
        let s = (r.sqrt().next_up() - d.sqrt().next_down()).next_up();
        let free = ((s * s).next_up() / (r * q).next_down()).next_up();
        let zs = (((r / d).next_down().sqrt().next_down() - 1.0).next_down() / (r * q).next_up()).next_down();
        let den = (1.0 - (q * k).next_up()).next_down();
        if k.is_finite() && den > 0.0 && (k / (r * den).next_down()).next_up() <= zs {
            let zk = (k / (r * (1.0 - (q * k).next_down()).next_up()).next_up()).next_down();
            (k - (d * zk).next_down()).next_up().min(free)
        } else {
            free.min(k)
        }
    }

    /// Every exact output of the pool, both ways, against the lines of its pieces (E12): a + d x with a the sum of each
    /// piece's most over its own line of slope d, for d each piece's rate times 2^(-k/4) (every line within 4% of the pieces' own curve), and 0; with 1, 2
    /// and 6 ranges held; outputs rounded up against inputs rounded down. Inputs: a geometric sweep up to the largest
    /// that fills, that one, and every tick crossing, with their neighbours. Returns (outputs checked, the closest
    /// output / line among outputs of 1e6 units or more).
    fn lines(m: &Mock, p: &Params, pl: &Pool, what: &str) -> (u64, f64) {
        let (one, mut n, mut tight) = (U256::from(1u8), 0, 0f64);
        for i in 0..2 {
            let (mut lo, mut hi) = (U256::ZERO, one << 126usize);
            while hi - lo > one {
                let mid = (lo + hi) >> 1usize;
                if q(p, m, pl, i, mid).is_some() { lo = mid } else { hi = mid }
            }
            let mut xs: Vec<U256> = (0..).map(|t| 1.07f64.powi(t)).take_while(|&x| x < 8e37).map(|x| U256::from(x as u128)).filter(|&x| x <= lo).collect();
            xs.extend(crossings(p, m, pl, i, 1 - i, one << 126usize).into_iter().chain([lo]).flat_map(|x| [x.saturating_sub(one), x, x + one]));
            let outs: Vec<(f64, f64)> = xs.into_iter().filter_map(|x| q(p, m, pl, i, x).map(|y| (fdn(x), fup(y)))).collect();
            for held in [1, 2, 6] {
                let Some(v) = pieces(p, m, pl, i, 1 - i, held) else {
                    assert!(outs.iter().all(|o| o.1 == 0.0), "{what} {i}: an output without pieces");
                    continue;
                };
                for d in v.iter().flat_map(|x| (0..=80).map(|k| x[0] * 2f64.powf(-k as f64 / 4.0))).chain([0.0]) {
                    let a = v.iter().fold(0.0, |a: f64, x| (a + over(x, d)).next_up());
                    for &(x, y) in &outs {
                        let l = (a + (d * x).next_up()).next_up();
                        assert!(y <= l, "{what} {i} held {held}: out {y:e} at {x:e} above the line {a:e} + {d:e} x of {v:?}");
                        n += 1;
                        if y >= 1e6 {
                            tight = tight.max(y / l);
                        }
                    }
                }
            }
        }
        (n, tight)
    }

    /// `pieces` on random ladders: up to nine ranges, some apart with nothing between, liquidity over 13 decades, fees
    /// of 0, 0.3% and 6%, the price a hair above a tick anywhere from below the ladder to above it, or exactly on one of
    /// its ticks with either tick a pool shows there. Spacing 100: the walk is cut after 64 words and the tail is any
    /// range at all from the last price reached; spacing 20,000: it ends at the price limit, the ranges left are groups.
    #[test]
    fn pieces_bound_every_output() {
        let (mut n, mut tight, mut seed) = (0u64, 0f64, 99u64);
        let mut rnd = move |m: i32| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 33) % m as u64) as i32
        };
        for case in 0..120 {
            let g = if case % 3 == 2 { 20_000 } else { 100 };
            let (mut pos, mut t) = (vec![], -g * (1 + rnd(40)));
            for _ in 0..1 + rnd(9) {
                let w = g * (1 + rnd(30));
                pos.push((t, t + w, 10u128.pow(8 + rnd(13) as u32) * (1 + rnd(9) as u128)));
                t += w + if rnd(3) == 0 { g * (1 + rnd(20)) } else { 0 };
            }
            let (m, mut p, pl) = if case % 4 == 3 {
                let on = pos[rnd(pos.len() as i32) as usize].0;
                let (mut m, p, pl) = cls(g as u32, on - rnd(2), &pos);
                onto(&mut m, &p, on);
                (m, p, pl)
            } else {
                cls(g as u32, pos[0].0 - 5 * g + g * rnd((t - pos[0].0) / g + 10) + rnd(g), &pos)
            };
            p.fee = [0, (FEE * 2f64.powi(64)) as u64, 1 << 60][rnd(3) as usize];
            let (k, r) = lines(&m, &p, &pl, &format!("case {case}"));
            (n, tight) = (n + k, tight.max(r));
        }
        println!("ekubo pieces: {n} outputs under their lines, closest ratio {tight}");
        assert!(n > 1_000_000 && tight > 0.999 && tight <= 1.0, "{n} {tight}");
    }

    /// `pieces` at the ladder's edges: a walk cut after 64 words inside a range (a deeper one past the cut) and inside an
    /// empty stretch, a ladder that ends at the price limit with more ranges than pieces held, a start exactly on an
    /// initialized tick (the same pieces from either tick a pool shows there), and the stableswap kinds from inside,
    /// below and above their range.
    #[test]
    fn pieces_hold_at_the_ladder_edges() {
        let both = |m: &Mock, p: &Params, pl: &Pool, held: usize| [0, 1].map(|i| pieces(p, m, pl, i, 1 - i, held));
        let (mut n, big) = (0, U256::from(1u8) << 126usize);
        // 64 words of spacing 100 are 1,638,400 ticks: the first range is not walked to its end, nothing is known past the price
        let (m, p, pl) = cl(0, &[(-3_000_000, 3_000_000, BIG), (-5_000_000, -3_000_000, 6 * BIG), (3_000_000, 5_000_000, 6 * BIG)]);
        for (i, v) in both(&m, &p, &pl, 6).into_iter().enumerate() {
            let v = v.expect("a tail");
            assert!(v.len() == 1 && v[0][2].is_infinite() && v[0][0] == curve(&p, &m, &pl, i, 1 - i).unwrap().1, "{v:?}");
            assert_eq!(crossings(&p, &m, &pl, i, 1 - i, big).len(), 2, "quotes reach past the cut, into the deeper range and out of it");
        }
        n += lines(&m, &p, &pl, "cut in a range").0;
        // the first range ends within reach, the next starts 78 words on: the tail starts where the first one ends
        let (m, p, pl) = cl(0, &[(-1000, 1000, BIG), (-2_100_000, -2_000_000, 3 * BIG), (2_000_000, 2_100_000, 3 * BIG)]);
        for (i, v) in both(&m, &p, &pl, 6).into_iter().enumerate() {
            let v = v.expect("a range and a tail");
            assert!(v.len() == 2 && v[0][2].is_finite() && v[1][2].is_infinite() && v[1][0] < v[0][0], "{v:?}");
            assert_eq!(crossings(&p, &m, &pl, i, 1 - i, big).len(), 3);
        }
        n += lines(&m, &p, &pl, "cut in an empty stretch").0;
        // spacing 20,000: 18 words reach the price limit, so every range is known; held 2 of 4, the two left are one group
        let (m, p, pl) = cls(20_000, 0, &[(-20_000, 20_000, 1000), (-60_000, 60_000, BIG), (-100_000, 100_000, 3 * BIG), (-200_000, 200_000, 2 * BIG)]);
        for (i, [two, six]) in both(&m, &p, &pl, 2).into_iter().zip(both(&m, &p, &pl, 6)).map(|(a, b)| [a.unwrap(), b.unwrap()]).enumerate() {
            assert!(six.len() == 4 && six.iter().all(|x| x[2].is_finite()) && two.len() == 3 && two[..2] == six[..2], "{i}: {two:?} {six:?}");
            // (from the third range's entry with the deeper of the two left, the third: its rate and curvature, capped at
            // what both hold)
            assert!(two[2][..2] == six[2][..2] && (two[2][2] - (six[2][2] + six[3][2])).abs() <= 1e-15 * two[2][2]);
        }
        n += lines(&m, &p, &pl, "ends at the limit").0;
        // exactly on tick 0, between a deep range below and a thin one above; then with nothing below
        for pos in [vec![(-1000, 0, 2 * BIG), (0, 1000, 1000)], vec![(0, 1000, BIG)]] {
            let [(mut m, p, pl), (mut m1, p1, pl1)] = [cl(0, &pos), cl(-1, &pos)];
            onto(&mut m, &p, 0);
            onto(&mut m1, &p1, 0);
            assert_eq!(both(&m, &p, &pl, 6), both(&m1, &p1, &pl1, 6));
            n += lines(&m, &p, &pl, "on a tick, its own").0 + lines(&m1, &p1, &pl1, "on a tick, the one below").0;
        }
        // stableswap, amplification 12 (ticks -21660 .. 21660): its one range with what it holds; nothing the other way from outside
        for (tick, some) in [(0, [true, true]), (-40000, [false, true]), (40000, [true, false])] {
            let (m, p, pl) = pool(12 << 24, tick, BIG, &[]);
            for (v, some) in both(&m, &p, &pl, 6).into_iter().zip(some) {
                assert!(v.as_ref().map(|v| v.len() == 1 && v[0][2].is_finite()) == some.then_some(true), "stable from {tick}: {v:?}");
            }
            n += lines(&m, &p, &pl, "stable").0;
        }
        let (m, p, pl) = pool(0, 0, BIG, &[]); // full range
        assert!(both(&m, &p, &pl, 1).iter().all(|v| v.as_ref().is_some_and(|v| v.len() == 1 && v[0][2].is_finite())));
        n += lines(&m, &p, &pl, "stable full range").0;
        println!("ekubo pieces at the ladder edges: {n} outputs under their lines");
        assert!(n > 100_000, "{n}");
    }
}
