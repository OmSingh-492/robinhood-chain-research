//! PancakeSwap Infinity on Arbitrum One, both pool types: exact output of an exact-input swap through the Vault
//! (lock, manager.swap with a negative amountSpecified, settle, take), bit-exact with the chain. CL pools
//! (CLPoolManager: Pool.swap / SwapMath / SqrtPriceMath / TickMath / TickBitmap) use the price limit MIN_SQRT + 1 /
//! MAX_SQRT - 1; Bin pools (BinPoolManager: BinPool.swap / BinHelper.getAmountsOut / TreeMath) walk bins until the
//! input is spent. A partial fill is None, as is every revert of the swap (paused manager, uninitialized pool, bin
//! walk out of liquidity, zero output of a bin swap, per-bin liquidity cap, int128 overflow of the deltas).
//! Sources: infinity-core src/pool-cl and src/pool-bin as deployed (Sourcify exact match for the managers 0xca81..,
//! 0xAa74.. (CL) and 0x8A76.., 0xBF79.. (Bin), identical code), src/Vault.sol, src/libraries/Hooks.sol.
use alloy_primitives::{Address, B256, U256, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// Optional: the first word from `k` on (upward if `up`, else downward) of the tick bitmap at mapping slot `base` of
    /// `a` not known to be empty (every word strictly between is empty); `k` where nothing is known (the default). The
    /// engine's mirror knows the non-zero words of a bitmap it holds whole (`Mirror::gap`).
    fn gap(&self, _a: Address, _base: U256, k: i64, _up: bool) -> i64 {
        k
    }
}

/// `address` is the pool manager (as in the list), `hub` is unused, `id` the PoolId, `tokens` = [currency0, currency1]
/// (native ETH is the zero address).
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Cl(i32),
    Bin(u16),
}

/// Pool type with its tick spacing / bin step, learned once from the manager's `poolIdToPoolKey` storage; `asks`: a
/// dynamic-fee pool whose hook's beforeSwap may override the LP fee (the caller asks it at each state: `quote_at`).
#[derive(Debug)]
pub struct Params {
    kind: Kind,
    asks: bool,
}

/// Whether the LP fee is the hook's answer to beforeSwap (`quote_at`, `slope_at`), not the stored one alone.
pub fn asks(p: &Params) -> bool {
    p.asks
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const DYNAMIC: u32 = 0x800000;
const E6: U256 = uint!(1000000_U256);
const E12: U256 = uint!(1000000000000_U256);
const E18: U256 = uint!(1000000000000000000_U256);
const ONE: U256 = U256::ONE;
const MAX_BIN_LIQ: U256 = uint!(65251743116719673010965625540244653191619923014385985379600384103134737_U256);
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

/// ProtocolFeeLibrary.calculateSwapFee: the protocol fee of the direction over the LP fee; never falls as either rises.
fn swap_fee(pr: u32, lp: u32) -> u32 {
    pr + lp - (pr as u64 * lp as u64 / 1_000_000) as u32
}

fn mask(bits: usize) -> U256 {
    U256::MAX >> (256 - bits)
}

fn lo(x: U256) -> u128 {
    let l = x.as_limbs();
    (l[1] as u128) << 64 | l[0] as u128
}

fn s24(x: U256) -> i32 {
    ((lo(x) as u32) << 8) as i32 >> 8
}

fn word(k: i64) -> U256 {
    if k < 0 { U256::MAX - U256::from((-k - 1) as u64) } else { U256::from(k as u64) }
}

/// keccak256(abi.encode(key, slot)): mapping entry location.
fn mapkey(k: U256, base: U256) -> U256 {
    U256::from_be_bytes(keccak256([k.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat()).0)
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// TickMath.getSqrtRatioAtTick.
pub fn sqrt_at(tick: i32) -> U256 {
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
    (r >> 32usize) + U256::from(((r & U256::from(u32::MAX)) != U256::ZERO) as u8)
}

/// FullMath.mulDiv (None where it reverts).
fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    let rem = a.widening_mul::<256, 4, 512, 8>(b) % Uint::<512, 8>::from(d);
    if rem.is_zero() { Some(r) } else { r.checked_add(ONE) }
}

fn div_up(a: U256, b: U256) -> U256 {
    a / b + U256::from((!(a % b).is_zero()) as u8)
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
    let q = ONE << 96usize;
    if up { muldiv_up(l, b - a, q) } else { muldiv(l, b - a, q) }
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
        let q = if x <= mask(160) { (x << 96usize).checked_div(l)? } else { muldiv(x, ONE << 96usize, l)? };
        let r = p.checked_add(q)?;
        (r <= mask(160)).then_some(r)
    }
}

/// SwapMath.computeSwapStep, exact input: (next price, amount in, amount out, fee amount).
fn step(cur: U256, tgt: U256, l: U256, rem: U256, fee: u32) -> Option<(U256, U256, U256, U256)> {
    let zf = cur >= tgt;
    let less = muldiv(rem, U256::from(1_000_000 - fee), E6)?;
    let full_in = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let reached = less >= full_in;
    let next = if reached { tgt } else { next_from_input(cur, l, less, zf)? };
    let ain = if reached { full_in } else { less };
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    let fa = if !reached { rem - ain } else if fee == 1_000_000 { ain } else { muldiv_up(ain, U256::from(fee), U256::from(1_000_000 - fee))? };
    Some((next, ain, aout, fa))
}

/// CLPoolManager pool state: `pools` is the mapping at storage slot 4, CLPool.State = slot0, feeGrowth0, feeGrowth1,
/// liquidity, ticks, tickBitmap, positions.
struct Cl<'a> {
    s: &'a dyn State,
    mgr: Address,
    base: U256,
    ts: i32,
}

struct Fill {
    out: U256,
    price: U256,
    liq: U256,
    fee: u32,
}

impl Cl<'_> {
    fn rd(&self, k: U256) -> U256 {
        rd(self.s, self.mgr, k)
    }

    /// TickBitmap.nextInitializedTickWithinOneWord.
    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let mut c = tick.div_euclid(self.ts);
        if !lte {
            c += 1;
        }
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.rd(mapkey(word(wp as i64), self.base + U256::from(5u8)));
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { ((c - bp as i32) * self.ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * self.ts, true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { ((c + (255 - bp as i32)) * self.ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * self.ts, true) }
        }
    }

    /// How many bitmap words from tick `t`'s next step on the state shows empty (`State::gap`), at most `most` and short of
    /// the word holding the tick range's end, and the tick the last of those steps reaches (its word's edge); None for none.
    fn empties(&self, t: i32, zf: bool, most: usize) -> Option<(usize, i32)> {
        let cur = (t.div_euclid(self.ts) + !zf as i32) >> 8;
        let edge = if zf { MIN_TICK } else { MAX_TICK }.div_euclid(self.ts) >> 8;
        let to = self.s.gap(self.mgr, self.base + U256::from(5u8), cur as i64, !zf);
        let n = if zf { (cur as i64 - to).min((cur - edge) as i64) } else { (to - cur as i64).min((edge - cur) as i64) };
        let k = n.min(most as i64);
        (k > 0).then(|| {
            let w = if zf { cur - (k as i32 - 1) } else { cur + (k as i32 - 1) };
            (k as usize, if zf { w * 256 * self.ts } else { (w * 256 + 255) * self.ts })
        })
    }

    /// CLPool.swap for amountSpecified = -x with the executor's price limit. `probe` (for `slope`): once x is spent, keep
    /// walking through ranges without liquidity (they take and pay nothing) to the price where the next unit trades.
    fn swap(&self, zf: bool, x: U256, probe: bool, over: Option<u32>) -> Option<Fill> {
        let s0 = self.rd(self.base);
        let (sqrt, tick) = (s0 & mask(160), s24(s0 >> 160usize));
        let pf = ((s0 >> 184usize) & mask(24)).to::<u32>();
        let lp = over.unwrap_or(((s0 >> 208usize) & mask(24)).to::<u32>());
        let pr = if zf { pf & 0xfff } else { pf >> 12 };
        if sqrt.is_zero() || lp > 1_000_000 {
            return None;
        }
        let fee = swap_fee(pr, lp);
        let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
        if (zf && limit >= sqrt) || (!zf && limit <= sqrt) {
            return None;
        }
        let (mut rem, mut out, mut p, mut t, mut l) = (x, U256::ZERO, sqrt, tick, self.rd(self.base + U256::from(3u8)) & mask(128));
        let mut left = 10_000usize;
        while left > 0 {
            left -= 1;
            if (rem.is_zero() && !(probe && l.is_zero())) || p == limit {
                break;
            }
            // (without liquidity a step crosses its bitmap word to the word's edge and pays nothing: the words the state
            // shows empty are crossed at once, each as the step it is, the price and tick left where those steps leave
            // them; never the word holding the tick range's end)
            if l.is_zero() && let Some((k, nt)) = self.empties(t, zf, left + 1) {
                left -= k - 1;
                (p, t) = (sqrt_at(nt), if zf { nt - 1 } else { nt });
                continue;
            }
            let (nt, init) = self.next_tick(t, zf);
            let nt = nt.clamp(MIN_TICK, MAX_TICK);
            let sn = sqrt_at(nt);
            let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
            let (np, ain, aout, fa) = step(p, tgt, l, rem, fee)?;
            rem = rem.checked_sub(ain + fa)?;
            out += aout;
            p = np;
            if p == sn {
                if init {
                    let net = lo(self.rd(mapkey(word(nt as i64), self.base + U256::from(4u8))) >> 128usize) as i128;
                    let d = if zf { -net } else { net };
                    l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l.checked_add(U256::from(d as u128))? };
                    if l > mask(128) {
                        return None;
                    }
                }
                t = if zf { nt - 1 } else { nt };
            }
        }
        (rem.is_zero() && out.bit_len() <= 127).then_some(Fill { out, price: p, liq: l, fee })
    }
}

fn msb(x: U256) -> u32 {
    (x.bit_len() as u32).saturating_sub(1)
}

/// BitMath.closestBitRight(x, bit): highest set bit at index <= bit.
fn cr(x: U256, bit: u32) -> Option<u32> {
    let sh = 255 - bit;
    let y = x << sh as usize;
    (!y.is_zero()).then(|| msb(y) - sh)
}

/// BitMath.closestBitLeft(x, bit): lowest set bit at index >= bit.
fn cl(x: U256, bit: u32) -> Option<u32> {
    let y = x >> bit as usize;
    (!y.is_zero()).then(|| y.trailing_zeros() as u32 + bit)
}

/// x^y for x = base (128.128), |y| < 2^20; mirrors Uint128x128Math.pow (wrapping mul as EVM mul).
fn pow(x: U256, y: i64) -> Option<U256> {
    if y == 0 {
        return Some(ONE << 128usize);
    }
    let a = y.unsigned_abs();
    if a >= 0x100000 || x.is_zero() {
        return None;
    }
    let (mut inv, mut sq) = (y < 0, x);
    if x > mask(128) {
        sq = U256::MAX / x;
        inv = !inv;
    }
    let mut r = ONE << 128usize;
    for i in 0..20 {
        if (a >> i) & 1 == 1 {
            r = r.wrapping_mul(sq) >> 128usize;
        }
        if i < 19 {
            sq = sq.wrapping_mul(sq) >> 128usize;
        }
    }
    if r.is_zero() {
        return None;
    }
    Some(if inv { U256::MAX / r } else { r })
}

/// PriceHelper.getPriceFromId.
fn bin_price(id: u32, step: u16) -> Option<U256> {
    pow((ONE << 128usize) + ((U256::from(step) << 128usize) / U256::from(10_000u32)), id as i64 - (1i64 << 23))
}

/// Uint256x256Math.mulShiftRoundDown(x, y, 128): None if the result needs more than 256 bits.
fn msd(x: U256, y: U256) -> Option<U256> {
    let p = x.widening_mul::<256, 4, 512, 8>(y) >> 128usize;
    (p.bit_len() <= 256).then(|| U256::from_limbs(p.as_limbs()[..4].try_into().unwrap()))
}

fn msu(x: U256, y: U256) -> Option<U256> {
    let d = msd(x, y)?;
    if (x.wrapping_mul(y) & mask(128)).is_zero() { Some(d) } else { d.checked_add(ONE) }
}

/// shiftDivRoundDown(x, 128, d) for x < 2^128.
fn sdu(x: U256, d: U256) -> U256 {
    (x << 128usize) / d
}

fn sdu_up(x: U256, d: U256) -> U256 {
    let q = sdu(x, d);
    if ((x << 128usize) % d).is_zero() { q } else { q + ONE }
}

fn s128(x: U256) -> Option<U256> {
    (x.bit_len() <= 128).then_some(x)
}

/// BinHelper.getLiquidity(x, y, price) with its overflow reverts.
fn bin_liq(x: U256, y: U256, pr: U256) -> Option<U256> {
    let l = if x.is_zero() { U256::ZERO } else { pr.checked_mul(x)? };
    if y.is_zero() { Some(l) } else { l.checked_add(y << 128usize) }
}

/// BinHelper.getAmountsOut on one bin: (amount in with fee, amount out, fee, bin drained).
fn bin_amounts(rx: U256, ry: U256, pr: U256, sfy: bool, f18: U256, left: U256) -> Option<(U256, U256, U256, bool)> {
    let bro = if sfy { ry } else { rx };
    let max_in = s128(if sfy { sdu_up(bro, pr) } else { msu(bro, pr)? })?;
    let max_fee = (max_in * f18 + (E18 - f18) - ONE) / (E18 - f18);
    let max_w = s128(max_in + max_fee)?;
    if left >= max_w {
        return Some((max_w, bro, max_fee, true));
    }
    let fee = (left * f18 + E18 - ONE) / E18;
    let amt = left.checked_sub(fee)?;
    let a = s128(if sfy { msd(amt, pr)? } else { sdu(amt, pr) })?;
    Some((left, a.min(bro), fee, false))
}

/// TreeMath.findFirstRight / findFirstLeft over BinPool.State.level0 (+4), level1 (+5), level2 (+6): next non-empty
/// bin below (swapForY) / above `id`; 0xFFFFFF / 0 if none.
fn next_bin(s: &dyn State, mgr: Address, base: U256, id: u32, down: bool) -> u32 {
    let l2 = |k: u64| rd(s, mgr, mapkey(U256::from(k), base + U256::from(6u8)));
    let l1 = |k: u64| rd(s, mgr, mapkey(U256::from(k), base + U256::from(5u8)));
    let l0 = || rd(s, mgr, base + U256::from(4u8));
    let (end, none) = if down { (0u32, 0xFF_FFFFu32) } else { (255, 0) };
    let find = |x: U256, bit: u32| if down { cr(x, bit - 1) } else { cl(x, bit + 1) };
    let edge = |x: U256| if down { msb(x) } else { x.trailing_zeros() as u32 };
    let (k2, b) = ((id >> 8) as u64, id & 255);
    if b != end && let Some(c) = find(l2(k2), b) {
        return ((k2 << 8) | c as u64) as u32;
    }
    let (k1, b) = (k2 >> 8, (k2 & 255) as u32);
    if b != end && let Some(c) = find(l1(k1), b) {
        let k2n = (k1 << 8) | c as u64;
        return ((k2n << 8) as u32) | edge(l2(k2n));
    }
    let b = (k1 & 255) as u32;
    if b != end && let Some(c) = find(l0(), b) {
        let k2n = ((c as u64) << 8) | edge(l1(c as u64)) as u64;
        return ((k2n << 8) as u32) | edge(l2(k2n));
    }
    none
}

/// BinPool.swap for amountSpecified = -x: (output, marginal rate just after it).
fn bin_swap(s: &dyn State, mgr: Address, id: B256, step: u16, sfy: bool, x: U256, rate: bool) -> Option<(U256, f64)> {
    let base = mapkey(U256::from_be_bytes(id.0), U256::from(5u8));
    let s0 = rd(s, mgr, base);
    let (mut aid, pf, lp) = ((s0 & mask(24)).to::<u32>(), ((s0 >> 24usize) & mask(24)).to::<u32>(), ((s0 >> 48usize) & mask(24)).to::<u32>());
    if aid == 0 || lp > 100_000 {
        return None;
    }
    let dir = if sfy { pf & 0xfff } else { pf >> 12 };
    let swap_fee = swap_fee(dir, lp);
    let f18 = U256::from(swap_fee) * E12;
    let (mut left, mut out, mut last) = (x, U256::ZERO, None);
    loop {
        let r = rd(s, mgr, mapkey(U256::from(aid), base + U256::from(1u8)));
        let (rx, ry) = (r & mask(128), r >> 128usize);
        if !(if sfy { ry } else { rx }).is_zero() {
            let pr = bin_price(aid, step)?;
            let (ain, aout, fee, full) = bin_amounts(rx, ry, pr, sfy, f18, left)?;
            left = left.checked_sub(ain)?;
            out = s128(out + aout)?;
            if !ain.is_zero() {
                let f = if pf == 0 || swap_fee == 0 || dir == 0 { U256::ZERO } else if dir == swap_fee { fee } else { s128(fee * U256::from(dir) / U256::from(swap_fee))? };
                let net = ain.checked_sub(f)?;
                let (nx, ny) = if sfy { (s128(rx + net)?, ry - aout) } else { (rx - aout, s128(ry + net)?) };
                if bin_liq(nx, ny, pr)? > MAX_BIN_LIQ {
                    return None;
                }
                last = Some((aid, full && left.is_zero()));
            }
        }
        if left.is_zero() {
            break;
        }
        let n = next_bin(s, mgr, base, aid, sfy);
        if n == 0 || n == 0xFF_FFFF {
            return None;
        }
        aid = n;
    }
    if out.is_zero() || out.bit_len() > 127 {
        return None;
    }
    if !rate {
        return Some((out, 0.0));
    }
    let (mut id, exact) = last?;
    if exact {
        id = next_bin(s, mgr, base, id, sfy);
        if id == 0 || id == 0xFF_FFFF {
            return Some((out, 0.0));
        }
    }
    let p = f64_of(bin_price(id, step)?) / 2f64.powi(128);
    let g = 1.0 - swap_fee as f64 / 1e6;
    Some((out, if sfy { g * p } else { g / p }))
}

/// Learned once per pool from `poolIdToPoolKey` in the manager's storage (CLPoolManager slot 5, BinPoolManager slot 6),
/// confirmed by hashing the key to the PoolId. Hooks: one with beforeSwap/afterSwap return-delta flags can change an
/// exact-input swap's amounts (None); beforeSwap on a dynamic-fee pool may override the LP fee (`asks`); any other hook
/// leaves the amounts to the pool's own math.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.tokens.len() != 2 {
        return None;
    }
    let id = U256::from_be_bytes(p.id.0);
    for slot in [5u8, 6] {
        let b = mapkey(id, U256::from(slot));
        let w: Vec<U256> = (0..5u8).map(|i| rd(s, p.address, b + U256::from(i))).collect();
        let (fee, bm) = (((w[3] >> 160usize) & mask(24)).to::<u32>(), (w[4] & mask(16)).to::<u32>());
        let mut k = [0u8; 192];
        for (n, v) in [w[0], w[1], w[2], w[3] & mask(160), U256::from(fee), w[4]].iter().enumerate() {
            k[32 * n..32 * n + 32].copy_from_slice(&v.to_be_bytes::<32>());
        }
        let cur = |v: U256| Address::from_slice(&v.to_be_bytes::<32>()[12..]);
        if keccak256(k) != p.id || cur(w[3]) != p.address || cur(w[0]) != p.tokens[0] || cur(w[1]) != p.tokens[1] {
            continue;
        }
        let hooked = !w[2].is_zero();
        if hooked && bm & (1 << 10 | 1 << 11) != 0 {
            return None;
        }
        let v = ((w[4] >> 16usize) & mask(24)).to::<u32>();
        let asks = hooked && fee == DYNAMIC && bm & 1 << 6 != 0;
        // (a Bin pool's fee override is not ported)
        if v == 0 || asks && slot == 6 {
            return None;
        }
        return Some(Params { kind: if slot == 5 { Kind::Cl(v as i32) } else { Kind::Bin(v as u16) }, asks });
    }
    None
}

/// `now`: where the pool asks its hook, its answer each way: Some(fee) an override, Some(None) none (the stored fee), None
/// the hook reverts (so does the swap).
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool, now: Option<[Option<Option<u32>>; 2]>) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit_len() > 127 || !rd(s, pool.address, U256::ONE).is_zero() {
        return None;
    }
    let zf = i == 0;
    let over = if p.asks { now?[i]? } else { None };
    match p.kind {
        Kind::Bin(step) => bin_swap(s, pool.address, pool.id, step, zf, x, rate),
        Kind::Cl(ts) => {
            let c = Cl { s, mgr: pool.address, base: mapkey(U256::from_be_bytes(pool.id.0), U256::from(4u8)), ts };
            let f = c.swap(zf, x, rate, over)?;
            let m = if !rate || f.liq.is_zero() {
                0.0
            } else {
                let (g, sp) = (1.0 - f.fee as f64 / 1e6, f64_of(f.price) / 2f64.powi(96));
                if zf { g * sp * sp } else { g / (sp * sp) }
            };
            Some((f.out, m))
        }
    }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// Reads manager storage only: `_paused` (slot 1) and the pool's slot0, liquidity, tick bitmap words and tick nets (CL)
/// or slot0, bin reserves and the 3-level bin tree (Bin).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false, None).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x (right-derivative at breakpoints), in token units.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true, None).map(|r| r.1)
}

/// `quote` for a pool that asks its hook (`asks`), with the hook's answer each way at this state (`eval`'s `now`).
pub fn quote_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, now: [Option<Option<u32>>; 2]) -> Option<U256> {
    eval(p, s, pool, i, j, x, false, Some(now)).map(|r| r.0)
}

pub fn slope_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, now: [Option<Option<u32>>; 2]) -> Option<f64> {
    eval(p, s, pool, i, j, x, true, Some(now)).map(|r| r.1)
}

// ---------- the swap as the engine's SwapSegments (native::segments; tests/segments.rs) ----------

/// What the engine's native walk needs to price a CL pool's swap in direction `zf` (V4's math: `ranges` takes no V3-only
/// step, so its segments hold as for V4): slot0 word and liquidity of the pool's state in the manager's `pools` mapping, the
/// mapping bases of its ticks and bitmap, the fee (the direction's protocol fee over the LP fee: the hook's answer in `now`
/// where the pool asks it, else the stored one), the spacing. None for a bin pool, a paused manager, an uninitialized pool,
/// a hook that reverts or a fee over the maximum: every swap reverts.
pub struct View {
    pub s0: U256,
    pub liq: U256,
    pub ticks: U256,
    pub bm: U256,
    pub fee: u32,
    pub ts: i32,
}

pub fn native_view(p: &Params, s: &dyn State, pool: &Pool, zf: bool, now: Option<[Option<Option<u32>>; 2]>) -> Option<View> {
    let Kind::Cl(ts) = p.kind else { return None };
    if !rd(s, pool.address, ONE).is_zero() {
        return None;
    }
    let over = if p.asks { now?[!zf as usize]? } else { None };
    let base = mapkey(U256::from_be_bytes(pool.id.0), U256::from(4u8));
    let s0 = rd(s, pool.address, base);
    let (pf, lp) = (((s0 >> 184usize) & mask(24)).to::<u32>(), over.unwrap_or(((s0 >> 208usize) & mask(24)).to::<u32>()));
    if (s0 & mask(160)).is_zero() || lp > 1_000_000 {
        return None;
    }
    let fee = swap_fee(if zf { pf & 0xfff } else { pf >> 12 }, lp);
    Some(View { s0, liq: rd(s, pool.address, base + U256::from(3u8)) & mask(128), ticks: base + U256::from(4u8), bm: base + U256::from(5u8), fee, ts })
}

/// The most bins a swap's pieces walk (as the native walk's step budget).
const PIECE_BINS: usize = 10_000;

/// A bin pool's swap in direction `zf` as the engine's pieces (`native::segments::assemble`): each bin paying out on the
/// way, in swap order, as (the integer input that drains it, its reserve, [real gross width, rate p, 0, reserve, bound]),
/// and whether the walk is `complete`. Bins are constant-sum: one affine piece each, p = g rho with rho the bin's rate
/// (price / 2^128 out per unit in for token0 in, 2^128 / price else) and g = 1 - fee (fee = the direction's protocol fee
/// over the LP fee, `swap_fee`, the same in every bin), width = reserve / p. Proven (tests/segments.rs checks them):
/// - Anchors: `bin_amounts` drains a bin exactly when the input left reaches its drain input I = max_in + max_fee
///   (max_in = ceil(reserve / rho), max_fee = ceil(max_in fee / g)), paying the whole reserve: the integer swap of the
///   drains' sum pays the reserves' sum.
/// - M >= E: within the bin the exact swap is in (at input d into it), it pays floor((d - ceil(d fee)) rho) <= p d; the
///   model is at least that far into the same bin (I >= width: the exact swap is behind by D_k = the sum of I - width over
///   the k bins before, each under 1 / g + 1) or past its end (M >= the bin's whole reserve >= E; M is concave: the rates
///   fall bin by bin).
/// - M - E <= 1 + p_k ((2 k + 1) (1 / g + 1) + 1 / g), k the bin the exact swap of x is in (`Segments::bound` finds it by
///   the integer starts): in the same piece p_k D_k + rho_k + 1 (the fee's ceiling one input unit, the floor one output
///   unit); the model a piece or more ahead, under p_k D_{k+1} (concave: the tangent at the next bin bounds it) plus what
///   the exact swap lacks of the bin's reserve, p_k D_k + rho_k + 1.
/// - cap: where `complete`, the input that drains every bin on the way (one more fails: no bin left). Else the start of
///   the first bin whose drain the pool refuses (its liquidity cap, a price out of range) or that would take the input or
///   the output to 2^127 (int128 deltas), or after `PIECE_BINS` bins: caps we impose.
/// None: a CL pool, a paused manager, an uninitialized pool, an LP fee over 10%, a bin pool that asks its hook.
#[allow(clippy::type_complexity)]
pub fn bin_pieces(p: &Params, s: &dyn State, pool: &Pool, zf: bool) -> Option<(Vec<(U256, U256, [f64; 5])>, bool)> {
    let Kind::Bin(step) = p.kind else { return None };
    if p.asks || !rd(s, pool.address, ONE).is_zero() {
        return None;
    }
    let (mgr, base) = (pool.address, mapkey(U256::from_be_bytes(pool.id.0), U256::from(5u8)));
    let s0 = rd(s, mgr, base);
    let (mut aid, pf, lp) = ((s0 & mask(24)).to::<u32>(), ((s0 >> 24usize) & mask(24)).to::<u32>(), ((s0 >> 48usize) & mask(24)).to::<u32>());
    if aid == 0 || lp > 100_000 {
        return None;
    }
    let dir = if zf { pf & 0xfff } else { pf >> 12 };
    let fee = swap_fee(dir, lp);
    let (f18, g) = (U256::from(fee) * E12, 1.0 - fee as f64 / 1e6);
    let (mut v, mut xin, mut xout) = (Vec::new(), U256::ZERO, U256::ZERO);
    let lim = ONE << 127usize;
    loop {
        let r = rd(s, mgr, mapkey(U256::from(aid), base + ONE));
        let (rx, ry) = (r & mask(128), r >> 128usize);
        let bro = if zf { ry } else { rx };
        if !bro.is_zero() {
            // (the drain as `bin_swap` takes it, with its checks; a refused one ends the pieces)
            let Some((pr, (ain, aout, fa, true))) = bin_price(aid, step).and_then(|pr| Some((pr, bin_amounts(rx, ry, pr, zf, f18, U256::MAX)?))) else { return Some((v, false)) };
            let f = if pf == 0 || fee == 0 || dir == 0 { U256::ZERO } else if dir == fee { fa } else { fa * U256::from(dir) / U256::from(fee) };
            let net = ain - f;
            let (nx, ny) = if zf { (rx + net, ry - aout) } else { (rx - aout, ry + net) };
            if v.len() == PIECE_BINS || nx > mask(128) || ny > mask(128) || f > mask(128) || bin_liq(nx, ny, pr).is_none_or(|l| l > MAX_BIN_LIQ) || xin + ain >= lim || xout + aout >= lim {
                return Some((v, false));
            }
            let rho = if zf { f64_of(pr) / 2f64.powi(128) } else { 2f64.powi(128) / f64_of(pr) };
            let (pk, k) = (g * rho, v.len() as f64);
            v.push((ain, aout, [f64_of(bro) / pk, pk, 0.0, f64_of(bro), 1.0 + pk * ((2.0 * k + 1.0) * (1.0 / g + 1.0) + 1.0 / g)]));
            (xin, xout) = (xin + ain, xout + aout);
        }
        let n = next_bin(s, mgr, base, aid, zf);
        if n == 0 || n == 0xFF_FFFF {
            return Some((v, true));
        }
        aid = n;
    }
}

// ---------- curve: v3forks' proven output bound (exact known prefix of the swap path, fee floor, proven tail) ----------

/// The CL walk's steps (bitmap words) and liquid ranges, as v3forks; the most bins a bin walk takes (it must be complete).
const MAX_STEPS: usize = 8192;
const MAX_SEGS: usize = 48;
const MAX_BINS: usize = 256;

/// The swap path from the current state: CL liquid ranges (from, to, L) in swap order and the sqrt price where the walk
/// stopped short of the price limit (None: at it); or every bin that pays out, in swap order, as (price, reserve paid).
enum Walk {
    Cl(Vec<(U256, U256, U256)>, Option<U256>),
    Bin(Vec<(U256, U256)>),
}

/// `curve`'s path and fee floor, from the reads of `quote`. The floor is the least fee any swap of this state pays that
/// way: the stored protocol fee of the direction (only the manager's fee controller sets it) over an LP fee of 0 where the
/// pool asks its hook (beforeSwap may override with any fee, LPFeeLibrary allows 0), else over the stored LP fee (the key's
/// for a static pool; a dynamic pool's hook without beforeSwap can change it only by a transaction, a new state);
/// `swap_fee` never falls as the LP fee rises. None where every swap reverts (paused manager, uninitialized pool, a price
/// at the limit, a stored fee over the maximum), a crossing needs an invalid liquidity, or a bin walk is not complete
/// within MAX_BINS paying bins and MAX_STEPS bins.
fn path(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Walk, u32)> {
    if i > 1 || j > 1 || i == j || !rd(s, pool.address, ONE).is_zero() {
        return None;
    }
    let (zf, mgr, id) = (i == 0, pool.address, U256::from_be_bytes(pool.id.0));
    match p.kind {
        Kind::Cl(ts) => {
            let c = Cl { s, mgr, base: mapkey(id, U256::from(4u8)), ts };
            let s0 = c.rd(c.base);
            let (mut pr, mut tick) = (s0 & mask(160), s24(s0 >> 160usize));
            let (pf, lp) = (((s0 >> 184usize) & mask(24)).to::<u32>(), ((s0 >> 208usize) & mask(24)).to::<u32>());
            let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
            if pr.is_zero() || lp > 1_000_000 || (zf && pr <= limit) || (!zf && pr >= limit) {
                return None;
            }
            let fmin = swap_fee(if zf { pf & 0xfff } else { pf >> 12 }, if p.asks { 0 } else { lp });
            let (mut liq, mut segs) = (c.rd(c.base + U256::from(3u8)) & mask(128), Vec::new());
            for _ in 0..MAX_STEPS {
                if pr == limit {
                    return Some((Walk::Cl(segs, None), fmin));
                }
                if segs.len() >= MAX_SEGS {
                    break;
                }
                let (nt, init) = c.next_tick(tick, zf);
                let nt = nt.clamp(MIN_TICK, MAX_TICK);
                let sn = sqrt_at(nt);
                let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
                if (zf && tgt > pr) || (!zf && tgt < pr) {
                    return None;
                }
                if !liq.is_zero() && pr != tgt {
                    match segs.last_mut() {
                        Some(e) if e.2 == liq && e.1 == pr => e.1 = tgt,
                        _ => segs.push((pr, tgt, liq)),
                    }
                }
                pr = tgt;
                if pr == sn {
                    if init {
                        let net = lo(c.rd(mapkey(word(nt as i64), c.base + U256::from(4u8))) >> 128usize) as i128;
                        let d = if zf { net.checked_neg()? } else { net };
                        liq = if d < 0 { liq.checked_sub(U256::from(d.unsigned_abs()))? } else { liq.checked_add(U256::from(d as u128))? };
                        if liq > mask(128) {
                            return None;
                        }
                    }
                    tick = if zf { nt - 1 } else { nt };
                }
            }
            Some((Walk::Cl(segs, Some(pr)), fmin))
        }
        Kind::Bin(step) => {
            let base = mapkey(id, U256::from(5u8));
            let s0 = rd(s, mgr, base);
            let (mut aid, pf, lp) = ((s0 & mask(24)).to::<u32>(), ((s0 >> 24usize) & mask(24)).to::<u32>(), ((s0 >> 48usize) & mask(24)).to::<u32>());
            if aid == 0 || lp > 100_000 {
                return None;
            }
            let fmin = swap_fee(if zf { pf & 0xfff } else { pf >> 12 }, lp);
            let mut bins = Vec::new();
            for _ in 0..MAX_STEPS {
                let r = rd(s, mgr, mapkey(U256::from(aid), base + ONE));
                let out = if zf { r >> 128usize } else { r & mask(128) };
                if !out.is_zero() {
                    if bins.len() == MAX_BINS {
                        return None;
                    }
                    bins.push((bin_price(aid, step)?, out));
                }
                aid = next_bin(s, mgr, base, aid, zf);
                if aid == 0 || aid == 0xFF_FFFF {
                    return Some((Walk::Bin(bins), fmin));
                }
            }
            None
        }
    }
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

/// (1 - fmin / 1e6) and the bin's rate of output per net input: price / 2^128 selling X, 2^128 / price selling Y.
fn gains(fmin: u32) -> Iv {
    Iv::p((1_000_000 - fmin) as f64).div(Iv::p(1e6))
}

fn bin_rate(zf: bool, pr: U256) -> Iv {
    let q = Iv::p(2f64.powi(128));
    if zf { Iv::n(pr).div(q) } else { q.div(Iv::n(pr)) }
}

/// v3forks' `envelope` (CL: its finite tail): (0, r, b, k) with out(x) <= min(r x / (1 + b x), k) for every executing input.
/// CL: the real reference of the path (retained fraction g = 1 - fmin / 1e6, per range F(z) = y + rho z / (1 + beta z)) is
/// above every executed output: each step's input rounds up and its fee at least the floor's, its output and next price
/// round against the swapper, gaps are crossed for free; past the prefix (`end`) a range of liquidity 2^128 - 1 (the most a
/// uint128 holds, more reverts the swap) to the price limit. Bins: per bin out <= g rate x (fee rounded up, output down)
/// and at most its reserve R, and draining it takes at least R / (g rate) (max in rounded up, its fee up), so each bin is the
/// line g rate of that length; the walk is complete, nothing past it pays. r the largest rate; b the largest curvature for
/// which H covers every piece (scanned, then certified on outward intervals); k the output capacity.
fn envelope(zf: bool, fmin: u32, w: &Walk) -> Option<(f64, f64, f64, f64)> {
    if fmin >= 1_000_000 {
        return None;
    }
    let (q, g) = (Iv::p(2f64.powi(96)), gains(fmin));
    let (mut pcs, mut x, mut f) = (Vec::new(), Iv::p(0.0), Iv::p(0.0));
    let cap = match w {
        Walk::Cl(segs, end) => {
            for &(p, t, l) in segs {
                let (pp, tt, ll, dd) = (Iv::n(p), Iv::n(t), Iv::n(l), Iv::n(if p > t { p - t } else { t - p }));
                let (i, j, rho, beta) = if zf {
                    (ll.mul(q).mul(dd).div(pp.mul(tt)), ll.mul(dd).div(q), g.mul(pp).mul(pp).div(q.mul(q)), g.mul(pp).div(ll.mul(q)))
                } else {
                    (ll.mul(dd).div(q), ll.mul(q).mul(dd).div(pp.mul(tt)), g.mul(q).mul(q).div(pp.mul(pp)), g.mul(q).div(ll.mul(pp)))
                };
                let t = i.div(g);
                pcs.push(Pc { x, f, rho, beta, t });
                x = x.add(t);
                f = f.add(j);
            }
            match end {
                None if pcs.is_empty() => return None,
                None => f,
                Some(s) => {
                    let (ss, m) = (Iv::n(*s), Iv::n(U256::MAX >> 128usize));
                    let (rho, beta, y, z) = if zf {
                        let ds = Iv::n(s.checked_sub(MIN_SQRT)?);
                        (g.mul(ss).mul(ss).div(q.mul(q)), g.mul(ss).div(m.mul(q)), m.mul(ds).div(q), m.mul(q).mul(ds).div(g.mul(ss).mul(Iv::n(MIN_SQRT))))
                    } else {
                        let ds = Iv::n(MAX_SQRT.checked_sub(*s)?);
                        (g.mul(q).mul(q).div(ss.mul(ss)), g.mul(q).div(m.mul(ss)), m.mul(q).mul(ds).div(ss.mul(Iv::n(MAX_SQRT))), m.mul(ds).div(g.mul(q)))
                    };
                    pcs.push(Pc { x, f, rho, beta, t: z });
                    f.add(y)
                }
            }
        }
        Walk::Bin(bins) => {
            for &(pr, res) in bins {
                let (rho, j) = (g.mul(bin_rate(zf, pr)), Iv::n(res));
                let t = j.div(rho);
                pcs.push(Pc { x, f, rho, beta: Iv::p(0.0), t });
                x = x.add(t);
                f = f.add(j);
            }
            f
        }
    };
    let r = pcs.iter().map(|c| c.rho.1).fold(0.0, f64::max);
    let k = up(cap.1);
    if !(r.is_finite() && r > 0.0 && k >= 0.0) {
        return None;
    }
    // cancellation-free deficit d = r x - f at each piece origin (all terms are nonnegative since r >= rho)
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

/// `pieces_of`' groups as index ranges: the first `n` one each, then 2, 4, 8, ...
fn groups(len: usize, n: usize) -> Vec<(usize, usize)> {
    let (mut v, mut at, mut size) = (Vec::new(), 0, 1);
    while at < len {
        let to = (at + size).min(len);
        v.push((at, to));
        (at, size) = (to, if v.len() < n { 1 } else { 2 * size });
    }
    v
}

/// v3forks' `pieces_of` (CL: its finite tail): the first `n` ranges or bins one piece each; the rest in groups of 2, 4, 8,
/// ..., each capped at what its ranges or bins hold. CL: the rate after the fee floor where the swap enters the group, the
/// curvature of its largest liquidity there (rates only fall along the walk and gaps are crossed for free), then from where
/// the walk stopped a tail of liquidity 2^128 - 1 without cap. Bins: lines (curvature 0) at the group's largest rate.
fn pieces_of(zf: bool, fmin: u32, w: &Walk, n: usize) -> Option<Vec<[f64; 3]>> {
    if fmin >= 1_000_000 {
        return None;
    }
    let (q, g) = (Iv::p(2f64.powi(96)), gains(fmin));
    let (mut out, mut tail) = (Vec::<[f64; 3]>::new(), None);
    match w {
        Walk::Cl(segs, end) => {
            if end.is_none() && segs.is_empty() {
                return None;
            }
            // rate (up) and curvature (down) of liquidity l entered at sqrt price s: g u^2 and 1 / (l u), u = s / Q or Q / s
            let rq = |s: U256, l: Iv| {
                let ss = Iv::n(s);
                if zf { (g.mul(ss).mul(ss).div(q.mul(q)).1, q.div(l.mul(ss)).0) } else { (g.mul(q).mul(q).div(ss.mul(ss)).1, ss.div(l.mul(q)).0) }
            };
            // what a range holds on the way (up)
            let hold = |&(a, b, l): &(U256, U256, U256)| {
                let (ll, dd) = (Iv::n(l), Iv::n(if a > b { a - b } else { b - a }));
                if zf { ll.mul(dd).div(q).1 } else { ll.mul(q).mul(dd).div(Iv::n(a).mul(Iv::n(b))).1 }
            };
            for (a, b) in groups(segs.len(), n) {
                let gr = &segs[a..b];
                let (r, c) = rq(gr[0].0, Iv::n(gr.iter().map(|x| x.2).max()?));
                out.push([r, c, gr.iter().map(hold).fold(0.0, |a, k| up(a + k))]);
            }
            if let Some(from) = end {
                let (r, c) = rq(*from, Iv::n(U256::MAX >> 128usize));
                tail = Some([r, c, f64::INFINITY]);
            }
        }
        Walk::Bin(bins) => {
            for (a, b) in groups(bins.len(), n) {
                let gr = &bins[a..b];
                out.push([gr.iter().map(|x| g.mul(bin_rate(zf, x.0)).1).fold(0.0, f64::max), 0.0, gr.iter().map(|x| fup(x.1)).fold(0.0, |a, k| up(a + k))]);
            }
        }
    }
    out.extend(tail);
    (!out.is_empty() && out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0)).then_some(out)
}

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input x, as (c, r, b, k) (c = 0): the
/// exact known prefix of the swap path (CL: at most MAX_STEPS bitmap words and MAX_SEGS ranges, then the tail of `envelope`;
/// bins: the complete walk), at the fee floor of `path`, so for any fee the pool can charge (`quote_at`'s every answer).
/// None where `path` or `envelope` is. A missed read voids it (the caller's miss flag).
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (w, fmin) = path(p, s, pool, i, j)?;
    envelope(i == 0, fmin, &w)
}

/// The same path as output pieces [r, q, k] (v3forks::pieces' contract: at most r z / (1 + r q z) of the share z of the
/// input a piece takes, and at most k), the first `n` liquid ranges one piece each.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (w, fmin) = path(p, s, pool, i, j)?;
    pieces_of(i == 0, fmin, &w, n)
}

/// Both from one walk.
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (w, fmin) = path(p, s, pool, i, j)?;
    Some((envelope(i == 0, fmin, &w)?, pieces_of(i == 0, fmin, &w, n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_math() {
        assert_eq!(sqrt_at(0), ONE << 96usize);
        assert_eq!(sqrt_at(MIN_TICK), MIN_SQRT);
        assert_eq!(sqrt_at(MAX_TICK), MAX_SQRT);
        assert_eq!(sqrt_at(1), uint!(79232123823359799118286999568_U256));
        assert_eq!(sqrt_at(-1), uint!(79224201403219477170569942574_U256));
    }

    #[test]
    fn bin_price_at_active_id_is_one() {
        assert_eq!(bin_price(1 << 23, 25), Some(ONE << 128usize));
        let (up, down) = (bin_price((1 << 23) + 1, 25).unwrap(), bin_price((1 << 23) - 1, 25).unwrap());
        assert!(up > ONE << 128usize && down < ONE << 128usize);
    }
}

#[cfg(test)]
mod slope_tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};

    #[derive(Default)]
    struct Mem(HashMap<(Address, B256), U256>);

    impl State for Mem {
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

    const TS: i32 = 60;
    const FEE: u32 = 3000;
    const STEP: u16 = 25;
    const A: u32 = 1 << 23;
    const L: u128 = 1_000_000_000_000_000_000_000_000;
    const R: u128 = 1_000_000_000_000_000_000_000;

    fn pool(m: Mem, p: Params) -> (Mem, Params, Pool) {
        (m, p, Pool { address: Address::repeat_byte(1), hub: Address::ZERO, id: B256::repeat_byte(7), tokens: vec![Address::repeat_byte(2), Address::repeat_byte(3)] })
    }

    /// A CL pool at `tick` (price sqrt_at(tick)) holding the liquidity ranges (lower tick, upper tick, liquidity).
    fn cl(tick: i32, ranges: &[(i32, i32, u128)]) -> (Mem, Params, Pool) {
        let (mgr, id) = (Address::repeat_byte(1), B256::repeat_byte(7));
        let mut m = Mem::default();
        let base = mapkey(U256::from_be_bytes(id.0), U256::from(4u8));
        let at = |k: u64| B256::from(base + U256::from(k));
        m.0.insert((mgr, B256::from(base)), sqrt_at(tick) | U256::from(tick as u32 & 0xff_ffff) << 160usize | U256::from(FEE) << 208usize);
        m.0.insert((mgr, at(3)), U256::from(ranges.iter().filter(|r| r.0 <= tick && tick < r.1).map(|r| r.2).sum::<u128>()));
        let mut net = BTreeMap::new();
        for &(lo, hi, l) in ranges {
            *net.entry(lo).or_insert(0i128) += l as i128;
            *net.entry(hi).or_insert(0i128) -= l as i128;
        }
        for (t, n) in net {
            let c = t.div_euclid(TS);
            let k = B256::from(mapkey(word((c >> 8) as i64), base + U256::from(5u8)));
            let w = m.0.get(&(mgr, k)).copied().unwrap_or_default() | ONE << (c & 255) as usize;
            m.0.insert((mgr, k), w);
            m.0.insert((mgr, B256::from(mapkey(word(t as i64), base + U256::from(4u8)))), U256::from(n as u128) << 128usize | U256::from(n.unsigned_abs()));
        }
        pool(m, Params { kind: Kind::Cl(TS), asks: false })
    }

    /// A bin pool with active bin `active` and the bins (id, reserve X, reserve Y); non-empty bins are put in the 3-level tree.
    fn bins(active: u32, list: &[(u32, u128, u128)]) -> (Mem, Params, Pool) {
        let (mgr, id) = (Address::repeat_byte(1), B256::repeat_byte(7));
        let mut m = Mem::default();
        let base = mapkey(U256::from_be_bytes(id.0), U256::from(5u8));
        m.0.insert((mgr, B256::from(base)), U256::from(active) | U256::from(FEE) << 48usize);
        let or = |m: &mut Mem, k: U256, bit: u32| {
            let k = B256::from(k);
            let w = m.0.get(&(mgr, k)).copied().unwrap_or_default() | ONE << bit as usize;
            m.0.insert((mgr, k), w);
        };
        for &(i, x, y) in list {
            if x | y == 0 {
                continue;
            }
            or(&mut m, base + U256::from(4u8), i >> 16);
            or(&mut m, mapkey(U256::from(i >> 16), base + U256::from(5u8)), (i >> 8) & 255);
            or(&mut m, mapkey(U256::from(i >> 8), base + U256::from(6u8)), i & 255);
            m.0.insert((mgr, B256::from(mapkey(U256::from(i), base + ONE))), U256::from(x) | U256::from(y) << 128usize);
        }
        pool(m, Params { kind: Kind::Bin(STEP), asks: false })
    }

    /// (1 - fee) * price: of the tick (CL: token1 per token0 for zf, its inverse otherwise) or of the bin id.
    fn rate(cl: bool, t: i32, zf: bool) -> f64 {
        let g = 1.0 - FEE as f64 / 1e6;
        if cl {
            let p = f64_of(sqrt_at(t)) / 2f64.powi(96);
            g * if zf { p * p } else { 1.0 / (p * p) }
        } else {
            let p = f64_of(bin_price(A.wrapping_add_signed(t), STEP).unwrap()) / 2f64.powi(128);
            g * if zf { p } else { 1.0 / p }
        }
    }

    /// slope(x) bounds the gain of every larger input (up to rounding: 8 units each side), and is the tangent of the
    /// curve over a small step inside the first liquid range.
    fn check(p: &Params, m: &Mem, pl: &Pool, zf: bool, x: U256, s: f64) {
        let (i, j) = if zf { (0, 1) } else { (1, 0) };
        let q = quote(p, m, pl, i, j, x).unwrap();
        for k in 0..=26u32 {
            for c in [1u64, 3] {
                let d = U256::from(c) * U256::from(10u8).pow(U256::from(k));
                if let Some(q2) = quote(p, m, pl, i, j, x + d) {
                    let gain = f64_of(q2.saturating_sub(q));
                    assert!(gain <= s * (f64_of(d) + 8.0) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {gain} above slope {s}");
                }
            }
        }
        let d = U256::from(10u64).pow(U256::from(15u8));
        if let (Some(q2), true) = (quote(p, m, pl, i, j, x + d), s > 1e-3) {
            let fd = f64_of(q2 - q) / f64_of(d);
            assert!((fd - s).abs() / s < 1e-6, "x {x}: slope {s} against difference {fd}");
        }
    }

    fn near(a: f64, b: f64) -> bool {
        (a / b - 1.0).abs() < 1e-9
    }

    #[test]
    fn cl_current_range_empty() {
        for far in [600, 99_000] {
            let e = far + 1020 - 1020 % TS;
            let (m, p, pl) = cl(0, &[(-e, -far, L), (far, e, L)]);
            for (zf, t) in [(true, -far), (false, far)] {
                let (i, j) = if zf { (0, 1) } else { (1, 0) };
                for x in [1u64, 1000] {
                    let s = slope(&p, &m, &pl, i, j, U256::from(x)).unwrap();
                    assert!(near(s, rate(true, t, zf)) && s < rate(true, 0, zf) * 0.99, "far {far} zf {zf} x {x}: slope {s} rate {}", rate(true, t, zf));
                    check(&p, &m, &pl, zf, U256::from(x), s);
                }
            }
        }
    }

    #[test]
    fn cl_ends_on_tick() {
        for zf in [true, false] {
            let t = |d: i32| if zf { -d } else { d };
            let rg = |a: i32, b: i32, l: u128| if zf { (-b, -a, l) } else { (a, b, l) };
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            for (beyond, next) in [(Some(rg(600, 1200, L)), Some(600)), (Some(rg(1200, 1800, 2 * L)), Some(1200)), (None, None)] {
                let (m, p, pl) = cl(t(10), &[Some(rg(0, 600, L)), beyond].into_iter().flatten().collect::<Vec<_>>());
                let (nx, ain, _, fa) = step(sqrt_at(t(10)), sqrt_at(t(600)), U256::from(L), ONE << 120usize, FEE).unwrap();
                assert_eq!(nx, sqrt_at(t(600)));
                let xb = ain + fa;
                let s = slope(&p, &m, &pl, i, j, xb - U256::from(1000u64)).unwrap();
                assert!(near(s, rate(true, t(600), zf)), "before the tick: {s}");
                for x in [xb, xb + ONE, xb + U256::from(1_000_000u64)] {
                    match next {
                        Some(d) => {
                            let s = slope(&p, &m, &pl, i, j, x).unwrap();
                            assert!(near(s, rate(true, t(d), zf)), "zf {zf} beyond {d} x {x}: slope {s} rate {}", rate(true, t(d), zf));
                            check(&p, &m, &pl, zf, x, s);
                        }
                        None if x == xb => assert_eq!(slope(&p, &m, &pl, i, j, x), Some(0.0)),
                        None => assert_eq!((quote(&p, &m, &pl, i, j, x), slope(&p, &m, &pl, i, j, x)), (None, None)),
                    }
                }
            }
        }
    }

    #[test]
    fn cl_no_liquidity_that_way() {
        let (m, p, pl) = cl(0, &[(600, 1200, L)]);
        assert_eq!((quote(&p, &m, &pl, 0, 1, ONE), slope(&p, &m, &pl, 0, 1, ONE)), (None, None));
        assert!(slope(&p, &m, &pl, 1, 0, ONE).is_some());
        let (m, p, pl) = cl(0, &[]);
        for (i, j) in [(0, 1), (1, 0)] {
            assert_eq!((quote(&p, &m, &pl, i, j, ONE), slope(&p, &m, &pl, i, j, ONE)), (None, None));
        }
    }

    /// Bins at ids A + d*sign: X is swapped for Y (zf, ids fall, the bins below the active one hold Y) or Y for X (ids rise).
    #[test]
    fn bin_current_bin_empty() {
        for zf in [true, false] {
            let sg = if zf { -1 } else { 1 };
            let b = |d: i32| (A.wrapping_add_signed(sg * d), if zf { 0 } else { R }, if zf { R } else { 0 });
            let (m, p, pl) = bins(A, &[b(5), b(8), b(300)]);
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            let x1 = (0..40).map(|k| U256::from(10u8).pow(U256::from(k))).find(|x| quote(&p, &m, &pl, i, j, *x).is_some()).unwrap();
            let s = slope(&p, &m, &pl, i, j, x1).unwrap();
            assert!(near(s, rate(false, sg * 5, zf)) && s < rate(false, 0, zf), "zf {zf}: slope {s} rate {}", rate(false, sg * 5, zf));
            check(&p, &m, &pl, zf, x1, s);
        }
    }

    #[test]
    fn bin_drained_exactly() {
        for zf in [true, false] {
            let sg = if zf { -1 } else { 1 };
            let b = |d: i32| (A.wrapping_add_signed(sg * d), if zf { 0 } else { R }, if zf { R } else { 0 });
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            for (beyond, next) in [(Some(b(1)), Some(1)), (Some(b(4)), Some(4)), (Some(b(600)), Some(600)), (None, None)] {
                let list: Vec<_> = [Some(b(0)), beyond].into_iter().flatten().collect();
                let (m, p, pl) = bins(A, &list);
                let f18 = U256::from(FEE) * E12;
                let (xb, ..) = bin_amounts(U256::from(list[0].1), U256::from(list[0].2), bin_price(A, STEP).unwrap(), zf, f18, U256::from(L)).unwrap();
                let s = slope(&p, &m, &pl, i, j, xb - U256::from(1000u64)).unwrap();
                assert!(near(s, rate(false, 0, zf)), "inside the bin: {s}");
                for x in [xb, xb + ONE, xb + U256::from(1_000_000u64)] {
                    match next {
                        Some(d) => {
                            let s = slope(&p, &m, &pl, i, j, x).unwrap();
                            assert!(near(s, rate(false, sg * d, zf)), "zf {zf} beyond {d} x {x}: slope {s} rate {}", rate(false, sg * d, zf));
                            check(&p, &m, &pl, zf, x, s);
                        }
                        None if x == xb => assert_eq!(slope(&p, &m, &pl, i, j, x), Some(0.0)),
                        None => assert_eq!((quote(&p, &m, &pl, i, j, x), slope(&p, &m, &pl, i, j, x)), (None, None)),
                    }
                }
            }
        }
    }

    #[test]
    fn bin_no_liquidity_that_way() {
        let (m, p, pl) = bins(A, &[(A + 3, R, 0)]);
        assert_eq!((quote(&p, &m, &pl, 0, 1, U256::from(10u8).pow(U256::from(6u8))), slope(&p, &m, &pl, 0, 1, U256::from(10u8).pow(U256::from(6u8)))), (None, None));
        assert!(slope(&p, &m, &pl, 1, 0, U256::from(10u8).pow(U256::from(6u8))).is_some());
        let (m, p, pl) = bins(A, &[]);
        assert_eq!(slope(&p, &m, &pl, 0, 1, U256::from(10u8).pow(U256::from(6u8))), None);
    }

    // ---- curve tests ----

    /// min(r x / (1 + b x), k) at x, rounded up (c = 0).
    fn ub(t: (f64, f64, f64, f64), x: U256) -> f64 {
        assert_eq!(t.0, 0.0);
        let (xl, xu) = (fdn(x), fup(x));
        let h = if xu == 0.0 { 0.0 } else { up(up(t.1 * xu) / dn(1.0 + dn(t.2 * xl))) };
        h.min(t.3)
    }

    /// The most of min(r z / (1 + r q z), k) - d z over z >= 0, rounded up: what a piece adds to a line of slope d.
    fn over(p: &[f64; 3], d: f64) -> f64 {
        let (r, q, k) = (p[0], p[1], p[2]);
        if r <= d {
            return 0.0;
        }
        let free = if q > 0.0 { (r.sqrt() - d.sqrt()).powi(2) / (r * q) } else { f64::INFINITY };
        let at = if q > 0.0 { ((r / d).sqrt() - 1.0) / (r * q) } else { f64::INFINITY };
        let full = if q * k < 1.0 { k / (r * (1.0 - q * k)) } else { f64::INFINITY };
        (if at <= full { free } else { k - d * full }) * (1.0 + 1e-12)
    }

    /// 1..9 x 10^e (e 0..39) and 10^40..10^76: dust to far past any depth; plus the capacity edge (bisected) and fractions of it.
    fn sizes(q: &dyn Fn(U256) -> Option<U256>) -> Vec<U256> {
        let mut v: Vec<U256> = (0..=39u32).flat_map(|e| (1..=9u8).map(move |m| U256::from(m) * U256::from(10u8).pow(U256::from(e)))).collect();
        v.extend((40..=76u32).map(|e| U256::from(10u8).pow(U256::from(e))));
        let top = v.iter().copied().filter(|&x| q(x).is_some()).max().unwrap_or(ONE);
        let (mut lo_, mut hi) = (top, top * U256::from(10u8));
        for _ in 0..200 {
            if hi - lo_ <= ONE.max(lo_ >> 40usize) {
                break;
            }
            let m = (lo_ + hi) / U256::from(2u8);
            if q(m).is_some() { lo_ = m } else { hi = m }
        }
        v.extend([lo_ - ONE.min(lo_), lo_, lo_ * U256::from(9u8) / U256::from(10u8), lo_ / U256::from(2u8), lo_ / U256::from(100u8)]);
        v.sort();
        v.dedup();
        v
    }

    /// Rewrites slot0's protocol fee (zeroForOne | oneForZero << 12) and stored LP fee.
    fn set(m: &mut Mem, cl: bool, pf: u32, lp: u32) {
        let (a, sh) = (Address::repeat_byte(1), if cl { 184usize } else { 24 });
        let k = B256::from(mapkey(U256::from_be_bytes(B256::repeat_byte(7).0), U256::from(if cl { 4u8 } else { 5 })));
        let w = m.0[&(a, k)] & !(mask(48) << sh) | U256::from(pf) << sh | U256::from(lp) << (sh + 24);
        m.0.insert((a, k), w);
    }

    /// Position patterns on the 60-tick grid around tick 0 (v3forks' curve fixtures).
    fn patterns() -> Vec<(&'static str, Vec<(i32, i32, u128)>)> {
        let big = 887_220;
        vec![
            ("single", vec![(-120, 120, L)]),
            ("two ranges", vec![(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)]),
            ("gaps", vec![(-120, 120, L), (-480, -240, L), (240, 480, L)]),
            ("empty current", vec![(-480, -240, L), (240, 480, L)]),
            ("full range", vec![(-big, big, 10u128.pow(18))]),
            ("full plus narrow", vec![(-big, big, 10u128.pow(12)), (-60, 60, 10u128.pow(24)), (-600, 600, 10u128.pow(20))]),
            ("thin", vec![(-120, 120, 1_000), (-600, 600, 7)]),
            ("huge", vec![(-big, big, (1u128 << 127) / 3), (-60, 60, 1u128 << 126)]),
            ("rising", vec![(-60, 60, 10u128.pow(10)), (60, 120, 10u128.pow(14)), (120, 180, 10u128.pow(18)), (180, 240, 10u128.pow(22)), (-120, -60, 10u128.pow(14)), (-180, -120, 10u128.pow(18)), (-240, -180, 10u128.pow(22))]),
            ("many", (0..40).map(|k| (-60 * (k + 1), 60 * (k + 1), 10u128.pow(15) * (1 + k as u128 % 5))).collect()),
            ("crowded (cut)", (0..300).map(|k| (-60 * (k + 1), 60 * (k + 1), 10u128.pow(12) * (1 + k as u128 % 7))).collect()),
            ("far", vec![(-big, -887_160, 10u128.pow(20)), (887_160, big, 10u128.pow(20)), (-60, 60, 10u128.pow(9))]),
            ("dust before a gap", (0..10).flat_map(|k| [(-60 * (k + 1), -60 * k, 1_000 + k as u128), (60 * k, 60 * (k + 1), 1_000 + k as u128)]).chain([(-3000, -1200, 10u128.pow(15)), (1200, 3000, 10u128.pow(15))]).collect()),
        ]
    }

    /// Bin patterns around the active bin A: (name, active id, bins); Y below A, X above, both in A.
    fn bin_patterns() -> Vec<(&'static str, u32, Vec<(u32, u128, u128)>)> {
        let side = |ds: &[u32], r: &dyn Fn(u32) -> u128| ds.iter().flat_map(|&d| [(A - d, 0, r(d)), (A + d, r(d), 0)]).collect::<Vec<_>>();
        let with = |mut v: Vec<(u32, u128, u128)>, a: (u32, u128, u128)| {
            v.push(a);
            v
        };
        vec![
            ("one bin", A, vec![(A, R, R)]),
            ("uniform", A, with(side(&(1..=20).collect::<Vec<_>>(), &|_| R), (A, R, R))),
            ("gaps", A, with(side(&[1, 5, 50, 600], &|_| R), (A, R / 3, R / 7))),
            ("thin", A, with(side(&[1, 2, 3, 4], &|_| 1_000), (A, 1_000, 1_000))),
            ("rising", A, side(&(1..=6).collect::<Vec<_>>(), &|d| R * 10u128.pow(d))),
            ("empty active", A, side(&(3..=10).collect::<Vec<_>>(), &|d| R / d as u128)),
            ("many", A + 7, side(&(1..=200).collect::<Vec<_>>(), &|d| R + d as u128 * 12_345)),
        ]
    }

    type Q<'a> = Box<dyn Fn(U256) -> Option<U256> + 'a>;

    /// Every executing output of every quoter (each fee the pool can charge) is under the curve (rounded up) and under the
    /// pieces' line a + d z of each slope tried (held 1, 2, 6); `shape` = (`curve`, `pieces`). Returns (checks, executing
    /// sizes of the least) and the ratio curve / quote at the fee read now (quoter `now`) at the first sizes whose output
    /// reaches 1e-6, 1e-3 and 1/2 of the largest.
    fn bounded(tag: &str, p: &Params, m: &Mem, pl: &Pool, zf: bool, qs: &[Q], now: usize) -> (usize, usize, [f64; 3]) {
        let (i, j) = if zf { (0, 1) } else { (1, 0) };
        let Some(c) = curve(p, m, pl, i, j) else {
            for q in qs {
                assert!(sizes(q.as_ref()).iter().all(|&x| q(x).is_none()), "{tag}: no curve but something executes");
            }
            return (0, 0, [f64::NAN; 3]);
        };
        assert!(c.1 > 0.0 && c.2 >= 0.0 && c.3 >= 0.0, "{tag}: {c:?}");
        let (mut n, mut least) = (0, usize::MAX);
        for q in qs {
            let outs: Vec<(U256, U256)> = sizes(q.as_ref()).into_iter().filter_map(|x| q(x).map(|y| (x, y))).collect();
            least = least.min(outs.len());
            for &(x, y) in &outs {
                assert!(fup(y) <= ub(c, x), "{tag}: x {x} out {y} > curve {:e} of {c:?}", ub(c, x));
                n += 1;
            }
            for held in [1, 2, 6] {
                let v = pieces(p, m, pl, i, j, held).expect("pieces where a curve is");
                if held == 6 {
                    let (c2, v2) = shape(p, m, pl, i, j, held).unwrap();
                    assert!(c2 == c && v2.as_ref() == Some(&v), "{tag}: shape differs");
                }
                let cap = v.iter().map(|p| p[2]).sum::<f64>();
                for d in v.iter().flat_map(|p| [1.0, 0.999, 0.9, 0.5, 0.1, 1e-3, 1e-6].map(|f| p[0] * f)) {
                    let a = v.iter().map(|p| over(p, d)).sum::<f64>();
                    for &(x, y) in outs.iter().filter(|_| a.is_finite()) {
                        let (o, l) = (fup(y), a + d * fdn(x));
                        assert!(o <= l * (1.0 + 1e-12) + 1.0 && o <= cap * (1.0 + 1e-12) + 1.0, "{tag} held {held}: out {y} at {x} above the line {a:e} + {d:e} z of {v:?}");
                        n += 1;
                    }
                }
            }
        }
        let outs: Vec<(U256, f64)> = sizes(qs[now].as_ref()).into_iter().filter_map(|x| qs[now](x).map(|y| (x, fdn(y)))).collect();
        let most = outs.iter().map(|o| o.1).fold(0.0, f64::max);
        let ratio = |f: f64| outs.iter().find(|o| o.1 > 0.0 && o.1 >= f * most).map_or(f64::NAN, |&(x, y)| ub(c, x) / y);
        (n, least, [ratio(1e-6), ratio(1e-3), ratio(0.5)])
    }

    /// The curve and pieces bound every executing output of every fixture, both ways, under each fee the pool can charge:
    /// static pools the fee they store (with and without a protocol fee, LP fee 0..max); pools asking their hook every
    /// override (0, none = the stored fee read now, 3000, the largest 1_000_000). Bins: their complete walk; one past
    /// MAX_BINS paying bins has none.
    #[test]
    fn curve_bounds_every_output() {
        let pf = 400 | 1000 << 12;
        let (mut n, mut rows) = (0, Vec::new());
        for (name, pos) in patterns() {
            for (pf, lp, asks) in [(0, FEE, false), (pf, FEE, false), (pf, 0, false), (0, 1_000_000 - 1, false), (pf, FEE, true)] {
                let (mut m, _, pl) = cl(0, &pos);
                set(&mut m, true, pf, lp);
                let p = Params { kind: Kind::Cl(TS), asks };
                let (p, m, pl) = (&p, &m, &pl);
                for zf in [true, false] {
                    let (i, j) = if zf { (0, 1) } else { (1, 0) };
                    let qs: Vec<Q> = if asks {
                        [Some(Some(0)), Some(None), Some(Some(3000)), Some(Some(1_000_000))].into_iter().map(|o| Box::new(move |x| quote_at(p, m, pl, i, j, x, [o; 2])) as Q).collect()
                    } else {
                        vec![Box::new(move |x| quote(p, m, pl, i, j, x))]
                    };
                    let tag = format!("cl {name} pf {}/{} lp {lp} asks {asks} zf {zf}", pf & 0xfff, pf >> 12);
                    let (k, least, t) = bounded(&tag, p, m, pl, zf, &qs, asks as usize);
                    n += k;
                    if (pf, lp) == (0, FEE) || asks {
                        rows.push((tag, least, t));
                    }
                }
            }
        }
        for (name, active, list) in bin_patterns() {
            for (pf, lp) in [(0, FEE), (pf, FEE), (pf, 0), (0, 100_000)] {
                let (mut m, p, pl) = bins(active, &list);
                set(&mut m, false, pf, lp);
                let (p, m, pl) = (&p, &m, &pl);
                for zf in [true, false] {
                    let (i, j) = if zf { (0, 1) } else { (1, 0) };
                    let tag = format!("bin {name} pf {}/{} lp {lp} zf {zf}", pf & 0xfff, pf >> 12);
                    let (k, least, t) = bounded(&tag, p, m, pl, zf, &[Box::new(move |x| quote(p, m, pl, i, j, x))], 0);
                    n += k;
                    if (pf, lp) == (0, FEE) {
                        rows.push((tag, least, t));
                    }
                }
            }
        }
        let (m, p, pl) = bins(A, &(1..=MAX_BINS as u32 + 1).flat_map(|d| [(A - d, 0, R), (A + d, R, 0)]).collect::<Vec<_>>());
        for (i, j) in [(0, 1), (1, 0)] {
            assert!(curve(&p, &m, &pl, i, j).is_none() && pieces(&p, &m, &pl, i, j, 1).is_none() && quote(&p, &m, &pl, i, j, U256::from(R) * U256::from(300u32)).is_some());
        }
        println!("curve checks {n}; ratio curve / quote where the output first reaches 1e-6, 1e-3, 1/2 of its largest (fee read now):");
        for (tag, least, t) in rows {
            println!("{tag:60} sizes {least:4}  {:10.6} {:10.6} {:10.6}", t[0], t[1], t[2]);
        }
        assert!(n > 1_000_000, "checks {n}");
    }
}
