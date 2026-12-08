//! Metric OMM (oracle market maker) pools on Arbitrum One: bit-exact exact-input swap, priced from storage.
//! Sources: MetricOmmPool (Sourcify, pool-contracts), AnchoredPriceProvider / PriceProvider / PythOracle /
//! CompressedOracleV1 (oracle-contracts), PriceVelocityGuard / OracleValueStopLoss (periphery-contracts).
use alloy_primitives::{Address, B256, U256, address, uint};
#[cfg(not(feature = "count"))]
use alloy_primitives::keccak256;

// Benchmark counters of this thread (`--features count`): keccaks computed, and mapping keys asked for (`mk`, memoized).
#[cfg(feature = "count")]
thread_local! { pub static KECCAKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; pub static MKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
// (`engine_like_keccak_cache(true)`: this thread answers repeated hashes from a table, as the engine's process-wide keccak cache does)
#[cfg(feature = "count")]
thread_local! { static KC: std::cell::RefCell<Option<std::collections::HashMap<Vec<u8>, B256>>> = const { std::cell::RefCell::new(None) }; }
#[cfg(feature = "count")]
pub fn engine_like_keccak_cache(on: bool) {
    KC.with(|k| *k.borrow_mut() = on.then(Default::default));
}
#[cfg(feature = "count")]
fn keccak256<T: AsRef<[u8]>>(x: T) -> B256 {
    KECCAKS.with(|c| c.set(c.get() + 1));
    KC.with(|k| match k.borrow_mut().as_mut() {
        Some(m) => *m.entry(x.as_ref().to_vec()).or_insert_with(|| alloy_primitives::keccak256(x.as_ref())),
        None => alloy_primitives::keccak256(x),
    })
}

pub mod twap;
pub mod closed;

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// The caller needs the numeric outcome only, and permits omitting storage reads
    /// whose every possible value gives that same outcome. Audit callers keep the full trace.
    fn value_only(&self) -> bool { false }
    /// A call as `from` makes it (state changes kept within it): Some(None) a revert, None where this State cannot
    /// (then the market maker's ported reading is used).
    fn call_from(&self, from: Address, to: Address, data: &[u8]) -> Option<Option<Vec<u8>>> {
        let _ = (from, to, data);
        None
    }
    /// The deployed code at `a` (None where this State cannot tell: the bespoke price providers of `twap` are then called, not read).
    fn code(&self, a: Address) -> Option<Vec<u8>> {
        let _ = a;
        None
    }
    /// Optional: per-mirror memo of `Pre` (pool cursor word + provider quote + registry config), computed once per
    /// pool and mirror state; a hit must replay all storage reads and clock bits that `f` recorded.
    fn pre_memo(&self, _pool: Address, f: &dyn Fn() -> Option<Pre>) -> Option<Pre> {
        f()
    }
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

const FACTORY: Address = address!("2a53833cc95548cf52c7b159110e22d3a9018f32");
const PAUSED: &str = "PoolPaused()";
const Q64: U256 = U256::from_limbs([0, 1, 0, 0]);
const MAXP: U256 = U256::from_limbs([u64::MAX, 0xff_ffff_ffff, 0, 0]); // 2^104 - 1
const E6: u64 = 1_000_000;

fn u(x: u64) -> U256 {
    U256::from(x)
}

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig)[..4].try_into().unwrap()
}

/// The selectors every swap's calls use (`selectors_are_the_signatures` checks them against `sel`).
const GET_QUOTE: [u8; 4] = [0x17, 0x17, 0x55, 0xb1];
const BEFORE_SWAP: [u8; 4] = [0x3b, 0x90, 0x09, 0xe0];
const AFTER_SWAP: [u8; 4] = [0xe6, 0xa7, 0xbb, 0xa0];

fn key(x: U256) -> B256 {
    B256::from(x.to_be_bytes::<32>())
}

fn sl(s: &dyn State, a: Address, slot: u64) -> U256 {
    s.slot(a, key(u(slot)))
}

/// keccak256(abi.encode(k, slot)): mapping entry location. (Repeats are answered by the engine's process-wide keccak table;
/// a per-thread memo here would be zeroed at every thread the search starts.)
fn mk(k: U256, slot: U256) -> U256 {
    #[cfg(feature = "count")]
    MKS.with(|c| c.set(c.get() + 1));
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&k.to_be_bytes::<32>());
    buf[32..].copy_from_slice(&slot.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(buf).0)
}

fn addr_key(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn fld(v: U256, off: usize, bits: usize) -> U256 {
    (v >> off) & ((U256::from(1u8) << bits) - U256::from(1u8))
}

/// Sign-extended bits-wide field at `off` as i64 (bits <= 64).
fn sfld(v: U256, off: usize, bits: usize) -> i64 {
    let x = fld(v, off, bits).as_limbs()[0] as i64;
    (x << (64 - bits)) >> (64 - bits)
}

fn word(d: &[u8], i: usize) -> U256 {
    d.get(32 * i..32 * i + 32).map_or(U256::ZERO, U256::from_be_slice)
}

fn word_addr(d: &[u8], i: usize) -> Address {
    Address::from_slice(&word(d, i).to_be_bytes::<32>()[12..])
}

/// OpenZeppelin Math.mulDiv with rounding; None on zero denominator or a result above 2^256 - 1.
fn mul_div(a: U256, b: U256, d: U256, up: bool) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        let (q, r) = if d == Q64 { (p >> 64usize, p & U64MAX) } else { p.div_rem(d) };
        return if up && !r.is_zero() { q.checked_add(U256::from(1u8)) } else { Some(q) };
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let dd = alloy_primitives::ruint::Uint::<512, 8>::from(d);
    let q = p / dd;
    if q.bit_len() > 256 {
        return None;
    }
    let r = U256::from_limbs(q.as_limbs()[..4].try_into().unwrap());
    if up && !(p % dd).is_zero() { r.checked_add(U256::from(1u8)) } else { Some(r) }
}

fn ceil_div(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() {
        return None;
    }
    Some(if a.is_zero() { U256::ZERO } else { (a - U256::from(1u8)) / b + U256::from(1u8) })
}

/// Floor integer square root (OpenZeppelin Math.sqrt is exact).
fn isqrt(n: U256) -> U256 {
    let bits = n.bit_len();
    if bits <= 128 {
        return U256::from(n.to::<u128>().isqrt());
    }
    // Keep the upper 127 or 128 bits. If a=floor(sqrt(n >> 2k)), then
    // n < (a+1)^2 * 2^(2k); this upper seed preserves Newton's exact termination.
    let k = (bits - 128).div_ceil(2);
    let top = (n >> (2 * k)).to::<u128>();
    let mut x = U256::from(top.isqrt() + 1) << k;
    loop {
        let y = (x + n / x) >> 1usize;
        if y >= x {
            return x;
        }
        x = y;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pool state (MetricOmmPool storage: slot 0 packed cursor, slot 1 bin totals, slot 3 mutable price provider,
// slot 4 mapping(int256 => BinState), slot 5 mapping(int256 => total shares)).
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Slot0 {
    pause: u64,
    idx: i64,
    pos: U256,
    dist: i64,
    spread_fee: U256,
    notional_fee: U256,
}

fn slot0(v: U256) -> Slot0 {
    Slot0 { pause: fld(v, 0, 8).as_limbs()[0], idx: sfld(v, 8, 16), pos: fld(v, 24, 104), dist: sfld(v, 128, 24), spread_fee: fld(v, 152, 24), notional_fee: fld(v, 176, 24) }
}

fn int_key(i: i64) -> U256 {
    if i >= 0 { u(i as u64) } else { U256::ZERO.wrapping_sub(u(i.unsigned_abs())) }
}

#[derive(Clone, Copy)]
struct Bin {
    t0: U256,
    t1: U256,
    len: U256,
    fee_buy: U256,
    fee_sell: U256,
}

fn bin_of(v: U256) -> Bin {
    Bin { t0: fld(v, 0, 104), t1: fld(v, 104, 104), len: fld(v, 208, 16), fee_buy: fld(v, 224, 16), fee_sell: fld(v, 240, 16) }
}

fn load_bin(s: &dyn State, pool: Address, i: i64) -> Bin {
    bin_of(s.slot(pool, key(mk(int_key(i), u(4)))))
}

// ---------------------------------------------------------------------------------------------------------------
// SwapMath / FeeMath, exact input only, open price limit (0 selling token0, 2^128-1 buying token0).
// ---------------------------------------------------------------------------------------------------------------

fn price_at(lower: U256, upper: U256, pos: U256, up: bool) -> Option<U256> {
    let max_sub = MAXP.checked_sub(pos)?;
    let num = lower.wrapping_mul(max_sub).wrapping_add(upper.wrapping_mul(pos));
    if up { ceil_div(num, MAXP) } else { Some(num / MAXP) }
}

fn out0_from_pos(avail0: U256, cur: U256, fin: U256) -> Option<U256> {
    let den = MAXP.wrapping_sub(cur);
    (!den.is_zero()).then(|| avail0.wrapping_mul(fin.wrapping_sub(cur)) / den)
}

fn out1_from_pos(avail1: U256, cur: U256, fin: U256) -> Option<U256> {
    (!cur.is_zero()).then(|| avail1.wrapping_mul(cur.wrapping_sub(fin)) / cur)
}

fn pos_after_selling0(cur: U256, traded0: U256, avail0: U256) -> Option<U256> {
    (!avail0.is_zero()).then(|| cur.wrapping_add(MAXP.wrapping_sub(cur).wrapping_mul(traded0) / avail0))
}

fn pos_after_selling1(cur: U256, traded1: U256, avail1: U256) -> Option<U256> {
    ceil_div(cur.wrapping_mul(avail1.wrapping_sub(traded1)), avail1)
}

fn mean_up(a: U256, b: U256) -> U256 {
    a.wrapping_add(b).wrapping_add(U256::from(1u8)) / U256::from(2u8)
}

fn required1(out0: U256, start: U256, fin: U256) -> Option<U256> {
    Some(mean_up(mul_div(out0, start, Q64, true)?, mul_div(out0, fin, Q64, true)?))
}

fn required0(out1: U256, start: U256, fin: U256) -> Option<U256> {
    Some(mean_up(mul_div(out1, Q64, start, true)?, mul_div(out1, Q64, fin, true)?))
}

/// SwapMath.computeAnalyticalTargetPosForBuyToken0 (checked arithmetic as in the library).
fn target_buy0(cur: U256, max_final: U256, input: U256, t0: U256, lower: U256, upper: U256) -> Option<U256> {
    let max_sub = MAXP.checked_sub(cur)?;
    let dp = upper.checked_sub(lower)?;
    let at_cur = lower.checked_add(dp.checked_mul(cur)? / MAXP)?;
    let mut delta = U256::ZERO;
    if !t0.is_zero() && !at_cur.is_zero() && !max_sub.is_zero() {
        let ax128 = mul_div(t0, at_cur << 64usize, max_sub, false)?;
        if !ax128.is_zero() {
            let one128 = U256::from(1u8) << 128usize;
            let qx128 = mul_div(input << 128usize, one128, ax128, false)?;
            let rq = mul_div(dp, qx128, U256::from(2u8).checked_mul(MAXP)?.checked_mul(at_cur)?, false)?;
            let arg = one128.checked_add(U256::from(4u8).checked_mul(rq)?)?;
            let sq = isqrt(arg);
            delta = U256::from(2u8).checked_mul(qx128)? / one128.checked_add(sq << 64usize)?;
        }
    }
    if delta.is_zero() && !input.is_zero() {
        delta = U256::from(1u8);
    }
    if delta > max_sub {
        delta = max_sub;
    }
    let mut target = if cur.wrapping_add(delta) > max_final { max_final } else { cur.wrapping_add(delta) };
    if target <= cur {
        target = cur.wrapping_add(U256::from((cur < max_final) as u8));
    }
    Some(target)
}

fn invert(p: U256) -> Option<U256> {
    ceil_div(U256::from(1u8) << 128usize, p)
}

fn target_sell0(cur: U256, min_final: U256, input: U256, t1: U256, lower: U256, upper: U256) -> Option<U256> {
    let m = target_buy0(MAXP - cur, MAXP - min_final, input, t1, invert(upper)?, invert(lower)?)?;
    Some(MAXP - m)
}

struct Fees {
    total_of_gross: U256,
    platform_part: U256,
}

/// One in-bin step. `z4o`: selling token0 for token1. Returns (final pos, out, bin credit side effects applied to bin).
struct Step {
    pos: U256,
    out: U256,
    inp: U256,
    platform: U256,
}

fn in_bin(z4o: bool, bin: &mut Bin, cur: U256, remaining: U256, f: &Fees, lo: U256, hi: U256) -> Option<Step> {
    let none = Step { pos: cur, out: U256::ZERO, inp: U256::ZERO, platform: U256::ZERO };
    let one = U256::from(1u8);
    if z4o {
        // SwapMath.buyToken1InBinSpecifiedIn
        let start = price_at(lo, hi, cur, false)?;
        if remaining < ceil_div(Q64, start)? {
            return Some(none);
        }
        let min_final = U256::ZERO; // open limit
        let mut out1 = out1_from_pos(bin.t1, cur, min_final)?;
        let fin = price_at(lo, hi, min_final, false)?;
        let mut tot = required0(out1, start, fin)?;
        let mut target;
        if tot <= remaining {
            target = min_final;
        } else {
            target = target_sell0(cur, min_final, remaining, bin.t1, lo, hi)?;
            out1 = out1_from_pos(bin.t1, cur, target)?;
            let fin = price_at(lo, hi, target, false)?;
            tot = required0(out1, start, fin)?;
            if tot < remaining && target > min_final {
                if tot.is_zero() {
                    tot = one;
                }
                let delta = cur.wrapping_sub(target);
                let scaled = delta.wrapping_mul(remaining) / tot;
                if scaled.is_zero() {
                    tot = remaining;
                    target = cur;
                    out1 = U256::ZERO;
                } else {
                    target = if cur > scaled { cur - scaled } else { U256::ZERO };
                    if target < min_final {
                        target = min_final;
                    }
                    out1 = out1_from_pos(bin.t1, cur, target)?;
                    let fin = price_at(lo, hi, target, false)?;
                    tot = required0(out1, start, fin)?;
                }
            }
            if tot < remaining && target > min_final {
                tot = remaining;
            }
            if tot > remaining {
                out1 = out1.wrapping_mul(remaining) / tot;
                target = pos_after_selling1(cur, out1, bin.t1)?;
                tot = remaining;
            }
        }
        if out1.is_zero() {
            target = cur;
        }
        let total_fee = tot.wrapping_mul(f.total_of_gross) >> 64usize;
        let platform = total_fee.wrapping_mul(f.platform_part) >> 64usize;
        let credit = tot.wrapping_sub(platform);
        if out1 > MAXP {
            return None;
        }
        bin.t1 = bin.t1.wrapping_sub(out1);
        let t0 = bin.t0.wrapping_add(credit);
        if t0 > MAXP {
            return None;
        }
        bin.t0 = t0;
        Some(Step { pos: target, out: out1, inp: tot, platform })
    } else {
        // SwapMath.buyToken0InBinSpecifiedIn
        let start = price_at(lo, hi, cur, true)?;
        if (remaining << 64usize) < start {
            return Some(none);
        }
        let max_final = MAXP; // open limit: upper <= 2^128-1
        let mut out0 = out0_from_pos(bin.t0, cur, max_final)?;
        let fin = price_at(lo, hi, max_final, true)?;
        let mut tot = required1(out0, start, fin)?;
        let mut target;
        if tot <= remaining {
            target = max_final;
        } else {
            target = target_buy0(cur, max_final, remaining, bin.t0, lo, hi)?;
            out0 = out0_from_pos(bin.t0, cur, target)?;
            let fin = price_at(lo, hi, target, true)?;
            tot = required1(out0, start, fin)?;
            if tot < remaining && target < max_final {
                if tot.is_zero() {
                    tot = one;
                }
                let delta = target.wrapping_sub(cur);
                let scaled = delta.wrapping_mul(remaining) / tot;
                if scaled.is_zero() {
                    tot = remaining;
                    target = cur;
                    out0 = U256::ZERO;
                } else {
                    let st = cur.wrapping_add(scaled);
                    target = if st > max_final { max_final } else { st };
                    out0 = out0_from_pos(bin.t0, cur, target)?;
                    let fin = price_at(lo, hi, target, true)?;
                    tot = required1(out0, start, fin)?;
                }
            }
            if tot < remaining && target < max_final {
                tot = remaining;
            }
            if tot > remaining {
                out0 = out0.wrapping_mul(remaining) / tot;
                target = pos_after_selling0(cur, out0, bin.t0)?;
                tot = remaining;
            }
        }
        if out0.is_zero() {
            target = cur;
        }
        let total_fee = tot.wrapping_mul(f.total_of_gross) >> 64usize;
        let platform = total_fee.wrapping_mul(f.platform_part) >> 64usize;
        let credit = tot.wrapping_sub(platform);
        if out0 > MAXP {
            return None;
        }
        bin.t0 = bin.t0.wrapping_sub(out0);
        let t1 = bin.t1.wrapping_add(credit);
        if t1 > MAXP {
            return None;
        }
        bin.t1 = t1;
        Some(Step { pos: target, out: out0, inp: tot, platform })
    }
}

fn eff_price(p: U256, fee: U256, z4o: bool) -> Option<U256> {
    if z4o { mul_div(p, Q64, Q64.wrapping_add(fee), false) } else { mul_div(p, Q64.wrapping_add(fee), Q64, true) }
}

/// `eff_price(..).is_none()` without the division where the operands show it cannot fail: a divisor of at least 2^64 under a numerator
/// p * 2^64 gives a quotient of at most p, and a product p * (2^64 + fee) that fits 256 bits gives a quotient below 2^193.
fn eff_fails(p: U256, fee: U256, z4o: bool) -> bool {
    let den = Q64.wrapping_add(fee);
    (if z4o { den < Q64 } else { p.checked_mul(den).is_none() }) && eff_price(p, fee, z4o).is_none()
}

/// MetricOmmPool.distanceE6ToPriceX64
fn dist_price(d: i64, r: U256) -> Option<U256> {
    let m = U256::from(E6);
    if d >= 0 { mul_div(r, m.wrapping_add(u(d as u64)), m, false) } else { mul_div(r, m.wrapping_sub(u(d.unsigned_abs())), m, false) }
}

/// Result of the pool-side swap: scaled amounts, final cursor, the bins it changed and the best marginal price after it.
struct Swap {
    inp: U256,
    out: U256,
    idx0: i64,
    idx: i64,
    /// the final cursor's position and distance, and the platform fees (scaled) summed over the steps: the pool's
    /// packedSlot0Final and platformFeeAmount for afterSwap extensions
    pos: U256,
    dist: i64,
    platform: U256,
    bins: Bins,
    best: Option<U256>, // the trader's best effective price (X64, token1 per token0) at any later position with liquidity
    local_price: Option<U256>, // effective price (X64) right at the final cursor when `!empty(&cur)`
}

/// The bins a swap changed, by index (a swap crosses few: a list is searched).
#[derive(Default)]
struct Bins(Vec<(i64, Bin)>);

impl Bins {
    fn get(&self, i: &i64) -> Option<&Bin> {
        self.0.iter().find(|b| b.0 == *i).map(|b| &b.1)
    }
}

struct Cfg {
    scale: [U256; 2],
    lowest: i64,
    highest: i64,
}

struct Cur {
    idx: i64,
    pos: U256,
    dist: i64,
    bin: Bin,
    lo_ref: U256,
    hi_ref: U256,
}

impl Cur {
    /// Move to the neighbouring bin in swap direction; false at the pool's outermost bin.
    fn advance(&mut self, s: &dyn State, pool: Address, c: &Cfg, z4o: bool, reference: U256) -> Option<bool> {
        let len = |b: &Bin| b.len.as_limbs()[0] as i64;
        if z4o {
            if self.idx <= c.lowest {
                return Some(false);
            }
            self.idx -= 1;
            self.bin = load_bin(s, pool, self.idx);
            self.pos = MAXP;
            self.dist = self.dist.wrapping_sub(len(&self.bin));
            self.hi_ref = self.lo_ref;
            self.lo_ref = dist_price(self.dist, reference)?;
        } else {
            if self.idx >= c.highest {
                return Some(false);
            }
            self.idx += 1;
            self.pos = U256::ZERO;
            self.dist = (self.dist + len(&self.bin)).clamp(-8_388_608, 8_388_607);
            self.lo_ref = self.hi_ref;
            self.bin = load_bin(s, pool, self.idx);
            self.hi_ref = dist_price(self.dist + len(&self.bin), reference)?;
        }
        Some(true)
    }
}

/// The walk past the swap (`swap_core`'s last loop) when nothing reads the best price: reads the bins as `Cur::advance` does and
/// answers true when no step of it can fail, so that pricing the bins is not needed: every distance it prices lies in
/// [-1e6, 2^40) under a reference below 2^128 (`dist_price` is then a product that fits), the largest total fee `fee_max` leaves
/// `eff_fails` nothing to find for any price the walk reaches (below 16 references), and the cursor is in its bin. False: the exact
/// walk decides (it may fail, or not).
fn walk_ok(s: &dyn State, pool: Address, c: &Cfg, z4o: bool, cur: &Cur, reference: U256, fee_max: Option<U256>) -> bool {
    let Some(fb) = fee_max.map(|f| f.bit_len()) else { return false };
    if reference > U128MAX || cur.pos > MAXP || !(if z4o { fb <= 250 } else { reference.bit_len() + 4 + (fb + 1).max(65) <= 256 }) {
        return false;
    }
    // Length is uint16 in every packed bin. Walking right, the next distance is clamped
    // to int24 before adding the next uint16 length. Walking left, the total decrease
    // cannot exceed the number of remaining bins times 65,535. These inequalities imply
    // every original distance check for any values of the unvisited storage words.
    if s.value_only() && all_tail_distances_safe(z4o, cur.idx, cur.dist, c.lowest) {
        return true;
    }
    let ok = |d: i64| (-1_000_000..1 << 40).contains(&d);
    let len = |b: &Bin| b.len.as_limbs()[0] as i64;
    let (mut idx, mut dist, mut l) = (cur.idx, cur.dist, len(&cur.bin));
    for _ in 0..=(c.highest - c.lowest + 1) {
        if z4o {
            if idx <= c.lowest {
                break;
            }
            idx -= 1;
            dist = dist.wrapping_sub(len(&load_bin(s, pool, idx)));
            if !ok(dist) {
                return false;
            }
        } else {
            if idx >= c.highest {
                break;
            }
            idx += 1;
            dist = (dist + l).clamp(-8_388_608, 8_388_607);
            l = len(&load_bin(s, pool, idx));
            if !ok(dist + l) {
                return false;
            }
        }
    }
    true
}

fn all_tail_distances_safe(z4o: bool, idx: i64, dist: i64, lowest: i64) -> bool {
    if !z4o { return dist >= -1_000_000; }
    let remaining = (i128::from(idx) - i128::from(lowest)).max(0);
    dist < 1 << 40 && i128::from(dist) - remaining * i128::from(u16::MAX) >= -1_000_000
}

fn swap_core(s: &dyn State, pool: Address, c: &Cfg, z4o: bool, x: U256, reference: U256, base_fee: U256, s0w: U256, want_best: bool, want_local: bool) -> Option<Swap> {
    let s0 = slot0(s0w);
    let totals = sl(s, pool, 1);
    let total_out = if z4o { totals >> 128usize } else { fld(totals, 0, 128) };
    let spec = c.scale[if z4o { 0 } else { 1 }].wrapping_mul(x);
    if spec > U128MAX {
        return None;
    }
    let mut remaining = spec;
    let mut calculated = U256::ZERO;
    let bin = load_bin(s, pool, s0.idx);
    let len = |b: &Bin| b.len.as_limbs()[0] as i64;
    let mut cur = Cur { idx: s0.idx, pos: s0.pos, dist: s0.dist, bin, lo_ref: dist_price(s0.dist, reference)?, hi_ref: dist_price(s0.dist.wrapping_add(len(&bin)), reference)? };
    let notional = s0.notional_fee * Q64 / u(100_000_000);
    let (mut avail_out, mut platform) = (total_out, U256::ZERO);
    let mut bins = Bins::default();
    let total_fee = |cur: &Cur| {
        let add = if z4o { cur.bin.fee_sell } else { cur.bin.fee_buy };
        base_fee.wrapping_add(add.wrapping_mul(Q64) / u(E6)).wrapping_add(notional)
    };
    let eff = |cur: &Cur| -> Option<(U256, U256, U256)> {
        let tf = total_fee(cur);
        Some((tf, eff_price(cur.lo_ref, tf, z4o)?, eff_price(cur.hi_ref, tf, z4o)?))
    };
    let empty = |cur: &Cur| if z4o { cur.bin.t1.is_zero() || cur.pos.is_zero() } else { cur.bin.t0.is_zero() || cur.pos >= MAXP };
    // the trader's price at the cursor of a bin: `price_at` of its effective ends. At the entry end of the bin (where `advance` puts the
    // cursor) that is the far end's effective price itself while its product with MAXP fits 256 bits, so one of the two is not divided
    let price_of = |cur: &Cur| -> Option<U256> {
        if cur.pos == if z4o { MAXP } else { U256::ZERO } {
            let (used, other) = if z4o { (cur.hi_ref, cur.lo_ref) } else { (cur.lo_ref, cur.hi_ref) };
            let tf = total_fee(cur);
            let e = eff_price(used, tf, z4o)?;
            if eff_fails(other, tf, z4o) {
                return None;
            }
            if e.bit_len() <= 152 {
                return Some(e);
            }
        }
        let (_, lo_eff, hi_eff) = eff(cur)?;
        price_at(lo_eff, hi_eff, cur.pos, !z4o)
    };
    while !remaining.is_zero() {
        let (total_fee, lo_eff, hi_eff) = eff(&cur)?;
        let non_empty = !empty(&cur);
        if !non_empty && avail_out.is_zero() {
            break;
        }
        if non_empty {
            if hi_eff > U128MAX {
                return None;
            }
            let tog = if total_fee.is_zero() { U256::ZERO } else { mul_div(total_fee, Q64, Q64.wrapping_add(total_fee), false)? };
            let pp = if total_fee.is_zero() {
                U256::ZERO
            } else {
                let rate = notional.wrapping_add(total_fee.wrapping_sub(notional).wrapping_mul(s0.spread_fee) / u(E6));
                mul_div(rate, Q64, total_fee, false)?
            };
            let st = in_bin(z4o, &mut cur.bin, cur.pos, remaining, &Fees { total_of_gross: tog, platform_part: pp }, lo_eff, hi_eff)?;
            cur.pos = st.pos;
            platform = platform.wrapping_add(st.platform);
            avail_out = avail_out.wrapping_sub(st.out);
            remaining = remaining.wrapping_sub(st.inp);
            calculated = calculated.wrapping_add(st.out);
            if !st.inp.is_zero() || !st.out.is_zero() {
                bins.0.push((cur.idx, cur.bin));
            }
        }
        let exhausted = if z4o { cur.pos.is_zero() } else { cur.pos >= MAXP };
        if (exhausted || !non_empty) && cur.advance(s, pool, c, z4o, reference)? {
            continue;
        }
        break;
    }
    // the best price at any later position: inside a bin the price moves against the trader from where the swap enters it
    // (the current position, or a later bin's entry end, where `advance` puts the cursor), so the best of those bounds
    // every later marginal whatever the bins' fees
    let local_price = if want_local && !empty(&cur) && !avail_out.is_zero() { price_of(&cur) } else { None };
    let mut best = None::<U256>;
    let mut probe = Cur { ..cur };
    // (nothing reads the best price when `want_best` is not set: where the walk is shown to need no pricing to be failure-free it only reads)
    let walked = !want_best && walk_ok(s, pool, c, z4o, &cur, reference, base_fee.checked_add(Q64).and_then(|f| f.checked_add(notional)));
    for _ in 0..=(if walked { -1 } else { c.highest - c.lowest + 1 }) {
        if !empty(&probe) {
            if want_best {
                let p = price_of(&probe)?;
                best = Some(best.map_or(p, |b| if z4o { b.max(p) } else { b.min(p) }));
            } else {
                // (nothing reads the best price: only the failures of pricing the bin are kept, `eff` failing or the cursor beyond the bin)
                let tf = total_fee(&probe);
                if eff_fails(probe.lo_ref, tf, z4o) || eff_fails(probe.hi_ref, tf, z4o) || probe.pos > MAXP {
                    return None;
                }
            }
        }
        if !probe.advance(s, pool, c, z4o, reference)? {
            break;
        }
    }
    Some(Swap { inp: spec.wrapping_sub(remaining), out: calculated, idx0: s0.idx, idx: cur.idx, pos: cur.pos, dist: cur.dist, platform, bins, best, local_price })
}

// ---------------------------------------------------------------------------------------------------------------
// Oracles. PythOracle (OracleBase): oracleData slot 1, priceGuard 2, blacklisted 10, registeredPool 11.
// CompressedOracleV1: one word per (creator, slot index) at key creator << 96 | slot, priceGuard slot 1.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum OKind {
    Pyth,
    Compressed,
    /// MultiplierOracle: a Pyth-kind base oracle (`under`) whose price is scaled by a token's multiplier (stock tokens)
    Multiplier,
}

#[derive(Clone, Copy, Debug)]
struct Oracle {
    addr: Address,
    kind: OKind,
    /// a compressed oracle's chain: what bits 16..96 of its feed ids must hold (`block.chainid`, from its `feedIdOf`)
    chain: U256,
    under: Address,
}

const CODEBOOK: &str = "0000000100020003000400050006000700080009000c000e00100012001400160018001a001c001e00200022002400260028002a002c002e00300032003400360038003a003c003e00400042004400460048004a004c004e00500052005400560058005a005c005e00600062006400660068006a006c006e0070007200740076007b00800085008a008f00940099009e00a300a800ad00b200b700bc00c100c600cb00d000d500da00df00e400e900ee00f300f800fd01020107010c01110116011b01200125012a012f01340139013e01430148014d01520157015c01610166016b01700175017a017f01840189018e01930198019d01a201a701ac01b101b601c001ca01d401de01e801f201fc02060210021a0224022e02380242024c02560260026a0274027e02880292029c02a602b002ba02c402ce02d802e202ec02f60300030a0314031e03280332033c03460350035a0364036e03780382038c039603a003aa03b403be03c803d203dc03e603f003fa0404040e04180422042c043604cc056205f8068e072407ba085008e6097c0a120aa80b3e0bd40c6a0d000d960e2c0ec20f580fee1084111a11b0124612dc13721408149e153415ca166016f6178c182218b8194e19e41a7a1b101ba61c3c1cd21d681dfe1e941f2a1fc0205620ec2182221822ae234423da24702506259c263226c827102710271027102710";

fn codebook(i: u64) -> U256 {
    let h = CODEBOOK.as_bytes();
    let at = 4 * i as usize;
    u(u64::from_str_radix(std::str::from_utf8(&h[at..at + 4]).unwrap(), 16).unwrap())
}

/// `price(feedId, pool)` called by `provider` with tx.origin != 0: (mid E8, spread0, refTime in seconds); None on revert.
fn oracle_price(s: &dyn State, o: Oracle, feed: U256, provider: Address, pool: Address, nat: &[(Address, Address)]) -> Option<(U256, U256, U256)> {
    match o.kind {
        OKind::Multiplier => {
            // feeds[feedId] (slot 1: underlying id, token, params adapter), feedDisabled (2), _paramsAdapters' positions (4)
            let f = mk(feed, u(1));
            let (uf, token, adapter) = (s.slot(o.addr, key(f)), lo160(s.slot(o.addr, key(f + u(1)))), lo160(s.slot(o.addr, key(f + u(2)))));
            // (UNDERLYING.integratorPrice: this oracle an integrator (positions slot 9) and not blacklisted (10); the provider
            // and pool checks and the feed's data are the base oracle's own, `oracle_price` on it)
            let b = Oracle { addr: o.under, kind: OKind::Pyth, ..o };
            if uf.is_zero() || s.slot(o.under, key(mk(addr_key(o.addr), u(9)))).is_zero() || !fld(s.slot(o.under, key(mk(addr_key(o.addr), u(10)))), 0, 8).is_zero() {
                return None;
            }
            let (mut mid, mut spread, rt) = oracle_price(s, b, uf, provider, pool, nat)?;
            let (gmin, gmax) = oracle_guard(s, b, uf);
            let mut usable = fld(s.slot(o.addr, key(mk(feed, u(2)))), 0, 8).is_zero() && !mid.is_zero() && spread < u(65534) && mid >= gmin && (gmax.is_zero() || mid <= gmax);
            if usable && !token.is_zero() {
                // `_issuerMultiplier`: an allow-listed adapter's getOracleParams(token) = (multiplier, 0), exactly 64 bytes
                let m = if s.slot(o.addr, key(mk(addr_key(adapter), u(4)))).is_zero() {
                    None
                } else if nat.contains(&(adapter, token)) {
                    Some(adapter_params(s, token)).filter(|(m, flag)| !flag && !m.is_zero()).map(|r| r.0)
                } else {
                    call(s, adapter, "getOracleParams(address)", &[addr_key(token)]).filter(|r| r.len() == 64 && word(r, 1).is_zero() && !word(r, 0).is_zero()).map(|r| word(&r, 0))
                };
                mid = m.and_then(|m| mul_div(mid, m, E18, false)).unwrap_or(U256::ZERO);
                usable = !mid.is_zero();
            }
            if !usable {
                (mid, spread) = (U256::ZERO, u(65535));
            }
            Some((mid, spread, rt))
        }
        OKind::Pyth => {
            let d = s.slot(o.addr, key(mk(feed, u(1))));
            let ms = fld(d, 96, 56);
            let bl = |a: Address| !fld(s.slot(o.addr, key(mk(addr_key(a), u(10)))), 0, 8).is_zero();
            if ms.is_zero() || bl(provider) || bl(pool) {
                return None;
            }
            if fld(s.slot(o.addr, key(mk(addr_key(pool), mk(feed, u(11))))), 0, 8).is_zero() {
                return None;
            }
            Some((fld(d, 0, 64), fld(d, 64, 16), ms / u(1000)))
        }
        OKind::Compressed => {
            let (p, s0, _, ms) = compressed(s, o.addr, o.chain, feed)?;
            Some((p, s0, ms / u(1000)))
        }
    }
}

fn oracle_guard(s: &dyn State, o: Oracle, feed: U256) -> (U256, U256) {
    // (a MultiplierOracle's own priceGuard is (0, 0): its base's guard is checked inside its price)
    if o.kind == OKind::Multiplier {
        return (U256::ZERO, U256::ZERO);
    }
    let g = s.slot(o.addr, key(mk(feed, u(if o.kind == OKind::Pyth { 2 } else { 1 }))));
    (fld(g, 0, 128), fld(g, 128, 128))
}

const U128MAX: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);
const U64MAX: U256 = U256::from_limbs([u64::MAX, 0, 0, 0]);

fn stale(ref_time: U256, now: u64, max: U256) -> bool {
    ref_time.is_zero() || ref_time > u(now) || u(now) - ref_time > max
}

/// Guard values as the providers read them: max 0 means unbounded.
fn guard_ok(s: &dyn State, o: Oracle, feed: U256, mid: U256) -> bool {
    let (mn, mx) = oracle_guard(s, o, feed);
    let mx = if mx.is_zero() { U128MAX } else { mx };
    !(mid < mn || mid > mx)
}

// ---------------------------------------------------------------------------------------------------------------
// Price providers. Each returns the (bid, ask, reference) Q64.64 triple the pool sees, None where getQuote reverts.
// ---------------------------------------------------------------------------------------------------------------

const E18: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const CB: U256 = U256::from_limbs([10_000_000_000, 0, 0, 0]); // CONFIDENCE_BASE 1e10

#[derive(Clone, Debug)]
struct Anchored {
    addr: Address,
    oracle: Oracle,
    base: U256,
    quote: U256,
    min_margin: U256,
    /// MUTABLE_PARAMS (1.1.0): with no source the quote is shaped by confidenceParam (slot 1), between these step factors
    shaped: Option<(U256, U256)>,
    /// (adapter, token) pairs whose `getOracleParams` the token's own words were seen to give (`adapter_params`), for a MultiplierOracle's feeds
    nat: Vec<(Address, Address)>,
    /// the source read natively where it is none of the registries (`twap`: its code is a proven one and at `params` it gave the real answer)
    tsrc: Option<twap::Twap>,
}

#[derive(Clone, Debug)]
struct Plain {
    addr: Address,
    oracle: Oracle,
    feed: U256,
    max_delta: U256,
    step_bid: U256,
    step_ask: U256,
}

fn band(num: U256, den: U256, edge: U256, up: bool) -> Option<U256> {
    mul_div(num, Q64.checked_mul(edge)?, den.checked_mul(E18)?, up)
}

fn read_leg(s: &dyn State, a: &Anchored, pool: Address, feed: U256, max_stale: U256) -> Option<(U256, U256)> {
    let (mid, spread, rt) = oracle_price(s, a.oracle, feed, a.addr, pool, &a.nat)?;
    if stale(rt, s.timestamp(), max_stale) || mid.is_zero() || spread >= u(65534) || !guard_ok(s, a.oracle, feed, mid) {
        return None;
    }
    Some((mid, spread))
}

/// `source` is the optional custom (bid, ask, reference) supplier, already evaluated by the caller.
fn anchored_quote(s: &dyn State, a: &Anchored, pool: Address, source: Option<(U256, U256, U256)>) -> Option<[U256; 3]> {
    let l = |k: u64| sl(s, a.addr, k);
    let (mid, sp) = read_leg(s, a, pool, a.base, l(3))?;
    let half = |sp: U256, mult: U256| mul_div(sp * u(1_000_000_000_000), mult, E18, true);
    let base_half = half(sp, l(6))?;
    let (num, mut den, mut quote_half, mut spread) = (mid, u(100_000_000), U256::ZERO, sp);
    let synthetic = !a.quote.is_zero();
    if synthetic {
        let (mid2, sp2) = read_leg(s, a, pool, a.quote, l(4))?;
        if mid2.is_zero() {
            return None;
        }
        den = mid2;
        spread += sp2;
        quote_half = half(sp2, l(7))?;
    }
    if base_half >= E18 || quote_half >= E18 || a.min_margin >= E18 {
        return None;
    }
    let ask_half = if synthetic { mul_div(base_half + quote_half, E18, E18 - quote_half, true)? } else { base_half };
    if ask_half >= E18 - a.min_margin {
        return None;
    }
    let one = U256::from(1u8);
    let (mut ref_bid, mut ref_ask);
    if synthetic {
        ref_bid = mul_div(num, Q64 * (E18 - base_half), (den + one) * (E18 + quote_half), false)?;
        ref_ask = mul_div(num + one, Q64 * (E18 + base_half), den * (E18 - quote_half), true)?;
        let margin = band(num, den, a.min_margin, true)?;
        if ref_bid <= margin {
            return None;
        }
        ref_bid -= margin;
        ref_ask += margin;
    } else {
        let h = base_half + a.min_margin;
        ref_bid = band(num, den, E18 - h, false)?;
        ref_ask = band(num, den, E18 + h, true)?;
    }
    let ref_mid = band(num, den, E18, false)?;
    if ref_bid.is_zero() || ref_ask > U128MAX || ref_bid >= ref_ask {
        return None;
    }
    if !synthetic {
        ref_ask = band(num + one, den, E18 + base_half + a.min_margin, true)?;
    }
    if ref_ask > U128MAX {
        return None;
    }
    let (cbid, cask) = if let Some((b, k, r)) = source {
        if b.is_zero() || b >= k || k > U128MAX || r < b || r > k {
            return None;
        }
        (b, k)
    } else if let Some((step_bid, step_ask)) = a.shaped {
        // `_shapedQuote(num, den, spread)`: the summed leg spreads times confidenceParam, in CONFIDENCE_BASE units
        let n = spread.checked_mul(l(1))?;
        let sden = den.checked_mul(CB)?;
        let bid_num = if n >= CB { U256::ZERO } else { num.checked_mul(CB - n)? };
        let (b, k) = (band(bid_num, sden, step_bid, false)?, band(num.checked_mul(CB + n)?, sden, step_ask, true)?);
        if b.is_zero() || k > U128MAX {
            return None;
        }
        (b, k)
    } else {
        return Some([ref_bid, ref_ask, ref_mid]);
    };
    let (bid, ask) = (ref_bid.min(cbid), ref_ask.max(cask));
    if bid.is_zero() || bid >= ask {
        return None;
    }
    Some([bid, ask, ref_mid])
}

fn plain_quote(s: &dyn State, a: &Plain, pool: Address) -> Option<[U256; 3]> {
    let (mid, spread, rt) = oracle_price(s, a.oracle, a.feed, a.addr, pool, &[])?;
    if stale(rt, s.timestamp(), a.max_delta) || mid.is_zero() || spread == u(65535) || spread > u(50_000) || !guard_ok(s, a.oracle, a.feed, mid) {
        return None;
    }
    let n = spread * sl(s, a.addr, 0);
    let den = u(100_000_000) * E18 * CB;
    let bid_num = if n >= CB { U256::ZERO } else { mid * (CB - n) };
    let bid = mul_div(bid_num, Q64 * a.step_bid, den, false)?;
    let ask0 = mul_div(mid * (CB + n), Q64 * a.step_ask, den, true)?;
    if bid > ask0 {
        return None;
    }
    let cover = ((CB + n) * a.step_ask).max(CB * E18);
    let ask = mul_div(mid + U256::from(1u8), Q64 * cover, den, true)?;
    if bid.is_zero() || bid > U128MAX || ask > U128MAX || bid >= ask {
        return None;
    }
    let r = mul_div(mid, Q64, u(100_000_000), false)?;
    if r < bid || r > ask {
        return None;
    }
    Some([bid, ask, r])
}

// ---------------------------------------------------------------------------------------------------------------
// Market-maker source/extension (unverified contract serving as AnchoredPriceProvider.source and as pool hook).
// Storage: providerPool[provider] at keccak(provider . 4), poolConfig[pool] struct at keccak(pool . 3) + n.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Mm {
    addr: Address,
    maker: Address,
    max_delta: U256,
    future_tol: U256,
    chain: U256,
    /// the maker is a stock feed wrapper (not the compressed oracle itself): its immutables
    wrap: Option<Wrap>,
}

/// RobinhoodStockTokenParams-style token words (the stock token is a beacon proxy; its impl keeps these at ERC-7201 namespaces):
/// base multiplier at +0, pending multiplier at +1, its activation time at +2, and the issuer flag word.
const TOK_BASE: U256 = uint!(0x395525728d1d6f4af44d273368682dd92b28e7464d750ef3212d3cb7f5959d00_U256);
const TOK_FLAG: U256 = uint!(0x50204cc2d5276a366b2f6a19361d0f388c29e773a6f6aa2c92cfb0dc04a5fe00_U256);

/// The adapter's `getOracleParams(token)` = (value, flag) from the token's own words: the token's `multiplier()` (the pending one
/// once its activation time has come, else the base, 1e18 where unset), or while a change is scheduled the pending value (1e18
/// where unset) when it differs from the current by at most a tenth of it, else the current with the flag raised; the flag is
/// the token's issuer flag (low byte).
fn adapter_params(s: &dyn State, token: Address) -> (U256, bool) {
    let w = |n: u64| s.slot(token, key(TOK_BASE + u(n)));
    let (new, act, now) = (w(1), w(2), u(s.timestamp()));
    let cur = if now >= act && !new.is_zero() { new } else { let b = w(0); if b.is_zero() { E18 } else { b } };
    let flag = !fld(s.slot(token, key(TOK_FLAG)), 0, 8).is_zero();
    if act.is_zero() || now >= act {
        return (cur, flag);
    }
    let pend = if new.is_zero() { E18 } else { new };
    let diff = if pend > cur { pend - cur } else { cur - pend };
    if diff <= cur / u(10) { (pend, flag) } else { (cur, true) }
}

/// The stock feed wrapper a market-maker hook of a stock pool is made over (its own immutables): the compressed oracle, the stock token,
/// the parameter adapter (zero: no multiplier) and its two feeds; the first feed's price is the oracle's times the token's multiplier.
#[derive(Clone, Debug)]
struct Wrap {
    oracle: Address,
    token: Address,
    adapter: Address,
    feeds: [U256; 2],
}

impl Wrap {
    fn mult(&self, s: &dyn State, feed: U256) -> Option<U256> {
        if feed == self.feeds[1] || feed == self.feeds[0] && self.adapter.is_zero() {
            return Some(E18);
        }
        if feed != self.feeds[0] {
            return None;
        }
        let (m, flag) = adapter_params(s, self.token);
        (!flag && !m.is_zero()).then_some(m)
    }
}

fn lo160(v: U256) -> Address {
    Address::from_slice(&fld(v, 0, 160).to_be_bytes::<32>()[12..])
}

/// Compressed oracle `getOracleData`: (price E8, s0, s1, timestamp ms); the 0xff/0xff marker reads as a stalled feed. A
/// feed of another chain than the oracle's (`chain_of`) reverts.
fn compressed(s: &dyn State, o: Address, chain: U256, feed: U256) -> Option<(U256, U256, U256, U256)> {
    let pos = (feed & u(0xff)).as_limbs()[0];
    let creator = feed >> 96usize;
    if fld(feed, 16, 80) != chain || pos >= 4 || creator.is_zero() {
        return None;
    }
    let v = s.slot(o, key((creator << 96usize) | fld(feed, 8, 8)));
    let lane = fld(v, 208 - 48 * pos as usize, 48);
    let (p, i0, i1) = (fld(lane, 16, 32).as_limbs()[0], fld(lane, 8, 8).as_limbs()[0], fld(lane, 0, 8).as_limbs()[0]);
    if i0 == 0xff && i1 == 0xff {
        return Some((U256::ZERO, u(65535), u(65535), U256::ZERO));
    }
    Some((u(((p & 0x7ff_ffff) << (p >> 27)) as u64), codebook(i0), codebook(i1), fld(v, 8, 56)))
}

/// The pool's config in the registry is usable for this provider: enabled, not paused, no unsupported feature, the provider's own
/// source is the registry. Returns the config base slot and its first word. (`getQuote` finds the pool by `providerPool[provider]`,
/// the pool's own hooks by the caller: `mm_cfg_at`.)
fn mm_cfg_at(s: &dyn State, m: &Mm, pool: Address, provider: Address) -> Option<(U256, U256)> {
    mm_cfg_in(s, m, pool, provider, None, None).map(|c| (c.0, c.1))
}

/// `mm_cfg_at` with what the caller already read: the pool's config word 0, and whether the provider's source is this contract.
/// Returns the base slot and the config words 0 and 3.
fn mm_cfg_in(s: &dyn State, m: &Mm, pool: Address, provider: Address, known_c0: Option<U256>, known_source_ok: Option<bool>) -> Option<(U256, U256, U256)> {
    let base = mk(addr_key(pool), u(3));
    let c0 = known_c0.unwrap_or_else(|| s.slot(m.addr, key(base)));
    let c3 = s.slot(m.addr, key(base + u(3)));
    let unsupported = !fld(s.slot(m.addr, key(base + u(16))), 0, 160).is_zero();
    let source_ok = known_source_ok.unwrap_or_else(|| lo160(s.slot(provider, key(U256::ZERO))) == m.addr); // provider.source() must be this contract
    (!fld(c0, 200, 8).is_zero() && !fld(c0, 208, 8).is_zero() && fld(c0, 224, 8).is_zero() && lo160(c3) == provider && !unsupported && lo160(c0) == m.maker && source_ok).then_some((base, c0, c3))
}

#[cfg(test)]
fn mm_cfg(s: &dyn State, m: &Mm, provider: Address) -> Option<(U256, U256)> {
    let pool = lo160(s.slot(m.addr, key(mk(addr_key(provider), u(4)))));
    (!pool.is_zero()).then(|| mm_cfg_at(s, m, pool, provider)).flatten()
}

/// The pool's config runs no position offset (the branch of `mm_quote` that tracks the hook's inventory): its quotes are the
/// feeds' alone. Where one is on, the hook is still called as the pool calls it (the offset's state is not read natively
/// here beyond what the Arbitrum registry was seen to do).
fn mm_plain(s: &dyn State, m: &Mm, pool: Address) -> bool {
    plain_of(s.slot(m.addr, key(mk(addr_key(pool), u(3)))))
}

fn plain_of(c0: U256) -> bool {
    fld(c0, 192, 8).is_zero() || !fld(c0, 216, 8).is_zero()
}

/// The hook's afterSwap as the pool's call meets it: reverts where the pool's config is disabled (enabled words zero, or the pause word set).
fn mm_after(s: &dyn State, m: &Mm, pool: Address, provider: Address) -> bool {
    let base = mk(addr_key(pool), u(3));
    mm_after_of(s.slot(m.addr, key(base)), || s.slot(m.addr, key(base + u(3))), provider)
}

/// `mm_after` from the pool's config words 0 and (read only where needed) 3.
fn mm_after_of(c0: U256, c3: impl FnOnce() -> U256, provider: Address) -> bool {
    !fld(c0, 200, 8).is_zero() && !fld(c0, 208, 8).is_zero() && fld(c0, 224, 8).is_zero() && (!fld(c0, 216, 8).is_zero() || lo160(c3()) == provider)
}

/// `getOracleData(feed)` of the hook's maker: (price E8, s0, s1, ms): the compressed oracle's, or the stock wrapper's (the price times
/// the token's multiplier, which must leave a nonzero price below 2^64).
fn mm_data(s: &dyn State, m: &Mm, feed: U256) -> Option<(U256, U256, U256, U256)> {
    mm_data_m(s, m, feed).map(|x| x.0)
}

/// `mm_data` and the multiplier it applied (a wrapper's).
fn mm_data_m(s: &dyn State, m: &Mm, feed: U256) -> Option<((U256, U256, U256, U256), Option<U256>)> {
    let Some(w) = &m.wrap else { return Some((compressed(s, m.maker, m.chain, feed)?, None)) };
    let mult = w.mult(s, feed)?;
    let (p, s0, s1, ms) = compressed(s, w.oracle, m.chain, feed)?;
    let p = mul_div(p, mult, E18, false)?;
    (!p.is_zero() && p <= U64MAX).then_some(((p, s0, s1, ms), Some(mult)))
}

/// The maker's price guard (min, max) of a feed (scaled by the multiplier in a wrapper, each bound floored to 128 bits).
#[cfg(test)]
fn mm_guard(s: &dyn State, m: &Mm, feed: U256) -> Option<(U256, U256)> {
    mm_guard_m(s, m, feed, || m.wrap.as_ref()?.mult(s, feed))
}

/// `mm_guard` with the wrapper's multiplier for this feed given (`mm_data_m` found it already).
fn mm_guard_m(s: &dyn State, m: &Mm, feed: U256, mult: impl FnOnce() -> Option<U256>) -> Option<(U256, U256)> {
    let o = Oracle { addr: m.wrap.as_ref().map_or(m.maker, |w| w.oracle), kind: OKind::Compressed, chain: m.chain, under: Address::ZERO };
    let (mn, mx) = oracle_guard(s, o, feed);
    let Some(_) = &m.wrap else { return Some((mn, mx)) };
    let mult = mult()?;
    let (mn, mx) = (mul_div(mn, mult, E18, false)?, mul_div(mx, mult, E18, false)?);
    (mn <= U128MAX && mx <= U128MAX && (mx.is_zero() || mn <= mx)).then_some((mn, mx))
}

/// Oracle freshness shared by getQuote and beforeSwap: (price, s0, s1).
fn mm_feed(s: &dyn State, m: &Mm, feed: U256) -> Option<(U256, U256, U256)> {
    let ((p, s0, s1, ms), mult) = mm_data_m(s, m, feed)?;
    let (ts, now) = (ms / u(1000), u(s.timestamp()));
    if ts.is_zero() || (ts > now && ts - now > m.future_tol) || (ts <= now && now - ts > m.max_delta) || p.is_zero() || s0 == u(65535) || s1 == u(65535) {
        return None;
    }
    let (mn, mx) = mm_guard_m(s, m, feed, || mult)?;
    let mx = if mx.is_zero() { U128MAX } else { mx };
    (p >= mn && p <= mx).then_some((p, s0, s1))
}

/// The pool's feeds as the hook reads them (getQuote and beforeSwap): the first feed (config word +1) and, where the config names
/// one (word +2), the second: the price is then the first over the second (a stock priced in the quote token's own feed).
fn mm_feeds(s: &dyn State, m: &Mm, base: U256) -> Option<((U256, U256, U256), Option<(U256, U256, U256)>)> {
    let (f1, f2) = (s.slot(m.addr, key(base + u(1))), s.slot(m.addr, key(base + u(2))));
    Some((mm_feed(s, m, f1)?, if f2.is_zero() { None } else { Some(mm_feed(s, m, f2)?) }))
}

/// getQuote() as called by the AnchoredPriceProvider: (bid, ask, reference).
fn mm_quote(s: &dyn State, m: &Mm, provider: Address) -> Option<[U256; 3]> {
    mm_quote_in(s, m, provider, None, None).map(|x| x.0)
}

/// What a native `getQuote` found in the registry for the pool it serves (the hooks of the same swap are answered from it).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    pool: Address,
    provider: Address,
    c0: U256,
    c3: U256,
}

/// `mm_quote` with what the caller already read: a pool's config word 0 (`known_c0`, valid for that pool) and whether the provider's
/// source is this contract. Also returns what it found of the registry.
fn mm_quote_in(s: &dyn State, m: &Mm, provider: Address, known_c0: Option<(Address, U256)>, source_ok: Option<bool>) -> Option<([U256; 3], Seen)> {
    let pool = lo160(s.slot(m.addr, key(mk(addr_key(provider), u(4)))));
    if pool.is_zero() {
        return None;
    }
    let (base, c0, c3) = mm_cfg_in(s, m, pool, provider, known_c0.filter(|k| k.0 == pool).map(|k| k.1), source_ok)?;
    let seen = Seen { pool, provider, c0, c3 };
    let ((p, s0, s1), second) = mm_feeds(s, m, base)?;
    let m6 = u(E6);
    // (the quote of the first feed over the second: the worst bid / ask the E8 quantum of both allows, each side's spreads
    // compounded as ratios and rounded outward to a millionth; one feed: its own spreads over a price of 1)
    let (den, mut sb, mut sa) = match second {
        None => (u(100_000_000), s0, s1),
        Some((q, t0, t1)) => {
            let bp = (m6.checked_sub(s0)? * m6) / (m6 + t1);
            let ap = ceil_div((m6 + s1) * m6, m6.checked_sub(t0).filter(|d| !d.is_zero())?)?;
            (q, m6.saturating_sub(bp), ap.saturating_sub(m6))
        }
    };
    let min_sum = fld(c0, 176, 16);
    if sb + sa < min_sum {
        let d = min_sum - (sb + sa);
        sb += d >> 1usize;
        sa += d - (d >> 1usize);
    }
    if !fld(c0, 192, 8).is_zero() && fld(c0, 216, 8).is_zero() {
        let st = s.slot(m.addr, key(base + u(10)));
        let c9 = s.slot(m.addr, key(base + u(9)));
        let window = fld(c9, 64, 32);
        let sext = |w: U256| -> I { I::from_i64(w.as_limbs()[0] as i64) };
        let x = sext(fld(st, 0, 64)).shl64().add(I::from_u(fld(st, 176, 64)))?;
        let t = sext(fld(st, 64, 64)).shl64();
        let ts = fld(st, 128, 48);
        let now = u(s.timestamp());
        let xn = if x == t || ts.is_zero() || now <= ts {
            x
        } else if now - ts >= window {
            t
        } else {
            x.add(t.sub(x)?.mul_u(now - ts)?.div_u(window))?
        };
        let s0v = slot0(s.slot(pool, key(U256::ZERO)));
        let y = I::from_i64(s0v.idx).mul_u(MAXP)?.add(I::from_u(s0v.pos))?;
        let delta = y.sub(xn.mul_u(MAXP)?.sdiv_2_96())?;
        let (neg, mag) = (delta.neg, delta.mag);
        if mag > MAXP {
            let d = mag - MAXP;
            let k1 = fld(c0, 160, 16);
            let k2 = fld(c9, 0, 16);
            let extra = ceil_div(d.checked_mul(k1)?.checked_mul(k2)?, u(10_000).checked_mul(MAXP)?)?;
            if neg { sa += extra } else { sb += extra }
        }
    }
    if sb >= m6 || sa >= m6 {
        return None;
    }
    let pq = p << 64usize;
    let mut bid = pq * (m6 - sb) / (den * m6);
    if second.is_some() {
        bid = bid.min(pq / (den + U256::from(1u8)));
    }
    let r = pq / den;
    let cover = ceil_div((p + U256::from(1u8)) << 64usize, den)?; // E8 quantum: the true price is below (p+1)
    let ask = ceil_div(pq * (m6 + sa), den * m6)?.max(cover);
    // (the reference must be at least 1e-8: the hook reverts below it)
    (!bid.is_zero() && bid <= U128MAX && ask <= U128MAX && bid < ask && bid <= r && r <= ask && r >= Q64 / u(100_000_000)).then_some(([bid, ask, r], seen))
}

/// Signed 256-bit helper (sign + magnitude) for the offset arithmetic; every op reports overflow as None like checked math.
#[derive(Clone, Copy, PartialEq)]
struct I {
    neg: bool,
    mag: U256,
}

impl I {
    fn from_i64(x: i64) -> I {
        I { neg: x < 0, mag: u(x.unsigned_abs()) }
    }
    fn from_u(x: U256) -> I {
        I { neg: false, mag: x }
    }
    fn norm(self) -> I {
        I { neg: self.neg && !self.mag.is_zero(), mag: self.mag }
    }
    fn lim(self) -> Option<I> {
        let max = U256::from(1u8) << 255usize;
        (if self.neg { self.mag <= max } else { self.mag < max }).then_some(self.norm())
    }
    fn shl64(self) -> I {
        I { neg: self.neg, mag: self.mag << 64usize }.norm()
    }
    fn add(self, o: I) -> Option<I> {
        if self.neg == o.neg {
            return I { neg: self.neg, mag: self.mag.checked_add(o.mag)? }.lim();
        }
        Some(if self.mag >= o.mag { I { neg: self.neg, mag: self.mag - o.mag } } else { I { neg: o.neg, mag: o.mag - self.mag } }.norm())
    }
    fn sub(self, o: I) -> Option<I> {
        self.add(I { neg: !o.neg, mag: o.mag })
    }
    fn mul_u(self, m: U256) -> Option<I> {
        I { neg: self.neg, mag: self.mag.checked_mul(m)? }.lim()
    }
    fn div_u(self, d: U256) -> I {
        I { neg: self.neg, mag: self.mag / d }.norm()
    }
    fn sdiv_2_96(self) -> I {
        I { neg: self.neg, mag: self.mag >> 96usize }.norm()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Swap hooks (pool extensions). Each returns false where the hook reverts the swap.
// ---------------------------------------------------------------------------------------------------------------

/// PriceVelocityGuardExtension.beforeSwap: state at keccak(pool . 0): [anchorMid u128 | lastMid u128],
/// [anchorBlock u64 | lastBlock u64 | maxChangeE18 u64]. `block.number` is the L1 block on Arbitrum.
fn velocity_ok(s: &dyn State, ext: Address, pool: Address, reference: U256) -> bool {
    let base = mk(addr_key(pool), U256::ZERO);
    let a = s.slot(ext, key(base));
    let b = s.slot(ext, key(base + U256::from(1u8)));
    let anchor = fld(a, 0, 128);
    if anchor.is_zero() {
        return true;
    }
    let (mut anchor_mid, mut anchor_block) = (anchor, fld(b, 0, 64));
    let now = u(s.l1_number());
    if now > fld(b, 64, 64) {
        anchor_mid = fld(a, 128, 128);
        anchor_block = fld(b, 64, 64);
    }
    let Some(block_diff) = now.checked_sub(anchor_block) else { return false };
    let max = fld(b, 128, 64);
    if !max.is_zero() {
        let delta = if reference > anchor_mid { reference - anchor_mid } else { anchor_mid - reference };
        let Some(change) = mul_div(delta, E18, anchor_mid, false) else { return false };
        let (Some(actual), Some(allowed)) = (change.checked_mul(change), max.checked_mul(max).and_then(|m| m.checked_mul(block_diff + U256::from(1u8)))) else { return false };
        return actual <= allowed;
    }
    true
}

/// OracleValueStopLossExtension.afterSwap. Storage: config mapping at slot 0, highWatermarks at slot 3.
fn stop_loss_ok(s: &dyn State, ext: Address, pool: Address, p: &Params, z4o: bool, sw: &Swap, bid: U256, ask: U256) -> bool {
    let cfg = s.slot(ext, key(mk(addr_key(pool), U256::ZERO)));
    if fld(cfg, 136, 8).is_zero() {
        return false; // not initialized
    }
    let drawdown = fld(cfg, 0, 32);
    if drawdown.is_zero() {
        return true;
    }
    let decay = fld(cfg, 32, 64);
    let min_shares = if p.min_liq.is_zero() { U256::from(1u8) } else { p.min_liq };
    let floor_mul = u(E6) - drawdown;
    let (lo, hi) = (sw.idx0.min(sw.idx), sw.idx0.max(sw.idx));
    let now = u(s.timestamp());
    let cap = MAXP; // METRIC_MAX = type(uint104).max
    let wm_base = mk(addr_key(pool), u(3));
    for b in lo..=hi {
        let shares = s.slot(pool, key(mk(int_key(b), u(5))));
        if shares.is_zero() {
            continue;
        }
        let bin = sw.bins.get(&b).copied().unwrap_or_else(|| load_bin(s, pool, b));
        let sh = shares.max(min_shares);
        let (Some(t0ps), Some(t1ps)) = (mul_div(bin.t0, E18, sh, false), mul_div(bin.t1, E18, sh, false)) else { return false };
        let (Some(x0), Some(x1)) = (mul_div(t1ps, Q64, bid, false), mul_div(t0ps, ask, Q64, false)) else { return false };
        let m0 = (t0ps + x0).min(cap);
        let m1 = (x1 + t1ps).min(cap);
        let hk = s.slot(ext, key(mk(int_key(b), wm_base)));
        let last = fld(hk, 208, 40);
        let Some(dt) = now.checked_sub(last) else { return false };
        let decayed = |h: U256| -> U256 {
            if decay.is_zero() || dt.is_zero() || h.is_zero() {
                return h;
            }
            let f = decay * dt;
            if f >= E18 { U256::ZERO } else { h - h * f / E18 }
        };
        let breach = |m: U256, h: U256| m < h && m < h * floor_mul / u(E6);
        if breach(m0, decayed(fld(hk, 0, 104))) && z4o {
            return false;
        }
        if breach(m1, decayed(fld(hk, 104, 104))) && !z4o {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------------------------------------------
// Params (learned once) and the public API.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Hook {
    Velocity(Address),
    StopLoss(Address),
    Mm(Address),
    /// A hook whose code is not ported: called as the pool calls it where the State can (`call_from`), else quote and
    /// slope are None; halted still works.
    Unmodelled(Address),
}

#[derive(Clone, Debug)]
enum Prov {
    Anchored(Anchored),
    Plain(Plain),
    /// Aggregator provider with no sender restriction whose inputs are third-party contracts: getQuote() is called.
    Opaque(Address),
    /// An `Opaque` provider whose getQuote is read natively (`twap`: its code is a proven one, and at `params` it gave the real answer).
    Twap(twap::Twap),
}

#[derive(Clone, Debug)]
pub struct Params {
    /// who swaps (our executor: the extensions are told the sender and recipient)
    pub sender: Address,
    scale: [U256; 2],
    lowest: i64,
    highest: i64,
    min_liq: U256,
    provider: Address,
    mutable: bool,
    prov: Prov,
    mm: Option<Mm>,
    /// the market-maker hook is read natively (its quote, and its before / after checks), not called as the pool calls it: it was seen
    /// to give the quote the provider's source call gives (or this State cannot call)
    mm_native: bool,
    before: Vec<Hook>,
    after: Vec<Hook>,
    /// the pool's reading from storage alone where `closed::learn` proved one (set by the engine after `params`; None: the calling path)
    pub closed: Option<closed::Closed>,
}

impl Params {
    /// The price provider the pool was learned with (a mutable one replaced since makes every reading None).
    pub fn provider(&self) -> Address {
        self.provider
    }
}

fn call(s: &dyn State, to: Address, sig: &str, args: &[U256]) -> Option<Vec<u8>> {
    let mut d = sel(sig).to_vec();
    for a in args {
        d.extend(a.to_be_bytes::<32>());
    }
    s.call(to, &d).filter(|r| r.len() >= 32)
}

fn hooks(s: &dyn State, ext: &[Address], order: U256) -> Option<Vec<Hook>> {
    let mut out = vec![];
    let mut o = order;
    while !o.is_zero() {
        let i = (o & u(7)).as_limbs()[0] as usize;
        if i == 0 {
            break;
        }
        let a = *ext.get(i - 1)?;
        out.push(if call(s, a, "priceVelocityState(address)", &[U256::ZERO]).is_some_and(|r| r.len() >= 160) {
            Hook::Velocity(a)
        } else if call(s, a, "oracleStopLossConfig(address)", &[U256::ZERO]).is_some_and(|r| r.len() >= 128) {
            Hook::StopLoss(a)
        } else if call(s, a, "providerPool(address)", &[U256::ZERO]).is_some() && call(s, a, "poolConfig(address)", &[U256::ZERO]).is_some_and(|r| r.len() >= 28 * 32) {
            Hook::Mm(a)
        } else {
            Hook::Unmodelled(a)
        });
        o >>= 3usize;
    }
    Some(out)
}

fn kind_of(s: &dyn State, a: Address) -> Option<String> {
    let r = call(s, a, "kind()", &[])?;
    let n = word(&r, 1).as_limbs()[0] as usize;
    std::str::from_utf8(r.get(64..64 + n)?).ok().map(String::from)
}

/// The chain a compressed oracle's feed ids carry (bits 16..96): its own `feedIdOf(creator, 0, 0)` puts block.chainid there.
fn chain_of(s: &dyn State, o: Address) -> Option<U256> {
    call(s, o, "feedIdOf(address,uint8,uint8)", &[u(1), U256::ZERO, U256::ZERO]).map(|r| fld(word(&r, 0), 16, 80))
}

fn oracle_of(s: &dyn State, a: Address) -> Option<Oracle> {
    let o = Oracle { addr: a, kind: OKind::Pyth, chain: U256::ZERO, under: Address::ZERO };
    match kind_of(s, a)?.as_str() {
        "pyth-lazer" => Some(o),
        "compressed" => Some(Oracle { kind: OKind::Compressed, chain: chain_of(s, a)?, ..o }),
        // (its base must be of the Pyth kind: the one with integratorPrice and the registration checks read here)
        "multiplier" => {
            let under = word_addr(&call(s, a, "UNDERLYING()", &[])?, 0);
            (kind_of(s, under)? == "pyth-lazer").then_some(Oracle { kind: OKind::Multiplier, under, ..o })
        }
        _ => None,
    }
}

/// Learned once per pool (uses State::call for immutables); None for pools whose price path or hooks are not ported.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let imm = s.call(p.address, &sel("getImmutables()"))?;
    if imm.len() < 24 * 32 || word_addr(&imm, 0) != FACTORY || p.tokens.len() != 2 || word_addr(&imm, 1) != p.tokens[0] || word_addr(&imm, 2) != p.tokens[1] {
        return None;
    }
    let ext: Vec<Address> = (11..18).map(|i| word_addr(&imm, i)).collect();
    let (before, after) = (hooks(s, &ext, word(&imm, 22))?, hooks(s, &ext, word(&imm, 23))?);
    let imm_prov = word_addr(&imm, 8);
    let mutable = imm_prov.is_zero();
    let provider = if mutable { lo160(sl(s, p.address, 3)) } else { imm_prov };
    let step = |ms: U256| (E18.wrapping_sub(ms), E18.wrapping_add(ms));
    let ocall = |sig: &str| call(s, provider, sig, &[]);
    let mut mm = None;
    // (a provider of no ported kind, or one whose getters do not read as the ported versions': its getQuote() as the pool
    // calls it, where the State can make that call; the pool's own swap math stays ported)
    let opaque = |mm: &mut Option<Mm>| -> Option<Prov> {
        *mm = None;
        s.call_from(p.address, provider, &sel("getQuote()")).map(|r| r.is_some_and(|r| r.len() == 96)).unwrap_or_else(|| ocall("getQuote()").is_some_and(|r| r.len() == 96)).then(|| twap::learn(s, p.address, p, provider).map_or(Prov::Opaque(provider), Prov::Twap))
    };
    let ported = (|| -> Option<Prov> {
    Some(if ocall("baseFeedId()").is_none() && ocall("offchainFeedId()").is_none() {
        return None;
    } else if let Some(base) = ocall("baseFeedId()") {
        // (1.1.0: mutable params shape the quote where there is no source, between 1e18 -/+ marginStep)
        let shaped = if word(&ocall("MUTABLE_PARAMS()")?, 0).is_zero() {
            None
        } else {
            let ms = word(&ocall("marginStep()")?, 0);
            Some((E18.wrapping_sub(ms), E18.wrapping_add(ms)))
        };
        let oracle = oracle_of(s, word_addr(&ocall("offchainOracle()")?, 0))?;
        let src = lo160(sl(s, provider, 0));
        // the market-maker registry that is also the pool's hook, read as ported where its getters read so (else it is
        // called as the provider and the pool call it: `call_from`)
        // (the pool's own hook or not: a source of the registry's interface is read as one)
        if let Some(a) = Some(src).filter(|a| !a.is_zero()) {
            mm = (|| {
                let cfg = call(s, a, "poolConfig(address)", &[addr_key(p.address)])?;
                if word_addr(&call(s, a, "providerPool(address)", &[addr_key(provider)])?, 0) != p.address {
                    return None;
                }
                let (md, ft) = (word(&call(s, a, "maxTimeDelta()", &[])?, 0), word(&call(s, a, "futureTolerance()", &[])?, 0));
                let maker = word_addr(&cfg, 0);
                // (the maker is the compressed oracle, or a stock feed wrapper over one: read as the wrapper's own getters say)
                let m = match chain_of(s, maker) {
                    Some(chain) => Mm { addr: a, maker, max_delta: md, future_tol: ft, chain, wrap: None },
                    None => {
                        // (the wrapper's immutable getters, by selector: oracle, token, adapter, first and second feed)
                        let g = |sel: u32| s.call(maker, &sel.to_be_bytes()).filter(|r| r.len() == 32).map(|r| word(&r, 0));
                        let wrap = Wrap { oracle: lo160(g(0x6f307dc3)?), token: lo160(g(0xbdf3c4ae)?), adapter: lo160(g(0x9663f1fa)?), feeds: [g(0x4a643499)?, g(0x05cdccbf)?] };
                        Mm { addr: a, maker, max_delta: md, future_tol: ft, chain: chain_of(s, wrap.oracle)?, wrap: Some(wrap) }
                    }
                };
                // (the wrapper's own answer for its first feed, the one scaled by the token's multiplier, must be the one read natively)
                let agrees = |feed: U256| {
                    let mut d = sel("getOracleData(bytes32)").to_vec();
                    d.extend(feed.to_be_bytes::<32>());
                    let real = s.call(maker, &d).filter(|r| r.len() >= 128).map(|r| (word(&r, 0), word(&r, 1), word(&r, 2), word(&r, 3)));
                    real.is_some() && real == mm_data(s, &m, feed)
                };
                let ok = m.wrap.as_ref().is_none_or(|w| agrees(w.feeds[0]));
                ok.then_some(m)
            })();
        }
        let (base, quote) = (word(&base, 0), word(&ocall("quoteFeedId()")?, 0));
        // (the stock multiplier's adapter, read natively for the (adapter, token) pairs of this provider's feeds where the token's own
        // words give what the adapter answers; a MultiplierOracle keeps them at feeds[feed] = (underlying id, token, adapter))
        let nat = if oracle.kind != OKind::Multiplier {
            vec![]
        } else {
            [base, quote].into_iter().filter(|f| !f.is_zero()).filter_map(|f| {
                let w = mk(f, u(1));
                let (token, adapter) = (lo160(s.slot(oracle.addr, key(w + u(1)))), lo160(s.slot(oracle.addr, key(w + u(2)))));
                let real = call(s, adapter, "getOracleParams(address)", &[addr_key(token)]).filter(|r| r.len() == 64)?;
                let (m, flag) = adapter_params(s, token);
                (word(&real, 0) == m && word(&real, 1) == U256::from(flag)).then_some((adapter, token))
            }).collect()
        };
        let tsrc = Some(src).filter(|a| mm.is_none() && !a.is_zero()).and_then(|a| twap::learn(s, provider, p, a));
        Prov::Anchored(Anchored { addr: provider, oracle, base, quote, min_margin: word(&ocall("minMargin()")?, 0), shaped, nat, tsrc })
    } else if let Some(feed) = ocall("offchainFeedId()") {
        let oracle = oracle_of(s, word_addr(&ocall("offchainOracle()")?, 0))?;
        let (sb, sa) = step(word(&ocall("marginStep()")?, 0));
        Prov::Plain(Plain { addr: provider, oracle, feed: word(&feed, 0), max_delta: word(&ocall("MAX_TIME_DELTA()")?, 0), step_bid: sb, step_ask: sa })
    } else {
        return None;
    })
    })();
    let prov = match ported {
        Some(x) => x,
        None => opaque(&mut mm)?,
    };
    let i64w = |i: usize| word(&imm, i).as_limbs()[0] as i64;
    let mut q = Params { sender: Address::ZERO, scale: [word(&imm, 3), word(&imm, 4)], lowest: i64w(9), highest: i64w(10), min_liq: word(&imm, 7), provider, mutable, prov, mm, mm_native: false, before, after, closed: None };
    q.mm_native = q.mm.as_ref().is_some_and(|m| {
        let (src, native) = (m.addr, mm_quote(s, m, provider));
        match s.call_from(provider, src, &sel("getQuote()")) {
            None => true,
            Some(real) => match real.filter(|r| r.len() == 96) {
                Some(r) => native == Some([word(&r, 0), word(&r, 1), word(&r, 2)]),
                // (both refuse: a feed stale outside market hours, when a clean learn may run; the deployed registry codes
                // matched the native reading on 17,564 random states, so the refusal is not taken as a disagreement)
                None => native.is_none(),
            },
        }
    });
    Some(q)
}

/// (bid, ask, reference) the pool would use right now; None where swap would revert.
pub fn prices(p: &Params, s: &dyn State, pool: &Pool) -> Option<[U256; 3]> {
    prices_in(p, s, pool, None).map(|x| x.0)
}

/// `prices`, given the pool's slot 0 where the caller read it, and the registry's words where the market maker was read natively.
fn prices_in(p: &Params, s: &dyn State, pool: &Pool, s0w: Option<U256>) -> Option<([U256; 3], Option<Seen>)> {
    if p.mutable && lo160(sl(s, pool.address, 3)) != p.provider {
        return None; // provider swapped since params()
    }
    let mut seen = None;
    let q = match &p.prov {
        Prov::Anchored(a) => {
            let src = lo160(sl(s, a.addr, 0));
            let source = if src.is_zero() {
                None
            } else if let Some((m, c0)) = p.mm.as_ref().filter(|m| p.mm_native && m.addr == src).map(|m| (m, s.slot(m.addr, key(mk(addr_key(pool.address), u(3)))))).filter(|x| plain_of(x.1)) {
                // (the provider's source is this registry: the source check of the config is the read of `src` above)
                let ([b, k, r], sn) = mm_quote_in(s, m, a.addr, Some((pool.address, c0)), Some(true))?;
                seen = Some(sn);
                Some((b, k, r))
            } else if let Some(t) = a.tsrc.as_ref().filter(|t| t.provider() == src) {
                let [b, k, r] = twap::quote(s, t, a.addr)?;
                Some((b, k, r))
            } else if let Some(r) = s.call_from(a.addr, src, &GET_QUOTE) {
                // (`_readSource`: the provider's staticcall, exactly 96 bytes; a market maker answers its provider only)
                let r = r.filter(|r| r.len() == 96)?;
                Some((word(&r, 0), word(&r, 1), word(&r, 2)))
            } else if let Some(m) = p.mm.as_ref().filter(|m| m.addr == src) {
                let [b, k, r] = mm_quote(s, m, a.addr)?;
                Some((b, k, r))
            } else {
                // any other source: its getQuote() (`_readSource`: exactly 96 bytes). The ones here read only oracles and the
                // stock token's multiplier, the same from any caller; one that refuses this caller gives no quote, never a wrong one
                let r = call(s, src, "getQuote()", &[]).filter(|r| r.len() == 96)?;
                Some((word(&r, 0), word(&r, 1), word(&r, 2)))
            };
            anchored_quote(s, a, pool.address, source)?
        }
        Prov::Plain(a) => plain_quote(s, a, pool.address)?,
        Prov::Twap(t) => twap::quote(s, t, pool.address)?,
        Prov::Opaque(a) => {
            // (as the pool calls it, where the State can)
            let r = s.call_from(pool.address, *a, &GET_QUOTE).unwrap_or_else(|| call(s, *a, "getQuote()", &[])).filter(|r| r.len() == 96)?;
            [word(&r, 0), word(&r, 1), word(&r, 2)]
        }
    };
    valid(q[0], q[1], q[2], fld(s0w.unwrap_or_else(|| sl(s, pool.address, 0)), 200, 16)).then_some((q, seen))
}

/// MetricOmmPool._validateBidAskReferencePriceX64
fn valid(bid: U256, ask: U256, r: U256, m: U256) -> bool {
    if bid >= ask || bid.is_zero() || r < bid || r > ask || bid > U128MAX || ask > U128MAX {
        return false;
    }
    if m == u(65535) {
        return true;
    }
    if r == bid || r == ask {
        return false;
    }
    let mm = Q64 + (m << 56usize);
    let (num, den) = ((r - bid) * r, bid * (ask - r));
    let (Some(a), Some(b)) = (mul_div(den, Q64, mm, true), mul_div(num, Q64, mm, true)) else { return false };
    !(num < a || den < b)
}

struct Run {
    sw: Swap,
    ext_in: U256,
    ext_out: U256,
}

/// What every call at one state reads first: the pool's cursor word, the quote its provider gives and what the registry gave it (opaque; `Copy`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pre {
    s0w: U256,
    q: [U256; 3],
    seen: Option<Seen>,
}

/// None where every call fails there: the pool is paused, or the provider's quote is not one the pool takes.
pub fn pre_at(p: &Params, s: &dyn State, pool: &Pool) -> Option<Pre> {
    pre(p, s, pool)
}

fn pre(p: &Params, s: &dyn State, pool: &Pool) -> Option<Pre> {
    s.pre_memo(pool.address, &|| {
        let s0w = s.slot(pool.address, key(U256::ZERO));
        if slot0(s0w).pause != 0 {
            return None;
        }
        let (q, seen) = prices_in(p, s, pool, Some(s0w))?;
        Some(Pre { s0w, q, seen })
    })
}

/// Full real-swap path for an exact input: provider quote, before hooks, pool math, after hooks.
#[cfg(test)]
fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Run> {
    run_b(p, s, pool, i, j, x, true, false, None)
}

/// `run`; `best` = also the best later marginal price (`Swap::best`, which only `slope` reads: without it the walk past the swap
/// still reads every bin and fails where it would have failed, but does not price them); `known` = what `pre` found at this state.
fn run_b(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, best: bool, want_local: bool, known: Option<&Pre>) -> Option<Run> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x > (U256::from(1u8) << 127usize) - U256::from(1u8) {
        return None;
    }
    let z4o = i == 0;
    let Pre { s0w, q: [bid, ask, r], seen } = match known {
        Some(k) => *k,
        None => pre(p, s, pool)?,
    };
    // (the registry's checks of a swap, read by the pool that makes the call: where `prices` read the registry for this pool and
    // this provider, its config and feeds passed, and the config words it read are what the checks read)
    let mine = seen.filter(|k| k.pool == pool.address && k.provider == p.provider);
    let mm_before = || mine.is_some() || p.mm.as_ref().is_some_and(|m| mm_cfg_at(s, m, pool.address, p.provider).is_some_and(|(b, _)| mm_feeds(s, m, b).is_some()));
    let mm_after = || match mine {
        Some(k) => mm_after_of(k.c0, || k.c3, p.provider),
        None => p.mm.as_ref().is_some_and(|m| mm_after(s, m, pool.address, p.provider)),
    };
    // (`prices` took the native path only for a plain config of this pool)
    let native = |e: Address| p.mm_native && p.mm.as_ref().is_some_and(|m| m.addr == e && (seen.is_some() || mm_plain(s, m, pool.address)));
    // an extension whose code is not ported is called as the pool calls it (CallExtension: success and its selector
    // back), with our executor as sender and recipient; None where the State cannot make such a call
    let w = |v: U256| v.to_be_bytes::<32>();
    let ext = |e: Address, sl: [u8; 4], args: &[[u8; 32]]| -> Option<bool> {
        let mut d = sl.to_vec();
        for x in args.iter().chain([&w(u(32 * args.len() as u64 + 32)), &w(U256::ZERO)]) {
            d.extend_from_slice(x);
        }
        s.call_from(pool.address, e, &d).map(|r| r.is_some_and(|r| r.len() >= 32 && r[..4] == sl))
    };
    let head = [w(addr_key(p.sender)), w(addr_key(p.sender)), w(u(z4o as u64)), w(x), w(if z4o { U256::ZERO } else { U128MAX }), w(s0w)];
    let before = |e: Address| ext(e, BEFORE_SWAP, &[&head[..], &[w(bid), w(ask), w(r)]].concat());
    for h in &p.before {
        let ok = match h {
            Hook::Velocity(e) => velocity_ok(s, *e, pool.address, r),
            Hook::Mm(e) => if native(*e) { mm_before() } else { before(*e).unwrap_or_else(mm_before) },
            Hook::StopLoss(_) => true, // afterSwap-only extension
            Hook::Unmodelled(e) => before(*e).unwrap_or(false),
        };
        if !ok {
            return None;
        }
    }
    let base_fee = if z4o { mul_div(r, Q64, bid, true)? - Q64 } else { mul_div(ask, Q64, r, true)? - Q64 };
    let c = Cfg { scale: p.scale, lowest: p.lowest, highest: p.highest };
    let sw = swap_core(s, pool.address, &c, z4o, x, r, base_fee, s0w, best, want_local)?;
    // deltasScaledToExternal: ceil for the input leg, floor of the magnitude for the output leg
    let ext_in = ceil_div(sw.inp, p.scale[i])?;
    let ext_out = sw.out / p.scale[j];
    if ext_in.is_zero() || ext_out.is_zero() {
        return None;
    }
    // (packedSlot0Final: the initial word with the cursor the swap ends at; the deltas as the pool owes them)
    let m = |bits: usize| U256::MAX >> (256 - bits);
    let fin = (s0w & !(m(144) << 8usize)) | (int_key(sw.idx) & m(16)) << 8usize | (sw.pos & m(104)) << 24usize | (int_key(sw.dist) & m(24)) << 128usize;
    let neg = |v: U256| w(U256::ZERO.wrapping_sub(v));
    let (d0, d1) = if z4o { (w(ext_in), neg(ext_out)) } else { (neg(ext_out), w(ext_in)) };
    let after = |e: Address| ext(e, AFTER_SWAP, &[&head[..], &[w(fin), w(bid), w(ask), w(r), d0, d1, w(sw.platform)]].concat());
    for h in &p.after {
        let ok = match h {
            Hook::StopLoss(e) => stop_loss_ok(s, *e, pool.address, p, z4o, &sw, bid, ask),
            Hook::Mm(e) => if native(*e) { mm_after() } else { after(*e).unwrap_or_else(mm_after) },
            Hook::Velocity(_) => true, // beforeSwap-only extension
            Hook::Unmodelled(e) => after(*e).unwrap_or(false),
        };
        if !ok {
            return None;
        }
    }
    Some(Run { sw, ext_in, ext_out })
}

/// False when a hook of the pool is not ported: quote and slope are then None whatever the state, and only `halted` is
/// meaningful (false means unknown, not fills). (Any provider source is read: the market maker's ported, others called.)
pub fn modelled(p: &Params, s: &dyn State) -> bool {
    s.call_from(Address::ZERO, Address::ZERO, &[]).is_some() || p.before.iter().chain(&p.after).all(|h| match h { Hook::Unmodelled(_) => false, Hook::Mm(_) => p.mm.is_some(), _ => true })
}

fn up(x: f64) -> f64 { x.next_up() }
fn dn(x: f64) -> f64 { if x > 0.0 { x.next_down() } else { x.max(0.0) } }

/// The least f64 at or above n, and the greatest at or below it.
fn fup(n: U256) -> f64 {
    fpair(n).1
}
fn fdn(n: U256) -> f64 {
    fpair(n).0
}
/// (`fdn(n)`, `fup(n)`) in one pass; values under 2^128 (nearly all of them) go through a u128.
fn fpair(n: U256) -> (f64, f64) {
    let (l, b) = (n.as_limbs(), n.bit_len());
    if b <= 53 {
        return (l[0] as f64, l[0] as f64);
    }
    let sh = b - 53;
    let (top, exact) = if b <= 128 {
        let v = (l[1] as u128) << 64 | l[0] as u128;
        ((v >> sh) as u64, v << (128 - sh) == 0)
    } else {
        let top = (n >> sh).to::<u64>();
        (top, n == U256::from(top) << sh)
    };
    let scale = f64::from_bits((1023 + sh as u64) << 52);
    (top as f64 * scale, (top + !exact as u64) as f64 * scale)
}

/// `fdn(MAXP)` and `fup(MAXP)` (MAXP = 2^104 - 1: 2^104 - 2^51 and 2^104).
const F_MAXP_DN: f64 = ((1u64 << 53) - 1) as f64 * (1u64 << 51) as f64;
const F_MAXP_UP: f64 = (1u64 << 53) as f64 * (1u64 << 51) as f64;

/// One bin's bound out <= min(V, r t / (1 + b t)) on the scaled input t it charges, outward:
/// p = [lo (P - c) + hi c] / P at entry position c; zero-for-one d = (hi - lo) c / (P V), r = p/Q, b = d/(2Q); reverse
/// d = (hi - lo)(P - c) / (P V), r = Q/p, b = Q d / [p (2p + d V)]. (r up, b down.)
fn bin_bound(z4o: bool, lo: U256, hi: U256, c: U256, v: U256) -> Option<(f64, f64)> {
    let (pf, q) = (F_MAXP_DN, 18446744073709551616.0f64);
    let ((lo_d, lo_u), (hi_d, hi_u), (c_d, c_u), (m_d, m_u), (v_d, v_u)) = (fpair(lo), fpair(hi), fpair(c), fpair(MAXP - c), fpair(v));
    let (p_up, p_dn) = (up(up(up(lo_u * m_u) + up(hi_u * c_u)) / pf), dn(dn(dn(lo_d * m_d) + dn(hi_d * c_d)) / up(F_MAXP_UP)));
    let (span_d, span_u) = fpair(hi - lo);
    let (w_d, w_u) = if z4o { (c_d, c_u) } else { (m_d, m_u) };
    let (d_dn, d_up) = (dn(dn(span_d * w_d) / up(F_MAXP_UP * v_u)), up(up(span_u * w_u) / dn(pf * v_d)));
    let (r, b) = if z4o { (up(p_up / q), dn(d_dn / (2.0 * q))) } else { (up(q / p_dn), dn(dn(q * d_dn) / up(p_up * up(2.0 * p_up + up(d_up * v_u))))) };
    (r.is_finite() && b.is_finite() && p_dn > 0.0 && r > 0.0).then_some((r, b.max(0.0)))
}

/// The bins a swap of tokens[i] takes from, in its order (`curve`'s walk): each one's bound (r, b) on the scaled input it
/// charges (`bin_bound`) and its output reserve V. None as `curve`.
#[cfg(test)]
fn bins(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Vec<(f64, f64, U256)>> {
    bins_in(p, s, pool, i, j, None)
}

fn bins_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, known: Option<&Pre>) -> Option<Vec<(f64, f64, U256)>> {
    if i > 1 || j > 1 || i == j || !modelled(p, s) || p.scale[i].is_zero() || p.scale[j].is_zero() {
        return None;
    }
    let z4o = i == 0;
    let Pre { s0w, q: [bid, ask, r], .. } = match known {
        Some(k) => *k,
        None => pre(p, s, pool)?,
    };
    let s0 = slot0(s0w);
    let base_fee = if z4o { mul_div(r, Q64, bid, true)? - Q64 } else { mul_div(ask, Q64, r, true)? - Q64 };
    let c = Cfg { scale: p.scale, lowest: p.lowest, highest: p.highest };
    let bin = load_bin(s, pool.address, s0.idx);
    let len = |b: &Bin| b.len.as_limbs()[0] as i64;
    let mut cur = Cur { idx: s0.idx, pos: s0.pos, dist: s0.dist, bin, lo_ref: dist_price(s0.dist, r)?, hi_ref: dist_price(s0.dist.wrapping_add(len(&bin)), r)? };
    let notional = s0.notional_fee * Q64 / u(100_000_000);
    let (mut out, mut end) = (vec![], false);
    for _ in 0..=(c.highest - c.lowest + 1) {
        let v = if z4o { cur.bin.t1 } else { cur.bin.t0 };
        if !(v.is_zero() || if z4o { cur.pos.is_zero() } else { cur.pos >= MAXP }) {
            let add = if z4o { cur.bin.fee_sell } else { cur.bin.fee_buy };
            let tf = base_fee.wrapping_add(add.wrapping_mul(Q64) / u(E6)).wrapping_add(notional);
            let (lo, hi) = (eff_price(cur.lo_ref, tf, z4o)?, eff_price(cur.hi_ref, tf, z4o)?);
            if lo.is_zero() || lo > hi || hi > U128MAX || v > MAXP || cur.pos > MAXP {
                return None;
            }
            let (rj, bj) = bin_bound(z4o, lo, hi, cur.pos, v)?;
            out.push((rj, bj, v));
        }
        if !cur.advance(s, pool.address, &c, z4o, r)? {
            end = true;
            break;
        }
    }
    // the walk must reach the pool's outermost bin, as the swap does
    end.then_some(out)
}


/// Bins folded into one bound on their whole input: R = max r_j, D = sum r_j / b_j, as (raw rate, raw b, sum V).
fn fold(p: &Params, i: usize, j: usize, bins: &[(f64, f64, U256)]) -> (f64, f64, U256) {
    let (mut rmax, mut dsum, mut vsum, mut flat) = (0f64, 0f64, U256::ZERO, false);
    for &(rj, bj, v) in bins {
        rmax = rmax.max(rj);
        if bj > 0.0 { dsum = up(dsum + up(rj / bj)) } else { flat = true }
        vsum += v;
    }
    if rmax == 0.0 {
        return (0.0, 0.0, vsum);
    }
    let b = if flat || !dsum.is_finite() || dsum == 0.0 { 0.0 } else { dn(dn(rmax * fdn(p.scale[i])) / dsum) };
    (up(up(rmax * fup(p.scale[i])) / fdn(p.scale[j])), b, vsum)
}

/// Proven upper bound over every input of tokens[i] (the complete reachable profile): every bin
/// in the swap direction from the current position, walked as the swap does (`Cur::advance`, its effective prices and
/// fees), each checked (0 < lo <= hi < 2^128, 0 < V <= P, entry position inside the bin); R = max r_j, D = sum r_j / b_j,
/// out <= min(sum V, R x / (1 + (R/D) x)) in scaled units, raw r = R s_in / s_out, b = R s_in / D (no curvature where a bin
/// has none), cap floor(sum V / s_out). None where a hook is not modelled, the pool is paused or a check fails.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    curve_in(p, s, pool, i, j, None)
}

fn curve_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, known: Option<&Pre>) -> Option<(f64, f64, f64, f64)> {
    Some(curve_of(p, i, j, &bins_in(p, s, pool, i, j, known)?))
}

fn curve_of(p: &Params, i: usize, j: usize, bins: &[(f64, f64, U256)]) -> (f64, f64, f64, f64) {
    let (r, b, v) = fold(p, i, j, bins);
    if r == 0.0 { (0.0, 0.0, 0.0, 0.0) } else { (0.0, r, b, fup(v / p.scale[j])) }
}

/// `curve`'s walk as output pieces (the engine's M2-PROOF.md E12; each (r, q, k): at most r z / (1 + r q z) of the share z
/// of the input it charges, and at most k): the first `n` bins one piece each, the rest in groups of 2, 4, 8, ... bins,
/// each folded as `curve` folds them all (as one fold the outer bins' depth stood at the best rate left). A piece's cap is
/// its reserve over the output scale, not floored (the pool floors the sum once). None as `curve`, and where nothing pays.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    pieces_in(p, s, pool, i, j, n, None)
}

fn pieces_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize, known: Option<&Pre>) -> Option<Vec<[f64; 3]>> {
    pieces_of(p, i, j, n, &bins_in(p, s, pool, i, j, known)?)
}

fn pieces_of(p: &Params, i: usize, j: usize, n: usize, v: &[(f64, f64, U256)]) -> Option<Vec<[f64; 3]>> {
    let one = |g: &[(f64, f64, U256)]| {
        let (r, b, k) = fold(p, i, j, g);
        (r > 0.0).then(|| [r, dn(b / up(r)), up(fup(k) / fdn(p.scale[j]))])
    };
    let (mut out, mut at, mut size) = (vec![], 0, 1);
    while at < v.len() {
        let end = (at + size).min(v.len());
        out.push(one(&v[at..end])?);
        (at, size) = (end, if out.len() < n { 1 } else { 2 * size });
    }
    (!out.is_empty()).then_some(out)
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    quote_in(p, s, pool, i, j, x, None)
}

fn quote_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, known: Option<&Pre>) -> Option<U256> {
    let r = run_b(p, s, pool, i, j, x, false, false, known)?;
    (r.ext_in == x).then_some(r.ext_out)
}

/// Exact output and local marginal rate at the final cursor from a single swap walk (eliminates finite-difference
/// quotes in the solver without walking remaining bins). At a bin boundary returns NaN slope so the solver falls back.
pub fn local(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    let r = run_b(p, s, pool, i, j, x, false, true, None)?;
    if r.ext_in != x {
        return None;
    }
    let f = |v: U256| v.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64);
    let rate = match r.sw.local_price {
        Some(m) => {
            let (sin, sout) = (f(p.scale[i]), f(p.scale[j]));
            let price = f(m) / f(Q64);
            if i == 0 { price * sin / sout } else { sin / sout / price }
        }
        None => f64::NAN,
    };
    Some((r.ext_out, rate, f64::NAN))
}

/// The largest marginal rate d(out)/d(in) at any input after x (the supremum over every later position, every bin's own
/// fee included), in token units: it bounds every later increment of the output.
/// At x = 0 it is read from the state alone (no swap): the supremum over every input (M2-PROOF.md E10).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    slope_in(p, s, pool, i, j, x, None)
}

fn slope_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, known: Option<&Pre>) -> Option<f64> {
    let sw = if x.is_zero() {
        if i > 1 || j > 1 || i == j {
            return None;
        }
        let Pre { s0w, q: [bid, ask, r], .. } = match known {
            Some(k) => *k,
            None => pre(p, s, pool)?,
        };
        let z4o = i == 0;
        let base_fee = if z4o { mul_div(r, Q64, bid, true)? - Q64 } else { mul_div(ask, Q64, r, true)? - Q64 };
        swap_core(s, pool.address, &Cfg { scale: p.scale, lowest: p.lowest, highest: p.highest }, z4o, U256::ZERO, r, base_fee, s0w, true, false)?
    } else {
        let r = run_b(p, s, pool, i, j, x, true, false, known)?;
        if r.ext_in != x {
            return None;
        }
        r.sw
    };
    let f = |v: U256| v.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64);
    // nothing to buy that way: at 0 no slope at all (like the quote), after x the liquidity ends there
    let Some(m) = sw.best else { return (!x.is_zero()).then_some(0.0) };
    let (sin, sout) = (f(p.scale[i]), f(p.scale[j]));
    let price = f(m) / f(Q64); // token1 per token0, scaled units
    Some(if i == 0 { price * sin / sout } else { sin / sout / price })
}

/// One pool at one state with what every call there reads first (the cursor word, the provider's quote, the registry's config words)
/// read once: for a solver that quotes, bounds and prices the same pool at one state many times. Each method gives what the free
/// function of its name gives, reading only what is left to read.
pub struct At<'a> {
    p: &'a Params,
    s: &'a dyn State,
    pool: &'a Pool,
    pre: Pre,
}

impl<'a> At<'a> {
    /// None where every call at this state fails first: the pool is paused, or its provider's quote is not one it takes.
    pub fn new(p: &'a Params, s: &'a dyn State, pool: &'a Pool) -> Option<At<'a>> {
        Some(At { p, s, pool, pre: pre(p, s, pool)? })
    }

    pub fn quote(&self, i: usize, j: usize, x: U256) -> Option<U256> {
        quote_in(self.p, self.s, self.pool, i, j, x, Some(&self.pre))
    }

    pub fn slope(&self, i: usize, j: usize, x: U256) -> Option<f64> {
        slope_in(self.p, self.s, self.pool, i, j, x, Some(&self.pre))
    }

    pub fn curve(&self, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
        curve_in(self.p, self.s, self.pool, i, j, Some(&self.pre))
    }

    pub fn pieces(&self, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
        pieces_in(self.p, self.s, self.pool, i, j, n, Some(&self.pre))
    }

    /// `(curve, pieces)` of one direction from one walk of the bins (both are bounds of that walk: asked together, it is made once).
    pub fn bounds(&self, i: usize, j: usize, n: usize) -> (Option<(f64, f64, f64, f64)>, Option<Vec<[f64; 3]>>) {
        match bins_in(self.p, self.s, self.pool, i, j, Some(&self.pre)) {
            Some(v) => (Some(curve_of(self.p, i, j, &v)), pieces_of(self.p, i, j, n, &v)),
            None => (None, None),
        }
    }
}

/// Why every swap reverts: `why` and the acceptable outer revert signatures of the real swap (the first failing stage in the pool's order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Halt {
    pub why: &'static str,
    pub sigs: &'static [&'static str],
}

const PRICE_ERRS: &[&str] = &["PriceProviderFailed(bytes)", "BidGreaterThanAsk()", "BidIsZero()", "ReferencePriceOutOfRange()", "BidAskRefAsymmetryOutOfBounds()"];

/// True when no bin holds any token (a swap pays out nothing in either direction: FinalAmountIsZero).
/// Reads pool slot 1 (bin totals) and, when that is zero, the bins lowest..=highest (slot 4 mapping); no clock.
fn empty(p: &Params, s: &dyn State, pool: Address) -> bool {
    sl(s, pool, 1).is_zero() && (p.lowest..=p.highest).all(|b| {
        let bin = load_bin(s, pool, b);
        bin.t0.is_zero() && bin.t1.is_zero()
    })
}

/// Model diagnostic in the swap's order. Some failures can reflect unsupported or stale model parameters, so this
/// result MUST NOT be used as a proof that every real swap reverts. `halted` exposes only the audited hard pause.
/// Stages: (1) pool slot 0 pause byte, no clock, clears when the factory unpauses; (2) price provider + pool validation (providers' and
/// oracles' storage, clock via block.timestamp: stale feeds, clears on the next oracle push; only for ported providers, never for `Opaque`
/// ones that need State::call, and never when params are stale); (3) before-swap hooks (velocity guard: its pool state, reference price and
/// the L1 block number; market-maker registry: its config and feed, clock); (4) empty pool, which reverts whatever the stages above
/// are (a stage that is not ported only hides which error comes first); clears when liquidity is added (pool slots 1 and 4).
pub fn halt_reason(p: &Params, s: &dyn State, pool: &Pool) -> Option<Halt> {
    let s0w = s.slot(pool.address, key(U256::ZERO));
    if slot0(s0w).pause != 0 {
        return Some(Halt { why: "pool paused", sigs: &[PAUSED] });
    }
    let src_known = match &p.prov {
        Prov::Opaque(_) | Prov::Twap(_) => false,
        _ if p.mutable && lo160(sl(s, pool.address, 3)) != p.provider => false,
        Prov::Anchored(a) => {
            let src = lo160(sl(s, a.addr, 0));
            src.is_zero() || p.mm.as_ref().is_some_and(|m| m.addr == src)
        }
        Prov::Plain(_) => true,
    };
    let q = prices_in(p, s, pool, Some(s0w));
    if src_known && q.is_none() {
        return Some(Halt { why: "price provider fails or quote invalid", sigs: PRICE_ERRS });
    }
    if let Some(([_, _, r], seen)) = q {
        let mine = seen.is_some_and(|k| k.pool == pool.address && k.provider == p.provider);
        for h in &p.before {
            match h {
                Hook::Velocity(e) if !velocity_ok(s, *e, pool.address, r) => return Some(Halt { why: "velocity guard", sigs: &["PriceVelocityExceeded(uint256,uint256)", "Panic(uint256)"] }),
                Hook::Mm(_) if p.mm.is_some() && !mine && !p.mm.as_ref().is_some_and(|m| mm_cfg_at(s, m, pool.address, p.provider).is_some_and(|(b, _)| mm_feeds(s, m, b).is_some())) => return Some(Halt { why: "market-maker hook", sigs: &[] }),
                _ => {}
            }
        }
    }
    empty(p, s, pool.address).then_some(Halt { why: "empty pool", sigs: &["FinalAmountIsZero()"] })
}

/// Conservative input-independent rejection proof: the pool's hard pause bit. Model failures, unsupported MM
/// configurations, stale cached parameters and emptiness are not promoted to rejection certificates.
pub fn halted(_p: &Params, s: &dyn State, pool: &Pool) -> bool {
    slot0(s.slot(pool.address, key(U256::ZERO))).pause != 0
}

#[doc(hidden)]
pub fn debug_mm_quote(s: &dyn State, p: &Params) -> Option<[U256; 3]> {
    mm_quote(s, p.mm.as_ref()?, p.provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mock(HashMap<(Address, B256), U256>, [U256; 3]);

    impl State for Mock {
        fn value_only(&self) -> bool { true }
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.get(&(a, k)).copied().unwrap_or_default()
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>> {
            (to == PROV && data == sel("getQuote()")).then(|| self.1.iter().flat_map(|v| v.to_be_bytes::<32>()).collect())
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

    const POOL: Address = Address::repeat_byte(0xc0);
    const PROV: Address = Address::repeat_byte(0xc1);
    const LEN: i64 = 1000; // every bin is 0.1% long; bin n spans distances -500 + 1000 n .. 500 + 1000 n (E6)
    const NOTIONAL: u64 = 20_000; // 0.02% (E8)

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    #[test]
    fn unsupported_mm_configuration_is_not_a_halt_proof() {
        let (mut s, mut p, pl) = pool([1, 1], 0, 0, &[bin(0, 1000, 1000)]);
        let manager = Address::repeat_byte(0xd1);
        let maker = Address::repeat_byte(0xd2);
        let mm = Mm { addr: manager, maker, max_delta: u(10), future_tol: u(10), chain: u(4663), wrap: None };
        p.mm = Some(mm.clone());
        p.prov = Prov::Anchored(Anchored { addr: PROV, oracle: Oracle { addr: maker, kind: OKind::Compressed, chain: u(4663), under: Address::ZERO },
            base: u(1), quote: U256::ZERO, min_margin: U256::ZERO, shaped: None, nat: vec![], tsrc: None });
        let base = mk(addr_key(POOL), u(3));
        s.0.insert((PROV, key(U256::ZERO)), addr_key(manager));
        s.0.insert((manager, key(mk(addr_key(PROV), u(4)))), addr_key(POOL));
        s.0.insert((manager, key(base)), addr_key(maker) | (u(1) << 200usize) | (u(1) << 208usize));
        s.0.insert((manager, key(base + u(3))), addr_key(PROV));
        s.0.insert((manager, key(base + u(16))), u(1)); // unsupported dynamic feature, not proof of real revert
        assert!(mm_cfg(&s, &mm, PROV).is_none());
        assert!(!halted(&p, &s, &pl));
        *s.0.get_mut(&(POOL, key(U256::ZERO))).unwrap() |= u(1);
        assert!(halted(&p, &s, &pl));
        let (empty, p, pl) = pool([1, 1], 0, 0, &[]);
        assert!(!halted(&p, &empty, &pl));
    }

    fn f(x: U256) -> f64 {
        x.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64)
    }

    /// Reserves of a bin on the output side. The quote's target search resolves a bin to about 5e-20 of its reserves, in scaled
    /// units: 1e19 keeps that under one unit of an 18-decimal output (the +8 of the bound check); a 6-decimal output (scale 1e12) divides
    /// the noise by 1e12 and needs the deeper bins for the forward difference.
    fn big(sc: [u64; 2], z4o: bool) -> u128 {
        if sc[z4o as usize] == 1 { 10u128.pow(19) } else { 10u128.pow(24) }
    }

    /// Bins -6..=6 of 0.1% around the reference 1.0 (bid/ask 0.05% around it); `bins` = (index, token0, token1, feeBuy, feeSell)
    /// with E6 fees; the cursor is in bin `active` at `pos` / 10.
    fn pool(sc: [u64; 2], active: i64, pos: u64, bins: &[(i64, u128, u128, u64, u64)]) -> (Mock, Params, Pool) {
        let mut m = HashMap::new();
        let (mut tot0, mut tot1) = (U256::ZERO, U256::ZERO);
        for n in -6..=6 {
            let (t0, t1, fb, fs) = bins.iter().find(|b| b.0 == n).map_or((0, 0, 500, 500), |b| (b.1, b.2, b.3, b.4));
            let w = U256::from(t0) | U256::from(t1) << 104usize | U256::from(LEN as u64) << 208usize | U256::from(fb) << 224usize | U256::from(fs) << 240usize;
            m.insert((POOL, key(mk(int_key(n), u(4)))), w);
            (tot0, tot1) = (tot0 + U256::from(t0), tot1 + U256::from(t1));
        }
        let dist = (-500 + LEN * active) as u32 & 0xff_ffff;
        let s0 = U256::from(active as u16) << 8usize | (MAXP * U256::from(pos) / U256::from(10u8)) << 24usize | U256::from(dist) << 128usize | U256::from(NOTIONAL) << 176usize | U256::from(65535u32) << 200usize;
        m.insert((POOL, key(U256::ZERO)), s0);
        m.insert((POOL, key(u(1))), tot0 | tot1 << 128usize);
        let r = Q64;
        let (bid, ask) = (r * u(1_000_000 - 500) / u(1_000_000), r * u(1_000_000 + 500) / u(1_000_000));
        let p = Params { sender: Address::ZERO, scale: sc.map(u), lowest: -6, highest: 6, min_liq: U256::ZERO, provider: PROV, mutable: false, prov: Prov::Opaque(PROV), mm: None, mm_native: false, before: vec![], after: vec![], closed: None };
        (Mock(m, [bid, ask, r]), p, Pool { address: POOL, hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::repeat_byte(1), Address::repeat_byte(2)] })
    }

    /// Bin `n` with fees that rise outward (rates only fall): feeBuy above the reference, feeSell below it.
    fn bin(n: i64, t0: u128, t1: u128) -> (i64, u128, u128, u64, u64) {
        (n, t0, t1, 500 + 200 * n.max(0) as u64, 500 + 200 * (-n).max(0) as u64)
    }

    /// Marginal rate in token units at `pos` (0..1) of bin `n`, from the parts: the base fee of bid/reference/ask, the bin's fee
    /// and the notional fee.
    fn rate(sc: [u64; 2], z4o: bool, n: i64, pos: f64) -> f64 {
        let b = bin(n, 0, 0);
        let fee = if z4o { 1.0 / 0.9995 - 1.0 + b.4 as f64 / 1e6 } else { 0.0005 + b.3 as f64 / 1e6 } + NOTIONAL as f64 / 1e8;
        let (lo, hi) = (1.0 + (-500 + LEN * n) as f64 / 1e6, 1.0 + (500 + LEN * n) as f64 / 1e6);
        let price = lo + (hi - lo) * pos;
        if z4o { price / (1.0 + fee) * sc[0] as f64 / sc[1] as f64 } else { 1.0 / (price * (1.0 + fee)) * sc[1] as f64 / sc[0] as f64 }
    }

    /// Where a swap enters bin `n`: the top for token0 in, the bottom for token1 in. Its far end is the other one.
    fn entry(sc: [u64; 2], z4o: bool, n: i64) -> f64 {
        rate(sc, z4o, n, z4o as u8 as f64)
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!(((a - b) / b).abs() <= tol, "{a} vs {b}");
    }

    fn q(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> Option<U256> {
        quote(p, s, pl, i, 1 - i, x)
    }

    fn sl(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> Option<f64> {
        slope(p, s, pl, i, 1 - i, x)
    }

    /// Smallest of 1, 10, 100, ... the pool quotes.
    fn x1(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        (0..30).map(ten).find(|&x| q(p, s, pl, i, x).is_some()).expect("some input fills")
    }

    /// slope(x) must be Some and bound every later increment of the exact quote; returns it.
    fn bound(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> f64 {
        let sl = sl(p, s, pl, i, x).unwrap_or_else(|| panic!("slope of {x}: quote {:?}", q(p, s, pl, i, x)));
        let q1 = q(p, s, pl, i, x).expect("quote");
        for e in 0..=30 {
            for m in [1u64, 2, 5] {
                let d = ten(e) * U256::from(m);
                if let Some(q2) = q(p, s, pl, i, x + d) {
                    let dq = f(q2.checked_sub(q1).expect("monotone"));
                    assert!(dq <= sl * f(d) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {dq} above slope {sl}");
                }
            }
        }
        sl
    }

    /// Forward difference over d inputs worth 1e8 units of output (`r` = the expected rate): rounding 1e-8, and the price moves
    /// by under 1e-6 over the step (a bin holds 1e24+).
    fn fd(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256, r: f64) -> f64 {
        let d = U256::from((1e8 / r) as u128 + 1);
        f(q(p, s, pl, i, x + d).unwrap() - q(p, s, pl, i, x).unwrap()) / f(d)
    }

    const CASES: [[u64; 2]; 3] = [[1, 1], [1_000_000_000_000, 1], [1, 1_000_000_000_000]];

    /// (A) the current bin has nothing to pay out: the first unit trades at the first liquid bin's price, all fees in.
    #[test]
    fn empty_current_bin() {
        for sc in CASES {
            for z4o in [true, false] {
                let i = !z4o as usize;
                let big = big(sc, z4o);
                let (bins, first) = if z4o { ([bin(0, big, 0), bin(-3, 0, 3 * big)], -3) } else { ([bin(0, 0, big), bin(3, 3 * big, 0)], 3) };
                let (m, p, pl) = pool(sc, 0, 5, &bins);
                let x = x1(&p, &m, &pl, i);
                let s = bound(&p, &m, &pl, i, x);
                close(s, entry(sc, z4o, first), 1e-9);
                close(s, fd(&p, &m, &pl, i, x, s), 1e-6);
                let cur = rate(sc, z4o, 0, 0.5); // the cursor sits in the middle of the active bin
                assert!(s < cur * 0.9995, "{s} not below the current rate {cur}");
            }
        }
    }

    /// A later bin cheaper than the current one (its fee 0.5% lower): the slope is its entry rate, the supremum, above the
    /// current marginal, and it bounds every later increment.
    #[test]
    fn sup_over_cheaper_bins() {
        for sc in CASES {
            for z4o in [true, false] {
                let i = !z4o as usize;
                let big = big(sc, z4o);
                let bins = if z4o { [(0, 0, big, 5000, 5000), (-1, 0, 3 * big, 0, 0)] } else { [(0, big, 0, 5000, 5000), (1, 3 * big, 0, 0, 0)] };
                let (m, p, pl) = pool(sc, 0, 5, &bins);
                let x = x1(&p, &m, &pl, i);
                let s = bound(&p, &m, &pl, i, x);
                let now = fd(&p, &m, &pl, i, x, s);
                assert!(s > now * 1.003, "{sc:?} {z4o}: slope {s} is not the cheaper bin's rate above the current {now}");
                // at no input, from the state alone: the same supremum, and every output from 0 is under it
                let s0 = sl(&p, &m, &pl, i, U256::ZERO).expect("slope at 0");
                close(s0, s, 1e-9);
                for e in 0..=30 {
                    for k in [1u64, 2, 5] {
                        let d = ten(e) * U256::from(k);
                        if let Some(y) = q(&p, &m, &pl, i, d) {
                            assert!(f(y) <= s0 * f(d) * (1.0 + 1e-9) + 8.0, "{sc:?} {z4o}: output {y} at {d} above the spot {s0}");
                        }
                    }
                }
            }
        }
    }

    /// Smallest x that exhausts the active bin's output (or no longer fills).
    fn drain(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        let z4o = i == 0;
        let (mut lo, mut hi) = (U256::ZERO, ten(34));
        while hi - lo > U256::from(1u8) {
            let m = (lo + hi) >> 1usize;
            if run(p, s, pl, i, 1 - i, m).is_none_or(|r| r.sw.idx != 0 || r.sw.bins.get(&0).is_some_and(|b| if z4o { b.t1.is_zero() } else { b.t0.is_zero() })) { hi = m } else { lo = m }
        }
        hi
    }

    /// (B) a swap that ends exactly at the end of the active bin, with a liquid neighbour, an empty gap, or nothing beyond.
    #[test]
    fn bin_end() {
        for sc in CASES {
            for z4o in [true, false] {
                let i = !z4o as usize;
                for (name, beyond) in [("adjacent", Some(1)), ("gap", Some(2)), ("none", None)] {
                    let big = big(sc, z4o);
                    let mut bins = vec![bin(0, big, big)];
                    bins.extend(beyond.map(|n| if z4o { bin(-n, 0, 3 * big) } else { bin(n, 3 * big, 0) }));
                    let (m, p, pl) = pool(sc, 0, 5, &bins);
                    let xb = drain(&p, &m, &pl, i);
                    if let Some(n) = beyond {
                        let want = entry(sc, z4o, if z4o { -n } else { n });
                        // (one unit more can be too little to buy anything in the neighbour: no fill)
                        let far = U256::from((big / 1_000_000_000_000 / sc[!z4o as usize] as u128).max(1));
                        for x in [xb, xb + U256::from(10u8), xb + far] {
                            close(bound(&p, &m, &pl, i, x), want, 1e-9);
                        }
                        close(sl(&p, &m, &pl, i, xb).unwrap(), fd(&p, &m, &pl, i, xb, want), 1e-6);
                    } else {
                        // the largest x that still fills: its bin is exhausted, nothing is left
                        let xm = (0..3).map(|k| xb - U256::from(k as u8)).find(|&x| q(&p, &m, &pl, i, x).is_some()).unwrap();
                        assert_eq!(sl(&p, &m, &pl, i, xm), Some(0.0), "{sc:?} {z4o} {name}: liquidity ends at {xm}");
                        assert_eq!((q(&p, &m, &pl, i, xm + ten(30)), sl(&p, &m, &pl, i, xm + ten(30))), (None, None));
                    }
                    // two units before the end of the bin: the price at its end, fees in. The quote's own target search stops
                    // converging within 6e-8 of the bin's end and pays the mean price there (2.5e-4 above the marginal): no bound check
                    let end = rate(sc, z4o, 0, 1.0 - z4o as u8 as f64);
                    close(sl(&p, &m, &pl, i, xb - U256::from(2u8)).unwrap(), end, 1e-9);
                }
            }
        }
    }

    /// Inside the bins of a multi-bin curve the slope is the right-derivative, and bounds everything after.
    #[test]
    fn sweep() {
        for sc in CASES {
            for z4o in [true, false] {
                let i = !z4o as usize;
                let big = big(sc, z4o);
                let bins: Vec<_> = (1..=4).map(|n| if z4o { bin(-n, 0, 3 * big) } else { bin(n, 3 * big, 0) }).chain([bin(0, big, big)]).collect();
                let (m, p, pl) = pool(sc, 0, 5, &bins);
                let xb = drain(&p, &m, &pl, i);
                for k in 1..40u64 {
                    let x = xb * U256::from(k) / U256::from(10u8);
                    if q(&p, &m, &pl, i, x).is_none() {
                        continue;
                    }
                    let s = bound(&p, &m, &pl, i, x);
                    let d = U256::from((1e8 / s) as u128 + 1);
                    let (a, b) = (run(&p, &m, &pl, i, 1 - i, x).unwrap(), run(&p, &m, &pl, i, 1 - i, x + d));
                    if b.is_some_and(|b| b.sw.idx == a.sw.idx) && q(&p, &m, &pl, i, x + d).is_some() {
                        close(s, fd(&p, &m, &pl, i, x, s), 1e-6);
                    }
                }
            }
        }
    }

    /// `pieces` against the exact quote: thin and deep bins in every order, dearer and cheaper fees in any order, the cursor
    /// early, mid and late in its bin, both directions, every scale, 1, 2 and 6 bins held. Each quote (rounded up) lies
    /// under the pieces' line of every slope tried at its input (rounded down): the sum, over the pieces steeper than the
    /// slope, of the most each gains on it.
    #[test]
    fn pieces_bound_every_output() {
        // the most a piece gains over a line of slope d: sup over z of min(r z / (1 + r q z), k) - d z
        let top = |&[r, q, k]: &[f64; 3], d: f64| {
            if r <= d {
                0.0
            } else if q == 0.0 {
                k * (1.0 - d / r)
            } else if d == 0.0 {
                k.min(1.0 / q)
            } else {
                let z = ((r / d).sqrt() - 1.0) / (r * q);
                let h = r * z / (1.0 + r * q * z);
                if h <= k { h - d * z } else { k - d * k / (r * (1.0 - q * k)) }
            }
        };
        let (mut n, mut tight, mut seed) = (0u64, 0f64, 99u64);
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for sc in CASES {
            for z4o in [true, false] {
                let (i, big) = (!z4o as usize, big(sc, z4o));
                for case in 0..12 {
                    let depth = |r: u64| [big / 1000, big, 30 * big][(r % 3) as usize];
                    // (the fees in any order: a later bin may be cheaper than an earlier one)
                    let side: Vec<_> = (1..=1 + case % 5).map(|k| {
                        let (d, f) = (depth(rnd()), [100, 500 + 200 * k, 3000][(rnd() % 3) as usize]);
                        if z4o { (-(k as i64), 0, d, f, f) } else { (k as i64, d, 0, f, f) }
                    }).collect();
                    let d0 = depth(rnd());
                    let (m, p, pl) = pool(sc, 0, [1, 5, 9][case as usize % 3], &side.into_iter().chain([bin(0, d0, d0)]).collect::<Vec<_>>());
                    let outs: Vec<(f64, f64)> = (0..400).map(|t| x1(&p, &m, &pl, i) * U256::from((1.2f64.powi(t) * 1000.0) as u128) / u(1000)).filter_map(|x| q(&p, &m, &pl, i, x).map(|y| (fdn(x), fup(y)))).collect();
                    assert!(outs.len() > 20);
                    for held in [1, 2, 6] {
                        let v = pieces(&p, &m, &pl, i, 1 - i, held).expect("pieces");
                        // the bins held one each, the rest in groups of 2, 4, 8, ...
                        let nb = bins(&p, &m, &pl, i, 1 - i).unwrap().len();
                        assert_eq!(v.len(), nb.min(held) + (0..).find(|&g| (1usize << (g + 1)) - 2 >= nb.saturating_sub(held)).unwrap());
                        // slopes r 2^(-k/4) under each piece's rate: every line within 4% of the pieces' own curve
                        for d in v.iter().flat_map(|x| (0..=80).map(|k| x[0] * 2f64.powf(-k as f64 / 4.0))).chain([0.0]) {
                            let a: f64 = v.iter().map(|x| top(x, d)).sum();
                            for &(x, y) in &outs {
                                let l = (a + d * x) * (1.0 + 1e-12);
                                assert!(y <= l, "{sc:?} {z4o} case {case} held {held} slope {d}: {y} above {a} + {d} x at {x}");
                                n += 1;
                                if y >= 1e6 {
                                    tight = tight.max(y / l);
                                }
                            }
                        }
                    }
                }
            }
        }
        println!("{n} outputs under their pieces' lines, closest ratio {tight}");
        assert!(n > 100_000 && tight > 0.99);
    }

    struct Rnd(u64);
    impl Rnd {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        /// a number of 0..=bits random bits (any magnitude is as likely as any other)
        fn mag(&mut self, bits: u64) -> U256 {
            let b = self.below(bits + 1) as usize;
            let x = U256::from_limbs([self.next(), self.next(), self.next(), self.next()]);
            if b == 0 { U256::ZERO } else { x >> (256 - b) }
        }
    }

    /// The selectors the swap's calls carry are those of the signatures.
    #[test]
    fn selectors_are_the_signatures() {
        assert_eq!(GET_QUOTE, sel("getQuote()"));
        assert_eq!(BEFORE_SWAP, sel("beforeSwap(address,address,bool,int128,uint128,uint256,uint128,uint128,uint128,bytes)"));
        assert_eq!(AFTER_SWAP, sel("afterSwap(address,address,bool,int128,uint128,uint256,uint256,uint128,uint128,uint128,int128,int128,uint256,bytes)"));
    }

    /// `fpair` / `fup` / `fdn` against the definition (the u128-free one), and the two MAXP constants.
    #[test]
    fn float_bounds_are_the_least_and_greatest() {
        let slow = |n: U256| {
            let b = n.bit_len();
            if b <= 53 {
                return (n.to::<u64>() as f64, n.to::<u64>() as f64);
            }
            let sh = b - 53;
            let top = (n >> sh).to::<u64>();
            let scale = f64::from_bits((1023 + sh as u64) << 52);
            (top as f64 * scale, (top + (n != U256::from(top) << sh) as u64) as f64 * scale)
        };
        let mut r = Rnd(5);
        for k in 0..400_000 {
            let n = if k < 520 { (U256::from(1u8) << (k / 2)) - U256::from((k % 2) as u8) } else { r.mag(256) };
            let n = if k % 7 == 0 { n | U256::from(r.below(4)) } else { n };
            assert_eq!(fpair(n), slow(n), "{n:#x}");
        }
        assert_eq!((F_MAXP_DN, F_MAXP_UP), slow(MAXP));
    }

    /// `eff_fails` is `eff_price` failing, and the divisor 2^64 of `mul_div` is a shift: over every magnitude of price, fee and factor.
    #[test]
    fn eff_fails_and_mul_div_by_q64() {
        let mut r = Rnd(11);
        let (mut failed, mut ok) = (0, 0);
        for _ in 0..600_000 {
            let (p, fee) = (r.mag(256), if r.below(4) == 0 { U256::MAX - U256::from(r.below(1 << 62)) } else { r.mag(256) });
            for z4o in [true, false] {
                let none = eff_price(p, fee, z4o).is_none();
                assert_eq!(eff_fails(p, fee, z4o), none, "{p:#x} {fee:#x} {z4o}");
                if none { failed += 1 } else { ok += 1 }
            }
            let (a, b) = (r.mag(256), r.mag(256));
            for up in [false, true] {
                let want = a.checked_mul(b).map(|_| ()).and_then(|_| {
                    let p = a * b;
                    let (q, rem) = (p / Q64, p % Q64);
                    if up && !rem.is_zero() { q.checked_add(U256::from(1u8)) } else { Some(q) }
                });
                if a.checked_mul(b).is_some() {
                    assert_eq!(mul_div(a, b, Q64, up), want, "{a:#x} {b:#x} {up}");
                }
            }
        }
        assert!(failed > 1000 && ok > 1000, "{failed} {ok}");
    }

    /// `price_at` at the entry end of a bin is the far end's effective price while its product with MAXP fits 256 bits (`price_of`).
    #[test]
    fn price_at_the_entry_end_is_the_far_end() {
        let mut r = Rnd(21);
        for _ in 0..300_000 {
            let (a, b) = (r.mag(152), r.mag(256));
            assert_eq!(price_at(b, a, MAXP, false), Some(a), "{a:#x} {b:#x}");
            assert_eq!(price_at(a, b, U256::ZERO, true), Some(a), "{a:#x} {b:#x}");
        }
    }

    #[test]
    fn integer_sqrt_exact_at_u128_and_u256_boundaries() {
        let roots = [0, 1, u64::MAX as u128, (1u128 << 64) + 1, (1u128 << 100) - 1, u128::MAX];
        for root in roots {
            let r = U256::from(root);
            let square = r * r;
            assert_eq!(isqrt(square), r);
            if root > 0 {
                assert_eq!(isqrt(square - u(1)), r - u(1));
                assert_eq!(isqrt(square + u(1)), r);
            }
        }
        let mut rng = Rnd(0x55769dace46bca01);
        for _ in 0..10_000 {
            let v = rng.mag(256);
            let r = isqrt(v);
            assert!(r.checked_mul(r).is_some_and(|sq| sq <= v));
            let next = r + u(1);
            assert!(next.checked_mul(next).is_none_or(|sq| sq > v));
        }
        assert_eq!(isqrt(U256::MAX), U256::from(u128::MAX));
    }

    #[test]
    fn tail_shortcut_respects_packed_width_and_signed_distance_limits() {
        assert!(all_tail_distances_safe(false, i16::MIN as i64, -1_000_000, i16::MIN as i64));
        assert!(!all_tail_distances_safe(false, 0, -1_000_001, 0));
        let edge_dist = -1_000_000 + 16 * i64::from(u16::MAX);
        assert!(all_tail_distances_safe(true, 3, edge_dist, -13));
        assert!(!all_tail_distances_safe(true, 3, edge_dist - 1, -13));
        assert!(!all_tail_distances_safe(true, 0, 1 << 40, 0));
    }

    /// `swap_core` without the best price (the walk past the swap that only reads) fails exactly where the full one does and gives the
    /// same swap, for pools of any shape: bins long and short, fees up to 6.5%, cursors anywhere, references and base fees of any magnitude.
    #[test]
    fn swap_core_without_best_is_the_same_swap() {
        let mut r = Rnd(3);
        let (mut some, mut none) = (0, 0);
        for _ in 0..300_000 {
            let mut m = HashMap::new();
            let (lowest, highest) = (-4 - r.below(3) as i64, 4 + r.below(3) as i64);
            for n in lowest..=highest {
                let big = if r.below(3) == 0 { r.mag(104) } else { U256::from(10u8).pow(U256::from(12 + r.below(14))) * U256::from(1 + r.below(100)) };
                let (t0, t1) = [(big, big), (big, U256::ZERO), (U256::ZERO, big), (U256::ZERO, U256::ZERO)][r.below(4) as usize];
                let len = [0u64, 1, 8, 1000, 20000, 65535, r.below(65536)][r.below(7) as usize];
                let w = (t0 & MAXP) | (t1 & MAXP) << 104usize | U256::from(len) << 208usize | U256::from(r.below(65536)) << 224usize | U256::from(r.below(65536)) << 240usize;
                m.insert((POOL, key(mk(int_key(n), u(4)))), w);
            }
            let idx = lowest + r.below((highest - lowest + 1) as u64) as i64;
            let pos = [U256::ZERO, MAXP, MAXP / u(2), r.mag(104) & MAXP][r.below(4) as usize];
            let dist = [0i64, -500, 500, -1_000_000, -8_388_608, 8_388_607, r.below(16_777_216) as i64 - 8_388_608][r.below(7) as usize];
            let s0w = U256::from(idx as u16) << 8usize | pos << 24usize | U256::from(dist as u32 & 0xff_ffff) << 128usize | U256::from(r.below(1 << 24)) << 152usize | U256::from(r.below(1 << 24)) << 176usize;
            m.insert((POOL, key(U256::ZERO)), s0w);
            m.insert((POOL, key(u(1))), r.mag(255));
            let s = Mock(m, [U256::ZERO; 3]);
            let c = Cfg { scale: [u(1), u(1_000_000_000_000)], lowest, highest };
            let z4o = r.below(2) == 0;
            let (rb, fb) = (if r.below(8) == 0 { 256 } else { 130 }, if r.below(8) == 0 { 256 } else { 80 });
            let (x, reference, base_fee) = (r.mag(110), r.mag(rb) + u(1), r.mag(fb));
            let a = swap_core(&s, POOL, &c, z4o, x, reference, base_fee, s0w, true, false);
            let b = swap_core(&s, POOL, &c, z4o, x, reference, base_fee, s0w, false, false);
            assert_eq!(a.is_some(), b.is_some(), "z4o {z4o} x {x} ref {reference:#x} base fee {base_fee:#x}");
            if let (Some(a), Some(b)) = (a, b) {
                some += 1;
                assert!(b.best.is_none());
                assert_eq!((a.inp, a.out, a.idx0, a.idx, a.pos, a.dist, a.platform), (b.inp, b.out, b.idx0, b.idx, b.pos, b.dist, b.platform));
                assert!(a.bins.0.len() == b.bins.0.len() && a.bins.0.iter().all(|e| b.bins.get(&e.0).is_some_and(|f| f.t0 == e.1.t0 && f.t1 == e.1.t1)));
            } else {
                none += 1;
            }
        }
        assert!(some > 20_000 && none > 20_000, "{some} {none}");
    }

    /// (C) nothing to buy in the swap direction, and a paused pool: quote and slope are both None.
    #[test]
    fn no_liquidity() {
        for z4o in [true, false] {
            let i = !z4o as usize;
            let big = 10u128.pow(19);
            let bins = if z4o { [bin(0, big, 0), bin(-2, big, 0), bin(2, 0, big)] } else { [bin(0, 0, big), bin(2, 0, big), bin(-2, big, 0)] };
            let (mut m, p, pl) = pool([1, 1], 0, 5, &bins);
            assert_eq!((q(&p, &m, &pl, i, ten(6)), sl(&p, &m, &pl, i, ten(6)), sl(&p, &m, &pl, i, U256::ZERO)), (None, None, None));
            let (m2, p2, pl2) = pool([1, 1], 0, 5, &[bin(0, big, big), bin(-1, 0, big), bin(1, big, 0)]);
            assert!(q(&p2, &m2, &pl2, i, ten(6)).is_some() && sl(&p2, &m2, &pl2, i, ten(6)).is_some());
            let w = m2.0[&(POOL, key(U256::ZERO))] | U256::from(1u8);
            m.0.insert((POOL, key(U256::ZERO)), w);
            assert_eq!((q(&p, &m, &pl, i, ten(6)), sl(&p, &m, &pl, i, ten(6))), (None, None));
        }
    }
}

#[cfg(test)]
#[path = "../tests/common/evm.rs"]
mod evm;

/// The stock adapter and the stock feed wrapper against the chain's own bytecode on revm, over random states.
#[cfg(test)]
mod evm_tests {
    use super::*;
    use crate::evm;
    use alloy_primitives::hex;

    const TOK: Address = address!("117cc2133c37b721f49de2a7a74833232b3b4c0c");
    const BEACON: Address = address!("e10b6f6b275de231345c20d14ab812db62151b00");
    const IMPL: Address = address!("b35490d6f9163de4f80d88dc75c3516eb64c5ae2");
    const AD: Address = address!("cefea5de67df272c994d8a67cb4dd4bb495ee420");
    const MAKER: Address = address!("6a570a7d73468afea85cbb1e9c5a9ac07cf85f0b");
    const ORA: Address = address!("e844701934d9c6085b292e428f41b911cc0b3872");
    const HOOK: Address = address!("f1463419c4ac04aa1ac7fcc7b7930e1f61844c16");
    const FEED_A: U256 = uint!(0x8dfdc825dd0453e7c80b1c1d32ae910e35d6efe9000000000000000012378000_U256);

    struct W(evm::World);

    impl State for W {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.store.get(&(a, U256::from_be_bytes(k.0))).copied().unwrap_or_default()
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
            self.0.l1
        }
        fn timestamp(&self) -> u64 {
            self.0.ts
        }
    }

    fn world() -> W {
        let mut w = evm::World::default();
        for (a, f) in [(TOK, "token_proxy"), (BEACON, "beacon"), (IMPL, "token_impl"), (AD, "adapter"), (MAKER, "maker"), (ORA, "compressed_oracle")] {
            w.put(a, f);
        }
        w.set(BEACON, u(1), addr_key(IMPL));
        W(w)
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// a random 256-bit word of a random magnitude
        fn word(&mut self) -> U256 {
            let bits = (self.next() % 257) as usize;
            let w = U256::from_limbs([self.next(), self.next(), self.next(), self.next()]);
            if bits == 0 { U256::ZERO } else { w >> (256 - bits) }
        }
        /// near a value: v +- a small amount or a tenth of it
        fn near(&mut self, v: U256) -> U256 {
            let d = match self.next() % 4 {
                0 => u(self.next() % 3),
                1 => v / u(10),
                2 => v / u(10) + u(self.next() % 3),
                _ => v / u(10) - u(1).min(v / u(10)),
            };
            if self.next() % 2 == 0 { v.saturating_add(d) } else { v.saturating_sub(d) }
        }
    }

    fn token_state(w: &mut W, r: &mut Rng) {
        let base = TOK_BASE;
        let b = if r.next() % 3 == 0 { r.word() } else { r.near(E18) };
        let new = match r.next() % 4 { 0 => U256::ZERO, 1 => r.word(), _ => r.near(b) };
        let now = u(w.0.ts);
        let act = match r.next() % 4 { 0 => U256::ZERO, 1 => now + u(r.next() % 1000 + 1), 2 => now - u(r.next() % 1000).min(now), _ => now };
        let flag = match r.next() % 10 { 0 => u(r.next() % 256), 1 => u(r.next() % 256) << 8usize, _ => U256::ZERO };
        for (k, v) in [(base, b), (base + u(1), new), (base + u(2), act), (TOK_FLAG, flag)] {
            w.0.set(TOK, k, v);
        }
    }

    #[test]
    fn adapter_equals_the_chain() {
        let (mut r, mut n, mut flags, mut pend) = (Rng(0x9e3779b97f4a7c15), 0, 0, 0);
        for _ in 0..4000 {
            let mut w = world();
            w.0.ts = 1_795_000_000;
            token_state(&mut w, &mut r);
            let mut d = sel("getOracleParams(address)").to_vec();
            d.extend(addr_key(TOK).to_be_bytes::<32>());
            let real = w.0.call(Address::ZERO, AD, &d).map(|b| (word(&b, 0), word(&b, 1)));
            let (m, f) = adapter_params(&w, TOK);
            assert_eq!(real, Some((m, U256::from(f))), "token words {:?}", [w.slot(TOK, key(TOK_BASE)), w.slot(TOK, key(TOK_BASE + u(1))), w.slot(TOK, key(TOK_BASE + u(2))), w.slot(TOK, key(TOK_FLAG))]);
            (n, flags, pend) = (n + 1, flags + f as u32, pend + (w.slot(TOK, key(TOK_BASE + u(2))) > u(w.0.ts)) as u32);
        }
        println!("adapter: {n} random token states equal, {flags} with the flag raised, {pend} with a change scheduled");
    }

    #[test]
    fn wrapper_equals_the_chain() {
        let mut r = Rng(0xdeadbeefcafef00d);
        let wrap = Wrap { oracle: ORA, token: TOK, adapter: AD, feeds: [FEED_A, FEED_A + u(1)] };
        let m = Mm { addr: HOOK, maker: MAKER, max_delta: u(10), future_tol: u(10), chain: u(4663), wrap: Some(wrap) };
        let (mut n, mut ok, mut guards) = (0, 0, 0);
        for _ in 0..4000 {
            let mut w = world();
            w.0.ts = 1_795_000_000;
            token_state(&mut w, &mut r);
            let feed = match r.next() % 8 { 0 => FEED_A + u(2), 1 => r.word(), 2..=4 => FEED_A + u(1), _ => FEED_A };
            let lane = |r: &mut Rng| (u(r.next() & 0xffff_ffff) << 16usize) | (u(r.next() % 256) << 8usize) | u(if r.next() % 5 == 0 { 0xff } else { r.next() % 256 });
            let word_o = (lane(&mut r) << 208usize) | (lane(&mut r) << 160usize) | (lane(&mut r) << 112usize) | (lane(&mut r) << 64usize) | (u(r.next() % (1 << 40) + 1_794_999_000_000) << 8usize);
            let creator = feed >> 96usize;
            w.0.set(ORA, (creator << 96usize) | fld(feed, 8, 8), word_o);
            let guard = if r.next() % 3 == 0 { U256::ZERO } else { fld(r.word(), 0, 128) | (fld(r.word(), 0, 128) << 128usize) };
            w.0.set(ORA, mk(feed, u(1)), guard);
            let call = |sel4: u32, extra: &[u8]| {
                let mut d = sel4.to_be_bytes().to_vec();
                d.extend(feed.to_be_bytes::<32>());
                d.extend(extra);
                w.0.call(HOOK, MAKER, &d)
            };
            let data = call(0xb5e4b813, &[]).map(|b| (word(&b, 0), word(&b, 1), word(&b, 2), word(&b, 3)));
            let want = mm_data(&w, &m, feed);
            assert_eq!(data, want, "data of {feed:#x} oracle word {word_o:#x} token {:?}", [w.slot(TOK, key(TOK_BASE)), w.slot(TOK, key(TOK_BASE + u(1))), w.slot(TOK, key(TOK_BASE + u(2))), w.slot(TOK, key(TOK_FLAG))]);
            let price = call(0xe3079c1b, &[0u8; 32]).map(|b| (word(&b, 0), word(&b, 1), word(&b, 2), word(&b, 3)));
            assert_eq!(price, want.map(|(p, s0, s1, ms)| (p, s0, s1, ms / u(1000))), "price of {feed:#x}");
            let g = call(0x893ddf87, &[]).map(|b| (word(&b, 0), word(&b, 1)));
            assert_eq!(g, mm_guard(&w, &m, feed), "guard of {feed:#x} {guard:#x}");
            (n, ok, guards) = (n + 1, ok + want.is_some() as u32, guards + g.is_some() as u32);
        }
        println!("wrapper: {n} random states equal ({ok} with data, {guards} with a guard)");
    }

    const PROV: Address = address!("3bb3a209899e77050324c33c6822f7f8c80862cb");
    const POOL: Address = address!("13783e80f95dc9fc10622451a3ee755593f0e666");

    /// The market-maker hook (both deployed codes) against its native reading: getQuote of the provider, beforeSwap and afterSwap of the
    /// pool, over random configurations, feeds, oracle words and clocks.
    #[test]
    fn hook_equals_the_chain() {
        let mut r = Rng(0x1234_5678_9abc_def1);
        let wrap = Wrap { oracle: ORA, token: TOK, adapter: AD, feeds: [FEED_A, FEED_A + u(1)] };
        let (mut n, mut quotes, mut oks) = (0, 0, 0);
        for code in ["hook_f146", "hook_0049", "hook_65f2"] {
            for _ in 0..6000 {
                let mut w = world();
                w.0.ts = 1_795_000_000;
                w.0.l1 = 26_000_000;
                w.0.put(HOOK, code);
                w.0.put(PROV, "provider");
                w.0.put(POOL, "pool");
                w.0.set(PROV, U256::ZERO, addr_key(HOOK));
                token_state(&mut w, &mut r);
                // (mostly a valid configuration: a wrapper or the oracle itself as the maker, one feed or two)
                let bad = |r: &mut Rng| r.next() % 12 == 0;
                let maker = if bad(&mut r) { Address::repeat_byte(0xaa) } else if r.next() % 4 == 0 { ORA } else { MAKER };
                let feed = if bad(&mut r) { [FEED_A + u(2), r.word(), FEED_A + u(1)][(r.next() % 3) as usize] } else { FEED_A };
                let second = if bad(&mut r) { r.word() } else if r.next() % 3 == 0 { U256::ZERO } else { FEED_A + u(1) };
                w.0.set(HOOK, mk(addr_key(PROV), u(4)), if r.next() % 20 == 0 { U256::ZERO } else { addr_key(POOL) });
                let base = mk(addr_key(POOL), u(3));
                let byte = |r: &mut Rng, n: u64| u(if r.next() % 12 == 0 { r.next() % 3 } else { n });
                let zero_spread = r.next() % 8 == 0;
                let c0 = addr_key(maker) | (u(r.next() % 600) << 160usize) | (u(if zero_spread { 0 } else { r.next() % 200 }) << 176usize) | (byte(&mut r, 1) << 192usize) | (byte(&mut r, 1) << 200usize) | (byte(&mut r, 1) << 208usize) | (byte(&mut r, 1) << 216usize) | (byte(&mut r, 0) << 224usize);
                for (k, v) in [(0, c0), (1, feed), (2, second), (3, if r.next() % 20 == 0 { addr_key(Address::repeat_byte(0xbb)) } else { addr_key(PROV) }), (16, byte(&mut r, 0))] {
                    w.0.set(HOOK, base + u(k), v);
                }
                // (the offset branch's words, the hook's tracked position, are left empty: that branch is not read natively)
                w.0.set(POOL, U256::ZERO, (u(r.next() % 40) << 8usize) | (fld(r.word(), 0, 104) << 24usize));
                let lane = |r: &mut Rng| (u(r.next() & 0xffff_ffff) << 16usize) | (u(r.next() % 256) << 8usize) | u(if r.next() % 40 == 0 { 0xff } else { r.next() % 256 });
                let ms = 1_795_000_000_000 + r.next() % 9_000 - 8_000;
                let mut word_o = (lane(&mut r) << 208usize) | (lane(&mut r) << 160usize) | (lane(&mut r) << 112usize) | (lane(&mut r) << 64usize) | (u(ms) << 8usize);
                if r.next() % 2 == 0 {
                    // (prices of a stock and a stable quote: a ratio from 1e-9 to 1e5, around the hook's floor)
                    let (pa, pb) = (1 + r.next() % 1_000_000_000, 1 + r.next() % 1_000_000_000);
                    let code = |p: u64, e: u64| (p & 0x7ff_ffff) | (e << 27);
                    let (ca, cb) = (code(pa, r.next() % 12), code(pb, r.next() % 12 + 8));
                    word_o = (word_o & !(U256::from(0xffff_ffffu64) << 224usize) & !(U256::from(0xffff_ffffu64) << 176usize)) | (u(ca) << 224usize) | (u(cb) << 176usize);
                }
                if zero_spread {
                    // (no spread at all on either side: the quote is the E8 quantum's alone)
                    word_o &= !(U256::from(0xffffu64) << 208usize) & !(U256::from(0xffffu64) << 160usize);
                }
                w.0.set(ORA, (feed >> 96usize) << 96usize | fld(feed, 8, 8), word_o);
                w.0.set(ORA, mk(feed, u(1)), if r.next() % 8 != 0 { U256::ZERO } else { u(r.next() % 1_000_000_000) | (u(r.next() % 1_000_000_000_000_000) << 128usize) });
                let get = |sig: &str| w.0.call(Address::ZERO, HOOK, &sel(sig)).map(|b| word(&b, 0)).unwrap();
                let wrp = (maker == MAKER).then(|| wrap.clone());
                let chain = if maker == MAKER { u(4663) } else { chain_of_mock() };
                let m = Mm { addr: HOOK, maker, max_delta: get("maxTimeDelta()"), future_tol: get("futureTolerance()"), chain, wrap: wrp };
                if !mm_plain(&w, &m, POOL) {
                    continue;
                }
                // getQuote, as the registered provider calls it
                let real = w.0.call(PROV, HOOK, &sel("getQuote()")).filter(|b| b.len() == 96).map(|b| [word(&b, 0), word(&b, 1), word(&b, 2)]);
                assert_eq!(real, mm_quote(&w, &m, PROV), "getQuote of {code}, config {c0:#x} feed {feed:#x} second {second:#x} word {word_o:#x} token {:?} feeds {:?} {:?} revert {}", [w.slot(TOK, key(TOK_BASE)), w.slot(TOK, key(TOK_BASE + u(1))), w.slot(TOK, key(TOK_BASE + u(2))), w.slot(TOK, key(TOK_FLAG))], mm_feed(&w, &m, feed), mm_feed(&w, &m, second), hex::encode(&*w.0.revert.borrow()));
                // beforeSwap and afterSwap, as the pool calls them
                let tail = |args: &[U256]| {
                    let mut d: Vec<u8> = args.iter().flat_map(|a| a.to_be_bytes::<32>()).collect();
                    d.extend(u(32 * args.len() as u64 + 32).to_be_bytes::<32>());
                    d.extend([0u8; 32]);
                    d
                };
                // (the quote the pool was given, and a swap through it: input in, a smaller output out)
                let [b, a, rr] = real.unwrap_or([Q64 * u(99) / u(100), Q64 * u(101) / u(100), Q64]);
                let (z, x) = (u(r.next() % 2), u(r.next() % 1_000_000_000_000 + 1));
                let (d0, d1) = if z == u(1) { (x, U256::ZERO.wrapping_sub(x / u(2))) } else { (U256::ZERO.wrapping_sub(x / u(2)), x) };
                let head = [addr_key(Address::repeat_byte(0xee)), addr_key(Address::repeat_byte(0xee)), z, x, if z == u(1) { U256::ZERO } else { U128MAX }, w.slot(POOL, B256::ZERO)];
                let sb = sel("beforeSwap(address,address,bool,int128,uint128,uint256,uint128,uint128,uint128,bytes)");
                let sa = sel("afterSwap(address,address,bool,int128,uint128,uint256,uint256,uint128,uint128,uint128,int128,int128,uint256,bytes)");
                let call_ok = |sg: [u8; 4], args: &[U256]| w.0.call(POOL, HOOK, &[&sg[..], &tail(args)].concat()).is_some_and(|b| b.len() >= 32 && b[..4] == sg);
                let before = call_ok(sb, &[&head[..], &[b, a, rr]].concat());
                let after = call_ok(sa, &[&head[..], &[w.slot(POOL, B256::ZERO), b, a, rr, d0, d1, u(r.next() % 1000)]].concat());
                let cfg = mm_cfg_at(&w, &m, POOL, PROV).map(|c| c.0);
                assert_eq!(before, cfg.is_some_and(|b| mm_feeds(&w, &m, b).is_some()), "beforeSwap of {code}, config {c0:#x} feed {feed:#x} word {word_o:#x}");
                let rev = hex::encode(&*w.0.revert.borrow());
                assert_eq!(after, mm_after(&w, &m, POOL, PROV), "afterSwap of {code}, last revert {rev}, bytes {:?} config {c0:#x} +1 {feed:#x} +2 {:#x} +3 {:#x} +16 {:#x} map {:#x} word_o {word_o:#x} z {z} x {x} args {:?}", [192, 200, 208, 216, 224].map(|o| fld(c0, o, 8)), w.slot(HOOK, key(base + u(2))), w.slot(HOOK, key(base + u(3))), w.slot(HOOK, key(base + u(16))), w.slot(HOOK, key(mk(addr_key(PROV), u(4)))), [head.to_vec(), vec![w.slot(POOL, B256::ZERO), b, a, rr, d0, d1]].concat());
                (n, quotes, oks) = (n + 1, quotes + real.is_some() as u32, oks + before as u32);
            }
        }
        println!("hook: {n} random states equal ({quotes} quotes, {oks} swaps accepted)");
    }

    fn chain_of_mock() -> U256 {
        u(4663)
    }

    /// What the registry hook's three calls per quote cost on revm (the path before) against the native reading (after), a stock pool
    /// with two feeds through the wrapper.
    #[test]
    fn evm_calls_versus_native() {
        let mut w = world();
        w.0.ts = 1_795_000_000;
        w.0.put(HOOK, "hook_f146");
        w.0.put(PROV, "provider");
        w.0.put(POOL, "pool");
        w.0.set(PROV, U256::ZERO, addr_key(HOOK));
        w.0.set(TOK, TOK_BASE, E18);
        w.0.set(HOOK, mk(addr_key(PROV), u(4)), addr_key(POOL));
        let base = mk(addr_key(POOL), u(3));
        let c0 = addr_key(MAKER) | (u(400) << 160usize) | (u(10) << 176usize) | (u(1) << 200usize) | (u(1) << 208usize);
        for (k, v) in [(0, c0), (1, FEED_A), (2, FEED_A + u(1)), (3, addr_key(PROV))] {
            w.0.set(HOOK, base + u(k), v);
        }
        let lane = |p: u64| (u(p) << 16usize) | (u(0x7e) << 8usize) | u(0x7e);
        w.0.set(ORA, (FEED_A >> 96usize) << 96usize | fld(FEED_A, 8, 8), (lane(0x3550_0123) << 208usize) | (lane(0x2400_0a21) << 160usize) | (u(1_795_000_000_000 - 1_000) << 8usize));
        let wrap = Wrap { oracle: ORA, token: TOK, adapter: AD, feeds: [FEED_A, FEED_A + u(1)] };
        let m = Mm { addr: HOOK, maker: MAKER, max_delta: u(10), future_tol: u(10), chain: u(4663), wrap: Some(wrap) };
        let head = [addr_key(Address::repeat_byte(0xee)), addr_key(Address::repeat_byte(0xee)), u(1), u(1_000_000), U256::ZERO, U256::ZERO];
        let tail = |args: &[U256]| {
            let mut d: Vec<u8> = args.iter().flat_map(|a| a.to_be_bytes::<32>()).collect();
            d.extend(u(32 * args.len() as u64 + 32).to_be_bytes::<32>());
            d.extend([0u8; 32]);
            d
        };
        let sb = sel("beforeSwap(address,address,bool,int128,uint128,uint256,uint128,uint128,uint128,bytes)");
        let sa = sel("afterSwap(address,address,bool,int128,uint128,uint256,uint256,uint128,uint128,uint128,int128,int128,uint256,bytes)");
        let q = mm_quote(&w, &m, PROV).expect("a quote");
        let evm = |w: &W| {
            let g = w.0.call(PROV, HOOK, &sel("getQuote()")).expect("getQuote");
            let b = w.0.call(POOL, HOOK, &[&sb[..], &tail(&[&head[..], &q[..]].concat())].concat()).is_some();
            let a = w.0.call(POOL, HOOK, &[&sa[..], &tail(&[&head[..], &[U256::ZERO, q[0], q[1], q[2], u(1), u(1), U256::ZERO]].concat())].concat()).is_some();
            (word(&g, 0), b, a)
        };
        let native = |w: &W| (mm_quote(w, &m, PROV).unwrap()[0], mm_cfg_at(w, &m, POOL, PROV).is_some_and(|(b, _)| mm_feeds(w, &m, b).is_some()), mm_after(w, &m, POOL, PROV));
        assert_eq!(evm(&w), native(&w));
        let n = 300;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(evm(&w));
        }
        let evm_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = std::time::Instant::now();
        for _ in 0..n * 100 {
            std::hint::black_box(native(&w));
        }
        let nat_us = t.elapsed().as_secs_f64() * 1e6 / (n * 100) as f64;
        println!("hook of a stock pool per quote: before 3 EVM calls {evm_us:.1} us (revm), after 0 calls {nat_us:.2} us");
        // the MultiplierOracle's one `getOracleParams(token)` call per price leg
        let mut d = sel("getOracleParams(address)").to_vec();
        d.extend(addr_key(TOK).to_be_bytes::<32>());
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(w.0.call(Address::ZERO, AD, &d));
        }
        let ad_evm = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = std::time::Instant::now();
        for _ in 0..n * 100 {
            std::hint::black_box(adapter_params(&w, TOK));
        }
        println!("adapter call: before 1 EVM call {ad_evm:.1} us (revm), after {:.3} us", t.elapsed().as_secs_f64() * 1e6 / (n * 100) as f64);
    }
}
