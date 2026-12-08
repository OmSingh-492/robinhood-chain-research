use alloy_primitives::{Address, B256, U256, keccak256};
use std::sync::OnceLock;

/// The swap as SwapSegments (profitability.rs) with its proven bounds.
pub mod segments;

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Var {
    V20,
    V21,
    V22,
    F21, // v2.1 math on a build with no getSwapOut/getNextNonEmptyBin (source unverified)
}

#[derive(Debug)]
pub struct Params {
    var: Var,
    bin_step: u16,
    x0: bool, // tokens[0] is the pair's tokenX
}

// Storage slots. v2.1: LBToken 0-2, ReentrancyGuard 3, then pair state. v2.2: ReentrancyGuard is ERC-7201,
// so pair state starts at 3. v2.0 (clone with storage args) uses PairInformation at 6, FeeParameters at 10.
const LAY21: [u64; 4] = [4, 5, 7, 8]; // params, reserves, bins, tree level0 (level1 = +1, level2 = +2)
const LAY22: [u64; 4] = [3, 4, 6, 7];
const V20_PAIR: u64 = 6;
const V20_FEE: u64 = 10;
const V20_BINS: u64 = 11;
const V20_TREE: u64 = 12; // _tree[0] root, _tree[1], _tree[2] leaves
const V20_SUPPLY: u64 = 2;

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig)[..4].try_into().unwrap()
}

fn scale() -> U256 {
    U256::from(1u8) << 128usize
}

fn e18() -> U256 {
    U256::from(1_000_000_000_000_000_000u64)
}

fn mask128() -> U256 {
    (U256::from(1u8) << 128usize) - U256::from(1u8)
}

fn max_liq() -> U256 {
    static M: OnceLock<U256> = OnceLock::new();
    *M.get_or_init(|| U256::from_str_radix("65251743116719673010965625540244653191619923014385985379600384103134737", 10).unwrap())
}

fn sl(s: &dyn State, a: Address, slot: u64) -> U256 {
    s.slot(a, B256::from(U256::from(slot).to_be_bytes::<32>()))
}

/// keccak256(abi.encode(key, slot)): mapping entry location.
fn mk(k: U256, slot: u64) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&k.to_be_bytes::<32>());
    b[32..].copy_from_slice(&U256::from(slot).to_be_bytes::<32>());
    keccak256(b)
}

fn fld(v: U256, off: usize, n: usize) -> u64 {
    (v >> off).as_limbs()[0] & ((1u64 << n) - 1)
}

fn put(v: U256, off: usize, n: usize, x: u64) -> U256 {
    let m = U256::from((1u64 << n) - 1) << off;
    (v & !m) | ((U256::from(x) << off) & m)
}

fn s128(x: U256) -> Option<U256> {
    (x.bit_len() <= 128).then_some(x)
}

fn msb(x: U256) -> u32 {
    if x.is_zero() { 0 } else { (x.bit_len() - 1) as u32 }
}

fn lsb(x: U256) -> u32 {
    if x.is_zero() { 255 } else { x.trailing_zeros() as u32 }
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
    (!y.is_zero()).then(|| lsb(y) + bit)
}

/// x^y for x = base (128.128), y in (-2^20, 2^20); mirrors Uint128x128Math.pow (wrapping mul as EVM mul).
fn pow(x: U256, y: i64) -> Option<U256> {
    if y == 0 {
        return Some(scale());
    }
    let a = y.unsigned_abs();
    if a >= 0x100000 || x.is_zero() {
        return None;
    }
    let mut inv = y < 0;
    let mut sq = x;
    if x > mask128() {
        sq = U256::MAX / x;
        inv = !inv;
    }
    let mut r = scale();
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

fn price(id: u32, bin_step: u16) -> Option<U256> {
    let base = scale() + ((U256::from(bin_step) << 128usize) / U256::from(10_000u32));
    pow(base, id as i64 - (1i64 << 23))
}

/// floor(x * y / 2^128); None if the result needs more than 256 bits (Uint256x256Math.mulShiftRoundDown).
fn msd(x: U256, y: U256) -> Option<U256> {
    let p = x.widening_mul::<256, 4, 512, 8>(y) >> 128usize;
    (p.bit_len() <= 256).then(|| U256::from_limbs(p.as_limbs()[..4].try_into().unwrap()))
}

fn msu(x: U256, y: U256) -> Option<U256> {
    let d = msd(x, y)?;
    if (x.wrapping_mul(y) & mask128()).is_zero() { Some(d) } else { d.checked_add(U256::from(1u8)) }
}

/// floor(x * 2^128 / d) for x < 2^128.
fn sdu(x: U256, d: U256) -> Option<U256> {
    (!d.is_zero()).then(|| (x << 128usize) / d)
}

fn sdu_up(x: U256, d: U256) -> Option<U256> {
    let q = sdu(x, d)?;
    if ((x << 128usize) % d).is_zero() { Some(q) } else { q.checked_add(U256::from(1u8)) }
}

fn fee_amt(amount: U256, fee: U256, verify: bool) -> Option<U256> {
    if verify && fee > U256::from(100_000_000_000_000_000u64) || fee >= e18() {
        return None;
    }
    let den = e18() - fee;
    Some((amount.checked_mul(fee)? + den - U256::from(1u8)) / den)
}

fn fee_from(amount: U256, fee: U256, verify: bool) -> Option<U256> {
    if verify && fee > U256::from(100_000_000_000_000_000u64) {
        return None;
    }
    Some((amount.checked_mul(fee)? + e18() - U256::from(1u8)) / e18())
}

fn to_f64(x: U256) -> f64 {
    let l = x.as_limbs();
    l[0] as f64 + l[1] as f64 * 2f64.powi(64) + l[2] as f64 * 2f64.powi(128) + l[3] as f64 * 2f64.powi(192)
}

/// Bin price, reserves and output side. Bin word: X in low 128 bits, Y in high 128 bits.
fn bin_xy(w: U256) -> (U256, U256) {
    (w & mask128(), w >> 128usize)
}

// ---------- v2.1 / v2.2 / F21 ----------

fn total21(p: U256, bin_step: u16) -> Option<U256> {
    let bs = U256::from(bin_step);
    let base = U256::from(fld(p, 0, 16)) * bs * U256::from(10_000_000_000u64);
    let vfc = fld(p, 54, 24);
    let var = if vfc != 0 {
        let prod = U256::from(fld(p, 112, 20)) * bs;
        (prod * prod * U256::from(vfc) + U256::from(99u8)) / U256::from(100u8)
    } else {
        U256::ZERO
    };
    s128(base + var)
}

/// PairParameterHelper.updateReferences: decay on elapsed time (block.timestamp = t).
fn refs21(mut p: U256, t: u64) -> Option<U256> {
    let dt = t.checked_sub(fld(p, 176, 40))?;
    if dt >= fld(p, 16, 12) {
        p = put(p, 152, 24, fld(p, 232, 24));
        p = if dt < fld(p, 28, 12) {
            let v = fld(p, 112, 20) * fld(p, 40, 14) / 10_000;
            if v > 0xfffff {
                return None;
            }
            put(p, 132, 20, v)
        } else {
            put(p, 132, 20, 0)
        };
    }
    Some(put(p, 176, 40, t))
}

/// updateVolatilityAccumulator(params, id).
fn acc21(p: U256, id: u32) -> U256 {
    let d = (id as i64 - fld(p, 152, 24) as i64).unsigned_abs();
    let v = (fld(p, 132, 20) as u128 + d as u128 * 10_000).min(fld(p, 92, 20) as u128);
    put(p, 112, 20, v as u64)
}

/// BinHelper.getAmounts (+ liquidity cap of v2.2 when `cap`). Returns (amountInWithFees, amountOut, fullDrain).
fn amounts21(rx: U256, ry: U256, p: U256, bin_step: u16, sfy: bool, id: u32, left: U256, cap: bool) -> Option<(U256, U256, bool)> {
    let pr = price(id, bin_step)?;
    let bro = if sfy { ry } else { rx };
    let max_in = s128(if sfy { sdu_up(bro, pr)? } else { msu(bro, pr)? })?;
    let fee = total21(p, bin_step)?;
    let max_fee = fee_amt(max_in, fee, true)?;
    let max_in_w = s128(max_in + max_fee)?;
    let (ain, aout, full) = if left >= max_in_w {
        (max_in_w, bro, true)
    } else {
        let f = fee_from(left, fee, true)?;
        let amt = left.checked_sub(f)?;
        let a = s128(if sfy { msd(amt, pr)? } else { sdu(amt, pr)? })?;
        (left, a.min(bro), false)
    };
    if cap {
        let (x, y) = if sfy { (rx.checked_add(ain)?, ry.checked_sub(aout)?) } else { (rx.checked_sub(aout)?, ry.checked_add(ain)?) };
        s128(x)?;
        s128(y)?;
        let mut liq = if x.is_zero() { U256::ZERO } else { pr.checked_mul(x)? };
        if !y.is_zero() {
            liq = liq.checked_add(y << 128usize)?;
        }
        if liq > max_liq() {
            return None;
        }
    }
    Some((ain, aout, full))
}

fn l0(s: &dyn State, a: Address, lay: &[u64; 4]) -> U256 {
    sl(s, a, lay[3])
}

fn l1(s: &dyn State, a: Address, lay: &[u64; 4], k: u64) -> U256 {
    s.slot(a, mk(U256::from(k), lay[3] + 1))
}

fn l2(s: &dyn State, a: Address, lay: &[u64; 4], k: u64) -> U256 {
    s.slot(a, mk(U256::from(k), lay[3] + 2))
}

/// TreeMath.findFirstRight: next non-empty id below `id` (swapForY); 0xFFFFFF if none.
fn find_r21(s: &dyn State, a: Address, lay: &[u64; 4], id: u32) -> u32 {
    let (k2, b) = ((id >> 8) as u64, id & 255);
    if b != 0 && let Some(c) = cr(l2(s, a, lay, k2), b - 1) {
        return ((k2 << 8) | c as u64) as u32;
    }
    let (k1, b) = (k2 >> 8, (k2 & 255) as u32);
    if b != 0 && let Some(c) = cr(l1(s, a, lay, k1), b - 1) {
        let k2n = (k1 << 8) | c as u64;
        return ((k2n << 8) as u32) | msb(l2(s, a, lay, k2n)) as u32;
    }
    let b = (k1 & 255) as u32;
    if b != 0 && let Some(c) = cr(l0(s, a, lay), b - 1) {
        let k2n = ((c as u64) << 8) | msb(l1(s, a, lay, c as u64)) as u64;
        return ((k2n << 8) as u32) | msb(l2(s, a, lay, k2n)) as u32;
    }
    0xFF_FFFF
}

/// TreeMath.findFirstLeft: next non-empty id above `id` (not swapForY); 0 if none.
fn find_l21(s: &dyn State, a: Address, lay: &[u64; 4], id: u32) -> u32 {
    let (k2, b) = ((id >> 8) as u64, id & 255);
    if b != 255 && let Some(c) = cl(l2(s, a, lay, k2), b + 1) {
        return ((k2 << 8) | c as u64) as u32;
    }
    let (k1, b) = (k2 >> 8, (k2 & 255) as u32);
    if b != 255 && let Some(c) = cl(l1(s, a, lay, k1), b + 1) {
        let k2n = (k1 << 8) | c as u64;
        return ((k2n << 8) as u32) | lsb(l2(s, a, lay, k2n)) as u32;
    }
    let b = (k1 & 255) as u32;
    if b != 255 && let Some(c) = cl(l0(s, a, lay), b + 1) {
        let k2n = ((c as u64) << 8) | lsb(l1(s, a, lay, c as u64)) as u64;
        return ((k2n << 8) as u32) | lsb(l2(s, a, lay, k2n)) as u32;
    }
    0
}

/// Result of a walk: `left` input not consumed, `out` output, `id`/`p` of the last bin that took input,
/// `exact` if that bin was drained to exactly zero input left (right-derivative then belongs to the next bin).
struct Walk {
    left: U256,
    out: U256,
    id: u32,
    exact: bool,
    p: U256,
}

fn walk21(s: &dyn State, a: Address, lay: &[u64; 4], bin_step: u16, sfy: bool, x: U256, t: u64, cap: bool) -> Option<Walk> {
    let mut p = refs21(sl(s, a, lay[0]), t)?;
    let mut id = fld(p, 232, 24) as u32;
    let (mut left, mut out) = (x, U256::ZERO);
    let mut w = Walk { left, out, id, exact: false, p };
    loop {
        let (rx, ry) = bin_xy(s.slot(a, mk(U256::from(id), lay[2])));
        if !(if sfy { ry } else { rx }).is_zero() {
            p = acc21(p, id);
            let (ain, aout, full) = amounts21(rx, ry, p, bin_step, sfy, id, left, cap)?;
            if !ain.is_zero() {
                left = left.checked_sub(ain)?;
                out = out.checked_add(aout)?;
                w = Walk { left, out, id, exact: full && left.is_zero(), p };
            }
        }
        if left.is_zero() {
            break;
        }
        let next = if sfy { find_r21(s, a, lay, id) } else { find_l21(s, a, lay, id) };
        if next == 0 || next == 0xFF_FFFF {
            break;
        }
        id = next;
    }
    w.left = left;
    w.out = out;
    Some(w)
}

fn rate21(bin_step: u16, sfy: bool, id: u32, p: U256) -> Option<f64> {
    let f = to_f64(total21(p, bin_step)?) / 1e18;
    let pf = to_f64(price(id, bin_step)?) / 2f64.powi(128);
    Some(if sfy { (1.0 - f) * pf } else { (1.0 - f) / pf })
}

// ---------- v2.0 (storage-based clones; no getSwapOut, real swap semantics) ----------

fn refs20(mut fp: U256, start: u32, t: u64) -> Option<U256> {
    let time = fld(fp, 216, 40);
    let dt = t.checked_sub(time)?;
    if dt >= fld(fp, 32, 16) || time == 0 {
        fp = put(fp, 192, 24, start as u64);
        let v = if dt < fld(fp, 48, 16) { fld(fp, 64, 16) * fld(fp, 144, 24) / 10_000 } else { 0 };
        fp = put(fp, 168, 24, v);
    }
    Some(put(fp, 216, 40, t))
}

fn acc20(fp: U256, id: u32) -> U256 {
    let d = (id as i64 - fld(fp, 192, 24) as i64).unsigned_abs();
    let v = d * 10_000 + fld(fp, 168, 24);
    put(fp, 144, 24, v.min(fld(fp, 120, 24)))
}

fn total20(fp: U256) -> U256 {
    let bs = U256::from(fld(fp, 0, 16));
    let base = U256::from(fld(fp, 16, 16)) * bs * U256::from(10_000_000_000u64);
    let vfc = fld(fp, 80, 24);
    let var = if vfc != 0 {
        let prod = U256::from(fld(fp, 144, 24)) * bs;
        (prod * prod * U256::from(vfc) + U256::from(99u8)) / U256::from(100u8)
    } else {
        U256::ZERO
    };
    base + var
}

fn price20(id: u32, bin_step: u16) -> Option<U256> {
    if bin_step == 0 || bin_step > 10_000 {
        return None;
    }
    price(id, bin_step)
}

fn find20(s: &dyn State, a: Address, id: u32, right: bool) -> Option<u32> {
    let t2 = |k: u64| s.slot(a, mk(U256::from(k), V20_TREE + 2));
    let t1 = |k: u64| s.slot(a, mk(U256::from(k), V20_TREE + 1));
    let t0 = s.slot(a, mk(U256::ZERO, V20_TREE));
    let cb = |x: U256, bit: u32| if right { bit.checked_sub(1).and_then(|b| cr(x, b)) } else { cr_l(x, bit + 1) };
    let sig = |x: U256| if right { msb(x) } else { lsb(x) };
    let (bid, bit) = ((id >> 8) as u64, id & 255);
    if ((right && bit != 0) || (!right && bit != 255)) && let Some(c) = cb(t2(bid), bit) {
        return Some(((bid << 8) as u32) | c);
    }
    let (bid1, bit) = (bid >> 8, (bid & 255) as u32);
    if ((right && bit != 0) || (!right && bit != 255)) && let Some(c) = cb(t1(bid1), bit) {
        let b2 = (bid1 << 8) | c as u64;
        return Some(((b2 << 8) as u32) | sig(t2(b2)));
    }
    let c = cb(t0, bid1 as u32)? as u64;
    let mid = (c << 8) | sig(t1(c)) as u64;
    Some(((mid << 8) as u32) | sig(t2(mid)))
}

fn cr_l(x: U256, bit: u32) -> Option<u32> {
    if bit > 255 { None } else { cl(x, bit) }
}

fn walk20(s: &dyn State, a: Address, t: u64, sfy: bool, x: U256) -> Option<Walk> {
    let start = (sl(s, a, V20_PAIR) & U256::from(0xff_ffffu32)).to::<u64>() as u32;
    let mut fp = refs20(sl(s, a, V20_FEE), start, t)?;
    fp = acc20(fp, start);
    let mut id = start;
    let (mut left, mut out) = (x, U256::ZERO);
    let mut w = Walk { left, out, id, exact: false, p: fp };
    let m112 = U256::from((1u128 << 112) - 1);
    loop {
        let bin = s.slot(a, mk(U256::from(id), V20_BINS));
        let (rx, ry) = (bin & m112, (bin >> 112usize) & m112);
        let reserve = if sfy { ry } else { rx };
        if !reserve.is_zero() {
            let pr = price20(id, fld(fp, 0, 16) as u16)?;
            fp = acc20(fp, id);
            let fee = total20(fp);
            let max_in = if sfy { sdu_up(reserve, pr)? } else { msu(pr, reserve)? };
            let max_fee = fee_amt(max_in, fee, false)?;
            let full = max_in + max_fee <= left;
            let (in_bin, out_bin, fees) = if full {
                (max_in, reserve, max_fee)
            } else {
                let f = fee_from(left, fee, false)?;
                let ib = left.checked_sub(f)?;
                let ob = if sfy { msd(pr, ib)? } else { sdu(ib, pr)? };
                (ib, ob.min(reserve), f)
            };
            s128(fees)?;
            if in_bin > m112 || out_bin > m112 || (if sfy { rx } else { ry }) + in_bin > m112 {
                return None;
            }
            if s.slot(a, mk(U256::from(id), V20_SUPPLY)).is_zero() {
                return None;
            }
            left = left.checked_sub(in_bin.checked_add(fees)?)?;
            out = out.checked_add(out_bin)?;
            w = Walk { left, out, id, exact: full && left.is_zero(), p: fp };
        }
        if left.is_zero() {
            break;
        }
        id = find20(s, a, id, sfy)?;
    }
    w.left = left;
    w.out = out;
    Some(w)
}

fn rate20(sfy: bool, id: u32, fp: U256) -> Option<f64> {
    let f = to_f64(total20(fp)) / 1e18;
    let pf = to_f64(price20(id, fld(fp, 0, 16) as u16)?) / 2f64.powi(128);
    Some(if sfy { (1.0 - f) * pf } else { (1.0 - f) / pf })
}

// ---------- public API ----------

fn up(x: f64) -> f64 {
    x.next_up()
}

fn dn(x: f64) -> f64 {
    if x > 0.0 { x.next_down() } else { x.max(0.0) }
}

/// The least f64 at or above n: its top 53 bits, plus one if any lower bit is set, scaled by an exact power of two.
fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    let top = (n >> s).to::<u64>();
    (top + (n != U256::from(top) << s) as u64) as f64 * f64::from_bits((1023 + s as u64) << 52)
}

/// The greatest f64 at or below n.
fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    (n >> s).to::<u64>() as f64 * f64::from_bits((1023 + s as u64) << 52)
}

/// Knots (F_j, D_j) of the complete base-fee walk (liquidity_book/complete_walk_upper.md): over the bins with output in this
/// direction, per-bin slope a_j = p_j * gamma_j with p_j the exact encoded price and gamma_j from the BASE fee alone (the
/// variable fee only raises the fee, so base is a lower bound for every fee the swap can charge), d_j = Y_j / a_j, D_j and F_j
/// cumulative (F rounded up, D down). None when the walk cannot be complete.
fn knots(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Vec<(f64, f64)>> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let sfy = (i == 0) == p.x0;
    let a = pool.address;
    let v20 = p.var == Var::V20;
    let lay = if p.var == Var::V22 { &LAY22 } else { &LAY21 };
    let m112 = U256::from((1u128 << 112) - 1);
    let (mut id, bs, base) = if v20 {
        let fp = sl(s, a, V20_FEE);
        ((sl(s, a, V20_PAIR) & U256::from(0xff_ffffu32)).to::<u64>() as u32, fld(fp, 0, 16) as u16, fld(fp, 16, 16))
    } else {
        let w = sl(s, a, lay[0]);
        (fld(w, 232, 24) as u32, p.bin_step, fld(w, 0, 16))
    };
    let fee = U256::from(base) * U256::from(bs) * U256::from(10_000_000_000u64);
    if fee >= e18() {
        return None;
    }
    let gamma = up(fup(e18() - fee) / 1e18);
    let q = 2f64.powi(128);
    let (mut bins, mut cum, mut dsum) = (Vec::new(), U256::ZERO, 0.0f64);
    for _ in 0..MAX_BINS {
        let (rx, ry) = if v20 {
            let b = s.slot(a, mk(U256::from(id), V20_BINS));
            (b & m112, (b >> 112usize) & m112)
        } else {
            bin_xy(s.slot(a, mk(U256::from(id), lay[2])))
        };
        let y = if sfy { ry } else { rx };
        if !y.is_zero() {
            let pr = if v20 { price20(id, bs)? } else { price(id, bs)? };
            let pf = if sfy { fup(pr) / q } else { up(q / fdn(pr)) };
            let slope = up(pf * gamma);
            dsum = dn(dsum + dn(fdn(y) / slope));
            cum += y;
            bins.push((fup(cum), dsum));
        }
        let next = if v20 {
            find20(s, a, id, sfy)
        } else {
            Some(if sfy { find_r21(s, a, lay, id) } else { find_l21(s, a, lay, id) }).filter(|&n| n != 0 && n != 0xFF_FFFF)
        };
        let Some(n) = next else { return Some(bins) };
        id = n;
    }
    None
}

/// Proven upper bound out(x) <= min(r x / (1 + b x), k) (c = 0) over every input that executes: the knots' r = 1.001 * max
/// F_j/D_j (strictly above, else b = 0), b = min_j (r / F_j - 1 / D_j), k = F_m. Rounding is outward throughout.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let bins = knots(p, s, pool, i, j)?;
    let m = bins.iter().map(|&(f, d)| up(f / d)).fold(0.0, f64::max);
    let r = up(m * 1.001);
    let b = bins.iter().map(|&(f, d)| dn(dn(r / f) - up(1.0 / d))).fold(f64::INFINITY, f64::min);
    let k = bins.last()?.0;
    // every term r D_j >= F_j must hold for the clamp at zero to be valid
    let ok = r >= m && bins.iter().all(|&(f, d)| dn(r * d) >= f);
    (ok && [r, b, k].iter().all(|v| v.is_finite() && *v >= 0.0)).then_some((0.0, r, b, k))
}

/// A global supporting line a + d z (z >= 0) of the output, from the upper hull of the complete base-fee walk.
/// The segment holding x gives the slope d. Round the least intercept a up to put the line
/// above every knot and the origin; with a nonnegative slope that bounds the walk's interpolation and its cap, hence every
/// quote (a hull decision rounded the wrong way only loosens the line, it is checked, not assumed). Past the last knot: the cap.
pub fn line(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: f64) -> Option<(f64, f64)> {
    hull_line(&knots(p, s, pool, i, j)?, x)
}

/// The knots' upper hull from the origin, as (input, output) points with falling slopes.
fn hull(k: &[(f64, f64)]) -> Option<Vec<(f64, f64)>> {
    let mut v: Vec<(f64, f64)> = vec![(0.0, 0.0)];
    for &(f, d) in k {
        if !(f.is_finite() && d.is_finite() && d >= 0.0 && f >= v[v.len() - 1].1) {
            return None;
        }
        if d <= v[v.len() - 1].0 {
            v.last_mut()?.1 = f;
            continue;
        }
        while v.len() >= 2 && (v[v.len() - 1].1 - v[v.len() - 2].1) * (d - v[v.len() - 1].0) < (f - v[v.len() - 1].1) * (v[v.len() - 1].0 - v[v.len() - 2].0) {
            v.pop();
        }
        v.push((d, f));
    }
    Some(v)
}

/// The hull as output pieces (the engine's M2-PROOF.md E12; each (r, 0, k): a line of rate r up to k): its first `n`
/// segments one piece each, the rest in groups of 2, 4, 8, ... segments, each one piece of its steepest rate up to all
/// it adds (as one piece they stood at the rate of the first bin left: a pool of dust bins before a price gap read as
/// deep there, 100 to 400 times a cycle's gain, run 231). With them the constant
/// that puts the pieces above every knot, so above the walk between knots (a line there) and above every quote: the most
/// a knot lies above what the pieces pay for its input when filled in order (rounded down; a hull decision rounded the
/// wrong way is covered by it, not assumed away).
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    let k = knots(p, s, pool, i, j)?;
    let v = hull(&k)?;
    let seg: Vec<[f64; 3]> = v.windows(2).map(|w| [up(up(w[1].1 - w[0].1) / dn(w[1].0 - w[0].0)), 0.0, up(w[1].1 - w[0].1)]).collect();
    let mut out: Vec<[f64; 3]> = seg.iter().take(n).copied().collect();
    let (mut at, mut size) = (n, 2);
    while at < seg.len() {
        let end = (at + size).min(seg.len());
        out.push([seg[at][0], 0.0, up(v[end].1 - v[at].1)]);
        (at, size) = (end, size * 2);
    }
    let pays = |d: f64| {
        let (mut left, mut y) = (d, 0.0);
        for p in &out {
            let take = left.min(dn(p[2] / p[0]));
            (y, left) = (dn(y + dn(p[0] * take).min(p[2])), dn(left - take));
        }
        y
    };
    let c = k.iter().map(|&(f, d)| up(f - pays(d))).fold(0.0, f64::max);
    (c.is_finite() && !out.is_empty() && out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[2].is_finite())).then_some((c, out))
}

fn hull_line(k: &[(f64, f64)], x: f64) -> Option<(f64, f64)> {
    let v = hull(k)?;
    let d = match v.windows(2).find(|w| x < w[1].0) {
        Some(w) => up(up(w[1].1 - w[0].1) / dn(w[1].0 - w[0].0)),
        None => 0.0,
    };
    let a = k.iter().map(|&(f, dd)| up(f - dn(d * dd))).fold(0.0, f64::max);
    (d.is_finite() && a.is_finite() && d >= 0.0).then_some((a, d))
}

const MAX_BINS: usize = 4096;

/// Learned once per pool: variant (by which view functions exist), binStep, and tokenX position.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let var = if s.call(a, &sel("feeParameters()")).is_some() {
        Var::V20
    } else if s.call(a, &sel("getLBHooksParameters()")).is_some() {
        Var::V22
    } else {
        let mut d = sel("getNextNonEmptyBin(bool,uint24)").to_vec();
        d.extend([0u8; 31]);
        d.push(1);
        d.extend([0u8; 32]);
        if s.call(a, &d).is_some() { Var::V21 } else { Var::F21 }
    };
    let (bin_step, token_x) = if var == Var::V20 {
        let fp = sl(s, a, V20_FEE);
        let tx = s.call(a, &sel("tokenX()"))?;
        (fld(fp, 0, 16) as u16, Address::from_slice(&tx[12..32]))
    } else {
        let bs = s.call(a, &sel("getBinStep()"))?;
        let tx = s.call(a, &sel("getTokenX()"))?;
        (U256::from_be_slice(&bs[..32]).to::<u16>(), Address::from_slice(&tx[12..32]))
    };
    Some(Params { var, bin_step, x0: p.tokens.first() == Some(&token_x) })
}

fn walk(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(Walk, bool)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit_len() > 128 {
        return None;
    }
    let sfy = (i == 0) == p.x0;
    let t = s.timestamp();
    let a = pool.address;
    let w = match p.var {
        Var::V20 => walk20(s, a, t, sfy, x)?,
        Var::V22 => walk21(s, a, &LAY22, p.bin_step, sfy, x, t, true)?,
        _ => walk21(s, a, &LAY21, p.bin_step, sfy, x, t, false)?,
    };
    Some((w, sfy))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let (w, _) = walk(p, s, pool, i, j, x)?;
    if !w.left.is_zero() || (w.out.is_zero() && p.var != Var::V20) {
        return None;
    }
    Some(w.out)
}

/// Marginal rate d(out)/d(in) just after swapping x: the rate of the bin that takes the next unit of input; 0 when no bin with
/// output is left. The variable fee falls while |id - idReference| does, so toward the reference the rate (1 - fee) * price can
/// rise from bin to bin and the curve is not concave: then the largest rate on the way is returned, a bound for every larger input.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let (w, sfy) = walk(p, s, pool, i, j, x)?;
    if !w.left.is_zero() || (w.out.is_zero() && p.var != Var::V20) {
        return None;
    }
    let id = if w.exact { next_bin(p, s, pool.address, w.id, sfy) } else { Some(w.id) };
    let Some(id) = id else { return Some(0.0) };
    let v20 = p.var == Var::V20;
    let st = w.p;
    // (maxVolatilityAccumulator - volatilityReference, idReference)
    let (room, rf) = if v20 { (fld(st, 120, 24).saturating_sub(fld(st, 168, 24)), fld(st, 192, 24)) } else { (fld(st, 92, 20).saturating_sub(fld(st, 132, 20)), fld(st, 152, 24)) };
    let rate = |id: u32| if v20 { rate20(sfy, id, acc20(st, id)) } else { rate21(p.bin_step, sfy, id, acc21(st, id)) };
    let toward = if sfy { id.saturating_sub(rf as u32) } else { (rf as u32).saturating_sub(id) };
    let mut best = rate(id)?;
    // the fee only falls over the last room / 1e4 bins before the reference; before those it is flat and the price falls
    for k in toward.saturating_sub((room / 10_000) as u32 + 1).max(1)..=toward {
        best = best.max(rate(if sfy { id - k } else { id + k }).unwrap_or(0.0));
    }
    Some(best)
}

/// The next bin in the swap direction that has output, None when there is none.
fn next_bin(p: &Params, s: &dyn State, a: Address, mut id: u32, sfy: bool) -> Option<u32> {
    let lay = if p.var == Var::V22 { &LAY22 } else { &LAY21 };
    loop {
        id = match p.var {
            Var::V20 => find20(s, a, id, sfy)?,
            _ if sfy => find_r21(s, a, lay, id),
            _ => find_l21(s, a, lay, id),
        };
        if id == 0 || id == 0xFF_FFFF {
            return None;
        }
        let (rx, ry) = if p.var == Var::V20 {
            let b = s.slot(a, mk(U256::from(id), V20_BINS));
            let m = U256::from((1u128 << 112) - 1);
            (b & m, (b >> 112usize) & m)
        } else {
            bin_xy(s.slot(a, mk(U256::from(id), lay[2])))
        };
        if !(if sfy { ry } else { rx }).is_zero() {
            return Some(id);
        }
    }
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
            T
        }
    }

    const PAIR: Address = Address::repeat_byte(0xb0);
    const T: u64 = 1_000_000;
    const ID0: u32 = 1 << 23; // price 1
    const BIG: u128 = 1_000_000_000_000_000_000_000_000;
    const VARS: [Var; 4] = [Var::V20, Var::V21, Var::V22, Var::F21];

    /// Fee parameters of a pair: binStep, baseFactor, variableFeeControl, maxVolatilityAccumulator, volatilityAccumulator,
    /// volatilityReference and idReference (last updated 5 s ago, inside the 30 s filter period, so the references stay).
    #[derive(Clone, Copy)]
    struct Fee {
        bs: u16,
        base: u64,
        vfc: u64,
        max: u64,
        va: u64,
        vr: u64,
        rf: u32,
    }

    /// binStep 25 (0.25% per bin), base fee 0.125%, a steep variable fee; reference = the active bin.
    const FEE: Fee = Fee { bs: 25, base: 5000, vfc: 120_000, max: 350_000, va: 0, vr: 0, rf: ID0 };

    fn pack(f: &[(usize, u64)]) -> U256 {
        f.iter().fold(U256::ZERO, |a, &(o, v)| a | U256::from(v) << o)
    }

    /// A pair of `var` with the active bin and bins (id, X, Y); Params and Pool for tokens X, Y.
    fn pair(var: Var, f: Fee, active: u32, bins: &[(u32, u128, u128)]) -> (Mock, Params, Pool) {
        let mut m = HashMap::new();
        let v20 = var == Var::V20;
        let lay = if var == Var::V22 { LAY22 } else { LAY21 };
        let word = |w: U256| B256::from(w.to_be_bytes::<32>());
        if v20 {
            let w = pack(&[(0, f.bs as u64), (16, f.base), (32, 30), (48, 600), (64, 5000), (80, f.vfc), (104, 1000), (120, f.max), (144, f.va), (168, f.vr), (192, f.rf as u64), (216, T - 5)]);
            m.insert((PAIR, word(U256::from(V20_FEE))), w);
            m.insert((PAIR, word(U256::from(V20_PAIR))), U256::from(active));
        } else {
            let w = pack(&[(0, f.base), (16, 30), (28, 600), (40, 5000), (54, f.vfc), (78, 1000), (92, f.max), (112, f.va), (132, f.vr), (152, f.rf as u64), (176, T - 5), (232, active as u64)]);
            m.insert((PAIR, word(U256::from(lay[0]))), w);
        }
        for &(id, x, y) in bins {
            let (xx, yy) = (U256::from(x), U256::from(y));
            let (key, val) = if v20 { (mk(U256::from(id), V20_BINS), xx | yy << 112usize) } else { (mk(U256::from(id), lay[2]), xx | yy << 128usize) };
            m.insert((PAIR, key), val);
            if v20 {
                m.insert((PAIR, mk(U256::from(id), V20_SUPPLY)), U256::from(1u8));
            }
            let (k2, k1) = ((id >> 8) as u64, (id >> 16) as u64);
            let (b2, b1, b0) = (mk(U256::from(k2), if v20 { V20_TREE + 2 } else { lay[3] + 2 }), mk(U256::from(k1), if v20 { V20_TREE + 1 } else { lay[3] + 1 }), if v20 { mk(U256::ZERO, V20_TREE) } else { word(U256::from(lay[3])) });
            for (k, bit) in [(b2, id & 255), (b1, (id >> 8) & 255), (b0, k1 as u32 & 255)] {
                *m.entry((PAIR, k)).or_default() |= U256::from(1u8) << bit as usize;
            }
        }
        (Mock(m), Params { var, bin_step: f.bs, x0: true }, Pool { address: PAIR, hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::repeat_byte(1), Address::repeat_byte(2)] })
    }

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    /// (1 - fee) * price (Y per X; X per Y for Y in) of a bin, from the formulas in f64 (not the crate's integer code).
    fn rate(f: Fee, id: u32, sfy: bool) -> f64 {
        let va = (f.vr + (id as i64 - f.rf as i64).unsigned_abs() * 10_000).min(f.max);
        let var = (((va * f.bs as u64) as f64).powi(2) * f.vfc as f64 / 100.0).ceil();
        let fee = (f.base as f64 * f.bs as f64 * 1e10 + var) / 1e18;
        let price = (1.0 + f.bs as f64 / 1e4).powi(id as i32 - ID0 as i32);
        (1.0 - fee) * if sfy { price } else { 1.0 / price }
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

    /// Smallest of 1, 10, 100, ... the pair quotes.
    fn x1(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        (0..30).map(ten).find(|&x| q(p, s, pl, i, x).is_some()).expect("some input fills")
    }

    /// slope(x) must be Some and bound every later increment of the exact quote; returns it.
    fn bound(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> f64 {
        let sl = sl(p, s, pl, i, x).expect("slope");
        let q1 = q(p, s, pl, i, x).expect("quote");
        for e in 0..=30 {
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

    fn fd(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> f64 {
        let d = ten(15);
        to_f64(q(p, s, pl, i, x + d).unwrap() - q(p, s, pl, i, x).unwrap()) / to_f64(d)
    }

    /// Bins on the output side of `sfy` (Y out for X in): the active one with both tokens, then `others` ids away.
    fn side(sfy: bool, ids: &[(u32, u128)], big: u128) -> Vec<(u32, u128, u128)> {
        let mut v = vec![(ID0, big, big)];
        v.extend(ids.iter().map(|&(n, l)| if sfy { (ID0 - n, 0, l) } else { (ID0 + n, l, 0) }));
        v
    }

    /// (A) the active bin has no output: the first unit trades at the first liquid bin, at its own price and fee.
    #[test]
    fn empty_active_bin() {
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                let mut bins = side(sfy, &[(3, 3 * BIG)], BIG);
                bins[0] = if sfy { (ID0, BIG, 0) } else { (ID0, 0, BIG) };
                let (m, p, pl) = pair(var, FEE, ID0, &bins);
                let (x, first) = (x1(&p, &m, &pl, i), if sfy { ID0 - 3 } else { ID0 + 3 });
                let s = bound(&p, &m, &pl, i, x);
                close(s, rate(FEE, first, sfy), 1e-9);
                close(s, fd(&p, &m, &pl, i, x), 1e-6);
                assert!(s < rate(FEE, ID0, sfy) * 0.995, "{var:?} {sfy}: {s} not below the active bin's rate");
            }
        }
    }

    /// Smallest x that drains the active bin (or no longer fills).
    fn drain(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        let (mut lo, mut hi) = (U256::ZERO, ten(30));
        while hi - lo > U256::from(1u8) {
            let m = (lo + hi) >> 1usize;
            if walk(p, s, pl, i, 1 - i, m).is_none_or(|(w, _)| w.exact || !w.left.is_zero() || w.id != ID0) { hi = m } else { lo = m }
        }
        hi
    }

    /// (B) a swap that drains the active bin exactly, with a liquid neighbour, an empty gap, or nothing beyond.
    #[test]
    fn drained_bin() {
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                for (name, beyond) in [("adjacent", Some(1)), ("gap", Some(2)), ("none", None)] {
                    let (m, p, pl) = pair(var, FEE, ID0, &side(sfy, &beyond.map(|n| (n, 3 * BIG)).into_iter().collect::<Vec<_>>(), BIG));
                    let xb = drain(&p, &m, &pl, i);
                    close(bound(&p, &m, &pl, i, xb - U256::from(1u8)), rate(FEE, ID0, sfy), 1e-9);
                    if let Some(n) = beyond {
                        let want = rate(FEE, if sfy { ID0 - n } else { ID0 + n }, sfy);
                        for x in [xb, xb + U256::from(1u8), xb + ten(6)] {
                            close(bound(&p, &m, &pl, i, x), want, 1e-9);
                        }
                        close(sl(&p, &m, &pl, i, xb).unwrap(), fd(&p, &m, &pl, i, xb), 1e-6);
                    } else {
                        assert_eq!((q(&p, &m, &pl, i, xb).is_some(), sl(&p, &m, &pl, i, xb)), (true, Some(0.0)), "{var:?} {sfy} {name}: liquidity ends at x");
                        assert_eq!((q(&p, &m, &pl, i, xb + U256::from(1u8)), sl(&p, &m, &pl, i, xb + U256::from(1u8))), (None, None), "{var:?} {sfy} {name}: nothing for the next unit");
                    }
                }
            }
        }
    }

    /// (C) nothing to buy in the swap direction: quote and slope are both None.
    #[test]
    fn no_liquidity() {
        let one = ten(6);
        for var in VARS {
            for (sfy, bins) in [(true, vec![(ID0, BIG, 0)]), (true, vec![(ID0, BIG, 0), (ID0 + 5, BIG, 0)]), (false, vec![(ID0, 0, BIG)]), (false, vec![(ID0, 0, BIG), (ID0 - 5, 0, BIG)])] {
                let (m, p, pl) = pair(var, FEE, ID0, &bins);
                let i = !sfy as usize;
                assert_eq!((q(&p, &m, &pl, i, one), sl(&p, &m, &pl, i, one), sl(&p, &m, &pl, i, U256::ZERO)), (None, None, None), "{var:?} {bins:?}");
            }
        }
    }

    /// The variable fee falls toward the reference: the rate can rise from bin to bin (no concavity), so the slope must be the
    /// largest rate on the way, not the next bin's. Moving away from the reference (or with it at the active bin) it is exact.
    #[test]
    fn fee_falling_toward_reference() {
        for var in VARS {
            for (sfy, away) in [(true, 20i64), (false, 20), (true, 500), (false, 500)] {
                let f = Fee { vr: 100_000, rf: (ID0 as i64 - if sfy { away } else { -away }) as u32, ..FEE };
                let ids: Vec<_> = (1..=30).map(|n| (n, BIG)).collect();
                let (m, p, pl) = pair(var, f, ID0, &side(sfy, &ids, BIG));
                let i = !sfy as usize;
                let at = |j: i64| rate(f, (ID0 as i64 - if sfy { j } else { -j }) as u32, sfy);
                let (r0, rmax) = (at(0), (0..=away + 10).map(at).fold(0.0, f64::max));
                let x = x1(&p, &m, &pl, i);
                let s = bound(&p, &m, &pl, i, x);
                close(s, rmax, 1e-9);
                // the exact rate of the next bin alone is below what the quote later reaches when the fee falls steeply
                let beyond = (0..=30).map(|e| ten(e)).any(|d| q(&p, &m, &pl, i, x + d).is_some_and(|y| to_f64(y - q(&p, &m, &pl, i, x).unwrap()) > r0 * to_f64(d) * (1.0 + 1e-9) + 8.0));
                println!("{var:?} sfy {sfy} reference {away} bins away: rate now {r0:.6} largest {rmax:.6} slope {s:.6} quote beats the next bin's rate: {beyond}");
                assert_eq!(beyond, rmax > r0 * (1.0 + 1e-6), "{var:?} {sfy} {away}");
                // the active bin drained exactly: the bound is over the bins after it
                let xb = drain(&p, &m, &pl, i);
                close(bound(&p, &m, &pl, i, xb), (1..=away + 10).map(at).fold(0.0, f64::max), 1e-9);
                close(bound(&p, &m, &pl, i, xb - U256::from(1u8)), rmax, 1e-9);
            }
        }
    }

    /// Everywhere on a multi-bin curve: the slope bounds the later increments, and is the bin's rate inside a bin.
    #[test]
    fn sweep() {
        for var in VARS {
            for (sfy, toward) in [(true, false), (false, false), (true, true), (false, true)] {
                let f = if toward { Fee { vr: 100_000, rf: if sfy { ID0 - 20 } else { ID0 + 20 }, ..FEE } } else { FEE };
                let ids: Vec<_> = (1..=8).map(|n| (n, BIG * n as u128)).collect();
                let (m, p, pl) = pair(var, f, ID0, &side(sfy, &ids, BIG));
                let i = !sfy as usize;
                for e in 3..26 {
                    for k in [1u64, 3, 7] {
                        let x = ten(e) * U256::from(k);
                        let Some(s) = sl(&p, &m, &pl, i, x) else { continue };
                        bound(&p, &m, &pl, i, x);
                        let (a, b) = (walk(&p, &m, &pl, i, 1 - i, x).unwrap().0, walk(&p, &m, &pl, i, 1 - i, x + ten(15)));
                        if !toward && !a.exact && b.is_some_and(|b| b.0.id == a.id && b.0.left.is_zero()) {
                            close(s, fd(&p, &m, &pl, i, x), 1e-9);
                        }
                    }
                }
            }
        }
    }

    fn eval((c, r, b, k): (f64, f64, f64, f64), x: U256) -> f64 {
        up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k)
    }

    /// The proven curve against the exact swap: every var, both directions, base-only and rising/falling variable fees,
    /// three bin steps, random liquidity over 12 decades, inputs from 1 unit to 2^128 plus the neighbours of every drain point.
    #[test]
    fn curve_bounds_every_output() {
        let (mut n, mut worst, mut seed) = (0u64, 0.0f64, 12345u64);
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                for (bs, base, vfc, toward) in [(25u16, 5000u64, 120_000u64, false), (25, 5000, 120_000, true), (1, 0, 0, false), (100, 1000, 500_000, true), (10, 800, 3_000_000, true)] {
                    for case in 0..3 {
                        let rf = if toward { if sfy { ID0 - 7 } else { ID0 + 7 } } else { ID0 };
                        let f = Fee { bs, base, vfc, max: 350_000, va: 0, vr: if toward { 100_000 } else { 0 }, rf };
                        let ids: Vec<_> = (1..=1 + case * 6).map(|k| (k + rnd() as u32 % 3, 10u128.pow(10 + rnd() as u32 % 12) * (1 + rnd() as u128 % 9))).collect();
                        let mut ids = ids;
                        ids.sort();
                        ids.dedup_by_key(|v| v.0);
                        let (m, p, pl) = pair(var, f, ID0, &side(sfy, &ids, 10u128.pow(12 + rnd() as u32 % 12)));
                        let cv = curve(&p, &m, &pl, i, 1 - i).expect("curve");
                        assert!(cv.0 == 0.0 && cv.1 > 0.0 && cv.2 >= 0.0 && cv.3 > 0.0, "{cv:?}");
                        let mut xs: Vec<U256> = (0..).map(|t| 1.05f64.powi(t)).take_while(|&x| x < 3e38).map(|x| U256::from(x as u128)).collect();
                        let xb = drain(&p, &m, &pl, i);
                        xs.extend([xb - U256::from(1u8), xb, xb + U256::from(1u8)]);
                        for x in xs {
                            let Some(y) = quote(&p, &m, &pl, i, 1 - i, x) else { continue };
                            let h = eval(cv, x);
                            assert!(fup(y) <= h, "{var:?} sfy {sfy} {bs} {base} case {case} x {x}: out {y} above {h} {cv:?}");
                            if !y.is_zero() {
                                worst = worst.max(to_f64(y) / h);
                            }
                            n += 1;
                        }
                    }
                }
            }
        }
        println!("{n} outputs under the bound, closest ratio out/bound {worst}");
    }

    /// `pieces` on the hull line's fixtures, 1, 2 and 6 segments held: every quote (rounded up, at its input rounded
    /// down) lies under the pieces' line of every slope tried (the constant plus, per piece of rate r up to k,
    /// k (1 - d / r) where r is above the slope d).
    #[test]
    fn pieces_bound_every_output() {
        let (mut n, mut seed, mut tight) = (0u64, 4242u64, 0f64);
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                for (bs, base, vfc) in [(25u16, 5000u64, 120_000u64), (1, 0, 0), (100, 1000, 500_000)] {
                    for case in 0..4 {
                        let f = Fee { bs, base, vfc, max: 350_000, va: 0, vr: 0, rf: ID0 };
                        let mut ids: Vec<_> = (1..=1 + case * 3).map(|k| (k + rnd() as u32 % 3, 10u128.pow(10 + rnd() as u32 % 12) * (1 + rnd() as u128 % 9))).collect();
                        ids.sort();
                        ids.dedup_by_key(|v| v.0);
                        let (m, p, pl) = pair(var, f, ID0, &side(sfy, &ids, 10u128.pow(12 + rnd() as u32 % 12)));
                        let outs: Vec<(f64, f64)> = (0..).map(|t| 1.1f64.powi(t)).take_while(|&x| x < 3e38).filter_map(|x| quote(&p, &m, &pl, i, 1 - i, U256::from(x as u128)).map(|y| (fdn(U256::from(x as u128)), fup(y)))).collect();
                        for held in [1, 2, 6] {
                            let (c, v) = pieces(&p, &m, &pl, i, 1 - i, held).expect("pieces");
                            for d in v.iter().flat_map(|q| [1.0, 0.999, 0.5, 0.01].map(|g| q[0] * g)).chain([0.0]) {
                                let a = v.iter().filter(|q| q[0] > d).fold(c, |a, q| up(a + up(q[2] * up(1.0 - dn(d / q[0])))));
                                for &(x, y) in &outs {
                                    let l = up(a + up(d * x));
                                    assert!(y <= l, "{var:?} {sfy} held {held} slope {d}: {y} above {a} + {d} x at {x}");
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
        }
        println!("{n} outputs under their pieces' lines, closest ratio {tight}");
        assert!(n > 100_000);
    }

    /// The hull line against the exact swap: every var, both directions, base-only and variable fees, random liquidity; each
    /// reference input's line bounds the quote at every input, and the hull of a concave walk is the walk.
    #[test]
    fn hull_line_bounds_every_output() {
        let (mut n, mut seed) = (0u64, 777u64);
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                for (bs, base, vfc) in [(25u16, 5000u64, 120_000u64), (1, 0, 0), (100, 1000, 500_000)] {
                    for case in 0..4 {
                        let f = Fee { bs, base, vfc, max: 350_000, va: 0, vr: 0, rf: ID0 };
                        let mut ids: Vec<_> = (1..=1 + case * 3).map(|k| (k + rnd() as u32 % 3, 10u128.pow(10 + rnd() as u32 % 12) * (1 + rnd() as u128 % 9))).collect();
                        ids.sort();
                        ids.dedup_by_key(|v| v.0);
                        let (m, p, pl) = pair(var, f, ID0, &side(sfy, &ids, 10u128.pow(12 + rnd() as u32 % 12)));
                        let xs: Vec<U256> = (0..).map(|t| 1.1f64.powi(t)).take_while(|&x| x < 3e38).map(|x| U256::from(x as u128)).collect();
                        for rx in xs.iter().step_by(7) {
                            let (a, d) = line(&p, &m, &pl, i, 1 - i, fup(*rx)).expect("line");
                            for &x in &xs {
                                if let Some(y) = quote(&p, &m, &pl, i, 1 - i, x) {
                                    assert!(fdn(y) <= up(a + up(d * fup(x))), "{var:?} {sfy} ref {rx} x {x}: {y} above {a} + {d} x");
                                    n += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        println!("{n} outputs under a hull line");
        // a convex kink (rising slopes) is deleted by the hull: the line through the end points bounds the middle knot
        let (a, d) = hull_line(&[(1.0, 10.0), (2.0, 20.0), (10.0, 30.0)], 5.0).unwrap();
        assert!(a + d * 10.0 >= 1.0 && a + d * 20.0 >= 2.0 && a + d * 30.0 >= 10.0 && a >= 0.0 && d < 0.34, "{a} {d}");
    }

    /// One bin: exact drain point meets the cap, and the curve is not looser than r (1.001 above the bin's slope).
    #[test]
    fn curve_single_bin_witness() {
        for var in VARS {
            for sfy in [true, false] {
                let i = !sfy as usize;
                let f = Fee { vfc: 0, ..FEE };
                let (m, p, pl) = pair(var, f, ID0, &side(sfy, &[], BIG));
                let (c, r, b, k) = curve(&p, &m, &pl, i, 1 - i).unwrap();
                let a = rate(f, ID0, sfy);
                assert!(k >= BIG as f64 && k < BIG as f64 * 1.000001 && r >= a && r < a * 1.0011 && b > 0.0 && c == 0.0, "{var:?} {sfy}: {r} {b} {k}");
                let xb = drain(&p, &m, &pl, i);
                assert_eq!(quote(&p, &m, &pl, i, 1 - i, xb), Some(U256::from(BIG)));
            }
        }
        // no liquidity in the direction: nothing to bound
        let (m, p, pl) = pair(Var::V22, FEE, ID0, &[(ID0, BIG, 0)]);
        assert!(curve(&p, &m, &pl, 0, 1).is_none() && curve(&p, &m, &pl, 0, 0).is_none());
    }
}
