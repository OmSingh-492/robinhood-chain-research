use alloy_primitives::{Address, B256, U256};
use alloy_primitives::{I256, keccak256, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256;      // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64;    // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind { Ng2, Tc20, Tc41, Ng3, Ng3w, V3, Old2, Old3 }

#[derive(Debug)]
pub struct Params { kind: Kind, pre: [U256; 3] }

/// What a swap prices against, kept for `slope`: the scaled reserves with the input added, D, ANN (A for v3), gamma, the xp units per
/// base unit of each coin, and the fee words [mid, out, fee_gamma].
#[derive(Default)]
struct Sw { xp: Vec<U256>, d: U256, ann: U256, gam: U256, sc: Vec<f64>, fee: [U256; 3] }

type Q<T> = Option<T>;
// Fixed decimal scales in the Vyper math. All powers through 48 fit signed and unsigned U256.
const DECIMAL_SCALES: [U256; 49] = {
    let mut scales = [U256::ONE; 49];
    let mut i = 1;
    while i < scales.len() {
        scales[i] = scales[i - 1].wrapping_mul(uint!(10_U256));
        i += 1;
    }
    scales
};

#[inline]
fn e(n: u32) -> U256 {
    match DECIMAL_SCALES.get(n as usize) {
        Some(&scale) => scale,
        None => U256::from(10u8).pow(U256::from(n)),
    }
}
fn u(n: u64) -> U256 { U256::from(n) }
fn sl(s: &dyn State, a: Address, k: u64) -> U256 { s.slot(a, B256::from(U256::from(k).to_be_bytes::<32>())) }
fn sel(sig: &str) -> Vec<u8> { keccak256(sig.as_bytes())[..4].to_vec() }
fn word(b: &[u8], k: usize) -> U256 { U256::from_be_slice(&b[32 * k..32 * k + 32]) }
fn to_f64(v: U256) -> f64 { v.as_limbs().iter().rev().fold(0f64, |acc, &l| acc * 18446744073709551616f64 + l as f64) }
fn ifrom(x: U256) -> Q<I256> { I256::try_from(x).ok() }
fn ufrom(x: I256) -> Q<U256> { U256::try_from(x).ok() }
#[inline]
fn ie(n: usize) -> I256 {
    match DECIMAL_SCALES.get(n) {
        Some(&scale) => I256::from_raw(scale),
        None => I256::exp10(n),
    }
}
fn ii(x: i64) -> I256 { I256::try_from(x).unwrap() }
fn two() -> U256 { u(2) }
const M64: u64 = u64::MAX;
const M128: u128 = u128::MAX;

// ---------------- Vyper integer helpers shared by the Curve crypto math ----------------

/// Integer sqrt (floor), exact like Vyper's isqrt builtin.
fn isqrt(x: U256) -> U256 {
    if x.is_zero() {
        return U256::ZERO;
    }
    let mut r = U256::from(1u8) << ((x.bit_len() + 1) / 2);
    loop {
        let n = (r + x / r) >> 1usize;
        if n >= r {
            return r;
        }
        r = n;
    }
}

/// `_snekmate_log_2(x, False)`: floor(log2(x)), 0 for x == 0.
fn log2(x: U256) -> u64 {
    if x.is_zero() { 0 } else { 255 - x.leading_zeros() as u64 }
}

const CBRT_SCALE_LIMIT: U256 = uint!(115792089237316195423570985008687907853269_U256);

fn cbrt_seed(log2_value: u64) -> U256 {
    let base = U256::ONE << (log2_value / 3) as usize;
    match log2_value % 3 {
        0 => base,
        1 => base * u(1260) / u(1000),
        _ => base * u(1_587_600) / u(1_000_000),
    }
}

/// `_cbrt` of the Curve math contracts: Newton from a log2-based guess, 7 unrolled steps, Vyper unsafe ops.
fn cbrt(x: U256) -> Q<U256> {
    let c = CBRT_SCALE_LIMIT;
    let xx = if x >= c * e(18) {
        x
    } else if x >= c {
        x.wrapping_mul(e(18))
    } else {
        x.wrapping_mul(e(36))
    };
    let mut a = cbrt_seed(log2(xx));
    for _ in 0..7 {
        let q = xx.checked_div(a.wrapping_mul(a))?;
        a = a.wrapping_mul(two()).wrapping_add(q) / u(3);
    }
    if x >= c * e(18) {
        a = a.wrapping_mul(e(12));
    } else if x >= c {
        a = a.wrapping_mul(e(6));
    }
    Some(a)
}

// ---------------- 2-coin crypto math (CurveTwocryptoMathOptimized, Vyper 0.3.10) ----------------

fn two_newton_y(ann: U256, gamma: U256, x: [U256; 2], d: U256, i: usize, lim: U256, old: bool) -> Q<U256> {
    let xj = x[1 - i];
    let mut y = d.checked_mul(d)?.checked_div(xj.checked_mul(u(4))?)?;
    let k0i = e(18).checked_mul(two())?.checked_mul(xj)?.checked_div(d)?;
    if old {
        if k0i < e(16) * two() || k0i > e(20) * two() {
            return None;
        }
    } else if k0i < e(36).checked_div(lim)? || k0i > lim {
        return None;
    }
    let conv = (xj / e(14)).max(d / e(14)).max(u(100));
    for _ in 0..255 {
        let yp = y;
        let k0 = k0i.checked_mul(y)?.checked_mul(two())?.checked_div(d)?;
        let s = xj.checked_add(y)?;
        let mut g1k0 = gamma.checked_add(e(18))?;
        g1k0 = if g1k0 > k0 { g1k0.checked_sub(k0)?.checked_add(u(1))? } else { k0.checked_sub(g1k0)?.checked_add(u(1))? };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g1k0)?.checked_div(gamma)?
            .checked_mul(g1k0)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = e(18).checked_add(e(18).checked_mul(two())?.checked_mul(k0)?.checked_div(g1k0)?)?;
        let mut yfp = e(18).checked_mul(y)?.checked_add(s.checked_mul(mul2)?)?.checked_add(mul1)?;
        let dyfp = d.checked_mul(mul2)?;
        if yfp < dyfp {
            y = yp.checked_div(two())?;
            continue;
        }
        yfp = yfp.checked_sub(dyfp)?;
        let fprime = yfp.checked_div(y)?;
        let mut y_minus = mul1.checked_div(fprime)?;
        let y_plus = yfp.checked_add(e(18).checked_mul(d)?)?.checked_div(fprime)?.checked_add(y_minus.checked_mul(e(18))?.checked_div(k0)?)?;
        y_minus = y_minus.checked_add(e(18).checked_mul(s)?.checked_div(fprime)?)?;
        y = if y_plus < y_minus { yp.checked_div(two())? } else { y_plus - y_minus };
        let diff = if y > yp { y - yp } else { yp - y };
        if diff < conv.max(y / e(14)) {
            return Some(y);
        }
    }
    None
}

/// `get_y(ANN, gamma, x, D, i)` of the 2-coin math: closed-form cubic with a Newton fallback. Returns [y, K0].
fn two_get_y(ann: U256, gamma: U256, x: [U256; 2], d0: U256, i: usize, old: bool) -> Q<[U256; 2]> {
    if !(ann > u(3999) && ann < u(40_000_001)) || !(gamma > u(9_999_999_999) && gamma < if old { u(2_000_000_000_000_001) } else { u(199_000_000_000_000_001) }) {
        return None;
    }
    if !(d0 > e(17) - u(1) && d0 < e(33) + u(1)) {
        return None;
    }
    let mut lim = e(20);
    if gamma > u(20_000_000_000_000_000) {
        lim = lim.checked_mul(u(20_000_000_000_000_000))?.checked_div(gamma)?;
    }
    let lim_s = ifrom(lim)?;
    let (ann_s, gam_s, dv) = (ifrom(ann)?, ifrom(gamma)?, ifrom(d0)?);
    let xj = ifrom(x[1 - i])?;
    let gamma2 = gam_s.wrapping_mul(gam_s);
    let _y0 = dv.checked_pow(two())?.checked_div(xj.checked_mul(ii(4))?)?;
    let k0i = ie(18).checked_mul(ii(2))?.checked_mul(xj)?.checked_div(dv)?;
    if old {
        if k0i < ie(16) * ii(2) || k0i > ie(20) * ii(2) {
            return None;
        }
    } else if k0i < ie(36).checked_div(lim_s)? || k0i > lim_s {
        return None;
    }
    let ann_gamma2 = ann_s.checked_mul(gamma2)?;
    let a = ie(32);
    let b = dv.checked_mul(ann_gamma2)?.checked_div(ii(400_000_000))?.checked_div(xj)?
        .checked_sub(ie(32).checked_mul(ii(3))?)?
        .checked_sub(ii(2).wrapping_mul(gam_s).wrapping_mul(ie(14)))?;
    let c = ie(32).checked_mul(ii(3))?
        .checked_add(ii(4).wrapping_mul(gam_s).wrapping_mul(ie(14)))?
        .checked_add(gamma2.checked_div(ii(10000))?)?
        .checked_add(ann_gamma2.wrapping_mul(ii(4)).checked_div(ii(400_000_000))?.checked_mul(xj)?.checked_div(dv)?)?
        .checked_sub(ann_gamma2.wrapping_mul(ii(4)).checked_div(ii(400_000_000))?)?;
    let mut d = ie(18).wrapping_add(gam_s).checked_pow(two())?.checked_div(ii(10000))?.checked_neg()?;
    let delta0 = ii(3).checked_mul(a)?.checked_mul(c)?.checked_div(b)?.checked_sub(b)?;
    let delta1 = ii(3).checked_mul(delta0)?.checked_add(b)?
        .checked_sub(ii(27).checked_mul(a.checked_pow(two())?)?.checked_div(b)?.checked_mul(d)?.checked_div(b)?)?;
    let threshold = delta0.checked_abs()?.min(delta1.checked_abs()?).min(a);
    let divider = [
        (ie(48), ie(30)), (ie(46), ie(28)), (ie(44), ie(26)), (ie(42), ie(24)), (ie(40), ie(22)),
        (ie(38), ie(20)), (ie(36), ie(18)), (ie(34), ie(16)), (ie(32), ie(14)), (ie(30), ie(12)),
        (ie(28), ie(10)), (ie(26), ie(8)), (ie(24), ie(6)), (ie(20), ii(100)),
    ]
    .iter()
    .find(|(t, _)| threshold > *t)
    .map(|(_, v)| *v)
    .unwrap_or(ii(1));
    let a = a.wrapping_div(divider);
    let b = b.wrapping_div(divider);
    let c = c.wrapping_div(divider);
    d = d.wrapping_div(divider);
    let delta0 = a.wrapping_mul(ii(3)).wrapping_mul(c).checked_div(b)?.checked_sub(b)?;
    let delta1 = ii(3).checked_mul(delta0)?.checked_add(b)?
        .checked_sub(a.checked_pow(two())?.wrapping_mul(ii(27)).checked_div(b)?.wrapping_mul(d).checked_div(b)?)?;
    let sqrt_arg = delta1.checked_pow(two())?
        .checked_add(ii(4).checked_mul(delta0.checked_pow(two())?)?.checked_div(b)?.wrapping_mul(delta0))?;
    if sqrt_arg <= I256::ZERO {
        return Some([two_newton_y(ann, gamma, x, d0, i, lim, old)?, U256::ZERO]);
    }
    let sqrt_val = ifrom(isqrt(ufrom(sqrt_arg)?))?;
    let b_cbrt = if b > I256::ZERO { ifrom(cbrt(ufrom(b)?)?)? } else { ifrom(cbrt(ufrom(b.checked_neg()?)?)?)?.checked_neg()? };
    let second = if delta1 > I256::ZERO {
        ifrom(cbrt(ufrom(delta1.wrapping_add(sqrt_val))? / two())?)?
    } else {
        ifrom(cbrt(ufrom(sqrt_val.wrapping_sub(delta1))? / two())?)?.checked_neg()?
    };
    let c1 = b_cbrt.checked_pow(two())?.wrapping_div(ie(18)).wrapping_mul(second).wrapping_div(ie(18));
    let root = ie(18).wrapping_mul(c1).checked_sub(ie(18).wrapping_mul(b))?
        .checked_sub(ie(18).wrapping_mul(b).checked_div(c1)?.checked_mul(delta0)?)?
        .checked_div(ii(3).wrapping_mul(a))?;
    let y0 = ufrom(dv.checked_pow(two())?.checked_div(xj)?.wrapping_mul(root).wrapping_div(ii(4)).wrapping_div(ie(18)))?;
    let root_u = ufrom(root)?;
    let frac = y0.checked_mul(e(18))?.checked_div(d0)?;
    let ok = if old { frac >= e(16) - u(1) && frac < e(20) + u(1) } else { frac >= e(36).checked_div(two())?.checked_div(lim)? && frac <= lim / two() };
    if !ok {
        return None;
    }
    Some([y0, root_u])
}

/// `newton_D(ANN, gamma, x_unsorted, K0_prev)` of the 2-coin math (used during A/gamma ramps only).
fn two_newton_d(ann: U256, gamma: U256, xu: [U256; 2], k0_prev: U256, old: bool) -> Q<U256> {
    if !(ann > u(3999) && ann < u(40_000_001)) || !(gamma > u(9_999_999_999) && gamma < if old { u(2_000_000_000_000_001) } else { u(199_000_000_000_000_001) }) {
        return None;
    }
    let x = if xu[0] < xu[1] { [xu[1], xu[0]] } else { xu };
    if !(x[0] > e(9) - u(1) && x[0] < e(33) + u(1)) {
        return None;
    }
    if x[1].checked_mul(e(18))?.checked_div(x[0])? <= e(14) - u(1) {
        return None;
    }
    let s = x[0].wrapping_add(x[1]);
    let mut d = if k0_prev.is_zero() {
        two() * isqrt(x[0].wrapping_mul(x[1]))
    } else {
        let r = isqrt(u(4).wrapping_mul(x[0]).wrapping_mul(x[1]).wrapping_div(k0_prev).wrapping_mul(e(18)));
        if s < r { s } else { r }
    };
    let g1k0_base = gamma.checked_add(e(18))?;
    for _ in 0..255 {
        let dp = d;
        if d.is_zero() {
            return None;
        }
        let k0 = e(18).checked_mul(u(4))?.checked_mul(x[0])?.checked_div(d)?.checked_mul(x[1])?.checked_div(d)?;
        let mut g = g1k0_base;
        g = if g > k0 { g.wrapping_sub(k0).wrapping_add(u(1)) } else { k0.wrapping_sub(g).wrapping_add(u(1)) };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g)?.checked_div(gamma)?
            .checked_mul(g)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = e(18).checked_mul(u(4))?.checked_mul(k0)?.checked_div(g)?;
        let neg = s.checked_add(s.checked_mul(mul2)?.checked_div(e(18))?)?
            .checked_add(mul1.checked_mul(two())?.checked_div(k0)?)?
            .checked_sub(mul2.checked_mul(d)?.checked_div(e(18))?)?;
        let d_plus = d.checked_mul(neg.checked_add(s)?)?.checked_div(neg)?;
        let mut d_minus = d.checked_mul(d)?.checked_div(neg)?;
        if e(18) > k0 {
            let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?.checked_mul(e(18).wrapping_sub(k0))?.checked_div(k0)?;
            d_minus = d_minus.checked_add(t)?;
        } else {
            let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?.checked_mul(k0.wrapping_sub(e(18)))?.checked_div(k0)?;
            d_minus = d_minus.checked_sub(t)?;
        }
        d = if d_plus > d_minus { d_plus - d_minus } else { (d_minus - d_plus) / two() };
        let diff = if d > dp { d - dp } else { dp - d };
        if diff.checked_mul(e(14))? < e(16).max(d) {
            for xk in x {
                let frac = xk.checked_mul(e(18))?.checked_div(d)?;
                let ok = if old { frac >= e(16) - u(1) && frac < e(20) + u(1) } else { frac > e(16) / two() - u(1) && frac < e(20) / two() + u(1) };
                if !ok {
                    return None;
                }
            }
            return Some(d);
        }
    }
    None
}

// ---------------- Pool-level pieces shared by the twocrypto-ng family ----------------

/// `_A_gamma()` of the NG pools: (A << 128 | gamma) with a linear ramp from `initial_*` to `future_*`.
/// Slots: (initial_A_gamma, initial_A_gamma_time, future_A_gamma, future_A_gamma_time).
fn ng_a_gamma(s: &dyn State, a: Address, ts: U256, slots: [u64; 4]) -> Q<(U256, U256)> {
    let mut t1 = sl(s, a, slots[3]);
    let ag1 = sl(s, a, slots[2]);
    let mask = (U256::from(1u8) << 128usize) - U256::from(1u8);
    let mut g1 = ag1 & mask;
    let mut a1 = ag1 >> 128usize;
    if ts < t1 {
        let ag0 = sl(s, a, slots[0]);
        let mut t0 = sl(s, a, slots[1]);
        t1 = t1.checked_sub(t0)?;
        t0 = ts.checked_sub(t0)?;
        let t2 = t1.checked_sub(t0)?;
        a1 = (ag0 >> 128usize).checked_mul(t2)?.checked_add(a1.checked_mul(t0)?)?.checked_div(t1)?;
        g1 = (ag0 & mask).checked_mul(t2)?.checked_add(g1.checked_mul(t0)?)?.checked_div(t1)?;
    }
    Some((a1, g1))
}

/// `_fee(xp)` of the 2-coin pools: packed (mid, out, gamma) fee params applied to the scaled reserves.
fn ng2_fee(xp: [U256; 2], pf: U256) -> Q<U256> {
    fee2(xp, pf & u(M64), pf >> 128usize & u(M64), pf >> 64usize & u(M64))
}

/// Storage slots of the twocrypto-ng family. v2.0.0 (`old`) packs two timestamps in `last_timestamp`, keeps an xcp oracle (`xo` = [cached_xcp_oracle,
/// last_xcp, xcp_ma_time]) and runs the pre-2.1 math bounds.
#[derive(Clone, Copy)]
struct Lay2 { ps: u64, oracle: u64, lastp: u64, ts: u64, ag: [u64; 4], bal: u64, d: u64, xcp: u64, vp: u64, rebal: u64, fee: u64, supply: u64, old: bool, xo: [u64; 3], v41: bool }
const LAY_NG2: Lay2 = Lay2 { ps: 1, oracle: 2, lastp: 3, ts: 4, ag: [5, 6, 7, 8], bal: 9, d: 11, xcp: 12, vp: 14, rebal: 15, fee: 16, supply: 21, old: false, xo: [0; 3], v41: false };
const LAY_TC20: Lay2 = Lay2 { ps: 1, oracle: 2, lastp: 4, ts: 5, ag: [8, 9, 10, 11], bal: 12, d: 14, xcp: 15, vp: 17, rebal: 18, fee: 19, supply: 24, old: true, xo: [3, 6, 7], v41: false };
/// Twocrypto.vy 0.4.1 (contracts/testing): no lock slot (Vyper 0.4 transient), donation shares at 8..11, new fee blend and tweak_price.
const LAY_TC41: Lay2 = Lay2 { ps: 0, oracle: 1, lastp: 2, ts: 3, ag: [4, 5, 6, 7], bal: 12, d: 14, xcp: 15, vp: 17, rebal: 18, fee: 19, supply: 24, old: false, xo: [8, 10, 11], v41: true };

/// Twocrypto.vy 0.4.1 runs on a stableswap MATH (v0.1.0, `get_y` returns K0 = 0): same functions as the `VIEW` pools.
fn nd2(lay: Lay2, ann: U256, gam: U256, x: [U256; 2], k0: U256) -> Q<U256> {
    if lay.v41 { v3_d_raw(ann, x) } else { two_newton_d(ann, gam, x, k0, lay.old) }
}

/// `exchange` of twocrypto-ng (`_exchange` = Views2.get_dy for the amounts), then the reverts of `tweak_price`.
fn ng2_dy(s: &dyn State, a: Address, pre: &[U256; 3], lay: Lay2, i: usize, j: usize, dx: U256, w: &mut Sw) -> Q<U256> {
    if i == j || i > 1 || j > 1 || dx.is_zero() {
        return None;
    }
    let ts = u(s.timestamp());
    let ps = sl(s, a, lay.ps);
    let bal = [sl(s, a, lay.bal), sl(s, a, lay.bal + 1)];
    let (ann, gam) = ng_a_gamma(s, a, ts, lay.ag)?;
    let mut d = sl(s, a, lay.d);
    if sl(s, a, lay.ag[3]) > ts {
        let xs = [bal[0].checked_mul(pre[0])?, bal[1].checked_mul(ps)?.checked_mul(pre[1])?.checked_div(e(18))?];
        d = nd2(lay, ann, gam, xs, U256::ZERO)?;
    }
    let mut b2 = bal;
    b2[i] = b2[i].checked_add(dx)?;
    let mut xp = [b2[0].checked_mul(pre[0])?, b2[1].checked_mul(ps)?.checked_mul(pre[1])?.checked_div(e(18))?];
    *w = Sw { xp: xp.to_vec(), d, ann, gam, sc: vec![to_f64(pre[0]), to_f64(ps) * to_f64(pre[1]) / 1e18], fee: unpack3(sl(s, a, lay.fee)) };
    let yo = if lay.v41 { [v3_get_y(ann, xp, d, j)?, U256::ZERO] } else { two_get_y(ann, gam, xp, d, j, lay.old)? };
    let pre_xp = xp;
    let mut dy = xp[j].checked_sub(yo[0])?.checked_sub(u(1))?;
    xp[j] = yo[0];
    if j > 0 {
        dy = dy.checked_mul(e(18))?.checked_div(ps)?;
    }
    dy = dy.checked_div(pre[j])?;
    let fee = if lay.v41 { fee41(xp, sl(s, a, lay.fee))? } else { ng2_fee(xp, sl(s, a, lay.fee))? };
    let out = dy.checked_sub(fee.checked_mul(dy)?.checked_div(e(10))?)?;
    // exchange(): post-trade vector, then tweak_price runs newton_D(K0 = get_y's K0) on it
    let mut post = pre_xp;
    let yj = bal[j].checked_sub(out)?.checked_mul(pre[j])?;
    post[j] = if j > 0 { yj.checked_mul(ps)?.checked_div(e(18))? } else { yj };
    let d_post = nd2(lay, ann, gam, post, yo[1])?;
    if lay.v41 { tw41(s, a, lay, ts, ann, gam, post, d_post, ps)? } else { tw2(s, a, lay, ts, ann, gam, post, d_post, ps)? }
    Some(out)
}

/// Twocrypto.vy 0.4.1 `_fee`: B = gamma B / (gamma B / 1e18 + 1e18 - B), no clamp.
fn fee41(xp: [U256; 2], pf: U256) -> Q<U256> {
    let (mid, out, g) = (pf >> 128usize & u(M64), pf >> 64usize & u(M64), pf & u(M64));
    let sum = xp[0].checked_add(xp[1])?;
    let mut b = e(18).checked_mul(u(4))?.checked_mul(xp[0])?.checked_div(sum)?.checked_mul(xp[1])?.checked_div(sum)?;
    let gb = g.checked_mul(b)?;
    b = gb.checked_div(gb.wrapping_div(e(18)).checked_add(e(18))?.checked_sub(b)?)?;
    mid.checked_mul(b)?.checked_add(out.checked_mul(e(18).checked_sub(b)?)?)?.checked_div(e(18))
}

/// Twocrypto.vy 0.4.1 `tweak_price` after `exchange`: reverts only (oracle EMA, donation shares, "virtual price decreased", "negative donation",
/// the rebalance branch with its newton_D and "threshold supply must shrink").
fn tw41(s: &dyn State, a: Address, lay: Lay2, ts: U256, ann: U256, gam: U256, post: [U256; 2], d: U256, ps: U256) -> Q<()> {
    let rb = unpack3(sl(s, a, lay.rebal));
    let last_ts = sl(s, a, lay.ts);
    let mut oracle = sl(s, a, lay.oracle);
    if last_ts < ts {
        let alpha = wad_exp(-ifrom(ts.checked_sub(last_ts)?.checked_mul(e(18))?.checked_div(rb[2])?)?)?;
        oracle = sl(s, a, lay.lastp).min(ps.checked_mul(two())?).checked_mul(e(18).checked_sub(alpha)?)?
            .checked_add(oracle.checked_mul(alpha)?)?.wrapping_div(e(18));
    }
    ss_get_p(post, d, ann)?;
    let total = sl(s, a, lay.supply);
    let (dur, release, shares) = (sl(s, a, lay.xo[0]), sl(s, a, lay.xo[1]), sl(s, a, lay.xo[2]));
    let donation = shares.min(shares.checked_mul(ts.checked_sub(release)?)?.checked_div(dur)?);
    let locked = total.checked_sub(donation)?;
    let old_vp = sl(s, a, lay.vp);
    let xcp = xcp_of(d, ps)?;
    let (mut vp, mut xcp_profit) = (e(18), e(18));
    if !old_vp.is_zero() {
        vp = e(18).checked_mul(xcp)?.checked_div(total)?;
        if vp < old_vp && !(sl(s, a, lay.ag[3]) > ts) {
            return None;
        }
        xcp_profit = sl(s, a, lay.xcp).checked_add(vp)?.checked_sub(old_vp)?;
    }
    let threshold = e(18).checked_add(xcp_profit.checked_sub(e(18))? / two())?;
    let boosted = e(18).checked_mul(xcp)?.checked_div(locked)?;
    if boosted < vp {
        return None;
    }
    if boosted > threshold.checked_add(rb[0])? {
        let mut norm = oracle.wrapping_mul(e(18)).checked_div(ps)?;
        norm = if norm > e(18) { norm - e(18) } else { e(18) - norm };
        let step = rb[1].max(norm / u(5));
        if norm > step {
            let p_new = ps.checked_mul(norm - step)?.checked_add(step.checked_mul(oracle)?)?.checked_div(norm)?;
            let xs2 = [post[0], post[1].checked_mul(p_new)?.checked_div(ps)?];
            let d2 = v3_d_raw(ann, xs2)?;
            let new_vp = e(18).checked_mul(xcp_of(d2, p_new)?)?.checked_div(total)?;
            if new_vp < threshold {
                let tsupply = e(18).checked_mul(xcp_of(d2, p_new)?)?.checked_div(threshold)?;
                if tsupply >= total {
                    return None;
                }
            }
        }
    }
    Some(())
}

/// twocrypto-ng `tweak_price(A_gamma, post, 0, K0)` after `exchange`: reverts only (see `tw3`). Its get_p has no pack
/// assert and its only revert, the D bound, is checked here, so the price itself is not computed.
fn tw2(s: &dyn State, a: Address, lay: Lay2, ts: U256, ann: U256, gam: U256, post: [U256; 2], d: U256, ps: U256) -> Q<()> {
    let rb = unpack3(sl(s, a, lay.rebal));
    let packed_ts = sl(s, a, lay.ts);
    let last_ts = if lay.old { packed_ts & U256::from(M128) } else { packed_ts };
    let mut oracle = sl(s, a, lay.oracle);
    let last_p = sl(s, a, lay.lastp);
    let supply = sl(s, a, lay.supply);
    let (old_vp, old_xp) = (sl(s, a, lay.vp), sl(s, a, lay.xcp));
    if last_ts < ts {
        let alpha = wad_exp(-ifrom(ts.checked_sub(last_ts)?.checked_mul(e(18))?.checked_div(rb[2])?)?)?;
        oracle = last_p.min(ps.checked_mul(two())?).checked_mul(e(18).checked_sub(alpha)?)?
            .checked_add(oracle.checked_mul(alpha)?)?.wrapping_div(e(18));
    }
    if lay.old && (packed_ts >> 128usize) < ts {
        // xcp oracle upkeep (v2.0.0): its checked arithmetic is the only thing in it that can revert
        let alpha = wad_exp(-ifrom(ts.checked_sub(packed_ts >> 128usize)?.checked_mul(e(18))?.wrapping_div(sl(s, a, lay.xo[2])))?)?;
        sl(s, a, lay.xo[1]).checked_mul(e(18).checked_sub(alpha)?)?.checked_add(sl(s, a, lay.xo[0]).checked_mul(alpha)?)?;
    }
    if !(d > e(17) - u(1) && d < e(33) + u(1)) {
        return None;
    }
    let xs = [d / u(2), e(18).checked_mul(d)?.checked_div(u(2).checked_mul(ps)?)?];
    let (mut vp, mut xcp_profit) = (e(18), e(18));
    if !old_vp.is_zero() {
        vp = e(18).checked_mul(isqrt(xs[0].checked_mul(xs[1])?))?.checked_div(supply)?;
        xcp_profit = old_xp.checked_mul(vp)?.wrapping_div(old_vp);
        if sl(s, a, lay.ag[3]) < ts && vp <= old_vp {
            return None;
        }
    }
    if vp.checked_mul(two())?.checked_sub(e(18))? > xcp_profit.checked_add(two().checked_mul(rb[0])?)? {
        let mut norm = oracle.wrapping_mul(e(18)).checked_div(ps)?;
        norm = if norm > e(18) { norm - e(18) } else { e(18) - norm };
        let step = rb[1].max(norm / u(5));
        if norm > step {
            let p_new = ps.checked_mul(norm - step)?.checked_add(step.checked_mul(oracle)?)?.checked_div(norm)?;
            let xs2 = [post[0], post[1].checked_mul(p_new)?.checked_div(ps)?];
            let d2 = two_newton_d(ann, gam, xs2, U256::ZERO, lay.old)?;
            if lay.old {
                for xk in xs2 {
                    let frac = xk.checked_mul(e(18))?.checked_div(d2)?;
                    if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                        return None;
                    }
                }
            }
            let x3 = [d2 / u(2), e(18).checked_mul(d2)?.checked_div(u(2).checked_mul(p_new)?)?];
            // the new virtual price only picks the branch; the proceed branch stores p_new without further checks
            let _vp2 = e(18).checked_mul(isqrt(x3[0].checked_mul(x3[1])?))?.checked_div(supply)?;
        }
    }
    Some(())
}

// ---------------- 3-coin crypto math (CurveTricryptoMathOptimized, Vyper 0.3.9) ----------------

fn sort3(x: [U256; 3]) -> [U256; 3] {
    let mut v = x;
    v.sort_by(|a, b| b.cmp(a));
    v
}

fn geometric_mean3(x: [U256; 3]) -> Q<U256> {
    let prod = x[0].checked_mul(x[1])?.wrapping_div(e(18)).checked_mul(x[2])?.wrapping_div(e(18));
    if prod.is_zero() { Some(U256::ZERO) } else { cbrt(prod) }
}

/// MATH3.reduction_coefficient(x, fee_gamma).
fn m3_reduction(x: [U256; 3], g: U256) -> Q<U256> {
    let s = x[0].checked_add(x[1])?.checked_add(x[2])?;
    let mut k = e(18).checked_mul(u(3))?.checked_mul(x[0])?.checked_div(s)?;
    k = k.checked_mul(u(3))?.checked_mul(x[1])?.checked_div(s)?;
    k = k.checked_mul(u(3))?.checked_mul(x[2])?.checked_div(s)?;
    if !g.is_zero() {
        k = g.checked_mul(e(18))?.checked_div(g.checked_add(e(18))?.checked_sub(k)?)?;
    }
    Some(k)
}

/// Pool `_fee(xp)` of the 3-coin pools.
fn ng3_fee(xp: [U256; 3], pf: U256) -> Q<U256> {
    let (mid, out, g) = (pf >> 128usize & u(M64), pf >> 64usize & u(M64), pf & u(M64));
    let f = m3_reduction(xp, g)?;
    mid.checked_mul(f)?.checked_add(out.checked_mul(e(18).checked_sub(f)?)?)?.checked_div(e(18))
}

/// MATH3._newton_y: 3-coin Newton fallback for get_y (K0 and S built from the two largest reserves).
fn m3_newton_y(ann: U256, gamma: U256, x: [U256; 3], d: U256, i: usize) -> Q<U256> {
    for k in 0..3 {
        if k != i {
            let frac = x[k].checked_mul(e(18))?.checked_div(d)?;
            if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                return None;
            }
        }
    }
    let mut y = d.checked_div(u(3))?;
    let mut k0i = e(18);
    let mut s_i = U256::ZERO;
    let mut xs = x;
    xs[i] = U256::ZERO;
    let xs = sort3(xs);
    let conv = (xs[0] / e(14)).max(d / e(14)).max(u(100));
    for jj in 2..=3usize {
        let xx = xs[3 - jj];
        y = y.checked_mul(d)?.checked_div(xx.checked_mul(u(3))?)?;
        s_i = s_i.checked_add(xx)?;
    }
    for jj in 0..2 {
        k0i = k0i.checked_mul(xs[jj])?.checked_mul(u(3))?.checked_div(d)?;
    }
    for _ in 0..255 {
        let yp = y;
        let k0 = k0i.checked_mul(y)?.checked_mul(u(3))?.checked_div(d)?;
        let s = s_i.checked_add(y)?;
        let mut g1k0 = gamma.checked_add(e(18))?;
        g1k0 = if g1k0 > k0 { g1k0.checked_sub(k0)?.checked_add(u(1))? } else { k0.checked_sub(g1k0)?.checked_add(u(1))? };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g1k0)?.checked_div(gamma)?
            .checked_mul(g1k0)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = e(18).checked_add(e(18).checked_mul(two())?.checked_mul(k0)?.checked_div(g1k0)?)?;
        let mut yfp = e(18).checked_mul(y)?.checked_add(s.checked_mul(mul2)?)?.checked_add(mul1)?;
        let dyfp = d.checked_mul(mul2)?;
        if yfp < dyfp {
            y = yp.checked_div(two())?;
            continue;
        }
        yfp = yfp.checked_sub(dyfp)?;
        let fprime = yfp.checked_div(y)?;
        let mut y_minus = mul1.checked_div(fprime)?;
        let y_plus = yfp.checked_add(e(18).checked_mul(d)?)?.checked_div(fprime)?
            .checked_add(y_minus.checked_mul(e(18))?.checked_div(k0)?)?;
        y_minus = y_minus.checked_add(e(18).checked_mul(s)?.checked_div(fprime)?)?;
        y = if y_plus < y_minus { yp.checked_div(two())? } else { y_plus.checked_sub(y_minus)? };
        let diff = if y > yp { y - yp } else { yp - y };
        if diff < conv.max(y / e(14)) {
            let frac = y.checked_mul(e(18))?.checked_div(d)?;
            return if frac > e(16) - u(1) && frac < e(20) + u(1) { Some(y) } else { None };
        }
    }
    None
}

/// MATH3.get_y(ANN, gamma, x, D, i) for 3 coins: closed-form cubic, Newton fallback. Returns [y, K0].
fn m3_get_y(ann: U256, gamma: U256, x: [U256; 3], d0: U256, i: usize) -> Q<[U256; 2]> {
    if !(ann > u(2699) && ann < u(270_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(50_000_000_000_000_001)) {
        return None;
    }
    if !(d0 > e(17) - u(1) && d0 < e(33) + u(1)) {
        return None;
    }
    for k in 0..3 {
        if k != i {
            let frac = x[k].checked_mul(e(18))?.checked_div(d0)?;
            if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                return None;
            }
        }
    }
    let (j, k) = match i {
        0 => (1, 2),
        1 => (0, 2),
        _ => (0, 1),
    };
    let (ann_s, gam_s, dv) = (ifrom(ann)?, ifrom(gamma)?, ifrom(d0)?);
    let (xj, xk) = (ifrom(x[j])?, ifrom(x[k])?);
    let gamma2 = gam_s.wrapping_mul(gam_s);
    let a0 = ie(36).checked_div(ii(27))?;
    let b = (ie(36).checked_div(ii(9))?).wrapping_add((ii(2) * ie(18)).wrapping_mul(gam_s).wrapping_div(ii(27)))
        .checked_sub(
            dv.wrapping_mul(dv).wrapping_div(xj).wrapping_mul(gamma2).checked_mul(ann_s)?
                .wrapping_div(ii(729)).wrapping_div(ii(10000)).wrapping_div(xk),
        )?;
    let s1 = xj.wrapping_add(xk).wrapping_sub(dv);
    let c = (ie(36).checked_div(ii(9))?).wrapping_add(gam_s.wrapping_mul(gam_s.wrapping_add(ie(18).wrapping_mul(ii(4)))).wrapping_div(ii(27)))
        .checked_add(
            gamma2.checked_mul(s1)?.wrapping_div(dv).wrapping_mul(ann_s).wrapping_div(ii(27)).wrapping_div(ii(10000)),
        )?;
    let mut dd = ie(18).wrapping_add(gam_s).checked_pow(two())?.wrapping_div(ii(27));
    let mut a = a0;
    let mut bb = b;
    let mut cc = c;
    let delta0_raw = ii(3).wrapping_mul(a).checked_mul(cc)?.checked_div(bb)?.checked_sub(bb)?;
    let d0_abs = delta0_raw.checked_abs()?;
    let divider = if d0_abs > ie(48) {
        ie(30)
    } else if d0_abs > ie(44) {
        ie(26)
    } else if d0_abs > ie(40) {
        ie(22)
    } else if d0_abs > ie(36) {
        ie(18)
    } else if d0_abs > ie(32) {
        ie(14)
    } else if d0_abs > ie(28) {
        ie(10)
    } else if d0_abs > ie(24) {
        ie(6)
    } else if d0_abs > ie(20) {
        ii(100)
    } else {
        ii(1)
    };
    if a.checked_abs()? > bb.checked_abs()? {
        let ap = a.checked_div(bb)?.checked_abs()?;
        a = a.wrapping_mul(ap).wrapping_div(divider);
        bb = bb.checked_mul(ap)?.wrapping_div(divider);
        cc = cc.checked_mul(ap)?.wrapping_div(divider);
        dd = dd.checked_mul(ap)?.wrapping_div(divider);
    } else {
        let ap = bb.checked_div(a)?.checked_abs()?;
        a = a.checked_div(ap)?.wrapping_div(divider);
        bb = bb.wrapping_div(ap).wrapping_div(divider);
        cc = cc.wrapping_div(ap).wrapping_div(divider);
        dd = dd.wrapping_div(ap).wrapping_div(divider);
    }
    let three_ac = ii(3).wrapping_mul(a).checked_mul(cc)?;
    let delta0 = three_ac.checked_div(bb)?.checked_sub(bb)?;
    let delta1 = ii(3).checked_mul(three_ac)?.checked_div(bb)?
        .checked_sub(ii(2).wrapping_mul(bb))?
        .checked_sub(a.checked_pow(two())?.checked_mul(ii(27))?.checked_div(bb)?.checked_mul(dd)?.checked_div(bb)?)?;
    let sqrt_arg = delta1.checked_pow(two())?
        .checked_add(ii(4).checked_mul(delta0.checked_pow(two())?)?.checked_div(bb)?.checked_mul(delta0)?)?;
    if sqrt_arg <= I256::ZERO {
        return Some([m3_newton_y(ann, gamma, x, d0, i)?, U256::ZERO]);
    }
    let sqrt_val = ifrom(isqrt(ufrom(sqrt_arg)?))?;
    let b_cbrt = if bb >= I256::ZERO { ifrom(cbrt(ufrom(bb)?)?)? } else { ifrom(cbrt(ufrom(bb.checked_neg()?)?)?)?.checked_neg()? };
    let second = if delta1 > I256::ZERO {
        ifrom(cbrt(ufrom(delta1.checked_add(sqrt_val)?)? / two())?)?
    } else {
        ifrom(cbrt(ufrom(delta1.checked_sub(sqrt_val)?.checked_neg()?)? / two())?)?.checked_neg()?
    };
    let c1 = b_cbrt.checked_mul(b_cbrt)?.wrapping_div(ie(18)).checked_mul(second)?.wrapping_div(ie(18));
    let root_k0 = bb.checked_add(bb.checked_mul(delta0)?.checked_div(c1)?)?.checked_sub(c1)?.wrapping_div(ii(3));
    let root = dv.checked_mul(dv)?.wrapping_div(ii(27)).wrapping_div(xk).checked_mul(dv)?.wrapping_div(xj)
        .checked_mul(root_k0)?.checked_div(a)?;
    let out0 = ufrom(root)?;
    let out1 = ufrom(ie(18).checked_mul(root_k0)?.checked_div(a)?)?;
    let frac = out0.checked_mul(e(18))?.checked_div(d0)?;
    if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
        return None;
    }
    Some([out0, out1])
}

/// MATH3.newton_D with K0_prev = 0 (the form Views3 uses during A/gamma ramps).
fn m3_newton_d(ann: U256, gamma: U256, xu: [U256; 3], k0_prev: U256) -> Q<U256> {
    if !(ann > u(2699) && ann < u(270_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(50_000_000_000_000_001)) {
        return None;
    }
    let x = sort3(xu);
    if x[0] >= U256::MAX / e(18) * u(27) || x[0].is_zero() {
        return None;
    }
    let s = x[0].wrapping_add(x[1]).wrapping_add(x[2]);
    let mut d = if k0_prev.is_zero() {
        geometric_mean3(x)?.wrapping_mul(u(3))
    } else {
        let (div, mul) = if s > e(36) { (e(36), e(12)) } else if s > e(24) { (e(24), e(6)) } else { (e(18), U256::from(1u8)) };
        cbrt(x[0].checked_mul(x[1])?.wrapping_div(div).checked_mul(x[2])?.checked_div(k0_prev)?.checked_mul(u(27))?.checked_mul(mul)?)?
    };
    let g1k0_base = gamma.wrapping_add(e(18));
    for _ in 0..255 {
        let dp = d;
        let k0 = e(18).wrapping_mul(x[0]).wrapping_mul(u(3)).wrapping_div(d).wrapping_mul(x[1]).wrapping_mul(u(3))
            .wrapping_div(d).wrapping_mul(x[2]).wrapping_mul(u(3)).wrapping_div(d);
        let mut g = g1k0_base;
        g = if g > k0 { g.wrapping_sub(k0).wrapping_add(u(1)) } else { k0.wrapping_sub(g).wrapping_add(u(1)) };
        let mul1 = e(18).wrapping_mul(d).wrapping_div(gamma).wrapping_mul(g).wrapping_div(gamma)
            .wrapping_mul(g).wrapping_mul(u(10000)).wrapping_div(ann);
        let mul2 = u(6).wrapping_mul(e(18)).wrapping_mul(k0).wrapping_div(g);
        let neg = s.wrapping_add(s.wrapping_mul(mul2).wrapping_div(e(18)))
            .wrapping_add(mul1.wrapping_mul(u(3)).wrapping_div(k0))
            .wrapping_sub(mul2.wrapping_mul(d).wrapping_div(e(18)));
        let d_plus = d.checked_mul(neg.wrapping_add(s))?.checked_div(neg)?;
        let mut d_minus = d.checked_mul(d)?.checked_div(neg)?;
        if e(18) > k0 {
            let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?.wrapping_mul(e(18).wrapping_sub(k0)).wrapping_div(k0);
            d_minus = d_minus.checked_add(t)?;
        } else {
            let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?.wrapping_mul(k0.wrapping_sub(e(18))).wrapping_div(k0);
            d_minus = d_minus.checked_sub(t)?;
        }
        d = if d_plus > d_minus { d_plus.wrapping_sub(d_minus) } else { d_minus.wrapping_sub(d_plus).wrapping_div(two()) };
        let diff = if d > dp { d.wrapping_sub(dp) } else { dp.wrapping_sub(d) };
        if diff.wrapping_mul(e(14)) < e(16).max(d) {
            for xk in x {
                let frac = xk.wrapping_mul(e(18)).wrapping_div(d);
                if !(frac >= e(16) - u(1) && frac < e(20) + u(1)) {
                    return None;
                }
            }
            return Some(d);
        }
    }
    None
}

/// Storage slots of the 3-coin pools. tricrypto-ng packs the price-oracle timestamp in the low 128 bits of `last_timestamp`;
/// the WETH pool has its own `last_prices_timestamp` slot (`ts_packed` false). Slots checked against the getters on chain.
#[derive(Clone, Copy)]
struct Lay3 {
    ps: u64, ag: [u64; 4], bal: u64, d: u64, fee: u64,
    oracle: u64, lastp: u64, ts: u64, ts_packed: bool, xcp: u64, vp: u64, rebal: u64, supply: u64,
}
const LAY_NG3: Lay3 = Lay3 {
    ps: 1, ag: [8, 9, 10, 11], bal: 12, d: 15, fee: 20,
    oracle: 2, lastp: 4, ts: 5, ts_packed: true, xcp: 16, vp: 18, rebal: 19, supply: 25,
};
const LAY_WETH: Lay3 = Lay3 {
    ps: 3, ag: [7, 8, 9, 10], bal: 11, d: 14, fee: 20,
    oracle: 4, lastp: 5, ts: 6, ts_packed: false, xcp: 15, vp: 17, rebal: 18, supply: 25,
};

/// Views3.get_dy for tricrypto-ng (and the WETH variant, which shares the same views and math).
fn ng3_dy(s: &dyn State, a: Address, pre: &[U256; 3], lay: Lay3, i: usize, j: usize, dx: U256, w: &mut Sw) -> Q<U256> {
    if i == j || i > 2 || j > 2 || dx.is_zero() {
        return None;
    }
    let ts = u(s.timestamp());
    let packed = sl(s, a, lay.ps);
    let mask = U256::from(M128);
    let ps = [packed & mask, (packed >> 128usize) & mask];
    let bal = [sl(s, a, lay.bal), sl(s, a, lay.bal + 1), sl(s, a, lay.bal + 2)];
    let (ann, gam) = ng_a_gamma(s, a, ts, lay.ag)?;
    let mut d = sl(s, a, lay.d);
    if sl(s, a, lay.ag[3]) > ts {
        let xs = [bal[0].checked_mul(pre[0])?, bal[1].checked_mul(ps[0])?.checked_mul(pre[1])?.checked_div(e(18))?,
            bal[2].checked_mul(ps[1])?.checked_mul(pre[2])?.checked_div(e(18))?];
        d = m3_newton_d(ann, gam, xs, U256::ZERO)?;
    }
    let mut b2 = bal;
    b2[i] = b2[i].checked_add(dx)?;
    let mut xp = [b2[0].checked_mul(pre[0])?, b2[1].checked_mul(ps[0])?.checked_mul(pre[1])?.checked_div(e(18))?,
        b2[2].checked_mul(ps[1])?.checked_mul(pre[2])?.checked_div(e(18))?];
    *w = Sw { xp: xp.to_vec(), d, ann, gam, sc: vec![to_f64(pre[0]), to_f64(ps[0]) * to_f64(pre[1]) / 1e18, to_f64(ps[1]) * to_f64(pre[2]) / 1e18], fee: unpack3(sl(s, a, lay.fee)) };
    let yo = m3_get_y(ann, gam, xp, d, j)?;
    let pre_xp = xp;
    let mut dy = xp[j].checked_sub(yo[0])?.checked_sub(u(1))?;
    xp[j] = yo[0];
    if j > 0 {
        dy = dy.checked_mul(e(18))?.checked_div(ps[j - 1])?;
    }
    dy = dy.checked_div(pre[j])?;
    let fee = ng3_fee(xp, sl(s, a, lay.fee))?;
    let out = dy.checked_sub(fee.checked_mul(dy)?.checked_div(e(10))?)?;
    // exchange(): the post-trade vector is re-scaled from the paid-out balance, then tweak_price runs newton_D(K0 = get_y's K0)
    let mut post = pre_xp;
    let yj = bal[j].checked_sub(out)?.checked_mul(pre[j])?;
    post[j] = if j > 0 { yj.checked_mul(ps[j - 1])?.checked_div(e(18))? } else { yj };
    let d_post = m3_newton_d(ann, gam, post, yo[1])?;
    tw3(s, a, lay, ts, ann, gam, post, d_post, ps)?;
    Some(out)
}

/// MATH3.get_p(x, D, [A, gamma]) before the price_scale factor: the prices of coins 1 and 2 in coin-0 units (1e18).
fn m3_get_p(x: [U256; 3], d: U256, ann: U256, gam: U256) -> Q<[U256; 2]> {
    if !(d > e(17) - u(1) && d < e(33) + u(1)) {
        return None;
    }
    let k0 = u(27).checked_mul(x[0])?.checked_mul(x[1])?.wrapping_div(d).checked_mul(x[2])?.wrapping_div(d)
        .checked_mul(e(36))?.wrapping_div(d);
    let g1 = gam.wrapping_add(e(18));
    let gk0 = two().checked_mul(k0)?.checked_mul(k0)?.wrapping_div(e(36)).checked_mul(k0)?.wrapping_div(e(36))
        .checked_add(g1.wrapping_mul(g1))?
        .checked_sub(k0.wrapping_mul(k0).wrapping_div(e(36))
            .checked_mul(gam.wrapping_mul(two()).wrapping_add(e(18).wrapping_mul(u(3))))?.wrapping_div(e(18)))?;
    let nnag2 = ann.wrapping_mul(gam.wrapping_mul(gam)).wrapping_div(u(10000));
    let den = gk0.checked_add(nnag2.checked_mul(x[0])?.wrapping_div(d).checked_mul(k0)?.wrapping_div(e(36)))?;
    let price = |xj: U256| -> Q<U256> {
        let inner = nnag2.checked_mul(xj)?.wrapping_div(d).checked_mul(k0)?.wrapping_div(e(36));
        x[0].checked_mul(gk0.checked_add(inner)?)?.checked_div(xj)?.checked_mul(e(18))?.checked_div(den)
    };
    Some([price(x[1])?, price(x[2])?])
}

/// tricrypto-ng / WETH `tweak_price(A_gamma, post, 0, K0)` after `exchange`, which get_dy never runs. Only its reverts are
/// reproduced: the EMA, the stored D and prices are not needed for the quote, the checks on them are.
fn tw3(s: &dyn State, a: Address, lay: Lay3, ts: U256, ann: U256, gam: U256, post: [U256; 3], d: U256, ps: [U256; 2]) -> Q<()> {
    let mask = U256::from(M128);
    let ts_raw = sl(s, a, lay.ts);
    let last_ts = if lay.ts_packed { ts_raw & mask } else { ts_raw };
    let rb = unpack3(sl(s, a, lay.rebal));
    let op = sl(s, a, lay.oracle);
    let lp = sl(s, a, lay.lastp);
    let mut oracle = [op & mask, op >> 128usize];
    let last = [lp & mask, lp >> 128usize];
    let supply = sl(s, a, lay.supply);
    let (old_vp, old_xp) = (sl(s, a, lay.vp), sl(s, a, lay.xcp));
    // EMA of the oracle, each input capped at 2 x price_scale; _pack_prices asserts every price < PRICE_MASK
    if last_ts < ts {
        let alpha = wad_exp(-ifrom(ts.checked_sub(last_ts)?.checked_mul(e(18))?.checked_div(rb[2])?)?)?;
        for k in 0..2 {
            let cap = last[k].min(ps[k].checked_mul(two())?);
            oracle[k] = cap.checked_mul(e(18).checked_sub(alpha)?)?.checked_add(oracle[k].checked_mul(alpha)?)?.wrapping_div(e(18));
            if oracle[k] >= mask {
                return None;
            }
        }
    }
    // get_p(post, D) (its D bounds are checked inside), then last_prices = get_p * price_scale / 1e18, packed
    let gp = m3_get_p(post, d, ann, gam)?;
    for k in 0..2 {
        if gp[k].checked_mul(ps[k])?.wrapping_div(e(18)) >= mask {
            return None;
        }
    }
    // virtual price of the post-trade D, and its "Loss" assert once A and gamma are not ramping
    let mut xcp_profit = e(18);
    let mut vp = e(18);
    if !old_vp.is_zero() {
        let xs = [d / u(3), e(18).checked_mul(d)?.checked_div(u(3).checked_mul(ps[0])?)?,
            e(18).checked_mul(d)?.checked_div(u(3).checked_mul(ps[1])?)?];
        vp = e(18).checked_mul(geometric_mean3(xs)?)?.checked_div(supply)?;
        xcp_profit = old_xp.checked_mul(vp)?.wrapping_div(old_vp);
        if sl(s, a, lay.ag[3]) < ts && vp <= old_vp {
            return None;
        }
    }
    // rebalancing branch, only with enough profit: re-price the vector, newton_D on it, "unsafe p_new" bounds
    if vp.checked_mul(two())?.checked_sub(e(18))? > xcp_profit.checked_add(two().checked_mul(rb[0])?)? {
        let mut norm = U256::ZERO;
        for k in 0..2 {
            let r = oracle[k].checked_mul(e(18))?.checked_div(ps[k])?;
            let r = if r > e(18) { r - e(18) } else { e(18) - r };
            norm = norm.checked_add(r.checked_mul(r)?)?;
        }
        let norm = isqrt(norm);
        let step = rb[1].max(norm / u(5));
        if norm > step {
            let mut p_new = [U256::ZERO; 2];
            for k in 0..2 {
                p_new[k] = ps[k].checked_mul(norm - step)?.checked_add(step.checked_mul(oracle[k])?)?.checked_div(norm)?;
            }
            let xs = [post[0], post[1].checked_mul(p_new[0])?.checked_div(ps[0])?, post[2].checked_mul(p_new[1])?.checked_div(ps[1])?];
            let d2 = m3_newton_d(ann, gam, xs, U256::ZERO)?;
            if d2.is_zero() {
                return None;
            }
            for x in xs {
                let frac = x.checked_mul(e(18))?.checked_div(d2)?;
                if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                    return None;
                }
            }
            let x3 = [d2 / u(3), e(18).checked_mul(d2)?.checked_div(u(3).checked_mul(p_new[0])?)?,
                e(18).checked_mul(d2)?.checked_div(u(3).checked_mul(p_new[1])?)?];
            let vp2 = e(18).checked_mul(geometric_mean3(x3)?)?.checked_div(supply)?;
            // the new scale is packed only when the profit check passes, and then each price must be below PRICE_MASK
            if vp2 > e(18) && vp2.checked_mul(two())?.checked_sub(e(18))? > xcp_profit && p_new.iter().any(|&p| p >= mask) {
                return None;
            }
        }
    }
    Some(())
}

// ---------------- Pre-NG Vyper pools (0.2.15 tricrypto2 + Math/Views, 0.3.0 two-coin inline) ----------------

/// Fee on the scaled reserves, shared by the 2-coin pools: (mid * f + out * (1 - f)) / 1e18 with
/// f = fee_gamma / (fee_gamma + 1 - N^N * x0 / sum * x1 / sum).
fn fee2(xp: [U256; 2], g: U256, mid: U256, out: U256) -> Q<U256> {
    let f0 = xp[0].checked_add(xp[1])?;
    let t = e(18).checked_mul(u(4))?.checked_mul(xp[0])?.checked_div(f0)?.checked_mul(xp[1])?.checked_div(f0)?;
    let f = g.checked_mul(e(18))?.checked_div(g.checked_add(e(18))?.checked_sub(t)?)?;
    mid.checked_mul(f)?.checked_add(out.checked_mul(e(18).checked_sub(f)?)?)?.checked_div(e(18))
}

/// 0.2.15 Math.geometric_mean(x, sort=False) for 3 coins: iterative, seeded at x[0].
fn old_gm3(x: [U256; 3]) -> Q<U256> {
    let mut d = x[0];
    for _ in 0..255 {
        let dp = d;
        let mut tmp = e(18);
        for xi in x {
            tmp = tmp.checked_mul(xi)?.checked_div(d)?;
        }
        d = d.checked_mul(u(2).checked_mul(e(18))?.checked_add(tmp)?)?.checked_div(u(3).checked_mul(e(18))?)?;
        let diff = if d > dp { d - dp } else { dp - d };
        if diff <= u(1) || diff.checked_mul(e(18))? < d {
            return Some(d);
        }
    }
    None
}

/// 0.2.15 Math.newton_D(ANN, gamma, x) for 3 coins (checked arithmetic, geometric-mean seed).
fn old_newton_d3(ann: U256, gamma: U256, xu: [U256; 3]) -> Q<U256> {
    if !(ann > u(2699) && ann < u(270_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(50_000_000_000_000_001)) {
        return None;
    }
    let x = sort3(xu);
    if !(x[0] > e(9) - u(1) && x[0] < e(33) + u(1)) {
        return None;
    }
    for xi in &x[1..] {
        if xi.checked_mul(e(18))?.checked_div(x[0])? <= e(11) - u(1) {
            return None;
        }
    }
    let mut d = u(3).checked_mul(old_gm3(x)?)?;
    let s = x[0].checked_add(x[1])?.checked_add(x[2])?;
    for _ in 0..255 {
        let dp = d;
        let mut k0 = e(18);
        for xk in x {
            k0 = k0.checked_mul(xk)?.checked_mul(u(3))?.checked_div(d)?;
        }
        let mut g = gamma.checked_add(e(18))?;
        g = if g > k0 { g.checked_sub(k0)?.checked_add(u(1))? } else { k0.checked_sub(g)?.checked_add(u(1))? };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g)?.checked_div(gamma)?
            .checked_mul(g)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = u(6).checked_mul(e(18))?.checked_mul(k0)?.checked_div(g)?;
        let neg = s.checked_add(s.checked_mul(mul2)?.checked_div(e(18))?)?
            .checked_add(mul1.checked_mul(u(3))?.checked_div(k0)?)?
            .checked_sub(mul2.checked_mul(d)?.checked_div(e(18))?)?;
        let d_plus = d.checked_mul(neg.checked_add(s)?)?.checked_div(neg)?;
        let mut d_minus = d.checked_mul(d)?.checked_div(neg)?;
        let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?;
        if e(18) > k0 {
            d_minus = d_minus.checked_add(t.checked_mul(e(18) - k0)?.checked_div(k0)?)?;
        } else {
            d_minus = d_minus.checked_sub(t.checked_mul(k0 - e(18))?.checked_div(k0)?)?;
        }
        d = if d_plus > d_minus { d_plus.checked_sub(d_minus)? } else { d_minus.checked_sub(d_plus)?.checked_div(two())? };
        let diff = if d > dp { d - dp } else { dp - d };
        if diff.checked_mul(e(14))? < e(16).max(d) {
            for xk in x {
                let frac = xk.checked_mul(e(18))?.checked_div(d)?;
                if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                    return None;
                }
            }
            return Some(d);
        }
    }
    None
}

/// 0.2.15 Math.newton_y(ANN, gamma, x, D, i) for 3 coins: same iteration as MATH3._newton_y behind its bound checks.
fn old_newton_y3(ann: U256, gamma: U256, x: [U256; 3], d: U256, i: usize) -> Q<U256> {
    if !(ann > u(2699) && ann < u(270_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(50_000_000_000_000_001)) {
        return None;
    }
    if !(d > e(17) - u(1) && d < e(33) + u(1)) {
        return None;
    }
    m3_newton_y(ann, gamma, x, d, i)
}

/// 0.2.15 pool `_fee`: reduction_coefficient with sequential K, then the mid/out blend.
fn old_fee3(xp: [U256; 3], g: U256, mid: U256, out: U256) -> Q<U256> {
    let s = xp[0].checked_add(xp[1])?.checked_add(xp[2])?;
    let mut k = e(18);
    for xi in xp {
        k = k.checked_mul(u(3))?.checked_mul(xi)?.checked_div(s)?;
    }
    if !g.is_zero() {
        k = g.checked_mul(e(18))?.checked_div(g.checked_add(e(18))?.checked_sub(k)?)?;
    }
    mid.checked_mul(k)?.checked_add(out.checked_mul(e(18).checked_sub(k)?)?)?.checked_div(e(18))
}

/// Old tricrypto2 Views.get_dy: xp from pool storage, D recomputed when future_A_gamma_time > 0.
fn old3_dy(s: &dyn State, a: Address, pre: &[U256; 3], i: usize, j: usize, dx: U256, w: &mut Sw) -> Q<U256> {
    if i == j || i > 2 || j > 2 || dx.is_zero() {
        return None;
    }
    let ts = u(s.timestamp());
    let packed = sl(s, a, 6);
    let mask = U256::from(M128);
    let ps = [packed & mask, (packed >> 128usize) & mask];
    let bal = [sl(s, a, 28), sl(s, a, 29), sl(s, a, 30)];
    let (ann, gam) = ng_a_gamma(s, a, ts, [10, 12, 11, 13])?;
    let mut d = sl(s, a, 31);
    if sl(s, a, 13) > U256::ZERO {
        let xs = [bal[0].checked_mul(pre[0])?, bal[1].checked_mul(ps[0])?.checked_mul(pre[1])?.checked_div(e(18))?,
            bal[2].checked_mul(ps[1])?.checked_mul(pre[2])?.checked_div(e(18))?];
        d = old_newton_d3(ann, gam, xs)?;
    }
    let mut b2 = bal;
    b2[i] = b2[i].checked_add(dx)?;
    let mut xp = [b2[0].checked_mul(pre[0])?, b2[1].checked_mul(ps[0])?.checked_mul(pre[1])?.checked_div(e(18))?,
        b2[2].checked_mul(ps[1])?.checked_mul(pre[2])?.checked_div(e(18))?];
    *w = Sw { xp: xp.to_vec(), d, ann, gam, sc: vec![to_f64(pre[0]), to_f64(ps[0]) * to_f64(pre[1]) / 1e18, to_f64(ps[1]) * to_f64(pre[2]) / 1e18], fee: [sl(s, a, 22), sl(s, a, 23), sl(s, a, 16)] };
    let y = old_newton_y3(ann, gam, xp, d, j)?;
    let mut dy = xp[j].checked_sub(y)?.checked_sub(u(1))?;
    xp[j] = y;
    if j > 0 {
        dy = dy.checked_mul(e(18))?.checked_div(ps[j - 1])?;
    }
    dy = dy.checked_div(pre[j])?;
    let fee = old_fee3(xp, sl(s, a, 16), sl(s, a, 22), sl(s, a, 23))?;
    dy.checked_sub(fee.checked_mul(dy)?.checked_div(e(10))?)
}

/// 0.3.0 Math.geometric_mean(x, sort=False) for 2 coins: Newton on sqrt(x0 * x1), seeded at x0.
fn old_gm2(x0: U256, x1: U256) -> Q<U256> {
    let mut d = x0;
    for _ in 0..255 {
        let dp = d;
        d = d.checked_add(x0.checked_mul(x1)?.checked_div(d)?)?.checked_div(two())?;
        let diff = if d > dp { d - dp } else { dp - d };
        if diff <= u(1) || diff.checked_mul(e(18))? < d {
            return Some(d);
        }
    }
    None
}

/// 0.3.0 pool.newton_D(ANN, gamma, x) for 2 coins.
fn old_newton_d2(ann: U256, gamma: U256, xu: [U256; 2]) -> Q<U256> {
    if !(ann > u(3999) && ann < u(4_000_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(20_000_000_000_000_001)) {
        return None;
    }
    let x = if xu[0] < xu[1] { [xu[1], xu[0]] } else { xu };
    if !(x[0] > e(9) - u(1) && x[0] < e(33) + u(1)) {
        return None;
    }
    if x[1].checked_mul(e(18))?.checked_div(x[0])? <= e(14) - u(1) {
        return None;
    }
    let mut d = two().checked_mul(old_gm2(x[0], x[1])?)?;
    let s = x[0].checked_add(x[1])?;
    for _ in 0..255 {
        let dp = d;
        let k0 = e(18).checked_mul(u(4))?.checked_mul(x[0])?.checked_div(d)?.checked_mul(x[1])?.checked_div(d)?;
        let mut g = gamma.checked_add(e(18))?;
        g = if g > k0 { g.checked_sub(k0)?.checked_add(u(1))? } else { k0.checked_sub(g)?.checked_add(u(1))? };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g)?.checked_div(gamma)?
            .checked_mul(g)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = e(18).checked_mul(u(4))?.checked_mul(k0)?.checked_div(g)?;
        let neg = s.checked_add(s.checked_mul(mul2)?.checked_div(e(18))?)?
            .checked_add(mul1.checked_mul(two())?.checked_div(k0)?)?
            .checked_sub(mul2.checked_mul(d)?.checked_div(e(18))?)?;
        let d_plus = d.checked_mul(neg.checked_add(s)?)?.checked_div(neg)?;
        let mut d_minus = d.checked_mul(d)?.checked_div(neg)?;
        let t = d.checked_mul(mul1.checked_div(neg)?)?.checked_div(e(18))?;
        if e(18) > k0 {
            d_minus = d_minus.checked_add(t.checked_mul(e(18) - k0)?.checked_div(k0)?)?;
        } else {
            d_minus = d_minus.checked_sub(t.checked_mul(k0 - e(18))?.checked_div(k0)?)?;
        }
        d = if d_plus > d_minus { d_plus.checked_sub(d_minus)? } else { d_minus.checked_sub(d_plus)?.checked_div(two())? };
        let diff = if d > dp { d - dp } else { dp - d };
        if diff.checked_mul(e(14))? < e(16).max(d) {
            for xk in x {
                let frac = xk.checked_mul(e(18))?.checked_div(d)?;
                if !(frac > e(16) - u(1) && frac < e(20) + u(1)) {
                    return None;
                }
            }
            return Some(d);
        }
    }
    None
}

/// 0.3.0 pool.newton_y(ANN, gamma, x, D, i) for 2 coins.
fn old_newton_y2(ann: U256, gamma: U256, x: [U256; 2], d: U256, i: usize) -> Q<U256> {
    if !(ann > u(3999) && ann < u(4_000_000_001)) || !(gamma > u(9_999_999_999) && gamma < u(20_000_000_000_000_001)) {
        return None;
    }
    if !(d > e(17) - u(1) && d < e(33) + u(1)) {
        return None;
    }
    let xj = x[1 - i];
    let mut y = d.checked_mul(d)?.checked_div(xj.checked_mul(u(4))?)?;
    let k0i = e(18).checked_mul(two())?.checked_mul(xj)?.checked_div(d)?;
    if !(k0i > e(16).checked_mul(two())?.checked_sub(u(1))? && k0i < e(20).checked_mul(two())?.checked_add(u(1))?) {
        return None;
    }
    let conv = (xj / e(14)).max(d / e(14)).max(u(100));
    for _ in 0..255 {
        let yp = y;
        let k0 = k0i.checked_mul(y)?.checked_mul(two())?.checked_div(d)?;
        let s = xj.checked_add(y)?;
        let mut g1k0 = gamma.checked_add(e(18))?;
        g1k0 = if g1k0 > k0 { g1k0.checked_sub(k0)?.checked_add(u(1))? } else { k0.checked_sub(g1k0)?.checked_add(u(1))? };
        let mul1 = e(18).checked_mul(d)?.checked_div(gamma)?.checked_mul(g1k0)?.checked_div(gamma)?
            .checked_mul(g1k0)?.checked_mul(u(10000))?.checked_div(ann)?;
        let mul2 = e(18).checked_add(e(18).checked_mul(two())?.checked_mul(k0)?.checked_div(g1k0)?)?;
        let mut yfp = e(18).checked_mul(y)?.checked_add(s.checked_mul(mul2)?)?.checked_add(mul1)?;
        let dyfp = d.checked_mul(mul2)?;
        if yfp < dyfp {
            y = yp.checked_div(two())?;
            continue;
        }
        yfp = yfp.checked_sub(dyfp)?;
        let fprime = yfp.checked_div(y)?;
        let mut y_minus = mul1.checked_div(fprime)?;
        let y_plus = yfp.checked_add(e(18).checked_mul(d)?)?.checked_div(fprime)?
            .checked_add(y_minus.checked_mul(e(18))?.checked_div(k0)?)?;
        y_minus = y_minus.checked_add(e(18).checked_mul(s)?.checked_div(fprime)?)?;
        y = if y_plus < y_minus { yp.checked_div(two())? } else { y_plus.checked_sub(y_minus)? };
        let diff = if y > yp { y - yp } else { yp - y };
        if diff < conv.max(y / e(14)) {
            let frac = y.checked_mul(e(18))?.checked_div(d)?;
            return if frac > e(16) - u(1) && frac < e(20) + u(1) { Some(y) } else { None };
        }
    }
    None
}

/// 0.3.0 pool.get_dy (inline math; price_scale and D in storage, A/gamma ramped).
fn old2_dy(s: &dyn State, a: Address, pre: &[U256; 3], i: usize, j: usize, dx: U256, w: &mut Sw) -> Q<U256> {
    if i == j || i > 1 || j > 1 {
        return None;
    }
    let ts = u(s.timestamp());
    let ps = sl(s, a, 6).checked_mul(pre[1])?;
    let bal = [sl(s, a, 28), sl(s, a, 29)];
    let (ann, gam) = ng_a_gamma(s, a, ts, [10, 12, 11, 13])?;
    let mut d = sl(s, a, 30);
    if sl(s, a, 13) > U256::ZERO {
        let xs = [bal[0].checked_mul(pre[0])?, bal[1].checked_mul(pre[1])?.checked_mul(sl(s, a, 6))?.checked_div(e(18))?];
        d = old_newton_d2(ann, gam, xs)?;
    }
    let mut b2 = bal;
    b2[i] = b2[i].checked_add(dx)?;
    let mut xp = [b2[0].checked_mul(pre[0])?, b2[1].checked_mul(ps)?.checked_div(e(18))?];
    *w = Sw { xp: xp.to_vec(), d, ann, gam, sc: vec![to_f64(pre[0]), to_f64(ps) / 1e18], fee: [sl(s, a, 22), sl(s, a, 23), sl(s, a, 16)] };
    let y = old_newton_y2(ann, gam, xp, d, j)?;
    let mut dy = xp[j].checked_sub(y)?.checked_sub(u(1))?;
    xp[j] = y;
    dy = if j > 0 { dy.checked_mul(e(18))?.checked_div(ps)? } else { dy.checked_div(pre[0])? };
    let fee = fee2(xp, sl(s, a, 16), sl(s, a, 22), sl(s, a, 23))?;
    dy.checked_sub(fee.checked_mul(dy)?.checked_div(e(10))?)
}

// ---------------- twocrypto v3.0.0 (StableswapMath 0.4.3 + TwocryptoView 0.4.3) ----------------

/// StableswapMath.get_y(amp, _, xp, D, i): fixed-point iteration, returns y.
fn v3_get_y(amp: U256, x: [U256; 2], d: U256, i: usize) -> Q<U256> {
    let ann = amp.checked_mul(two())?;
    let mut s_ = U256::ZERO;
    let mut c = d;
    for k in 0..2 {
        if k != i {
            s_ = s_.checked_add(x[k])?;
            c = c.checked_mul(d)?.checked_div(x[k].checked_mul(two())?)?;
        }
    }
    c = c.checked_mul(d)?.checked_mul(u(10000))?.checked_div(ann.checked_mul(two())?)?;
    let b = s_.checked_add(d.checked_mul(u(10000))?.checked_div(ann)?)?;
    let mut y = d;
    for _ in 0..255 {
        let yp = y;
        y = y.checked_mul(y)?.checked_add(c)?.checked_div(two().checked_mul(y)?.checked_add(b)?.checked_sub(d)?)?;
        let diff = if y > yp { y - yp } else { yp - y };
        if diff <= u(1) {
            return Some(y);
        }
    }
    None
}

/// StableswapMath.newton_D(amp, _, xp, _) for 2 coins.
fn v3_newton_d(amp: U256, x: [U256; 2]) -> Q<U256> {
    if x[0].is_zero() || x[1].is_zero() || x[0].max(x[1]) / x[0].min(x[1]) >= u(10000) {
        return None;
    }
    v3_d_raw(amp, x)
}

/// The same without the 10000:1 guard (Twocrypto.vy 0.4.1's MATH has none; a zero balance still reverts).
fn v3_d_raw(amp: U256, x: [U256; 2]) -> Q<U256> {
    if x[0].is_zero() || x[1].is_zero() {
        return None;
    }
    let s = x[0].checked_add(x[1])?;
    if s.is_zero() {
        return Some(U256::ZERO);
    }
    let ann = amp.checked_mul(two())?;
    let mut d = s;
    for _ in 0..255 {
        let mut dp = d;
        for xi in x {
            dp = dp.checked_mul(d)?.checked_div(xi)?;
        }
        dp = dp.checked_div(u(4))?;
        let dprev = d;
        let num = ann.checked_mul(s)?.checked_div(u(10000))?.checked_add(dp.checked_mul(two())?)?.checked_mul(d)?;
        let den = ann.checked_sub(u(10000))?.checked_mul(d)?.checked_div(u(10000))?.checked_add(u(3).checked_mul(dp)?)?;
        d = num.checked_div(den)?;
        let diff = if d > dprev { d - dprev } else { dprev - d };
        if diff <= u(1) {
            return Some(d);
        }
    }
    None
}

/// twocrypto v3 pool `_fee(xp)`: balance indicator B, fee_gamma-regulated, clamped to [1e5, 1e10].
fn v3_fee(xp: [U256; 2], pf: U256) -> Q<U256> {
    let (mid, out, g) = (pf >> 128usize & u(M64), pf >> 64usize & u(M64), pf & u(M64));
    let sum = xp[0].checked_add(xp[1])?;
    let mut b = e(18).checked_mul(u(4))?.checked_mul(xp[0])?.checked_div(sum)?.checked_mul(xp[1])?.checked_div(sum)?;
    let gb = g.checked_mul(b)?;
    b = gb.checked_div(gb.checked_div(e(18))?.checked_add(e(18))?.checked_sub(b)?)?;
    let fee = mid.checked_mul(b)?.checked_add(out.checked_mul(e(18).checked_sub(b)?)?)?.checked_div(e(18))?;
    Some(fee.max(u(100_000)).min(e(10)))
}

fn unpack3(p: U256) -> [U256; 3] { [p >> 128usize & u(M64), p >> 64usize & u(M64), p & u(M64)] }

/// snekmate _wad_exp: exp(x / 1e18) * 1e18 for int256 x (0 below the underflow limit); None where Vyper reverts.
fn wad_exp(x: I256) -> Q<U256> {
    let c = |d: i128| I256::try_from(d).unwrap();
    if x <= c(-41446531673892822313) {
        return Some(U256::ZERO);
    }
    if x >= c(135305999368893231589) {
        return None;
    }
    let k0 = c(54916777467707473351141471128);
    let mut x = x.wrapping_shl(78).wrapping_div(c(3814697265625));
    let k = x.wrapping_shl(96).wrapping_div(k0).wrapping_add(c(39614081257132168796771975168)).asr(96);
    x = x.wrapping_sub(k.wrapping_mul(k0));
    let y = x.wrapping_add(c(1346386616545796478920950773328)).wrapping_mul(x).asr(96).wrapping_add(c(57155421227552351082224309758442));
    let p = y.wrapping_add(x).wrapping_sub(c(94201549194550492254356042504812)).wrapping_mul(y).asr(96)
        .wrapping_add(c(28719021644029726153956944680412240)).wrapping_mul(x)
        .wrapping_add(c(4385272521454847904659076985693276).wrapping_shl(96));
    let mut q = x.wrapping_sub(c(2855989394907223263936484059900)).wrapping_mul(x).asr(96).wrapping_add(c(50020603652535783019961831881945));
    q = q.wrapping_mul(x).asr(96).wrapping_sub(c(533845033583426703283633433725380));
    q = q.wrapping_mul(x).asr(96).wrapping_add(c(3604857256930695427073651918091429));
    q = q.wrapping_mul(x).asr(96).wrapping_sub(c(14423608567350463180887372962807573));
    q = q.wrapping_mul(x).asr(96).wrapping_add(c(26449188498355588339934803723976023));
    let r = p.checked_div(q)?;
    // snekmate: r = (r * 3822833074963236453042738258902158003155416615667) >> (195 - k), int256 checked arithmetic
    let sh = c(195).wrapping_sub(k);
    if sh.is_negative() {
        return None;
    }
    let sh = usize::try_from(sh.into_raw()).ok()?;
    if sh >= 256 {
        return None;
    }
    let prod = r.into_raw().checked_mul(uint!(3822833074963236453042738258902158003155416615667_U256))?;
    let out = prod >> sh;
    I256::try_from(out).ok()?;
    Some(out)
}

/// StableswapMath.get_p(xp, D, amp) for 2 coins (spot price, 1e18 scale).
fn ss_get_p(xp: [U256; 2], d: U256, amp: U256) -> Q<U256> {
    let ann = amp.wrapping_mul(two());
    let mut dr = d / u(4);
    for k in 0..2 {
        dr = dr.checked_mul(d)?.checked_div(xp[k])?;
    }
    let xp0a = ann.checked_mul(xp[0])?.checked_div(u(10000))?;
    e(18).checked_mul(xp0a.checked_add(dr.checked_mul(xp[0])?.checked_div(xp[1])?)?)?.checked_div(xp0a.checked_add(dr)?)
}

/// tweak_price's _xcp: D / 2 / sqrt(price_scale) in 1e18 units.
fn xcp_of(d: U256, ps: U256) -> Q<U256> {
    d.checked_mul(e(18))?.checked_div(two())?.checked_div(isqrt(e(18).checked_mul(ps)?))
}

/// _donation_shares(): time-unlocked donation shares, minus the protection factor when `protect`.
fn donation_shares(s: &dyn State, a: Address, now: U256, protect: bool) -> Q<U256> {
    let ds = sl(s, a, 9);
    if ds.is_zero() {
        return Some(U256::ZERO);
    }
    let elapsed = now.checked_sub(sl(s, a, 12))?;
    let unlocked = ds.min(ds.checked_mul(elapsed)?.checked_div(sl(s, a, 11))?);
    if !protect {
        return Some(unlocked);
    }
    let expiry = sl(s, a, 13);
    let pf = if expiry > now { e(18).min(expiry.checked_sub(now)?.checked_mul(e(18))?.checked_div(sl(s, a, 14))?) } else { U256::ZERO };
    unlocked.checked_mul(e(18).checked_sub(pf)?)?.checked_div(e(18))
}

/// The state-dependent part of v3 tweak_price that can revert, run on the post-trade xp and D.
fn v3_tweak(s: &dyn State, a: Address, amp: U256, xp: [U256; 2], d: U256, vp_preop: U256) -> Option<()> {
    let ps = sl(s, a, 1);
    let mut oracle = sl(s, a, 2);
    let last_prices = sl(s, a, 3);
    let rp = unpack3(sl(s, a, 25));
    let last_ts = sl(s, a, 4);
    let now = u(s.timestamp());
    let ramping = sl(s, a, 8) > last_ts;
    if last_ts < now {
        let x = -I256::try_from(now.checked_sub(last_ts)?.checked_mul(e(18))?.checked_div(rp[2])?).ok()?;
        let alpha = wad_exp(x)?;
        let spot = last_prices.max(ps / two()).min(ps.checked_mul(two())?);
        oracle = spot.checked_mul(e(18).checked_sub(alpha)?)?.checked_add(oracle.checked_mul(alpha)?)?.checked_div(e(18))?;
    }
    ss_get_p(xp, d, amp)?;
    let total = sl(s, a, 32);
    let donation = donation_shares(s, a, now, true)?;
    let locked = total.checked_sub(donation)?;
    let old_vp = sl(s, a, 24);
    let xcp = xcp_of(d, ps)?;
    let vp = e(18).checked_mul(xcp)?.checked_div(total)?;
    if !(vp >= vp_preop && (ramping || vp >= old_vp)) {
        return None;
    }
    let old_xcp_profit = sl(s, a, 22);
    let mut xcp_profit = old_xcp_profit;
    let mut lp = sl(s, a, 23);
    if vp > old_vp {
        xcp_profit = xcp_profit.checked_add(vp - old_vp)?;
        if xcp_profit > e(18) {
            let dp = xcp_profit - old_xcp_profit.max(e(18));
            let (rf, af) = (sl(s, a, 27), sl(s, a, 28));
            let num = dp.checked_mul(rf)?.checked_mul(e(10).checked_sub(af)?)?;
            lp = lp.checked_add(num.checked_div(e(10).checked_mul(e(10))?.checked_sub(rf.checked_mul(af)?)?)?)?;
        }
    } else {
        let delta = old_vp - vp;
        xcp_profit = xcp_profit.checked_sub(delta)?;
        lp = if lp > e(18) && delta <= lp - e(18) { lp - delta } else { e(18) };
    }
    if e(18).checked_mul(xcp)?.checked_div(locked)? < vp {
        return None;
    }
    if e(18).checked_mul(xcp)?.checked_div(locked)? > lp && now > last_ts {
        let norm0 = oracle.checked_mul(e(18))?.checked_div(ps)?;
        let norm = if norm0 > e(18) { norm0 - e(18) } else { e(18) - norm0 };
        let adj = (norm / u(5)).min(rp[1]);
        let mut p_new = ps;
        if adj > rp[0] {
            p_new = ps.checked_mul(norm - adj)?.checked_add(adj.checked_mul(oracle)?)?.checked_div(norm)?;
        }
        if p_new != ps {
            let xp_new = [xp[0], xp[1].checked_mul(p_new)?.checked_div(ps)?];
            let nd = v3_newton_d(amp, xp_new)?;
            let nxcp = xcp_of(nd, p_new)?;
            let mut nvp = e(18).checked_mul(nxcp)?.checked_div(total)?;
            let mut burn = U256::ZERO;
            let goal = lp.max(vp);
            if nvp < goal {
                let tweaked = e(18).checked_mul(nxcp)?.checked_div(goal)?;
                if tweaked >= total {
                    return None;
                }
                burn = (total - tweaked).min(donation);
                nvp = e(18).checked_mul(nxcp)?.checked_div(total.checked_sub(burn)?)?;
            }
            if nvp > e(18) && nvp >= lp {
                let (mx, mn) = (xp_new[0].max(xp_new[1]), xp_new[0].min(xp_new[1]));
                if mn.is_zero() || mx / mn >= u(1000) {
                    return None;
                }
                // accepted: tweak_price returns here, before its own balance check
                return Some(());
            }
        }
    }
    // not accepted: tweak_price ends with `_assert_balance(_xp)` on the post-trade balances (1000:1)
    let (mx, mn) = (xp[0].max(xp[1]), xp[0].min(xp[1]));
    if mn.is_zero() || mx / mn >= u(1000) {
        return None;
    }
    Some(())
}

/// twocrypto v3 post-trade state, as exchange() computes it: output, fee, admin fee, the balances, then the
/// newton_D balance guard (!balance) and tweak_price.
/// Views (TwocryptoView.get_dy) for the v3 pool: `future_A_gamma_time > last_timestamp` triggers the D recompute.
fn v3_dy(s: &dyn State, a: Address, pre: &[U256; 3], i: usize, j: usize, dx: U256, w: &mut Sw) -> Q<U256> {
    if i == j || i > 1 || j > 1 || dx.is_zero() {
        return None;
    }
    let ts = u(s.timestamp());
    let ps = sl(s, a, 1);
    let bal = [sl(s, a, 17), sl(s, a, 18)];
    let (amp, _gam) = ng_a_gamma(s, a, ts, [5, 6, 7, 8])?;
    let mut d = sl(s, a, 21);
    if sl(s, a, 8) > sl(s, a, 4) {
        d = v3_newton_d(amp, [bal[0].checked_mul(pre[0])?, bal[1].checked_mul(ps)?.checked_mul(pre[1])?.checked_div(e(18))?])?;
    }
    let mut b2 = bal;
    b2[i] = b2[i].checked_add(dx)?;
    let mut xp = [b2[0].checked_mul(pre[0])?, b2[1].checked_mul(ps)?.checked_mul(pre[1])?.checked_div(e(18))?];
    *w = Sw { xp: xp.to_vec(), d, ann: amp, gam: U256::ZERO, sc: vec![to_f64(pre[0]), to_f64(ps) * to_f64(pre[1]) / 1e18], fee: unpack3(sl(s, a, 26)) };
    let y = v3_get_y(amp, xp, d, j)?;
    if y >= xp[j] {
        return None;
    }
    let mut dy = xp[j].checked_sub(y)?.checked_sub(u(1))?;
    xp[j] = y;
    if j > 0 {
        dy = dy.checked_mul(e(18))?.checked_div(ps)?;
    }
    dy = dy.checked_div(pre[j])?;
    let fee = v3_fee(xp, sl(s, a, 26))?;
    let fee_amt = fee.checked_mul(dy)?.checked_div(e(10))?;
    let out = dy.checked_sub(fee_amt)?;
    // exchange() then stores the post-trade balances and runs newton_D on them: "!balance" if the ratio >= 10000
    let admin = fee_amt.checked_mul(sl(s, a, 27))?.checked_mul(sl(s, a, 28))?.checked_div(e(20))?;
    let yj = bal[j].checked_sub(out)?.checked_sub(admin)?.checked_mul(pre[j])?;
    let yj = if j > 0 { yj.checked_mul(ps)?.checked_div(e(18))? } else { yj };
    let bi = bal[i].checked_add(dx)?;
    let mut post = [U256::ZERO; 2];
    post[i] = if i > 0 { bi.checked_mul(ps)?.checked_mul(pre[i])?.checked_div(e(18))? } else { bi.checked_mul(pre[i])? };
    post[j] = yj;
    let d_post = v3_newton_d(amp, post)?;
    let vp_preop = e(18).checked_mul(xcp_of(sl(s, a, 21), sl(s, a, 1))?)?.checked_div(sl(s, a, 32))?;
    v3_tweak(s, a, amp, post, d_post, vp_preop)?;
    Some(out)
}

// ---------------- Public API ----------------

/// Learned once per pool (may use State::call, e.g. for immutables stored in bytecode).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let ok = |sig: &str| s.call(a, &sel(sig)).is_some_and(|r| r.len() >= 32);
    let mut coin2 = sel("coins(uint256)");
    coin2.extend_from_slice(&U256::from(2u8).to_be_bytes::<32>());
    let n = if !p.tokens.is_empty() { p.tokens.len() } else if s.call(a, &coin2).is_some_and(|r| r.len() >= 32) { 3 } else { 2 };
    let kind = if ok("VIEW()") {
        Kind::V3
    } else if ok("MATH()") {
        match (n, ok("WETH20()")) {
            (3, true) => Kind::Ng3w,
            (3, false) => Kind::Ng3,
            _ if ok("xcp_ma_time()") && !ok("donation_shares()") => Kind::Tc20,
            _ if ok("donation_shares()") => Kind::Tc41,
            _ => Kind::Ng2,
        }
    } else if n == 3 {
        Kind::Old3
    } else {
        Kind::Old2
    };
    if kind == Kind::V3 && !sl(s, p.address, 0).is_zero() {
        return None;
    }
    let mut pre = [U256::ZERO; 3];
    if matches!(kind, Kind::Old2 | Kind::Old3) {
        for k in 0..n {
            let mut cd = sel("coins(uint256)");
            cd.extend_from_slice(&U256::from(k).to_be_bytes::<32>());
            let c = s.call(a, &cd)?;
            let t = Address::from_slice(c.get(12..32)?);
            let dec = U256::from_be_slice(s.call(t, &sel("decimals()"))?.get(..32)?).saturating_to::<u32>();
            pre[k] = e(18u32.saturating_sub(dec));
        }
    }
    if matches!(kind, Kind::Ng2 | Kind::Tc20 | Kind::Tc41 | Kind::V3 | Kind::Ng3 | Kind::Ng3w) {
        let r = s.call(a, &sel("precisions()"))?;
        if r.len() < 32 * n {
            return None;
        }
        for k in 0..n {
            pre[k] = word(&r, k);
        }
    }
    Some(Params { kind, pre })
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// Read storage with State::slot; use State::call only where the contract itself calls an external contract whose
/// result cannot be read from storage (say so in REPORT.md).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    run(p, s, pool, i, j, x, &mut Sw::default())
}

fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, w: &mut Sw) -> Option<U256> {
    let a = pool.address;
    match p.kind {
        Kind::Ng2 => ng2_dy(s, a, &p.pre, LAY_NG2, i, j, x, w),
        Kind::Tc20 => ng2_dy(s, a, &p.pre, LAY_TC20, i, j, x, w),
        Kind::Tc41 => ng2_dy(s, a, &p.pre, LAY_TC41, i, j, x, w),
        Kind::Ng3 => ng3_dy(s, a, &p.pre, LAY_NG3, i, j, x, w),
        Kind::Ng3w => ng3_dy(s, a, &p.pre, LAY_WETH, i, j, x, w),
        Kind::Old3 => old3_dy(s, a, &p.pre, i, j, x, w),
        Kind::Old2 => old2_dy(s, a, &p.pre, i, j, x, w),
        Kind::V3 => v3_dy(s, a, &p.pre, i, j, x, w),
    }
}

/// The output coin's reserve y that keeps the invariant (D fixed) when the input coin holds `xi`.
fn solve_y(k: Kind, w: &Sw, i: usize, j: usize, xi: U256) -> Q<U256> {
    let mut x = w.xp.clone();
    x[i] = xi;
    match k {
        Kind::Ng2 => two_get_y(w.ann, w.gam, [x[0], x[1]], w.d, j, false).map(|y| y[0]),
        Kind::Tc20 => two_get_y(w.ann, w.gam, [x[0], x[1]], w.d, j, true).map(|y| y[0]),
        Kind::Tc41 | Kind::V3 => v3_get_y(w.ann, [x[0], x[1]], w.d, j),
        Kind::Ng3 | Kind::Ng3w => m3_get_y(w.ann, w.gam, [x[0], x[1], x[2]], w.d, j).map(|y| y[0]),
        Kind::Old3 => old_newton_y3(w.ann, w.gam, [x[0], x[1], x[2]], w.d, j),
        Kind::Old2 => old_newton_y2(w.ann, w.gam, [x[0], x[1]], w.d, j),
    }
}

/// One point of the swap path, input coin reserve X (xp units): output reserve y, fee-free rate m = -dy/dX, g = xp_j - y, the balance
/// indicator K = n^n prod x / S^n and kappa = dlnK/dX = 1/X - m/y - n (1 - m)/S.
struct Pt { xi: U256, x: f64, y: f64, s: f64, m: f64, g: f64, k: f64, kap: f64 }

/// Slope of the invariant's level curve at the point, analytically. Cryptoswap: S = D sigma(k0), k0 = n^n prod x / D^n, sigma(k) = 1 + (1-k)
/// (1+gamma-k)^2 / (ann/10^4 gamma^2 k), so m = (1 + l/X)/(1 + l/y) with l = D k0 |sigma'(k0)|, |sigma'| = 10^4 (1+gamma-k)((1-k)(1+2k)+gamma)/(ann gamma^2 k^2).
/// Stableswap kinds: m = (Ann + D_P/X)/(Ann + D_P/y), Ann = 2 amp/10^4, D_P = D^3/(4 X y).
fn path_pt(k: Kind, w: &Sw, i: usize, j: usize, xi: U256) -> Q<Pt> {
    let y = solve_y(k, w, i, j, xi)?;
    let mut v: Vec<f64> = w.xp.iter().map(|t| to_f64(*t)).collect();
    let (x0j, n, d) = (v[j], v.len() as i32, to_f64(w.d));
    (v[i], v[j]) = (to_f64(xi), to_f64(y));
    let (xf, yf) = (v[i], v[j]);
    let (s, prod) = (v.iter().sum::<f64>(), v.iter().product::<f64>());
    let nn = (n as f64).powi(n);
    let m = if matches!(k, Kind::V3 | Kind::Tc41) {
        let (ann, dp) = (2.0 * to_f64(w.ann) / 1e4, d * d * d / (4.0 * xf * yf));
        (ann + dp / xf) / (ann + dp / yf)
    } else {
        let (gam, k0) = (to_f64(w.gam) / 1e18, nn * prod / d.powi(n));
        let gp = 1.0 + gam;
        let sig = 1e4 * (gp - k0) * ((1.0 - k0) * (1.0 + 2.0 * k0) + gam) / (to_f64(w.ann) * gam * gam * k0 * k0);
        let l = d * k0 * sig;
        (1.0 + l / xf) / (1.0 + l / yf)
    };
    Some(Pt { xi, x: xf, y: yf, s, m, g: x0j - yf, k: nn * prod / s.powi(n), kap: 1.0 / xf - m / yf - n as f64 * (1.0 - m) / s })
}

/// The pool's fee fraction as a function of K: fee = out + (mid - out) F(K), with F and F' per fee form (see `fee_of` of the old code: v3/0.4.1 blend
/// G K/(G K + 1 - K), three coins with fee_gamma 0: K, else G/(G + 1 - K)); v3 clamps the fee to [1e-5, 1].
fn fee_k(k: Kind, f: &[U256; 3], n: usize) -> impl Fn(f64) -> (f64, f64) {
    let (mid, out, g) = (to_f64(f[0]) / 1e10, to_f64(f[1]) / 1e10, to_f64(f[2]) / 1e18);
    move |kk: f64| {
        let (fv, dv) = if matches!(k, Kind::V3 | Kind::Tc41) {
            (g * kk / (1.0 - kk * (1.0 - g)), g / (1.0 - kk * (1.0 - g)).powi(2))
        } else if g == 0.0 && n == 3 {
            (kk, 1.0)
        } else {
            (g / (g + 1.0 - kk), g / (g + 1.0 - kk).powi(2))
        };
        let phi = out + (mid - out) * fv;
        if k == Kind::V3 { (phi.clamp(1e-5, 1.0), if (1e-5..1.0).contains(&phi) { (mid - out) * dv } else { 0.0 }) } else { (phi, (mid - out) * dv) }
    }
}

/// A bound (never below) on the marginal output per input at every input from x on, in token units. With X the input coin's reserve and
/// m = -dy/dX the fee-free rate, out = g (1 - phi), g = xp_j - y, phi = Phi(K) the fee at the post-swap reserves, so the rate is r = m (1 - phi) - g phi',
/// phi' = Phi'(K) K kappa. Facts for the real-valued curve (all kinds): (1) y(X) is convex, so m only falls: the level set is the boundary of a convex set
/// {sum x - D sigma(k0) >= 0} (cryptoswap: sigma''(k) = 2 (1+gamma)^2/(ann/10^4 gamma^2 k^3) - 2/(..) >= 0 on (0,1]; the extra coins only add the multilinear
/// k0, whose Hessian along the tangent is (-)sigma' k0_xy > 0) or {Ann sum x - D^(n+1)/(n^n prod x) >= c} (stableswap, concave function);
/// (2) g rises. On a cell [a, b] the rate is at most m_a (1 - phi_lo) + g_b |Phi'|_max K_hi kappa_hi^s, s the sign that makes phi fall, where phi_lo = Phi(K_hi) (Phi
/// monotone in K), K_hi <= 1, and kappa_hi comes from interval arithmetic on 1/X - m/y - n(1-m)/S with X in [X_a, X_b], y <= y_a, m in [m_b, m_a] and S convex
/// (S >= S_a - max(m_a - 1, 0) (X_b - X_a)); the cell's K_hi is max(K_a, K_b) when kappa keeps one sign over it, else K_a + width kappa_hi^+ (K <= K_a + width sup K').
/// Cells are halved while kappa changes sign inside or Phi' moves more than 15% across them and the bump term is above 1e-6 of the rate. Far tail:
/// K <= K_t = n^n y_b prod_others / X_b^(n-1) <= 1/4 bounds phi from below by Phi(K_t) and Phi' K kappa by Phi'(K_t) K_t (1 + n m_b)/X; g/X <= g_b/X_b + m_b closes it. Times 1 + 1e-8.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let mut w = Sw::default();
    run(p, s, pool, i, j, x, &mut w)?;
    let (k, n) = (p.kind, w.xp.len());
    let phi = fee_k(k, &w.fee, n);
    let (mid, out) = (to_f64(w.fee[0]), to_f64(w.fee[1]));
    let fall_up = mid < out; // phi falls as K rises (the usual order)
    let others: f64 = w.xp.iter().enumerate().filter(|(t, _)| *t != i && *t != j).map(|(_, v)| to_f64(*v)).product();
    let mut a = path_pt(k, &w, i, j, w.xp[i])?;
    let r0 = |q: &Pt| { let (f, df) = phi(q.k); q.m * (1.0 - f) - q.g * df * q.k * q.kap };
    let mut best = r0(&a);
    let mut width = to_f64(x) * w.sc[i];
    'scan: for _ in 0..3000 {
        let kt = (n as f64).powi(n as i32) * a.y * others / a.x.powi(n as i32 - 1);
        if kt <= 0.25 {
            let (f, d) = phi(kt);
            let f_min = if fall_up { f } else { mid.min(out) / 1e10 };
            best = best.max(a.m * (1.0 - f_min) + d.abs() * kt * (1.0 + n as f64 * a.m) * (a.g / a.x + a.m));
            break;
        }
        loop {
            let xb = w.xp[i].max(a.xi) .checked_add(U256::from(width.max(1.0) as u128))?;
            let Some(b) = path_pt(k, &w, i, j, xb) else {
                width /= 2.0;
                if width < a.x * 1e-12 { break 'scan; }
                continue;
            };
            let dxw = b.x - a.x;
            let (slo, shi) = (a.s - (a.m - 1.0).max(0.0) * dxw, a.s.max(b.s));
            let t3 = |mm: f64| n as f64 * (mm - 1.0) / if mm >= 1.0 { slo } else { shi };
            let khi = 1.0 / a.x - b.m / a.y + t3(a.m);
            let klo = 1.0 / b.x - a.m / b.y + n as f64 * (b.m - 1.0) / if b.m >= 1.0 { shi } else { slo };
            let mono = klo >= 0.0 || khi <= 0.0;
            let kmax = if mono { a.k.max(b.k) } else { (a.k + dxw * khi.max(0.0)).min(b.k + dxw * (-klo).max(0.0)).min(1.0) };
            let (f_lo, dmax) = if fall_up { (phi(kmax).0, phi(kmax).1.abs()) } else { (mid.min(out) / 1e10, phi(kmax).1.abs()) };
            let ks = if fall_up { khi.max(0.0) } else { (-klo).max(0.0) };
            let bump = b.g * dmax * kmax * ks;
            let r = a.m * (1.0 - f_lo) + bump;
            let loose = !mono || dmax > 1.15 * phi(a.k.min(b.k)).1.abs();
            if !(loose && bump > 1e-6 * a.m) || width < a.x * 1e-9 {
                best = best.max(r).max(r0(&b));
                width *= 1.1;
                a = b;
                break;
            }
            width /= 2.0;
        }
    }
    Some(best * (1.0 + 1e-8) * w.sc[i] / w.sc[j])
}

#[cfg(test)]
mod fixed_math_tests {
    use super::*;

    #[test]
    fn decimal_scales_and_all_cube_root_seeds_match_reference() {
        // Cover the table and the fallback with every power representable by I256.
        for i in 0..=76 {
            assert_eq!(e(i), U256::from(10u8).pow(U256::from(i)));
            assert_eq!(ie(i as usize), I256::exp10(i as usize));
        }
        assert_eq!(CBRT_SCALE_LIMIT, U256::from_str_radix("115792089237316195423570985008687907853269", 10).unwrap());
        // floor(log2(x)) is always in [0, 255]. This covers every seed.
        for l in 0..=255 {
            let rem = u(l % 3);
            let reference = two().wrapping_pow(u(l / 3)).wrapping_mul(u(1260).wrapping_pow(rem)) / u(1000).wrapping_pow(rem);
            assert_eq!(cbrt_seed(l), reference);
        }
    }

    #[test]
    fn exp_constants_match_reference_at_boundaries_and_across_the_domain() {
        let lo = -41_446_531_673_892_822_313_i128;
        let hi = 135_305_999_368_893_231_589_i128;
        let corrections = [-1, 0, 1];
        for x in (0..=128).map(|i| lo + (hi - lo) * i / 128).chain([lo, hi, 0]) {
            for dx in corrections {
                let input = I256::try_from(x + dx).unwrap();
                assert_eq!(wad_exp(input), wad_exp_reference(input));
            }
        }
    }

    fn wad_exp_reference(x: I256) -> Q<U256> {
        let c = |d: &str| I256::from_dec_str(d).unwrap();
        if x <= c("-41446531673892822313") {
            return Some(U256::ZERO);
        }
        if x >= c("135305999368893231589") {
            return None;
        }
        let k0 = c("54916777467707473351141471128");
        let mut x = x.wrapping_shl(78).wrapping_div(c("3814697265625"));
        let k = x.wrapping_shl(96).wrapping_div(k0).wrapping_add(c("39614081257132168796771975168")).asr(96);
        x = x.wrapping_sub(k.wrapping_mul(k0));
        let y = x.wrapping_add(c("1346386616545796478920950773328")).wrapping_mul(x).asr(96).wrapping_add(c("57155421227552351082224309758442"));
        let p = y.wrapping_add(x).wrapping_sub(c("94201549194550492254356042504812")).wrapping_mul(y).asr(96)
            .wrapping_add(c("28719021644029726153956944680412240")).wrapping_mul(x)
            .wrapping_add(c("4385272521454847904659076985693276").wrapping_shl(96));
        let mut q = x.wrapping_sub(c("2855989394907223263936484059900")).wrapping_mul(x).asr(96).wrapping_add(c("50020603652535783019961831881945"));
        q = q.wrapping_mul(x).asr(96).wrapping_sub(c("533845033583426703283633433725380"));
        q = q.wrapping_mul(x).asr(96).wrapping_add(c("3604857256930695427073651918091429"));
        q = q.wrapping_mul(x).asr(96).wrapping_sub(c("14423608567350463180887372962807573"));
        q = q.wrapping_mul(x).asr(96).wrapping_add(c("26449188498355588339934803723976023"));
        let r = p.checked_div(q)?;
        // snekmate: r = (r * 3822833074963236453042738258902158003155416615667) >> (195 - k), int256 checked arithmetic
        let sh = c("195").wrapping_sub(k);
        if sh.is_negative() {
            return None;
        }
        let sh = usize::try_from(sh.into_raw()).ok()?;
        if sh >= 256 {
            return None;
        }
        let prod = r.into_raw().checked_mul(U256::from_str_radix("3822833074963236453042738258902158003155416615667", 10).unwrap())?;
        let out = prod >> sh;
        I256::try_from(out).ok()?;
        Some(out)
    }
}
