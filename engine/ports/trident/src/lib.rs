//! SushiSwap Trident (ConstantProductPool and StablePool) over BentoBox, bit-exact for the real sequence
//! `bento.deposit(tokenIn, executor, pool, x, 0)` then `pool.swap(abi.encode(tokenIn, recipient, true))`.
//! Sources: the Sourcify-verified ConstantProductPool / StablePool (solc 0.8.10) and BentoBoxV1 (solc 0.6.12).
use alloy_primitives::{keccak256, Address, B256, U256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256;      // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64;    // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

#[derive(Clone)]
pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

/// Immutables of the pool: BentoBox, token0, swapFee, and for a StablePool 10^decimals of both tokens.
pub struct Params { pub bento: Address, pub token0: Address, pub fee: U256, pub stable: Option<(U256, U256)> }

const MAX_FEE: u64 = 10_000;
const MIN_SHARE: u64 = 1000; // BentoBox MINIMUM_SHARE_BALANCE
const CP_ID: &[u8] = b"Trident:ConstantProduct";
const ST_ID: &[u8] = b"Trident:StablePool";

fn u(n: u64) -> U256 { U256::from(n) }
fn mask(bits: usize) -> U256 { (U256::from(1u8) << bits) - U256::from(1u8) }
fn e12() -> U256 { u(1_000_000_000_000) }
fn fixed(n: u64) -> B256 { B256::from(u(n)) }

fn get(s: &dyn State, to: Address, sig: &str) -> Option<Vec<u8>> {
    let r = s.call(to, &keccak256(sig)[..4])?;
    (r.len() >= 32).then_some(r)
}

fn word(d: &[u8]) -> U256 { U256::from_be_slice(&d[..32]) }

/// mapping(address => ...) slot of `key` at mapping slot `n`.
fn map(key: Address, n: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(key.as_slice());
    b[56..].copy_from_slice(&n.to_be_bytes());
    keccak256(b)
}

/// BentoBox balanceOf[token][holder] (mapping slot 6).
fn bal_slot(token: Address, holder: Address) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(holder.as_slice());
    b[32..].copy_from_slice(map(token, 6).as_slice());
    keccak256(b)
}

/// Learned once per pool: BentoBox, token0 (order of the reserves), swapFee, pool kind and decimals (all immutables).
/// None for pool kinds that are not ported (ConcentratedLiquidity, Index).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let bento = Address::from_word(B256::from_slice(&get(s, p.address, "bento()")?[..32]));
    let token0 = Address::from_word(B256::from_slice(&get(s, p.address, "token0()")?[..32]));
    let fee = word(&get(s, p.address, "swapFee()")?);
    let id = get(s, p.address, "poolIdentifier()")?;
    let is = |n: &[u8]| id[..n.len()] == *n && id[n.len()..32].iter().all(|b| *b == 0);
    let stable = if is(CP_ID) { None } else if is(ST_ID) {
        Some((word(&get(s, p.address, "decimals0()")?), word(&get(s, p.address, "decimals1()")?)))
    } else { return None };
    (p.tokens.len() == 2 && p.tokens.contains(&token0) && fee <= u(MAX_FEE)).then_some(Params { bento, token0, fee, stable })
}

/// BentoBox `totals[token]`: (elastic, base), elastic in the low 128 bits.
fn totals(s: &dyn State, bento: Address, token: Address) -> (U256, U256) {
    let w = s.slot(bento, map(token, 7));
    (w & mask(128), w >> 128usize)
}

/// RebaseLibrary.toElastic(roundUp = false) as the pools compute it (0.8 checked math).
fn to_elastic((e, b): (U256, U256), base: U256) -> Option<U256> {
    if b.is_zero() { Some(base) } else { Some(base.checked_mul(e)? / b) }
}

/// BentoBox.withdraw(token, pool, to, amount, 0) (share = toBase(amount, true)) and the transfer out; returns the share.
/// `bal` is the pool's BentoBox balance of the token. None where it reverts.
fn withdraw_amount(s: &dyn State, bento: Address, token: Address, tot @ (e, b): (U256, U256), bal: U256, amount: U256) -> Option<U256> {
    let share = if e.is_zero() { amount } else {
        if b.is_zero() { return None; }
        let base = amount.checked_mul(b)? / e;
        if base.checked_mul(e)? / b < amount { base + U256::from(1u8) } else { base }
    };
    settle_out(s, bento, token, tot, bal, amount, share)
}

/// BentoBox.withdraw(token, pool, to, 0, share) (amount = toElastic(share, false)) and the transfer out.
fn withdraw_share(s: &dyn State, bento: Address, token: Address, tot @ (e, b): (U256, U256), bal: U256, share: U256) -> Option<U256> {
    let amount = if share.is_zero() { return Some(U256::ZERO) } else if b.is_zero() { share } else { share.checked_mul(e)? / b };
    settle_out(s, bento, token, tot, bal, amount, share)
}

/// The common tail of BentoBox.withdraw: balance, totals, minimum base, and the tokens BentoBox holds idle.
fn settle_out(s: &dyn State, bento: Address, token: Address, (e, b): (U256, U256), bal: U256, amount: U256, share: U256) -> Option<U256> {
    let max = mask(128);
    if amount > max || share > max || bal < share || e < amount || b < share { return None; }
    let nb = b - share;
    if !nb.is_zero() && nb < u(MIN_SHARE) { return None; }
    // tokens lent to a strategy (strategyData[token].balance, bits 128..255) are not in the BentoBox: the ERC20 transfer fails
    let strat = s.slot(bento, map(token, 10)) >> 128usize;
    (amount <= e - strat.min(e)).then_some(amount)
}

fn k(x: U256, y: U256) -> Option<U256> {
    let a = x.checked_mul(y)? / e12();
    let b = (x.checked_mul(x)? / e12()).checked_add(y.checked_mul(y)? / e12())?;
    Some(a.checked_mul(b)? / e12())
}

fn f(x0: U256, y: U256) -> Option<U256> {
    let t = (y.checked_mul(y)? / e12()).checked_mul(y)? / e12();
    let a = x0.checked_mul(t)? / e12();
    let c = ((x0.checked_mul(x0)? / e12()).checked_mul(x0)? / e12()).checked_mul(y)? / e12();
    a.checked_add(c)
}

fn d(x0: U256, y: U256) -> Option<U256> {
    let a = u(3).checked_mul(x0)?.checked_mul(y.checked_mul(y)? / e12())? / e12();
    a.checked_add((x0.checked_mul(x0)? / e12()).checked_mul(x0)? / e12())
}

/// StablePool._get_y (Solidly x^3 y + x y^3 = k), up to 255 Newton steps, checked arithmetic.
fn get_y(x0: U256, xy: U256, mut y: U256) -> Option<U256> {
    for _ in 0..255 {
        let prev = y;
        let kk = f(x0, y)?;
        if kk < xy { y = y.checked_add((xy - kk).checked_mul(e12())?.checked_div(d(x0, y)?)?)?; }
        else { y = y.checked_sub((kk - xy).checked_mul(e12())?.checked_div(d(x0, y)?)?)?; }
        if (if y > prev { y - prev } else { prev - y }) <= U256::from(1u8) { return Some(y); }
    }
    Some(y)
}

/// StablePool._getAmountOut: its own body is `unchecked` (wrapping), the helper functions are checked.
fn stable_out(p: &Params, (dec0, dec1): (U256, U256), r0: U256, r1: U256, amount_in: U256, token0_in: bool) -> Option<U256> {
    let (a0, a1) = (r0.wrapping_mul(e12()) / dec0, r1.wrapping_mul(e12()) / dec1);
    let fd = amount_in.wrapping_sub(amount_in.wrapping_mul(p.fee) / u(MAX_FEE));
    let xy = k(a0, a1)?;
    let (ain, aout, din, dout) = if token0_in { (a0, a1, dec0, dec1) } else { (a1, a0, dec1, dec0) };
    let x0 = ain.wrapping_add(fd.wrapping_mul(e12()) / din);
    let y = get_y(x0, xy, aout)?;
    Some(aout.wrapping_sub(y).wrapping_mul(dout) / e12())
}

/// State read once for a swap of x: everything the deposit leaves behind.
struct Leg { zin: bool, tout: Address, bal_in: U256, bal_in_share: U256, bal_out: U256, tot_in: (U256, U256), tot_out: (U256, U256) }

/// BentoBox.deposit(tokenIn, executor, pool, x, 0): shares = floor(x * base / elastic), totals and the pool balance grow.
fn deposit(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Leg> {
    let (tin, tout) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if i == j || pool.tokens.len() != 2 || !s.slot(pool.address, fixed(6)).eq(&U256::from(1u8)) { return None; } // nonReentrant
    let (zin, max) = (tin == p.token0, mask(128));
    let (e, b) = totals(s, p.bento, tin);
    if e.is_zero() || x > max { return None; }
    let share = x.checked_mul(b)? / e;
    if share > max || e + x > max || b + share > max || b + share < u(MIN_SHARE) { return None; }
    Some(Leg {
        zin, tout, bal_in_share: share,
        bal_in: s.slot(p.bento, bal_slot(tin, pool.address)).checked_add(share)?,
        bal_out: s.slot(p.bento, bal_slot(tout, pool.address)),
        tot_in: (e + x, b + share),
        tot_out: totals(s, p.bento, tout),
    })
}

/// Exact output (tokens) for exact input x of tokens[i] -> tokens[j] through deposit + swap; None where either reverts.
/// A deposit that credits zero shares is not rejected: the chain pays out whatever the pool owes (often 0).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let l = deposit(p, s, pool, i, j, x)?;
    match p.stable {
        None => {
            let w = s.slot(pool.address, fixed(12));
            let (r0, r1) = (w & mask(112), (w >> 112usize) & mask(112));
            if r0.is_zero() { return None; } // PoolUninitialized
            let (rin, rout) = if l.zin { (r0, r1) } else { (r1, r0) };
            let aif = l.bal_in.wrapping_sub(rin).checked_mul(u(MAX_FEE) - p.fee)?;
            let sout = aif.checked_mul(rout)?.checked_div(rin.checked_mul(u(MAX_FEE))?.checked_add(aif)?)?;
            // _update: both new balances must fit uint112 (the out balance wraps if sout > balance)
            if l.bal_in > mask(112) || l.bal_out.wrapping_sub(sout) > mask(112) { return None; }
            withdraw_share(s, p.bento, l.tout, l.tot_out, l.bal_out, sout)
        }
        Some(dec) => {
            let (r0, r1) = (s.slot(pool.address, fixed(10)), s.slot(pool.address, fixed(11)));
            let bi = to_elastic(l.tot_in, l.bal_in)?;
            to_elastic(l.tot_out, l.bal_out)?; // computed (and may revert) in _getReservesAndBalances
            let amount_in = bi.wrapping_sub(if l.zin { r0 } else { r1 });
            let out = stable_out(p, dec, r0, r1, amount_in, l.zin)?;
            withdraw_amount(s, p.bento, l.tout, l.tot_out, l.bal_out, out)
        }
    }
}

fn up(x: f64) -> f64 {
    if x <= 0.0 { 0.0 } else { x.next_up() }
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

/// Proven output bound out(x) <= min(c + r x / (1 + b x), k) for every input that executes now (r13/families/trident_cp.md),
/// ConstantProductPool only. alpha = Bi/Ei, beta = Eo/Bo, gamma = 1 - fee/1e4, u = max(Zi - Ri, 0), d = Ri + gamma u:
/// c = beta gamma Ro u / d, r = beta alpha gamma Ro Ri / d^2, b = alpha gamma / d,
/// k = min(beta Ro, floor(Eo Zo / Bo), Eo - min(strategy, Eo)). Rounding is outward. Zero output when gamma = 0.
/// StablePool: `stable_curve`. None for an uninitialised or locked pool, Ei, Bi, Bo or Ri zero, or a missing token.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (tin, tout) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if i == j || pool.tokens.len() != 2 || !s.slot(pool.address, fixed(6)).eq(&u(1)) || !pool.tokens.contains(&p.token0) || p.fee > u(MAX_FEE) { return None; }
    if let Some(dec) = p.stable {
        return stable_curve(p, s, pool, tin, tout, dec);
    }
    let w = s.slot(pool.address, fixed(12));
    let (r0, r1) = (w & mask(112), (w >> 112usize) & mask(112));
    if r0.is_zero() { return None; }
    let (ri, ro) = if tin == p.token0 { (r0, r1) } else { (r1, r0) };
    let ((ei, bi), (eo, bo)) = (totals(s, p.bento, tin), totals(s, p.bento, tout));
    if ei.is_zero() || bi.is_zero() || bo.is_zero() || ri.is_zero() { return None; }
    if p.fee == u(MAX_FEE) { return Some((0.0, 0.0, 0.0, 0.0)); }
    let zi = s.slot(p.bento, bal_slot(tin, pool.address));
    let zo = s.slot(p.bento, bal_slot(tout, pool.address));
    let strat = s.slot(p.bento, map(tout, 10)) >> 128usize;
    let surplus = zi.saturating_sub(ri);
    let gm = (MAX_FEE - p.fee.to::<u64>()) as f64 / MAX_FEE as f64;
    let (gu, gd) = (up(gm), dn(gm));
    let (al_u, al_d) = (up(fup(bi) / fdn(ei)), dn(fdn(bi) / fup(ei)));
    let be_u = up(fup(eo) / fdn(bo));
    let (ri_u, ro_u, u_u) = (fup(ri), fup(ro), fup(surplus));
    let d_dn = dn(fdn(ri) + dn(gd * fdn(surplus)));
    let d_up = up(ri_u + up(gu * u_u));
    let mul = |a: f64, b: f64| if a == 0.0 || b == 0.0 { 0.0 } else { up(a * b) };
    let dv = |a: f64, b: f64| if a == 0.0 { 0.0 } else { up(a / b) };
    let c = dv(mul(mul(be_u, gu), mul(ro_u, u_u)), d_dn);
    let r = dv(dv(mul(mul(mul(be_u, al_u), gu), mul(ro_u, ri_u)), d_dn), d_dn);
    let b = dn(dn(al_d * gd) / d_up);
    let cap = [Some(mul(be_u, ro_u)), eo.checked_mul(zo).map(|v| fup(v / bo)), Some(fup(eo - strat.min(eo)))];
    let k = cap.into_iter().flatten().fold(f64::INFINITY, f64::min);
    ([c, r, b, k].iter().all(|v| v.is_finite() && *v >= 0.0)).then_some((c, r, b, k))
}

/// StablePool: in reserves normalized to 1e12 (u in, v out) the payout of the
/// real invariant u v (u^2 + v^2) is at most r t / (1 + b t), r = v (3u^2 + v^2) / (u (u^2 + 3v^2)), b its largest curvature
/// (6.7). A deposit x is recognized as at most x + D, D = ceil(S E / B) + ceil(E / B) - R (S the pool's shares, E / B the
/// Bento rate; none when floor(S E / B) < R: a deficit wraps), so t <= a x + tau with the fee residual (3.6). The solver's
/// iterates and floored target add at most E (7.3) on the window where the curve reaches the withdrawable cap (7.5), where
/// no wrapped output settles (7.7). Every operation rounds outward. None where a premise fails.
fn stable_curve(p: &Params, s: &dyn State, pool: &Pool, tin: Address, tout: Address, (d0, d1): (U256, U256)) -> Option<(f64, f64, f64, f64)> {
    let (r0, r1) = (s.slot(pool.address, fixed(10)), s.slot(pool.address, fixed(11)));
    let (ri, ro, di, dj) = if tin == p.token0 { (r0, r1, d0, d1) } else { (r1, r0, d1, d0) };
    let ((ei, bi), (eo, bo)) = (totals(s, p.bento, tin), totals(s, p.bento, tout));
    let (si, so) = (s.slot(p.bento, bal_slot(tin, pool.address)), s.slot(p.bento, bal_slot(tout, pool.address)));
    if [ri, ro, di, dj, ei, bi, eo, bo].iter().any(|v| v.is_zero()) || si > bi || p.fee >= u(MAX_FEE) { return None; }
    let cdiv = |a: U256, b: U256| a / b + U256::from(!(a % b).is_zero() as u8);
    let se = si.checked_mul(ei)?;
    if se / bi < ri { return None; }
    let dc = cdiv(se, bi) + cdiv(ei, bi) - ri;
    let q = e12();
    let (uu, vv) = (ri.checked_mul(q)? / di, ro.checked_mul(q)? / dj);
    let c = (uu.checked_mul(uu)? / q).checked_mul(uu)? / q;
    if vv.is_zero() || c.is_zero() { return None; }
    let yi = vv.max(cdiv(k(uu, vv)?.checked_mul(q * u(2))?, c));
    let kreq = so.checked_mul(eo)? / bo;
    let kp = kreq.min(eo - (s.slot(p.bento, map(tout, 10)) >> 128usize).min(eo));
    vv.checked_mul(dj)?;
    if yi > vv { (yi - vv).checked_mul(dj)?.checked_add(q.checked_mul(kreq + u(1))?)?; }
    if kp.is_zero() { return None; }
    let (ul, uh, vl, vh) = (fdn(uu), fup(uu), fdn(vv), fup(vv));
    let (uh2, vh2, ul2, vl2) = (up(uh * uh), up(vh * vh), dn(ul * ul), dn(vl * vl));
    let r = up(up(vh * up(up(3.0 * uh2) + vh2)) / dn(ul * dn(ul2 + dn(3.0 * vl2))));
    let a3 = up(uh2 + up(3.0 * vh2));
    let bs = if uu <= vv {
        let d = fdn(vv - uu);
        dn(dn(d * d) / up(uh * a3))
    } else {
        let w = dn(fdn(uu - vv) * fdn(uu + vv));
        dn(dn(dn(6.0 * dn(w * w)) * dn(ul2 + vl2)) / up(up(uh * up(a3 * a3)) * up(up(3.0 * uh2) + vh2)))
    };
    let n = p.fee.to::<u64>();
    let g = { let (mut a, mut b) = (n, MAX_FEE); while b != 0 { (a, b) = (b, a % b); } a };
    let ef = if g == MAX_FEE { 0.0 } else { up((MAX_FEE - g) as f64 / 1e4) };
    let (sig_i, sig_j, qh) = (up(1e12 / fdn(di)), dn(1e12 / fup(dj)), up(fup(u(MAX_FEE) - p.fee) / 1e4));
    let (a, tau) = (up(sig_i * qh), up(sig_i * up(up(qh * fup(dc)) + ef)));
    let (zl, zh) = (dn(1.0 + dn(bs * tau)), up(1.0 + up(bs * tau)));
    let c0 = up(up(up(r * tau) / zl) / sig_j);
    let re = up(up(up(r * a) / dn(zl * zl)) / sig_j);
    let kf = fup(kp);
    let be = dn(dn(bs * a) / zh).min(dn(re / up(2.0 * kf)));
    let x0 = up(fup(uu) + up(up(a * up(up(2.0 * kf) / re).min(fup(mask(128)))) + tau));
    let cf = fdn(c);
    let s2 = up(fup(uu + vv) / 1e12);
    let e = up(up(up(fup(yi) * up(up(4.0 * up(x0 / 1e12)) + 2.0)) / cf) + up(up(up(s2 * s2) + 1.0) * up(1e12 / cf)));
    let cc = up(c0 + up(e / sig_j));
    ([cc, re, be, kf].iter().all(|v| v.is_finite() && *v >= 0.0) && re > 0.0 && x0 < 1e70).then_some((cc, re, be, kf))
}

fn fl(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0.0, |acc, &l| acc * 18446744073709551616.0 + l as f64)
}

/// Analytic d(out)/d(in) at x of the continuous curve (no floors), in token units.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let l = deposit(p, s, pool, i, j, x)?;
    let m = MAX_FEE as f64;
    let fee = 1.0 - fl(p.fee) / m;
    match p.stable {
        None => {
            let w = s.slot(pool.address, fixed(12));
            let (r0, r1) = (w & mask(112), (w >> 112usize) & mask(112));
            let (rin, rout) = if l.zin { (r0, r1) } else { (r1, r0) };
            let (ri, ro, ain) = (fl(rin), fl(rout), fl(l.bal_in.wrapping_sub(rin)));
            let (e, b) = (l.tot_in.0 - x, l.tot_in.1 - l.bal_in_share);
            let den = ri * m + ain * fl(u(MAX_FEE) - p.fee);
            let dsout = fl(u(MAX_FEE) - p.fee) * ro * ri * m / (den * den);
            Some(fl(b) / fl(e) * dsout * fl(l.tot_out.0) / fl(l.tot_out.1))
        }
        Some((dec0, dec1)) => {
            let (r0, r1) = (s.slot(pool.address, fixed(10)), s.slot(pool.address, fixed(11)));
            let amount_in = to_elastic(l.tot_in, l.bal_in)?.wrapping_sub(if l.zin { r0 } else { r1 });
            let (a0, a1) = (r0 * e12() / dec0, r1 * e12() / dec1);
            let fd = amount_in - amount_in * p.fee / u(MAX_FEE);
            let (ain, aout, din, dout) = if l.zin { (a0, a1, dec0, dec1) } else { (a1, a0, dec1, dec0) };
            let y = get_y(ain + fd * e12() / din, k(a0, a1)?, aout)?;
            let (xf, yf) = (fl(ain + fd * e12() / din), fl(y));
            let dy = (3.0 * xf * xf * yf + yf * yf * yf) / (xf * xf * xf + 3.0 * xf * yf * yf);
            Some(fee * dy * fl(dout) / fl(din))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use std::collections::HashMap;

    struct M(HashMap<(Address, B256), U256>);
    impl State for M {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 0 }
    }

    const POOL: Address = address!("0000000000000000000000000000000000000100");
    const BENTO: Address = address!("0000000000000000000000000000000000000200");
    const T0: Address = address!("0000000000000000000000000000000000000301");
    const T1: Address = address!("0000000000000000000000000000000000000302");

    /// Bento (elastic, base) per token, pool reserves, pool share balances, strategy balance of token1 and token0, fee.
    #[derive(Clone)]
    struct Cfg { tot: [(U256, U256); 2], res: [U256; 2], zb: [U256; 2], strat: [U256; 2], fee: u64 }

    fn build(c: &Cfg) -> (M, Params, Pool) {
        let mut m = HashMap::new();
        m.insert((POOL, fixed(6)), u(1));
        m.insert((POOL, fixed(12)), c.res[0] | c.res[1] << 112usize);
        for (k, t) in [T0, T1].into_iter().enumerate() {
            m.insert((BENTO, map(t, 7)), c.tot[k].0 | c.tot[k].1 << 128usize);
            m.insert((BENTO, bal_slot(t, POOL)), c.zb[k]);
            m.insert((BENTO, map(t, 10)), c.strat[k] << 128usize);
        }
        let p = Params { bento: BENTO, token0: T0, fee: u(c.fee), stable: None };
        (M(m), p, Pool { address: POOL, hub: Address::ZERO, id: B256::ZERO, tokens: vec![T0, T1] })
    }

    fn to_f64(x: U256) -> f64 { fl(x) }

    fn eval((c, r, b, k): (f64, f64, f64, f64), x: U256) -> f64 {
        up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k)
    }

    fn pow10(n: u32) -> U256 { U256::from(10u8).pow(U256::from(n)) }

    /// Reference vectors (successful full quotes), mapped onto the fixture: Bento elastic ein/eout, base 1e9 on both sides,
    /// both pool reserves `reserve`, input-side share balance reserve + surplus, output balance = reserve, no strategy.
    #[test]
    #[ignore = "requires reference quote vectors"]
    fn r13_vectors() {
        let (mut n, mut same, mut worst) = (0u32, 0u32, 0.0f64);
        let path = std::env::var("TRIDENT_VECTOR_FILE").expect("Set TRIDENT_VECTOR_FILE to the reference JSONL");
        let vectors = std::fs::read_to_string(path).expect("read reference quote vectors");
        for l in vectors.lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let g = |k: &str| U256::from_str_radix(v[k].as_str().unwrap(), 10).unwrap();
            let (x, out, zf) = (g("x"), g("out"), v["zf"].as_bool().unwrap());
            let (res, base) = (g("reserve"), g("base"));
            let zi = res.saturating_sub(U256::from((-v["surplus"].as_i64().unwrap()).max(0) as u64)) + U256::from(v["surplus"].as_i64().unwrap().max(0) as u64);
            let (ti, to) = ((g("ein"), base), (g("eout"), base));
            let c = if zf {
                Cfg { tot: [ti, to], res: [res; 2], zb: [zi, res], strat: [U256::ZERO; 2], fee: v["fee"].as_u64().unwrap() }
            } else {
                Cfg { tot: [to, ti], res: [res; 2], zb: [res, zi], strat: [U256::ZERO; 2], fee: v["fee"].as_u64().unwrap() }
            };
            let (m, p, pool) = build(&c);
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            let cv = curve(&p, &m, &pool, i, j).expect("curve");
            if let Some(y) = quote(&p, &m, &pool, i, j, x) {
                same += (y == out) as u32;
                assert!(fup(y) <= eval(cv, x), "exact {y} above {cv:?} at {x}");
            }
            assert!(fup(out) <= eval(cv, x), "vector out {out} above {cv:?} at {x}: {l}");
            if !out.is_zero() { worst = worst.max(to_f64(out) / eval(cv, x)); }
            n += 1;
        }
        println!("{n} vectors under the curve, {same} reproduced exactly by quote, closest ratio out/bound {worst}");
        assert!(n >= 300 && same * 10 >= n * 9);
    }

    /// Both token orders against the exact deposit + swap + withdraw: Bento ratios 1e-3..1e18 on both sides, reserves 1e3..1e30,
    /// surplus or deficit in shares, fees 0..10000, pool balances and strategy lending, inputs 1..2^256 and every success edge.
    #[test]
    fn curve_bounds_every_output() {
        let mut seed = 424242u64;
        let mut rnd = move |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (seed >> 33) as usize % n };
        let tots = [(1_000u128, 1_000_000_000u128), (1_000_000_000, 1_000_000_000), (10u128.pow(18), 1_000_000_000), (1_000_000, 10u128.pow(18)), (10u128.pow(27), 1_000_000_000), (5_000_000_007, 4_999_999_999), (10u128.pow(15), 10u128.pow(15)), (3_000, 1_000_000)];
        let res = [pow10(3), pow10(6), pow10(12), pow10(18), pow10(30)];
        let sur: [i64; 7] = [-100, -1, 0, 1, 7, 1000, 1_000_000];
        let fees = [0u64, 1, 30, 9999, 10000, 500];
        let (mut n, mut worst, mut nones, mut worst_case) = (0u64, 0.0f64, 0u32, String::new());
        for _ in 0..800 {
            let tot = [0, 1].map(|_| { let (e, b) = tots[rnd(8)]; (U256::from(e), U256::from(b)) });
            let r = [res[rnd(5)], res[rnd(5)]];
            let zb = [0, 1].map(|k| {
                let sh = sur[rnd(7)];
                let base = r[k];
                match rnd(5) { 0 => base / U256::from(2u8), 1 => base * U256::from(3u8), _ => if sh >= 0 { base + U256::from(sh as u64) } else { base.saturating_sub(U256::from((-sh) as u64)) } }
            });
            let strat = [0, 1].map(|k| [U256::ZERO, tot[k].0 / U256::from(3u8), tot[k].0 * U256::from(2u8)][rnd(3)]);
            let (m, p, pool) = build(&Cfg { tot, res: r, zb, strat, fee: fees[rnd(6)] });
            for (i, j) in [(0usize, 1usize), (1, 0)] {
                let cv = curve(&p, &m, &pool, i, j);
                let mut xs: Vec<U256> = (0..).map(|t| 1.1f64.powi(t)).take_while(|&x| x < 3.5e38).map(|x| U256::from(x as u128)).collect();
                xs.extend([U256::from(u128::MAX), U256::from(1u8) << 128usize, U256::from(1u8) << 255usize, U256::MAX]);
                xs.dedup();
                let ys: Vec<Option<U256>> = xs.iter().map(|&x| quote(&p, &m, &pool, i, j, x)).collect();
                for t in 1..xs.len() {
                    if ys[t - 1].is_some() && ys[t].is_none() {
                        let (mut lo, mut hi) = (xs[t - 1], xs[t]);
                        while hi - lo > U256::from(1u8) {
                            let mid = (lo + hi) / U256::from(2u8);
                            if quote(&p, &m, &pool, i, j, mid).is_some() { lo = mid } else { hi = mid }
                        }
                        xs.extend([lo, lo - U256::from(1u8)]);
                    }
                }
                let Some(cv) = cv else { nones += 1; continue };
                for x in xs {
                    let Some(y) = quote(&p, &m, &pool, i, j, x) else { continue };
                    let h = eval(cv, x);
                    assert!(fup(y) <= h, "{i}->{j} x {x}: out {y} above {h} {cv:?}");
                    if !y.is_zero() && to_f64(y) / h > worst { worst = to_f64(y) / h; worst_case = format!("{i}->{j} x {x}"); }
                    n += 1;
                }
            }
        }
        println!("{n} outputs under the bound ({nones} pair-states with curve None), closest ratio out/bound {worst} at {worst_case}");
        assert!(n > 20_000);
    }

    /// StablePool against the exact deposit + swap + withdraw: 6 and 18 decimals, balanced and skewed reserves (u < v, u > v),
    /// Bento rates 1..1000, surplus shares, fees 0..9999, inputs 1..2^128 and the success edges.
    #[test]
    fn stable_curve_bounds_every_output() {
        let mut seed = 777u64;
        let mut rnd = move |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (seed >> 33) as usize % n };
        let (mut n, mut some, mut worst) = (0u64, 0u32, 0.0f64);
        for _ in 0..120 {
            let dec = [0, 1].map(|_| [6u32, 18][rnd(2)]);
            let mut res = [pow10(dec[0] + 6), pow10(dec[1] + 6)];
            let sk = rnd(2);
            res[sk] *= U256::from([1u64, 3, 1000][rnd(3)]);
            let mut m = HashMap::new();
            m.insert((POOL, fixed(6)), u(1));
            for (k, t) in [T0, T1].into_iter().enumerate() {
                let rate = U256::from([1u64, 2, 1000][rnd(3)]);
                let sh = (res[k] + rate - u(1)) / rate + U256::from([0u64, 1, 1000][rnd(3)]);
                m.insert((POOL, fixed(10 + k as u64)), res[k]);
                m.insert((BENTO, map(t, 7)), sh * u(4) * rate | (sh * u(4)) << 128usize);
                m.insert((BENTO, bal_slot(t, POOL)), sh);
            }
            let p = Params { bento: BENTO, token0: T0, fee: u([0u64, 1, 30, 500, 9999][rnd(5)]), stable: Some((pow10(dec[0]), pow10(dec[1]))) };
            let (m, pool) = (M(m), Pool { address: POOL, hub: Address::ZERO, id: B256::ZERO, tokens: vec![T0, T1] });
            for (i, j) in [(0usize, 1usize), (1, 0)] {
                let Some(cv) = curve(&p, &m, &pool, i, j) else { continue };
                some += 1;
                let mut xs: Vec<U256> = (0..).map(|t| 1.1f64.powi(t)).take_while(|&x| x < 3.4e38).map(|x| U256::from(x as u128)).collect();
                xs.push(U256::from(u128::MAX));
                for x in xs {
                    let Some(y) = quote(&p, &m, &pool, i, j, x) else { continue };
                    let h = eval(cv, x);
                    assert!(fup(y) <= h, "{i}->{j} x {x}: out {y} above {h} {cv:?}");
                    if !y.is_zero() { worst = worst.max(to_f64(y) / h); }
                    n += 1;
                }
            }
        }
        println!("{n} stable outputs under the bound over {some} pair-states, closest ratio out/bound {worst}");
        assert!(n > 10_000 && some > 200 && worst > 0.99);
    }

    /// StablePool, uninitialised pool, locked pool, empty Bento totals, same token: None; fee 100%: zero.
    #[test]
    fn curve_none_cases() {
        let c = Cfg { tot: [(pow10(9), pow10(9)); 2], res: [pow10(6); 2], zb: [pow10(6); 2], strat: [U256::ZERO; 2], fee: 30 };
        let (m, p, pool) = build(&c);
        assert!(curve(&p, &m, &pool, 0, 1).is_some() && curve(&p, &m, &pool, 0, 0).is_none() && curve(&p, &m, &pool, 0, 2).is_none());
        let st = Params { stable: Some((pow10(6), pow10(6))), ..Params { bento: p.bento, token0: p.token0, fee: p.fee, stable: None } };
        assert!(curve(&st, &m, &pool, 0, 1).is_none());
        let (mut m2, p2, pool2) = build(&c);
        m2.0.insert((POOL, fixed(12)), U256::ZERO);
        assert!(curve(&p2, &m2, &pool2, 0, 1).is_none());
        let (mut m3, p3, pool3) = build(&c);
        m3.0.insert((POOL, fixed(6)), u(2));
        assert!(curve(&p3, &m3, &pool3, 0, 1).is_none());
        let (mut m4, p4, pool4) = build(&c);
        m4.0.insert((BENTO, map(T0, 7)), U256::ZERO);
        assert!(curve(&p4, &m4, &pool4, 0, 1).is_none());
        let (m5, p5, pool5) = build(&Cfg { fee: 10_000, ..c });
        assert_eq!(curve(&p5, &m5, &pool5, 0, 1), Some((0.0, 0.0, 0.0, 0.0)));
        assert_eq!(quote(&p5, &m5, &pool5, 0, 1, pow10(8)), Some(U256::ZERO));
    }
}
