//! Wombat PoolV2 / HighCovRatioFeePoolV2 `swap(fromToken, toToken, fromAmount, minimumToAmount, to, deadline)`, bit-exact.
//! Source: the Sourcify-verified implementation 0x82e62f4e... (solc 0.8.18): PoolV2._quoteFrom/_swap/swap, HighCovRatioFeePoolV2,
//! CoreV2._swapQuoteFunc/_solveQuad, DSMath, SignedSafeMath and Asset.addCash/removeCash.
use alloy_primitives::{keccak256, Address, B256, I256, U256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256;      // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64;    // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

/// `tokens` must be the pool's `getTokens()` (the TSV leaves them empty).
#[derive(Clone)]
pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

/// The Wombat Asset of each token and the token's decimals (both immutable), in the order of `Pool::tokens`.
pub struct Params { pub assets: Vec<(Address, u32)>, slots: Vec<u64>, rated: bool }

// Storage of the pool proxy (OpenZeppelin upgradeable v4 layout, PoolV2, HighCovRatioFeePoolV2), checked against the getters.
const STATUS: u64 = 101; // ReentrancyGuardUpgradeable._status (1 = not entered)
const PAUSED: u64 = 151; // PausableUpgradeable._paused
const PAUSED_ASSETS: u64 = 201; // PausableAssets._pausedAssets
const AMP: u64 = 202; // ampFactor
const HAIRCUT: u64 = 203; // haircutRate
const ASSET_VALUES: u64 = 212; // _assets.values (AssetMap: keys 211, values 212, indexOf 213)
const COV: u64 = 264; // startCovRatio (low 128) | endCovRatio (high 128)

const WAD: u64 = 1_000_000_000_000_000_000;

fn u(n: u64) -> U256 { U256::from(n) }
fn fixed(n: u64) -> B256 { B256::from(u(n)) }
fn mask(bits: usize) -> U256 { (U256::from(1u8) << bits) - U256::from(1u8) }
fn map(key: Address, n: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(key.as_slice());
    b[56..].copy_from_slice(&n.to_be_bytes());
    keccak256(b)
}

fn call(s: &dyn State, to: Address, sig: &str, arg: Option<Address>) -> Option<U256> {
    let mut d = keccak256(sig)[..4].to_vec();
    if let Some(a) = arg { d.extend_from_slice(a.into_word().as_slice()); }
    let r = s.call(to, &d)?;
    (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
}

/// Learned once per pool: `addressOfAsset(token)`, `underlyingTokenDecimals()`, the Asset's cash|liability slot (the slot after its
/// `pool` field: 9 in the old Asset, 11 in the one with name/version fallbacks), and whether the assets are rate-based (DynamicPoolV2:
/// every asset answers `getRelativePrice()`). None for a pool whose layout is not PoolV2/HighCovRatioFeePoolV2 (checked against the getters).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.tokens.len() < 2 { return None; }
    let cov = s.slot(p.address, fixed(COV));
    let lay = call(s, p.address, "ampFactor()", None)? == s.slot(p.address, fixed(AMP))
        && call(s, p.address, "haircutRate()", None)? == s.slot(p.address, fixed(HAIRCUT))
        && call(s, p.address, "startCovRatio()", None)? == cov & mask(128)
        && call(s, p.address, "endCovRatio()", None)? == cov >> 128usize
        && call(s, p.address, "paused()", None)? == s.slot(p.address, fixed(PAUSED)) & mask(8);
    // VolatilePool(V2) (dynamic haircut, repeg after each swap) shares these slots but not the swap: its `repegData()` getter gives it away
    if !lay || s.call(p.address, &keccak256("repegData()")[..4]).is_some() { return None; }
    let mut rates = 0;
    let (mut assets, mut slots) = (vec![], vec![]);
    for t in &p.tokens {
        let a = Address::from_word(B256::from(call(s, p.address, "addressOfAsset(address)", Some(*t))?));
        assets.push((a, call(s, a, "underlyingTokenDecimals()", None)?.try_into().ok()?));
        let k = (6..=12u64).find(|&k| Address::from_word(B256::from(s.slot(a, fixed(k)) & mask(160))) == p.address)? + 1;
        let w = s.slot(a, fixed(k));
        if call(s, a, "cash()", None)? != w & mask(120) || call(s, a, "liability()", None)? != (w >> 120usize) & mask(120) { return None; }
        slots.push(k);
        rates += call(s, a, "getRelativePrice()", None).is_some() as usize;
    }
    if rates != 0 && rates != assets.len() { return None; }
    Some(Params { assets, slots, rated: rates != 0 })
}

// ---- DSMath (unsigned, checked) and SignedSafeMath (signed, checked) ----

fn wmul(x: U256, y: U256) -> Option<U256> { Some((x.checked_mul(y)?.checked_add(u(WAD / 2))?) / u(WAD)) }
fn wdiv(x: U256, y: U256) -> Option<U256> { x.checked_mul(u(WAD))?.checked_add(y / u(2))?.checked_div(y) }

fn i(n: i64) -> I256 { I256::try_from(n).unwrap() }
fn swmul(x: I256, y: I256) -> Option<I256> { x.checked_mul(y)?.checked_add(i(WAD as i64 / 2))?.checked_div(i(WAD as i64)) }
fn swdiv(x: I256, y: I256) -> Option<I256> { x.checked_mul(i(WAD as i64))?.checked_add(y.checked_div(i(2))?)?.checked_div(y) }

/// SignedSafeMath.sqrt(y, guess): Babylonian iteration from the guess. The contract loops until `x == z`; where it would
/// cycle forever the transaction runs out of gas, so more than 1000 steps is a revert.
fn sqrt_guess(y: I256, guess: I256) -> Option<I256> {
    if y > i(3) {
        let mut z = if guess > i(0) && guess <= y { guess } else if guess < i(0) && guess.checked_neg()? <= y { guess.checked_neg()? } else { y };
        let mut x = y.checked_div(z)?.checked_add(z)?.checked_div(i(2))?;
        for _ in 0..1000 {
            if x == z { return Some(z); }
            z = x;
            x = y.checked_div(x)?.checked_add(x)?.checked_div(i(2))?;
        }
        None
    } else { Some(if y.is_zero() { i(0) } else { i(1) }) }
}

/// CoreV2._solveQuad
fn solve_quad(b: I256, c: I256) -> Option<I256> {
    let y = b.checked_mul(b)?.checked_add(c.checked_mul(i(4))?.checked_mul(i(WAD as i64))?)?;
    sqrt_guess(y, b)?.checked_sub(b)?.checked_div(i(2))
}

/// CoreV2._swapQuoteFunc: output of the stable-swap equation for input `dx` (all 18-decimal integers).
fn swap_quote_func(ax: I256, ay: I256, lx: I256, ly: I256, dx: I256, a: I256) -> Option<(U256, I256)> {
    if lx.is_zero() || ly.is_zero() { return None; }
    let d = ax.checked_add(ay)?.checked_sub(swmul(a, lx.checked_mul(lx)?.checked_div(ax)?.checked_add(ly.checked_mul(ly)?.checked_div(ay)?)?)?)?;
    let rx = swdiv(ax.checked_add(dx)?, lx)?;
    let b = lx.checked_mul(rx.checked_sub(swdiv(a, rx)?)?)?.checked_div(ly)?.checked_sub(swdiv(d, ly)?)?;
    let ry = solve_quad(b, a)?;
    let dy = swmul(ly, ry)?.checked_sub(ay)?;
    Some((dy.unsigned_abs(), ry))
}

/// HighCovRatioFeePoolV2._highCovRatioFee (its body is `unchecked`, the wdiv call is checked).
fn high_cov_fee(init: U256, fin: U256, start: U256, end: U256) -> Option<U256> {
    if fin > end { return None; }
    if fin <= start || fin <= init { return Some(U256::ZERO); }
    let a = if init <= start { U256::ZERO } else { (init - start).wrapping_mul(init - start) };
    let b = (fin - start).wrapping_mul(fin - start);
    wdiv(b.wrapping_sub(a).checked_div(fin - init)? / u(2), end.wrapping_sub(start))
}

fn to_wad(x: U256, d: u32) -> Option<U256> {
    Some(if d < 18 { x.checked_mul(U256::from(10u8).pow(U256::from(18 - d)))? } else if d > 18 { x / U256::from(10u8).pow(U256::from(d - 18)) } else { x })
}

fn from_wad(x: U256, d: u32) -> Option<U256> {
    Some(if d < 18 { x / U256::from(10u8).pow(U256::from(18 - d)) } else if d > 18 { x.checked_mul(U256::from(10u8).pow(U256::from(d - 18)))? } else { x })
}

/// (cash, liability) of an Asset, uint120 each, at its learned slot.
fn asset(s: &dyn State, a: Address, k: u64) -> (U256, U256) {
    let w = s.slot(a, fixed(k));
    (w & mask(120), (w >> 120usize) & mask(120))
}

/// Everything one swap reads, so that `slope` sees the same numbers as `quote`. `sf`: DynamicPoolV2._quoteFactor (WAD when not rated).
struct Swap { fw: U256, cash_f: U256, liab_f: U256, cash_t: U256, liab_t: U256, amp: U256, hair: U256, start: U256, end: U256, dt: u32, sf: U256 }

/// DynamicPoolV2._quoteFactor: 1e18 * relPrice(from) / relPrice(to), both read from the assets (external calls).
fn factor(p: &Params, s: &dyn State, i: usize, j: usize) -> Option<U256> {
    if !p.rated { return Some(u(WAD)); }
    let pf = call(s, p.assets[i].0, "getRelativePrice()", None)?;
    let pt = call(s, p.assets[j].0, "getRelativePrice()", None)?;
    u(WAD).checked_mul(pf)?.checked_div(pt)
}

fn load(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Swap> {
    if i == j || pool.tokens.len() != p.assets.len() || x.is_zero() { return None; }
    let (tf, tt) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    let ((af, df), (at, dt)) = (p.assets[i], p.assets[j]);
    // nonReentrant, whenNotPaused, requireAssetNotPaused(fromToken), _assetOf of both tokens
    if s.slot(pool.address, fixed(STATUS)) == u(2) || !(s.slot(pool.address, fixed(PAUSED)) & mask(8)).is_zero() { return None; }
    if !(s.slot(pool.address, map(tf, PAUSED_ASSETS)) & mask(8)).is_zero() { return None; }
    let at_pool = |t: Address| Address::from_word(B256::from(s.slot(pool.address, map(t, ASSET_VALUES)) & mask(160)));
    if at_pool(tf) != af || at_pool(tt) != at { return None; }
    let (cash_f, liab_f) = asset(s, af, p.slots[i]);
    let (cash_t, liab_t) = asset(s, at, p.slots[j]);
    let cov = s.slot(pool.address, fixed(COV));
    Some(Swap {
        fw: to_wad(x, df)?, cash_f, liab_f, cash_t, liab_t,
        amp: s.slot(pool.address, fixed(AMP)), hair: s.slot(pool.address, fixed(HAIRCUT)),
        start: cov & mask(128), end: cov >> 128usize, dt, sf: factor(p, s, i, j)?,
    })
}

/// PoolV2._quoteFrom up to the stable-swap equation: (ideal output, the new coverage ratio of the to-asset, scaled from-amount). The from-amounts
/// are scaled by the quote factor (truncating) when it is not WAD.
fn ideal_of(w: &Swap) -> Option<(U256, I256, U256)> {
    let (mut cf, mut lf, mut fa) = (w.cash_f, w.liab_f, w.fw);
    if w.sf != u(WAD) {
        cf = cf.checked_mul(w.sf)? / u(WAD);
        lf = lf.checked_mul(w.sf)? / u(WAD);
        fa = fa.checked_mul(w.sf)? / u(WAD);
    }
    let (ideal, ry) = swap_quote_func(I256::try_from(cf).ok()?, I256::try_from(w.cash_t).ok()?, I256::try_from(lf).ok()?, I256::try_from(w.liab_t).ok()?, I256::try_from(fa).ok()?, I256::try_from(w.amp).ok()?)?;
    Some((ideal, ry, fa))
}

/// (actualToAmount, haircut) in WAD, `_swap` side effects included: None where swap() reverts.
fn wad_out(w: &Swap) -> Option<(U256, U256)> {
    let max = mask(120);
    if w.fw > max { return None; } // addCash: ASSET_OVERFLOW (and int256(fromAmount) must stay positive)
    let (ideal, _, fa) = ideal_of(w)?;
    // a scaled amount of 0 takes the contract's exact-output branch: no cash check, no haircut
    let (mut actual, mut haircut) = if fa.is_zero() {
        (ideal, U256::ZERO)
    } else {
        if w.cash_t < ideal { return None; } // WOMBAT_CASH_NOT_ENOUGH
        let hair = wmul(ideal, w.hair)?;
        (ideal.checked_sub(hair)?, hair)
    };
    // HighCovRatioFeePoolV2._quoteFrom (unscaled cash, liability and amount)
    let fin = wdiv(w.cash_f.checked_add(w.fw)?, w.liab_f)?;
    if fin > w.start {
        let fee = wmul(high_cov_fee(wdiv(w.cash_f, w.liab_f)?, fin, w.start, w.end)?, actual)?;
        actual = actual.checked_sub(fee)?;
        haircut = haircut.wrapping_add(fee);
    }
    // _swap: addCash (uint120 overflow), removeCash (cash >= amount), then the cov ratio of the to-asset must stay >= 1%
    if w.cash_f + w.fw > max { return None; }
    let removed = actual.wrapping_add(haircut);
    if w.cash_t < removed || wdiv(w.cash_t - removed, w.liab_t)? < u(WAD / 100) { return None; }
    Some((actual, haircut))
}

/// Exact output (token units) of `swap(tokens[i], tokens[j], x, minimumToAmount <= quote, to, deadline >= now)`;
/// None where it reverts (paused pool or asset, reentrancy lock, cov ratio limit, cash, minimum cov ratio, overflow).
/// State::call: only `getRelativePrice()` of the two assets of a rated pool (the pool calls them; oracles, clock).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let w = load(p, s, pool, i, j, x)?;
    from_wad(wad_out(&w)?.0, w.dt)
}

fn fl(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0.0, |acc, &l| acc * 18446744073709551616.0 + l as f64)
}

/// d(out)/d(in) in token units at input x. The output is ideal(x) (1 - haircut) (1 - fee(x)): ideal is concave (g(r) = r - A/r is
/// increasing and concave, so the output of the invariant L_x g(r_x) + L_y g(r_y) = D has derivative g'(r_x)/g'(r_y), falling as r_x
/// rises and r_y falls); (1 - fee) is concave and decreasing (fee is the running average of a ramp: linear in the final ratio once the
/// initial one is above the start, else (f-s)^2/(f-i) which is convex with zero slope at f = s); a product of nonnegative concave
/// factors with a decreasing second one is concave. So the derivative at x bounds every later rate; the rate-based scale is a constant.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let w = load(p, s, pool, i, j, x)?;
    wad_out(&w)?;
    let wad = WAD as f64;
    let sc = fl(w.sf) / wad;
    // the integer solve gives the to-asset's new coverage ratio ry exactly (no cancellation in f64)
    let (ideal_i, ry_i, _) = ideal_of(&w)?;
    let a = fl(w.amp) / wad;
    let rx = (fl(w.cash_f) + fl(w.fw)) / fl(w.liab_f);
    let ry = fl(ry_i.unsigned_abs()) / wad;
    let d_ideal = sc * (1.0 + a / (rx * rx)) / (1.0 + a / (ry * ry));
    let ideal = fl(ideal_i);
    let h = fl(w.hair) / wad;
    let (lu, cu) = (fl(w.liab_f), fl(w.cash_f));
    let fin = (cu + fl(w.fw)) / lu;
    let (st, en) = (fl(w.start) / wad, fl(w.end) / wad);
    let init = cu / lu;
    let mut dact = (1.0 - h) * d_ideal;
    if fin > st {
        // fee(f) = ((f - s)^2 - a0) / ((f - i) * 2 * (e - s)), a0 = (i - s)^2 if i > s else 0; f = (cash + dx) / liability
        let a0 = if init > st { (init - st) * (init - st) } else { 0.0 };
        let fee = ((fin - st) * (fin - st) - a0) / ((fin - init) * 2.0 * (en - st));
        let dfee = (2.0 * (fin - st) * (fin - init) - ((fin - st) * (fin - st) - a0)) / ((fin - init) * (fin - init) * 2.0 * (en - st)) / lu;
        let act = ideal * (1.0 - h);
        dact = dact * (1.0 - fee) - act * dfee;
    }
    let unit = 10f64.powi(p.assets[j].1 as i32 - p.assets[i].1 as i32);
    Some(dact * unit)
}

/// Whether every swap, any size and direction, reverts for a reason independent of the input. Reads: the pool's `_status` (101) and
/// `_paused` (151), `_pausedAssets[token]` (201), `_assets.values[token]` (212), startCovRatio/endCovRatio (264), each Asset's
/// cash|liability, and for a rated pool `getRelativePrice()` of each asset (external call, oracle and clock). A direction a->b is dead when
/// a is paused or unmapped or its coverage ratio already exceeds endCovRatio (HighCovRatioFeePoolV2 reverts at any larger input), or when
/// either asset has no cash or liability or a failing or zero price (division by zero in the swap math).
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    let pa = pool.address;
    if s.slot(pa, fixed(STATUS)) == u(2) || !(s.slot(pa, fixed(PAUSED)) & mask(8)).is_zero() { return true; }
    let n = p.assets.len();
    if pool.tokens.len() != n { return false; }
    let end = s.slot(pa, fixed(COV)) >> 128usize;
    let (mut from_dead, mut bad) = (vec![false; n], vec![false; n]);
    for k in 0..n {
        let (t, (a, _)) = (pool.tokens[k], p.assets[k]);
        let mapped = Address::from_word(B256::from(s.slot(pa, map(t, ASSET_VALUES)) & mask(160)));
        // A replacement Asset invalidates cached Params; the new Asset may trade normally.
        if !mapped.is_zero() && mapped != a { return false; }
        let (cash, liab) = asset(s, a, p.slots[k]);
        let unmapped = mapped.is_zero();
        bad[k] = unmapped || cash.is_zero() || liab.is_zero() || (p.rated && call(s, a, "getRelativePrice()", None).is_none_or(|v| v.is_zero()));
        from_dead[k] = !(s.slot(pa, map(t, PAUSED_ASSETS)) & mask(8)).is_zero() || wdiv(cash, liab).is_some_and(|r| r > end);
    }
    (0..n).all(|a| (0..n).all(|b| a == b || from_dead[a] || bad[a] || bad[b]))
}

#[cfg(test)]
mod halt_tests {
    use super::*;
    use std::collections::HashMap;

    struct Mock(HashMap<(Address, B256), U256>);
    impl State for Mock {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 0 }
    }

    #[test]
    fn replacement_asset_is_unknown_not_halted() {
        let pa = Address::repeat_byte(0xa0);
        let tokens = vec![Address::repeat_byte(0x11), Address::repeat_byte(0x12)];
        let assets = [Address::repeat_byte(0x21), Address::repeat_byte(0x22)];
        let p = Params { assets: assets.iter().map(|&a| (a, 18)).collect(), slots: vec![7, 7], rated: false };
        let pool = Pool { address: pa, hub: Address::ZERO, id: B256::ZERO, tokens: tokens.clone() };
        let mut s = Mock(HashMap::new());
        s.0.insert((pa, fixed(COV)), u(10 * WAD) << 128usize);
        for k in 0..2 {
            s.0.insert((pa, map(tokens[k], ASSET_VALUES)), U256::from_be_slice(assets[k].as_slice()));
            s.0.insert((assets[k], fixed(7)), u(WAD) | (u(WAD) << 120usize));
        }
        assert!(!halted(&p, &s, &pool));
        s.0.insert((pa, map(tokens[0], ASSET_VALUES)), U256::from_be_slice(Address::repeat_byte(0x23).as_slice()));
        assert!(!halted(&p, &s, &pool));
        s.0.insert((pa, map(tokens[0], ASSET_VALUES)), U256::ZERO);
        assert!(halted(&p, &s, &pool));
    }
}
