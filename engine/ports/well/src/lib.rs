use alloy_primitives::{Address, B256, U256, address, b256, keccak256};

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

#[derive(Clone, Copy)]
enum Kind { Cp2, Stable2 { a: U256, dec: [u32; 2] } }

/// The well's tokens (its own order), each token's balances-mapping index, the well function (CP2 or Stable2), and the
/// implementation its proxy pointed at when these were learned (its ERC-1967 slot; tokens and well function are that
/// clone's immutables: after an upgrade nothing here holds, and `quote` and `curve` give None).
pub struct Params { toks: [Address; 2], bal: [u64; 2], kind: Kind, imp: U256 }

const RES: B256 = b256!("4bba01c388049b5ebd30398b65e8ad45b632802c5faf4964e58085ea8ab03715"); // LibBytes: 2 x uint128 in one slot
const IMPL: B256 = b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"); // ERC-1967 implementation
const LP_SLOT: u64 = 53; // ERC20Upgradeable._totalSupply (OZ upgradeable layout; checked against totalSupply() in params)
const CP2: Address = address!("BA15000450Bf6d48ec50BD6327A9403E401b72b4");
const STABLE2: Address = address!("ba150052e11591D0648b17A0E608511874921CBC");
const STABLE2_LUT: Address = address!("BA51055dAD14d3920e1798D2e8A152d91CaDb461"); // Stable2 immutable `lookupTable`
const U128_MAX: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);
const E12: U256 = U256::from_limbs([1_000_000_000_000, 0, 0, 0]); // ConstantProduct2.EXP_PRECISION

fn fixed(n: u64) -> B256 { B256::from(U256::from(n)) }
/// keccak(holder . n): storage key of an ERC-20 `balances[holder]` at mapping index n.
fn key(a: Address, n: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[56..].copy_from_slice(&n.to_be_bytes());
    keccak256(b)
}
fn bits(v: U256, lo: usize, n: usize) -> U256 { (v >> lo) & ((U256::from(1u8) << n) - U256::from(1u8)) }
fn addr(v: U256) -> Address { Address::from_word(B256::from(v)) }
fn sel(sig: &str) -> Vec<u8> { keccak256(sig.as_bytes())[..4].to_vec() }
fn word(s: &dyn State, to: Address, sig: &str, arg: Option<Address>) -> Option<U256> {
    let mut d = sel(sig);
    if let Some(a) = arg { d.extend_from_slice(&[0u8; 12]); d.extend_from_slice(a.as_slice()); }
    Some(U256::from_be_slice(s.call(to, &d)?.get(..32)?))
}
fn dword(b: &[u8], k: usize) -> Option<U256> { Some(U256::from_be_slice(b.get(32 * k..32 * k + 32)?)) }

/// tokens() -> address[]
fn dec_addrs(r: &[u8]) -> Option<Vec<Address>> {
    let n = usize::try_from(dword(r, 1)?).ok()?;
    (0..n).map(|i| Some(addr(dword(r, 2 + i)?))).collect()
}
/// wellFunction() -> (address target, bytes data)
fn dec_call(r: &[u8]) -> Option<(Address, Vec<u8>)> {
    let n = usize::try_from(dword(r, 3)?).ok()?;
    Some((addr(dword(r, 1)?), r.get(128..128 + n)?.to_vec()))
}

fn idx(p: &Params, t: Address) -> Option<usize> { p.toks.iter().position(|x| *x == t) }
fn pow10(n: u32) -> U256 { U256::from(10u8).pow(U256::from(n)) }
/// Packed reserves: reserve0 in the low 128 bits, reserve1 in the high 128 bits.
fn reserves(s: &dyn State, w: Address) -> [U256; 2] { let v = s.slot(w, RES); [bits(v, 0, 128), bits(v, 128, 128)] }
fn bal_of(s: &dyn State, p: &Params, w: Address, k: usize) -> U256 { s.slot(p.toks[k], key(w, p.bal[k])) }

/// Stable2.calcReserve before unscaling: (reserve of token j, other reserve), both at 18 decimals. Newton iteration
/// on y^2 + (b - D) y - c = 0 with c = D^3 * 100 / (4 * Ann * o), b = o + D * 100 / Ann, Ann = 4a. None where it reverts.
fn stable(r: &[U256; 2], j: usize, lp: U256, a: U256, dec: [u32; 2]) -> Option<(U256, U256)> {
    let (s0, s1) = (r[0].checked_mul(pow10(18 - dec[0]))?, r[1].checked_mul(pow10(18 - dec[1]))?);
    let o = if j == 0 { s1 } else { s0 };
    let ann = a.checked_mul(U256::from(4u8))?;
    let c = lp.checked_mul(lp)?.checked_div(o.checked_mul(U256::from(2u8))?)?
        .checked_mul(lp)?.checked_mul(U256::from(100u8))?.checked_div(ann.checked_mul(U256::from(2u8))?)?;
    let b = o.checked_add(lp.checked_mul(U256::from(100u8))?.checked_div(ann)?)?;
    let mut y = lp;
    for _ in 0..255 {
        let prev = y;
        y = y.checked_mul(y)?.checked_add(c)?
            .checked_div(y.checked_mul(U256::from(2u8))?.checked_add(b)?.checked_sub(lp)?)?;
        if (if y > prev { y - prev } else { prev - y }) <= U256::from(1u8) { return Some((y, o)); }
    }
    None
}

/// The well function's calcReserve(reserves, j, lpSupply): the new reserve of token j.
fn calc(kind: Kind, r: &[U256; 2], j: usize, lp: U256) -> Option<U256> {
    match kind {
        Kind::Cp2 => {
            let d = r[1 - j].checked_mul(E12)?;
            let sq = lp.checked_mul(lp)?;
            if sq.is_zero() { return Some(U256::ZERO); } // LibMath.roundUpDiv(0, _) returns before dividing
            sq.checked_sub(U256::from(1u8))?.checked_div(d)?.checked_add(U256::from(1u8))
        }
        Kind::Stable2 { a, dec } => Some(stable(r, j, lp, a, dec)?.0 / pow10(18 - dec[j])),
    }
}

/// Learned once per well: tokens() and wellFunction() (immutables of the well), the Stable2 A from its lookup table
/// (only the Constant Product 2 and Stable2 well functions are modelled), the Stable2 decimals (well data), and each
/// token's balances index. Checks that slot 53 is the LP total supply.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let w = p.address;
    let toks: [Address; 2] = dec_addrs(&s.call(w, &sel("tokens()"))?)?.try_into().ok()?;
    let (wf, data) = dec_call(&s.call(w, &sel("wellFunction()"))?)?;
    let kind = if wf == CP2 {
        Kind::Cp2
    } else if wf == STABLE2 {
        let a = word(s, STABLE2_LUT, "getAParameter()", None)?;
        let d = |k: usize| -> Option<u32> {
            let v = dword(&data, k)?;
            let v = if v.is_zero() { U256::from(18u8) } else { v };
            (v <= U256::from(18u8)).then(|| v.to::<u32>())
        };
        Kind::Stable2 { a, dec: [d(0)?, d(1)?] }
    } else {
        return None;
    };
    if s.slot(w, fixed(LP_SLOT)) != word(s, w, "totalSupply()", None)? { return None; }
    let mut bal = [0u64; 2];
    for k in 0..2 {
        let b = word(s, toks[k], "balanceOf(address)", Some(w))?;
        bal[k] = (0..64u64).find(|&n| !b.is_zero() && s.slot(toks[k], key(w, n)) == b)?;
    }
    Some(Params { toks, bal, kind, imp: s.slot(w, IMPL) })
}

/// Well.swapFrom(tokens[i], tokens[j], x, 0, recipient, deadline) output at the state `s`; None where it reverts.
/// Deadline is the executor's and not modelled. Reads: the reserves slot, LP totalSupply (slot 53) and the well's
/// token balances (the _setReserves guard: every stored reserve must be covered by the balance).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if i == j || s.slot(pool.address, IMPL) != p.imp { return None; }
    let (ti, tj) = (idx(p, *pool.tokens.get(i)?)?, idx(p, *pool.tokens.get(j)?)?);
    let r = reserves(s, pool.address);
    if (0..2).any(|k| r[k] > bal_of(s, p, pool.address, k)) { return None; }
    let mut r2 = r;
    r2[ti] = r[ti].checked_add(x)?;
    if r2[ti] > U128_MAX { return None; } // LibBytes.storeUint128 bound
    let lp = s.slot(pool.address, fixed(LP_SLOT));
    let new_j = calc(p.kind, &r2, tj, lp)?;
    r[tj].checked_sub(new_j)
}

fn up(x: f64) -> f64 { x.next_up() }
fn dn(x: f64) -> f64 { if x > 0.0 { x.next_down() } else { 0.0 } }
/// The least f64 at or above n, and the greatest at or below it.
fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 { return n.to::<u64>() as f64; }
    let sh = b - 53;
    let top = (n >> sh).to::<u64>();
    (top + (n != U256::from(top) << sh) as u64) as f64 * f64::from_bits((1023 + sh as u64) << 52)
}
fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 { return n.to::<u64>() as f64; }
    let sh = b - 53;
    (n >> sh).to::<u64>() as f64 * f64::from_bits((1023 + sh as u64) << 52)
}

/// Proven bound out(x) <= min(c + r x / (1 + b x), k) over every input, as (c, r, b, k), for a Constant Product 2 well:
/// the swap pays R_j - ceil(K / (R_i + x)) with K = lp^2 / 1e12 (`calc`), at most the real R_j - K / (R_i + x) =
/// c0 + (K / R_i^2) x / (1 + x / R_i), c0 = R_j - K / R_i: what the stored reserve holds above the invariant (at most
/// R_j - floor(K / R_i)). k = R_j. Outward from the integers. None: Stable2 (no proof yet), an empty well, an
/// implementation other than the one learned. Only `swapFrom` is bounded (the executor's): `shift` and the
/// fee-on-transfer swap price from balances and can pay more.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    if i == j || !matches!(p.kind, Kind::Cp2) || s.slot(pool.address, IMPL) != p.imp { return None; }
    let (ti, tj) = (idx(p, *pool.tokens.get(i)?)?, idx(p, *pool.tokens.get(j)?)?);
    let (r, lp) = (reserves(s, pool.address), s.slot(pool.address, fixed(LP_SLOT)));
    if r[ti].is_zero() || lp.is_zero() { return None; }
    let sq = lp.checked_mul(lp)?;
    let c = r[tj].saturating_sub(sq / r[ti].checked_mul(E12)?);
    let rate = up(fup(sq) / dn(dn(1e12 * fdn(r[ti])) * fdn(r[ti])));
    (rate.is_finite() && rate > 0.0).then(|| (fup(c), rate, dn(1.0 / fup(r[ti])), fup(r[tj])))
}

/// d(out)/d(in) in raw units just after x (closed form of the real-valued well function).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let (ti, tj) = (idx(p, pool.tokens[i])?, idx(p, pool.tokens[j])?);
    let mut r = reserves(s, pool.address);
    r[ti] += x;
    let lp = s.slot(pool.address, fixed(LP_SLOT));
    let f = |v: U256| v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64);
    match p.kind {
        Kind::Cp2 => {
            let (l, o) = (f(lp), f(r[ti]));
            Some(l * l / (o * o * 1e12))
        }
        Kind::Stable2 { a, dec } => {
            let (y, o) = stable(&r, tj, lp, a, dec)?;
            let (y, o, d, ann) = (f(y), f(o), f(lp), 4.0 * f(a));
            let c_over_o = d * d * d * 100.0 / (4.0 * ann) / o; // c = C / o
            let k = d * (100.0 / ann - 1.0);
            Some((y + c_over_o / o) / (2.0 * y + o + k) * 10f64.powi(dec[tj] as i32 - dec[ti] as i32))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mem(HashMap<(Address, B256), U256>);
    impl State for Mem {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 0 }
    }

    /// A positive f64 as an exact (odd-or-any mantissa, power of two): x = m 2^e.
    fn dy(x: f64) -> (U256, i32) {
        let b = x.to_bits();
        let (e, m) = (((b >> 52) & 0x7ff) as i32, b & ((1u64 << 52) - 1));
        if e == 0 { (U256::from(m), -1074) } else { (U256::from(m | 1 << 52), e - 1075) }
    }

    /// The CP2 curve against the exact swap, in exact arithmetic (the f64 bound as the rationals it stands for:
    /// y (1 + b x) <= c (1 + b x) + r x and y <= k, cross-multiplied in 1024 bits): reserves from 1 unit to the uint128
    /// cap, the LP supply on the invariant, under it (a surplus the next swap pays), over it, and a hair above an exact
    /// division, inputs from one unit to the cap, both directions.
    #[test]
    fn cp2_curve_bounds_every_output() {
        type W = alloy_primitives::Uint<1024, 16>;
        let wide = |v: U256| W::from_limbs_slice(v.as_limbs());
        let (w, t) = (Address::repeat_byte(7), [Address::repeat_byte(1), Address::repeat_byte(2)]);
        let (p, pool) = (Params { toks: t, bal: [3, 9], kind: Kind::Cp2, imp: U256::ZERO }, Pool { address: w, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() });
        let (mut seed, mut n, mut tight) = (11u64, 0u64, 0f64);
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for case in 0..6000 {
            let size = |z: u64| if case % 7 == 0 { U256::from(1 + z % 1000) } else if case % 7 == 1 { U128_MAX >> (z % 9) as usize } else { pow10(6 + (z % 25) as u32) * U256::from(1 + z % 9) };
            let r = [size(rnd()), size(rnd())];
            let l0 = (r[0] * r[1] * E12).root(2);
            let lp = match rnd() % 4 { 0 => l0, 1 => l0 - l0 / U256::from(1 + rnd() % 1_000_000), 2 => l0 + l0 / U256::from(1_000_000 + rnd() % 1_000_000), _ => l0 + U256::from(1u8) };
            if lp.is_zero() { continue; }
            let mut m = Mem(HashMap::new());
            m.0.insert((w, RES), r[0] | r[1] << 128usize);
            m.0.insert((w, fixed(LP_SLOT)), lp);
            (0..2).for_each(|k| _ = m.0.insert((t[k], key(w, p.bal[k])), r[k]));
            for (i, j) in [(0, 1), (1, 0)] {
                let Some((c, rate, b, k)) = curve(&p, &m, &pool, i, j) else { continue };
                let ((mc, ec), (mr, er), (mb, eb)) = (dy(c), dy(rate), dy(b));
                // every term times 2^s, s lifting the lowest exponent to 0
                let s = -[0, ec, er, eb, ec + eb].into_iter().min().unwrap();
                let sh = |v: W, e: i32| v << (s + e) as usize;
                for e in 0..128 {
                    let x = (U256::from(1u8) << e as usize) * U256::from(1 + rnd() % 3);
                    let Some(y) = quote(&p, &m, &pool, i, j, x) else { continue };
                    let (xw, yw) = (wide(x), wide(y));
                    let (lhs, rhs) = (sh(yw, 0) + sh(yw * wide(mb) * xw, eb), sh(wide(mc), ec) + sh(wide(mc) * wide(mb) * xw, ec + eb) + sh(wide(mr) * xw, er));
                    assert!(lhs <= rhs && fup(y) <= k, "reserves {r:?} lp {lp} {i}->{j} x {x}: {y} above the bound ({c}, {rate}, {b}, {k})");
                    n += 1;
                    if y > U256::from(1_000_000u32) { tight = tight.max(fdn(y) / up(c + up(up(rate * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k)); }
                }
            }
        }
        println!("well cp2: {n} outputs under the curve exactly, closest ratio {tight}");
        assert!(n > 300_000 && tight > 0.999999);
    }
}
