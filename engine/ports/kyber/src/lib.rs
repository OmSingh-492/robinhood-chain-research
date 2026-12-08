use alloy_primitives::{Address, B256, U256, keccak256};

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

/// KSPool token0 and token1, and each token's balances-mapping index (found through the pool's own balance).
pub struct Params { t0: Address, t1: Address, bal: [u64; 2] }

const E18: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const BPS: U256 = U256::from_limbs([10_000, 0, 0, 0]); // ampBps == BPS: unamplified, virtual reserves are the reserves
const U112_MAX: U256 = U256::from_limbs([u64::MAX, 0xFFFF_FFFF_FFFF, 0, 0]);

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
fn word(s: &dyn State, to: Address, sig: &str, arg: Option<Address>) -> Option<U256> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    if let Some(a) = arg { d.extend_from_slice(&[0u8; 12]); d.extend_from_slice(a.as_slice()); }
    Some(U256::from_be_slice(s.call(to, &d)?.get(..32)?))
}

/// Learned once per pool: token0 / token1 (storage slots 10 and 11, checked against the views) and balances indices.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let pm = p.address;
    let t0 = addr(word(s, pm, "token0()", None)?);
    let t1 = addr(word(s, pm, "token1()", None)?);
    if addr(s.slot(pm, fixed(10))) != t0 || addr(s.slot(pm, fixed(11))) != t1 { return None; }
    let mut bal = [0u64; 2];
    for (k, t) in [t0, t1].into_iter().enumerate() {
        let b = word(s, t, "balanceOf(address)", Some(pm))?;
        bal[k] = (0..64u64).find(|&n| !b.is_zero() && s.slot(t, key(pm, n)) == b)?;
    }
    Some(Params { t0, t1, bal })
}

/// The swap state for tokens[i] -> tokens[j]: (reserve in, reserve out, virtual in, virtual out, feeInPrecision).
/// Storage: slot 12 = reserve0 | reserve1 << 112 | ampBps << 224; slot 13 = vReserve0 | vReserve1 << 112; slot 15 = fee.
/// None where the real swap would not follow the formula: balances not equal to reserves (the pretransfer would add the
/// excess to amountIn), or virtual below real (KSPool._update asserts vReserve >= reserve).
fn legs(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, U256, U256, U256)> {
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    let zf = if a == p.t0 && b == p.t1 { true } else if a == p.t1 && b == p.t0 { false } else { return None };
    let pm = pool.address;
    let v = s.slot(pm, fixed(12));
    let (r0, r1, amp) = (bits(v, 0, 112), bits(v, 112, 112), bits(v, 224, 32));
    let w = s.slot(pm, fixed(13));
    let (v0, v1) = if amp == BPS { (r0, r1) } else { (bits(w, 0, 112), bits(w, 112, 112)) };
    if v0 < r0 || v1 < r1 { return None; }
    if s.slot(p.t0, key(pm, p.bal[0])) != r0 || s.slot(p.t1, key(pm, p.bal[1])) != r1 { return None; }
    let (rin, rout, vin, vout) = if zf { (r0, r1, v0, v1) } else { (r1, r0, v1, v0) };
    Some((rin, rout, vin, vout, s.slot(pm, fixed(15))))
}

/// KSPool.swap output for x of tokens[i] at the state `s`: the largest output the K check accepts, which is
/// floor(xin * vOut / (vIn + xin)) with xin = x * (1e18 - fee) / 1e18. None where it gives 0 or >= reserve out, and
/// where the reserve or virtual reserve would not fit uint112 (KSPool.safeUint112 in _update).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if x.is_zero() { return None; }
    let (rin, rout, vin, vout, fee) = legs(p, s, pool, i, j)?;
    if x > U112_MAX.checked_sub(rin)? || x > U112_MAX.checked_sub(vin)? { return None; }
    let xin = x.checked_mul(E18.checked_sub(fee)?)?.checked_div(E18)?;
    let out = xin.checked_mul(vout)?.checked_div(vin.checked_add(xin)?)?;
    (!out.is_zero() && out < rout).then_some(out)
}

/// d(out)/d(in) in raw units just after x: (1 - f) vIn vOut / (vIn + (1 - f) x)^2 (closed form, exact up to f64 rounding).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let (_, _, vin, vout, fee) = legs(p, s, pool, i, j)?;
    let f = |v: U256| v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64);
    let k = 1.0 - f(fee) / 1e18;
    let (vi, vo) = (f(vin), f(vout));
    let d = vi + k * f(x);
    Some(k * vi * vo / (d * d))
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

    fn f(x: U256) -> f64 { x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64) }

    /// A pool with reserves r, virtual reserves v (read when amp != BPS) and a fee in 1e18 (balances equal the reserves).
    fn pool(r: [u128; 2], v: [u128; 2], amp: u64, fee: u64) -> (Mem, Params, Pool) {
        let (pm, t) = (Address::repeat_byte(1), [Address::repeat_byte(2), Address::repeat_byte(3)]);
        let u = |a: u128| U256::from(a);
        let mut m = Mem(HashMap::new());
        m.0.insert((pm, fixed(12)), u(r[0]) | u(r[1]) << 112usize | U256::from(amp) << 224usize);
        m.0.insert((pm, fixed(13)), u(v[0]) | u(v[1]) << 112usize);
        m.0.insert((pm, fixed(15)), U256::from(fee));
        for k in 0..2 {
            m.0.insert((t[k], key(pm, k as u64)), u(r[k]));
        }
        (m, Params { t0: t[0], t1: t[1], bal: [0, 1] }, Pool { address: pm, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() })
    }

    /// An 18-decimals token against a 6-decimals one: plain and amplified (virtual reserves), both directions. The curve is
    /// one hyperbola, so slope is its tangent at x1 (smallest input with an output) and bounds the gain of every larger input.
    #[test]
    fn slope_is_the_tangent_and_a_bound() {
        let (e24, e15) = (1_000_000_000_000_000_000_000_000u128, 1_000_000_000_000_000u128);
        for (r, v, amp) in [([e24, 2 * e15], [e24, 2 * e15], 10_000), ([e24, 2 * e15], [3 * e24, 5 * e15], 40_000)] {
            let (m, p, pl) = pool(r, v, amp, 3_000_000_000_000_000);
            for (i, j) in [(0, 1), (1, 0)] {
                let x1 = (0..30u32).map(|n| U256::from(10u8).pow(U256::from(n))).find(|x| quote(&p, &m, &pl, i, j, *x).is_some()).unwrap();
                let (s, q) = (slope(&p, &m, &pl, i, j, x1).unwrap(), quote(&p, &m, &pl, i, j, x1).unwrap());
                for n in 0..=26u32 {
                    for c in [1u64, 3] {
                        let d = U256::from(c) * U256::from(10u8).pow(U256::from(n));
                        if let Some(q2) = quote(&p, &m, &pl, i, j, x1 + d) {
                            assert!(f(q2 - q) <= s * (f(d) + 8.0) * (1.0 + 1e-9) + 8.0, "x1 {x1} d {d}: gain {} above slope {s}", f(q2 - q));
                        }
                    }
                }
                let d = U256::from(((1e8 / s) as u128).max(10_000_000)); // the floored fee-adjusted input moves in whole units
                let fd = f(quote(&p, &m, &pl, i, j, x1 + d).unwrap() - q) / f(d);
                assert!((fd - s).abs() / s < 1e-6, "x1 {x1}: slope {s} against difference {fd}");
                let big = U256::from(v[i] / 10);
                assert!(slope(&p, &m, &pl, i, j, big).unwrap() < 0.9 * s, "the rate falls as the pool fills");
            }
        }
    }

    #[test]
    fn no_output_no_slope() {
        let (e24, e15) = (1_000_000_000_000_000_000_000_000u128, 1_000_000_000_000_000u128);
        let x = U256::from(1_000_000_000u64);
        let (m, p, pl) = pool([e24, 0], [e24, 0], 10_000, 0);
        assert_eq!((quote(&p, &m, &pl, 0, 1, x), slope(&p, &m, &pl, 0, 1, x)), (None, None));
        let (m, p, pl) = pool([e24, 2 * e15], [e24 / 2, 2 * e15], 40_000, 0);
        assert_eq!((quote(&p, &m, &pl, 0, 1, x), slope(&p, &m, &pl, 0, 1, x)), (None, None));
        assert_eq!((quote(&p, &m, &pl, 0, 1, U256::from(e24)), slope(&p, &m, &pl, 0, 1, U256::from(e24))), (None, None));
    }
}
