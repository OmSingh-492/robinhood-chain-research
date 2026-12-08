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

/// PSM3 usdc, usds, susds (immutables), 10^decimals of each, the rate provider, and each token's balances-mapping index.
pub struct Params { tok: [Address; 3], prec: [U256; 3], rp: Address, bal: [u64; 3] }

const RAY: U256 = U256::from_limbs([11515845246265065472, 54210108, 0, 0]); // 1e27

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

/// SSROracleBase._rpow: Maker's rpow over RAY, every multiply and add checked as the assembly reverts.
fn rpow(mut x: U256, mut n: u64) -> Option<U256> {
    if x.is_zero() { return Some(if n == 0 { RAY } else { U256::ZERO }); }
    let half = RAY / U256::from(2u8);
    let mut z = if n % 2 == 0 { RAY } else { x };
    n /= 2;
    while n != 0 {
        x = x.checked_mul(x)?.checked_add(half)? / RAY;
        if n % 2 == 1 { z = z.checked_mul(x)?.checked_add(half)? / RAY; }
        n /= 2;
    }
    Some(z)
}

/// Rate provider getConversionRate() at State::timestamp(): slot 1 packs ssr (uint96) | chi (uint120) | rho (uint40).
/// Reverts (None) when the timestamp is before rho, exactly as `require(timestamp > rho)`.
fn rate(p: &Params, s: &dyn State) -> Option<U256> {
    let d = s.slot(p.rp, fixed(1));
    let (ssr, chi, rho) = (bits(d, 0, 96), bits(d, 96, 120), bits(d, 216, 40));
    let ts = U256::from(s.timestamp());
    if ts == rho { return Some(chi); }
    if ts < rho { return None; }
    let r = rpow(ssr, (ts - rho).to::<u64>())?.checked_mul(chi)?;
    Some(r / RAY)
}

fn idx(p: &Params, t: Address) -> Option<usize> { p.tok.iter().position(|x| *x == t) }

/// Learned once per pool: PSM3 immutables (usdc, usds, susds, rateProvider), 10^decimals, and balances-mapping indices
/// (found through PSM3's own, nonzero, balance of each token).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let pm = p.address;
    let tok = [addr(word(s, pm, "usdc()", None)?), addr(word(s, pm, "usds()", None)?), addr(word(s, pm, "susds()", None)?)];
    let rp = addr(word(s, pm, "rateProvider()", None)?);
    let (mut prec, mut bal) = ([U256::ZERO; 3], [0u64; 3]);
    for k in 0..3 {
        prec[k] = U256::from(10u8).pow(word(s, tok[k], "decimals()", None)?);
        let b = word(s, tok[k], "balanceOf(address)", Some(pm))?;
        bal[k] = (0..64u64).find(|&n| !b.is_zero() && s.slot(tok[k], key(pm, n)) == b)?;
    }
    Some(Params { tok, prec, rp, bal })
}

/// PSM3.swapExactIn(tokens[i], tokens[j], x, 0, receiver, 0) output at the state `s`; None where it reverts.
/// Reads: PSM3 slot 1 (pocket), rate provider slot 1 (sUSDS legs only), PSM3's balance of tokens[j] (drain check).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if i == j || x.is_zero() { return None; }
    let (a, b) = (idx(p, *pool.tokens.get(i)?)?, idx(p, *pool.tokens.get(j)?)?);
    // USDC is paid from `pocket`; only pocket == PSM3 (its state today) is modelled, anything else is None.
    if addr(s.slot(pool.address, fixed(1))) != pool.address { return None; }
    let (pa, pb, ps) = (p.prec[a], p.prec[b], p.prec[2]);
    let v = if a == 2 {
        x.checked_mul(rate(p, s)?)?.checked_div(RAY)?.checked_mul(pb)?.checked_div(ps)?
    } else if b == 2 {
        x.checked_mul(RAY)?.checked_div(rate(p, s)?)?.checked_mul(ps)?.checked_div(pa)?
    } else {
        x.checked_mul(pb)?.checked_div(pa)?
    };
    let bal = s.slot(p.tok[b], key(pool.address, p.bal[b]));
    (v <= bal).then_some(v)
}

/// d(out)/d(in) in raw units just after x: the closed form of the rate (exact up to f64 rounding), constant until the output token's
/// balance is paid out (then 0: nothing liquid remains).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let v = quote(p, s, pool, i, j, x)?;
    let (a, b) = (idx(p, pool.tokens[i])?, idx(p, pool.tokens[j])?);
    if v == s.slot(p.tok[b], key(pool.address, p.bal[b])) {
        return Some(0.0);
    }
    let f = |v: U256| v.to::<u128>() as f64;
    let (pa, pb, ps) = (f(p.prec[a]), f(p.prec[b]), f(p.prec[2]));
    Some(match (a == 2, b == 2) {
        (true, _) => f(rate(p, s)?) / 1e27 * pb / ps,
        (_, true) => 1e27 / f(rate(p, s)?) * ps / pa,
        _ => pb / pa,
    })
}
