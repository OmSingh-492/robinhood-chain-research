//! Solidly-style V2 "Pool" (EIP-1167 clones of one implementation; fee = factory `getFee(pool, stable)`, taken from the
//! measured input and paid to `poolFees` BEFORE the invariant check) with the transfer rules of the two token kinds it
//! trades here: plain ERC-20 words (WETH) and the packed-account token with pause / blocklist (USDG).
use alloy_primitives::{Address, B256, U256, address, keccak256};

pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); only `params` uses it
    fn number(&self) -> u64; // L2 block number
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts
    fn timestamp(&self) -> u64;
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// The contract that pays the input and receives the output (the packed token's rules read its words).
pub const EXECUTOR: Address = address!("F5b233731fdD5e84026FE923CCC18Ee3876673B5");

/// `balances[a]` as one word (`Plain`), or packed (u64 balance, u64, u16 flags, u40) beside a pause byte (slot 4, bit
/// 160) and a blocklist (mapping at slot 6) (`Packed`). The value is the balances mapping's slot.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tok {
    Plain(u64),
    Packed(u64),
}

#[derive(Clone, Debug)]
pub struct Params {
    t: [Address; 2],
    tok: [Tok; 2],
    fac: Address,
    /// the pool's own mapping keys, kept: its custom fee in the factory; per token the balance and blocklist words of
    /// the pool and of the executor
    custom: B256,
    keys: [[B256; 4]; 2],
}

/// Who a transfer moves tokens between.
#[derive(Clone, Copy)]
enum Who {
    Pool,
    Exec,
    Fees,
}

// pool slots: 2 totalSupply, 9 lock, 12 stable byte (bit 160), 13 / 14 tokens, 15 poolFees, 16 factory, 18 / 19
// decimals (10^d), 20 / 21 reserves. Factory slots: 0 paused byte, 1 stable fee, 2 volatile fee, mapping 8 custom fee.
const SUPPLY: u64 = 2;
const LOCK: u64 = 9;
const FLAG: u64 = 12;
const FEES: u64 = 15;
const FAC: u64 = 16;
const DEC: [u64; 2] = [18, 19];
const RES: [u64; 2] = [20, 21];
const E4: u64 = 10_000;

fn u(x: u64) -> U256 {
    U256::from(x)
}
fn e18() -> U256 {
    u(1_000_000_000_000_000_000)
}
fn key(n: u64) -> B256 {
    B256::from(u(n).to_be_bytes::<32>())
}
fn mkey(a: Address, base: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[32..].copy_from_slice(&u(base).to_be_bytes::<32>());
    keccak256(b)
}
fn addr(v: U256) -> Address {
    Address::from_slice(&v.to_be_bytes::<32>()[12..])
}
fn bits(v: U256, at: usize, n: usize) -> U256 {
    (v >> at) & ((U256::ONE << n) - U256::ONE)
}
fn aw(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}
fn view(s: &dyn State, to: Address, sig: &str, args: &[U256]) -> Option<U256> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    args.iter().for_each(|a| d.extend_from_slice(&a.to_be_bytes::<32>()));
    s.call(to, &d).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]))
}
fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Recognised by its own getters: tokens, factory, poolFees, stable flag, supply, decimals and reserves are read
/// back from their slots, the factory's pause and fee words from its getters, and each token's balance word is found
/// from `balanceOf(pool)` (a token answering `hasRole` is the packed kind).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let sl = |k: u64| s.slot(a, key(k));
    let v = |sig: &str| view(s, a, sig, &[]);
    let t = [addr(v("token0()")?), addr(v("token1()")?)];
    let fac = addr(v("factory()")?);
    let mut dec = s.call(a, &keccak256("metadata()".as_bytes())[..4])?;
    dec.resize(160, 0);
    let w = |i: usize| U256::from_be_slice(&dec[32 * i..32 * i + 32]);
    let g = s.call(a, &keccak256("getReserves()".as_bytes())[..4]).filter(|r| r.len() >= 64)?;
    let (fv, fl) = (|sig: &str, args: &[U256]| view(s, fac, sig, args), s.slot(fac, key(0)));
    let ok = p.tokens.len() == 2 && (p.tokens[..] == t || p.tokens[0] == t[1] && p.tokens[1] == t[0])
        && addr(sl(13)) == t[0] && addr(sl(14)) == t[1] && addr(sl(FAC)) == fac
        && addr(v("poolFees()")?) == addr(sl(FEES))
        && v("totalSupply()")? == sl(SUPPLY)
        && v("stable()")?.is_zero() == bits(sl(FLAG), 160, 8).is_zero()
        && w(0) == sl(DEC[0]) && w(1) == sl(DEC[1])
        && U256::from_be_slice(&g[..32]) == sl(RES[0]) && U256::from_be_slice(&g[32..64]) == sl(RES[1])
        && fv("isPaused()", &[])? == bits(fl, 0, 8) && fv("stableFee()", &[])? == s.slot(fac, key(1))
        && fv("volatileFee()", &[])? == s.slot(fac, key(2)) && fv("customFee(address)", &[aw(a)])? == s.slot(fac, mkey(a, 8));
    let kind = |k: usize| -> Option<Tok> {
        let bal = view(s, t[k], "balanceOf(address)", &[aw(a)]).filter(|b| !b.is_zero())?;
        let packed = view(s, t[k], "hasRole(bytes32,address)", &[U256::ZERO, aw(a)]).is_some();
        (0..80).find_map(|b| {
            let x = s.slot(t[k], mkey(a, b));
            (if packed { bits(x, 0, 64) == bal } else { x == bal }).then_some(if packed { Tok::Packed(b) } else { Tok::Plain(b) })
        })
    };
    let tok = [kind(0)?, kind(1)?];
    let keys = [0, 1].map(|k| {
        let base = match tok[k] { Tok::Plain(b) | Tok::Packed(b) => b };
        [mkey(a, base), mkey(a, 6), mkey(EXECUTOR, base), mkey(EXECUTOR, 6)]
    });
    ok.then_some(Params { t, tok, fac, custom: mkey(a, 8), keys })
}

/// Pool and factory words at one state, and what the executor's transfers do.
struct Ctx<'a> {
    p: &'a Params,
    s: &'a dyn State,
    a: Address,
    fees: Address,
    r: [U256; 2],
    b: [U256; 2],
    bps: U256,
    supply: U256,
    stable: bool,
    d: [U256; 2],
}

impl<'a> Ctx<'a> {
    fn new(p: &'a Params, s: &'a dyn State, pool: &Pool) -> Option<Ctx<'a>> {
        let a = pool.address;
        let sl = |k: u64| s.slot(a, key(k));
        let (f0, stable) = (s.slot(p.fac, key(0)), !bits(sl(FLAG), 160, 8).is_zero());
        if sl(LOCK) != U256::ONE || !bits(f0, 0, 8).is_zero() {
            return None;
        }
        let custom = s.slot(p.fac, p.custom);
        let bps = if custom == u(420) { U256::ZERO } else if !custom.is_zero() { custom } else { s.slot(p.fac, key(if stable { 1 } else { 2 })) };
        let b = [0, 1].map(|k| match p.tok[k] {
            Tok::Plain(_) => s.slot(p.t[k], p.keys[k][0]),
            Tok::Packed(_) => bits(s.slot(p.t[k], p.keys[k][0]), 0, 64),
        });
        Some(Ctx { p, s, a, fees: addr(sl(FEES)), r: [sl(RES[0]), sl(RES[1])], b, bps, supply: sl(SUPPLY), stable, d: if stable { DEC.map(sl) } else { [U256::ONE; 2] } })
    }

    /// Whether a transfer of `v` of token `k` from `from` to `to` goes through (the sender's balance is assumed).
    fn xfer(&self, k: usize, from: Who, to: Who, v: U256) -> bool {
        let (s, t, ks) = (self.s, self.p.t[k], &self.p.keys[k]);
        let (key_of, to_a) = (|x: Who, base: u64| match x {
            Who::Pool => (ks[0], ks[1]),
            Who::Exec => (ks[2], ks[3]),
            Who::Fees => (mkey(self.fees, base), mkey(self.fees, 6)),
        }, if matches!(to, Who::Fees) { self.fees } else { self.a });
        match self.p.tok[k] {
            Tok::Plain(_) => !to_a.is_zero(),
            Tok::Packed(base) => {
                let ((_, bf), (wt, bt)) = (key_of(from, base), key_of(to, base));
                let wtv = s.slot(t, wt);
                !to_a.is_zero()
                    && bits(s.slot(t, key(4)), 160, 8).is_zero()
                    && bits(s.slot(t, bf), 0, 8).is_zero()
                    && bits(s.slot(t, bt), 0, 8).is_zero()
                    && v.checked_add(bits(wtv, 0, 64)).is_some_and(|t| t <= U256::from(u64::MAX))
            }
        }
    }

    /// Solidly `_k` (volatile x*y; stable x^3y + xy^3 in 1e18 units), always checked.
    fn k(&self, x: U256, y: U256, di: U256, dj: U256) -> Option<U256> {
        if !self.stable {
            return x.checked_mul(y);
        }
        let (xs, ys) = (x.checked_mul(e18())?.checked_div(di)?, y.checked_mul(e18())?.checked_div(dj)?);
        let a = xs.checked_mul(ys)? / e18();
        let b = (xs.checked_mul(xs)? / e18()).checked_add(ys.checked_mul(ys)? / e18())?;
        Some(a.checked_mul(b)? / e18())
    }

    /// The state after the executor paid `x` of token `ai`: (balance in, fee in, fee out, new balance in, output side
    /// balance after its fee). None where the swap would revert before the invariant.
    fn after(&self, ai: usize, x: U256) -> Option<(U256, U256, U256, U256, U256)> {
        let ao = 1 - ai;
        let bin = self.b[ai].checked_add(x)?;
        let (in_i, in_j) = (bin.saturating_sub(self.r[ai]), self.b[ao].saturating_sub(self.r[ao]));
        if in_i.is_zero() && in_j.is_zero() {
            return None;
        }
        let fee = |v: U256| v.checked_mul(self.bps).map(|m| m / u(E4));
        let (fi, fj) = (fee(in_i)?, fee(in_j)?);
        if !(fi.is_zero() && fj.is_zero()) && (self.supply.is_zero() || self.fees.is_zero()) {
            return None;
        }
        Some((bin, fi, fj, bin.checked_sub(fi)?, self.b[ao].checked_sub(fj)?))
    }
}

/// The largest output the real swap pays the executor for `x` paid in (a packed token's u64 room clamps it); None where
/// the swap reverts for every output, or where a transfer it makes (input, fees) is refused by a token.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let ix = |k: usize| p.t.iter().position(|t| *t == pool.tokens[k]);
    let (ai, ao) = (ix(i)?, ix(j)?);
    let c = Ctx::new(p, s, pool)?;
    if ai == ao || x.is_zero() || c.r[ao].is_zero() {
        return None;
    }
    let (_, fi, fj, ni, nj) = c.after(ai, x)?;
    let (di, dj) = (c.d[ai], c.d[ao]);
    let k0 = c.k(c.r[ai], c.r[ao], di, dj)?;
    let hi = (c.r[ao] - U256::ONE).min(nj);
    let ok = |out: U256| c.k(ni, nj - out, di, dj).is_some_and(|k| k >= k0);
    let out = if !c.stable {
        let need = k0.checked_add(ni.checked_sub(U256::ONE)?)?.checked_div(ni)?;
        nj.checked_sub(need)?.min(hi)
    } else {
        if !ok(U256::ONE) {
            return None;
        }
        let (mut lo, mut up) = (U256::ONE, hi);
        while lo < up {
            let m = lo + (up - lo + U256::ONE) / u(2);
            if ok(m) { lo = m } else { up = m - U256::ONE }
        }
        lo
    };
    // (a packed balance holds a u64: the executor can take no more than its room)
    let out = match p.tok[ao] {
        Tok::Packed(_) => out.min(U256::from(u64::MAX) - bits(s.slot(p.t[ao], p.keys[ao][2]), 0, 64)),
        Tok::Plain(_) => out,
    };
    let legal = c.xfer(ai, Who::Exec, Who::Pool, x)
        && c.xfer(ao, Who::Pool, Who::Exec, out)
        && (fi.is_zero() || c.xfer(ai, Who::Pool, Who::Fees, fi))
        && (fj.is_zero() || c.xfer(ao, Who::Pool, Who::Fees, fj));
    (!out.is_zero() && ok(out) && legal).then_some(out)
}

/// Supremum of d(out)/d(in) for every input from `x` on: the curve is concave and a floored fee steps by at most the
/// input's step, so the fee multiplier is 1; `slope(.., 0)` is the spot rate of the state (None while the pool holds
/// tokens above its reserves: the first input then buys more than any rate bounds; a stable pool with a side under
/// 0.001 of a token).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let ix = |k: usize| p.t.iter().position(|t| *t == pool.tokens[k]);
    let (ai, ao) = (ix(i)?, ix(j)?);
    let c = Ctx::new(p, s, pool)?;
    if ai == ao || c.r[0].is_zero() || c.r[1].is_zero() {
        return None;
    }
    let (ni, nj) = if x.is_zero() {
        // tokens held above the reserves are paid out against the first input: the curve then starts above 0
        if c.b[0] > c.r[0] || c.b[1] > c.r[1] {
            return None;
        }
        let fee = |v: U256| v.checked_mul(c.bps).map(|m| m / u(E4));
        (c.b[ai] - fee(c.b[ai].saturating_sub(c.r[ai]))?, c.b[ao] - fee(c.b[ao].saturating_sub(c.r[ao]))?)
    } else {
        let (_, _, _, ni, nj) = c.after(ai, x)?;
        (ni, nj - quote(p, s, pool, i, j, x).unwrap_or_default())
    };
    if ni.is_zero() || nj.is_zero() {
        return None;
    }
    if !c.stable {
        return Some(f64_of(c.r[0]) * f64_of(c.r[1]) / (f64_of(ni) * f64_of(ni)));
    }
    let (xs, ys) = (f64_of(ni) * 1e18 / f64_of(c.d[ai]), f64_of(nj) * 1e18 / f64_of(c.d[ao]));
    // (below 0.001 of a token a side, `_k`'s floored divisions dominate the curve: no rate bounds it)
    if xs.min(ys) < 1e15 {
        return None;
    }
    let (fx, fy) = (3.0 * xs * xs * ys + ys * ys * ys, xs * xs * xs + 3.0 * xs * ys * ys);
    Some(fx / fy * f64_of(c.d[ao]) / f64_of(c.d[ai]))
}

/// The bound out(x) <= c + r x / (1 + b x) <= k for every input, as (c, r, b, k): a volatile pool's constant product without
/// its fee (out = R_o - ceil(R_i R_o / (R_i + x - fee)) <= R_o x / (R_i + x)), k its output reserve; rounded outward. None for
/// a stable pool and while the pool holds tokens above its reserves (as `slope` at 0). (Added by the lead, 2026-11-19.)
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let ix = |k: usize| p.t.iter().position(|t| *t == pool.tokens[k]);
    let (ai, ao) = (ix(i)?, ix(j)?);
    let c = Ctx::new(p, s, pool)?;
    if ai == ao || c.stable || c.r[0].is_zero() || c.r[1].is_zero() || c.b[0] > c.r[0] || c.b[1] > c.r[1] {
        return None;
    }
    let (ri, ro) = (f64_of(c.r[ai]), f64_of(c.r[ao]));
    Some((0.0, ro / ri * (1.0 + 1e-12), 1.0 / ri * (1.0 - 1e-12), ro * (1.0 + 1e-12)))
}

/// The pool as `ports::segments` (the first pass) prices it, a volatile pool whose balances equal its reserves only (an
/// excess the swap would pay out too starts no curve at zero): the reserves in and out, and the fee's part of the input
/// (floor(x bps / 1e4), paid to `poolFees` before the invariant). `quote`'s other conditions (transfer rules, a packed
/// balance's room, the fee holder) are left to it (`Segments::trim`), but for the most the executor can receive of a
/// packed-balance token (its u64 room: `quote` pays no more), the last value. tests/segments.rs: against `quote` and the
/// chain.
#[allow(clippy::type_complexity)]
pub fn form(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, Vec<(u64, u64)>, Option<U256>)> {
    let ix = |k: usize| p.t.iter().position(|t| *t == pool.tokens[k]);
    let (ai, ao) = (ix(i)?, ix(j)?);
    let c = Ctx::new(p, s, pool)?;
    if ai == ao || c.stable || c.r != c.b {
        return None;
    }
    let room = match p.tok[ao] {
        Tok::Packed(_) => Some(U256::from(u64::MAX) - bits(s.slot(p.t[ao], p.keys[ao][2]), 0, 64)),
        Tok::Plain(_) => None,
    };
    Some((c.r[ai], c.r[ao], vec![(u64::try_from(c.bps).ok()?, 10_000)], room))
}
