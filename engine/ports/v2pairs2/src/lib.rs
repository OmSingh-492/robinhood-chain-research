use alloy_primitives::{Address, B256, U256, address, keccak256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures recorded at one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view)
    fn number(&self) -> u64; // L2 block number
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts (the parent chain's block)
    fn timestamp(&self) -> u64;
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Our executor: the `msg.sender` of every swap, which a VolatilePool hands to its factory's fee module.
pub const EXECUTOR: Address = address!("F5b233731fdD5e84026FE923CCC18Ee3876673B5");

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// ReisaPair (0.5.16 UniswapV2 fork): swap fee, creator tax and protocol split all taken on the quote leg, both ways.
    Reisa,
    /// Aerodrome-V2-style VolatilePool clone (POOL_TYPE "V2_VOLATILE"): x*y, input fee from its factory `fac`.
    Volatile { fac: Address },
}

pub struct Params {
    kind: Kind,
    t: [Address; 2],
}

const E4: U256 = U256::from_limbs([10_000, 0, 0, 0]);
/// VolatilePool: reserve0 / reserve1 after Observation[65535] (3 words each) from slot 11, its meta word, two decimals.
const V_RES: u64 = 11 + 3 * 65_535 + 3;

fn u(x: u64) -> U256 {
    U256::from(x)
}
fn m112() -> U256 {
    (U256::ONE << 112usize) - U256::ONE
}
fn key(n: u64) -> B256 {
    B256::from(u(n))
}
fn bits(v: U256, at: usize, n: usize) -> U256 {
    v >> at & ((U256::ONE << n) - U256::ONE)
}
fn addr(v: U256) -> Address {
    Address::from_word(B256::from(v))
}
fn aw(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}
fn fl(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0.0, |acc, &l| acc * 18446744073709551616.0 + l as f64)
}
fn word(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}
fn calldata(sig: &str, args: &[U256]) -> Vec<u8> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    args.iter().for_each(|v| d.extend_from_slice(&v.to_be_bytes::<32>()));
    d
}
fn cv(s: &dyn State, to: Address, sig: &str) -> Option<U256> {
    word(&s.call(to, &calldata(sig, &[]))?, 0)
}

/// Learned once per pool from the pool's own getters, each checked against the storage words `quote` reads.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let (kind, t) = reisa(s, p.address).or_else(|| volatile(s, p.address))?;
    (p.tokens.len() == 2 && (p.tokens[..] == t[..] || p.tokens[0] == t[1] && p.tokens[1] == t[0])).then_some(Params { kind, t })
}

fn reisa(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let g = |sig: &str| cv(s, a, sig);
    if g("MIN_SWAP_FEE_BPS()")? != u(5) || g("MAX_TAX_BPS()")? != u(2000) || g("MAX_PROTOCOL_CUT_BPS()")? != u(5000) {
        return None;
    }
    let sp = s.call(a, &calldata("swapParams()", &[]))?;
    let t = [addr(g("token0()")?), addr(g("token1()")?)];
    let (w7, w8, w11, w12) = (s.slot(a, key(7)), s.slot(a, key(8)), s.slot(a, key(11)), s.slot(a, key(12)));
    let lay = [
        (s.slot(a, key(5)), g("factory()")?),
        (s.slot(a, key(6)), aw(t[0])),
        (bits(w7, 0, 160), aw(t[1])),
        (bits(w7, 160, 16), word(&sp, 2)?),
        (bits(w7, 176, 16), word(&sp, 3)?),
        (bits(w7, 192, 8), word(&sp, 4)?),
        (bits(w7, 200, 16), g("protocolCutBps()")?),
        (bits(w8, 0, 112), word(&sp, 0)?),
        (bits(w8, 112, 112), word(&sp, 1)?),
        (bits(w11, 0, 160), g("taxRecipient()")?),
        (bits(w11, 160, 16), g("shareBps()")?),
        (bits(w11, 176, 16), g("pendingShareBps()")?),
        (bits(w11, 192, 48), g("shareBlock()")?),
        (bits(w12, 0, 112), g("noteMigration()")?),
        (bits(w12, 112, 112), g("noteThirdParty()")?),
    ];
    lay.iter().all(|(x, y)| x == y).then_some((Kind::Reisa, t))
}

fn volatile(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let mut ty = [0u8; 32];
    ty[..11].copy_from_slice(b"V2_VOLATILE");
    if cv(s, a, "POOL_TYPE()")? != U256::from_be_bytes(ty) {
        return None;
    }
    let m = s.call(a, &calldata("metadata()", &[]))?;
    let fac = addr(cv(s, a, "factory()")?);
    let t = [addr(word(&m, 4)?), addr(word(&m, 5)?)];
    let lay = [(7, aw(t[0])), (8, aw(t[1])), (10, aw(fac)), (V_RES - 2, word(&m, 0)?), (V_RES - 1, word(&m, 1)?), (V_RES, word(&m, 2)?), (V_RES + 1, word(&m, 3)?)];
    let f = |sig: &str| cv(s, fac, sig);
    let fl4 = s.slot(fac, key(4));
    // factory: isPaused (slot 4 byte 0, pauser above it), mevTaxModule (slot 13), the pool's own implementation
    let ok = lay.iter().all(|&(k, w)| s.slot(a, key(k)) == w)
        && bits(fl4, 0, 8) == f("isPaused()")?
        && bits(fl4, 8, 160) == f("pauser()")?
        && bits(s.slot(fac, key(13)), 0, 160) == f("mevTaxModule()")?
        && s.slot(fac, key(5)) == f("defaultFee()")?;
    f("implementation()")?;
    ok.then_some((Kind::Volatile { fac }, t))
}

/// One swap: the curve's reserves (in, out), what of x reaches the x*y curve (`a`), the `amountOut` to ask the pool
/// for, and what the pool's transfer to us carries (None: the swap reverts).
struct Leg {
    ri: U256,
    ro: U256,
    a: U256,
    ask: Option<U256>,
    out: Option<U256>,
}

/// Largest y with (ri + a) (ro - y) >= ri ro, both products checked as the contract's own `mul`; 0 < y < ro.
fn kmax(ri: U256, ro: U256, a: U256) -> Option<U256> {
    let b = ri.checked_add(a)?;
    let y = ro.checked_sub(ri.checked_mul(ro)?.div_ceil(b))?;
    b.checked_mul(ro - y)?;
    (!y.is_zero() && y < ro).then_some(y)
}

/// ReisaPair `_cutQuote(v)`: (tax + swap fee taken off v, the part of it that leaves the pool: tax + protocol part);
/// None where the fee note would overflow uint112.
fn reisa_cut(s: &dyn State, a: Address, v: U256) -> Option<(U256, U256)> {
    let (w7, w11, w12) = (s.slot(a, key(7)), s.slot(a, key(11)), s.slot(a, key(12)));
    let tax = v.checked_mul(bits(w7, 176, 16))? / E4;
    let fee = v.checked_mul(bits(w7, 160, 16))? / E4;
    // _promoteShare: on the first call of a later (parent-chain) block the pending DEAD share replaces shareBps
    let sh = if u(s.l1_number()) > bits(w11, 192, 48) { bits(w11, 176, 16) } else { bits(w11, 160, 16) };
    let mig = fee * sh / E4;
    let tp = (fee - mig) * bits(w7, 200, 16) / E4;
    if !(mig + tp).is_zero() && (bits(w12, 0, 112) + mig > m112() || bits(w12, 112, 112) + tp > m112()) {
        return None;
    }
    Some((tax + fee, tax + mig + tp))
}

fn leg(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Leg> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == tj || !p.t.contains(&ti) || !p.t.contains(&tj) {
        return None;
    }
    let (a, tin0) = (pool.address, ti == p.t[0]);
    match p.kind {
        Kind::Reisa => {
            let (w7, w8) = (s.slot(a, key(7)), s.slot(a, key(8)));
            let r = [bits(w8, 0, 112), bits(w8, 112, 112)];
            let (ri, ro) = if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
            if tin0 == !bits(w7, 192, 8).is_zero() {
                // quote in: tax and fee off the input; what leaves the pool (tax, protocol part) is gone before the
                // uint112 check, the pool part stays in the balance but not in K
                let (cut, leaving) = reisa_cut(s, a, x)?;
                let ain = x - cut;
                let y = if x.is_zero() || ri.checked_add(x)? - leaving > m112() { None } else { kmax(ri, ro, ain) };
                Some(Leg { ri, ro, a: ain, ask: y, out: y })
            } else {
                // quote out: K on the gross y asked for; tax and fee leave with it, we get the rest. Our net grows
                // with y, so ask the largest y the K check takes, or (where its fee note would pass uint112) the
                // largest y under that cap: the cut's feasibility only falls as y grows
                let mut y = if x.is_zero() || ri.checked_add(x)? > m112() { None } else { kmax(ri, ro, x) };
                if let Some(hi) = y.filter(|&v| reisa_cut(s, a, v).is_none()) {
                    let (mut lo, mut hi) = (U256::ZERO, hi);
                    while hi - lo > U256::ONE {
                        let mid = (lo + hi) >> 1usize;
                        if reisa_cut(s, a, mid).is_some() { lo = mid } else { hi = mid }
                    }
                    y = (!lo.is_zero()).then_some(lo);
                }
                let out = y.and_then(|y| reisa_cut(s, a, y).map(|(cut, _)| y - cut));
                Some(Leg { ri, ro, a: x, ask: y, out })
            }
        }
        Kind::Volatile { fac } => {
            let r = [s.slot(a, key(V_RES)), s.slot(a, key(V_RES + 1))];
            let (ri, ro) = if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
            // paused, or an MEV tax module (it prices by the transaction's priority fee): not modelled
            if !bits(s.slot(fac, key(4)), 0, 8).is_zero() || !bits(s.slot(fac, key(13)), 0, 160).is_zero() {
                return None;
            }
            if x.is_zero() {
                return Some(Leg { ri, ro, a: x, ask: None, out: None });
            }
            let (a0, a1) = if tin0 { (x, U256::ZERO) } else { (U256::ZERO, x) };
            let d = calldata("getFee(address,address,uint256,uint256,uint256,uint256)", &[aw(a), aw(EXECUTOR), a0, a1, r[0], r[1]]);
            let fee = word(&s.call(fac, &d)?, 0)?;
            let fa = x.checked_mul(fee)? / E4;
            fa.checked_mul(u(1_000_000_000_000_000_000))?;
            let ain = x - fa;
            let y = kmax(ri, ro, ain);
            Some(Leg { ri, ro, a: ain, ask: y, out: y })
        }
    }
}

/// Exact output for exact input `x` (what reached the pool) of tokens[i] -> tokens[j]: what the pool's transfer to us
/// carries; None where the real swap reverts. A VolatilePool's fee is its factory's `getFee` view (State::call).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    leg(p, s, pool, i, j, x)?.out
}

/// The `amountOut` argument of `swap` that yields `quote`: on a ReisaPair selling into its quote leg this is the gross
/// amount before the tax and fee the pair takes off its own payment; elsewhere it equals `quote`.
pub fn ask(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    leg(p, s, pool, i, j, x)?.ask
}

/// Supremum of the marginal rate at inputs >= x: the x*y rate ri ro / (ri + a)^2 at what reaches the curve (concave).
/// Every fee here is floored apart from the amount, which moves 1:1 locally, so no fee is taken off the rate.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let l = leg(p, s, pool, i, j, x)?;
    let (ri, ro, a) = (fl(l.ri), fl(l.ro), fl(l.a));
    (ri > 0.0).then(|| ri * ro / ((ri + a) * (ri + a)))
}

/// A ReisaPair as `ports::segments` (the first pass) prices it: its reserves in and out, and the parts its quote leg takes
/// in front of the fee-free x*y curve (selling the quote token: tax and swap fee off the input) or after it (buying it:
/// off the gross output), each floor(v num / den). The pair's own caps (uint112 balances, the fee notes) are left to
/// `quote` (`Segments::trim`), but for one: buying the quote token past the gross output its fee notes take, the pair
/// pays that output's net for every larger input (`quote`), so the form ends there: `room`, the net output of the
/// largest gross output the notes take (None: no such limit). None for a VolatilePool: its fee is its factory's `getFee` view of the amounts, a contract
/// without source here, so a fee that does not move with the size is not shown. `form_tests.rs`: `quote` equals it.
pub fn form(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, Vec<(u64, u64)>, Vec<(u64, u64)>, Option<U256>)> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == tj || !p.t.contains(&ti) || !p.t.contains(&tj) || !matches!(p.kind, Kind::Reisa) {
        return None;
    }
    let (a, tin0) = (pool.address, ti == p.t[0]);
    let (w7, w8) = (s.slot(a, key(7)), s.slot(a, key(8)));
    let r = [bits(w8, 0, 112), bits(w8, 112, 112)];
    let (ri, ro) = if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
    let parts = vec![(bits(w7, 176, 16).to::<u64>(), 10_000), (bits(w7, 160, 16).to::<u64>(), 10_000)];
    (parts.iter().map(|q| q.0).sum::<u64>() < 10_000).then_some(())?;
    if tin0 == !bits(w7, 192, 8).is_zero() {
        return Some((ri, ro, parts, vec![], None));
    }
    let room = match reisa_cut(s, a, ro) {
        Some(_) => None,
        None => {
            let (mut lo, mut hi) = (U256::ZERO, ro);
            while hi - lo > U256::ONE {
                let mid = (lo + hi) >> 1usize;
                if reisa_cut(s, a, mid).is_some() { lo = mid } else { hi = mid }
            }
            Some(lo - reisa_cut(s, a, lo)?.0)
        }
    };
    Some((ri, ro, vec![], parts, room))
}

#[cfg(test)]
mod form_tests;
