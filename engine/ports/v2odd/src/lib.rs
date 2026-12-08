use alloy_primitives::{Address, B256, U256, keccak256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures recorded at one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); `params`, and `quote` only as noted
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
enum Kind {
    /// DyorPumpToken: the token contract is its own bonding curve, traded only through its PumpRouter. `wk`: the
    /// mapping slot of WETH's balances (None: WETH.balanceOf is called).
    Dyor { router: Address, weth: Address, wk: Option<u64> },
    /// Giga ClassicPool (volatile): fee in ppm at slot 15, reserves packed in slot 10.
    Classic,
    /// Pair 0.8.19 (an EIP-1167 clone): fee from its PairFactoryUpgradeable proxy `fac`, whose implementation `imp` the
    /// fee slots below belong to.
    Pair { fac: Address, imp: U256 },
    /// "Graduation LP" pair: x*y with an immutable fee in bps, reserves in slots 3 and 4.
    Grad { fee: U256 },
}

pub struct Params {
    kind: Kind,
    t: [Address; 2],
}

/// Whether a contract can trade the pool (a DyorPumpToken trades only through its router, to and from tx.origin).
pub fn tradeable(p: &Params) -> bool {
    !matches!(p.kind, Kind::Dyor { .. })
}

const E4: U256 = U256::from_limbs([10_000, 0, 0, 0]);
const E6: U256 = U256::from_limbs([1_000_000, 0, 0, 0]);
/// EIP-1967 implementation slot.
const IMPL: U256 = U256::from_be_bytes(alloy_primitives::hex!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"));
/// PumpRouter's fee rate getter (slot 3; name not known) and DeployPump's registry of pump tokens (name not known).
const ROUTER_FEE: [u8; 4] = [0x24, 0xfd, 0x22, 0x72];
const IS_PUMP: [u8; 4] = [0x25, 0x24, 0xbb, 0xe6];
/// Graduation LP's protocol share of the fee (bps; name not known).
const GRAD_SHARE: [u8; 4] = [0x89, 0xbb, 0xa1, 0x42];

fn u(x: u64) -> U256 {
    U256::from(x)
}
fn m112() -> U256 {
    (U256::ONE << 112usize) - U256::ONE
}
fn key(n: u64) -> B256 {
    B256::from(u(n))
}
fn mkey(a: Address, base: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[56..].copy_from_slice(&base.to_be_bytes());
    keccak256(b)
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
fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
}
fn word(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}
/// First return word of `to.f(args)`.
fn call4(s: &dyn State, to: Address, f: [u8; 4], args: &[U256]) -> Option<U256> {
    let mut d = f.to_vec();
    args.iter().for_each(|v| d.extend_from_slice(&v.to_be_bytes::<32>()));
    word(&s.call(to, &d)?, 0)
}
fn cv(s: &dyn State, to: Address, sig: &str, args: &[U256]) -> Option<U256> {
    call4(s, to, sel(sig), args)
}

/// Learned once per pool from the pool's own getters, each checked against the storage words `quote` reads.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let (kind, t) = dyor(s, p.address).or_else(|| grad(s, p.address)).or_else(|| classic(s, p.address)).or_else(|| pair(s, p.address))?;
    (p.tokens.len() == 2 && (p.tokens[..] == t[..] || p.tokens[0] == t[1] && p.tokens[1] == t[0])).then_some(Params { kind, t })
}

fn dyor(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let g = |sig: &str| cv(s, a, sig, &[]);
    let router = addr(g("pumpRouter()")?);
    let weth = addr(g("pairToken()")?);
    let fac = addr(g("deployPumpFactory()")?);
    let t = [addr(g("token0()")?), addr(g("token1()")?)];
    // Version 2 is the swap this port was read from (token code 11,856 bytes, router 0x7b7984e4)
    if g("Version()")? != u(2) {
        return None;
    }
    let lay = [
        (29, u(2)),
        (13, aw(router)),
        (15, aw(fac)),
        (20, g("realEthReserves()")?),
        (21, g("realTokenReserves()")?),
        (26, g("liquidityEth()")?),
        (27, g("liquidityToken()")?),
        (28, g("complete()")?),
        (31, aw(weth)),
        (32, aw(t[0])),
        (33, aw(t[1])),
    ];
    let r = s.call(a, &sel("getReserves()"))?;
    let v = if t[0] == weth { [22, 23] } else { [23, 22] };
    if lay.iter().any(|&(k, w)| s.slot(a, key(k)) != w) || v.iter().enumerate().any(|(n, &k)| word(&r, n) != Some(s.slot(a, key(k)))) || !(t == [weth, a] || t == [a, weth]) {
        return None;
    }
    // the router the token accepts: its WETH and factory, and the fee words its swaps read
    let rg = |sig: &str| cv(s, router, sig, &[]);
    if addr(rg("WETH()")?) != weth || addr(rg("factory()")?) != fac || rg("feeTo()")? != s.slot(router, key(1)) || call4(s, router, ROUTER_FEE, &[])? != s.slot(router, key(3)) || call4(s, fac, IS_PUMP, &[aw(a)])?.is_zero() {
        return None;
    }
    // the balances the router prices with: the token's own (ERC20 mapping at slot 0) and the curve's WETH
    if s.slot(a, mkey(a, 0)) != cv(s, a, "balanceOf(address)", &[aw(a)])? {
        return None;
    }
    let wb = cv(s, weth, "balanceOf(address)", &[aw(a)])?;
    let wk = (0..128).find(|&k| !wb.is_zero() && s.slot(weth, mkey(a, k)) == wb);
    Some((Kind::Dyor { router, weth, wk }, t))
}

fn grad(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let fee = cv(s, a, "feeBps()", &[])?;
    let f = [cv(s, a, "protocolFees0()", &[])?, cv(s, a, "protocolFees1()", &[])?];
    call4(s, a, GRAD_SHARE, &[])?;
    let r = s.call(a, &sel("getReserves()"))?;
    let t = [addr(cv(s, a, "token0()", &[])?), addr(cv(s, a, "token1()", &[])?)];
    let lay = [(3, word(&r, 0)?), (4, word(&r, 1)?), (6, f[0]), (7, f[1]), (8, U256::ONE)];
    (fee < E4 && lay.iter().all(|&(k, w)| s.slot(a, key(k)) == w)).then_some((Kind::Grad { fee }, t))
}

fn classic(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let fee = cv(s, a, "fee()", &[])?;
    cv(s, a, "protocolFee()", &[])?;
    cv(s, a, "observationLength()", &[])?;
    let m = s.call(a, &sel("metadata()"))?;
    let t = [addr(word(&m, 5)?), addr(word(&m, 6)?)];
    let r = [word(&m, 2)?, word(&m, 3)?];
    let lay = [(7, aw(t[0])), (8, aw(t[1])), (10, r[0] | r[1] << 112usize), (15, fee), (16, word(&m, 0)?), (17, word(&m, 1)?)];
    if !word(&m, 4)?.is_zero() || lay.iter().any(|&(k, w)| s.slot(a, key(k)) & ((U256::ONE << 224usize) - U256::ONE) != w) {
        return None;
    }
    // getAmountOut is the swap's largest output less one: the model must give that at one size each way
    let (c, pl) = (Params { kind: Kind::Classic, t }, Pool { address: a, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() });
    (0..2)
        .all(|i| {
            let x = r[i] / u(1000) + U256::ONE;
            let want = cv(s, a, "getAmountOut(uint256,address)", &[x, aw(t[i])]);
            quote(&c, s, &pl, i, 1 - i, x).zip(want).is_some_and(|(y, w)| y == w + U256::ONE)
        })
        .then_some((Kind::Classic, t))
}

fn pair(s: &dyn State, a: Address) -> Option<(Kind, [Address; 2])> {
    let st = cv(s, a, "isStable()", &[])?;
    let fac = addr(cv(s, a, "factory()", &[])?);
    cv(s, a, "fees()", &[])?;
    cv(s, a, "communityVault()", &[])?;
    let m = s.call(a, &sel("metadata()"))?;
    let t = [addr(word(&m, 5)?), addr(word(&m, 6)?)];
    let lay = [(2, st), (8, aw(t[0])), (9, aw(t[1])), (11, aw(fac)), (16, word(&m, 2)?), (17, word(&m, 3)?)];
    // volatile only (no stable pair of this factory holds liquidity); no hook target, no dynamic fee module
    if !st.is_zero() || lay.iter().any(|&(k, w)| s.slot(a, key(k)) != w) || !cv(s, fac, "getHookTarget(address)", &[aw(a)])?.is_zero() {
        return None;
    }
    let kind = Kind::Pair { fac, imp: s.slot(fac, B256::from(IMPL)) };
    if pair_fee(&kind, s, a) != Some(cv(s, fac, "getFee(address,bool)", &[aw(a), U256::ZERO])?) {
        return None;
    }
    // getAmountOut is the swap's largest output: the model must give it at one size each way
    let (c, pl) = (Params { kind, t }, Pool { address: a, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() });
    (0..2)
        .all(|i| {
            let x = s.slot(a, key(16 + i as u64)) / u(1000) + U256::ONE;
            quote(&c, s, &pl, i, 1 - i, x).is_some_and(|y| cv(s, a, "getAmountOut(uint256,address)", &[x, aw(t[i])]) == Some(y))
        })
        .then_some((kind, t))
}

/// PairFactoryUpgradeable.getFee(pair, false) from its storage: paused flag (slot 0x97 bits 160..167; every swap
/// reverts), customFee[pair] (0x9f) when set, else a volatile dynamic fee module (0xa1: an external call, not modelled)
/// or volatileFee (0x9a). None also when the proxy points to another implementation than the one learned.
fn pair_fee(k: &Kind, s: &dyn State, a: Address) -> Option<U256> {
    let Kind::Pair { fac, imp } = *k else { return None };
    if s.slot(fac, B256::from(IMPL)) != imp || !(s.slot(fac, key(0x97)) >> 160usize & u(0xff)).is_zero() {
        return None;
    }
    let c = s.slot(fac, mkey(a, 0x9f));
    if !c.is_zero() {
        return Some(c);
    }
    (addr(s.slot(fac, mkey(a, 0xa1))) == Address::ZERO).then(|| s.slot(fac, key(0x9a)))
}

/// One swap: the curve's reserves (in, out) and what reaches it of x (`a`, in curve units, with `m` the rate x adds to
/// it locally: 1 where the fee is floored apart, (D - f) / D in the Uniswap form), and our output (None: the swap
/// reverts or does not take all of x).
struct Leg {
    ri: U256,
    ro: U256,
    a: f64,
    m: f64,
    out: Option<U256>,
}

/// DyorLibrary.getAmountOut (no fee; every product checked).
fn dyor_out(x: U256, ri: U256, ro: U256) -> Option<U256> {
    if x.is_zero() || ri.is_zero() || ro.is_zero() {
        return None;
    }
    let xw = x.checked_mul(E4)?;
    xw.checked_mul(ro)?.checked_div(ri.checked_mul(E4)?.checked_add(xw)?)
}

fn leg(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Leg> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == tj || !p.t.contains(&ti) || !p.t.contains(&tj) {
        return None;
    }
    let (a, tin0) = (pool.address, ti == p.t[0]);
    let sl = |k: u64| s.slot(a, key(k));
    let order = |r: [U256; 2]| if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
    // a constant-product swap whose fee is floored apart from the input: the largest output the pool's K check takes
    let cp = |ri: U256, ro: U256, xa: U256| -> Option<U256> {
        let y = xa.checked_mul(ro)?.checked_div(ri.checked_add(xa)?)?;
        (!y.is_zero() && y < ro).then_some(y)
    };
    match p.kind {
        Kind::Dyor { router, weth, wk } => {
            if !sl(28).is_zero() {
                return None;
            }
            let wbal = |who: Address| match wk {
                Some(k) => Some(s.slot(weth, mkey(who, k))),
                None => cv(s, weth, "balanceOf(address)", &[aw(who)]),
            };
            let (re, rt, le, lt) = (sl(20), sl(21), sl(26), sl(27));
            let (ve, vt) = (sl(22), sl(23));
            let (f, to) = (s.slot(router, key(3)), s.slot(router, key(1)));
            // the router reads both reserve pairs as uint112
            let rin = rt.checked_add(lt)?;
            if [re, rin, ve, vt].iter().any(|v| *v > m112()) {
                return None;
            }
            if ti == weth {
                // buy: fee on msg.value; the input is capped at what graduates the curve (the rest refunded to
                // tx.origin) and a buy that brings the curve's WETH to liquidityEth graduates it inside the swap: None
                let fee = if f.is_zero() || to.is_zero() { U256::ZERO } else { x.checked_mul(f)? / E4 };
                let xn = x.checked_sub(fee)?;
                let wn = wbal(a)?.checked_add(xn)?;
                if re >= le || xn > le - re || wn >= le {
                    return None;
                }
                let ain = wn.checked_sub(re)?;
                let out = dyor_out(ain, ve, vt).filter(|y| !y.is_zero() && *y <= rt);
                Some(Leg { ri: ve, ro: vt, a: fl(ain), m: 1.0, out })
            } else {
                // sell: the router pays out all the WETH it holds after the swap, less its fee
                let ain = s.slot(a, mkey(a, 0)).checked_add(x)?.checked_sub(rin)?;
                let y = dyor_out(ain, vt, ve).filter(|y| !y.is_zero() && *y <= re);
                let out = match y {
                    Some(y) => {
                        let tot = wbal(router)?.checked_add(y)?;
                        let fee = if f.is_zero() || f > u(1000) || to.is_zero() { U256::ZERO } else { tot.checked_mul(f)? / E4 };
                        Some(tot - fee)
                    }
                    None => None,
                };
                Some(Leg { ri: vt, ro: ve, a: fl(ain), m: 1.0, out })
            }
        }
        Kind::Classic => {
            let v = sl(10);
            let (ri, ro) = order([v & m112(), v >> 112usize & m112()]);
            let xa = x.checked_sub(x.checked_mul(sl(15))? / E6)?;
            // the input side's balance must fit uint112 (_update)
            let out = if ri.checked_add(x)? > m112() { None } else { cp(ri, ro, xa) };
            Some(Leg { ri, ro, a: fl(xa), m: 1.0, out })
        }
        Kind::Pair { .. } => {
            let (ri, ro) = order([sl(16), sl(17)]);
            let xa = x.checked_sub(x.checked_mul(pair_fee(&p.kind, s, a)?)? / E4)?;
            // _k(balances) >= _k(reserves), both products checked
            let out = cp(ri, ro, xa).filter(|y| ri.checked_mul(ro).is_some() && ri.checked_add(xa).and_then(|b| b.checked_mul(ro - y)).is_some());
            Some(Leg { ri, ro, a: fl(xa), m: 1.0, out })
        }
        Kind::Grad { fee } => {
            // K: ((ri + x) * 1e4 - x * fee) * ((ro - out) * 1e4) >= ri * ro * 1e8, every product checked;
            // the largest out: adj (ro - out) >= ri ro 1e4
            let (ri, ro) = order([sl(3), sl(4)]);
            let g = fl(E4 - fee) / 1e4;
            let adj = ri.checked_add(x)?.checked_mul(E4)?.checked_sub(x.checked_mul(fee)?)?;
            let k = ri.checked_mul(ro)?.checked_mul(E4)?;
            let y = ro.checked_sub(k.checked_add(adj.checked_sub(U256::ONE)?)?.checked_div(adj)?)?;
            let out = (!y.is_zero() && y < ro && k.checked_mul(E4).is_some() && (ro - y).checked_mul(E4).and_then(|v| v.checked_mul(adj)).is_some()).then_some(y);
            Some(Leg { ri, ro, a: fl(x) * g, m: g, out })
        }
    }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None where the real swap reverts or does not take all of
/// x. Storage reads only, except a Dyor curve whose WETH balance slot could not be learned (WETH.balanceOf).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    leg(p, s, pool, i, j, x)?.out
}

/// Supremum of the marginal rate at inputs >= x: the constant-product rate ri ro / (ri + a)^2 at what reaches the curve
/// (concave), times `m`. A fee floored apart from x (or from the output) moves the output 1:1 locally, so it is not
/// taken off the rate. Works at x = 0 (the spot rate).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let l = leg(p, s, pool, i, j, x)?;
    let (ri, ro) = (fl(l.ri), fl(l.ro));
    (ri > 0.0).then(|| l.m * ri * ro / ((ri + l.a) * (ri + l.a)))
}

/// Whether `quote` reads only the pool's own words (Giga Classic, Graduation LP; a Pair 0.8.19 reads its factory's fee).
pub fn own_words(p: &Params) -> bool {
    matches!(p.kind, Kind::Classic | Kind::Grad { .. })
}

/// The pool as `ports::segments` (the first pass) prices it: its reserves in and out, the curve's fee as a / b on the
/// input (the Uniswap form floor(x a ro / (ri b + x a))), the parts of the input taken before a fee-free curve (each
/// floor(x num / den)) and an input reserve the pool's checks let through (above it, as any other refusal of `quote`:
/// `Segments::trim`). None for a pump curve (no contract trades it). `form_tests.rs`: `quote` equals that formula.
pub fn form(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, u64, u64, Vec<(u64, u64)>, U256)> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == tj || !p.t.contains(&ti) || !p.t.contains(&tj) {
        return None;
    }
    let (a, tin0) = (pool.address, ti == p.t[0]);
    let sl = |k: u64| s.slot(a, key(k));
    let order = |r: [U256; 2]| if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
    let (ri, ro, a, b, tin, max) = match p.kind {
        Kind::Dyor { .. } => return None,
        // (the input side's balance within uint112)
        Kind::Classic => {
            let v = sl(10);
            let (ri, ro) = order([v & m112(), v >> 112usize & m112()]);
            let f = sl(15);
            (f < E6).then_some(())?;
            (ri, ro, 1, 1, vec![(f.to::<u64>(), 1_000_000)], m112())
        }
        // (both K products checked: (ri + x) ro within 256 bits)
        Kind::Pair { .. } => {
            let (ri, ro) = order([sl(16), sl(17)]);
            let f = pair_fee(&p.kind, s, a)?;
            (f < E4 && !ro.is_zero()).then_some(())?;
            (ri, ro, 1, 1, vec![(f.to::<u64>(), 10_000)], U256::MAX / ro)
        }
        // (the K check's products: (ri + x) 1e4 (ro - out) 1e4 within 256 bits)
        Kind::Grad { fee } => {
            let (ri, ro) = order([sl(3), sl(4)]);
            (fee < E4 && !ro.is_zero()).then_some(())?;
            (ri, ro, 10_000 - fee.to::<u64>(), 10_000, vec![], U256::MAX / ro / u(100_000_000))
        }
    };
    Some((ri, ro, a, b, tin, max))
}

#[cfg(test)]
mod form_tests;
