//! DFX Curve pools on Arbitrum One: exact `originSwap` payout without EVM simulation.
//! Variants (bytecode-verified against Sourcify sources): V1 = 9344B pools (solc 0.7.3, custom assimilators), V2 = 14050B
//! (0.8.17, AssimilatorV2: floor payout), V3 = 16753B (0.8.21, AssimilatorV3: ceil payout), U = 17402B (0.8.19, AssimilatorV2:
//! floor payout, ceil protocol fee).
use alloy_primitives::{keccak256, Address, B256, U256};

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Var {
    V1,
    V2,
    V3,
    U,
}

/// Chainlink rate: from the proxy/aggregator storage, or (fallback when that layout does not reproduce it) getRate() by call.
enum Rate {
    Proxy(Address),
    Call(Address),
}

struct Asm {
    addr: Address,      // assimilator
    ix: usize,          // asset index in the curve
    word: U256,         // assimilators[token] storage word (guards against setAssimilator)
    key: B256,          // its key in the pool
    rate: Rate,
    token: Address,
    bkey: Option<B256>, // balances[pool] key in the token (None: eth_call balanceOf)
    od: U256,           // 10^oracleDecimals
    td: U256,           // 10^tokenDecimals
}

pub struct Params {
    pub v: Var,
    pub tok: [Address; 2],
    pub bal_idx: [Option<u64>; 2], // mapping slot index of each token's balances (None: eth_call)
    asm: [Asm; 2],
    flags: B256,          // frozen, emergency, notEntered in bytes 0..2
    wkey: B256,           // weights[] data slot (both int128 weights in one word)
    cfg: Option<Address>, // Config: globalFrozen, protocolFee, treasury (V2, V3, U)
}

const ONE: i128 = 1 << 64;
const MAXF: i128 = 0x4000_0000_0000_0000;
const MAX_DIFF: i128 = -0x10C6_F7A0_B5EE;
const E13: i128 = 10_000_000_000_000;
const E18: u64 = 1_000_000_000_000_000_000;
const USDC_USD: &str = "0x50834F3163758fcC1Df9973b6e91f0F0F0434aD3"; // Chainlink USDC/USD proxy compiled into the v1 USDC assimilator

fn u(n: u64) -> U256 {
    U256::from(n)
}
fn k(n: u64) -> B256 {
    B256::from(u(n))
}
fn lo(w: U256) -> i128 {
    (w & U256::from(u128::MAX)).to::<u128>() as i128
}
fn hi(w: U256) -> i128 {
    (w >> 128usize).to::<u128>() as i128
}
fn m160() -> U256 {
    (U256::from(1u8) << 160usize) - U256::from(1u8)
}
fn addr_of(w: U256) -> Address {
    Address::from_slice(&w.to_be_bytes::<32>()[12..])
}
fn pad(a: Address) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[12..].copy_from_slice(a.as_slice());
    b
}
fn map_key(key: [u8; 32], slot: u64) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&key);
    b[56..].copy_from_slice(&slot.to_be_bytes());
    keccak256(b)
}
fn sel(sig: &str) -> Vec<u8> {
    keccak256(sig)[..4].to_vec()
}
fn word(r: Vec<u8>) -> Option<U256> {
    (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
}
fn m255() -> U256 {
    (U256::from(1u8) << 255usize) - U256::from(1u8)
}

// ---- ABDK 64.64: each function returns None where the library's require fails (the swap reverts)
fn to_i128(m: U256, neg: bool) -> Option<i128> {
    if neg {
        (m <= U256::from(1u128 << 127)).then(|| (m.to::<u128>() as i128).wrapping_neg())
    } else {
        (m < U256::from(1u128 << 127)).then(|| m.to::<u128>() as i128)
    }
}
fn shr64(p: U256, neg: bool) -> U256 {
    if neg { (p + U256::from(u64::MAX)) >> 64usize } else { p >> 64usize } // arithmetic shift: floor
}
fn mul(x: i128, y: i128) -> Option<i128> {
    let neg = (x < 0) != (y < 0);
    to_i128(shr64(U256::from(x.unsigned_abs()) * U256::from(y.unsigned_abs()), neg), neg)
}
fn div(x: i128, y: i128) -> Option<i128> {
    if y == 0 {
        return None;
    }
    to_i128((U256::from(x.unsigned_abs()) << 64usize) / U256::from(y.unsigned_abs()), (x < 0) != (y < 0))
}
/// UnsafeMath64x64.us_mul: no range check, int128 truncation.
fn us_mul(x: i128, y: i128) -> i128 {
    let neg = (x < 0) != (y < 0);
    let m = shr64(U256::from(x.unsigned_abs()) * U256::from(y.unsigned_abs()), neg).to::<u128>();
    (if neg { m.wrapping_neg() } else { m }) as i128
}
fn divu(x: U256, y: U256) -> Option<i128> {
    if y.is_zero() || x >> 192usize != U256::ZERO {
        return None; // x >= 2^192 gives a result above 2^127 for any 10^decimals below 2^129
    }
    let r = (x << 64usize) / y;
    (r < U256::from(1u128 << 127)).then(|| r.to::<u128>() as i128)
}
fn mulu(x: i128, y: U256) -> Option<U256> {
    if y.is_zero() {
        return Some(U256::ZERO);
    }
    if x < 0 {
        return None;
    }
    let (xu, lo) = (U256::from(x as u128), (U256::from(x as u128) * (y & U256::from(u128::MAX))) >> 64usize);
    let hi = xu * (y >> 128usize);
    if hi >> 192usize != U256::ZERO {
        return None;
    }
    let hi = hi << 64usize;
    (hi <= U256::MAX - lo).then(|| hi + lo)
}
/// divi(muli(fee, pct), 100000): amountToTreasury (pct = protocol fee out of 100000, a small int128 integer).
fn treasury_amt(fee: i128, pct: i128) -> Option<i128> {
    let neg = (fee < 0) != (pct < 0);
    let m = (U256::from(fee.unsigned_abs()) * U256::from(pct.unsigned_abs())) >> 64usize; // muli returns an integer
    to_i128((m << 64usize) / u(100_000), neg)
}

// ---- CurveMath
struct Curve {
    alpha: i128,
    beta: i128,
    delta: i128,
    eps: i128,
    lambda: i128,
    w: [i128; 2],
}

/// v1 divides before multiplying by delta (0.7.3 sources), v2 multiplies first.
fn micro(v1: bool, bal: i128, ideal: i128, c: &Curve) -> Option<i128> {
    let margin = if bal < ideal {
        let t = mul(ideal, ONE.checked_sub(c.beta)?)?;
        if bal >= t {
            return Some(0);
        }
        t.checked_sub(bal)?
    } else {
        let t = mul(ideal, ONE.checked_add(c.beta)?)?;
        if bal <= t {
            return Some(0);
        }
        bal.checked_sub(t)?
    };
    let r = if v1 { mul(div(margin, ideal)?, c.delta)? } else { div(mul(margin, c.delta)?, ideal)? };
    mul(r.min(MAXF), margin)
}

fn fee(v1: bool, g: i128, bals: &[i128; 2], c: &Curve) -> Option<i128> {
    let mut psi = 0i128;
    for i in 0..2 {
        psi = psi.checked_add(micro(v1, bals[i], mul(g, c.w[i])?, c)?)?;
    }
    Some(psi)
}

fn halts(c: &Curve, og: i128, ng: i128, ob: &[i128; 2], nb: &[i128; 2]) -> Option<()> {
    for i in 0..2 {
        let nideal = mul(ng, c.w[i])?;
        if nb[i] > nideal {
            let up = ONE.checked_add(c.alpha)?;
            let nhalt = mul(nideal, up)?;
            if nb[i] > nhalt {
                let ohalt = mul(mul(og, c.w[i])?, up)?;
                if ob[i] < ohalt || nb[i].checked_sub(nhalt)? > ob[i].checked_sub(ohalt)? {
                    return None;
                }
            }
        } else {
            let dn = ONE.checked_sub(c.alpha)?;
            let nhalt = mul(nideal, dn)?;
            if nb[i] < nhalt {
                let ohalt = mul(mul(og, c.w[i])?, dn)?;
                if ob[i] > ohalt || nhalt.checked_sub(nb[i])? > ohalt.checked_sub(ob[i])? {
                    return None;
                }
            }
        }
    }
    Some(())
}

struct Tr {
    out: i128, // negative numeraire output
    ng: i128,
    nb: [i128; 2],
    omega: i128,
    psi: i128,
}

/// CurveMath.calculateTrade: up to 32 fixed-point iterations, then enforceHalts and enforceSwapInvariant.
fn trade(v1: bool, c: &Curve, og: i128, mut ng: i128, ob: [i128; 2], mut nb: [i128; 2], inp: i128, o: usize) -> Option<Tr> {
    let mut out = inp.checked_neg()?;
    let omega = fee(v1, og, &ob, c)?;
    for _ in 0..32 {
        let psi = fee(v1, ng, &nb, c)?;
        let prev = out;
        out = if omega < psi {
            inp.checked_add(omega)?.checked_sub(psi)?.checked_neg()?
        } else {
            inp.checked_add(mul(c.lambda, omega.checked_sub(psi)?)?)?.checked_neg()?
        };
        ng = og.checked_add(inp)?.checked_add(out)?;
        nb[o] = ob[o].checked_add(out)?;
        if out / E13 == prev / E13 {
            halts(c, og, ng, &ob, &nb)?;
            let diff = ng.checked_sub(psi)?.checked_sub(og.checked_sub(omega)?)?;
            return (0 < diff || diff >= MAX_DIFF).then_some(Tr { out, ng, nb, omega, psi });
        }
    }
    None
}

// ---- Chainlink and ERC20 reads
/// EACAggregatorProxy.currentPhase (slot 2, aggregator in bits 16..176) -> AccessControlledOCR2Aggregator: latestAggregatorRoundId
/// in s_hotVars (slot 11, bits 48..80); answer = low int192 of s_transmissions[roundId] (mapping at slot 12).
fn proxy_answer(s: &dyn State, proxy: Address) -> Option<U256> {
    let agg = addr_of(s.slot(proxy, k(2)) >> 16usize & m160());
    if agg.is_zero() {
        return None; // no aggregator behind the proxy: latestRoundData reverts
    }
    let rid = s.slot(agg, k(11)) >> 48usize & u(0xffff_ffff);
    let ans = s.slot(agg, map_key(rid.to_be_bytes::<32>(), 12)) & ((U256::from(1u8) << 192usize) - U256::from(1u8));
    (!ans.bit(191)).then_some(ans) // a negative price reverts (V3, U) or overflows the rate multiplication (V1, V2)
}

fn rate(r: &Rate, s: &dyn State) -> Option<U256> {
    match r {
        Rate::Proxy(p) => proxy_answer(s, *p),
        Rate::Call(a) => word(s.call(*a, &sel("getRate()"))?),
    }
}

fn balance(a: &Asm, s: &dyn State, pool: Address) -> Option<U256> {
    match a.bkey {
        Some(key) => Some(s.slot(a.token, key) & m255()),
        None => word(s.call(a.token, &[sel("balanceOf(address)"), pad(pool).to_vec()].concat())?),
    }
}

// ---- assimilator arithmetic (raw token <-> 64.64 numeraire)
fn num(x: U256, rate: U256, a: &Asm) -> Option<i128> {
    divu(x.checked_mul(rate)? / a.od, a.td)
}

/// Raw payout for |n| numeraire (outputNumeraire).
fn raw_out(v: Var, n: i128, rate: U256, a: &Asm) -> Option<U256> {
    if v != Var::V3 {
        return mulu(n, a.td)?.checked_mul(a.od)?.checked_div(rate);
    }
    let x = mulu(n, a.td.checked_mul(a.od)?.checked_mul(u(E18))?)?;
    let r = if x.is_zero() { U256::ZERO } else { (x - U256::from(1u8)).checked_div(rate.checked_mul(u(E18))?)? + U256::from(1u8) };
    (!r.is_zero()).then_some(r) // require(amount_ > 0, "zero amount!")
}

/// Raw protocol fee for |n| numeraire (transferFee).
fn raw_fee(v: Var, n: i128, rate: U256, a: &Asm) -> Option<U256> {
    match v {
        Var::V3 => mulu(n, a.td.checked_mul(a.od)?.checked_mul(u(E18))?)?.checked_div(rate.checked_mul(u(E18))?),
        Var::U => {
            let x = mulu(n, a.td.checked_mul(a.od)?)?;
            let q = x.checked_div(rate)?;
            Some(if x % rate != U256::ZERO { q + U256::from(1u8) } else { q })
        }
        _ => raw_out(v, n, rate, a),
    }
}

struct Core {
    c: Curve,
    tr: Tr,
    ii: usize,
    io: usize,
    ri: U256,
    ro: U256,
    ai: usize,
    ao: usize,
    out: U256,
}

impl Params {
    fn pick(&self, pool: &Pool, i: usize) -> Option<usize> {
        if pool.tokens.len() == 2 { self.tok.iter().position(|t| *t == pool.tokens[i]) } else { (i < 2).then_some(i) }
    }
}

fn core(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Core> {
    let (ai, ao) = (p.pick(pool, i)?, p.pick(pool, j)?);
    if ai == ao {
        return None;
    }
    let (v, a, b, pa) = (p.v, &p.asm[ai], &p.asm[ao], pool.address);
    let fl = s.slot(pa, p.flags).to_be_bytes::<32>();
    // frozen, emergency (the V1 originSwap does not check it), re-entered
    if fl[31] != 0 || (v != Var::V1 && fl[30] != 0) || fl[29] == 0 {
        return None;
    }
    if s.slot(pa, a.key) != a.word || s.slot(pa, b.key) != b.word {
        return None;
    }
    let (mut pct, mut treasury) = (0i128, Address::ZERO);
    if let Some(cfg) = p.cfg {
        let (c2, c3) = (s.slot(cfg, k(2)), s.slot(cfg, k(3)));
        if c3.bit(160) {
            return None; // globalFrozen
        }
        (pct, treasury) = (hi(c2), addr_of(c3));
    }
    let (w0, w1, w2, ww) = (s.slot(pa, k(0)), s.slot(pa, k(1)), s.slot(pa, k(2)), s.slot(pa, p.wkey));
    let c = Curve { alpha: lo(w0), beta: hi(w0), delta: lo(w1), eps: hi(w1), lambda: lo(w2), w: [lo(ww), hi(ww)] };
    let (ri, ro) = (rate(&a.rate, s)?, rate(&b.rate, s)?);
    if v == Var::V3 && x.is_zero() {
        return None;
    }
    let (bi, bo) = (balance(a, s, pa)?, balance(b, s, pa)?);
    // getOriginSwapData: intakeRawAndGetBalance for the input asset (balance after the transfer), viewNumeraireBalance for the other
    let amt = num(x, ri, a)?;
    let bal_in = num(bi.checked_add(x)?, ri, a)?;
    let bal_out = if bo.is_zero() { 0 } else { num(bo, ro, b)? };
    let (ii, io) = (a.ix, b.ix);
    let (mut ob, mut nb) = ([0i128; 2], [0i128; 2]);
    (ob[ii], nb[ii]) = (bal_in.checked_sub(amt)?, bal_in);
    (ob[io], nb[io]) = (bal_out, bal_out);
    let og = ob[0].checked_add(ob[1])?;
    let ng = nb[0].checked_add(nb[1])?.checked_sub(amt)?;
    nb[io] = nb[io].checked_sub(amt)?;
    let tr = trade(v == Var::V1, &c, og, ng, ob, nb, amt, io)?;
    let user = us_mul(tr.out, ONE.checked_sub(c.eps)?);
    let mut fee_raw = U256::ZERO;
    if v != Var::V1 {
        if treasury.is_zero() {
            return None; // the treasury transfer would revert
        }
        fee_raw = raw_fee(v, treasury_amt(user.checked_sub(tr.out)?, pct)?.checked_abs()?, ro, b)?;
    }
    let out = raw_out(v, user.checked_abs()?, ro, b)?;
    // the fee goes to the treasury first, then the payout, both out of the pool's balance
    (out.checked_add(fee_raw)? <= bo).then_some(Core { c, tr, ii, io, ri, ro, ai, ao, out })
}

/// Learned once per pool: storage layout, assimilators (State::call for their immutables), oracle readers, balance slots.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let w = |n: u64| s.slot(a, k(n));
    if w(3) != u(2) {
        return None;
    }
    // storage layout: v1 inserts `cap` before assets (slots: assets, assimilators, flags, numeraires)
    let (v1, sa, sm, sf, sn) = if w(5) == u(2) && w(4) != u(2) {
        (true, 5, 6, 17, 15)
    } else if w(4) == u(2) && w(5).is_zero() {
        (false, 4, 5, 16, 14)
    } else {
        return None;
    };
    let _ = sa;
    let nbase = U256::from_be_bytes(keccak256(k(sn)).0);
    let tok = [0u64, 1].map(|i| addr_of(s.slot(a, B256::from(nbase + u(i)))));
    let (mut asm, mut kinds, mut bal_idx) = (vec![], vec![], [None; 2]);
    for (n, t) in tok.iter().enumerate() {
        let key = map_key(pad(*t), sm);
        let wd = s.slot(a, key);
        let addr = addr_of(wd & m160());
        let ix = (wd >> 160usize).to::<u64>() as usize;
        if addr.is_zero() || ix > 1 {
            return None;
        }
        let g = |sig: &str| s.call(addr, &sel(sig)).and_then(word);
        let ga = |sig: &str| g(sig).map(addr_of);
        let p10 = |e: Option<U256>| e.and_then(|e| u(10).checked_pow(e));
        // assimilator kind -> (kind, oracle, 10^oracleDecimals, 10^tokenDecimals, token)
        let (kind, oracle, od, td, token) = if v1 && g("baseDecimals()").is_some() {
            (1, ga("oracle()"), u(100_000_000), g("baseDecimals()")?, ga("baseToken()")?)
        } else if v1 && g("getRate()").is_some() && g("oracle()").is_none() {
            // v1 USDC assimilator: oracle (USDC/USD), 1e8 and 1e6 are compiled in without getters
            let dec = s.call(*t, &sel("decimals()")).and_then(word);
            (2, None, u(100_000_000), (dec? == u(6)).then(|| u(1_000_000))?, *t)
        } else if !v1 && g("pairToken()").is_some() {
            (3, ga("oracle()"), p10(g("oracleDecimals()"))?, p10(g("tokenDecimals()"))?, ga("token()")?)
        } else if !v1 && g("oracleDecimals()").is_some() {
            (4, ga("oracle()"), p10(g("oracleDecimals()"))?, p10(g("tokenDecimals()"))?, ga("token()")?)
        } else {
            return None;
        };
        if token != *t || od.is_zero() || td.is_zero() {
            return None;
        }
        kinds.push(kind);
        // oracle: read from storage when that reproduces the assimilator's getRate(), else call it
        let cand = oracle.unwrap_or_else(|| USDC_USD.parse().unwrap());
        let rt = if proxy_answer(s, cand) == g("getRate()") { Rate::Proxy(cand) } else { Rate::Call(addr) };
        // balances[pool] slot index in the token: probe mapping slots against balanceOf(pool)
        let mut bkey = None;
        let bal = s.call(*t, &[sel("balanceOf(address)"), pad(a).to_vec()].concat()).and_then(word).filter(|b| !b.is_zero());
        for idx in (0..=12u64).chain([51, 52, 53, 54, 101, 151, 201]) {
            let kk = map_key(pad(a), idx);
            if bal.is_some_and(|b| s.slot(*t, kk) & m255() == b) {
                (bkey, bal_idx[n]) = (Some(kk), Some(idx));
                break;
            }
        }
        asm.push(Asm { addr, ix, word: wd, key, rate: rt, token: *t, bkey, od, td });
    }
    if asm[0].ix == asm[1].ix || kinds[0] != kinds[1] && !(v1 && kinds.iter().sum::<i32>() == 3) {
        return None;
    }
    let (mut var, mut cfg) = (Var::V1, None);
    if !v1 {
        // V2 pools keep the factory (slot 16, bytes 3..) whose Config is its slot 1; V3/U keep the Config in slot 17
        var = if kinds[0] == 4 { Var::V2 } else { Var::V3 };
        let c = addr_of(if var == Var::V2 { s.slot(addr_of(w(sf) >> 24usize & m160()), k(1)) } else { w(17) });
        if c.is_zero() {
            return None;
        }
        // Config with pool caps (getPoolCap) belongs to the U generation, without to V3
        if var == Var::V3 && s.call(c, &[sel("getPoolCap(address)"), vec![0u8; 32]].concat()).is_some() {
            var = Var::U;
        }
        cfg = Some(c);
    }
    let [a0, a1] = <[Asm; 2]>::try_from(asm).ok()?;
    Some(Params { v: var, tok, bal_idx, asm: [a0, a1], flags: k(sf), wkey: keccak256(k(3)), cfg })
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the real originSwap would revert.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    core(p, s, pool, i, j, x).map(|c| c.out)
}

/// Marginal rate d(out)/d(in) just after swapping x, in raw token units. The real-valued swap solves
/// z + h(Psi(B_in + a, B_out - z) - omega) = a (z numeraire out for a numeraire in, h(t) = t for t > 0 else lambda t), so
/// dz/da = (1 - h Psi_in) / (1 - h Psi_out): concave while the fee is convex, i.e. below the fee cap; once a token pays the capped
/// fee (only reachable beyond the halts) the slope returned is the maximum over the rates at the cap boundaries ahead.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let c = core(p, s, pool, i, j, x)?;
    let f = |v: i128| v as f64 / 18446744073709551616.0;
    let (cv, tr) = (&c.c, &c.tr);
    let (beta, delta, maxf) = (f(cv.beta), f(cv.delta), f(MAXF));
    // micro fee partials in (balance, total liquidity), and whether the cap applies
    let md = |b: f64, g: f64, w: f64| -> (f64, f64, bool) {
        let (ideal, sg) = (w * g, if b < w * g { -1.0 } else { 1.0 });
        let m = sg * b - (sg + beta) * ideal;
        if m <= 0.0 {
            return (0.0, 0.0, false);
        }
        let r = m * delta / ideal;
        let (db, di) = if r >= maxf { (maxf * sg, -maxf * (sg + beta)) } else { (2.0 * r * sg, -2.0 * r * (sg + beta) - r * m / ideal) };
        (db, w * di, r >= maxf)
    };
    let g = f(tr.ng);
    let (mi, mo) = (md(f(tr.nb[c.ii]), g, f(cv.w[c.ii])), md(f(tr.nb[c.io]), g, f(cv.w[c.io])));
    let (pin, pout) = (mi.0 + mi.1 + mo.1, mo.0 + mi.1 + mo.1);
    let h = if tr.omega < tr.psi { 1.0 } else { f(cv.lambda) };
    let mut dz = (1.0 - h * pin) / (1.0 - h * pout);
    if mi.2 || mo.2 {
        let rho = 0.999_999_999 * maxf / delta;
        for kk in 0..2usize {
            for sg in [-1.0f64, 1.0] {
                let (wk, wm) = (f(cv.w[kk]), f(cv.w[1 - kk]));
                let bk = wk * (1.0 + sg * (beta + rho));
                if !(0.0 < bk && bk < 1.0) {
                    continue;
                }
                let (dk, dm) = (md(bk, 1.0, wk), md(1.0 - bk, 1.0, wm));
                let dg = dk.1 + dm.1;
                let (pi, po) = if kk == c.ii { (dk.0 + dg, dm.0 + dg) } else { (dm.0 + dg, dk.0 + dg) };
                for hh in [1.0, f(cv.lambda)] {
                    let den = 1.0 - hh * po;
                    dz = dz.max(if den > 1e-12 { (1.0 - hh * pi) / den } else { f64::INFINITY });
                }
            }
        }
    }
    let fl = |v: U256| v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64);
    let (a, b) = (&p.asm[c.ai], &p.asm[c.ao]);
    let _ = x;
    Some(dz * f(ONE.checked_sub(cv.eps)?) * fl(c.ri) / (fl(a.od) * fl(a.td)) * fl(b.td) * fl(b.od) / fl(c.ro))
}
