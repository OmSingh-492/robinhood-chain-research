use alloy_primitives::{Address, B256, U256, b256, keccak256};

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

/// Quote token, its 10^decimals, and 10^decimals of every token in `Pool::tokens` (same order).
pub struct Params { quote: Address, qpow: U256, pow: Vec<U256> }

const WAD: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const PD: U256 = U256::from_limbs([100_000_000, 0, 0, 0]); // oracle price decimals (WooracleV2_2.decimals() == 8)
const FEE: U256 = U256::from_limbs([100_000, 0, 0, 0]);

#[derive(Clone, Copy)]
struct St { price: U256, spread: U256, coeff: U256, ok: bool }

struct Ctx<'a> { s: &'a dyn State, pool: Address, wo: Address, oq: Address, now: U256, quote: Address, qpow: U256 }

fn fixed(n: u64) -> B256 { B256::from(U256::from(n)) }
fn key(a: Address, n: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[56..].copy_from_slice(&n.to_be_bytes());
    keccak256(b)
}
fn next(k: B256) -> B256 { B256::from(U256::from_be_bytes(k.0) + U256::from(1u8)) }
fn bits(v: U256, lo: usize, n: usize) -> U256 { (v >> lo) & ((U256::from(1u8) << n) - U256::from(1u8)) }
fn addr(v: U256) -> Address { Address::from_word(B256::from(v)) }
fn pause_key() -> B256 { b256!("cd5ed15c6e187e77e9aee88184c21f4f2182ab5827cb3b7e07fbedcd63f03300") }

/// Chainlink answer (int256 as two's complement) as the oracle reads it: the feed's latestRoundData() (any aggregator
/// behind the proxy: OCR2's AccessControlledOCR2Aggregator on Arbitrum, DualAggregator on Robinhood, whose storage
/// differs).
fn feed(s: &dyn State, f: Address) -> Option<U256> {
    Some(U256::from_be_slice(s.call(f, &[0xfe, 0xaf, 0x96, 0x8c])?.get(32..64)?))
}

/// WooracleV2_2._cloPriceInQuote(base, quote) as used by `price`, plus clOracles[base].cloPreferred.
fn cl(s: &dyn State, wo: Address, base: Address, oq: Address) -> Option<(U256, bool)> {
    let b = s.slot(wo, key(base, 2));
    let bo = addr(b);
    if bo.is_zero() { return None; }
    let q = s.slot(wo, key(oq, 2));
    let br = feed(s, bo)?;
    let qr = feed(s, addr(q))?;
    let r = br.checked_mul(U256::from(10u8).pow(bits(q, 160, 8)))?.checked_div(qr)?;
    Some((r, !bits(b, 168, 8).is_zero()))
}

/// WooracleV2_2.state(base): price (with the CL bound and fallback), spread, coeff, woFeasible.
fn st(s: &dyn State, wo: Address, base: Address, oq: Address, now: U256) -> Option<St> {
    let info = s.slot(wo, key(base, 1));
    let wp = bits(info, 0, 128);
    let (clo, pref) = cl(s, wo, base, oq)?;
    let fresh = !wp.is_zero() && now <= s.slot(wo, fixed(5)) + s.slot(wo, fixed(6));
    let inb = if clo.is_zero() { false } else {
        let lo = clo.checked_mul(WAD.checked_sub(bits(s.slot(wo, fixed(7)), 0, 64))?)? / WAD;
        let hi = clo.checked_mul(WAD.checked_add(bits(s.slot(wo, fixed(7)), 0, 64))?)? / WAD;
        lo <= wp && wp <= hi
    };
    let (out, ok) = if fresh { (wp, inb) } else { let o = if pref { clo } else { U256::ZERO }; (o, !o.is_zero()) };
    if ok {
        let r = s.slot(wo, key(base, 3));
        if !(out > bits(r, 0, 128) && out < bits(r, 128, 128)) { return None; }
    }
    Some(St { price: out, spread: bits(info, 192, 64), coeff: bits(info, 128, 64), ok })
}

/// (reserve, feeRate, maxGamma, maxNotionalSwap) of WooPPV2 tokenInfos[t].
fn ti(c: &Ctx, t: Address) -> (U256, U256, U256, U256) {
    let k = key(t, 3);
    let a = c.s.slot(c.pool, k);
    let b = c.s.slot(c.pool, next(k));
    (bits(a, 0, 192), bits(a, 192, 16), bits(b, 0, 128), bits(b, 128, 128))
}

/// The pool takes in no more of a token than its balance cap allows: reserve + x <= tokenInfos[t].capBal (a newer
/// WooPP's third word, CapExceeded beyond; 0 where the version has none).
fn capped(c: &Ctx, t: Address, x: U256) -> bool {
    let cap = bits(c.s.slot(c.pool, next(next(key(t, 3)))), 0, 192);
    !cap.is_zero() && ti(c, t).0.saturating_add(x) > cap
}

/// _calcQuoteAmountSellBase (pre-fee) with the given spread.
fn qsb(c: &Ctx, b: Address, bpow: U256, s: St, x: U256, sp: U256) -> Option<U256> {
    if !s.ok || s.price.is_zero() { return None; }
    let (_, _, maxg, maxn) = ti(c, b);
    let p = s.price;
    if x.checked_mul(p)?.checked_mul(c.qpow)? / bpow / PD > maxn { return None; }
    let gamma = x.checked_mul(p)?.checked_mul(s.coeff)? / PD / bpow;
    if gamma > maxg { return None; }
    let f = WAD.checked_sub(gamma)?.checked_sub(sp)?;
    let t = x.checked_mul(p)?.checked_mul(c.qpow)? / PD;
    Some(t.checked_mul(f)? / WAD / bpow)
}

/// _calcBaseAmountSellQuote with the given spread (input is post-fee quote).
fn bsq(c: &Ctx, b: Address, bpow: U256, s: St, q: U256, sp: U256) -> Option<U256> {
    if !s.ok || s.price.is_zero() { return None; }
    let (_, _, maxg, maxn) = ti(c, b);
    if q > maxn { return None; }
    let gamma = q.checked_mul(s.coeff)? / c.qpow;
    if gamma > maxg { return None; }
    let g1 = WAD.checked_sub(gamma)?;
    let f = g1.checked_sub(sp)?;
    if g1.is_zero() { return None; }
    let t = q.checked_mul(bpow)?.checked_mul(PD)? / s.price;
    Some(t.checked_mul(f)? / WAD / c.qpow)
}

fn sell_base(c: &Ctx, b: Address, bpow: U256, x: U256) -> Option<U256> {
    if capped(c, b, x) { return None; }
    let s = st(c.s, c.wo, b, c.oq, c.now)?;
    let pre = qsb(c, b, bpow, s, x, s.spread)?;
    let fee = pre.checked_mul(ti(c, b).1)? / FEE;
    if pre > ti(c, c.quote).0 { return None; } // swap: reserve[quote] - (out + fee) must not underflow
    pre.checked_sub(fee)
}

fn sell_quote(c: &Ctx, b: Address, bpow: U256, x: U256) -> Option<U256> {
    if capped(c, c.quote, x) { return None; }
    let (rb, fr, _, _) = ti(c, b);
    let q = x.checked_sub(x.checked_mul(fr)? / FEE)?;
    let s = st(c.s, c.wo, b, c.oq, c.now)?;
    let out = bsq(c, b, bpow, s, q, s.spread)?;
    (out <= rb).then_some(out)
}

fn base_to_base(c: &Ctx, a: Address, ap: U256, b: Address, bp: U256, x: U256) -> Option<U256> {
    if capped(c, a, x) { return None; }
    let s1 = st(c.s, c.wo, a, c.oq, c.now)?;
    let s2 = st(c.s, c.wo, b, c.oq, c.now)?;
    let sp = s1.spread.max(s2.spread) / U256::from(2u8);
    let fr = ti(c, a).1.max(ti(c, b).1);
    let pre = qsb(c, a, ap, s1, x, sp)?;
    let fee = pre.checked_mul(fr)? / FEE;
    if fee > ti(c, c.quote).0 { return None; }
    let out = bsq(c, b, bp, s2, pre.checked_sub(fee)?, sp)?;
    (out <= ti(c, b).0).then_some(out)
}

fn ctx<'a>(p: &Params, s: &'a dyn State, pool: &Pool) -> Ctx<'a> {
    let wo = addr(s.slot(pool.address, fixed(5)));
    Ctx { s, pool: pool.address, wo, oq: addr(s.slot(wo, fixed(4))), now: U256::from(s.timestamp()), quote: p.quote, qpow: p.qpow }
}

/// Learned once per pool: the quote token (WooPPV2 storage slot 4) and 10^decimals of each token.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let quote = addr(s.slot(p.address, fixed(4)));
    let pow = p.tokens.iter().map(|t| {
        let r = s.call(*t, &[0x31, 0x3c, 0xe5, 0x67])?; // decimals()
        Some(U256::from(10u8).pow(U256::from_be_slice(r.get(..32)?)))
    }).collect::<Option<Vec<_>>>()?;
    let qi = p.tokens.iter().position(|t| *t == quote)?;
    Some(Params { quote, qpow: pow[qi], pow })
}

/// WooPPV2.query(tokens[i], tokens[j], x) at the state `s`; None where the swap would revert.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if i == j { return None; }
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if !bits(s.slot(pool.address, pause_key()), 0, 8).is_zero() { return None; }
    let c = ctx(p, s, pool);
    if a == p.quote { sell_quote(&c, b, p.pow[j], x) }
    else if b == p.quote { sell_base(&c, a, p.pow[i], x) }
    else { base_to_base(&c, a, p.pow[i], b, p.pow[j], x) }
}

fn up(x: f64) -> f64 {
    x.next_up()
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

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// (R up, R down, b down) of the branch bound H(R, b; x) = R x / (1 + b x), R = alpha A, b = t / A, with A W = aw > 0:
/// qsb R = p Q aw / (P B W), b = p k / (P B aw); bsq R = B P aw / (p Q W), b = k / (Q aw).
fn hb(s: St, aw: U256, bpow: U256, qpow: U256, qsb: bool) -> Option<(f64, f64, f64)> {
    let (p, k) = (s.price, s.coeff);
    let (rn, rd, bn, bd) = if qsb {
        (p.checked_mul(qpow)?.checked_mul(aw)?, PD.checked_mul(bpow)?.checked_mul(WAD)?, p.checked_mul(k)?, PD.checked_mul(bpow)?.checked_mul(aw)?)
    } else {
        (bpow.checked_mul(PD)?.checked_mul(aw)?, p.checked_mul(qpow)?.checked_mul(WAD)?, k, qpow.checked_mul(aw)?)
    };
    if rn.is_zero() || rd.is_zero() || bd.is_zero() { return None; }
    Some((up(fup(rn) / fdn(rd)), dn(fdn(rn) / fup(rd)), dn(fdn(bn) / fup(bd))))
}

/// Fee T(y) <= gamma y + rho, gamma = 1 - n/1e5, rho = 1 - gcd(n, 1e5)/1e5: (rho up, rho down, gamma up, gamma down).
fn fee_pair(n: u64) -> (f64, f64, f64, f64) {
    let d = FEE.to::<u64>();
    let r = (d - gcd(n, d)) as f64 / 1e5;
    let g = (d - n) as f64 / 1e5;
    (if r == 0.0 { 0.0 } else { up(r) }, dn(r), up(g), dn(g))
}

/// Shifted Moebius: H(R, b; rho + gamma x) = c + H(R', b'; x) with c = R rho / (1 + b rho), R' = gamma R / (1 + b rho)^2,
/// b' = gamma b / (1 + b rho). Returns (c up, R' up, b' down).
fn shift(r_up: f64, b_dn: f64, n: u64) -> (f64, f64, f64) {
    let (rho_u, rho_d, gm_u, gm_d) = fee_pair(n);
    let den_d = dn(1.0 + dn(b_dn * rho_d));
    let den_u = up(1.0 + up(b_dn * rho_u));
    (up(up(r_up * rho_u) / den_d), up(up(up(gm_u * r_up) / den_d) / den_d), dn(dn(gm_d * b_dn) / den_u))
}

/// Proven output bound out(x) <= min(c + r x / (1 + b x), k) for every input that executes now (r13/families/woofi.md):
/// each branch is H(alpha A, t / A; x) with A = 1 - s/W + [coeff > 0]/W; the output fee n/1e5 is T(y) <= gamma y + rho,
/// rho = 1 - gcd(n, 1e5)/1e5 (shifted-Moebius identity); sell_quote caps at the base reserve, sell_base at ceil(gamma * quote
/// reserve), base_to_base at the output base reserve with half the larger spread in both branches and the larger fee once.
/// Rounding is outward. None when the oracle is unusable, a spread exceeds W, the pool is paused or a product overflows.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    if i == j { return None; }
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if !bits(s.slot(pool.address, pause_key()), 0, 8).is_zero() { return None; }
    let c = ctx(p, s, pool);
    if c.wo.is_zero() || p.qpow.is_zero() || p.pow.get(i)?.is_zero() || p.pow.get(j)?.is_zero() { return None; }
    let zero = Some((0.0, 0.0, 0.0, 0.0));
    let aw = |t: &St, sp: U256| -> Option<U256> { (sp <= WAD).then(|| WAD - sp + U256::from(!t.coeff.is_zero() as u8)) };
    let usable = |t: St| (t.ok && !t.price.is_zero()).then_some(t);
    let fee = |t: Address| ti(&c, t).1.to::<u64>();
    if a == p.quote {
        let t = usable(st(s, c.wo, b, c.oq, c.now)?)?;
        let w = aw(&t, t.spread)?;
        if w.is_zero() { return zero; }
        let (r, _, bb) = hb(t, w, p.pow[j], p.qpow, false)?;
        let (c0, r1, b1) = shift(r, bb, fee(b));
        Some((c0, r1, b1, fup(ti(&c, b).0)))
    } else if b == p.quote {
        let t = usable(st(s, c.wo, a, c.oq, c.now)?)?;
        let w = aw(&t, t.spread)?;
        if w.is_zero() { return zero; }
        let (r, _, bb) = hb(t, w, p.pow[i], p.qpow, true)?;
        let n = fee(a);
        let (rho, _, gm, _) = fee_pair(n);
        let res = ti(&c, c.quote).0;
        Some((rho, up(gm * r), bb, fup(res - res * U256::from(n) / FEE)))
    } else {
        let (t1, t2) = (usable(st(s, c.wo, a, c.oq, c.now)?)?, usable(st(s, c.wo, b, c.oq, c.now)?)?);
        let sp = t1.spread.max(t2.spread) / U256::from(2u8);
        let (w1, w2) = (aw(&t1, sp)?, aw(&t2, sp)?);
        if w1.is_zero() || w2.is_zero() { return zero; }
        let (r1u, r1d, b1) = hb(t1, w1, p.pow[i], p.qpow, true)?;
        let (r2, _, b2) = hb(t2, w2, p.pow[j], p.qpow, false)?;
        let (c0, rp, bp) = shift(r2, b2, fee(a).max(fee(b)));
        Some((c0, up(rp * r1u), dn(b1 + dn(bp * r1d)), fup(ti(&c, b).0)))
    }
}

fn sb(s: St, bpow: f64, qpow: f64, x: f64, sp: f64) -> (f64, f64) {
    let (p, k, sr) = (s.price.to::<u128>() as f64, s.coeff.to::<u128>() as f64 / 1e18, sp / 1e18);
    let a = p * qpow / (1e8 * bpow);
    let b = p * k / (1e8 * bpow);
    (a * x * (1.0 - sr - b * x), a * (1.0 - sr - 2.0 * b * x))
}

fn sq(s: St, bpow: f64, qpow: f64, q: f64, sp: f64) -> (f64, f64) {
    let (p, k, sr) = (s.price.to::<u128>() as f64, s.coeff.to::<u128>() as f64 / 1e18, sp / 1e18);
    let c = bpow * 1e8 / (p * qpow);
    let d = k / qpow;
    (c * q * (1.0 - sr - d * q), c * (1.0 - sr - 2.0 * d * q))
}

/// d(out)/d(in) in raw units at input x, from the closed form of the integer model (exact up to f64 rounding); at x = 0
/// the spot rate, the largest marginal of the concave curve.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    if !x.is_zero() {
        quote(p, s, pool, i, j, x)?;
    }
    let c = ctx(p, s, pool);
    let (a, b) = (pool.tokens[i], pool.tokens[j]);
    let (pa, pb, qp) = (p.pow[i].to::<u128>() as f64, p.pow[j].to::<u128>() as f64, p.qpow.to::<u128>() as f64);
    let xf = x.to::<u128>() as f64;
    let fr = |t: Address| ti(&c, t).1.to::<u128>() as f64 / 1e5;
    if a == p.quote {
        let s = st(s, c.wo, b, c.oq, c.now)?;
        let f = fr(b);
        Some((1.0 - f) * sq(s, pb, qp, xf * (1.0 - f), s.spread.to::<u128>() as f64).1)
    } else if b == p.quote {
        let s = st(s, c.wo, a, c.oq, c.now)?;
        Some(sb(s, pa, qp, xf, s.spread.to::<u128>() as f64).1 * (1.0 - fr(a)))
    } else {
        let s1 = st(s, c.wo, a, c.oq, c.now)?;
        let s2 = st(s, c.wo, b, c.oq, c.now)?;
        let sp = s1.spread.max(s2.spread) / U256::from(2u8);
        let spf = sp.to::<u128>() as f64;
        let f = fr(a).max(fr(b));
        let (q1, d1) = sb(s1, pa, qp, xf, spf);
        Some(d1 * (1.0 - f) * sq(s2, pb, qp, q1 * (1.0 - f), spf).1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use std::collections::HashMap;

    struct M(HashMap<(Address, B256), U256>, u64);
    impl State for M {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        // a feed's latestRoundData(): the answer the fixture put at the selector's slot
        fn call(&self, a: Address, d: &[u8]) -> Option<Vec<u8>> {
            (d == [0xfe, 0xaf, 0x96, 0x8c]).then(|| [[0u8; 32], self.slot(a, fixed(0xfeaf968c)).to_be_bytes::<32>(), [0u8; 32], [0u8; 32], [0u8; 32]].concat())
        }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { self.1 }
    }

    const POOL: Address = address!("0000000000000000000000000000000000000100");
    const WO: Address = address!("0000000000000000000000000000000000000200");
    const QT: Address = address!("0000000000000000000000000000000000000301");
    const TA: Address = address!("0000000000000000000000000000000000000302");
    const TB: Address = address!("0000000000000000000000000000000000000303");

    fn w(a: Address) -> U256 { U256::from_be_slice(a.as_slice()) }

    /// Per base token: price, coeff, spread, fee, 10^decimals, reserve; plus quote 10^decimals and reserve, maxGamma, maxNotional.
    #[derive(Clone)]
    struct Cfg { price: [u128; 2], coeff: [u64; 2], spread: [u64; 2], fee: [u64; 2], bp: [U256; 2], rb: [U256; 2], qp: U256, rq: U256, maxg: u128, maxn: u128 }

    fn build(c: &Cfg) -> (M, Params, Pool) {
        let mut m = HashMap::new();
        let mut put = |a: Address, k: B256, v: U256| { m.insert((a, k), v); };
        put(POOL, fixed(4), w(QT));
        put(POOL, fixed(5), w(WO));
        put(WO, fixed(4), w(QT));
        put(WO, fixed(5), U256::from(1000u32));
        put(WO, fixed(6), U256::from(1_000_000u32));
        let feed = |put: &mut dyn FnMut(Address, B256, U256), f: Address, ans: u128| put(f, fixed(0xfeaf968c), U256::from(ans));
        let fq = address!("0000000000000000000000000000000000000400");
        feed(&mut put, fq, 1);
        put(WO, key(QT, 2), w(fq));
        let q = |put: &mut dyn FnMut(Address, B256, U256), t: Address, i: usize| {
            let f = Address::from_word(B256::from(U256::from(0x500 + i)));
            feed(put, f, c.price[i]);
            put(WO, key(t, 2), w(f));
            put(WO, key(t, 1), U256::from(c.price[i]) | U256::from(c.coeff[i]) << 128usize | U256::from(c.spread[i]) << 192usize);
            put(WO, key(t, 3), U256::from(u128::MAX) << 128usize);
            let k = key(t, 3);
            put(POOL, k, c.rb[i] | U256::from(c.fee[i]) << 192usize);
            put(POOL, next(k), U256::from(c.maxg) | U256::from(c.maxn) << 128usize);
        };
        q(&mut put, TA, 0);
        q(&mut put, TB, 1);
        let k = key(QT, 3);
        put(POOL, k, c.rq);
        put(POOL, next(k), U256::from(c.maxg) | U256::from(c.maxn) << 128usize);
        let p = Params { quote: QT, qpow: c.qp, pow: vec![c.qp, c.bp[0], c.bp[1]] };
        (M(m, 1000), p, Pool { address: POOL, hub: Address::ZERO, id: B256::ZERO, tokens: vec![QT, TA, TB] })
    }

    fn to_f64(x: U256) -> f64 { x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64) }

    fn eval((c, r, b, k): (f64, f64, f64, f64), x: U256) -> f64 {
        up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k)
    }

    fn pow10(n: u32) -> U256 { U256::from(10u8).pow(U256::from(n)) }

    /// Reference kernel vectors (successful qsb/bsq outputs with their rational uppers), mapped onto a fee-free fixture:
    /// the exact swap must reproduce her output and the curve must dominate it.
    #[test]
    #[ignore = "requires reference quote vectors"]
    fn r13_vectors() {
        let (mut n, mut same, mut worst) = (0u32, 0u32, 0.0f64);
        let path = std::env::var("WOOFI_VECTOR_FILE").expect("Set WOOFI_VECTOR_FILE to the reference JSONL");
        let vectors = std::fs::read_to_string(path).expect("read reference quote vectors");
        for l in vectors.lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let g = |k: &str| U256::from_str_radix(v[k].as_str().unwrap(), 10).unwrap();
            let (side, x, out) = (v["side"].as_u64().unwrap(), g("x"), g("out"));
            let c = Cfg { price: [g("price").to::<u128>(); 2], coeff: [g("coeff").to::<u64>(); 2], spread: [g("spread").to::<u64>(); 2], fee: [0; 2], bp: [g("bp"); 2], rb: [U256::from(1u8) << 191usize; 2], qp: g("qp"), rq: U256::from(1u8) << 191usize, maxg: u128::MAX, maxn: u128::MAX };
            let (m, p, pool) = build(&c);
            let (i, j) = if side == 0 { (1, 0) } else { (0, 1) };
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

    /// Both branches and base-to-base against the exact swap: oracle prices 1..1e20, decimals 1..1e18, coefficients 0..1e18,
    /// spreads 0..W, fees 0..65535, reserves and gamma/notional limits from tiny to 2^192, inputs from 1 to beyond every cap.
    #[test]
    fn curve_bounds_every_output() {
        let mut seed = 987654321u64;
        let mut rnd = move |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (seed >> 33) as usize % n };
        let prices = [1u128, 7, 100_000_000, 300_000_000_000, 2_500_000_000_000, 1u128 << 70, 100_000_000_000_000_000_000];
        let coeffs = [0u64, 0, 1, 1_000_000, 10_000_000_000, 1_000_000_000_000_000, 1_000_000_000_000_000_000];
        let spreads = [0u64, 0, 1, 1_000_000_000_000, 500_000_000_000_000_000, 999_999_999_999_999_999, 1_000_000_000_000_000_000];
        let fees = [0u64, 1, 25, 3, 50_000, 65_535, 99_999 % 65_536];
        let decs = [0u32, 1, 6, 8, 18];
        let rsv = [U256::from(1_000u32), pow10(9), pow10(15), pow10(22), pow10(30), (U256::from(1u8) << 192usize) - U256::from(1u8)];
        let lim = [u128::MAX, 1u128 << 100, 1_000_000_000_000_000_000, 100_000_000_000_000_000, 1_000_000_000_000];
        let (mut n, mut worst, mut nones, mut cfgs, mut worst_case) = (0u64, 0.0f64, 0u32, 0u32, String::new());
        for _ in 0..400 {
            let c = Cfg {
                price: [prices[rnd(7)], prices[rnd(7)]], coeff: [coeffs[rnd(7)], coeffs[rnd(7)]], spread: [spreads[rnd(7)], spreads[rnd(7)]], fee: [fees[rnd(7)], fees[rnd(7)]],
                bp: [pow10(decs[rnd(5)]), pow10(decs[rnd(5)])], rb: [rsv[rnd(6)], rsv[rnd(6)]], qp: pow10(decs[rnd(5)]), rq: rsv[rnd(6)],
                maxg: lim[rnd(5)], maxn: [u128::MAX, 1u128 << 100, 10u128.pow(24), 10u128.pow(15)][rnd(4)],
            };
            let (m, p, pool) = build(&c);
            cfgs += 1;
            for i in 0..3 {
                for j in 0..3 {
                    if i == j { continue; }
                    let cv = curve(&p, &m, &pool, i, j);
                    let mut xs: Vec<U256> = (0..).map(|t| 1.1f64.powi(t)).take_while(|&x| x < 3.5e38).map(|x| U256::from(x as u128)).collect();
                    xs.extend([U256::from(u128::MAX), U256::from(1u8) << 128usize, U256::from(1u8) << 255usize, U256::MAX]);
                    xs.dedup();
                    let ys: Vec<Option<U256>> = xs.iter().map(|&x| quote(&p, &m, &pool, i, j, x)).collect();
                    // neighbours of every success -> failure edge
                    for t in 1..xs.len() {
                        if ys[t - 1].is_some() && ys[t].is_none() {
                            let (mut lo, mut hi) = (xs[t - 1], xs[t]);
                            while hi - lo > U256::from(1u8) {
                                let mid = (lo + hi) / U256::from(2u8);
                                if quote(&p, &m, &pool, i, j, mid).is_some() { lo = mid } else { hi = mid }
                            }
                            xs.push(lo);
                            xs.push(lo - U256::from(1u8));
                        }
                    }
                    let Some(cv) = cv else { nones += 1; continue };
                    for x in xs {
                        let Some(y) = quote(&p, &m, &pool, i, j, x) else { continue };
                        let h = eval(cv, x);
                        assert!(fup(y) <= h, "pair {i}->{j} x {x}: out {y} above {h} {cv:?}");
                        if !y.is_zero() && to_f64(y) / h > worst { worst = to_f64(y) / h; worst_case = format!("{i}->{j} x {x}"); }
                        n += 1;
                    }
                }
            }
        }
        println!("{n} outputs under the bound over {cfgs} states ({nones} pair-states with curve None), closest ratio out/bound {worst} at {worst_case}");
        assert!(n > 20_000);
    }

    /// Preconditions: paused pool, unusable oracle, spread above W, same token, unknown token.
    #[test]
    fn curve_none_cases() {
        let base = Cfg { price: [1_000_000_000; 2], coeff: [0; 2], spread: [0; 2], fee: [30; 2], bp: [pow10(18); 2], rb: [pow10(30); 2], qp: pow10(6), rq: pow10(30), maxg: u128::MAX, maxn: u128::MAX };
        let (m, p, pool) = build(&base);
        assert!(curve(&p, &m, &pool, 1, 0).is_some() && curve(&p, &m, &pool, 0, 1).is_some() && curve(&p, &m, &pool, 1, 2).is_some());
        assert!(curve(&p, &m, &pool, 1, 1).is_none() && curve(&p, &m, &pool, 1, 3).is_none());
        let (mut m2, p2, pool2) = build(&base);
        m2.0.insert((POOL, pause_key()), U256::from(1u8));
        assert!(curve(&p2, &m2, &pool2, 1, 0).is_none());
        let (mut m3, p3, pool3) = build(&base);
        m3.1 = 10_000_000; // stale oracle, no preferred Chainlink fallback
        assert!(curve(&p3, &m3, &pool3, 1, 0).is_none());
        let sp = Cfg { spread: [1_000_000_000_000_000_001, 0], ..base.clone() };
        let (m4, p4, pool4) = build(&sp);
        assert!(curve(&p4, &m4, &pool4, 1, 0).is_none() && quote(&p4, &m4, &pool4, 1, 0, U256::from(10u8).pow(U256::from(18u8))).is_none());
        let full = Cfg { spread: [1_000_000_000_000_000_000, 0], ..base.clone() };
        let (m5, p5, pool5) = build(&full);
        assert_eq!(curve(&p5, &m5, &pool5, 1, 0), Some((0.0, 0.0, 0.0, 0.0)));
        assert_eq!(quote(&p5, &m5, &pool5, 1, 0, pow10(18)), Some(U256::ZERO));
    }
}
