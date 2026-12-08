//! Native `getQuote()` of the Metric pools' bespoke price providers: contracts without published source, read from their deployed code and held
//! equal to it on revm (tests/twap.rs: real answers, then differential fuzz over every word a call reads and over the clock). `learn`
//! recognises a provider by its code (keccak of the code or, where the deployments differ only in immediates, of the code with those zeroed)
//! and its own storage, never by address, and checks the native answer against the State's call of it; the quote then reads storage only.
//! Whatever a model does not hold (another mode, changed code behind a proxy, an unmodelled branch) answers None, the provider's own revert.
use super::*;
use alloy_primitives::b256;

/// block.chainid: the providers key their config words by it (the engine's `graph::CHAIN`); a wrong one fails the auth word at `learn`.
const CHAIN: u64 = 4663;
const M: U256 = uint!(0x1000000000000000000000000000000000000000000000000000000000000013_U256);
const MINV: U256 = uint!(0x1f286bca1af286bca1af286bca1af286bca1af286bca1af286bca1af286bca1b_U256);

// The clones keep their config as keyed words: `enc(k, x)` of a value x under the key k = keccak(salt, provider, chain id, index) (a multiply by
// 2^252 + 19, two rotations, an xor-shift); `dec` is its inverse, which names the V3 pool, the PoolManager and the implementation.
fn unxor(w: U256) -> U256 {
    w ^ (w >> 89usize) ^ (w >> 178usize)
}

/// (the clone's auth word is `enc(k, pool)`: only its pool gets the spot quote)
fn enc(k: U256, x: U256) -> U256 {
    let r = (k ^ x).wrapping_mul(M).wrapping_add(k.rotate_left(31)).rotate_left(117);
    r ^ (r >> 89usize)
}

fn dec(w: U256, k: U256) -> U256 {
    unxor(w).rotate_right(117).wrapping_sub(k.rotate_left(31)).wrapping_mul(MINV) ^ k
}

/// keccak256(abi.encode(salt, address(this), block.chainid, i)): the key of config word `i`.
fn keyed(salt: U256, this: Address, i: u64) -> U256 {
    let mut b = [0u8; 128];
    b[..32].copy_from_slice(&salt.to_be_bytes::<32>());
    b[44..64].copy_from_slice(this.as_slice());
    b[88..96].copy_from_slice(&CHAIN.to_be_bytes());
    b[120..128].copy_from_slice(&i.to_be_bytes());
    U256::from_be_bytes(keccak256(b).0)
}

/// The implementation codes whose `getQuote` is modelled here (keccak of the deployed code), by family.
const SPOT: [B256; 2] = [
    b256!("f249c4fe4132485682e035bb72d9d1a9b6db36462f0a04ef97fb312ff5243603"),
    b256!("6fe9db70934aeeaa8a11e7f0d6ba716171dfaa60ea15948264f77f54d72f3c1e"),
];

#[derive(Clone, Debug)]
pub enum Twap {
    /// V3 spot price (slot0 of a pool) held to a V4 pool's within a deviation: the V3-TWAP clones.
    Spot(Spot),
    /// A compressed oracle's price skewed by the pool's inventory, held to a V3 pool's spot and observation age.
    Skew(Skew),
    /// A price a keeper pushed into the provider's storage, held to a V4 pool's spot and depth.
    Pushed(Pushed),
    /// A price read off one V4 pool, held to the ratio of another V4 pool's and a V3 pool's.
    Cross(Cross),
    /// A price read off one V4 pool, its id looked up once from a registry the provider's code names.
    Direct(Direct),
    /// A stock token's oracle price times the token's multiplier, widened in the exchange's open and close windows: a source of an anchored provider.
    Stock(Stock),
    /// A compressed oracle's price with a spread, a pool the provider names.
    Pooled(Pooled),
}

impl Twap {
    /// The provider contract this reads.
    pub fn provider(&self) -> Address {
        match self {
            Twap::Spot(t) => t.provider,
            Twap::Skew(t) => t.provider,
            Twap::Pushed(t) => t.provider,
            Twap::Cross(t) => t.provider,
            Twap::Direct(t) => t.provider,
            Twap::Stock(t) => t.provider,
            Twap::Pooled(t) => t.provider,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Spot {
    provider: Address,
    /// the clone's config namespace (word 0 the salt, 1 the implementation, 4 / 0xd the V3 / V4 pool, 7 the pool's auth, 8 / 9 the price
    /// scale, 0xa spread and mode, 0xe the V4 pool's state slot, 0xf deviation and mode)
    base: U256,
    /// the implementation: the address word 1 names under the proxy's key (fixed in its code, or salted like the config words)
    imp: Address,
    key1: Option<U256>,
}

/// The PUSH32 and PUSH20 immediates of a code (immutables and constants it names) and the one that is the first `PUSH32 x; SLOAD`'s.
fn push32s(code: &[u8]) -> (Vec<U256>, Option<U256>) {
    let (mut v, mut first, mut i) = (vec![], None, 0);
    while i < code.len() {
        let op = code[i];
        if op == 0x73 && i + 21 <= code.len() {
            v.push(U256::from_be_slice(&code[i + 1..i + 21]));
        }
        if op == 0x7f && i + 33 <= code.len() {
            v.push(U256::from_be_slice(&code[i + 1..i + 33]));
            if first.is_none() && code.get(i + 33) == Some(&0x54) {
                first = v.last().copied();
            }
        }
        i += if (0x60..=0x7f).contains(&op) { 2 + (op - 0x60) as usize } else { 1 };
    }
    (v, first)
}

/// The native reading of `provider`'s getQuote for `caller` (the pool, or the provider that has it as its source), if its code is a proven
/// one and, as the learned-agreement gate, the native answer equals the State's own call of it now (both refusing counts as equal).
pub fn learn(s: &dyn State, caller: Address, pool: &Pool, provider: Address) -> Option<Twap> {
    let mut t = recognise(s, caller, pool, provider)?;
    let real = s.call_from(caller, provider, &sel("getQuote()")).unwrap_or_else(|| call(s, provider, "getQuote()", &[])).filter(|r| r.len() == 96).map(|r| [word(&r, 0), word(&r, 1), word(&r, 2)]);
    // (the two V4 pools of a cross provider come in the code's own order, not the quote's: the one that gives the real answer)
    if let Twap::Cross(c) = &mut t {
        if quote(s, &Twap::Cross(c.clone()), caller) != real {
            c.ids.swap(0, 1);
        }
    }
    (quote(s, &t, caller) == real).then_some(t)
}

/// A clone proxy whose implementation is a proven one: the namespace is the first slot its code loads (minus one: the implementation's
/// word), the implementation the address that word names under the proxy's own key.
fn recognise(s: &dyn State, pool: Address, pl: &Pool, provider: Address) -> Option<Twap> {
    let code = s.code(provider)?;
    let h = keccak256(&code);
    if let Some(&(_, oracle_ref)) = SKEW.iter().find(|x| x.0 == h) {
        return skew_of(s, pl, provider, &code, oracle_ref).map(Twap::Skew);
    }
    if h == PUSHED {
        let (pm, ids) = pm_in(s, &code)?;
        return (ids.len() == 1).then(|| Twap::Pushed(Pushed { provider, pm, slot: ids[0] }));
    }
    let sk = keccak256(skeleton(&code));
    if let Some(&(_, strict)) = STOCK.iter().find(|x| x.0 == sk) {
        return stock_of(s, provider, &code, strict).map(Twap::Stock);
    }
    if h == POOLED {
        return pooled_of(s, provider, &code).map(Twap::Pooled);
    }
    if h == DIRECT {
        return direct_of(s, provider, &code).map(Twap::Direct);
    }
    if h == CROSS {
        let (pm, ids) = pm_in(s, &code)?;
        let v3 = v3_in(s, &code)?;
        return (ids.len() == 2).then(|| Twap::Cross(Cross { provider, pm, ids: [ids[0], ids[1]], v3 }));
    }
    let (consts, first) = push32s(&code);
    let base = first? - u(1);
    let (salt, w1) = (s.slot(provider, key(base)), s.slot(provider, key(base + u(1))));
    let keys = std::iter::once(None).chain(consts.into_iter().map(Some));
    for k in keys {
        let key1 = k.unwrap_or_else(|| keyed(salt, provider, 1));
        let imp = lo160(dec(w1, key1));
        let Some(code) = s.code(imp) else { continue };
        if SPOT.contains(&keccak256(code)) {
            let t = Spot { provider, base, imp, key1: k };
            return (enc(keyed(salt, provider, 7), addr_key(pool)) == s.slot(provider, key(base + u(7)))).then_some(Twap::Spot(t));
        }
    }
    None
}

pub fn quote(s: &dyn State, t: &Twap, pool: Address) -> Option<[U256; 3]> {
    match t {
        Twap::Spot(t) => spot(s, t, pool),
        Twap::Skew(t) => skew(s, t),
        Twap::Pushed(t) => pushed(s, t),
        Twap::Cross(t) => cross(s, t),
        Twap::Direct(t) => direct(s, t),
        Twap::Stock(t) => stock(s, t),
        Twap::Pooled(t) => pooled(s, t),
    }
}

/// floor(sqrt^2 * scale / q) as the providers compute it (each step checked), nonzero and below 2^128: the V3 side's square must fit a word,
/// the V4 side's (`wide`) is taken in full.
fn price(sqrt: U256, scale: U256, q: U256, wide: bool) -> Option<U256> {
    if q.is_zero() {
        return None;
    }
    let (hi, rem) = if wide { (mul_div(sqrt, sqrt, q, false)?, sqrt.mul_mod(sqrt, q)) } else { let sq = sqrt.checked_mul(sqrt)?; (sq / q, sq % q) };
    let p = if scale == U256::from(1u8) { hi } else { hi.checked_mul(scale)?.checked_add(rem.checked_mul(scale)? / q)? };
    (!p.is_zero() && p <= U128MAX).then_some(p)
}

fn spot(s: &dyn State, t: &Spot, pool: Address) -> Option<[U256; 3]> {
    let c = |i: u64| s.slot(t.provider, key(t.base + u(i)));
    let (salt, auth, a, f) = (c(0), c(7), c(0xa), c(0xf));
    if lo160(dec(c(1), t.key1.unwrap_or_else(|| keyed(salt, t.provider, 1)))) != t.imp {
        return None;
    }
    let k = |i: u64| keyed(salt, t.provider, i);
    // (the one mode the live clones run: spot price, no window; any other mode is the provider's own business)
    if auth.is_zero() || enc(k(7), addr_key(pool)) != auth || !fld(a, 160, 8).is_zero() || fld(f, 16, 8) != u(1) || !fld(f, 24, 8).is_zero() {
        return None;
    }
    let v3 = lo160(dec(c(4), k(4)));
    let pm = lo160(dec(c(0xd), k(0xa)));
    let s0 = s.slot(v3, key(U256::ZERO));
    let (index, card) = (fld(s0, 184, 16), fld(s0, 200, 16));
    if card < u(2) || index >= card || index >= u(0xffff) {
        return None;
    }
    let obs = s.slot(v3, key(u(8) + index));
    if fld(obs, 248, 8).is_zero() {
        return None;
    }
    // (an observation of this very second: the pool's tick must stay near the mean tick of its last interval, as the pool's own oracle reads
    // it, else the spread grows by `rate` millionths for each tick beyond the free band, plus one)
    let mut sp = fld(a, 0, 32);
    if fld(obs, 0, 32) == u(s.timestamp()) & u(0xffff_ffff) {
        let prev = s.slot(v3, key(u(7) + index));
        let dt = (fld(obs, 0, 32) - fld(prev, 0, 32)) & u(0xffff_ffff);
        if index.is_zero() || fld(prev, 248, 8).is_zero() || dt.is_zero() {
            return None;
        }
        let tc = |w: U256| fld(w, 32, 56).to::<i64>() << 8 >> 8;
        let (d, dt) = ((tc(obs) - tc(prev)) << 8 >> 8, dt.to::<i64>());
        let avg = d / dt - (d < 0 && d % dt != 0) as i64;
        let tick = fld(s0, 160, 24).to::<i64>() << 40 >> 40;
        if !(-887_272..=887_272).contains(&avg) || !(-887_272..=887_272).contains(&tick) {
            return None;
        }
        let dev = (tick - avg).unsigned_abs();
        if u(dev) > fld(a, 80, 16) {
            sp = sp.checked_add(u((dev + 1) * fld(a, 64, 16).to::<u64>() & 0xffff_ffff))?;
            if sp > u(0xffff_ffff) {
                return None;
            }
        }
    }
    let (scale, q) = (c(8), c(9));
    let r = price(fld(s0, 0, 160), scale, q, false)?;
    let v4 = price(fld(s.slot(pm, key(c(0xe))), 0, 160), scale, q, true)?;
    let dev = if r > v4 { r - v4 } else { v4 - r };
    if dev.checked_mul(u(10_000))? > v4.checked_mul(fld(f, 0, 16))? {
        return None;
    }
    spread(r, sp)
}

/// (bid, ask, reference) around a reference price `r` by `ppm` parts per million each side (ask rounded up), as the providers return them.
fn spread(r: U256, ppm: U256) -> Option<[U256; 3]> {
    let m6 = u(E6);
    let bid = r.checked_mul(m6)? / (m6 + ppm);
    let ask = ceil_div(r.checked_mul(m6 + ppm)?, m6)?;
    (!bid.is_zero() && bid <= U128MAX && ask <= U128MAX && bid < r && r < ask).then_some([bid, ask, r])
}

const ERC1967_IMPL: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
const ERC1967_ADMIN: U256 = uint!(0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103_U256);

/// The token implementations whose balance layout is proven: (keccak of the code, mapping slot of the balances, balance = low 64 bits).
const TOKENS: [(B256, u64, bool); 2] = [
    (b256!("be1295f37be34ffe03ad779bda0ef278907e1856b51a3be2f35ee541d75d4650"), 51, false),
    (b256!("3a551ac5c744af57e68a1d1431ac403c0f516ffd7d224a75746aee11fc4f3baf"), 1, true),
];

/// The mapping base and low-64 packing of the audited ERC-20 implementation.
pub fn erc20_balance_layout(hash: B256) -> Option<(u64, bool)> {
    TOKENS.iter().find(|entry| entry.0 == hash).map(|&(_, slot, packed)| (slot, packed))
}

#[derive(Clone, Debug)]
struct Tok {
    addr: Address,
    imp: Address,
    slot: u64,
    mask64: bool,
}

impl Tok {
    fn of(s: &dyn State, addr: Address) -> Option<Tok> {
        let imp = lo160(s.slot(addr, key(ERC1967_IMPL)));
        let h = keccak256(s.code(imp)?);
        let (slot, mask64) = erc20_balance_layout(h)?;
        Some(Tok { addr, imp, slot, mask64 })
    }

    /// balanceOf(holder) for the proxy's caller `by` (a transparent proxy refuses its admin); None where the implementation changed.
    fn balance(&self, s: &dyn State, holder: Address, by: Address) -> Option<U256> {
        if lo160(s.slot(self.addr, key(ERC1967_IMPL))) != self.imp || lo160(s.slot(self.addr, key(ERC1967_ADMIN))) == by {
            return None;
        }
        let v = s.slot(self.addr, key(mk(addr_key(holder), u(self.slot))));
        Some(if self.mask64 { v & U64MAX } else { v })
    }
}

/// The V3 pool a provider's code names (an immutable: a word that fits an address): the one such value that answers slot0().
fn v3_in(s: &dyn State, code: &[u8]) -> Option<Address> {
    let mut v: Vec<Address> = push32s(code).0.into_iter().filter(|w| *w >> 160usize == U256::ZERO && !w.is_zero()).map(lo160).filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
    v.sort();
    v.dedup();
    (v.len() == 1).then(|| v[0])
}

/// The skew providers' code (keccak, and whether the oracle's price is the reference where it is usable: else it only checks the V3 price);
/// config words 3 params, 4 oracle, 5 feed, 6 deviation and age, 7 pool, 8 age (the oracle-priced one).
const SKEW: [(B256, bool); 2] = [
    (b256!("bbf005bcafde6cb86de9b94e9a3d3ba40cde4f765a709767b6f9aa1fdffd03d9"), true),
    (b256!("6c327494b19e0faba4c85bb2922e331f18ebe4b4a1bc79ca6af5e96dd69e5cb4"), false),
];

#[derive(Clone, Debug)]
pub struct Skew {
    provider: Address,
    v3: Address,
    tok: [Tok; 2],
    oracle_ref: bool,
    /// the oracle contract as learned (a changed one is not read)
    oracle: Address,
}

fn skew_of(s: &dyn State, pl: &Pool, provider: Address, code: &[u8], oracle_ref: bool) -> Option<Skew> {
    let tok = [Tok::of(s, *pl.tokens.first()?)?, Tok::of(s, *pl.tokens.get(1)?)?];
    Some(Skew { provider, v3: v3_in(s, code)?, tok, oracle_ref, oracle: lo160(s.slot(provider, key(u(4)))) })
}

fn skew(s: &dyn State, t: &Skew) -> Option<[U256; 3]> {
    let c = |i: u64| s.slot(t.provider, key(u(i)));
    let (p3, p4, p5, p6, p7, p8) = (c(3), c(4), c(5), c(6), c(7), c(8));
    let now = u(s.timestamp());
    let (spread, k, max_age) = (fld(p3, 0, 32), fld(p3, 32, 32), fld(p3, 96, 32));
    if !fld(p3, 128, 8).is_zero() {
        return None;
    }
    let s0 = s.slot(t.v3, key(U256::ZERO));
    let (index, sqrt, e12) = (fld(s0, 184, 16), fld(s0, 0, 160), u(1_000_000_000_000));
    let cur = s.slot(t.v3, key(u(8) + index));
    let v3p = sqrt.checked_mul(e12)?.checked_mul(sqrt)? >> 128usize;
    if index >= u(0xffff) {
        return None;
    }
    // (a V3 observation of this very second: the pool's tick must stay near the mean tick of its last interval, and, where the V3 price is
    // the reference, the side it moved against widens by a hundred millionths a tick beyond the free band; else the observation must be fresh unless the age is zero)
    let (mut cut_bid, mut cut_ask) = (U256::ZERO, U256::ZERO);
    if fld(cur, 0, 32) == now & u(0xffff_ffff) {
        let prev = s.slot(t.v3, key(u(7) + index));
        let (ts, pts) = (fld(cur, 0, 32), fld(prev, 0, 32));
        if fld(s0, 200, 16) < u(2) || index.is_zero() || fld(prev, 248, 8).is_zero() || pts >= ts {
            return None;
        }
        let tc = |w: U256| fld(w, 32, 56).to::<i64>() << 8 >> 8;
        let dt = tc(cur) - tc(prev);
        if !(-(1i64 << 55)..(1i64 << 55)).contains(&dt) {
            return None;
        }
        let avg = ((dt / (ts - pts).to::<i64>()) << 40) >> 40;
        let tick = ((fld(s0, 160, 24).to::<i64>()) << 40) >> 40;
        let dev = (tick - avg).unsigned_abs();
        if dev > fld(p3, 80, 16).to::<u64>() {
            return None;
        }
        if dev > fld(p3, 64, 16).to::<u64>() {
            *(if tick > avg { &mut cut_bid } else { &mut cut_ask }) = u((dev + 1) * 100);
        }
    } else if !max_age.is_zero() && (fld(cur, 0, 32) > now || now - fld(cur, 0, 32) > max_age) {
        return None;
    }
    // (the oracle's price when it is usable and agrees with the V3 pool's, else the V3 pool's: no oracle, a zero or future price, one older
    // than the first age; one between the two ages reverts; the other provider keeps the V3 price and only holds it to the oracle's)
    let o = lo160(p4);
    if !o.is_zero() && o != t.oracle {
        return None;
    }
    let mut r = v3p;
    let mut from_oracle = false;
    if !o.is_zero() {
        let (price, _, _, ms) = compressed(s, o, u(CHAIN), p5)?;
        let ts = ms / u(1000);
        if !price.is_zero() && ts <= now && now - ts <= fld(p6, 32, 32) {
            if t.oracle_ref && now - ts > p8 {
                return None;
            }
            let ro = (price << 64usize) / u(100_000_000);
            let d = if v3p > ro { v3p - ro } else { ro - v3p };
            if d.checked_mul(u(E6))? / ro > fld(p6, 0, 32) {
                return None;
            }
            if t.oracle_ref {
                (r, from_oracle) = (ro, true);
            }
        }
    }
    let pool = lo160(p7);
    let mut adj = u(E6);
    if !k.is_zero() && !pool.is_zero() {
        let (bw, bu) = (t.tok[0].balance(s, pool, t.provider)?, t.tok[1].balance(s, pool, t.provider)?);
        let wv = mul_div(r, bw, e12 << 64usize, false)?;
        let total = bu.checked_add(wv)?;
        // (the skew of the inventory in millionths, signed: the weth share of the value, doubled, less one; none where there is no value)
        if !total.is_zero() {
            let share = mul_div(wv, u(2 * E6), total, false)?.to::<u64>() as i64 - E6 as i64;
            adj = u(u64::try_from(E6 as i64 - k.to::<u64>() as i64 * share / E6 as i64).ok()?);
        }
    }
    let m6 = u(E6);
    if from_oracle {
        (cut_bid, cut_ask) = (U256::ZERO, U256::ZERO);
    }
    let lo = m6.checked_sub(spread)?.checked_sub(cut_bid)?;
    let bid = adj.checked_mul(lo)?.checked_mul(r)? / e12;
    let hi = adj.checked_mul(m6 + spread + cut_ask)?.checked_mul(r)?;
    let ask = ceil_div(hi, e12)?;
    if bid.is_zero() || ask >= U128MAX || ask <= bid + u(2) {
        return None;
    }
    let mid = isqrt(ask.checked_mul(bid)?);
    (bid < mid && mid < ask).then_some([bid, ask, mid])
}

/// The addresses among a code's immediates: a word that fits one, or one held left-aligned.
fn addrs_in(consts: &[U256]) -> Vec<Address> {
    let mut v: Vec<Address> = consts.iter().filter(|w| !w.is_zero()).filter_map(|w| if *w >> 160usize == U256::ZERO { Some(lo160(*w)) } else { (fld(*w, 0, 96).is_zero()).then(|| lo160(*w >> 96usize)) }).collect();
    v.sort();
    v.dedup();
    v
}

/// The V4 PoolManager a provider's code names and the state slots of the pools whose ids it holds: the one address (an immediate that fits
/// one) that answers extsload(), and the 32-byte immediates whose pool word there (mapping at slot 6) holds a price.
fn pm_in(s: &dyn State, code: &[u8]) -> Option<(Address, Vec<U256>)> {
    let consts = push32s(code).0;
    let pms: Vec<Address> = addrs_in(&consts).into_iter().filter(|a| s.call(*a, &[&sel("extsload(bytes32)")[..], &[0u8; 32]].concat()).is_some_and(|r| r.len() == 32)).collect();
    let mut found = pms.into_iter().filter_map(|pm| {
        let mut ids: Vec<U256> = consts.iter().map(|c| mk(*c, u(6))).filter(|k| !fld(s.slot(pm, key(*k)), 0, 160).is_zero()).collect();
        ids.sort();
        ids.dedup();
        (!ids.is_empty()).then_some((pm, ids))
    });
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

/// keccak of the pushed-price provider over a V4 pool (config words 2 spreads / ages / limits, 3 mode, 4 the price and its time).
const PUSHED: B256 = b256!("7c18e95f5e03492ba07c62bf9efdb957beb989d1e233ad672eab238835ce5535");

#[derive(Clone, Debug)]
pub struct Pushed {
    provider: Address,
    pm: Address,
    /// the V4 pool's state slot in the PoolManager (its price word; its liquidity three above)
    slot: U256,
}

fn pushed(s: &dyn State, t: &Pushed) -> Option<[U256; 3]> {
    let c = |i: u64| s.slot(t.provider, key(u(i)));
    let (c2, c3, c4) = (c(2), c(3), c(4));
    let (price, ts, now) = (fld(c4, 0, 128), fld(c4, 128, 64), u(s.timestamp()));
    if !fld(c3, 0, 8).is_zero() || price.is_zero() || ts > now || now - ts > fld(c2, 32, 32) {
        return None;
    }
    let sqrt = fld(s.slot(t.pm, key(t.slot)), 0, 160);
    if fld(s.slot(t.pm, key(t.slot + u(3))), 0, 128) < fld(c2, 128, 128) {
        return None;
    }
    let v4 = sqrt.checked_mul(u(1_000_000_000_000))?.checked_mul(sqrt)? >> 128usize;
    let m6 = u(E6);
    let dev = if price > v4 { price - v4 } else { v4 - price };
    if dev.checked_mul(m6)? / price > fld(c2, 64, 32) {
        return None;
    }
    let up = fld(c2, 0, 32) + m6;
    let bid = price.checked_mul(m6)? / up;
    let ask = ceil_div(up.checked_mul(price)?, m6)?;
    // (the quote is drawn out to the V4 price's band, never in)
    let band = fld(c2, 96, 32) + m6;
    let bid = bid.min((v4.checked_mul(band)? / m6).checked_mul(m6)? / up);
    let ask = ask.max(ceil_div(up.checked_mul(v4.checked_mul(m6)? / band)?, m6)?);
    if bid < u(1_000_000_000) || ask > U128MAX {
        return None;
    }
    Some([bid, ask, isqrt(ask.checked_mul(bid)?)])
}

/// keccak of the provider that prices off a V4 pool and checks against a second one and a V3 pool, with the code's constants: the first
/// pool's least liquidity, and the dearest the price may stand from the other two's ratio (800 hundredths of a percent).
const CROSS: B256 = b256!("e0cd6509b43831e026944ce5a055de56282750a79397ee2cab276a9fb23ddfea");
const CROSS_MIN_LIQ: U256 = uint!(0x35247177e48d32e_U256);

#[derive(Clone, Debug)]
pub struct Cross {
    provider: Address,
    pm: Address,
    ids: [U256; 2],
    v3: Address,
}

fn cross(s: &dyn State, t: &Cross) -> Option<[U256; 3]> {
    let sp = fld(s.slot(t.provider, key(U256::ZERO)), 160, 16);
    let (sqrt, liq) = (fld(s.slot(t.pm, key(t.ids[0])), 0, 160), fld(s.slot(t.pm, key(t.ids[0] + u(3))), 0, 128));
    let e4 = u(10_000);
    if liq < CROSS_MIN_LIQ || sqrt.is_zero() || sp > e4 {
        return None;
    }
    // (the first pool's price, inverted: 1e12 * 2^256 / sqrt^2)
    let t3 = (u(1_000_000_000_000) << 192usize) / sqrt;
    let price = (t3.checked_mul(Q64)?) / sqrt;
    if price.is_zero() {
        return None;
    }
    let bid = (e4 - sp).checked_mul(price)? / e4;
    let ask = ceil_div((sp + e4).checked_mul(price)?, e4)?;
    if bid.is_zero() || bid >= price || ask <= price || ask > U128MAX {
        return None;
    }
    let s2 = fld(s.slot(t.pm, key(t.ids[1])), 0, 160);
    let s3 = fld(s.slot(t.v3, key(U256::ZERO)), 0, 160);
    let p2 = mul_div(s2, s2, U256::from(1u8) << 128usize, false)?;
    let p3 = mul_div(s3, s3, u(1_000_000_000_000) << 128usize, false)?;
    if p2.is_zero() || p3.is_zero() {
        return None;
    }
    let r = p2.checked_mul(Q64)? / p3;
    let dev = if r > price { r - price } else { price - r };
    if r.is_zero() || dev.checked_mul(e4)? > price.checked_mul(u(800))? {
        return None;
    }
    Some([bid, ask, price])
}

/// keccak of the provider that prices off one V4 pool, asking a state-view helper for its price word by the pool's id, which the code holds
/// (config word 0: spread in hundredths of a percent, bits 16..24 a mode byte that must be zero).
const DIRECT: B256 = b256!("ee325037abfb4411542367fb2d7c0d5554e6ca4dec3e8c155504ced05baccd1d");
const DIRECT_SELECTOR: [u8; 4] = [0xc8, 0x15, 0x64, 0x1c];

#[derive(Clone, Debug)]
pub struct Direct {
    provider: Address,
    pm: Address,
    slot: U256,
}

/// The pool id and manager: a helper the code names answers `selector(id)` for the id (a 32-byte immediate) with the pool's price word
/// out of a manager that its own code names, where the manager's pool word is the same.
fn direct_of(s: &dyn State, provider: Address, code: &[u8]) -> Option<Direct> {
    let consts = push32s(code).0;
    let mut found = vec![];
    for helper in addrs_in(&consts) {
        let Some(hc) = s.code(helper) else { continue };
        for id in consts.iter().filter(|c| **c >> 160usize != U256::ZERO) {
            let Some(r) = s.call(helper, &[&DIRECT_SELECTOR[..], &id.to_be_bytes::<32>()].concat()).filter(|r| r.len() >= 32) else { continue };
            let (sqrt, slot) = (fld(word(&r, 0), 0, 160), mk(*id, u(6)));
            for pm in addrs_in(&push32s(&hc).0) {
                if !sqrt.is_zero() && fld(s.slot(pm, key(slot)), 0, 160) == sqrt {
                    found.push((pm, slot));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    (found.len() == 1).then(|| Direct { provider, pm: found[0].0, slot: found[0].1 })
}

fn direct(s: &dyn State, t: &Direct) -> Option<[U256; 3]> {
    let c0 = s.slot(t.provider, key(U256::ZERO));
    let (sp, sqrt, e4) = (fld(c0, 0, 16), fld(s.slot(t.pm, key(t.slot)), 0, 160), u(10_000));
    if !fld(c0, 16, 8).is_zero() || sqrt.is_zero() || sp > e4 {
        return None;
    }
    let d = mul_div(sqrt, sqrt, Q64, false)?.checked_mul(u(E6))? / (u(1_000_000_000_000_000_000) << 64usize);
    if d.is_zero() {
        return None;
    }
    let price = (U256::from(1u8) << 128usize) / d;
    if price <= U256::from(1u8) || price > U128MAX {
        return None;
    }
    let bid = (e4 - sp).checked_mul(price)? / e4;
    let ask = ceil_div((sp + e4).checked_mul(price)?, e4)?;
    (!bid.is_zero() && bid < price && ask > price && ask <= U128MAX).then_some([bid, ask, price])
}

/// A code with the addresses and words it carries as immediates (PUSH20, PUSH32) zeroed: what deployments of one source share.
fn skeleton(code: &[u8]) -> Vec<u8> {
    let (mut v, mut i) = (code.to_vec(), 0);
    while i < code.len() {
        let op = code[i];
        let n = match op {
            0x73 => 20,
            0x7f => 32,
            _ => 0,
        };
        v[(i + 1).min(code.len())..(i + 1 + n).min(code.len())].fill(0);
        i += if (0x60..=0x7f).contains(&op) { 2 + (op - 0x60) as usize } else { 1 };
    }
    v
}

/// skeleton keccak of the stock-token sources (an oracle feed and a token, as immediates), and whether the source refuses (else widens)
/// where the price is stale, the multiplier odd or the exchange's open is near.
const STOCK: [(B256, bool); 2] = [
    (b256!("b69b595caa2a1e7a304294920193e94b0175475f3f801e38146926a8072b09bb"), false),
    (b256!("1e57ac447485feb7a2cc6d2acc82d61527ba56aee45ce9400b8ef2ddbd0a4400"), true),
];

#[derive(Clone, Debug)]
pub struct Stock {
    provider: Address,
    oracle: Oracle,
    feed: U256,
    token: Address,
    /// the token is a beacon proxy: its beacon and the implementation (a proven one) the beacon holds in its word 1
    beacon: Address,
    imp: Address,
    strict: bool,
}

/// keccak of the stock token implementation whose words `adapter_params` reads.
const STOCK_TOKEN: B256 = b256!("dc07e86ee482f99641bdafb9a0d772846b167401e094d90a666b94dbdcd1eec7");

fn stock_of(s: &dyn State, provider: Address, code: &[u8], strict: bool) -> Option<Stock> {
    let consts = push32s(code).0;
    let addrs = addrs_in(&consts);
    let oracle = addrs.iter().filter_map(|a| oracle_of(s, *a)).find(|o| o.kind == OKind::Compressed)?;
    let feed = consts.iter().find(|c| **c >> 96usize != U256::ZERO && fld(**c, 16, 80) == oracle.chain && (**c & u(0xff)) < u(4))?;
    let token = addrs.iter().find(|t| addrs.iter().any(|ad| call(s, *ad, "getOracleParams(address)", &[addr_key(**t)]).is_some_and(|r| r.len() == 64 && (word(&r, 0), !word(&r, 1).is_zero()) == adapter_params(s, **t))))?;
    let tcode = s.code(*token)?;
    let (beacon, imp) = addrs_in(&push32s(&tcode).0).into_iter().find_map(|b| {
        let imp = lo160(word(&call(s, b, "implementation()", &[])?, 0));
        (keccak256(s.code(imp)?) == STOCK_TOKEN).then_some((b, imp))
    })?;
    Some(Stock { provider, oracle, feed: *feed, token: *token, beacon, imp, strict })
}

/// US Eastern time of a timestamp: (weekday with Sunday 0, seconds into the day), the zone's daylight rule from the second Sunday of
/// March 2:00 to the first Sunday of November 2:00.
fn eastern(ts: u64) -> (u64, u64) {
    let civil_year = |days: i64| {
        let z = days + 719_468;
        let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        yoe + era * 400 + ((5 * doy + 2) / 153 >= 10) as i64
    };
    let from_civil = |y: i64, m: i64, d: i64| {
        let y = y - (m <= 2) as i64;
        let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
    };
    let year = civil_year((ts / 86_400) as i64);
    let sunday = |m: i64, nth: i64| {
        let first = from_civil(year, m, 1);
        let wd = (first + 4).rem_euclid(7);
        first + (7 - wd) % 7 + 7 * (nth - 1)
    };
    let (start, end) = (sunday(3, 2) * 86_400 + 7 * 3600, sunday(11, 1) * 86_400 + 6 * 3600);
    let dst = (start..end).contains(&(ts as i64));
    let et = ts as i64 - 5 * 3600 + dst as i64 * 3600;
    (((et.div_euclid(86_400) + 4).rem_euclid(7)) as u64, et.rem_euclid(86_400) as u64)
}

fn stock(s: &dyn State, t: &Stock) -> Option<[U256; 3]> {
    let (p, _, _, ms) = compressed(s, t.oracle.addr, t.oracle.chain, t.feed)?;
    let (ts, now) = (ms / u(1000), u(s.timestamp()));
    if p.is_zero() || ms.is_zero() {
        return None;
    }
    let (wd, sod) = eastern(now.to::<u64>());
    let (weekday, age) = ((1..=5).contains(&wd), now.saturating_sub(ts));
    // (a beacon pointing at no code makes the multiplier calls fail; at other code, unread)
    let cur = lo160(s.slot(t.beacon, key(u(1))));
    if cur != t.imp && s.code(cur).is_some() {
        return None;
    }
    let mut m = adapter_params(s, t.token).0;
    let odd = cur != t.imp || m < u(500_000_000_000_000_000) || m > u(2_000_000_000_000_000_000);
    let (x, up) = if t.strict {
        // (refused near the open, for a price older than 45 seconds or 15 ahead, or an odd multiplier; else a bid at the reference and an ask a unit above)
        if odd || ts > now + u(15) || age > u(45) || weekday && (33_900..35_100).contains(&sod) {
            return None;
        }
        (U256::ZERO, U256::from(1u8))
    } else {
        // (the spread by tiers: a millionth; half a percent in the exchange's open and close windows or once the price is 21 to 600 seconds
        // old; five percent where it is older, more than 15 seconds ahead, or the multiplier is odd, which then reads as 1)
        let mut tier = if ts > now + u(15) || age > u(600) { 2 } else if age > u(20) { 1 } else { 0 };
        if odd {
            (m, tier) = (E18, 2);
        }
        if weekday && ((33_900..37_800).contains(&sod) || (57_600..59_400).contains(&sod)) {
            tier = tier.max(1);
        }
        ([u(1_000_000_000_000), u(5_000_000_000_000_000), u(50_000_000_000_000_000)][tier], U256::from(1u8))
    };
    let r = (p.checked_mul(m)? / E18).checked_mul(Q64)? / u(100_000_000);
    let bid = r.checked_mul(E18 - x)? / E18;
    let ask = r.checked_mul(E18 + x)? / E18 + up;
    Some([bid, ask, r])
}

/// keccak of the oracle-priced provider that names its pool (config word 1: the pool, a mode byte at 160 (zero) and 168 (nonzero), the
/// spread in millionths at 176, at most 10000; word 2: the oldest price in milliseconds, a price from ahead counting as new).
const POOLED: B256 = b256!("ccbbc6720873ff93e4d2a252e05853ec9b07d27e7d5ca7329ac91db402a0bfb8");

#[derive(Clone, Debug)]
pub struct Pooled {
    provider: Address,
    oracle: Oracle,
    feed: U256,
    /// the pool the config names as learned (the provider calls it, which fails where it is not a contract: another address is not read; none is allowed)
    pool: Address,
}

fn pooled_of(s: &dyn State, provider: Address, code: &[u8]) -> Option<Pooled> {
    let consts = push32s(code).0;
    let oracle = addrs_in(&consts).iter().filter_map(|a| oracle_of(s, *a)).find(|o| o.kind == OKind::Compressed)?;
    let feed = consts.iter().find(|c| **c >> 96usize != U256::ZERO && fld(**c, 16, 80) == oracle.chain && (**c & u(0xff)) < u(4))?;
    Some(Pooled { provider, oracle, feed: *feed, pool: lo160(s.slot(provider, key(u(1)))) })
}

fn pooled(s: &dyn State, t: &Pooled) -> Option<[U256; 3]> {
    let (c1, c2) = (s.slot(t.provider, key(u(1))), s.slot(t.provider, key(u(2))));
    let sp = fld(c1, 176, 32).min(u(10_000));
    if fld(c1, 160, 8) != U256::ZERO || fld(c1, 168, 8).is_zero() || !fld(c1, 208, 32).is_zero() || !lo160(c1).is_zero() && lo160(c1) != t.pool || !fld(c2, 64, 32).is_zero() {
        return None;
    }
    let (p, _, _, ms) = compressed(s, t.oracle.addr, t.oracle.chain, t.feed)?;
    let now_ms = u(s.timestamp()) * u(1000);
    if p.is_zero() || ms < now_ms && now_ms - ms > fld(c2, 0, 32) {
        return None;
    }
    let r = (p << 64usize) / u(100_000_000);
    let m6 = u(E6);
    let (bid, ask) = (r.checked_mul(m6 - sp)? / m6, ceil_div(r.checked_mul(m6 + sp)?, m6)?);
    (!bid.is_zero() && bid < r && r < ask).then_some([bid, ask, r])
}
