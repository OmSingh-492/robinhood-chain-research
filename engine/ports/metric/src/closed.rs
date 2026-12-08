//! The first pass's view of a Metric pool: everything read from storage words and the block's clock, never an EVM call.
//!
//! Switch: `Params::closed` (set by the engine from `learn` right after `params`); `with(q, s, f)` runs any port call on `Native` (the State
//! with calls cut: the port then takes its own storage readings, and a bespoke provider's getQuote is answered by its model here). `learn`
//! keeps a pool only where its hooks are all modelled, the native prices equal the calling State's with no call tried, and a swap each way
//! equals; else the pool stays on the calling path (second pass).
//!
//! The math (integer, as the contracts round; X64 = 2^64 fixed point):
//! - Quote (bid, ask, ref) X64: the provider's getQuote, then MetricOmmPool's check (`valid`). Paths read here: registry hook 0xF146.. as
//!   the AnchoredPriceProvider's source (`mm_quote`: compressed-oracle feed price E8 and its two spread codes, min spread sum, the inventory
//!   offset `x + (t - x)(now - ts) / window` beyond MAXP, bid = p 2^64 (1e6 - sb) / (1e8 1e6), ask = ceil(.. (1e6 + sa)) max ceil((p+1) 2^64/1e8),
//!   ref = p 2^64 / 1e8) widened by the anchored provider's Pyth leg (`anchored_quote`); plain / twap / stock readings of lib.rs; and the
//!   bespoke providers modelled here from their code (each function's doc gives its formula): `Skew2` (0xc74cb344), `Band` (0x0df306c9),
//!   `Spot2` (0xdb74e018), `Wrap2` (0x74189486), `Skew3` (0xF5188c69).
//! - Swap (exact input, open limit): base fee f0 = ref/bid - 1 (selling token0) or ask/ref - 1 (buying it), X64 rounded up; each bin adds
//!   its fee_sell / fee_buy (ppm) and the notional fee (E8); bin k spans ref (1e6 + dist_k) / 1e6 .. ref (1e6 + dist_k + len_k) / 1e6, the
//!   trader's price P linear in the position between the two ends times (1 + fee) (divided, selling token0). In a bin the pool pays
//!   o = V (c - y) / c (selling token0; o = V (y - c) / (MAXP - c) buying) for input t = o (1/P_c + 1/P_y) / 2 (buying: o (P_c + P_y) / 2),
//!   each mean and product rounded up (`required0/1`), the target position from the closed-form root (`target_buy0/sell0`). The external
//!   amounts: input ceil(scaled / scale_in), output floor(scaled / scale_out); a fill is full iff the input taken equals x.
//! - Shape: in a bin, with u = P_c - d o (d = (hi - lo) c / (MAXP V)), t(o) = Q/(2 P_c d) (P_c^2/u - u), dt/do = Q/(2 P_c) (P_c^2/u^2 + 1) > 0,
//!   d2t/do2 = Q P_c d / u^3 > 0: the output is increasing and concave in the input inside a bin; across a boundary it stays concave iff
//!   the next bin's entry price is no better than this one's exit (`walk`'s entry/exit: equal fees give equal prices; a cheaper next bin
//!   breaks it). The segment of a bin (start rate p = P_c, end on the bin's exact end) is within (dP/P)^2 / 4 of the pool's output.
//! - Clock: every reading here may move with block.timestamp alone (feed staleness and future tolerance, the offset's decay, Pyth age,
//!   Skew2's observation-of-this-second test and oracle ages); the velocity guard reads the L1 block number. `words` lists what one state reads.
use super::*;
use std::cell::Cell;

/// A State whose `call` and `call_from` answer None (a call it cannot make) and are counted; every other read is the inner State's.
pub struct NoCall<'a> {
    pub s: &'a dyn State,
    pub tried: Cell<u32>,
}

impl<'a> NoCall<'a> {
    pub fn new(s: &'a dyn State) -> NoCall<'a> {
        NoCall { s, tried: Cell::new(0) }
    }
}

impl State for NoCall<'_> {
    fn slot(&self, a: Address, k: B256) -> U256 { self.s.slot(a, k) }
    fn balance(&self, a: Address) -> U256 { self.s.balance(a) }
    fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
        self.tried.set(self.tried.get() + 1);
        None
    }
    fn call_from(&self, _: Address, _: Address, _: &[u8]) -> Option<Option<Vec<u8>>> {
        self.tried.set(self.tried.get() + 1);
        None
    }
    fn number(&self) -> u64 { self.s.number() }
    fn l1_number(&self) -> u64 { self.s.l1_number() }
    fn timestamp(&self) -> u64 { self.s.timestamp() }
    fn value_only(&self) -> bool { self.s.value_only() }
    fn code(&self, a: Address) -> Option<Vec<u8>> { self.s.code(a) }
    fn pre_memo(&self, pool: Address, f: &dyn Fn() -> Option<Pre>) -> Option<Pre> { self.s.pre_memo(pool, f) }
}


/// A one-line description of what prices the pool and which extensions it runs (for coverage tables).
pub fn kind(p: &Params) -> String {
    let prov = match &p.prov {
        Prov::Anchored(a) => format!("anchored(oracle {:?}, synth {}, shaped {}, tsrc {})", a.oracle.kind, !a.quote.is_zero(), a.shaped.is_some(), a.tsrc.as_ref().map_or("-".into(), twap_name)),
        Prov::Plain(a) => format!("plain(oracle {:?})", a.oracle.kind),
        Prov::Opaque(a) => format!("opaque({a})"),
        Prov::Twap(t) => format!("twap({})", twap_name(t)),
    };
    let h = |v: &[Hook]| v.iter().map(|h| match h { Hook::Velocity(_) => "velocity", Hook::StopLoss(_) => "stoploss", Hook::Mm(_) => "mm", Hook::Unmodelled(_) => "UNMODELLED" }).collect::<Vec<_>>().join("+");
    format!("{prov} mm={} mm_native={} before=[{}] after=[{}]", p.mm.as_ref().map_or("-".into(), |m| format!("{}{}", m.addr, if m.wrap.is_some() { "/wrap" } else { "" })), p.mm_native, h(&p.before), h(&p.after))
}

fn twap_name(t: &twap::Twap) -> String {
    format!("{t:?}").split('(').next().unwrap_or("?").to_string()
}

// ---------------------------------------------------------------------------------------------------------------
// Bespoke providers read natively (recognised by their code, held equal to their own getQuote at `learn`).
// ---------------------------------------------------------------------------------------------------------------

/// A pool's native reading: None = the port's own storage path (registry, anchored, plain, twap), Some = a bespoke provider modelled here.
#[derive(Clone, Debug)]
pub struct Closed {
    pub model: Option<Model>,
}

#[derive(Clone, Debug)]
pub enum Model {
    /// A compressed oracle's price (else the V3 pool's) held to a V3 pool's spot and its last tick interval, skewed by the pool's inventory.
    Skew2(Skew2),
    /// A compressed oracle's price with a fixed spread, held (inside the pool's swap) to a Pyth feed and to a V3 pool's spot.
    Band(Band),
    /// A V3 pool's spot price with a spread (widened by its tick's move in the last interval), held to a V4 pool's spot: the keyed-config
    /// provider of `twap::Spot` with its pools, scale and deviation fixed in its code.
    Spot2(Spot2),
    /// A plain provider's reference price held to a V3 pool's last-interval mean tick: the bid at the mean tick's price (or the plain
    /// band's, the lower), the ask widened to keep the two sides' spreads within a ratio, both within 0.2% of the reference.
    Wrap2(Wrap2),
    /// The V3 pool's spot price held to its last tick interval and to a compressed oracle's price, skewed by the pool's inventory.
    Skew3(Skew3),
}

#[derive(Clone, Debug)]
pub struct Skew3 {
    pub provider: Address,
    pub v3: Address,
    pub tok: [(Address, Address, u64, bool); 2],
    pub oracle: Address,
    pub feed: U256,
}

/// keccak of the deployed code of the V3-priced skew provider modelled by `skew3` (config words 2 and 3 of its own storage).
const SKEW3: B256 = alloy_primitives::b256!("5867f109a955a05d3ecb59bd1990c5033d8436befa537eda3f6df0165bcfca88");

#[derive(Clone, Debug)]
pub struct Wrap2 {
    pub provider: Address,
    plain: Plain,
    pub v3: Address,
}

/// keccak of the deployed code of the wrapping provider modelled by `wrap2`.
const WRAP2: B256 = alloy_primitives::b256!("a8f123ef715c701cf22f9854ab38b7820921df05bc27bfa8d8df05e4109f7793");

/// TickMath.getSqrtRatioAtTick (Uniswap V3), exact.
fn sqrt_at(tick: i64) -> Option<U256> {
    const C: [U256; 20] = [
        uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256), uint!(0xfff97272373d413259a46990580e213a_U256), uint!(0xfff2e50f5f656932ef12357cf3c7fdcc_U256),
        uint!(0xffe5caca7e10e4e61c3624eaa0941cd0_U256), uint!(0xffcb9843d60f6159c9db58835c926644_U256), uint!(0xff973b41fa98c081472e6896dfb254c0_U256),
        uint!(0xff2ea16466c96a3843ec78b326b52861_U256), uint!(0xfe5dee046a99a2a811c461f1969c3053_U256), uint!(0xfcbe86c7900a88aedcffc83b479aa3a4_U256),
        uint!(0xf987a7253ac413176f2b074cf7815e54_U256), uint!(0xf3392b0822b70005940c7a398e4b70f3_U256), uint!(0xe7159475a2c29b7443b29c7fa6e889d9_U256),
        uint!(0xd097f3bdfd2022b8845ad8f792aa5825_U256), uint!(0xa9f746462d870fdf8a65dc1f90e061e5_U256), uint!(0x70d869a156d2a1b890bb3df62baf32f7_U256),
        uint!(0x31be135f97d08fd981231505542fcfa6_U256), uint!(0x9aa508b5b7a84e1c677de54f3e99bc9_U256), uint!(0x5d6af8dedb81196699c329225ee604_U256),
        uint!(0x2216e584f5fa1ea926041bedfe98_U256), uint!(0x48a170391f7dc42444e8fa2_U256),
    ];
    let a = tick.unsigned_abs();
    if a > 887_272 {
        return None;
    }
    let mut r = if a & 1 != 0 { C[0] } else { U256::from(1u8) << 128usize };
    for (i, c) in C.iter().enumerate().skip(1) {
        if a >> i & 1 != 0 {
            r = (r * *c) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    Some((r >> 32usize) + U256::from(!(r & U256::from(u32::MAX)).is_zero() as u8))
}

#[derive(Clone, Debug)]
pub struct Spot2 {
    pub provider: Address,
    pub base: U256,
    pub salt: U256,
    pub v3: Address,
    pub pm: Address,
    pub v4slot: U256,
}

/// keccak of the deployed code of the keyed spot provider modelled by `spot2`.
const SPOT2: B256 = alloy_primitives::b256!("1089f35366861bc36c9cbce94c19ea04933dd08a05943107a936dc9274669099");
const KM: U256 = uint!(0x1000000000000000000000000000000000000000000000000000000000000013_U256);
const KMINV: U256 = uint!(0x1f286bca1af286bca1af286bca1af286bca1af286bca1af286bca1af286bca1b_U256);

/// The keyed config words of these providers (as twap.rs reads its clones): `enc(k, x)` stores x under k = keccak(salt, provider, chain, i);
/// the words its code holds are kept unmixed (`kdec_code`).
fn kenc(k: U256, x: U256) -> U256 {
    let r = (k ^ x).wrapping_mul(KM).wrapping_add(k.rotate_left(31)).rotate_left(117);
    r ^ (r >> 89usize)
}

/// `kdec` of a word its code holds already unmixed (the multiply-and-rotate inverse alone).
fn kdec_code(w: U256, k: U256) -> U256 {
    w.wrapping_sub(k.rotate_left(31)).wrapping_mul(KMINV) ^ k
}

fn kkey(salt: U256, this: Address, i: u64) -> U256 {
    let mut b = [0u8; 128];
    b[..32].copy_from_slice(&salt.to_be_bytes::<32>());
    b[44..64].copy_from_slice(this.as_slice());
    b[88..96].copy_from_slice(&4663u64.to_be_bytes());
    b[120..128].copy_from_slice(&i.to_be_bytes());
    U256::from_be_bytes(keccak256(b).0)
}

/// floor(sqrt^2 * scale / q), each step checked (`wide`: the square in full precision), nonzero and below 2^128 (twap.rs's `price`).
fn sq_price(sqrt: U256, scale: U256, q: U256, wide: bool) -> Option<U256> {
    let (hi, rem) = if wide { (mul_div(sqrt, sqrt, q, false)?, sqrt.mul_mod(sqrt, q)) } else { let sq = sqrt.checked_mul(sqrt)?; (sq / q, sq % q) };
    let p = hi.checked_mul(scale)?.checked_add(rem.checked_mul(scale)? / q)?;
    (!p.is_zero() && p <= U128MAX).then_some(p)
}

#[derive(Clone, Debug)]
pub struct Band {
    pub provider: Address,
    pub v3: Address,
    pub oracle: Address,
    pub feed: U256,
    pub pyth: Address,
    pub pyth_feed: U256,
}

/// keccak of the deployed code of the band provider modelled by `band` (config words 2 and 3 of its own storage).
const BAND: B256 = alloy_primitives::b256!("7519005440ab2155f243ee84dcf3da648f8bc9ef51feadda512cb5ad045a1053");

/// The 32-byte immediates of a code.
fn push32s_of(code: &[u8]) -> Vec<U256> {
    let (mut v, mut i) = (vec![], 0);
    while i < code.len() {
        let op = code[i];
        if op == 0x7f && i + 33 <= code.len() {
            v.push(U256::from_be_slice(&code[i + 1..i + 33]));
        }
        i += if (0x60..=0x7f).contains(&op) { 2 + (op - 0x60) as usize } else { 1 };
    }
    v
}

#[derive(Clone, Debug)]
pub struct Skew2 {
    pub provider: Address,
    pub v3: Address,
    /// (token proxy, its implementation, balance mapping slot, balance in the low 64 bits)
    pub tok: [(Address, Address, u64, bool); 2],
    pub oracle: Address,
}

const ERC1967_IMPL: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
const ERC1967_ADMIN: U256 = uint!(0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103_U256);
/// keccak of the deployed code of the skew provider modelled by `skew2` (config words 3..8 of its own storage).
const SKEW2: B256 = alloy_primitives::b256!("2ae9c7a46e8042fe740db6a92cc431c505b31fc4d3532f37435fc0d6dbef7987");

/// The addresses a code names: its 20-byte immediates and its 32-byte ones that fit an address (immutables).
fn push20s(code: &[u8]) -> Vec<Address> {
    let (mut v, mut i) = (vec![], 0);
    while i < code.len() {
        let op = code[i];
        if op == 0x73 && i + 21 <= code.len() {
            v.push(Address::from_slice(&code[i + 1..i + 21]));
        }
        if op == 0x7f && i + 33 <= code.len() && code[i + 1..i + 13].iter().all(|b| *b == 0) && code[i + 13..i + 33].iter().any(|b| *b != 0) {
            v.push(Address::from_slice(&code[i + 13..i + 33]));
        }
        i += if (0x60..=0x7f).contains(&op) { 2 + (op - 0x60) as usize } else { 1 };
    }
    v.sort();
    v.dedup();
    v
}

fn tok_of(s: &dyn State, a: Address) -> Option<(Address, Address, u64, bool)> {
    let imp = lo160(s.slot(a, key(ERC1967_IMPL)));
    let (slot, m) = twap::erc20_balance_layout(keccak256(s.code(imp)?))?;
    Some((a, imp, slot, m))
}

/// balanceOf(holder) as `by` calls it through the proxy; None where the implementation changed or `by` is its admin (the proxy refuses it).
fn tok_balance(s: &dyn State, t: &(Address, Address, u64, bool), holder: Address, by: Address) -> Option<U256> {
    if lo160(s.slot(t.0, key(ERC1967_IMPL))) != t.1 || lo160(s.slot(t.0, key(ERC1967_ADMIN))) == by {
        return None;
    }
    let v = s.slot(t.0, key(mk(addr_key(holder), u(t.2))));
    Some(if t.3 { v & U64MAX } else { v })
}

fn recognise(s: &dyn State, pool: &Pool, provider: Address) -> Option<Model> {
    let code = s.code(provider)?;
    let h = keccak256(&code);
    if h == BAND {
        // (the addresses its code names, told apart by what they answer: the V3 pool its slot0, the oracles their kind; the compressed
        // oracle's feed the immediate that carries this chain; the Pyth feed the one whose price there is within 1% of the oracle's)
        let names = push20s(&code);
        let v3: Vec<Address> = names.iter().copied().filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
        let kind = |k: &str| names.iter().copied().filter(|a| kind_of(s, *a).as_deref() == Some(k)).collect::<Vec<_>>();
        let ([v3], [oracle], [pyth]) = (&v3[..], &kind("compressed")[..], &kind("pyth-lazer")[..]) else { return None };
        let mut feeds: Vec<U256> = push32s_of(&code).into_iter().filter(|w| fld(*w, 16, 80) == u(4663) && !(*w >> 96usize).is_zero() && compressed(s, *oracle, u(4663), *w).is_some_and(|c| !c.0.is_zero())).collect();
        feeds.sort();
        feeds.dedup();
        let [feed] = feeds[..] else { return None };
        let (price, ..) = compressed(s, *oracle, u(4663), feed)?;
        let pf = (0u64..4096).map(u).find(|f| {
            let p = fld(s.slot(*pyth, key(mk(*f, u(1)))), 0, 64);
            !p.is_zero() && !price.is_zero() && (if p > price { p - price } else { price - p }) * u(100) < price
        })?;
        return Some(Model::Band(Band { provider, v3: *v3, oracle: *oracle, feed, pyth: *pyth, pyth_feed: pf }));
    }
    if h == SKEW3 {
        let names = push20s(&code);
        let tok = [tok_of(s, *pool.tokens.first()?)?, tok_of(s, *pool.tokens.get(1)?)?];
        let v3: Vec<Address> = names.iter().copied().filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
        let co: Vec<Address> = names.iter().copied().filter(|a| kind_of(s, *a).as_deref() == Some("compressed")).collect();
        let ([v3], [oracle]) = (&v3[..], &co[..]) else { return None };
        let mut feeds: Vec<U256> = push32s_of(&code).into_iter().filter(|w| fld(*w, 16, 80) == u(4663) && !(*w >> 96usize).is_zero() && compressed(s, *oracle, u(4663), *w).is_some_and(|c| !c.0.is_zero())).collect();
        feeds.sort();
        feeds.dedup();
        let [feed] = feeds[..] else { return None };
        return Some(Model::Skew3(Skew3 { provider, v3: *v3, tok, oracle: *oracle, feed }));
    }
    if h == WRAP2 {
        // (the plain provider it calls and the V3 pool it reads: the addresses its code names that answer offchainFeedId() and slot0())
        let names = push20s(&code);
        let v3: Vec<Address> = names.iter().copied().filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
        let pl: Vec<Address> = names.iter().copied().filter(|a| call(s, *a, "offchainFeedId()", &[]).is_some()).collect();
        let ([v3], [pl]) = (&v3[..], &pl[..]) else { return None };
        let oc = |sig: &str| call(s, *pl, sig, &[]);
        let oracle = oracle_of(s, word_addr(&oc("offchainOracle()")?, 0))?;
        let ms = word(&oc("marginStep()")?, 0);
        let plain = Plain { addr: *pl, oracle, feed: word(&oc("offchainFeedId()")?, 0), max_delta: word(&oc("MAX_TIME_DELTA()")?, 0), step_bid: E18.wrapping_sub(ms), step_ask: E18.wrapping_add(ms) };
        return Some(Model::Wrap2(Wrap2 { provider, plain, v3: *v3 }));
    }
    if h == SPOT2 {
        // (its salt is a 32-byte word of its code, its config base the first loaded word's minus 7 (the auth word): the pair under which
        // the auth word is the pool's; the V3 pool and the PoolManager its code holds keyed (words 4 and 10), the V4 pool's state slot a
        // constant of its code whose root prices within 1% of the V3 pool's)
        let consts = push32s_of(&code);
        let bases: Vec<U256> = consts.iter().map(|c| c.wrapping_sub(u(7))).collect();
        let auth = |b: U256| s.slot(provider, key(b + u(7)));
        let (base, salt) = (0..code.len().saturating_sub(31)).find_map(|i| {
            let salt = U256::from_be_slice(&code[i..i + 32]);
            let k = kenc(kkey(salt, provider, 7), addr_key(pool.address));
            bases.iter().find(|b| !auth(**b).is_zero() && auth(**b) == k).map(|b| (*b, salt))
        })?;
        let pick = |i: u64, ok: &dyn Fn(Address) -> bool| -> Option<Address> {
            let v: Vec<Address> = consts.iter().map(|c| lo160(kdec_code(*c, kkey(salt, provider, i)))).filter(|a| ok(*a)).collect();
            (v.len() == 1).then(|| v[0])
        };
        let v3 = pick(4, &|a| s.call(a, &sel("slot0()")).is_some_and(|r| r.len() >= 224))?;
        let pm = pick(10, &|a| s.code(a).is_some_and(|c| !c.is_empty()) && a != v3)?;
        let r = sq_price(fld(s.slot(v3, key(U256::ZERO)), 0, 160), u(1_000_000_000_000), U256::from(1u8) << 128usize, false)?;
        let v4: Vec<U256> = consts.iter().copied().filter(|c| sq_price(fld(s.slot(pm, key(*c)), 0, 160), u(1_000_000_000_000), U256::from(1u8) << 128usize, true).is_some_and(|p| (if p > r { p - r } else { r - p }) * u(100) < r)).collect();
        let [v4slot] = v4[..] else { return None };
        return Some(Model::Spot2(Spot2 { provider, base, salt, v3, pm, v4slot }));
    }
    if h != SKEW2 {
        return None;
    }
    let names = push20s(&code);
    let tok = [tok_of(s, *pool.tokens.first()?)?, tok_of(s, *pool.tokens.get(1)?)?];
    if !names.contains(&tok[0].0) || !names.contains(&tok[1].0) {
        return None;
    }
    let v3: Vec<Address> = names.into_iter().filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
    let [v3] = v3[..] else { return None };
    Some(Model::Skew2(Skew2 { provider, v3, tok, oracle: lo160(s.slot(provider, key(u(4))) >> 40usize) }))
}

/// Learned once per pool with the State that can call (as `params`): the bespoke model where the provider's code is one, held equal to
/// the provider's own answer now (both refusing counts as equal); for the port's own storage paths, the port's quote with calls cut must
/// read no call and give what the full State gives. None: the pool stays on the calling path.
pub fn learn(p: &Params, s: &dyn State, pool: &Pool) -> Option<Closed> {
    if p.before.iter().chain(&p.after).any(|h| matches!(h, Hook::Unmodelled(_))) {
        return None;
    }
    let c = match &p.prov {
        Prov::Opaque(a) => {
            let m = recognise(s, pool, *a)?;
            let real = s.call_from(pool.address, *a, &GET_QUOTE).unwrap_or_else(|| call(s, *a, "getQuote()", &[])).filter(|r| r.len() == 96).map(|r| [word(&r, 0), word(&r, 1), word(&r, 2)]);
            (model_quote(s, &m, pool.address) == real).then_some(Closed { model: Some(m) })?
        }
        _ => Closed { model: None },
    };
    let n = Native::new(s, &c);
    let native = super::prices(p, &n, pool);
    if n.tried.get() != 0 || native != super::prices(p, s, pool) {
        return None;
    }
    // (and the swap: a thousandth of the depth each way, read from storage alone, is what the calling path gives)
    for (i, j) in [(0, 1), (1, 0)] {
        let x = walk(p, &n, pool, i == 0).map_or(U256::from(1u8), |(st, _)| (st.iter().fold(U256::ZERO, |a, b| a + b.inp) / p.scale[i] / u(1000)).max(U256::from(1u8)));
        if super::quote(p, &n, pool, i, j, x) != super::quote(p, s, pool, i, j, x) || n.tried.get() != 0 {
            return None;
        }
    }
    Some(c)
}

/// Runs `f` on the State the pool is read through: storage alone where `closed::learn` proved it (`Params::closed`), else `s` itself. The
/// engine's one switch: `metric::closed::with(q, &s, |s| metric::quote(q, s, &pool, i, j, x))` and likewise for every other call.
pub fn with<R>(p: &Params, s: &dyn State, f: impl Fn(&dyn State) -> R) -> R {
    with_c(p.closed.as_ref(), s, f)
}

/// `with` for a reading the caller keeps itself (the engine's cache: learned once per pool and provider).
pub fn with_c<R>(c: Option<&Closed>, s: &dyn State, f: impl Fn(&dyn State) -> R) -> R {
    match c {
        Some(c) => {
            let n = Native::new(s, c);
            let r = f(&n);
            // (a state outside what the closed reading holds: the calling path answers)
            if n.tried.get() == 0 { r } else { f(s) }
        }
        None => f(s),
    }
}

pub fn model_quote(s: &dyn State, m: &Model, pool: Address) -> Option<[U256; 3]> {
    match m {
        Model::Skew2(t) => skew2(s, t, pool),
        Model::Band(t) => band(s, t, pool),
        Model::Spot2(t) => spot2(s, t, pool),
        Model::Wrap2(t) => wrap2(s, t, pool),
        Model::Skew3(t) => skew3(s, t, pool),
    }
}

/// getQuote of the V3-priced skew provider: word 2 the pool whose inventory skews the quote, word 3 [160] pause, [168] spread (ppm),
/// [200] k. r = sqrt * 1e12 * sqrt / 2^128; an observation of this second holds the tick within 50 of the last interval's mean; the oracle,
/// where fresh (60 s), within 3,000 ppm of r; adj = 1e6 + k (1e6 - share) / 1e6 (share: token0's of the value, 2e6 units).
fn skew3(s: &dyn State, t: &Skew3, _pool: Address) -> Option<[U256; 3]> {
    let (p2, p3) = (s.slot(t.provider, key(u(2))), s.slot(t.provider, key(u(3))));
    if !fld(p3, 160, 8).is_zero() {
        return None;
    }
    let (e12, m6, now) = (u(1_000_000_000_000), u(E6), u(s.timestamp()));
    let s0 = s.slot(t.v3, key(U256::ZERO));
    let (sqrt, index) = (fld(s0, 0, 160), fld(s0, 184, 16));
    let r = mul_div(sqrt.checked_mul(e12)?, sqrt, U256::from(1u8) << 128usize, false)?;
    if index >= u(0xffff) {
        return None;
    }
    let cur = s.slot(t.v3, key(u(8) + index));
    let (mut cut_bid, mut cut_ask) = (U256::ZERO, U256::ZERO);
    if fld(cur, 0, 32) == now & u(0xffff_ffff) {
        let prev = s.slot(t.v3, key(u(8) + ((index + u(0xffff)) & u(0xffff))));
        let (ts, pts) = (fld(cur, 0, 32), fld(prev, 0, 32));
        if fld(s0, 200, 16) < u(2) || fld(prev, 248, 8).is_zero() || pts >= ts {
            return None;
        }
        let tc = |w: U256| fld(w, 32, 56).to::<i64>() << 8 >> 8;
        let dt = tc(cur) - tc(prev);
        if !(-(1i64 << 55)..(1i64 << 55)).contains(&dt) {
            return None;
        }
        let avg = ((dt / (ts - pts).to::<i64>()) << 40) >> 40;
        let tick = ((fld(s0, 160, 24).to::<i64>()) << 40) >> 40;
        let dev = tick - avg;
        if dev.unsigned_abs() > 50 {
            return None;
        }
        if dev > 1 {
            cut_bid = u((dev.unsigned_abs() + 1) * 100);
        } else if dev < -1 {
            cut_ask = u((dev.unsigned_abs() + 1) * 100);
        }
    } else if fld(cur, 0, 32) > now || now - fld(cur, 0, 32) > u(900) {
        // (an observation from the future, or older than 900 s)
        return None;
    }
    let (price, _, _, ms) = compressed(s, t.oracle, u(4663), t.feed)?;
    let ts = ms / u(1000);
    // (the oracle's price, where nonzero, not ahead and no older than 60 s, within 3,000 ppm of r)
    if !price.is_zero() && ts <= now && now <= ts + u(60) {
        let ro = mul_div(price, Q64, u(100_000_000), false)?;
        if ro.is_zero() || mul_div(if ro > r { ro - r } else { r - ro }, m6, ro, false)? > u(3000) {
            return None;
        }
    }
    let (spread, k) = (fld(p3, 168, 32), fld(p3, 200, 32));
    let pool = lo160(p2);
    if pool.is_zero() {
        return None;
    }
    let mut adj = m6;
    if !k.is_zero() {
        let (bw, bu) = (tok_balance(s, &t.tok[0], pool, t.provider)?, tok_balance(s, &t.tok[1], pool, t.provider)?);
        let wv = mul_div(bw, r, e12 << 64usize, false)?;
        let total = wv.checked_add(bu)?;
        // (no value in the pool: no skew)
        if !total.is_zero() {
            let share = mul_div(wv, u(2 * E6), total, false)?.to::<u64>() as i128;
            let a = E6 as i128 + k.to::<u64>() as i128 * (E6 as i128 - share) / E6 as i128;
            if a <= 0 {
                return None;
            }
            adj = U256::from(a as u128);
        }
    }
    if spread > m6 {
        return None;
    }
    let bid = mul_div(r, adj.checked_mul(m6.checked_sub(spread)?.checked_sub(cut_bid)?)?, e12, false)?;
    let ask = mul_div(r, adj.checked_mul(m6 + spread + cut_ask)?, e12, true)?;
    if bid.is_zero() || bid >= U128MAX - u(1) || ask <= bid + u(2) || ask > U128MAX {
        return None;
    }
    let mid = isqrt(bid.checked_mul(ask)?);
    Some([bid, ask, mid])
}

/// getQuote of the wrapping provider: word 4 flags (bit 0..8: the V3 check on; 8..16: off), word 3: [160] the plain band's bid side,
/// [192] its ask side, [224] the mean-tick bid's own cut (1e9 units), word 0 the largest ratio of the bid's spread to the ask's (1e18).
fn wrap2(s: &dyn State, t: &Wrap2, _pool: Address) -> Option<[U256; 3]> {
    let (s0w, s3, s4) = (s.slot(t.provider, key(U256::ZERO)), s.slot(t.provider, key(u(3))), s.slot(t.provider, key(u(4))));
    if !fld(s4, 8, 8).is_zero() {
        return None;
    }
    // (the plain provider's getQuote, its products checked as the contract's are: lib's `plain_quote` wraps them)
    let (mid, sp, _) = oracle_price(s, t.plain.oracle, t.plain.feed, t.plain.addr, t.provider, &[])?;
    let n = sp.checked_mul(sl(s, t.plain.addr, 0))?;
    mid.checked_mul(CB.checked_add(n)?)?;
    let [_, _, r] = plain_quote(s, &t.plain, t.provider)?;
    let (e9, e18) = (u(1_000_000_000), E18);
    let (f160, f192, f224) = (fld(s3, 160, 32), fld(s3, 192, 32), fld(s3, 224, 32));
    let bid0 = r.checked_mul(e9.checked_sub(f160)?)? / e9;
    let ask0 = ceil_div(r.checked_mul(e9 + f192)?, e9)?;
    let (mut bid, mut ask) = (bid0, ask0);
    if !fld(s4, 0, 8).is_zero() {
        // the V3 spot (sqrt^2 >> 128, times 1e12) and, from an observation of this very second, its last interval's mean tick
        let v0 = s.slot(t.v3, key(U256::ZERO));
        let sq = fld(v0, 0, 160);
        if fld(v0, 240, 8).is_zero() || sq.is_zero() {
            return None;
        }
        let v3p = (sq.checked_mul(sq)? >> 128usize).checked_mul(u(1_000_000_000_000))?;
        let avg = (|| -> Option<Option<i64>> {
            let (idx, card) = (fld(v0, 184, 16), fld(v0, 200, 16));
            if card < u(2) || idx >= u(0xffff) {
                return Some(None);
            }
            let cur = s.slot(t.v3, key(u(8) + idx));
            if fld(cur, 0, 32) != u(s.timestamp()) & u(0xffff_ffff) {
                return Some(None);
            }
            // (a previous observation not usable for an interval: no mean tick)
            let prev = s.slot(t.v3, key(u(8) + ((idx + u(0xffff)) & u(0xffff))));
            let (ts, pts) = (fld(cur, 0, 32), fld(prev, 0, 32));
            if fld(prev, 248, 8).is_zero() || pts >= ts {
                return Some(None);
            }
            let tc = |w: U256| fld(w, 32, 56).to::<i64>() << 8 >> 8;
            let d = tc(cur) - tc(prev);
            if !(-(1i64 << 55)..(1i64 << 55)).contains(&d) {
                return None;
            }
            Some(Some(((d / (ts - pts).to::<i64>()) << 40) >> 40))
        })()?;
        // (the band of the mean tick, or of the pool's tick without one: [price(t), price(t + 1)], widened to hold the spot; the bid at
        // most its low, the ask at least its high, each moved by the cut)
        let tick = fld(v0, 160, 24).to::<i64>() << 40 >> 40;
        let t0 = avg.unwrap_or(tick);
        let px = |tk: i64| -> Option<U256> { let q = sqrt_at(tk)?; (q * q >> 128usize).checked_mul(u(1_000_000_000_000)) };
        let (lo, hi) = (px(t0)?.min(v3p), px(t0 + 1)?.max(v3p));
        ask = ask0.max(ceil_div(hi.checked_mul(e9 + f224)?, e9)?);
        bid = bid0.min(lo.checked_mul(e9.checked_sub(f224)?)? / e9);
    }
    if bid.is_zero() || s0w.is_zero() {
        return None;
    }
    // the ask's spread at least the bid's over the ratio (each relative to r, 1e18 units, rounded up)
    // (the two sides' spreads relative to r, 1e18 units, within the ratio: the narrower one widened to the wider over it)
    let brel = (r.checked_mul(e18)? / bid).checked_sub(e18)?;
    let arel = ceil_div(ask.checked_mul(e18)?, r)?.checked_sub(e18)?;
    let (bid, ask) = if brel.checked_mul(e18)? > s0w.checked_mul(arel)? {
        (bid, ceil_div(r.checked_mul(e18 + ceil_div(brel * e18, s0w)?)?, e18)?)
    } else if arel.checked_mul(e18)? > s0w.checked_mul(brel)? {
        (r.checked_mul(e18)? / (e18 + ceil_div(arel * e18, s0w)?), ask)
    } else {
        (bid, ask)
    };
    if ask > r.checked_mul(u(1_002_000_000))? / e9 || bid < r.checked_mul(u(998_000_000))? / e9 {
        return None;
    }
    Some([bid, ask, r])
}

/// getQuote of the keyed spot provider (as twap.rs's clones, with scale 1e12, q 2^128 and the V4 bound 30 / 10,000 fixed in its code).
fn spot2(s: &dyn State, t: &Spot2, pool: Address) -> Option<[U256; 3]> {
    let c = |i: u64| s.slot(t.provider, key(t.base + u(i)));
    let (auth, a) = (c(7), c(0xa));
    if auth.is_zero() || kenc(kkey(t.salt, t.provider, 7), addr_key(pool)) != auth {
        return None;
    }
    let s0 = s.slot(t.v3, key(U256::ZERO));
    let (index, card) = (fld(s0, 184, 16), fld(s0, 200, 16));
    if card < u(2) || index >= card || index >= u(0xffff) {
        return None;
    }
    let obs = s.slot(t.v3, key(u(8) + index));
    if fld(obs, 248, 8).is_zero() {
        return None;
    }
    let mut sp = fld(a, 0, 32);
    if fld(obs, 0, 32) == u(s.timestamp()) & u(0xffff_ffff) {
        let prev = s.slot(t.v3, key(u(7) + index));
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
        // (a tick off the interval's mean widens the spread by a hundred millionths a tick, plus one, in checked 32-bit arithmetic)
        let dev = (tick - avg).unsigned_abs();
        if dev > 0 {
            let e = (dev + 1).checked_mul(100).filter(|e| *e <= u32::MAX as u64)?;
            sp += u(e);
            if sp > u(0xffff_ffff) {
                return None;
            }
        }
    }
    let (e12, q) = (u(1_000_000_000_000), U256::from(1u8) << 128usize);
    let r = sq_price(fld(s0, 0, 160), e12, q, false)?;
    let v4 = sq_price(fld(s.slot(t.pm, key(t.v4slot)), 0, 160), e12, q, true)?;
    let dev = if r > v4 { r - v4 } else { v4 - r };
    if dev.checked_mul(u(10_000))? > v4.checked_mul(u(30))? {
        return None;
    }
    let m6 = u(E6);
    let bid = r.checked_mul(m6)? / (m6 + sp);
    let ask = ceil_div(r.checked_mul(m6 + sp)?, m6)?;
    (!bid.is_zero() && bid <= U128MAX && ask <= U128MAX && bid < r && r < ask).then_some([bid, ask, r])
}

/// The states a model holds: outside them (`false`) the closed reading declines (the call is counted as tried and `with` takes the
/// calling path). Spot2: the provider's auth word names this pool (else it answers another caller's quote, not modelled).
pub fn known(s: &dyn State, m: &Model, pool: Address) -> bool {
    match m {
        Model::Spot2(t) => {
            let auth = s.slot(t.provider, key(t.base + u(7)));
            !auth.is_zero() && auth == kenc(kkey(t.salt, t.provider, 7), addr_key(pool))
        }
        _ => true,
    }
}

pub fn provider_of(m: &Model) -> Address {
    match m {
        Model::Skew2(t) => t.provider,
        Model::Band(t) => t.provider,
        Model::Spot2(t) => t.provider,
        Model::Wrap2(t) => t.provider,
        Model::Skew3(t) => t.provider,
    }
}

/// getQuote of the band provider as the pool's swap calls it (the pool's lock set, so the Pyth leg is read). Config: word 2 = the pool,
/// flags (160: off, 168 and 176: on), the spread (192, ppm); word 3 = 32-bit fields: [0] oracle age (ms), [1] Pyth deviation, [2] free V3
/// deviation, [3] V3 deviation cap (ppm), [5] inventory skew k, [6] the skew's dead band (ppm). Each side's spread: the spread, plus the
/// V3 deviation beyond the free one on the side the V3 price lies, plus k (b - share) / b on the side the pool is short (b = (1e6 - band)/2,
/// share = token0's ppm of the bins' value at r); then the smaller side is raised to ceil(larger 256 / ((m + 256) 99 / 100)), m the pool's
/// asymmetry word (slot 0 bits 200..216; 0xffff: none). bid = r (1e6 - sb) / 1e6, ask = ceil(r (1e6 + sa) / 1e6), ref = r.
fn band(s: &dyn State, t: &Band, pool: Address) -> Option<[U256; 3]> {
    let (s2, s3) = (s.slot(t.provider, key(u(2))), s.slot(t.provider, key(u(3))));
    let f3 = |k: usize| fld(s3, 32 * k, 32);
    if !fld(s2, 160, 8).is_zero() || fld(s2, 168, 8).is_zero() {
        return None;
    }
    let e12 = u(1_000_000_000_000);
    let m6 = u(E6);
    let sqrt = fld(s.slot(t.v3, key(U256::ZERO)), 0, 160);
    // (a V3 price is read only from a root below 2^127; none, or a larger one, leaves the V3 check out)
    let v3p = if sqrt.is_zero() || sqrt >= U256::from(1u8) << 127usize { None } else { Some(((sqrt * sqrt) >> 64usize).checked_mul(e12)? >> 64usize) };
    let (price, _, _, ms) = compressed(s, t.oracle, u(4663), t.feed)?;
    if price.is_zero() {
        return None;
    }
    let now_ms = u(s.timestamp()).checked_mul(u(1000))?;
    if now_ms > ms && now_ms - ms > f3(0) {
        return None;
    }
    let r = (price << 64usize) / u(100_000_000);
    let pl = lo160(s2);
    if r.is_zero() || fld(s2, 176, 8).is_zero() || pl.is_zero() || pl != pool {
        return None;
    }
    // the Pyth leg (PythOracle's price for this provider and pool: fresh, neither blacklisted, the pool registered for the feed),
    // within f3(1) millionths of the oracle's price
    let py = Oracle { addr: t.pyth, kind: OKind::Pyth, chain: U256::ZERO, under: Address::ZERO };
    let (mid, _, _) = oracle_price(s, py, t.pyth_feed, t.provider, pool, &[])?;
    let pq = (mid << 64usize) / u(100_000_000);
    if pq.is_zero() {
        return None;
    }
    let dd = if r > pq { r - pq } else { pq - r };
    if dd.checked_mul(m6)? > pq.checked_mul(f3(1))? || !fld(s2, 224, 32).is_zero() {
        return None;
    }
    let spread = fld(s2, 192, 32);
    let (mut sb, mut sa) = (spread, spread);
    // (a V3 price that rounds to zero is left out too)
    if let Some(v3p) = v3p.filter(|v| !v.is_zero()) {
        let dv = (if r > v3p { r - v3p } else { v3p - r }).checked_mul(m6)? / r;
        if dv > f3(3) {
            return None;
        }
        if dv > f3(2) {
            *(if v3p < r { &mut sb } else { &mut sa }) += dv - f3(2);
        }
    }
    let (k, band) = (f3(5), f3(6));
    if !k.is_zero() {
        let b = m6.checked_sub(band)? / u(2);
        let tot = s.slot(pool, key(u(1)));
        let v0 = (fld(tot, 0, 128).checked_mul(r)?) >> 64usize;
        let all = v0.checked_add(tot >> 128usize)?;
        if b.is_zero() || all.is_zero() {
            return None;
        }
        let share = v0.checked_mul(m6)? / all;
        if share < b {
            sa += k.checked_mul(b - share)? / b;
        } else if share > m6 - b {
            sb += k.checked_mul(share - (m6 - b))? / b;
        }
    }
    (sb, sa) = (sb.min(u(10_000)), sa.min(u(10_000)));
    let m = fld(s.slot(pool, key(U256::ZERO)), 200, 16);
    let lim = (m + u(256)) * u(99) / u(100);
    if m != u(0xffff) && lim <= u(256) {
        // (a bound of no asymmetry: both sides the wider one)
        let w = sa.max(sb);
        (sb, sa) = (w, w);
    } else if m != u(0xffff) {
        if sa * u(256) > sb * lim {
            sb = (sa * u(256) + lim - u(1)) / lim;
        } else if sb * u(256) > sa * lim {
            sa = (sb * u(256) + lim - u(1)) / lim;
        }
    }
    if sb > u(10_000) || sa > u(10_000) || sb >= m6 {
        return None;
    }
    let bid = r.checked_mul(m6 - sb)? / m6;
    let ask = (r.checked_mul(m6 + sa)? + m6 - u(1)) / m6;
    (!bid.is_zero() && bid < r && ask > r && ask <= U128MAX).then_some([bid, ask, r])
}

fn skew2(s: &dyn State, t: &Skew2, _pool: Address) -> Option<[U256; 3]> {
    let c = |i: u64| s.slot(t.provider, key(u(i)));
    let (p3, p4) = (c(3), c(4));
    if !fld(p4, 32, 8).is_zero() {
        return None; // paused
    }
    let now = u(s.timestamp());
    let e12 = u(1_000_000_000_000);
    let m6 = u(E6);
    // the V3 pool's spot (sqrt^2 * 1e12 / 2^128, the 1e12 product checked) and its observation at the cursor
    let s0 = s.slot(t.v3, key(U256::ZERO));
    let (sqrt, index) = (fld(s0, 0, 160), fld(s0, 184, 16));
    let v3p = mul_div(sqrt.checked_mul(e12)?, sqrt, U256::from(1u8) << 128usize, false)?;
    if index >= u(0xffff) {
        return None;
    }
    let cur = s.slot(t.v3, key(u(8) + index));
    let (mut cut_bid, mut cut_ask) = (U256::ZERO, U256::ZERO);
    if fld(cur, 0, 32) == now & u(0xffff_ffff) {
        // (an observation of this very second: the tick must stay within the config's band of its last interval's mean tick; beyond the
        // free band the side it moved against widens by a hundred millionths a tick, applied only where the V3 price is the reference)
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
        if dev > fld(p3, 240, 16).to::<u64>() {
            return None;
        }
        if dev > fld(p3, 224, 16).to::<u64>() {
            *(if tick > avg { &mut cut_bid } else { &mut cut_ask }) = u((dev + 1) * 100);
        }
    } else {
        let (age, ot) = (fld(p4, 0, 32), fld(cur, 0, 32));
        if !age.is_zero() && (ot > now || now - ot > age) {
            return None;
        }
    }
    // the oracle's price where it is usable (nonzero, not ahead, no older than the first age), else the V3 pool's; usable but older than the
    // second age reverts; beyond the deviation cap from the V3 price reverts; beyond the free deviation the side the V3 price lies on widens
    let mut r = v3p;
    let o = lo160(p4 >> 40usize);
    if !o.is_zero() {
        if o != t.oracle {
            return None;
        }
        let (p5, p6) = (c(5), c(6));
        let (price, _, _, ms) = compressed(s, o, u(4663), p5)?;
        let ts = ms / u(1000);
        if !price.is_zero() && ts <= now && now - ts <= fld(p6, 32, 32) {
            if now - ts > c(7) {
                return None;
            }
            let ro = (price << 64usize) / u(100_000_000);
            if ro.is_zero() {
                return None;
            }
            let d = if v3p > ro { v3p - ro } else { ro - v3p };
            let dev = mul_div(d, m6, ro, false)?;
            if dev > fld(p6, 0, 32) {
                return None;
            }
            (cut_bid, cut_ask) = (U256::ZERO, U256::ZERO);
            let free = fld(c(8), 0, 32);
            if dev > free {
                *(if v3p < ro { &mut cut_bid } else { &mut cut_ask }) = dev - free;
            }
            r = ro;
        }
    }
    // the inventory skew: the token0 share of the pool's value at r, in millionths, doubled less one, times k (signed, toward zero)
    let (spread, k) = (fld(p3, 160, 32), fld(p3, 192, 32));
    let pool = lo160(p3);
    let mut adj = m6;
    if !pool.is_zero() {
        let (bw, bu) = (tok_balance(s, &t.tok[0], pool, t.provider)?, tok_balance(s, &t.tok[1], pool, t.provider)?);
        let wv = mul_div(bw, r, e12 << 64usize, false)?;
        let total = wv.checked_add(bu)?;
        if !total.is_zero() {
            let share = mul_div(wv, u(2 * E6), total, false)?.to::<u64>() as i128 - E6 as i128;
            let a = E6 as i128 - share * k.to::<u64>() as i128 / E6 as i128;
            if a <= 0 {
                return None;
            }
            adj = U256::from(a as u128);
        }
    }
    if spread > m6 {
        return None;
    }
    let lo = m6.checked_sub(spread)?.checked_sub(cut_bid)?;
    let bid = mul_div(r, adj.checked_mul(lo)?, e12, false)?;
    let ask = mul_div(r, adj.checked_mul(m6 + spread + cut_ask)?, e12, true)?;
    if bid.is_zero() || bid >= U128MAX - u(1) || ask <= bid + u(2) || ask > U128MAX {
        return None;
    }
    let mid = isqrt(bid.checked_mul(ask)?);
    Some([bid, ask, mid])
}

/// The State with calls cut except the provider's getQuote, answered by the model.
pub struct Native<'a> {
    pub s: &'a dyn State,
    pub c: &'a Closed,
    pub tried: Cell<u32>,
}

impl<'a> Native<'a> {
    pub fn new(s: &'a dyn State, c: &'a Closed) -> Native<'a> {
        Native { s, c, tried: Cell::new(0) }
    }
}

impl State for Native<'_> {
    fn slot(&self, a: Address, k: B256) -> U256 { self.s.slot(a, k) }
    fn balance(&self, a: Address) -> U256 { self.s.balance(a) }
    fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
        self.tried.set(self.tried.get() + 1);
        None
    }
    fn call_from(&self, from: Address, to: Address, data: &[u8]) -> Option<Option<Vec<u8>>> {
        if let Some(m) = self.c.model.as_ref().filter(|m| data == GET_QUOTE && provider_of(m) == to && known(self.s, m, from)) {
            return Some(model_quote(self.s, m, from).map(|q| q.iter().flat_map(|w| w.to_be_bytes::<32>()).collect()));
        }
        self.tried.set(self.tried.get() + 1);
        None
    }
    fn number(&self) -> u64 { self.s.number() }
    fn l1_number(&self) -> u64 { self.s.l1_number() }
    fn timestamp(&self) -> u64 { self.s.timestamp() }
    fn value_only(&self) -> bool { self.s.value_only() }
    fn code(&self, a: Address) -> Option<Vec<u8>> { self.s.code(a) }
    fn pre_memo(&self, pool: Address, f: &dyn Fn() -> Option<Pre>) -> Option<Pre> { self.s.pre_memo(pool, f) }
}

/// The exact output of an exact-input swap of `x` (token i -> j) for a learned pool, from storage words and the clock alone.
pub fn quote_closed(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    super::quote(p, &Native::new(s, c), pool, i, j, x)
}

/// `quote_closed` for a pool whose `Params::closed` is set (None where it is not).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    quote_closed(p.closed.as_ref()?, p, s, pool, i, j, x)
}

/// The exact quote from storage alone for a reading the caller keeps (None where the reading declines: `with_c` then answers).
pub fn quote_c(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Option<U256>> {
    let n = Native::new(s, c);
    let r = super::quote(p, &n, pool, i, j, x);
    (n.tried.get() == 0).then_some(r)
}

#[doc(hidden)]
pub fn learn_why(p: &Params, s: &dyn State, pool: &Pool) -> String {
    let Prov::Opaque(a) = &p.prov else { return "port path".into() };
    let Some(code) = s.code(*a) else { return "no code".into() };
    if keccak256(&code) == BAND {
        let names = push20s(&code);
        let kinds: Vec<String> = names.iter().map(|a| format!("{}:{:?}", &a.to_string()[..8], kind_of(s, *a))).collect();
        let feeds: Vec<U256> = push32s_of(&code).into_iter().filter(|w| fld(*w, 16, 80) == u(4663) && !(*w >> 96usize).is_zero()).collect();
        let m = recognise(s, pool, *a);
        let real = s.call_from(pool.address, *a, &GET_QUOTE);
        return format!("band names={kinds:?} feeds={} model={:?} real={:?} native={:?}", feeds.len(), m.is_some(), real.map(|r| r.map(|r| r.len())), m.as_ref().map(|m| model_quote(s, m, pool.address)));
    }
    if keccak256(&code) == SPOT2 {
        let consts = push32s_of(&code);
        let found = (0..code.len().saturating_sub(31)).find_map(|i| {
            let salt = U256::from_be_slice(&code[i..i + 32]);
            let k = kenc(kkey(salt, *a, 7), addr_key(pool.address));
            consts.iter().map(|c| c.wrapping_sub(u(7))).find(|b| s.slot(*a, key(*b + u(7))) == k).map(|b| (b, salt))
        });
        let (v3s, pms) = found.map_or((vec![], vec![]), |(_, salt)| (consts.iter().map(|c| lo160(kdec_code(*c, kkey(salt, *a, 4)))).filter(|x| s.code(*x).is_some_and(|c| !c.is_empty())).collect::<Vec<_>>(), consts.iter().map(|c| lo160(kdec_code(*c, kkey(salt, *a, 10)))).filter(|x| s.code(*x).is_some_and(|c| !c.is_empty())).collect::<Vec<_>>()));
        let m = recognise(s, pool, *a);
        return format!("spot2 consts={} found={} v3s={v3s:?} pms={pms:?} model={} real={:?} native={:?}", consts.len(), found.is_some(), m.is_some(), s.call_from(pool.address, *a, &GET_QUOTE).map(|r| r.map(|r| r.len())), m.as_ref().map(|m| model_quote(s, m, pool.address)));
    }
    if keccak256(&code) != SKEW2 { return format!("code {}", keccak256(&code)) }
    let names = push20s(&code);
    let t0 = tok_of(s, pool.tokens[0]);
    let t1 = tok_of(s, pool.tokens[1]);
    let v3: Vec<Address> = names.iter().copied().filter(|a| s.call(*a, &sel("slot0()")).is_some_and(|r| r.len() >= 224)).collect();
    let m = recognise(s, pool, *a);
    let real = s.call_from(pool.address, *a, &GET_QUOTE);
    format!("names={} tok={:?},{:?} v3={v3:?} model={} real={:?} native={:?}", names.len(), t0.map(|t| t.2), t1.map(|t| t.2), m.is_some(), real.map(|r| r.map(|r| r.len())), m.as_ref().map(|m| model_quote(s, m, pool.address)))
}

// ---------------------------------------------------------------------------------------------------------------
// Segments, marginal rate, words.
// ---------------------------------------------------------------------------------------------------------------

/// `profitability.rs`'s segment: on [input_start, input_end] the output is output_start + p t / (1 + q t), t = input - input_start.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwapSegment {
    pub input_start: f64,
    pub input_end: f64,
    pub output_start: f64,
    pub p: f64,
    pub q: f64,
}

/// One bin of the swap's walk, as the pool takes it whole from where the swap enters it: the scaled input it charges and output it pays
/// (`in_bin` on an unlimited remainder), the effective price at entry (X64) and at its far end, and its own fee (X64, base fee included).
#[derive(Clone, Copy)]
pub struct BinStep {
    pub inp: U256,
    pub out: U256,
    pub entry: U256,
    pub exit: U256,
    pub fee: U256,
    /// (the bin as the swap enters it, the entry position, the effective ends and the fee split: to take part of it as the pool does)
    bin: Bin,
    pos: U256,
    lo: U256,
    hi: U256,
    tog: U256,
    pp: U256,
}

/// The swap's walk over every bin in the direction (`swap_core`'s loop with an unlimited input: the same `in_bin`, `Cur::advance`, fees and
/// checks): None where the walk fails (where every swap would). `end`: the walk reached the pool's outermost bin (the input past the last
/// bin is not taken: a larger swap fills short, which the quote refuses).
pub fn walk(p: &Params, s: &dyn State, pool: &Pool, z4o: bool) -> Option<(Vec<BinStep>, bool)> {
    let Pre { s0w, q: [bid, ask, r], .. } = pre(p, s, pool)?;
    let base_fee = if z4o { mul_div(r, Q64, bid, true)? - Q64 } else { mul_div(ask, Q64, r, true)? - Q64 };
    let c = Cfg { scale: p.scale, lowest: p.lowest, highest: p.highest };
    let s0 = slot0(s0w);
    let totals = sl(s, pool.address, 1);
    let mut avail_out = if z4o { totals >> 128usize } else { fld(totals, 0, 128) };
    let bin = load_bin(s, pool.address, s0.idx);
    let len = |b: &Bin| b.len.as_limbs()[0] as i64;
    let mut cur = Cur { idx: s0.idx, pos: s0.pos, dist: s0.dist, bin, lo_ref: dist_price(s0.dist, r)?, hi_ref: dist_price(s0.dist.wrapping_add(len(&bin)), r)? };
    let notional = s0.notional_fee * Q64 / u(100_000_000);
    let mut remaining = U128MAX;
    let mut out = vec![];
    let empty = |cur: &Cur| if z4o { cur.bin.t1.is_zero() || cur.pos.is_zero() } else { cur.bin.t0.is_zero() || cur.pos >= MAXP };
    loop {
        if remaining.is_zero() {
            return Some((out, false));
        }
        let add = if z4o { cur.bin.fee_sell } else { cur.bin.fee_buy };
        let tf = base_fee.wrapping_add(add.wrapping_mul(Q64) / u(E6)).wrapping_add(notional);
        let (lo_eff, hi_eff) = (eff_price(cur.lo_ref, tf, z4o)?, eff_price(cur.hi_ref, tf, z4o)?);
        let non_empty = !empty(&cur);
        if !non_empty && avail_out.is_zero() {
            return Some((out, false));
        }
        if non_empty {
            if hi_eff > U128MAX {
                return None;
            }
            let tog = if tf.is_zero() { U256::ZERO } else { mul_div(tf, Q64, Q64.wrapping_add(tf), false)? };
            let pp = if tf.is_zero() {
                U256::ZERO
            } else {
                let rate = notional.wrapping_add(tf.wrapping_sub(notional).wrapping_mul(s0.spread_fee) / u(E6));
                mul_div(rate, Q64, tf, false)?
            };
            let entry = price_at(lo_eff, hi_eff, cur.pos, !z4o)?;
            let (bin0, pos0) = (cur.bin, cur.pos);
            let st = in_bin(z4o, &mut cur.bin, cur.pos, remaining, &Fees { total_of_gross: tog, platform_part: pp }, lo_eff, hi_eff)?;
            let exit = price_at(lo_eff, hi_eff, st.pos, !z4o)?;
            cur.pos = st.pos;
            avail_out = avail_out.wrapping_sub(st.out);
            remaining = remaining.wrapping_sub(st.inp);
            if !st.inp.is_zero() || !st.out.is_zero() {
                out.push(BinStep { inp: st.inp, out: st.out, entry, exit, fee: tf, bin: bin0, pos: pos0, lo: lo_eff, hi: hi_eff, tog, pp });
            }
        }
        let exhausted = if z4o { cur.pos.is_zero() } else { cur.pos >= MAXP };
        if (exhausted || !non_empty) && cur.advance(s, pool.address, &c, z4o, r)? {
            continue;
        }
        return Some((out, true));
    }
}

fn f(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// The output per input (token units) a price X64 gives the trader: token1 per token0 selling token0, its inverse buying it.
fn rate(p: &Params, z4o: bool, price: U256) -> f64 {
    let (i, j) = if z4o { (0, 1) } else { (1, 0) };
    let pr = f(price) / 18446744073709551616.0;
    let (sin, sout) = (f(p.scale[i]), f(p.scale[j]));
    if z4o { pr * sin / sout } else { sin / sout / pr }
}

const SPLIT: f64 = 6e-4;

/// The swap of tokens[i] as linear-fractional segments in token units, one a bin: each starts at the bin's entry with the trader's
/// marginal rate there (p) and ends where the pool's own formula ends the bin (q puts the end on it). The pool's in-bin output is the
/// inverse of input = out (1/P_entry + 1/P_now) / 2 (for buying token0: out (P_entry + P_now) / 2), increasing and concave in the input;
/// its gap to the segment is at most (dP/P)^2 / 4 of the output (dP/P the bin's relative price span), plus the pool's integer rounding.
/// The last end is the cap: the walk reached the outermost bin there (more input fills short) or, where an extension refuses larger
/// swaps, the largest input the exact quote fills (`cap`). None where every swap fails or nothing pays.
pub fn segments(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Vec<SwapSegment>> {
    segments_cap(p, s, pool, i, j).map(|x| x.0)
}

/// `segments` and the cap as an integer (the f64 end is the greatest f64 at or below it).
pub fn segments_cap(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Vec<SwapSegment>, U256)> {
    segments_full(p.closed.as_ref()?, p, s, pool, i, j).map(|f| (f.segs, f.cap))
}

/// The segments with what the first pass's contract needs: the integer (input, output) at each segment's end (the input that
/// takes the bins so far, rounded up to a unit, and their output floored), each segment's error bound in output units (the
/// model's (6e-4)^2 / 4 of the output, tested at 1.5e-8, taken as 1e-7, plus the pool's rounding: one output unit and the output
/// of one input unit, plus one), the cap, whether the cap is the bins' own (else an extension's, found by bisection), and None
/// where the reading declines (a call it cannot answer from storage), the pool is halted, or a segment is not increasing.
#[derive(Clone, Debug)]
pub struct Full {
    pub segs: Vec<SwapSegment>,
    pub ends: Vec<(U256, U256)>,
    pub bound: Vec<f64>,
    pub cap: U256,
    pub complete: bool,
}

pub fn segments_full(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Full> {
    let n = Native::new(s, c);
    let r = segments_in(c, p, &n, pool, i, j)?;
    (n.tried.get() == 0).then_some(r)
}

fn segments_in(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Full> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let z4o = i == 0;
    let (steps, end_ok) = walk(p, s, pool, z4o)?;
    let (sin, sout) = (f(p.scale[i]), f(p.scale[j]));
    let (mut x, mut y, mut cin, mut cout) = (0f64, 0f64, U256::ZERO, U256::ZERO);
    let _ = &mut x;
    let mut v = vec![];
    let mut ends = vec![];
    for st in &steps {
        // (a bin whose price moves by more than SPLIT of itself is cut where the pool's own partial fill of it ends, so that each piece is
        // within SPLIT^2 / 4 (9e-8) of the pool: at most 8 pieces a bin)
        let span = (f(st.exit) - f(st.entry)).abs() / f(st.entry);
        let k = ((span / SPLIT).ceil() as u64).clamp(1, 8);
        let (mut from_in, mut from_out, mut from_price) = (U256::ZERO, U256::ZERO, st.entry);
        for part in 1..=k {
            let (pin, pout, ppos) = if part == k {
                (st.inp, st.out, U256::ZERO)
            } else {
                let t = st.inp * u(part) / u(k);
                let mut b = st.bin;
                let r = in_bin(z4o, &mut b, st.pos, t, &Fees { total_of_gross: st.tog, platform_part: st.pp }, st.lo, st.hi)?;
                (r.inp, r.out, r.pos)
            };
            if pin <= from_in || pout <= from_out {
                continue;
            }
            let (x1, y1) = (f(cin + pin) / sin, f(cout + pout) / sout);
            let (t, dy) = (x1 - x, y1 - y);
            if t > 0.0 && dy > 0.0 {
                let pr = rate(p, z4o, from_price);
                let q = (pr * t / dy - 1.0) / t;
                v.push(SwapSegment { input_start: x, input_end: x1, output_start: y, p: pr, q });
                ends.push((ceil_div(cin + pin, p.scale[i])?, (cout + pout) / p.scale[j]));
                (x, y) = (x1, y1);
            }
            (from_in, from_out) = (pin, pout);
            if part < k {
                from_price = price_at(st.lo, st.hi, ppos, !z4o)?;
            }
        }
        cin += st.inp;
        cout += st.out;
    }
    if v.is_empty() {
        return None;
    }
    // (the pool rounds the input it takes up to a whole token unit: the swap of ceil(total / scale) takes every bin and is a full fill)
    let whole = ceil_div(cin, p.scale[i])?;
    // (an extension may refuse a large swap the bins could fill: the segments end at the largest input the exact quote fills)
    let top = cap_in(p, s, pool, i, j, whole)?;
    let _ = c;
    let xt = fdn(top);
    let keep = v.iter().filter(|g| g.input_start < xt).count();
    v.truncate(keep);
    ends.truncate(keep);
    if let Some(l) = v.last_mut() {
        l.input_end = xt;
    }
    // (each segment increasing, without a pole, its end above its start)
    let fine = |g: &SwapSegment| {
        let d = 1.0 + g.q * (g.input_end - g.input_start);
        g.p > 0.0 && g.p.is_finite() && g.q.is_finite() && d > 0.0 && g.input_end > g.input_start && g.output_start + g.p * (g.input_end - g.input_start) / d > g.output_start
    };
    if v.is_empty() || !v.iter().all(fine) {
        return None;
    }
    let bound = v.iter().map(|g| { let d = g.input_end - g.input_start; 1e-7 * (g.output_start + g.p * d / (1.0 + g.q * d)) + g.p + 2.0 }).collect();
    Some(Full { segs: v, ends, bound, cap: top, complete: end_ok && top == whole })
}

/// The inputs below the cap the exact quote refuses, as inclusive ranges in token units: where a bin ends exactly, the swap goes on to
/// the next bin with what is left, and the pool takes nothing from a bin for less than its least input there (selling token0:
/// ceil(2^64 / P_entry) scaled units, buying it: ceil(P_entry / 2^64)): the swap then stops short and fills short, unless the input
/// it took rounds up to x (ceil(B / scale) == x). So x fails for ceil(B / scale) < x < (B + least) / scale, B the scaled input that
/// exhausts the bins so far. Below `min_input` the swap pays nothing (the same rule at the first bin, or an output under one unit).
pub fn holes(p: &Params, s: &dyn State, pool: &Pool, i: usize, _j: usize) -> Option<Vec<(U256, U256)>> {
    holes_in(p, &Native::new(s, p.closed.as_ref()?), pool, i)
}

fn holes_in(p: &Params, s: &dyn State, pool: &Pool, i: usize) -> Option<Vec<(U256, U256)>> {
    let (steps, _) = walk(p, s, pool, i == 0)?;
    let sc = p.scale[i];
    let (mut b, mut v) = (U256::ZERO, vec![]);
    for w in steps.windows(2) {
        b += w[0].inp;
        let least = if i == 0 { ceil_div(Q64, w[1].entry)? } else { ceil_div(w[1].entry, Q64)? };
        let lo = ceil_div(b, sc)? + U256::from(1u8);
        let end = b + least;
        // (x s < B + least, i.e. x <= (B + least - 1) / s)
        let hi = (end - U256::from(1u8)) / sc;
        if lo <= hi {
            v.push((lo, hi));
        }
    }
    Some(v)
}

/// The least input the exact quote fills (bisection: below it nothing is paid, above it every input fills but the `holes`).
pub fn min_input(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<U256> {
    let c = p.closed.as_ref()?;
    min_input_in(c, p, &Native::new(s, c), pool, i, j)
}

fn min_input_in(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<U256> {
    let top = segments_in(c, p, s, pool, i, j)?.cap;
    let ok = |x: U256| super::quote(p, s, pool, i, j, x).is_some();
    if ok(U256::from(1u8)) {
        return Some(U256::from(1u8));
    }
    let (mut lo, mut hi) = (U256::from(1u8), top);
    while hi - lo > U256::from(1u8) {
        let m = (lo + hi) >> 1usize;
        if ok(m) { hi = m } else { lo = m }
    }
    Some(hi)
}

/// Whether the exact quote refuses input x by rule (for a first pass's verify: such a refusal is the pool's, not a disagreement):
/// Some("hole") where x lies in one of `holes` (a few units past a bin's end), Some("dust") below `min_input`, Some("cap") past
/// the cap; None where no rule refuses x (an exact refusal there is a disagreement), and None as well where the reading
/// declines or the pool is halted (no rule known: count it as one).
pub fn refusal(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<&'static str> {
    let n = Native::new(s, c);
    let full = segments_in(c, p, &n, pool, i, j)?;
    let r = if x > full.cap {
        Some("cap")
    } else if holes_in(p, &n, pool, i)?.iter().any(|(lo, hi)| x >= *lo && x <= *hi) {
        Some("hole")
    } else if x < min_input_in(c, p, &n, pool, i, j)? {
        Some("dust")
    } else {
        None
    };
    (n.tried.get() == 0).then_some(r).flatten()
}

/// The largest input the exact quote fills, at most `hi` (bisection; the fills below it are what the tests hold).
pub fn cap(c: &Closed, p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, hi: U256) -> Option<U256> {
    cap_in(p, &Native::new(s, c), pool, i, j, hi)
}

fn cap_in(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, hi: U256) -> Option<U256> {
    let ok = |x: U256| super::quote(p, s, pool, i, j, x).is_some();
    if ok(hi) {
        return Some(hi);
    }
    let mut lo = hi >> 1usize;
    let mut hi = hi;
    while !lo.is_zero() && !ok(lo) {
        (hi, lo) = (lo, lo >> 1usize);
    }
    if lo.is_zero() {
        return None;
    }
    while hi - lo > U256::from(1u8) {
        let m = (lo + hi) >> 1usize;
        if ok(m) { lo = m } else { hi = m }
    }
    Some(lo)
}

/// The trader's marginal rate at zero size (token units): the entry price of the first bin with output in the direction.
pub fn marginal(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<f64> {
    let c = p.closed.as_ref()?;
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let n = Native::new(s, c);
    let (steps, _) = walk(p, &n, pool, i == 0)?;
    steps.first().map(|st| rate(p, i == 0, st.entry))
}

/// What a closed reading of the pool depends on: every storage word it reads at this state (both directions, every bin, the
/// provider's quote and the extensions' checks) and which block fields (timestamp, L2 number, L1 number). Exact for this state: the
/// reads are a function of the values read so far, so while none of these words is written and these fields stay, every answer stays.
pub fn words(p: &Params, s: &dyn State, pool: &Pool) -> Option<(Vec<(Address, B256)>, [bool; 3])> {
    let c = p.closed.as_ref()?;
    let r = Rec { s, words: Default::default(), ctx: Default::default() };
    let n = Native::new(&r, c);
    for (i, j) in [(0, 1), (1, 0)] {
        if let Some((steps, _)) = walk(p, &n, pool, i == 0) {
            let tot: U256 = steps.iter().map(|s| s.inp).fold(U256::ZERO, |a, b| a + b);
            let x = tot / p.scale[i];
            let _ = super::quote(p, &n, pool, i, j, x.max(U256::from(1u8)));
            let _ = super::quote(p, &n, pool, i, j, x + U256::from(1u8));
        }
        let _ = super::quote(p, &n, pool, i, j, U256::from(1u8));
    }
    let mut w: Vec<_> = r.words.into_inner().into_iter().collect();
    w.sort();
    Some((w, r.ctx.get()))
}

struct Rec<'a> {
    s: &'a dyn State,
    words: std::cell::RefCell<std::collections::BTreeSet<(Address, B256)>>,
    ctx: Cell<[bool; 3]>,
}

impl State for Rec<'_> {
    fn slot(&self, a: Address, k: B256) -> U256 {
        self.words.borrow_mut().insert((a, k));
        self.s.slot(a, k)
    }
    fn balance(&self, a: Address) -> U256 { self.s.balance(a) }
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>> { self.s.call(to, data) }
    fn call_from(&self, from: Address, to: Address, data: &[u8]) -> Option<Option<Vec<u8>>> { self.s.call_from(from, to, data) }
    fn number(&self) -> u64 { let mut c = self.ctx.get(); c[1] = true; self.ctx.set(c); self.s.number() }
    fn l1_number(&self) -> u64 { let mut c = self.ctx.get(); c[2] = true; self.ctx.set(c); self.s.l1_number() }
    fn timestamp(&self) -> u64 { let mut c = self.ctx.get(); c[0] = true; self.ctx.set(c); self.s.timestamp() }
    fn value_only(&self) -> bool { false }
    fn code(&self, a: Address) -> Option<Vec<u8>> { self.s.code(a) }
}
