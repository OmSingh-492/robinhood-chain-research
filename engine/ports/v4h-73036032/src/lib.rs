use alloy_primitives::{Address, B256, U256, address, keccak256, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); only `params` uses it
    fn number(&self) -> u64; // L2 block number
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts
    fn timestamp(&self) -> u64;
    /// Optional: the engine's memo of what every call of one pool and direction computes before it needs the size (`Setup`: a
    /// function of the words it reads and of `key.clock`, nothing else). Default: compute it. An implementation may keep
    /// the value under `key` AND the state `f` reads (block, overlays, the mirror's identity), for as long as that state and
    /// clock stand, and must not keep it if a read of `f` missed; `f` itself reads, so a hit reads nothing (the clock is
    /// read by the caller, outside `f`, hit or not).
    fn memo(&self, _key: MemoKey, f: &dyn Fn() -> Option<Setup>) -> Option<Setup> {
        f()
    }
}

/// What `State::memo` is asked for: the pool (hub, id), the direction (`from` = index of the input token) and the block
/// timestamp the quote runs at (prices expire against it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemoKey {
    pub hub: Address,
    pub id: B256,
    pub from: u8,
    pub clock: u64,
}

/// The ladder at one state and TideFi's balance of the output token (opaque; `Copy`).
#[derive(Clone, Copy)]
pub struct Setup {
    lad: Lad,
    bal: U256,
}

/// `address` is the hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1].
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// TideFiAggregatorHook (verified source). Its swaps fill on TideFi: proxy (`tidefi()`), implementation IMPL, which prices
/// through the engine ENGINE (both unverified; this model is their bytecode's quote path, so any other code -> None).
const HOOK: Address = address!("73036032c3e81b1262c8bfbb29fc1383a76de888");
const IMPL: Address = address!("478f8bc3856a1459eec2c7ca585de16a30354b8f");
const ENGINE: Address = address!("58acb792ba595547838a34185fb770d38abd3311");
const IMPL_SLOT: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
const ENGINE_SLOT: U256 = uint!(0x8407f2815baf39a6baa6749ab2114f821a7ddef60ebfcc9f5b752fde72184a00_U256); // ERC-7201 "TideFi.engine"
const OZ_ERC20: U256 = uint!(0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00_U256);
const E18: U256 = uint!(1000000000000000000_U256);
const MIN_PRICE: U256 = uint!(10000_U256);
/// The engine's words 1 and 2 of the hook: keccak(hook, 1) and keccak(hook, 2) (checked against `mapkey` in the tests).
const HOOK_S1: U256 = uint!(0x903b3e53908601a5b139e7b25a88ea444cce1bb8f1573f3e2ea5be0fe9048ef6_U256);
const HOOK_S2: U256 = uint!(0x3bfe9f480e90e839fb954cc55ddc7b2f5729ec5e2e21252f946eb9933777056e_U256);

/// The TideFi proxy and, per token, the base of its balance mapping (TideFi's balance of the output caps the fill).
pub struct Params {
    pub tidefi: Address,
    pub base: [U256; 2],
    keys: Box<Keys>,
}

/// The storage keys one pool's calls read, hashed once (by `params`) instead of in every call, with what they were made
/// from: a call with another pool or another `Params` field hashes its own.
struct Keys {
    id: B256,
    tokens: [Address; 2],
    tidefi: Address,
    base: [U256; 2],
    slot0: U256,
    /// per token: the engine's words 6 (ladder), 7 (prices) and 8 (recent volume; 8 + 1, 8 + 2 follow it)
    tok: [[U256; 3]; 2],
    /// TideFi's balance word in each token
    bal: [U256; 2],
}

impl Keys {
    fn new(tidefi: Address, base: [U256; 2], id: B256, tokens: [Address; 2]) -> Keys {
        let t = |a: Address| [6, 7, 8].map(|n| mapkey(au(a), U256::from(n)));
        Keys { id, tokens, tidefi, base, slot0: mapkey(U256::from_be_bytes(id.0), U256::from(6)), tok: tokens.map(t), bal: [mapkey(au(tidefi), base[0]), mapkey(au(tidefi), base[1])] }
    }
}

fn mapkey(k: U256, base: U256) -> U256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&k.to_be_bytes::<32>());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn au(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn bits(v: U256, off: usize, n: usize) -> U256 {
    (v >> off) & (U256::MAX >> (256 - n))
}

fn word(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

fn view(s: &dyn State, to: Address, sig: &str, arg: Option<U256>) -> Option<Vec<u8>> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    if let Some(a) = arg {
        d.extend_from_slice(&a.to_be_bytes::<32>());
    }
    s.call(to, &d)
}

/// The token's balance mapping base, found where both TideFi's and the PoolManager's balances sit (OZ v5 namespace, 0..63).
fn bal_base(s: &dyn State, token: Address, t: Address, pm: Address) -> Option<U256> {
    let bal = |h: Address| word(&view(s, token, "balanceOf(address)", Some(au(h)))?, 0);
    let (bt, bp) = (bal(t)?, bal(pm)?);
    if bt.is_zero() && bp.is_zero() {
        return None;
    }
    std::iter::once(OZ_ERC20)
        .chain((0..64u8).map(U256::from))
        .find(|&b| rd(s, token, mapkey(au(t), b)) == bt && rd(s, token, mapkey(au(pm), b)) == bp)
}

/// Hook pools only: the hook's own manager is `hub`, `poolKeyOf(id)` = (tokens, fee 0, spacing 1, hook), TideFi runs IMPL
/// with engine ENGINE, and both tokens keep balances in a plain mapping.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.address != HOOK || p.tokens.len() != 2 {
        return None;
    }
    let a = |d: &[u8], i: usize| word(d, i).filter(|w| w.bit_len() <= 160).map(|w| Address::from_word(w.into()));
    if a(&view(s, HOOK, "poolManager()", None)?, 0)? != p.hub {
        return None;
    }
    let t = a(&view(s, HOOK, "tidefi()", None)?, 0)?;
    let k = view(s, HOOK, "poolKeyOf(bytes32)", Some(U256::from_be_bytes(p.id.0)))?;
    let key = (a(&k, 0)?, a(&k, 1)?, word(&k, 2)?, word(&k, 3)?, a(&k, 4)?);
    if key != (p.tokens[0], p.tokens[1], U256::ZERO, U256::ONE, HOOK) || rd(s, t, IMPL_SLOT) != au(IMPL) || rd(s, t, ENGINE_SLOT) != au(ENGINE) {
        return None;
    }
    let base = [bal_base(s, p.tokens[0], t, p.hub)?, bal_base(s, p.tokens[1], t, p.hub)?];
    Some(Params { tidefi: t, base, keys: Box::new(Keys::new(t, base, p.id, [p.tokens[0], p.tokens[1]])) })
}

fn mul(a: U256, b: U256) -> Option<U256> {
    a.checked_mul(b)
}

fn wmul(a: U256, b: U256) -> Option<U256> {
    Some(mul(a, b)? / E18)
}

/// a * 1e18 / b, reverting on overflow or b = 0.
fn wdiv(a: U256, b: U256) -> Option<U256> {
    mul(a, E18)?.checked_div(b)
}

/// IEEE-754 binary32 -> 1e18 fixed point: floor(m * 1e18 * 2^(e - 150)); negative, inf and NaN revert.
fn f32w(f: u32) -> Option<U256> {
    let (e, m) = (f >> 23 & 0xff, f & 0x7f_ffff);
    if f >> 31 != 0 || e == 0xff {
        return None;
    }
    let (m, k) = if e == 0 { (m, -149) } else { (m | 0x80_0000, e as i32 - 150) };
    let w = m as u128 * 1_000_000_000_000_000_000; // < 2^84
    Some(if k >= 0 { U256::from(w) << k as usize } else { U256::from(w.checked_shr(-k as u32).unwrap_or(0)) })
}

/// The part of a token's recent volume the quote uses (`n` = 1: the input's w1, 0: the output's w0), decayed linearly to the
/// engine's ms clock `s5` over the half-life field of its price word `px`. The engine decays both words and reverts when
/// either overflows, so the other one is read and checked too (not divided) once the volume has decayed.
fn decay(s: &dyn State, px: U256, k: U256, s5: u64, n: usize) -> Option<U256> {
    let last = rd(s, ENGINE, k + U256::from(2)).as_limbs()[0];
    if s5 <= last {
        return Some(rd(s, ENGINE, k + U256::from(n)));
    }
    let dts = U256::from((s5 - last) as u128 * 1_000_000_000_000_000); // (s5 - last) 1e36 / 1e21
    let hl = f32w(f32at(&px, 64))?;
    let f = if dts < hl { wdiv(hl - dts, hl)? } else { U256::ZERO };
    let (w, o) = (rd(s, ENGINE, k + U256::from(n)), rd(s, ENGINE, k + U256::from(1 - n)));
    mul(mul(o, E18)?, f)?;
    Some(wmul(mul(w, E18)?, f)? / E18)
}

enum Next {
    Again,
    Trade,
    End,
}

/// The engine's ladder: 8 tiers a side; tier t of the input side has capacity sizeIn * cfgIn byte (2t+1) and multiplies
/// the bid by (1 - spreadIn * byte (2t) / 255); the output side uses bytes 16+2t, 17+2t and multiplies the ask up.
#[derive(Clone, Copy)]
struct Lad {
    cfg: [[u8; 16]; 2],
    sp: [U256; 2],
    sz: [U256; 2],
    cap: [U256; 2],
    px: [U256; 2],
    acc: [U256; 2],
    tier: [usize; 2],
}

impl Lad {
    fn byte(&self, side: usize, t: usize, n: usize) -> U256 {
        U256::from(self.cfg[side][2 * t + n])
    }

    fn price(&self, side: usize, t: usize) -> Option<U256> {
        let d = self.byte(side, t, 0) * self.sp[side] / U256::from(255);
        wmul(self.px[side], if side == 0 { E18.checked_sub(d)? } else { E18.checked_add(d)? })
    }

    fn set(&mut self, side: usize) -> Option<()> {
        let t = self.tier[side];
        self.cap[side] = mul(self.byte(side, t, 1), self.sz[side])?;
        self.px[side] = self.price(side, t)?;
        Some(())
    }

    fn prep(&mut self) -> Option<Next> {
        for side in 0..2 {
            if self.cap[side].is_zero() {
                self.tier[side] += 1;
                if self.tier[side] >= 8 {
                    return Some(Next::End);
                }
                self.set(side)?;
                return Some(Next::Again);
            }
        }
        if self.px[0] < MIN_PRICE || self.px[1] < MIN_PRICE {
            return None;
        }
        for side in 0..2 {
            if !self.acc[side].is_zero() {
                let m = self.cap[side].min(self.acc[side]);
                self.cap[side] -= m;
                self.acc[side] -= m;
                return Some(Next::Again);
            }
        }
        Some(Next::Trade)
    }
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// The f32 at bit `off` (a multiple of 32) of a word.
fn f32at(v: &U256, off: usize) -> u32 {
    (v.as_limbs()[off / 64] >> (off % 64)) as u32
}

/// The engine's ladder for tokens[i] -> tokens[j] at this state, and TideFi's balance of tokens[j] (reverts as the engine's
/// quote does before its loop). Reads only what the answer depends on, the cheapest check first.
fn setup(k: &Keys, s: &dyn State, pool: &Pool, i: usize, j: usize, now: u64) -> Option<Setup> {
    let (pi, po) = (rd(s, ENGINE, k.tok[i][1]), rd(s, ENGINE, k.tok[j][1]));
    if [pi, po].iter().any(|p| u64::from(f32at(p, 128)) <= now || f32at(p, 160) == 0) {
        return None;
    }
    let (ci, co) = (rd(s, ENGINE, k.tok[i][0]), rd(s, ENGINE, k.tok[j][0]));
    let s5 = rd(s, ENGINE, U256::from(5)).as_limbs()[0];
    let acc = [decay(s, pi, k.tok[i][2], s5, 1)?, decay(s, po, k.tok[j][2], s5, 0)?];
    let (spi, spo) = (f32w(f32at(&pi, 160))?, f32w(f32at(&po, 160))?);
    let extra = if rd(s, ENGINE, HOOK_S1).as_limbs()[0] as u8 == 0 { rd(s, ENGINE, HOOK_S2) } else { U256::ZERO };
    let h = mul(extra, E18)? / uint!(2000000000000000000_U256);
    let pin = wmul(f32w(f32at(&pi, 224))?, E18.checked_sub(h)?)?;
    let pout = wmul(f32w(f32at(&po, 224))?, E18.checked_add(h)?)?;
    let sz = [f32w(f32at(&pi, 192))? / E18, f32w(f32at(&po, 192))? / E18];
    let half = |w: U256, side: usize| -> [u8; 16] { w.to_be_bytes::<32>()[16 * side..16 * side + 16].try_into().unwrap() };
    let mut lad = Lad { cfg: [half(ci, 0), half(co, 1)], sp: [spi, spo], sz, cap: [U256::ZERO; 2], px: [pin, pout], acc, tier: [0; 2] };
    lad.px = [lad.price(0, 0)?, lad.price(1, 0)?];
    lad.cap = [mul(lad.byte(0, 0, 1), sz[0])?, mul(lad.byte(1, 0, 1), sz[1])?];
    // Pre-drain recent volume (`acc`) and empty leading tiers once inside the memoized `Setup`
    // (only committing `Next::Again` steps preserves exact error/boundary behavior for `slope(0)`).
    loop {
        let mut next = lad;
        match next.prep() {
            Some(Next::Again) => lad = next,
            _ => break,
        }
    }
    Some(Setup { lad, bal: rd(s, pool.tokens[j], k.bal[j]) })
}

impl Lad {
    /// One trade step of the engine's loop at the current tiers with rin, rout left: (input taken, output paid).
    fn step(&mut self, rin: U256, rout: U256) -> Option<(U256, U256)> {
        let (bid, ask) = (self.px[0], self.px[1]);
        let mut cin = self.cap[0].min(rin);
        // Preserve exact EVM overflow checks on `cin * 1e18 * bid` while avoiding the redundant `/ 1e18 / 1e18` pair.
        mul(mul(cin, E18)?, bid)?;
        let vin = cin * bid / E18;
        let cout = self.cap[1].min(rout);
        mul(mul(cout, E18)?, ask)?;
        let vout = cout * ask / E18;
        let out = if vin < vout {
            mul(mul(vin, E18)?, E18)?;
            (vin * E18).checked_div(ask)?
        } else {
            if vout < vin {
                mul(mul(vout, E18)?, E18)?;
                cin = (vout * E18).checked_div(bid)?;
            }
            cout
        };
        if cin > self.cap[0] || cin > rin || out > self.cap[1] || out > rout {
            return None;
        }
        (self.cap[0], self.cap[1]) = (self.cap[0] - cin, self.cap[1] - out);
        Some((cin, out))
    }
}

/// The engine's quote(tokenIn, tokenOut, x, bal, limit = max, caller = hook): (filled in, out, rate of the next unit).
fn engine(mut l: Lad, x: U256, bal: U256) -> Option<(U256, U256, f64)> {
    let (mut rin, mut rout) = (x, bal);
    while !rin.is_zero() && !rout.is_zero() {
        match l.prep()? {
            Next::Again => continue,
            Next::End => break,
            Next::Trade => {}
        }
        let (cin, out) = l.step(rin, rout)?;
        (rin, rout) = (rin - cin, rout - out);
    }
    let (ain, aout) = (x - rin, bal - rout);
    let rate = loop {
        if rout.is_zero() {
            break 0.0;
        }
        match l.prep() {
            Some(Next::Again) => continue,
            Some(Next::Trade) => break f64_of(l.px[0]) / f64_of(l.px[1]),
            _ => break 0.0,
        }
    };
    Some(if ain.is_zero() || aout.is_zero() { (U256::ZERO, U256::ZERO, rate) } else { (ain, aout, rate) })
}

/// The ladder of tokens[i] -> tokens[j] and TideFi's balance of tokens[j], after the hook's and TideFi's checks.
fn start(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Lad, U256)> {
    if i > 1 || j > 1 || i == j || pool.address != HOOK || pool.tokens.len() != 2 {
        return None;
    }
    let own;
    let k = if p.keys.id == pool.id && p.keys.tokens[..] == pool.tokens[..] && p.keys.tidefi == p.tidefi && p.keys.base == p.base {
        &*p.keys
    } else {
        own = Keys::new(p.tidefi, p.base, pool.id, [pool.tokens[0], pool.tokens[1]]);
        &own
    };
    let t = p.tidefi;
    if rd(s, t, IMPL_SLOT) != au(IMPL) || rd(s, t, ENGINE_SLOT) != au(ENGINE) {
        return None;
    }
    let s0 = rd(s, pool.hub, k.slot0);
    let pf = bits(s0, 184 + 12 * i, 12);
    if bits(s0, 0, 160).is_zero() || !pf.is_zero() || pool.tokens[i] == pool.tokens[j] {
        return None;
    }
    let now = s.timestamp();
    let z = s.memo(MemoKey { hub: pool.hub, id: pool.id, from: i as u8, clock: now }, &|| setup(k, s, pool, i, j, now))?;
    Some((z.lad, z.bal))
}

/// (output, rate of the next unit). Reverts (None): another hook, TideFi upgraded or re-pointed, pool uninitialized, a
/// protocol fee set (its recipient needs external calls), x = 0 or >= 2^127, a partial fill (the hook's PartialFill), any
/// engine revert (expired price, bad float, overflow), output >= 2^127.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, f64)> {
    if x.bit_len() > 127 {
        return None;
    }
    let (l, bal) = start(p, s, pool, i, j)?;
    let (ain, out, rate) = engine(l, x, bal)?;
    (ain == x && out.bit_len() <= 127).then_some((out, rate))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` through the hook. Reads only storage: TideFi's two pointers,
/// the PoolManager's slot0, the engine's words (callers 1/2, clock 5, per token 6/7/8), the output token's balance of
/// TideFi; block timestamp. Assumes the executor's transaction pays no priority fee (else the engine adds a gas-tier fee).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if x.is_zero() {
        return None;
    }
    eval(p, s, pool, i, j, x).map(|r| r.0)
}

/// Marginal rate (output units per input unit) of the next unit after x: bid / ask of the tiers reached, after recent
/// volume. Non-increasing in x (bids fall, asks rise tier by tier), so it bounds every later rate.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x).map(|r| r.1)
}

/// Output and local marginal rate from the same ladder walk (eliminates finite-difference quotes in the solver).
pub fn local(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    if x.is_zero() {
        return None;
    }
    let (out, rate) = eval(p, s, pool, i, j, x)?;
    Some((out, rate, f64::NAN))
}

/// U256 -> f64 rounded down (up): the top 53 bits, exact, times a power of two (plus one unit of them if bits were cut).
fn fdn(x: U256) -> f64 {
    let k = x.bit_len().saturating_sub(53);
    (x >> k).to::<u64>() as f64 * pow2(k)
}

fn fup(x: U256) -> f64 {
    let k = x.bit_len().saturating_sub(53);
    let m = x >> k;
    (m.to::<u64>() + u64::from(x != m << k)) as f64 * pow2(k)
}

/// 2^k, k < 1000, exactly (the exponent field).
fn pow2(k: usize) -> f64 {
    f64::from_bits((1023 + k as u64) << 52)
}

/// True when every exact-input swap `i -> j` is proven to revert in this state and timestamp:
/// verified TideFi proxy/engine pointers and PoolManager slot0 hold, and either an oracle price has expired
/// (`expiry <= now`), a spread is zero, or TideFi holds zero output token.
pub fn reverts_all(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> bool {
    if i > 1 || j > 1 || i == j || pool.address != HOOK || pool.tokens.len() != 2 {
        return false;
    }
    let own;
    let k = if p.keys.id == pool.id && p.keys.tokens[..] == pool.tokens[..] && p.keys.tidefi == p.tidefi && p.keys.base == p.base {
        &*p.keys
    } else {
        own = Keys::new(p.tidefi, p.base, pool.id, [pool.tokens[0], pool.tokens[1]]);
        &own
    };
    let t = p.tidefi;
    if rd(s, t, IMPL_SLOT) != au(IMPL) || rd(s, t, ENGINE_SLOT) != au(ENGINE) {
        return false;
    }
    let s0 = rd(s, pool.hub, k.slot0);
    let pf = bits(s0, 184 + 12 * i, 12);
    if bits(s0, 0, 160).is_zero() || !pf.is_zero() || pool.tokens[i] == pool.tokens[j] {
        return false;
    }
    let now = s.timestamp();
    let (pi, po) = (rd(s, ENGINE, k.tok[i][1]), rd(s, ENGINE, k.tok[j][1]));
    if [pi, po].iter().any(|w| u64::from(f32at(w, 128)) <= now || f32at(w, 160) == 0) {
        return true;
    }
    rd(s, pool.tokens[j], k.bal[j]).is_zero()
}

/// Proven output cap for swaps paying token `j`: 0 when proven to revert for all inputs at this and any later timestamp
/// (`expiry <= now`, zero spread, or zero balance), else TideFi's output token balance (under verified proxy/engine/slot0).
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    if j > 1 || pool.address != HOOK || pool.tokens.len() != 2 {
        return None;
    }
    let i = 1 - j;
    let own;
    let k = if p.keys.id == pool.id && p.keys.tokens[..] == pool.tokens[..] && p.keys.tidefi == p.tidefi && p.keys.base == p.base {
        &*p.keys
    } else {
        own = Keys::new(p.tidefi, p.base, pool.id, [pool.tokens[0], pool.tokens[1]]);
        &own
    };
    let t = p.tidefi;
    if rd(s, t, IMPL_SLOT) != au(IMPL) || rd(s, t, ENGINE_SLOT) != au(ENGINE) {
        return None;
    }
    let s0 = rd(s, pool.hub, k.slot0);
    let pf = bits(s0, 184 + 12 * i, 12);
    if bits(s0, 0, 160).is_zero() || !pf.is_zero() || pool.tokens[i] == pool.tokens[j] {
        return None;
    }
    let now = s.timestamp();
    let (pi, po) = (rd(s, ENGINE, k.tok[i][1]), rd(s, ENGINE, k.tok[j][1]));
    if [pi, po].iter().any(|w| u64::from(f32at(w, 128)) <= now || f32at(w, 160) == 0) {
        return Some(U256::ZERO);
    }
    Some(rd(s, pool.tokens[j], k.bal[j]))
}

/// The engine's walk for an unlimited input: one piece [rate, 0, cap] per trade step, cap = its full output K, rate =
/// max(bid / ask, K / z), both rounded up, z = the step's input if it pays by input, else w = floor(floor(K ask / 1e18) 1e18
/// / bid). Every quote is a prefix of this walk: full steps, then a last step taking all that is left. A step paying by
/// input pays floor(floor(z bid / 1e18) 1e18 / ask) <= z bid / ask of what it takes and at most K (floors are monotone); one
/// paying its output in full pays K and takes w, or all that is left when that is >= ceil(vout 1e18 / bid) >= w: so every
/// step pays at most min(rate z, K) of its share z of x. A final sub-unit dust step with z = 0 (remaining output worth < 1
/// input unit) is folded into the constant offset `c0` (rounded up) rather than dropping the bound. Ends where every larger
/// input reverts (last tier, a price under the floor, no inventory left). None: as `quote` for every input, a full step
/// that reverts (a part of it may not), nothing to trade.
fn walk(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    let (mut l, mut rout) = start(p, s, pool, i, j)?;
    let (mut c0, mut v) = (0.0f64, vec![]);
    while !rout.is_zero() {
        match l.prep() {
            Some(Next::Again) => continue,
            Some(Next::Trade) => {}
            _ => break,
        }
        let (bid, ask, cout) = (l.px[0], l.px[1], l.cap[1].min(rout));
        let (cin, out) = l.step(U256::MAX, rout)?;
        if out.is_zero() {
            if cin.is_zero() {
                return None;
            }
            continue;
        }
        let z = if out == cout { wdiv(mul(wmul(mul(out, E18)?, ask)? / E18, E18)?, bid)? / E18 } else { cin };
        rout -= out;
        if z.is_zero() {
            c0 = (c0 + fup(out)).next_up();
        } else {
            v.push([(fup(bid) / fdn(ask)).next_up().max((fup(out) / fdn(z)).next_up()), 0.0, fup(out)]);
        }
    }
    (!v.is_empty()).then_some((c0, v))
}

/// The swap as SwapSegments (profitability.rs; `ports::segments`), as [input_start, input_end, output_start, p, q]: one
/// affine segment per trade step of `walk`'s ladder, rate bid / ask, width the step's exact full input, chained from
/// (0, 0); the exact (input, output) at each step's end; per step [start input, rate, bound, under]. A step pays within
/// 1e18 / ask + 1 of rate z for its share z (the value's floor and the output's), both ways; a last step that takes all
/// that is left while its value equals its full output's pays that output for up to 1e18 / bid + 2 input more (the next
/// rate, at most this one's, on it); summed over the steps so far: 2 1e18 / ask + 3 rate + 2 each. A step paying output
/// for no input (dust) adds that output to the under side of every later one. `complete`: every larger input reverts
/// (as `walk` ends), false where a full step reverts (a part of it may not). Reads what `quote` reads (the clock too).
pub fn segments(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Vec<[f64; 5]>, Vec<(U256, U256)>, bool, Vec<[f64; 4]>)> {
    let (mut l, mut rout) = start(p, s, pool, i, j)?;
    let lim = (U256::ONE << 127usize) - U256::ONE;
    let (mut xin, mut xout, mut y, mut b, mut un, mut complete) = (U256::ZERO, U256::ZERO, 0.0f64, 0.0f64, 0.0f64, true);
    let (mut segs, mut ends, mut at) = (vec![], vec![], vec![]);
    while !rout.is_zero() && xin < lim {
        match l.prep() {
            Some(Next::Again) => continue,
            Some(Next::Trade) => {}
            _ => break,
        }
        let (bid, ask) = (l.px[0], l.px[1]);
        let Some((cin, out)) = l.step(lim - xin, rout) else {
            complete = false;
            break;
        };
        if (xout + out).bit_len() > 127 {
            complete = false;
            break;
        }
        rout -= out;
        if cin.is_zero() {
            if out.is_zero() {
                return None;
            }
            (xout, un) = (xout + out, un + fup(out));
            continue;
        }
        let (r, x0) = (f64_of(bid) / f64_of(ask), f64_of(xin));
        b += 2e18 / f64_of(ask) + 3.0 * r + 2.0;
        at.push([x0, r, b, b + un]);
        (xin, xout) = (xin + cin, xout + out);
        segs.push([x0, f64_of(xin), y, r, 0.0]);
        y += r * (f64_of(xin) - x0);
        ends.push((xin, xout));
    }
    (!segs.is_empty()).then_some((segs, ends, complete, at))
}

/// The walk's pieces as one curve: the best split of x over them is at most c0 + r x (r = the largest rate) and at most
/// c0 plus the sum of the caps. No curvature: the first piece pays r x exactly up to its cap, so r x / (1 + b x) with
/// b > 0 lies under it unless r rises above the best rate; the tables seen are flat to 1e-4 over their whole depth, so
/// the cap carries the bound.
fn hull(c0: f64, v: &[[f64; 3]]) -> (f64, f64, f64, f64) {
    (c0, v.iter().fold(0f64, |a, p| a.max(p[0])), 0.0, v.iter().fold(c0, |a, p| (a + p[2]).next_up()))
}

/// The walk's pieces as the engine's M2-PROOF E12 output pieces [r, q, k]: the first `n` steps one piece each, the rest in
/// groups of 2, 4, 8, ... (the group's largest rate, its caps summed up), q = 0 (each step pays linearly).
fn group(v: &[[f64; 3]], n: usize) -> Vec<[f64; 3]> {
    let (mut out, mut at, mut size) = (vec![], 0, 1);
    while at < v.len() {
        let g = &v[at..(at + size).min(v.len())];
        out.push([g.iter().fold(0f64, |a, p| a.max(p[0])), 0.0, g.iter().fold(0f64, |a, p| (a + p[2]).next_up())]);
        at += g.len();
        if out.len() >= n {
            size *= 2;
        }
    }
    out
}

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input x, as (c, r, b, k) (`hull` of
/// `walk`). Reads what `quote` reads; a missed read voids it through the caller's flag. None as `walk`.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    walk(p, s, pool, i, j).map(|(c0, v)| hull(c0, &v))
}

/// Output pieces [r, q, k]: the output is at most the sum over pieces of min(r z / (1 + r q z), k) for the best split of x
/// into shares z (`group` of `walk`). None when a non-zero dust offset `c0` is needed (use `shape` which carries `c0`).
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    walk(p, s, pool, i, j).filter(|(c0, _)| *c0 == 0.0).map(|(_, v)| group(&v, n))
}

/// `curve` and `pieces` from one walk (`curve.0` holds any dust constant offset for both the curve and the pieces).
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    walk(p, s, pool, i, j).map(|(c0, v)| (hull(c0, &v), Some(group(&v, n))))
}
