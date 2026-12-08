use alloy_primitives::{Address, B256, I256, U256, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); only `params` uses it
    fn number(&self) -> u64; // L2 block number
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a tick bitmap). The engine answers words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        self.slot(a, B256::from(mapkey(word(k), base)))
    }
}

/// `address` is the hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1].
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const E6: U256 = uint!(1000000_U256);
const ONE: U256 = U256::ONE;
/// Constants the hook's afterSwap code uses, also served by its views 0x7dc63812, 0x1a9904ab, 0x3b7ca36a.
const BPS: u64 = 10_000;
const HALF_BPS: u64 = 20_000;
const MAX_RATE: u64 = 9_900;
const K: [U256; 19] = [
    uint!(0xfff97272373d413259a46990580e213a_U256),
    uint!(0xfff2e50f5f656932ef12357cf3c7fdcc_U256),
    uint!(0xffe5caca7e10e4e61c3624eaa0941cd0_U256),
    uint!(0xffcb9843d60f6159c9db58835c926644_U256),
    uint!(0xff973b41fa98c081472e6896dfb254c0_U256),
    uint!(0xff2ea16466c96a3843ec78b326b52861_U256),
    uint!(0xfe5dee046a99a2a811c461f1969c3053_U256),
    uint!(0xfcbe86c7900a88aedcffc83b479aa3a4_U256),
    uint!(0xf987a7253ac413176f2b074cf7815e54_U256),
    uint!(0xf3392b0822b70005940c7a398e4b70f3_U256),
    uint!(0xe7159475a2c29b7443b29c7fa6e889d9_U256),
    uint!(0xd097f3bdfd2022b8845ad8f792aa5825_U256),
    uint!(0xa9f746462d870fdf8a65dc1f90e061e5_U256),
    uint!(0x70d869a156d2a1b890bb3df62baf32f7_U256),
    uint!(0x31be135f97d08fd981231505542fcfa6_U256),
    uint!(0x9aa508b5b7a84e1c677de54f3e99bc9_U256),
    uint!(0x5d6af8dedb81196699c329225ee604_U256),
    uint!(0x2216e584f5fa1ea926041bedfe98_U256),
    uint!(0x48a170391f7dc42444e8fa2_U256),
];

fn mask(bits: usize) -> U256 {
    U256::MAX >> (256 - bits)
}

fn lo(x: U256) -> u128 {
    let l = x.as_limbs();
    (l[1] as u128) << 64 | l[0] as u128
}

fn s24(x: U256) -> i32 {
    ((lo(x) as u32) << 8) as i32 >> 8
}

fn word(k: i64) -> U256 {
    if k < 0 { U256::MAX - U256::from((-k - 1) as u64) } else { U256::from(k as u64) }
}

fn mapkey(k: U256, base: U256) -> U256 {
    U256::from_be_bytes(keccak256([k.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat()).0)
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

/// TickMath.getSqrtPriceAtTick.
fn sqrt_at(tick: i32) -> U256 {
    let a = tick.unsigned_abs();
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { ONE << 128usize };
    for (i, c) in K.iter().enumerate() {
        if a & (2 << i) != 0 {
            r = (r * c) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    (r >> 32usize) + U256::from(((r & U256::from(u32::MAX)) != U256::ZERO) as u8)
}

/// TickMath.getTickAtSqrtPrice (None where it reverts).
fn tick_at(sqrt: U256) -> Option<i32> {
    if sqrt < MIN_SQRT || sqrt >= MAX_SQRT {
        return None;
    }
    let price = sqrt << 32usize;
    let msb = price.bit_len() - 1;
    let mut r = if msb >= 128 { price >> (msb - 127) } else { price << (127 - msb) };
    let mut log2 = (I256::try_from(msb as i64).ok()? - I256::try_from(128).ok()?).wrapping_shl(64).into_raw();
    for sh in (50..=63usize).rev() {
        r = (r * r) >> 127usize;
        let f = r >> 128usize;
        log2 |= f << sh;
        if sh > 50 {
            r >>= f.as_limbs()[0] as usize;
        }
    }
    let l = I256::from_raw(log2).wrapping_mul(I256::from_raw(uint!(255738958999603826347141_U256)));
    let t = |c: I256| s24(c.asr(128).into_raw());
    let low = t(l.wrapping_sub(I256::from_raw(uint!(3402992956809132418596140100660247210_U256))));
    let hi = t(l.wrapping_add(I256::from_raw(uint!(291339464771989622907027621153398088495_U256))));
    Some(if low == hi || sqrt_at(hi) > sqrt { low } else { hi })
}

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let q = p / Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    let rem = a.widening_mul::<256, 4, 512, 8>(b) % Uint::<512, 8>::from(d);
    if rem.is_zero() { Some(r) } else { r.checked_add(ONE) }
}

fn div_up(a: U256, b: U256) -> U256 {
    a / b + U256::from((!(a % b).is_zero()) as u8)
}

fn amount0(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    if a.is_zero() {
        return None;
    }
    let (n1, n2) = (l << 96usize, b - a);
    Some(if up { div_up(muldiv_up(n1, n2, b)?, a) } else { muldiv(n1, n2, b)? / a })
}

fn amount1(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    let q = ONE << 96usize;
    if up { muldiv_up(l, b - a, q) } else { muldiv(l, b - a, q) }
}

fn next_from_input(p: U256, l: U256, x: U256, zf: bool) -> Option<U256> {
    if x.is_zero() {
        return Some(p);
    }
    if zf {
        let n1 = l << 96usize;
        if let Some(prod) = x.checked_mul(p)
            && let Some(den) = n1.checked_add(prod)
        {
            return muldiv_up(n1, p, den);
        }
        Some(div_up(n1, (n1 / p).checked_add(x)?))
    } else {
        let q = if x <= mask(160) { (x << 96usize) / l } else { muldiv(x, ONE << 96usize, l)? };
        let r = p.checked_add(q)?;
        (r <= mask(160)).then_some(r)
    }
}

/// SwapMath.computeSwapStep, exact input: (next price, amount in, amount out, fee amount).
fn step(cur: U256, tgt: U256, l: U256, rem: U256, fee: u32) -> Option<(U256, U256, U256, U256)> {
    let zf = cur >= tgt;
    let less = muldiv(rem, U256::from(1_000_000 - fee), E6)?;
    let full_in = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let reached = less >= full_in;
    let next = if reached { tgt } else { next_from_input(cur, l, less, zf)? };
    let ain = if reached { full_in } else { less };
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    let fa = if !reached { rem - ain } else if fee == 1_000_000 { ain } else { muldiv_up(ain, U256::from(fee), U256::from(1_000_000 - fee))? };
    Some((next, ain, aout, fa))
}

/// Pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// Learned once: the key's tick spacing (the key is not stored anywhere: found as the one whose hash is the pool id).
pub struct Params {
    pub ts: i32,
}

struct W<'a> {
    s: &'a dyn State,
    pm: Address,
    ts: i32,
    base: U256,
    st: St,
    pr: u32,
    lp: u32,
}

impl<'a> W<'a> {
    fn new(p: &Params, s: &'a dyn State, pool: &Pool) -> W<'a> {
        let base = mapkey(U256::from_be_bytes(pool.id.0), U256::from(6u8));
        let s0 = rd(s, pool.hub, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, pool.hub, base + U256::from(3u8)) & mask(128) };
        W { s, pm: pool.hub, ts: p.ts, base, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() }
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let ts = self.ts;
        let mut c = tick.div_euclid(ts);
        if !lte {
            c += 1;
        }
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.s.word(self.pm, self.base + U256::from(5u8), wp as i64);
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { ((c - bp as i32) * ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * ts, true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { ((c + (255 - bp as i32)) * ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * ts, true) }
        }
    }

    /// Pool.swap for exact input `x` with LP fee `lp`, on `st` (updated). Returns (amount out, unspent input, swap fee).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity to the price where the
    /// next unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, lp: u32, probe: bool) -> Option<(U256, U256, u32)> {
        if st.sqrt.is_zero() || lp > 1_000_000 || (x.is_zero() && !probe) || x.bit_len() > 127 {
            return None;
        }
        let pr = if zf { self.pr & 0xfff } else { self.pr >> 12 };
        let fee = if pr == 0 { lp } else { pr + lp - (pr as u64 * lp as u64 / 1_000_000) as u32 };
        let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
        if (zf && limit >= st.sqrt) || (!zf && limit <= st.sqrt) {
            return None;
        }
        let (mut rem, mut out) = (x, U256::ZERO);
        for _ in 0..10_000 {
            if (rem.is_zero() && !(probe && st.liq.is_zero())) || st.sqrt == limit {
                break;
            }
            let (nt, init) = self.next_tick(st.tick, zf);
            let nt = nt.clamp(MIN_TICK, MAX_TICK);
            let sn = sqrt_at(nt);
            let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
            let (np, ain, aout, fa) = step(st.sqrt, tgt, st.liq, rem, fee)?;
            rem = rem.checked_sub(ain + fa)?;
            out += aout;
            let started = st.sqrt;
            st.sqrt = np;
            if np == sn {
                if init {
                    let net = lo(rd(self.s, self.pm, mapkey(word(nt as i64), self.base + U256::from(4u8))) >> 128usize) as i128;
                    let d = if zf { -net } else { net };
                    st.liq = if d < 0 { st.liq.checked_sub(U256::from(d.unsigned_abs()))? } else { st.liq.checked_add(U256::from(d as u128))? };
                    if st.liq > mask(128) {
                        return None;
                    }
                }
                st.tick = if zf { nt - 1 } else { nt };
            } else if np != started {
                st.tick = tick_at(np)?;
            }
        }
        (out.bit_len() <= 127).then_some((out, rem, fee))
    }
}

fn key_hash(c: [Address; 3], fee: U256, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    k[12..32].copy_from_slice(c[0].as_slice());
    k[44..64].copy_from_slice(c[1].as_slice());
    k[92..96].copy_from_slice(&fee.to_be_bytes::<32>()[28..]);
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(c[2].as_slice());
    keccak256(k)
}

fn view(s: &dyn State, a: Address, sel: u32) -> Option<U256> {
    s.call(a, &sel.to_be_bytes()).filter(|d| d.len() >= 32).map(|d| U256::from_be_slice(&d[..32]))
}

fn view_addr(s: &dyn State, a: Address, sel: u32) -> Option<Address> {
    view(s, a, sel).filter(|w| w.bit_len() <= 160).map(|w| Address::from_word(w.into()))
}

/// The hook's per-pool record `pools[id]` (mapping at slot 0, four words: three recipients, five rates in bps, the window
/// `cold` + `warm` seconds from `start`, which currency is the token, a registered flag) and its budget word (mapping at
/// slot 2: low 128 bits the cap, high 128 bits the used part; no cap when the cap is 0).
struct Cfg {
    to: [Address; 3],
    rate: [u64; 5],
    cold: u64,
    warm: u64,
    start: u64,
    token0: bool,
    live: bool,
    cap: U256,
}

impl Cfg {
    fn new(s: &dyn State, hook: Address, id: B256) -> Cfg {
        let idw = U256::from_be_bytes(id.0);
        let b = mapkey(idw, U256::ZERO);
        let (w0, w1, w2, w3) = (rd(s, hook, b), rd(s, hook, b + U256::ONE), rd(s, hook, b + U256::from(2u8)), rd(s, hook, b + U256::from(3u8)));
        let a = |w: U256| Address::from_word(B256::from(w & mask(160)));
        let r = |sh: usize| ((w2 >> sh) & mask(16)).to::<u64>();
        Cfg {
            to: [a(w0), a(w1), a(w2)],
            rate: [r(160), r(176), r(192), r(208), r(224)],
            cold: (w3 & mask(32)).to(),
            warm: ((w3 >> 32usize) & mask(32)).to(),
            start: ((w3 >> 64usize) & mask(64)).to(),
            token0: (w3 >> 128usize) & mask(8) != U256::ZERO,
            live: (w3 >> 136usize) & mask(8) != U256::ZERO,
            cap: rd(s, hook, mapkey(idw, U256::from(2u8))),
        }
    }

    /// The extra fee (bps) of a purchase in the first seconds: `cold` seconds at the top rate, then a linear decay over `warm`
    /// seconds. Top rate = min(rate4, 9900 - rates 0..2 - ceil(rate3 / 2)). Every step is a checked one (None = panic).
    fn snipe(&self, now: u64) -> Option<u64> {
        let (top, cold, warm) = (self.rate[4], self.cold, self.warm);
        if top == 0 || warm == 0 {
            return Some(0);
        }
        let el = now.checked_sub(self.start)?;
        let end = cold + warm;
        if el >= end {
            return Some(0);
        }
        let room = MAX_RATE.checked_sub(self.rate[0])?.checked_sub(self.rate[1])?.checked_sub(self.rate[2])?.checked_sub((self.rate[3] + 1) >> 1)?;
        Some(if el > cold { (top * (end - el) / warm).min(room) } else { top.min(room) })
    }
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Recognised by what the hook serves, not by address: permission bits 0x2044 (beforeInitialize, afterSwap with a return
/// delta), poolManager() = the pool's hub, getHookPermissions() = exactly those three, the constants of its fee code
/// (10000, 20000, 9900), a factory whose hook() is this hook (the reward contract the hook notifies asks it), a registered
/// pool record. The key is not stored anywhere: its tick spacing is the one whose key hash is the pool id.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let h = p.address;
    let bits = ((h.0[18] as u16) << 8 | h.0[19] as u16) & 0x3fff;
    if bits != 0x2044 || p.tokens.len() != 2 || p.tokens[0] >= p.tokens[1] || view_addr(s, h, 0xdc4c90d3)? != p.hub {
        return None;
    }
    let perm = s.call(h, &0xc4e833ceu32.to_be_bytes())?;
    let ok = perm.len() == 14 * 32
        && (0..14).all(|k| (perm[32 * k..32 * k + 32] != [0u8; 32]) == matches!(k, 0 | 7 | 11))
        && view(s, h, 0x7dc63812)? == U256::from(BPS)
        && view(s, h, 0x1a9904ab)? == U256::from(HALF_BPS)
        && view(s, h, 0x3b7ca36a)? == U256::from(MAX_RATE)
        && view_addr(s, view_addr(s, h, 0xc45a0155)?, 0x7f5a7c7b)? == h;
    if !ok {
        return None;
    }
    if !Cfg::new(s, h, p.id).live {
        return None;
    }
    let s0 = rd(s, p.hub, mapkey(U256::from_be_bytes(p.id.0), U256::from(6u8)));
    let fee = (s0 >> 208usize) & mask(24);
    let c = [p.tokens[0], p.tokens[1], h];
    (1..=32767).find(|&t| key_hash(c, fee, t) == p.id).map(|ts| Params { ts })
}

/// (output, marginal-rate bound). Exact input `x` of tokens[i] through the pool (its LP and protocol fees), then afterSwap
/// takes from the output (the unspecified side), each a floor of the output `a`: rates 0..2 in bps of `a` to three
/// recipients, rate3 / 20000 of `a` to the reward contract, and on a purchase inside the start window `snipe` bps more, paid
/// with the second recipient's share. The rate3 share is capped by the pool's budget word (in ETH terms: converted at the
/// swap's own price on a purchase). The user's output is `a` less the sum.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let c = Cfg::new(s, pool.address, pool.id);
    let w = W::new(p, s, pool);
    let zf = i == 0;
    let buy = (j == 0) == c.token0;
    let snipe = if buy { c.snipe(s.timestamp())? } else { 0 };
    let part = |r: u64, d: u64, a: U256| (a * U256::from(r)) / U256::from(d);
    let out = if x.is_zero() {
        U256::ZERO
    } else {
        let mut st = w.st;
        let (a, rem, _) = w.walk(&mut st, zf, x, w.lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        let [f1, f2, f3] = [0, 1, 2].map(|k| part(c.rate[k], BPS, a));
        let mut f4 = part(c.rate[3], HALF_BPS, a);
        let extra = part(snipe, BPS, a);
        let lo_cap = c.cap & mask(128);
        if !f4.is_zero() && !lo_cap.is_zero() {
            let room = lo_cap.checked_sub(c.cap >> 128usize)?;
            let eth = if buy { f4 * x / a } else { f4 };
            if eth > room {
                f4 = if buy { f4 * room / eth } else { room };
            }
        }
        let total = f1 + f2 + f3 + f4 + extra;
        let paying = [(c.to[0], f1), (c.to[1], f2 + extra), (c.to[2], f3)];
        if paying.iter().any(|(t, v)| t.is_zero() && !v.is_zero()) {
            return None;
        }
        a.checked_sub(total)?
    };
    let slope = if !rate {
        0.0
    } else {
        let marg = |x: U256| {
            let mut st = w.st;
            let (_, _, fee) = w.walk(&mut st, zf, x, w.lp, true)?;
            let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
            Some(if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) })
        };
        let others = (c.rate[0] + c.rate[1] + c.rate[2] + snipe) as f64 / BPS as f64;
        let r4 = c.rate[3] as f64 / HALF_BPS as f64;
        if c.cap & mask(128) == U256::ZERO { marg(x)? * (1.0 - others - r4) } else { marg(x)? * (1.0 - others) + r4 * marg(U256::ZERO)? }
    };
    Some((out, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`, as the executor's swap (pay, swap at the extreme price limit,
/// take) ends. Reads State::slot only: PoolManager slot0, liquidity, tick bitmap words and ticks' net liquidity; the hook's
/// record of the pool (4 words at keccak(id . 0)), its budget word (keccak(id . 2)); the block timestamp (only a purchase
/// in the first `a + b` seconds after the pool's start reads it). None where the swap reverts or is not modelled: x = 0 or
/// >= 2^127, a partial fill, a clock before the start with the window enabled, rates that make the top rate underflow,
/// a budget spent past its cap, a fee owed to the zero address, fees above the output.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Upper bound of the marginal rate at every input >= x (the surcharge and the cap are what can raise it past the pool's
/// concave curve): at x = 0 the best rate.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}
