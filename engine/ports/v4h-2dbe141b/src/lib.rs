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
const DYNAMIC: u32 = 0x800000;
const MODULES: u64 = 5;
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

fn keccak2(a: [u8; 32], b: [u8; 32]) -> U256 {
    U256::from_be_bytes(keccak256([a, b].concat()).0)
}

fn mapkey(k: U256, base: U256) -> U256 {
    keccak2(k.to_be_bytes(), base.to_be_bytes())
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

/// The hook's mapping `n` (PoolId -> struct) and PoolManager's `pools` mapping (n = 6): the struct's first slot.
fn at(id: B256, n: u8) -> U256 {
    keccak2(id.0, U256::from(n).to_be_bytes())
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

/// An inner-pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// The PoolManager's view of one pool (PoolManager.swap on a hookless pool).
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
    fn new(s: &'a dyn State, pm: Address, id: B256, ts: i32) -> W<'a> {
        let base = at(id, 6);
        let s0 = rd(s, pm, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, pm, base + U256::from(3u8)) & mask(128) };
        W { s, pm, ts, base, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() }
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

    /// Pool.swap for exact input `x` at the pool's own LP fee, on `st` (updated). Returns (amount out, unspent input, swap fee).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity to the price where the next
    /// unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, probe: bool) -> Option<(U256, U256, u32)> {
        if st.sqrt.is_zero() || self.lp > 1_000_000 || (x.is_zero() && !probe) || x.bit_len() > 127 {
            return None;
        }
        let pr = if zf { self.pr & 0xfff } else { self.pr >> 12 };
        let fee = if pr == 0 { self.lp } else { pr + self.lp - (pr as u64 * self.lp as u64 / 1_000_000) as u32 };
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

fn key_hash(c: [Address; 3], fee: u32, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    k[12..32].copy_from_slice(c[0].as_slice());
    k[44..64].copy_from_slice(c[1].as_slice());
    k[92..96].copy_from_slice(&fee.to_be_bytes());
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(c[2].as_slice());
    keccak256(k)
}

fn arg(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

fn addr(w: U256) -> Address {
    Address::from_word((w & mask(160)).into())
}

/// A module the hook calls after the swap that can veto it: the circuit breaker (`max` ticks within `window` seconds).
struct Breaker {
    at: Address,
    max: i64,
    window: u64,
}

/// Learned once: the outer pool's tick spacing, and every hook / registry word the control flow of the swap depends on at
/// that moment (`guards`: `quote` answers None once one of them moved), with the modules the hook runs after the swap.
pub struct Params {
    pub ts: i32,
    guards: Vec<(Address, U256, U256)>,
    breakers: Vec<Breaker>,
}

/// The module framework behind the hook (no published source; deployed code 0x2dbe141b..20cc, address bits 0x20cc =
/// beforeInitialize, beforeSwap, afterSwap and both return deltas): `poolManager()` 0xdc4c90d3 is the hub, `0xf7e80e98`
/// the module registry, the pool's tick spacing sits in its config word (mapping 2, bits 72..104) and hashes with the dynamic
/// fee key to the pool id. Per pool: config (mapping 2), route (5), state B (3), five modules of three words (4). A module is
/// recognised by its `name()`; only an enabled, registered after-swap "circuit-breaker" and "oracle" are modelled.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    params_inner(s, p, false)
}

/// The funded opening and day-peak deployment. Every control-flow word is checked on every quote.
pub fn peak_params(s: &dyn State, p: &Pool) -> Option<Params> {
    params_inner(s, p, true)
}

fn params_inner(s: &dyn State, p: &Pool, peak: bool) -> Option<Params> {
    use alloy_primitives::{address, b256};
    let h = p.address;
    if peak && (h != address!("2dbe141bc56a66d0ff4d9e5654708d44042f20cc")
        || p.hub != address!("8366a39cc670b4001a1121b8f6a443a643e40951")
        || p.id != b256!("83f52d633edfd3aa2b5325630f1375a53fd0dcea9e3ae31d2b069abb2859a86a")) {
        return None;
    }
    let bits = u16::from_be_bytes([h[18], h[19]]) & 0x3fff;
    if bits != 0x20cc || p.tokens.len() != 2 || addr(arg(&s.call(h, &[0xdc, 0x4c, 0x90, 0xd3])?, 0)?) != p.hub {
        return None;
    }
    let registry = addr(arg(&s.call(h, &[0xf7, 0xe8, 0x0e, 0x98])?, 0)?);
    if peak && registry != address!("a67aa9fe6d665f71153303b938b33d010bd1133d") { return None; }
    let cfg = at(p.id, 2);
    let (c0, c1) = (rd(s, h, cfg), rd(s, h, cfg + ONE));
    let ts = s24(c0 >> 72usize);
    if ts <= 0 || key_hash([p.tokens[0], p.tokens[1], h], DYNAMIC, ts) != p.id {
        return None;
    }
    let mut guards = vec![(h, cfg, c0), (h, cfg + ONE, c1)];
    let b = at(p.id, 3);
    for k in 0..2u8 {
        let v = rd(s, h, b + U256::from(k));
        if !v.is_zero() {
            return None;
        }
        guards.push((h, b + U256::from(k), v));
    }
    let (m, mut ids) = (at(p.id, 4), vec![]);
    let mut mods = vec![];
    for i in 0..MODULES {
        let w: [U256; 3] = std::array::from_fn(|k| rd(s, h, m + U256::from(3 * i + k as u64)));
        for (k, v) in w.iter().enumerate() {
            guards.push((h, m + U256::from(3 * i + k as u64), *v));
        }
        let on = (w[0] >> 248usize) & mask(8) != U256::ZERO;
        let id = (w[0] >> 160usize) & mask(64);
        ids.push(if on { id } else { U256::ZERO });
        mods.push((i, on, id, addr(w[0]), ((w[0] >> 240usize) & mask(8)).to::<u8>(), m + U256::from(3 * i + 2), w[2]));
    }
    let mut cd = vec![0x39, 0xf0, 0x8f, 0x28];
    for v in [U256::from(0x40u8), c1 & mask(96), U256::from(MODULES)].into_iter().chain(ids.iter().copied()) {
        cd.extend_from_slice(&v.to_be_bytes::<32>());
    }
    let active = lo(arg(&s.call(registry, &cd)?, 0)?) as u64;
    if peak && active != 12 { return None; }
    guards.push((registry, ONE, rd(s, registry, ONE)));
    let mut breakers = vec![];
    for (i, on, id, a, flags, dslot, dlen) in mods {
        if !on {
            continue;
        }
        let e = keccak2(id.to_be_bytes(), U256::from(7u8).to_be_bytes());
        for k in [0u8, 1, 3] {
            guards.push((registry, e + U256::from(k), rd(s, registry, e + U256::from(k))));
        }
        if active >> i & 1 == 0 {
            continue;
        }
        if flags & 1 != 0 {
            return None;
        }
        if peak {
            let expected = match i {
                2 => address!("018a7c7c2214b79f4dbc10f90143b7410acc3f69"),
                3 => address!("66125f98dabbdc727432ebb0b3b986a85769093a"),
                _ => return None,
            };
            if a != expected || flags != 2 { return None; }
        }
        let nm = s.call(a, &[0x06, 0xfd, 0xde, 0x03])?;
        let name = nm.get(64..64 + arg(&nm, 1)?.to::<usize>())?;
        match name {
            b"oracle" if flags & 2 != 0 => {}
            b"circuit-breaker" if flags & 2 != 0 => {
                let d = keccak256(dslot.to_be_bytes::<32>());
                let d = U256::from_be_bytes(d.0);
                let (max, window) = (rd(s, h, d), rd(s, h, d + ONE));
                if dlen != U256::from(129u8) || max >= U256::from(1u32 << 24) || window >= U256::from(1u64 << 32) {
                    return None;
                }
                guards.push((h, d, max));
                guards.push((h, d + ONE, window));
                breakers.push(Breaker { at: a, max: max.to::<i64>(), window: window.to::<u64>() });
            }
            _ => return None,
        }
    }
    if peak {
        // Bind the complete recognized configuration, including the selected inner route. Mutable
        // prices, bitmap/ticks, liquidity, breaker anchor and timestamp are read on each quote.
        let key = at(p.id, 5);
        guards.push((h, key, rd(s, h, key)));
        guards.sort_unstable();
        let mut encoded = Vec::with_capacity(84 * guards.len());
        for &(address, slot, value) in &guards {
            encoded.extend_from_slice(address.as_slice());
            encoded.extend_from_slice(&slot.to_be_bytes::<32>());
            encoded.extend_from_slice(&value.to_be_bytes::<32>());
        }
        if keccak256(encoded) != b256!("191e4e2cff3428c14f2dbc5ec33d2eac8acfc04596d141c05200b851331fc6e5") {
            return None;
        }
    }
    Some(Params { ts, guards, breakers })
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// The route pool the hook swaps on, as the PoolManager sees it: None where the hook does not route (guards moved, no route,
/// the outer pool holds as much liquidity as the route pool and swaps itself).
fn route<'a>(p: &Params, s: &'a dyn State, pool: &Pool, i: usize, j: usize) -> Option<W<'a>> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || p.guards.iter().any(|&(a, k, v)| rd(s, a, k) != v) {
        return None;
    }
    // the route word: fee (bits 0..24) and tick spacing (24..48) of the hookless pool the hook swaps instead
    let r = rd(s, pool.address, at(pool.id, 5));
    let (fee, ts) = (lo(r & mask(24)) as u32, s24(r >> 24usize));
    if ts <= 0 {
        return None;
    }
    let w = W::new(s, pool.hub, key_hash([pool.tokens[0], pool.tokens[1], Address::ZERO], fee, ts), ts);
    // routed only while the outer pool holds less liquidity than the route pool
    (rd(s, pool.hub, at(pool.id, 6) + U256::from(3u8)) & mask(128) < w.st.liq).then_some(w)
}

/// The hookless pool `quote` swaps tokens[i] -> tokens[j] on (`ports::segments`: its own V4 form): its id in the
/// PoolManager and tick spacing; None where `quote` refuses before any walk (no route, a guarded word moved, the outer
/// pool as liquid as the route pool).
pub fn route_pool(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(B256, i32)> {
    let w = route(p, s, pool, i, j)?;
    let r = rd(s, pool.address, at(pool.id, 5));
    let id = key_hash([pool.tokens[0], pool.tokens[1], Address::ZERO], lo(r & mask(24)) as u32, w.ts);
    (at(id, 6) == w.base).then_some((id, w.ts))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` through the hook for the executor's swap: the hook swaps the
/// whole input on its route pool (hookless, same currencies) and returns that pool's whole output. Reads State::slot only:
/// PoolManager route pool slot0, liquidity, bitmap words and ticks' net liquidity, the outer pool's liquidity; hook words:
/// the route and the guards of `params`; each circuit breaker's anchor word; the block timestamp. None where the swap
/// reverts or is not modelled: x = 0 or >= 2^127, a guarded word moved since `params`, no route or a route pool that does
/// not exist, a route pool that cannot fill x (the outer pool would take the rest), the outer pool as liquid as the route
/// pool, a circuit breaker veto (|tick after - anchor| > max).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if x.is_zero() || x.bit_len() > 127 {
        return None;
    }
    let w = route(p, s, pool, i, j)?;
    let mut st = w.st;
    let (out, rem, _) = w.walk(&mut st, i == 0, x, false)?;
    // afterSwap: each circuit breaker compares the route pool's tick after the swap with its anchor, which is the tick before
    // the swap when none is set or its window is over
    let now = U256::from(s.timestamp());
    let inner = keccak2(U256::from_be_slice(pool.address.as_slice()).to_be_bytes(), U256::ZERO.to_be_bytes());
    for b in &p.breakers {
        let v = rd(s, b.at, keccak2(pool.id.0, inner.to_be_bytes()));
        let t = (v >> 24usize) & mask(64);
        let anchor = if t.is_zero() || now >= t + U256::from(b.window) { w.st.tick } else { s24(v) };
        if b.max != 0 && (st.tick as i64 - anchor as i64).abs() > b.max {
            return None;
        }
    }
    rem.is_zero().then_some(out)
}

/// Marginal rate after x: the route pool's (1 - fee) * price^(+-2) at the end price. The curve is concave (one fixed fee,
/// the circuit breaker only removes quotes), so this bounds every later rate; at x = 0 it is the spot rate.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let w = route(p, s, pool, i, j)?;
    let mut st = w.st;
    let (_, _, fee) = w.walk(&mut st, i == 0, x, true)?;
    let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
    Some(if st.liq.is_zero() { 0.0 } else if i == 0 { g * sp * sp } else { g / (sp * sp) })
}
