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

/// The hook (no published source; this model is its deployed code's swap path): afterInitialize + beforeSwap + afterSwap
/// (returning a delta) = address bits 0x10c4. Its constants are read from its own views and must equal these.
const BITS: u64 = 0x10c4;
const TICK_SPACING: i32 = 60;
const WINDOW: u64 = 1800;
const BASE_FEE: u64 = 20_000;
const VOLUME_FEE: u64 = 32_000;
const TICK_FEE: u64 = 8_000;
const TICK_RATE: u64 = 5_000;
const MAX_FEE: u64 = 60_000;
const E18: U256 = uint!(1000000000000000000_U256);
/// 3 * 1e36: the denominator of the mean of u^2 over a segment.
const CUBE: U256 = uint!(3000000000000000000000000000000000000_U256);
const VERSION: U256 = uint!(0x429d968cae4c66b15e0c05d9c14e8cde6bd563622cd83802fa5b7f7f263f4ac9_U256);
/// getHookPermissions(): afterInitialize, beforeSwap, afterSwap, afterSwapReturnDelta.
const PERMS: [u8; 14] = [0, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0];

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const E6: U256 = uint!(1000000_U256);
const ONE: U256 = U256::ONE;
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
    fn new(s: &'a dyn State, pool: &Pool) -> W<'a> {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&pool.id.0);
        k[63] = 6;
        let base = U256::from_be_bytes(keccak256(k).0);
        let s0 = rd(s, pool.hub, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, pool.hub, base + U256::from(3u8)) & mask(128) };
        W { s, pm: pool.hub, ts: TICK_SPACING, base, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() }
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


fn key_hash(c: [Address; 3], ts: i32) -> B256 {
    let mut k = [0u8; 160];
    k[12..32].copy_from_slice(c[0].as_slice());
    k[44..64].copy_from_slice(c[1].as_slice());
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(c[2].as_slice());
    keccak256(k)
}

fn view(s: &dyn State, hook: Address, sel: u32) -> Option<Vec<u8>> {
    s.call(hook, &sel.to_be_bytes())
}

fn arg(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

/// Learned once; nothing else of the hook is constant (its per-pool config and state are read at every quote).
pub struct Params;

/// A pool of this hook family, recognised by the address permission bits and the hook's own views: poolManager() 0xdc4c90d3
/// is the pool's hub, tickSpacing() 0x46ca626b, window() 0x4cb5929a, baseFee() 0x76c7a3c7, volumeFee() 0xc731b122,
/// tickFee() 0xaade7939, tickRate() 0xcc2f6093, maxFee() 0xbc063e1a, getHookPermissions() 0xc4e833ce, VERSION() 0xffa1ad74
/// all equal the constants the model has, and the pool id is the hash of (tokens, fee 0, spacing 60, this hook).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = U256::from_be_slice(p.address.as_slice());
    if p.tokens.len() != 2 || a & mask(14) != U256::from(BITS) {
        return None;
    }
    let v = |sel| view(s, p.address, sel).and_then(|d| arg(&d, 0));
    let n = |sel, c: u64| v(sel) == Some(U256::from(c));
    let perms = view(s, p.address, 0xc4e833ce)?;
    let ok = v(0xdc4c90d3) == Some(U256::from_be_slice(p.hub.as_slice()))
        && n(0x46ca626b, TICK_SPACING as u64)
        && n(0x4cb5929a, WINDOW)
        && n(0x76c7a3c7, BASE_FEE)
        && n(0xc731b122, VOLUME_FEE)
        && n(0xaade7939, TICK_FEE)
        && n(0xcc2f6093, TICK_RATE)
        && n(0xbc063e1a, MAX_FEE)
        && v(0xffa1ad74) == Some(VERSION)
        && perms.len() == 32 * PERMS.len()
        && PERMS.iter().enumerate().all(|(i, &b)| arg(&perms, i) == Some(U256::from(b)))
        && key_hash([p.tokens[0], p.tokens[1], p.address], TICK_SPACING) == p.id;
    ok.then_some(Params)
}

/// One usage bucket of the hook's fee: `used` of `cap` is spent, a swap adds `w`; the fee part is `scale` times
/// (1 - the mean of u^2 over the stretch the swap covers), u = remaining share of the cap, in 1e18 (beyond the cap u is 0).
/// None where the hook's checked subtraction reverts (`used` above `cap`) or its division by zero (cap 0).
fn bucket(used: U256, w: U256, cap: U256, scale: u64) -> Option<U256> {
    if cap.is_zero() || used > cap {
        return None;
    }
    let (h, m) = (cap - used, mask(24));
    let u1 = h * E18 / cap;
    let scale = U256::from(scale);
    let r = if w > h {
        muldiv(u1 * u1 * scale, h, CUBE)? / w
    } else {
        let u2 = (h - w) * E18 / cap;
        scale * (u1 * u1 + u1 * u2 + u2 * u2) / CUBE
    };
    Some(scale.wrapping_sub(r & m) & m)
}

/// The fee in millionths afterSwap charges on the unspecified amount: BASE + volume bucket + tick-move bucket. Per pool the hook
/// keeps cfg (mapping slot 0: rate = low 128 bits, byte 16 selects the amount0 or amount1 leg as the volume) and state
/// (mapping slot 1: spent volume in bits 0..160, last time 160..200, spent tick-move 200..256). Both buckets leak at
/// rate and TICK_RATE per second and are fully reset after WINDOW seconds; cap = rate * WINDOW and TICK_RATE * WINDOW.
fn dyn_fee(s: &dyn State, hook: Address, id: B256, a0: U256, a1: U256, dtick: u64) -> Option<u64> {
    let id = U256::from_be_bytes(id.0);
    let (cfg, st) = (rd(s, hook, mapkey(id, U256::ZERO)), rd(s, hook, mapkey(id, ONE)));
    let (rate, leg) = (cfg & mask(128), (cfg >> 128usize) & mask(8) != U256::ZERO);
    let (spent, last, moved) = (st & mask(160), (st >> 160usize) & mask(40), st >> 200usize);
    let now = U256::from(s.timestamp());
    if last.is_zero() || last > now {
        return None;
    }
    let dt = now - last;
    let (spent, moved) = if dt < U256::from(WINDOW) { (spent.saturating_sub(dt * rate), moved.saturating_sub(dt * U256::from(TICK_RATE))) } else { (U256::ZERO, U256::ZERO) };
    let (win, amt) = (U256::from(WINDOW), if leg { a1 } else { a0 });
    let f1 = bucket(spent, amt * win, rate * win, VOLUME_FEE)?;
    let f2 = bucket(moved, U256::from(dtick) * win, U256::from(TICK_RATE) * win, TICK_FEE)?;
    Some(((((f1 + U256::from(BASE_FEE)) & mask(24)) + f2) & mask(24)).to())
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// (output, marginal rate after it).
fn eval(s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let w = W::new(s, pool);
    let zf = i == 0;
    let mut st = w.st;
    let (out, ppm, ended) = if x.is_zero() {
        (U256::ZERO, dyn_fee(s, pool.address, pool.id, U256::ZERO, U256::ZERO, 0)?, st)
    } else {
        let (out, rem, _) = w.walk(&mut st, zf, x, w.lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        let (a0, a1) = if zf { (x, out) } else { (out, x) };
        (out, dyn_fee(s, pool.address, pool.id, a0, a1, (st.tick - w.st.tick).unsigned_abs() as u64)?, st)
    };
    let cut = muldiv(out, U256::from(ppm), E6)?;
    // afterSwap donates the cut to the pool's liquidity in range at the end of the swap: none there reverts it
    if !cut.is_zero() && ended.liq.is_zero() {
        return None;
    }
    let slope = if !rate {
        0.0
    } else {
        let mut st = w.st;
        let (_, _, fee) = w.walk(&mut st, zf, x, w.lp, true)?;
        let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
        let m = if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) };
        m * (1.0 - ppm as f64 / 1e6)
    };
    Some((out - cut, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` through the pool and the hook (any caller: the hook has no
/// sender or hookData rule; the input may be paid before or after the swap). Reads State::slot only: the PoolManager's
/// slot0, liquidity, tick bitmap words and ticks' net liquidity, the hook's cfg and state words of the pool, the block
/// timestamp. None where the swap reverts or is not modelled: x = 0 or >= 2^127, a partial fill, the hook's state or config
/// unset or inconsistent (spent above cap, time in the future, rate 0), a cut with no liquidity left to donate to.
pub fn quote(_: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate after x: the pool's (1 - fee) * price^(+-2) at the end price times (1 - the hook's fee at x). The pool alone
/// is concave and the hook's fee never falls as x grows (both buckets only fill), so this bounds every later rate; at x = 0
/// it is the spot rate after the fee of a zero swap.
pub fn slope(_: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(s, pool, i, j, x, true).map(|r| r.1)
}
