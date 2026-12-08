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

/// `address` is the hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1] (currency0 may be the zero address: ETH).
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// The hook (no published source; this model is its deployed code's swap path): afterInitialize, beforeAddLiquidity,
/// beforeRemoveLiquidity, beforeSwap, afterSwap, beforeDonate = address bits 0x1ae0, no return deltas. Its beforeSwap returns the
/// LP fee (override flag) of a dynamic-fee pool (key fee 0x800000); afterSwap only books the fee and compounds the hook's own
/// full-range position after the swap has been priced.
const BITS: u64 = 0x1ae0;
const TICK_SPACING: i32 = 60;
const DYNAMIC: u64 = 0x800000;
const MIN_FEE: u64 = 3000;
const MAX_FEE: u64 = 30000;
/// getHookPermissions(): afterInitialize, beforeAddLiquidity, beforeRemoveLiquidity, beforeSwap, afterSwap, beforeDonate.
const PERMS: [u8; 14] = [0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0];
const BPS: U256 = uint!(10000_U256);
const E6: U256 = uint!(1000000_U256);

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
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
    base: U256,
    st: St,
    pr: u32,
}

impl<'a> W<'a> {
    fn new(s: &'a dyn State, pool: &Pool) -> W<'a> {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&pool.id.0);
        k[63] = 6;
        let base = U256::from_be_bytes(keccak256(k).0);
        let s0 = rd(s, pool.hub, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, pool.hub, base + U256::from(3u8)) & mask(128) };
        W { s, pm: pool.hub, base, st, pr: ((s0 >> 184usize) & mask(24)).to() }
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let ts = TICK_SPACING;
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

    /// Pool.swap for exact input `x` with LP fee `lp` (the hook's override), on `st` (updated). Returns (amount out, unspent
    /// input, swap fee). `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity to the price
    /// where the next unit trades.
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
    k[64..96].copy_from_slice(&word(DYNAMIC as i64).to_be_bytes::<32>());
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(c[2].as_slice());
    keccak256(k)
}

fn view(s: &dyn State, hook: Address, data: &[u8]) -> Option<Vec<u8>> {
    s.call(hook, data)
}

fn arg(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

fn pk(id: B256, n: u8) -> U256 {
    mapkey(U256::from_be_bytes(id.0), U256::from(n))
}

/// Learned once; nothing else of the hook is constant (the fee parameters, the pool's volatility state and the fee-bounds module
/// are read at every quote).
pub struct Params;

/// A pool of this hook, recognised by the address permission bits and the hook's own views: poolManager() 0xdc4c90d3 is the pool's hub,
/// 0x46ca626b = 60, 0x88c47f68 = 1,000,000, 0x7d29820c = 50,000, getHookPermissions() 0xc4e833ce exactly the six flags above,
/// 0x44b2c07d(1e6) (the fee bounds the beforeSwap asks for) = (3000, 30000); the pool id is the hash of (currencies, fee 0x800000,
/// spacing 60, this hook) and the hook's pool registry (mapping at slot 8) holds that key.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = U256::from_be_slice(p.address.as_slice());
    if p.tokens.len() != 2 || a & mask(14) != U256::from(BITS) {
        return None;
    }
    let sel = |x: u32| x.to_be_bytes().to_vec();
    let v = |x: u32| view(s, p.address, &sel(x)).and_then(|d| arg(&d, 0));
    let perms = view(s, p.address, &sel(0xc4e833ce))?;
    let mut bounds = sel(0x44b2c07d);
    bounds.extend_from_slice(&E6.to_be_bytes::<32>());
    let bounds = view(s, p.address, &bounds)?;
    let reg = |n: u8| rd(s, p.address, pk(p.id, 8) + U256::from(n));
    let addr = |x: Address| U256::from_be_slice(x.as_slice());
    let ok = v(0xdc4c90d3) == Some(addr(p.hub))
        && v(0x46ca626b) == Some(U256::from(TICK_SPACING as u64))
        && v(0x88c47f68) == Some(E6)
        && v(0x7d29820c) == Some(U256::from(50_000u64))
        && perms.len() == 32 * PERMS.len()
        && PERMS.iter().enumerate().all(|(i, &b)| arg(&perms, i) == Some(U256::from(b)))
        && bounds.len() == 64
        && arg(&bounds, 0) == Some(U256::from(MIN_FEE))
        && arg(&bounds, 1) == Some(U256::from(MAX_FEE))
        && key_hash([p.tokens[0], p.tokens[1], p.address], TICK_SPACING) == p.id
        && reg(0) == addr(p.tokens[0])
        && reg(1) & mask(160) == addr(p.tokens[1])
        && (reg(1) >> 160usize) & mask(24) == U256::from(DYNAMIC)
        && s24(reg(1) >> 184usize) == TICK_SPACING
        && reg(2) == addr(p.address);
    ok.then_some(Params)
}

/// The LP fee (millionths) beforeSwap returns for an exact input `amt` of the pool, on the pool's price `sqrt` and liquidity `liq`
/// before the swap. Hook storage: slot 4 (global: filter period bits 0..32, decay period 32..64, decay factor 64..80 in bps,
/// volatility control 80..112, volatility cap 112..136), slot 7 (bits 0..160 an optional fee-bounds module, called by the hook: not
/// modelled, None), the pool's volatility word (mapping at slot 10: reference tick 0..24, accumulator A 24..48, reference R 48..72,
/// reference time 72..104, last swap time 104..136, the fee last returned 136..160: not read).
///   elapsed = now - reference time (0 if that is in the future), 32-bit clock = block.timestamp;
///   (A, R) as stored if elapsed < filter; (A * factor / 10000 & 0xffffff, the same) if elapsed < decay; else (0, 0);
///   impact = 0 if the pool has no liquidity, no price or the amount is 0; else the cap if amt * 10000 >= the cap's share of the input
///   reserve (cap * L * 2^96 / sqrt for token0, cap * L * sqrt / 2^96 for token1), else min(2 * amt * 10000 / reserve, cap) with
///   the quotient floored in the contract's order;
///   vol = min(max(A, R + impact), cap); fee = min(3000 + control * vol^2 / 1e6, 30000).
fn hook_fee(s: &dyn State, hook: Address, id: B256, zf: bool, amt: U256, sqrt: U256, liq: U256) -> Option<u32> {
    let g = rd(s, hook, U256::from(4u8));
    if rd(s, hook, U256::from(7u8)) & mask(160) != U256::ZERO {
        return None;
    }
    let cfg = rd(s, hook, pk(id, 10));
    let (filter, decay, factor) = (g & mask(32), (g >> 32usize) & mask(32), (g >> 64usize) & mask(16));
    let (control, cap) = ((g >> 80usize) & mask(32), (g >> 112usize) & mask(24));
    let (acc, rf, last) = ((cfg >> 24usize) & mask(24), (cfg >> 48usize) & mask(24), (cfg >> 72usize) & mask(32));
    let now = U256::from(s.timestamp()) & mask(32);
    let elapsed = if now < last { U256::ZERO } else { now - last };
    let (a, r) = if elapsed < filter {
        (acc, rf)
    } else if elapsed < decay {
        let d = (acc * factor / BPS) & mask(24);
        (d, d)
    } else {
        (U256::ZERO, U256::ZERO)
    };
    let imp = if liq.is_zero() || sqrt.is_zero() || amt.is_zero() {
        U256::ZERO
    } else {
        let a10 = amt.checked_mul(BPS)?;
        let (full, imp) = if zf {
            (a10 >= (cap * liq << 96usize) / sqrt, muldiv(a10, sqrt, liq << 96usize)?)
        } else {
            (a10 >= muldiv(cap * liq, sqrt, ONE << 96usize)?, ((a10 << 96usize) / liq) / sqrt)
        };
        if full { cap } else { (imp << 1usize).min(cap) }
    };
    let vol = a.max(r + imp).min(cap);
    Some((U256::from(MIN_FEE) + control * vol * vol / E6).min(U256::from(MAX_FEE)).to())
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
    let lp = hook_fee(s, pool.address, pool.id, zf, x, w.st.sqrt, w.st.liq)?;
    let mut st = w.st;
    let out = if x.is_zero() {
        U256::ZERO
    } else {
        let (out, rem, _) = w.walk(&mut st, zf, x, lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        out
    };
    let slope = if !rate {
        0.0
    } else {
        let mut st = w.st;
        let (_, _, fee) = w.walk(&mut st, zf, x, lp, true)?;
        let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
        if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) }
    };
    Some((out, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` through the pool and the hook (any caller: the hook has no sender or
/// hookData rule; the input may be paid before or after the swap). Reads State::slot only: the PoolManager's slot0, liquidity, tick
/// bitmap words and ticks' net liquidity, the hook's slots 4 and 7 and the pool's volatility word, the block timestamp. None where the
/// swap reverts or is not modelled: x = 0 or >= 2^127, a partial fill, a fee-bounds module set in slot 7.
pub fn quote(_: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate after x: the pool's (1 - swap fee) * price^(+-2) at the end price, with the hook's fee at x. The hook's fee never
/// falls as x grows (the impact term only rises), the curve in the net input is concave and the net input g(x) = x - fee amount
/// rises at most at (1 - fee(x)) per unit, so this bounds every later rate; the curve itself is NOT concave (the fee stops rising
/// where the volatility or the fee reaches its cap, which raises the marginal rate). At x = 0 it is the spot rate after the fee of a
/// zero swap, the supremum over every input.
pub fn slope(_: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(s, pool, i, j, x, true).map(|r| r.1)
}
