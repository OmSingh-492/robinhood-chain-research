//! Clanker v4 hooks on Arbitrum One, ClankerHookStaticFee (T002) and ClankerHookDynamicFee (T003): exact output of an
//! exact-input swap through the PoolManager (unlock, swap with a negative amountSpecified, settle, take), bit-exact.
//! beforeSwap sets the LP fee (static: by direction; dynamic: from a volatility accumulator fed by a simulated swap),
//! then claims the LP locker's fees (ClankerLpLockerFeeConversion), which may swap the claimed fees through this very
//! pool (a nested swap through the hook) before the executor's swap runs; then a buy pays 20% of the LP fee on its
//! input (taken before the pool swap) and a sell pays it on its output (taken after). Verified sources (Sourcify):
//! hooks 0xf7aC..a8Cc and 0xFd21..68cC, locker 0xf362..5d68, MEV modules 0x4e35..fc99 and 0x33e2..c8f9.
use alloy_primitives::{Address, B256, I256, U256, address, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); only `params` uses it
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a tick bitmap). The engine answers words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        self.slot(a, B256::from(mapkey(word(k), base)))
    }
}

/// `address` is the pool's hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1].
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

const PM: Address = address!("360e68faccca8ca495c1b759fd9eee466db9fb32");
const STATIC_HOOK: Address = address!("f7ac669593d2d9d01026fa5b756dd5b4f7aaa8cc");
const DYNAMIC_HOOK: Address = address!("fd213be7883db36e1049dc42f5bd6a0ec66b68cc");
const LOCKER: Address = address!("f3622742b1e446d92e45e22923ef11c2fcd55d68");
const POSM: Address = address!("d88f38f930b7952f2db2432cb002e7abbf3dd869");
const TIME_DELAY: Address = address!("4e35277306a83d00e13e8c8a4307c672fa31fc99");
const BLOCK_DELAY: Address = address!("33e2eda238edcf470309b8c6d228986a1204c8f9");
const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const DYNAMIC_FEE: u32 = 0x800000;
const E6: U256 = uint!(1000000_U256);
const E18: U256 = uint!(1000000000000000000_U256);
const ONE: U256 = U256::ONE;
const MEV_WINDOW: u64 = 120;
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

/// Dynamic-fee config of a T003 pool (immutable after pool creation, hook slot 7 mapping).
#[derive(Default)]
struct Cfg {
    base: u32,
    max: u32,
    filter_period: U256,
    reset_period: U256,
    reset_filter: i32,
    numerator: U256,
    decay_bps: u64,
}

/// A position of the locker in the PoolManager: ticks and the storage slots of its state and of its two tick infos.
struct Pos {
    lower: i32,
    upper: i32,
    state: U256,
    lo: U256,
    hi: U256,
}

/// The pool's LP locker (ClankerLpLockerFeeConversion): reward shares and the slot of the fee preferences (they can
/// be changed by the reward admins, so `quote` reads them), the NFT positions.
struct Lk {
    prefs: U256,
    bps: Vec<u64>,
    pos: Vec<Pos>,
}

/// Learned once per pool by `params`: everything that is fixed when the pool is created.
pub struct Params {
    /// Tick spacing of the pool key (the key is recovered by hashing; its fee is always the dynamic flag).
    pub ts: i32,
    dynamic: bool,
    c0: bool,
    created: u64,
    mev: Address,
    /// static hook: [clankerFee, pairedFee]
    fees: [u32; 2],
    cfg: Cfg,
    lk: Option<Lk>,
}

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

fn addr(x: U256) -> Address {
    Address::from_slice(&x.to_be_bytes::<32>()[12..])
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

/// Hook fee taken from a buy's input before the pool swap: floor(x * scaled / 1e18), scaled = pf * 1e18 / (1e6 + pf).
fn buy_fee(x: U256, pf: u32) -> U256 {
    x * (U256::from(pf) * E18 / U256::from(1_000_000 + pf)) / E18
}

/// Pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// ClankerHookDynamicFee._poolFeeVars (hook slot 6 mapping).
#[derive(Clone, Copy, Default)]
struct Fv {
    ref_tick: i32,
    reset_tick: i32,
    reset_ts: U256,
    last_ts: U256,
    applied: u64,
    prev: u64,
}

/// Everything a swap through the hook reads and writes, with the writes kept in memory: the pool's price state, its LP
/// fee (slot0), the hook's global protocolFee and (dynamic) fee variables.
struct W<'a> {
    s: &'a dyn State,
    p: &'a Params,
    pool: &'a Pool,
    base: U256,
    now: U256,
    st: St,
    pr: u32,
    lp: u32,
    pfee: u32,
    fv: Fv,
}

impl<'a> W<'a> {
    fn new(p: &'a Params, s: &'a dyn State, pool: &'a Pool) -> W<'a> {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&pool.id.0);
        k[63] = 6;
        let base = U256::from_be_bytes(keccak256(k).0);
        let s0 = rd(s, PM, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, PM, base + U256::from(3u8)) & mask(128) };
        let mut w = W { s, p, pool, base, now: U256::from(s.timestamp()), st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to(), pfee: 0, fv: Fv::default() };
        if p.dynamic {
            let (h, fb) = (pool.address, mapkey(U256::from_be_bytes(pool.id.0), U256::from(6u8)));
            let g = |i: u8| rd(s, h, fb + U256::from(i));
            let (a, b) = (g(0), g(3));
            w.pfee = ((rd(s, h, U256::ZERO) >> 160usize) & mask(24)).to();
            w.fv = Fv { ref_tick: s24(a), reset_tick: s24(a >> 24usize), reset_ts: g(1), last_ts: g(2), applied: (b & mask(24)).to(), prev: ((b >> 24usize) & mask(24)).to() };
        }
        w
    }

    fn pm(&self, k: U256) -> U256 {
        rd(self.s, PM, k)
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let ts = self.p.ts;
        let mut c = tick.div_euclid(ts);
        if !lte {
            c += 1;
        }
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.s.word(PM, self.base + U256::from(5u8), wp as i64);
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { ((c - bp as i32) * ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * ts, true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { ((c + (255 - bp as i32)) * ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * ts, true) }
        }
    }

    /// Pool.swap for exact input `x` with LP fee `lp`, on `st` (updated). Returns (amount out, unspent input, swap fee).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity (they take and pay
    /// nothing) to the price where the next unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, lp: u32, probe: bool) -> Option<(U256, U256, u32)> {
        if st.sqrt.is_zero() || lp > 1_000_000 || x.is_zero() || x.bit(127) {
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
                    let net = lo(self.pm(mapkey(word(nt as i64), self.base + U256::from(4u8))) >> 128usize) as i128;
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
        (!out.bit(127)).then_some((out, rem, fee))
    }

    /// `_getLpFee`: min(maxLpFee, numerator * vol^2 / 1e10 + baseFee) (None where the checked math reverts).
    fn lpfee(&self, vol: u64) -> Option<u32> {
        let c = &self.p.cfg;
        let v = c.numerator.checked_mul(U256::from(vol) * U256::from(vol))? / uint!(10000000000_U256);
        Some(v.checked_add(U256::from(c.base))?.min(U256::from(c.max)).to())
    }

    /// The hook's `_setFee` for an exact-input swap of `x` (static: by direction; dynamic: `_getVolatilityAccumulator`
    /// with its simulated swap): sets lp (slot0 LP fee), pfee (protocolFee) and the fee variables.
    fn set_fee(&mut self, zf: bool, x: U256) -> Option<()> {
        let p = self.p;
        if !p.dynamic {
            self.lp = p.fees[(zf != p.c0) as usize];
            self.pfee = self.lp / 5;
            return Some(());
        }
        let (c, now, tick) = (&p.cfg, self.now, self.st.tick);
        let (mut v, mut lp, mut pf) = (self.fv, self.lp, self.pfee);
        if v.last_ts.checked_add(c.filter_period)? < now {
            (v.ref_tick, v.reset_tick, v.reset_ts) = (tick, tick, now);
            v.applied = if v.last_ts.checked_add(c.reset_period)? > now { (v.prev * c.decay_bps / 10_000).min(0xff_ffff) } else { 0 };
            lp = self.lpfee(v.applied)?;
            pf = lp / 5;
        } else if v.reset_ts.checked_add(c.reset_period)? < now {
            if (tick - v.reset_tick).abs() > c.reset_filter {
                (v.reset_tick, v.reset_ts) = (tick, now);
            } else {
                (v.ref_tick, v.reset_tick, v.reset_ts, v.applied) = (tick, tick, now, 0);
                lp = c.base;
                pf = lp / 5;
            }
        }
        v.last_ts = now;
        let xs = if zf != p.c0 { x - buy_fee(x, pf) } else { x };
        let mut st = self.st;
        self.walk(&mut st, zf, xs, lp, false)?;
        v.prev = ((v.ref_tick - st.tick).unsigned_abs() as u64 + v.applied).min(0xff_ffff);
        self.fv = v;
        self.lp = self.lpfee(v.prev)?;
        self.pfee = self.lp / 5;
        Some(())
    }

    /// A swap of the locker through the hook (exact input `amt`, zero_for_one `zf`): a partial fill leaves the locker with
    /// an unsettled credit and the executor's unlock reverts.
    fn nested(&mut self, zf: bool, amt: U256) -> Option<()> {
        self.set_fee(zf, amt)?;
        let xs = if zf != self.p.c0 { amt - buy_fee(amt, self.pfee) } else { amt };
        let mut st = self.st;
        let (_, rem, _) = self.walk(&mut st, zf, xs, self.lp, false)?;
        self.st = st;
        rem.is_zero().then_some(())
    }

    /// Fees (token0, token1) the locker's positions have earned since its last claim: what `collectRewardsWithoutUnlock`
    /// takes at the start of the next swap (None where poking a position reverts).
    fn pending(&self) -> Option<(U256, U256)> {
        let Some(lk) = &self.p.lk else { return Some((U256::ZERO, U256::ZERO)) };
        let b = self.base;
        let (g0, g1) = (self.pm(b + ONE), self.pm(b + U256::from(2u8)));
        let (mut a0, mut a1) = (U256::ZERO, U256::ZERO);
        for ps in &lk.pos {
            let liq = self.pm(ps.state) & mask(128);
            let (l0, l1, u0, u1) = (self.pm(ps.lo + ONE), self.pm(ps.lo + U256::from(2u8)), self.pm(ps.hi + ONE), self.pm(ps.hi + U256::from(2u8)));
            let (i0, i1) = if self.st.tick < ps.lower {
                (l0.wrapping_sub(u0), l1.wrapping_sub(u1))
            } else if self.st.tick >= ps.upper {
                (u0.wrapping_sub(l0), u1.wrapping_sub(l1))
            } else {
                (g0.wrapping_sub(l0).wrapping_sub(u0), g1.wrapping_sub(l1).wrapping_sub(u1))
            };
            if liq.is_zero() {
                return None;
            }
            let q = ONE << 128usize;
            a0 = a0.checked_add(muldiv(i0.wrapping_sub(self.pm(ps.state + ONE)), liq, q)?)?;
            a1 = a1.checked_add(muldiv(i1.wrapping_sub(self.pm(ps.state + U256::from(2u8))), liq, q)?)?;
            if a0.bit(127) || a1.bit(127) {
                return None;
            }
        }
        Some((a0, a1))
    }

    /// The locker's `collectRewardsWithoutUnlock`: pokes its positions and swaps the share of each fee token that
    /// recipients want in the other token, token0 first.
    fn claim(&mut self) -> Option<()> {
        let Some(lk) = &self.p.lk else { return Some(()) };
        let (a0, a1) = self.pending()?;
        let prefs = rd(self.s, LOCKER, lk.prefs);
        for (a, is0) in [(a0, true), (a1, false)] {
            if a.is_zero() {
                continue;
            }
            let want = if is0 == self.p.c0 { 1 } else { 2 }; // FeeIn.Paired for fees in the clanker token, Clanker for fees in the paired one
            let (mut swap, mut n) = (a, 0);
            for (i, bps) in lk.bps.iter().enumerate() {
                if (lo(prefs >> (8 * i)) & 0xff) as u8 == want {
                    n += 1;
                } else {
                    swap -= U256::from(*bps) * a / U256::from(10_000u16);
                }
            }
            if n > 0 {
                self.nested(is0, swap)?;
            }
        }
        Some(())
    }

    /// Upper bound on token j paid by any swap. A swap paying j moves the price only toward j's side, starting from the
    /// price left by the locker's nested swaps; those sell only the pending fees, and selling a token pushes the price toward
    /// the side where that token sits, so the best they can do for j is a fee-free swap of all pending j (selling the other
    /// token, or from a lower start, only ends farther from j: swaps are monotone). Bound: j held by the ranges between
    /// that price and j's end of the price axis, rounded up, plus the pending fee in j.
    fn cap(&mut self, j: usize) -> Option<U256> {
        let (a0, a1) = self.pending()?;
        let own = if j == 0 { a0 } else { a1 };
        self.pr = 0;
        let mut st = self.st;
        if !own.is_zero() && self.walk(&mut st, j == 0, own, 0, false).is_none() {
            st.sqrt = if j == 0 { MIN_SQRT } else { MAX_SQRT };
        }
        let (best, ts) = (if j == 1 { st.sqrt.max(self.st.sqrt) } else { st.sqrt.min(self.st.sqrt) }, self.p.ts as i64);
        let (lo_w, hi_w) = ((MIN_TICK as i64).div_euclid(ts) >> 8, (MAX_TICK as i64).div_euclid(ts) >> 8);
        let (mut liq, mut prev, mut tot) = (0i128, MIN_TICK, own);
        let mut range = |liq: i128, a: i32, b: i32, tot: &mut U256| -> Option<()> {
            let (pa, pb) = (sqrt_at(a), sqrt_at(b));
            // j=1 sits below the price, j=0 above it
            let (x, y) = if j == 1 { (pa, pb.min(best)) } else { (pa.max(best), pb) };
            if liq > 0 && a < b && x < y {
                let l = U256::from(liq as u128);
                *tot = tot.checked_add(if j == 0 { amount0(x, y, l, true)? } else { amount1(x, y, l, true)? })?;
            }
            Some(())
        };
        for wp in lo_w..=hi_w {
            let w = self.s.word(PM, self.base + U256::from(5u8), wp);
            for b in (0..256usize).filter(|&b| w.bit(b)) {
                let t = ((wp * 256 + b as i64) * ts) as i32;
                range(liq, prev, t, &mut tot)?;
                liq = liq.checked_add(lo(self.pm(mapkey(word(t as i64), self.base + U256::from(4u8))) >> 128usize) as i128)?;
                if liq < 0 {
                    return None;
                }
                prev = t;
            }
        }
        range(liq, prev, MAX_TICK, &mut tot)?;
        Some(tot)
    }

    /// The MEV module of a pool younger than 2 minutes (`mevModuleEnabled`): reverts while the pool is locked.
    fn mev(&self) -> Option<()> {
        let unlock = rd(self.s, self.p.mev, mapkey(U256::from_be_bytes(self.pool.id.0), U256::ZERO));
        match self.p.mev {
            TIME_DELAY => (self.now >= unlock).then_some(()),
            BLOCK_DELAY => (U256::from(self.s.l1_number()) >= unlock).then_some(()),
            _ => None,
        }
    }
}

fn key_hash(p: &Pool, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    for (n, a) in p.tokens.iter().enumerate() {
        k[12 + 32 * n..32 * (n + 1)].copy_from_slice(a.as_slice());
    }
    k[93..96].copy_from_slice(&DYNAMIC_FEE.to_be_bytes()[1..]);
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(p.address.as_slice());
    keccak256(k)
}

/// Learned once per pool. None unless the pool belongs to the T002 or T003 hook (by address, key hash and the hook's own
/// storage) and its locker is absent or the verified ClankerLpLockerFeeConversion holding this token's positions (no
/// subscribers). A MEV module other than the two verified ones only makes a pool younger than 2 minutes unquotable.
/// Reads hook and locker storage; `State::call` only for the positions' ticks (PositionManager.positionInfo).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let dynamic = match p.address {
        STATIC_HOOK => false,
        DYNAMIC_HOOK => true,
        _ => return None,
    };
    if p.hub != PM || p.tokens.len() != 2 {
        return None;
    }
    let ts = (1..=32767).find(|&ts| key_hash(p, ts) == p.id)?;
    let (h, id) = (p.address, U256::from_be_bytes(p.id.0));
    let hs = |m: u8| rd(s, h, mapkey(id, U256::from(m)));
    let c0 = !(hs(1) & ONE).is_zero();
    let created: u64 = hs(5).try_into().ok().filter(|&c| c != 0)?;
    let (locker, mev) = (addr(hs(2)), addr(hs(3)));
    let mut q = Params { ts, dynamic, c0, created, mev, fees: [0; 2], cfg: Cfg::default(), lk: None };
    if dynamic {
        let (cb, a) = (mapkey(id, U256::from(7u8)), hs(7));
        let g = |i: u8| rd(s, h, cb + U256::from(i));
        q.cfg = Cfg { base: (a & mask(24)).to(), max: ((a >> 24usize) & mask(24)).to(), filter_period: g(1), reset_period: g(2), reset_filter: s24(g(3)), numerator: g(4), decay_bps: (g(5) & mask(24)).to() };
    } else {
        q.fees = [(hs(6) & mask(24)).to(), (hs(7) & mask(24)).to()];
    }
    if locker.is_zero() {
        return Some(q);
    }
    if locker != LOCKER {
        return None;
    }
    let clanker = U256::from_be_slice(p.tokens[!c0 as usize].as_slice());
    let tr = mapkey(clanker, U256::from(2u8));
    let lr = |i: u8| rd(s, LOCKER, tr + U256::from(i));
    let (pid0, n, nb) = (lr(4), lr(5).to::<u64>(), lr(6).to::<usize>());
    let (pl, bl) = (mapkey(clanker, U256::from(3u8)), tr + U256::from(6u8));
    if lr(0) != clanker || addr(lr(3)) != h || n == 0 || n > 7 || nb == 0 || nb > 7 || rd(s, LOCKER, pl) != U256::from(nb) {
        return None;
    }
    let keccak = |x: U256| U256::from_be_bytes(keccak256(x.to_be_bytes::<32>()).0);
    let packed = rd(s, LOCKER, keccak(bl));
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(&p.id.0);
    k[63] = 6;
    let base = U256::from_be_bytes(keccak256(k).0);
    let mut pos = vec![];
    for i in 0..n {
        let token_id = pid0 + U256::from(i);
        let info = U256::from_be_slice(&s.call(POSM, &[&keccak256(b"positionInfo(uint256)")[..4], &token_id.to_be_bytes::<32>()].concat()).filter(|r| r.len() == 32)?);
        let (lower, upper) = (s24(info >> 8usize), s24(info >> 32usize));
        if info >> 56usize != U256::from_be_bytes(p.id.0) >> 56usize || info & U256::from(0xffu8) != U256::ZERO {
            return None;
        }
        let mut pk = POSM.to_vec();
        pk.extend_from_slice(&(lower as u32).to_be_bytes()[1..]);
        pk.extend_from_slice(&(upper as u32).to_be_bytes()[1..]);
        pk.extend_from_slice(&token_id.to_be_bytes::<32>());
        pos.push(Pos { lower, upper, state: mapkey(U256::from_be_bytes(keccak256(pk).0), base + U256::from(6u8)), lo: mapkey(word(lower as i64), base + U256::from(4u8)), hi: mapkey(word(upper as i64), base + U256::from(4u8)) });
    }
    let bps = (0..nb).map(|i| (lo(packed >> (16 * i)) & 0xffff) as u64).collect();
    q.lk = Some(Lk { prefs: keccak(pl), bps, pos });
    Some(q)
}

impl Params {
    /// True for the dynamic-fee hook (T003).
    pub fn dynamic(&self) -> bool {
        self.dynamic
    }
}

/// Upper bound on the token `j` any exact-input swap can pay out now (any size, either direction): the ranges' j on the
/// j side of the most favorable price the locker's nested swaps can leave, plus the pending fee in j (see `W::cap`).
/// Reads the whole tick bitmap; not for the hot path.
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    if j > 1 || pool.hub != PM {
        return None;
    }
    W::new(p, s, pool).cap(j)
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`, and the marginal rate just after it.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit(127) || pool.hub != PM || pool.address != if p.dynamic { DYNAMIC_HOOK } else { STATIC_HOOK } {
        return None;
    }
    let zf = i == 0;
    let mut w = W::new(p, s, pool);
    w.set_fee(zf, x)?;
    let young = w.now < U256::from(p.created.saturating_add(MEV_WINDOW)) && !(rd(s, pool.address, mapkey(U256::from_be_bytes(pool.id.0), U256::from(4u8))) & ONE).is_zero();
    if young { w.mev()? } else { w.claim()? }
    let buy = zf != p.c0;
    let xs = if buy { x - buy_fee(x, w.pfee) } else { x };
    let mut st = w.st;
    let (out, rem, _) = w.walk(&mut st, zf, xs, w.lp, false)?;
    if !rem.is_zero() {
        return None;
    }
    let net = if buy {
        out
    } else {
        let c = out.checked_mul(U256::from(w.pfee)).filter(|c| !c.bit(127))?;
        out - c / E6
    };
    let slope = if !rate {
        0.0
    } else {
        // the price where the next unit trades (after empty ranges); no liquidity left: the rate is 0
        let mut st = w.st;
        let (_, _, fee) = w.walk(&mut st, zf, xs, w.lp, true)?;
        let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
        let m = if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) };
        m * if buy { 1.0 - f64_of(U256::from(w.pfee) * E18 / U256::from(1_000_000 + w.pfee)) / 1e18 } else { 1.0 - w.pfee as f64 / 1e6 }
    };
    Some((net, slope))
}

/// Fees (token0, token1) that the locker claims at the start of the next swap of this pool; when a recipient prefers the
/// other token, `quote` swaps them through the pool first.
pub fn pending_fees(p: &Params, s: &dyn State, pool: &Pool) -> Option<(U256, U256)> {
    W::new(p, s, pool).pending()
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// Reads, all with State::slot (no State::call): PoolManager pool slot0, liquidity, tick bitmap words and ticks'
/// liquidityNet along the swap; with a locker also feeGrowthGlobal0/1 and, per locker position, the feeGrowthOutside words
/// of its two ticks and its 3 position words; the locker's `feePreferences` word; dynamic hook: its slot 0 (protocolFee)
/// and `_poolFeeVars`; while the pool is under 2 minutes old: hook `mevModuleEnabled`, the MEV module's `poolUnlockTime`.
/// Clock: `timestamp()` (dynamic-fee state machine, MEV window), `l1_number()` (BlockDelay module, same window).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x (the LP fee, protocolFee and nested swaps held as they are for x), as f64.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_math() {
        assert_eq!(sqrt_at(0), ONE << 96usize);
        assert_eq!(sqrt_at(MIN_TICK), MIN_SQRT);
        assert_eq!(sqrt_at(MAX_TICK), MAX_SQRT);
        for t in [-887271, -500000, -60, -1, 0, 1, 7, 100000, 887270] {
            assert_eq!(tick_at(sqrt_at(t)), Some(t));
            assert_eq!(tick_at(sqrt_at(t) + ONE), Some(t));
            assert_eq!(tick_at(sqrt_at(t + 1) - ONE), Some(t));
        }
    }

    #[test]
    fn hook_fee() {
        assert_eq!(buy_fee(U256::from(1_000_000u64), 2000), U256::from(1996u64));
        assert_eq!(buy_fee(U256::from(1u8), 60000), U256::ZERO);
    }
}
