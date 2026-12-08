//! Flaunch PositionManager (Uniswap V4 hook 0xCAb62e007AB6656877Ab556cEa330De27AE025DC on Arbitrum One): exact output of an
//! exact-input swap made through the PoolManager (unlock, swap with amountSpecified = -x and the extreme price limit, settle,
//! take), bit-exact with the chain; None where the swap reverts or would not consume all of x.
//! In the order the chain runs it: beforeSwap (launch schedule; InternalSwapPool fill of the hook's memecoin fee inventory at the
//! 600 s Oracle TWAP, only when the swapper pays the paired token; fee on the fill; BidWall reposition of a stale pool), PoolManager
//! swap of the remainder (LP fee 0), afterSwap (fee on the pool leg). The swapper receives
//! tout + pool_out - floor(tout*f/1e4) - floor(pool_out*f/1e4).
//! Shape of the output in x: selling the memecoin, or buying with no live fill (no inventory, Oracle history or in-range liquidity),
//! is concave (a V4 pool with a constant fee times 1 - f). Buying with inventory I is (1 - f) * G(x), G = g(x) up to x_c (the input
//! that buys all of I) and I + h(x - x_c) after it: g the TWAP curve, h the pool curve, both concave, so G is concave except at x_c,
//! where its rate jumps by b - g'(x_c) (b: the pool's rate at its first liquid price). That is a convex kink whenever b > g'(x_c),
//! which is the usual case (TWAP near spot: buying I has already moved the TWAP price). `bound` gives the line that holds anyway.
//! Clock: State::timestamp() is read only where the result can depend on it (a scheduled launch, a live fill's TWAP window, pending
//! BidWall fees); number() and l1_number() never.
//! Not modelled (never reverts in tests, cannot be seen from the hook's storage): the hook's memecoin balance covering the fill,
//! the PoolManager's balance of an ERC20 paired token covering `take`, token-level reverts of the paired token (rHOOD, rSPCX and
//! rAAPL are pausable with freeze lists), and reverts inside afterSwap's fee distribution (BidWall deposit, FeeEscrow).
//! Sources (Sourcify): PositionManager, FeeDistributor, InternalSwapPool, Oracle, FeeCalculatorDispatcher, StaticFeeCalculator,
//! FeeExemptions, BidWall, v4-core Pool / SwapMath / SqrtPriceMath / TickMath / Hooks.
use alloy_primitives::{Address, B256, U256, keccak256, ruint::Uint, uint};
use std::{cell::RefCell, collections::HashMap};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a tick bitmap). The engine answers words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        let kw = if k < 0 { U256::MAX - U256::from((-k - 1) as u64) } else { U256::from(k as u64) };
        self.slot(a, keccak256([kw.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat()))
    }
}

/// `address` is the hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1] (native ETH is zero).
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Learned once per pool by `params`; `sender` must be set to the executor (msg.sender of PoolManager.swap) before `quote`:
/// FeeExemptions looks at it.
pub struct Params {
    pub sender: Address,
    isp: Address,
    orc: Address,
    exempt: Address,
    bw: Address,
    calc: Address,
    stat: Address,
    nz: bool,
    native: bool,
    ts: i32,
    k: Keys,
}

/// Storage keys that depend only on the pool id: PoolManager pool state, hook flaunchesAt / poolFeeDistribution, dispatcher
/// poolCalculator, InternalSwapPool _poolFees, Oracle _observationState / _observations, BidWall lastPoolTransaction / poolInfo.
struct Keys {
    pm: U256,
    fl: U256,
    fd: U256,
    rt: U256,
    ip: U256,
    os: U256,
    ob: U256,
    bl: U256,
    bi: U256,
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const E6: U256 = uint!(1000000_U256);
const BPS: U256 = uint!(10000_U256);
const ONE: U256 = U256::ONE;
const HOOK_FLAGS: u16 = 0x25dc;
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

fn slot(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn mapkey(k: U256, base: U256) -> U256 {
    U256::from_be_bytes(keccak256([k.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat()).0)
}

fn addr(v: U256) -> Address {
    Address::from_slice(&v.to_be_bytes::<32>()[12..])
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// TickMath.getSqrtPriceAtTick.
pub fn sqrt_at(tick: i32) -> U256 {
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

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / Uint::<512, 8>::from(d);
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

/// SqrtPriceMath.getNextSqrtPriceFromOutput (None where it reverts).
fn next_from_output(p: U256, l: U256, out: U256, zf: bool) -> Option<U256> {
    if p.is_zero() || l.is_zero() {
        return None;
    }
    if zf {
        let q = if out <= mask(160) { div_up(out << 96usize, l) } else { muldiv_up(out, ONE << 96usize, l)? };
        (p > q).then(|| p - q)
    } else {
        if out.is_zero() {
            return Some(p);
        }
        let n1 = l << 96usize;
        let prod = out.wrapping_mul(p);
        if prod / out != p || n1 <= prod {
            return None;
        }
        Some(muldiv_up(n1, p, n1 - prod)?).filter(|r| *r <= mask(160))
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

/// SwapMath.computeSwapStep, exact output, fee 0: (amount in, amount out).
fn step_out(cur: U256, tgt: U256, l: U256, rem: U256) -> Option<(U256, U256)> {
    let zf = cur >= tgt;
    let max = if zf { amount1(tgt, cur, l, false)? } else { amount0(cur, tgt, l, false)? };
    let (next, out) = if rem >= max { (tgt, max) } else { (next_from_output(cur, l, rem, zf)?, rem) };
    let ain = if zf { amount0(next, cur, l, true)? } else { amount1(cur, next, l, true)? };
    Some((ain, out))
}

/// Pool state of the PoolManager for one pool id.
struct Pm<'a> {
    s: &'a dyn State,
    hub: Address,
    base: U256,
    ts: i32,
}

struct Leg {
    out: U256,
    price: U256,
    liq: U256,
    fee: u32,
}

impl Pm<'_> {
    fn rd(&self, k: U256) -> U256 {
        slot(self.s, self.hub, k)
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let mut c = tick.div_euclid(self.ts);
        if !lte {
            c += 1;
        }
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.s.word(self.hub, self.base + U256::from(5u8), wp as i64);
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { ((c - bp as i32) * self.ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * self.ts, true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { ((c + (255 - bp as i32)) * self.ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * self.ts, true) }
        }
    }

    /// Pool.swap for amountSpecified = -x (x may be 0 only with `probe`). `probe` (for `slope`): once x is spent, keep walking
    /// through ranges without liquidity (they take and pay nothing) to the price where the next unit trades.
    fn swap(&self, zf: bool, x: U256, probe: bool) -> Option<Leg> {
        let s0 = self.rd(self.base);
        let (sqrt, tick) = (s0 & mask(160), s24(s0 >> 160usize));
        let pf = ((s0 >> 184usize) & mask(24)).to::<u32>();
        let lp = ((s0 >> 208usize) & mask(24)).to::<u32>();
        let pr = if zf { pf & 0xfff } else { pf >> 12 };
        if sqrt.is_zero() || lp > 1_000_000 || x.bit(127) {
            return None;
        }
        let fee = if pr == 0 { lp } else { pr + lp - (pr as u64 * lp as u64 / 1_000_000) as u32 };
        let limit = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
        if (zf && limit >= sqrt) || (!zf && limit <= sqrt) {
            return None;
        }
        let (mut rem, mut out, mut p, mut t, mut l) = (x, U256::ZERO, sqrt, tick, self.rd(self.base + U256::from(3u8)) & mask(128));
        for _ in 0..10_000 {
            if (rem.is_zero() && !(probe && l.is_zero())) || p == limit {
                break;
            }
            let (nt, init) = self.next_tick(t, zf);
            let nt = nt.clamp(MIN_TICK, MAX_TICK);
            let sn = sqrt_at(nt);
            let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
            let (np, ain, aout, fa) = step(p, tgt, l, rem, fee)?;
            rem = rem.checked_sub(ain + fa)?;
            out += aout;
            p = np;
            if p == sn {
                if init {
                    let kw = if nt < 0 { U256::MAX - U256::from((-(nt as i64) - 1) as u64) } else { U256::from(nt as u64) };
                    let net = lo(self.rd(mapkey(kw, self.base + U256::from(4u8))) >> 128usize) as i128;
                    let d = if zf { -net } else { net };
                    l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l.checked_add(U256::from(d as u128))? };
                    if l > mask(128) {
                        return None;
                    }
                }
                t = if zf { nt - 1 } else { nt };
            }
        }
        (rem.is_zero() && !out.bit(127)).then_some(Leg { out, price: p, liq: l, fee })
    }
}

#[derive(Clone, Copy, Default)]
struct Obs {
    ts: u32,
    cum: i64,
    init: bool,
}

fn w56(x: i128) -> i64 {
    (((x as i64) as u64) << 8) as i64 >> 8
}

/// Oracle.lte: 32-bit timestamp comparison, safe across one overflow.
fn lte(time: u32, a: u32, b: u32) -> bool {
    if a <= time && b <= time {
        return a <= b;
    }
    let adj = |v: u32| if v > time { v as u64 } else { v as u64 + (1 << 32) };
    adj(a) <= adj(b)
}

/// Oracle.twapTick(poolId, tick) at block time `time` (None where it reverts): mean tick over min(600 s, history), rounded down.
fn twap(s: &dyn State, o: Address, base: U256, index: u64, card: u64, tick: i32, time: u32) -> Option<i32> {
    let ob = |i: u64| {
        let v = slot(s, o, base + U256::from(i));
        Obs { ts: lo(v) as u32, cum: w56(((lo(v) >> 32) & ((1 << 56) - 1)) as i128), init: v.bit(88) }
    };
    let tr = |l: Obs, t: u32| Obs { ts: t, cum: w56(l.cum as i128 + tick as i128 * t.wrapping_sub(l.ts) as i128), init: true };
    let oldest = Some(ob((index + 1) % card)).filter(|o| o.init).unwrap_or_else(|| ob(0));
    let eff = 600.min(time.wrapping_sub(oldest.ts));
    if eff == 0 {
        return Some(tick);
    }
    let single = |ago: u32| -> Option<i64> {
        let newest = ob(index);
        if ago == 0 {
            return Some(if newest.ts != time { tr(newest, time) } else { newest }.cum);
        }
        let target = time.wrapping_sub(ago);
        let (b, a) = if lte(time, newest.ts, target) {
            (newest, if newest.ts == target { Obs::default() } else { tr(newest, target) })
        } else {
            let b = Some(ob((index + 1) % card)).filter(|o| o.init).unwrap_or_else(|| ob(0));
            if !lte(time, b.ts, target) {
                return None;
            }
            let (mut l, mut r) = ((index + 1) % card, (index + 1) % card + card - 1);
            let mut found = None;
            for _ in 0..64 {
                let i = (l + r) / 2;
                let before = ob(i % card);
                if !before.init {
                    l = i + 1;
                    continue;
                }
                let after = ob((i + 1) % card);
                let t_after = lte(time, before.ts, target);
                if t_after && lte(time, target, after.ts) {
                    found = Some((before, after));
                    break;
                }
                if t_after {
                    l = i + 1;
                } else {
                    r = i.checked_sub(1)?;
                }
            }
            found?
        };
        if target == b.ts {
            return Some(b.cum);
        }
        if target == a.ts {
            return Some(a.cum);
        }
        let (dt, td) = (a.ts.wrapping_sub(b.ts) as i64, target.wrapping_sub(b.ts) as i64);
        if dt == 0 {
            return None;
        }
        Some(w56(b.cum as i128 + w56(w56(a.cum as i128 - b.cum as i128) as i128 / dt as i128 * td as i128) as i128))
    };
    let d = single(0)? - single(eff)?;
    let w = eff as i64;
    let m = (((d / w) as i32) << 8) >> 8;
    Some(if d < 0 && d % w != 0 { m - 1 } else { m })
}

/// What InternalSwapPool.internalSwap does for this swap. `ein`/`tout` are what the hook settles (0 = no fill); `live`: the fill
/// mechanism exists (inventory, oracle history, in-range liquidity, buying with the paired token); `capped`: the real-valued
/// output is at or past the point where the inventory is exhausted; `next`: the TWAP-curve price after x.
#[derive(Default)]
struct Fill {
    ein: U256,
    tout: U256,
    next: U256,
    capped: bool,
    live: bool,
}

fn internal(p: &Params, s: &dyn State, pm: &Pm, zf: bool, x: U256) -> Option<Fill> {
    if zf != p.nz {
        return Some(Fill::default());
    }
    let inv = slot(s, p.isp, p.k.ip + ONE);
    let os = slot(s, p.orc, p.k.os);
    let (index, card) = ((os & mask(16)).to::<u64>(), ((os >> 16usize) & mask(16)).to::<u64>());
    if inv.is_zero() || card == 0 {
        return Some(Fill::default());
    }
    let t = twap(s, p.orc, p.k.ob, index, card, s24(pm.rd(pm.base) >> 160usize), s.timestamp() as u32)?;
    if t.abs() > MAX_TICK {
        return None;
    }
    let (sqrt, l) = (sqrt_at(t), pm.rd(pm.base + U256::from(3u8)) & mask(128));
    let tgt = if p.nz { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
    let (next, mut ein, mut tout, _) = step(sqrt, tgt, l, x, 0)?;
    let capped = tout >= inv;
    if tout > inv {
        (ein, tout) = step_out(sqrt, tgt, l, inv)?;
    }
    let live = !l.is_zero();
    if ein.is_zero() || tout.is_zero() {
        (ein, tout) = (U256::ZERO, U256::ZERO);
    }
    Some(Fill { ein, tout, next, capped, live })
}

fn hook_flags(h: Address) -> u16 {
    u16::from_be_bytes([h[18], h[19]]) & 0x3fff
}

fn view(s: &dyn State, to: Address, sig: &str, arg: &[u8]) -> Option<Vec<u8>> {
    s.call(to, &[&keccak256(sig.as_bytes())[..4], arg].concat()).filter(|r| r.len() >= 32)
}

fn view_addr(s: &dyn State, to: Address, sig: &str) -> Option<Address> {
    view(s, to, sig, &[]).map(|r| Address::from_slice(&r[12..32]))
}

/// The swap fee in 1/10000 before the sender's exemption: poolFeeDistribution[id] if active, else the global feeDistribution.
fn base_fee(s: &dyn State, hook: Address, fd: U256) -> U256 {
    let d = slot(s, hook, fd);
    (if (d >> 72usize) & U256::from(0xffu8) != U256::ZERO { d } else { slot(s, hook, U256::from(3u8)) }) & mask(24)
}

/// Learned once per pool: recognises a pool of the Flaunch PositionManager by the hook address flags (0x25dc), the key (fee 0,
/// tick spacing 60, this hook) hashing to the PoolId, the hook's own views (immutables) and its recorded paired token, and checks
/// that the fee calculator the hook routes the pool to returns the base fee unchanged (the StaticFeeCalculator). None otherwise.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let (h, ts) = (p.address, 60);
    let mut key = [0u8; 160];
    for (n, a) in p.tokens.iter().enumerate().take(2) {
        key[12 + 32 * n..32 * (n + 1)].copy_from_slice(a.as_slice());
    }
    key[96..128].copy_from_slice(&U256::from(ts).to_be_bytes::<32>());
    key[140..160].copy_from_slice(h.as_slice());
    if p.tokens.len() != 2 || hook_flags(h) != HOOK_FLAGS || keccak256(key) != p.id || view_addr(s, h, "poolManager()")? != p.hub {
        return None;
    }
    let id = U256::from_be_bytes(p.id.0);
    let k = |base: u8| mapkey(id, U256::from(base));
    let paired = slot(s, h, k(12));
    let nz = addr(paired & mask(160)) == p.tokens[0];
    if !paired.bit(160) || !(nz || addr(paired & mask(160)) == p.tokens[1]) {
        return None;
    }
    let isp = view_addr(s, h, "internalSwapPool()")?;
    let orc = view_addr(s, isp, "oracle()")?;
    if view_addr(s, h, "oracle()")? != orc {
        return None;
    }
    let calc = addr(slot(s, h, U256::from(5u8)));
    let mut stat = Address::ZERO;
    if !calc.is_zero() {
        let r = addr(slot(s, calc, k(3)));
        stat = if r.is_zero() { addr(slot(s, calc, ONE)) } else { r };
        let base = base_fee(s, h, k(1));
        for (zf, x) in [(true, U256::from(10u8).pow(U256::from(18u8))), (false, ONE)] {
            let w = |v: U256| v.to_be_bytes::<32>();
            let lim = if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE };
            let mut a = vec![];
            for v in [U256::from_be_slice(p.tokens[0].as_slice()), U256::from_be_slice(p.tokens[1].as_slice()), U256::ZERO, U256::from(ts), U256::from_be_slice(h.as_slice()), U256::from(zf as u8), U256::ZERO.wrapping_sub(x), lim, base] {
                a.extend(w(v));
            }
            let r = view(s, calc, "determineSwapFee((address,address,uint24,int24,address),(bool,int256,uint160),uint24)", &a)?;
            if U256::from_be_slice(&r[..32]) != base {
                return None;
            }
        }
    }
    Some(Params {
        sender: Address::ZERO,
        isp,
        orc,
        exempt: view_addr(s, h, "feeExemptions()")?,
        bw: view_addr(s, h, "bidWall()")?,
        calc,
        stat,
        nz,
        native: p.tokens[if nz { 0 } else { 1 }].is_zero(),
        ts,
        k: Keys { pm: mapkey(id, U256::from(6u8)), fl: k(14), fd: k(1), rt: k(3), ip: mapkey(id, ONE), os: k(2), ob: mapkey(id, ONE), bl: k(4), bi: k(3) },
    })
}

/// swap fee in 1/10000 charged on the output of the fill and of the pool leg: the base fee, routed through the pool's calculator
/// (must still be the static one learned by `params`), lowered to the sender's FeeExemptions flat fee when that is smaller.
fn fee(p: &Params, s: &dyn State, h: Address) -> Option<U256> {
    if addr(slot(s, h, U256::from(5u8))) != p.calc {
        return None;
    }
    if !p.calc.is_zero() {
        let r = addr(slot(s, p.calc, p.k.rt));
        if (if r.is_zero() { addr(slot(s, p.calc, ONE)) } else { r }) != p.stat {
            return None;
        }
    }
    let f = base_fee(s, h, p.k.fd);
    let e = slot(s, p.exempt, mapkey(U256::from_be_slice(p.sender.as_slice()), U256::ZERO));
    Some(if !f.is_zero() && e.bit(24) && (e & mask(24)) < f { e & mask(24) } else { f })
}

/// BidWall.checkStalePosition repositions the pool's BidWall liquidity inside beforeSwap (see `reposition`): the pool holds pending
/// fees and has had no fee deposit for staleTimeWindow (the clock is read only when there are pending fees).
fn stale(p: &Params, s: &dyn State) -> Option<bool> {
    let due = slot(s, p.bw, p.k.bl).checked_add(slot(s, p.bw, ONE))?;
    Some(!slot(s, p.bw, p.k.bi + ONE).is_zero() && due <= U256::from(s.timestamp()))
}

/// PoolManager storage edited by the BidWall reposition; every other read goes to the real state.
struct Over<'a> {
    s: &'a dyn State,
    hub: Address,
    m: RefCell<HashMap<B256, U256>>,
}

impl State for Over<'_> {
    fn slot(&self, a: Address, k: B256) -> U256 {
        if a == self.hub && let Some(v) = self.m.borrow().get(&k) {
            return *v;
        }
        self.s.slot(a, k)
    }
    fn balance(&self, a: Address) -> U256 {
        self.s.balance(a)
    }
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>> {
        self.s.call(to, data)
    }
    fn number(&self) -> u64 {
        self.s.number()
    }
    fn l1_number(&self) -> u64 {
        self.s.l1_number()
    }
    fn timestamp(&self) -> u64 {
        self.s.timestamp()
    }
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        let key = B256::from(mapkey(twos(k as i32), base));
        self.m.borrow().get(&key).copied().filter(|_| a == self.hub).unwrap_or_else(|| self.s.word(a, base, k))
    }
}

fn twos(t: i32) -> U256 {
    if t < 0 { U256::MAX - U256::from((-(t as i64) - 1) as u64) } else { U256::from(t as u64) }
}

/// Pool.modifyLiquidity by the BidWall (storage effects on ticks, bitmap and in-range liquidity; no fees: LP fee 0) on `o`.
/// Returns the (amount0, amount1) the caller receives (> 0) or pays (< 0); None where the PoolManager reverts.
fn modify(o: &Over, base: U256, ts: i32, lower: i32, upper: i32, d: i128) -> Option<(i128, i128)> {
    if d == 0 || lower >= upper || lower < MIN_TICK || upper > MAX_TICK || lower % ts != 0 || upper % ts != 0 {
        return None;
    }
    let rd = |k: U256| o.slot(o.hub, B256::from(k));
    let wr = |k: U256, v: U256| _ = o.m.borrow_mut().insert(B256::from(k), v);
    let s0 = rd(base);
    let (sqrt, tick) = (s0 & mask(160), s24(s0 >> 160usize));
    let max_gross = u128::MAX / (((MAX_TICK / ts - MIN_TICK / ts) + 1) as u128);
    for (t, up) in [(lower, false), (upper, true)] {
        let k = mapkey(twos(t), base + U256::from(4u8));
        let v = rd(k);
        let (g, n) = (lo(v & mask(128)), lo(v >> 128usize) as i128);
        let g2 = if d < 0 { g.checked_sub(d.unsigned_abs())? } else { g.checked_add(d as u128)? };
        if d > 0 && g2 > max_gross {
            return None;
        }
        let n2 = if up { n.checked_sub(d)? } else { n.checked_add(d)? };
        wr(k, U256::from(g2) | U256::from(n2 as u128) << 128usize);
        if (g2 == 0) != (g == 0) {
            let (c, kw) = (t / ts, mapkey(twos((t / ts) >> 8), base + U256::from(5u8)));
            wr(kw, rd(kw) ^ (ONE << (c & 255) as usize));
        }
    }
    let (a, b) = (sqrt_at(lower), sqrt_at(upper));
    let amt = |x: Option<U256>, up: bool| -> Option<i128> { Some(if up { -(lo(x?) as i128) } else { lo(x?) as i128 }) };
    let (r0, r1) = (d > 0, d > 0);
    let a0 = |p: U256, q: U256| amt(amount0(p, q, U256::from(d.unsigned_abs()), r0), r0);
    let a1 = |p: U256, q: U256| amt(amount1(p, q, U256::from(d.unsigned_abs()), r1), r1);
    if tick < lower {
        Some((a0(a, b)?, 0))
    } else if tick < upper {
        let lk = base + U256::from(3u8);
        let l = lo(rd(lk) & mask(128));
        wr(lk, U256::from(if d < 0 { l.checked_sub(d.unsigned_abs())? } else { l.checked_add(d as u128)? }));
        Some((a0(sqrt, b)?, a1(a, sqrt)?))
    } else {
        Some((0, a1(a, b)?))
    }
}

/// TickFinder.singleSidedPosition: (lower, upper, liquidity) of the one-spacing position `amount` buys just beyond `cur`, if any.
fn single_sided(cur: i32, zero: bool, amount: U256) -> Option<(i32, i32, u128)> {
    let valid = |t: i32, down: bool| {
        let t = t.clamp(-887160, 887160);
        if t % 60 == 0 {
            return t;
        }
        let r = t / 60 * 60 - if t < 0 { 60 } else { 0 };
        if down { r } else { r + 60 }
    };
    let cur = cur.clamp(MIN_TICK, MAX_TICK);
    let (lower, upper) = if zero {
        let l = valid(cur + 1, false);
        (l, l + 60)
    } else {
        let u = valid(cur - 1, true);
        (u - 60, u)
    };
    if (zero && lower <= cur) || (!zero && upper > cur) {
        return None;
    }
    let (a, b) = (sqrt_at(lower), sqrt_at(upper));
    let q = ONE << 96usize;
    let l = if zero { muldiv(amount, muldiv(a, b, q)?, b - a)? } else { muldiv(amount, q, b - a)? };
    (!l.is_zero() && l <= mask(128)).then(|| (lower, upper, lo(l)))
}

/// BidWall._reposition as run by checkStalePosition in beforeSwap: the old range is removed, a new single-sided one opened.
/// Returns the PoolManager storage after it (None where it reverts).
fn reposition<'a>(p: &Params, s: &'a dyn State, pool: &Pool, pm: &Pm) -> Option<Over<'a>> {
    let o = Over { s, hub: pool.hub, m: Default::default() };
    let info = slot(s, p.bw, p.k.bi);
    let (init, tl, tu) = ((info >> 8usize) & U256::from(0xffu8) != U256::ZERO, s24(info >> 16usize), s24(info >> 40usize));
    let tick = s24(pm.rd(pm.base) >> 160usize);
    let mut eth = slot(s, p.bw, p.k.bi + ONE);
    if init {
        let mut key = p.bw.to_vec();
        key.extend(&tl.to_be_bytes()[1..]);
        key.extend(&tu.to_be_bytes()[1..]);
        key.extend(b"bidwall");
        key.resize(58, 0);
        let lb = lo(pm.rd(mapkey(U256::from_be_bytes(keccak256(key).0), pm.base + U256::from(6u8))) & mask(128));
        let (a0, a1) = modify(&o, pm.base, p.ts, tl, tu, -i128::try_from(lb).ok()?)?;
        eth += U256::from((if p.nz { a0 } else { a1 }) as u128);
    }
    let os = slot(s, p.orc, p.k.os);
    let (index, card) = ((os & mask(16)).to::<u64>(), ((os >> 16usize) & mask(16)).to::<u64>());
    let mut cur = tick;
    let t = if card == 0 { tick } else { twap(s, p.orc, p.k.ob, index, card, tick, s.timestamp() as u32)? };
    if p.nz == (t > cur) {
        cur = t;
    }
    if p.nz == (tick > cur) {
        cur = tick;
    }
    if !eth.is_zero() && let Some((l, u, d)) = single_sided(cur, p.nz, eth) {
        modify(&o, pm.base, p.ts, l, u, i128::try_from(d).ok()?)?;
    }
    Some(o)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`, and the marginal rate just after it.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit(127) {
        return None;
    }
    let (zf, h) = (i == 0, pool.address);
    let pm = Pm { s, hub: pool.hub, base: p.k.pm, ts: p.ts };
    if pm.rd(pm.base) & mask(160) == U256::ZERO {
        return None;
    }
    let at = slot(s, h, p.k.fl);
    if !at.is_zero() && at > U256::from(s.timestamp()) {
        return None;
    }
    let f = fee(p, s, h)?;
    let fi = internal(p, s, &pm, zf, x)?;
    let i128max = (ONE << 127usize) - ONE;
    if fi.ein > x || fi.ein > i128max || fi.tout > i128max || (p.native && fi.ein > s.balance(pool.hub)) {
        return None;
    }
    let rem = x - fi.ein;
    // BidWall.checkStalePosition runs after the fill and before the pool leg
    let over = if stale(p, s)? { Some(reposition(p, s, pool, &pm)?) } else { None };
    let pm = Pm { s: over.as_ref().map_or(s, |o| o as &dyn State), ..pm };
    let leg = if rem.is_zero() { None } else { Some(pm.swap(zf, rem, false)?) };
    let pout = leg.as_ref().map_or(U256::ZERO, |l| l.out);
    let out = fi.tout + pout - fi.tout * f / BPS - pout * f / BPS;
    if out.bit(127) {
        return None;
    }
    let m = if !rate {
        0.0
    } else {
        let ff = 1.0 - f64_of(f) / 1e4;
        if fi.live && !fi.capped {
            let sp = f64_of(fi.next) / 2f64.powi(96);
            ff * if zf { sp * sp } else { 1.0 / (sp * sp) }
        } else {
            // the price where the next unit trades (after empty ranges); no liquidity left: the rate is 0
            let n = pm.swap(zf, rem, true)?;
            let (g, sp) = (1.0 - n.fee as f64 / 1e6, f64_of(n.price) / 2f64.powi(96));
            if n.liq.is_zero() { 0.0 } else { ff * if zf { g * sp * sp } else { g / (sp * sp) } }
        }
    };
    Some((out, m))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x, in token units: on the TWAP curve while the inventory lasts, then the
/// pool's rate after the remainder x - ein (the output is not concave at that point when the pool's rate is the higher one).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}

/// (paired token taken, memecoin paid) by the InternalSwapPool fill of exact input x, as the hook settles it; (0, 0) if none.
pub fn fill(p: &Params, s: &dyn State, pool: &Pool, i: usize, x: U256) -> Option<(U256, U256)> {
    let pm = Pm { s, hub: pool.hub, base: p.k.pm, ts: p.ts };
    internal(p, s, &pm, i == 0, x).map(|f| (f.ein, f.tout))
}

/// (c, r) with quote(x) <= c + r*x for every x >= 0 of the real-valued curve (add the engine's rounding slack, as for any port).
/// r = (1 - fee) * b, b = the pool's marginal rate at its first liquid price (the rate after the inventory is exhausted);
/// c = (1 - fee) * max over 0 <= x <= x_cap of (g(x) - b*x), g the TWAP curve (constant liquidity L from the TWAP price) and
/// x_cap the input that buys the whole inventory; c = 0 without a fill. Tightest line of slope r: touches the curve at the
/// maximiser (g'(x*) = b, or x_cap when the TWAP rate stays above b: then the output is concave and this is the tangent at the kink).
pub fn bound(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64)> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let (zf, h) = (i == 0, pool.address);
    let pm = Pm { s, hub: pool.hub, base: p.k.pm, ts: p.ts };
    let ff = 1.0 - f64_of(fee(p, s, h)?) / 1e4;
    let over = if stale(p, s)? { Some(reposition(p, s, pool, &pm)?) } else { None };
    let n = Pm { s: over.as_ref().map_or(s, |o| o as &dyn State), ..pm }.swap(zf, U256::ZERO, true)?;
    let (g, sp) = (1.0 - n.fee as f64 / 1e6, f64_of(n.price) / 2f64.powi(96));
    let b = if n.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) };
    let inv = slot(s, p.isp, p.k.ip + ONE);
    let os = slot(s, p.orc, p.k.os);
    let (index, card) = ((os & mask(16)).to::<u64>(), ((os >> 16usize) & mask(16)).to::<u64>());
    let l = pm.rd(pm.base + U256::from(3u8)) & mask(128);
    if inv.is_zero() || zf != p.nz || card == 0 || l.is_zero() {
        return Some((0.0, ff * b * (1.0 + 1e-12)));
    }
    let t = twap(s, p.orc, p.k.ob, index, card, s24(pm.rd(pm.base) >> 160usize), s.timestamp() as u32)?;
    let (sqrt, tgt) = (sqrt_at(t), if p.nz { MIN_SQRT + ONE } else { MAX_SQRT - ONE });
    let cap = f64_of(step_out(sqrt, tgt, l, inv)?.0);
    let (sc, lf) = (f64_of(sqrt) / 2f64.powi(96), f64_of(l));
    // g(x) and the x where g'(x) = b: zf: g = L s^2 x / (L + x s), g' = (L s / (L + x s))^2; else g = x / (s (s + x / L)), g' = 1 / (s + x / L)^2
    let gx = |x: f64| if zf { lf * sc * sc * x / (lf + x * sc) } else { x / (sc * (sc + x / lf)) };
    let root = if b <= 0.0 {
        cap
    } else if zf {
        if b < sc * sc { lf * (1.0 / b.sqrt() - 1.0 / sc) } else { 0.0 }
    } else if b < 1.0 / (sc * sc) {
        lf * (1.0 / b.sqrt() - sc)
    } else {
        0.0
    };
    let xs = root.min(cap);
    Some((ff * (gx(xs) - b * xs).max(0.0) * (1.0 + 1e-12), ff * b * (1.0 + 1e-12)))
}

/// An upper bound on the token j any exact-input swap in this state can pay out, in either direction and of any size. Sources:
/// the PoolManager pool, with every liquidity segment between initialized ticks counted at the most of token j it can hold over all
/// prices (rounded up; for the paired token only the part on the side the price moves to), taken after the BidWall reposition when the pool is stale (the reposition moves liquidity before the pool
/// leg; its new range is counted by the same rule, so the pending fees are in it), plus the ISP inventory when j is the memecoin
/// (the fill pays it out of the hook after settling it into the PoolManager). Fees only lower the payout; nothing else is paid.
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    if j > 1 {
        return None;
    }
    let pm = Pm { s, hub: pool.hub, base: p.k.pm, ts: p.ts };
    let over = if stale(p, s)? { Some(reposition(p, s, pool, &pm)?) } else { None };
    let pm = Pm { s: over.as_ref().map_or(s, |o| o as &dyn State), ..pm };
    let (mut total, mut l, mut prev) = (U256::ZERO, 0i128, MIN_TICK);
    let paired = j != if p.nz { 1 } else { 0 };
    let cur = pm.rd(pm.base) & mask(160);
    let mut seg = |l: i128, a: i32, b: i32| -> Option<()> {
        if l > 0 && b > a {
            let (mut sa, mut sb, lq) = (sqrt_at(a), sqrt_at(b), U256::from(l as u128));
            // paying the paired token moves the price only toward it: count only the part of each segment on that side of the price
            if paired {
                if j == 0 { sa = sa.max(cur) } else { sb = sb.min(cur) }
                if sa >= sb {
                    return Some(());
                }
            }
            total = total.saturating_add(if j == 1 { amount1(sa, sb, lq, true)? } else { amount0(sa, sb, lq, true)? });
        }
        Some(())
    };
    for wp in (MIN_TICK / p.ts >> 8) - 1..=(MAX_TICK / p.ts >> 8) {
        let w = pm.s.word(pm.hub, pm.base + U256::from(5u8), wp as i64);
        for b in 0..256 {
            if w.bit(b) {
                let t = ((wp * 256 + b as i32) * p.ts).clamp(MIN_TICK, MAX_TICK);
                seg(l, prev, t)?;
                l += lo(pm.rd(mapkey(twos(t), pm.base + U256::from(4u8))) >> 128usize) as i128;
                prev = t;
            }
        }
    }
    seg(l, prev, MAX_TICK)?;
    // the ISP inventory is paid only on buys of the memecoin; pending BidWall fees are paired token
    total = total.saturating_add(if paired { slot(s, p.bw, p.k.bi + ONE) } else { slot(s, p.isp, p.k.ip + ONE) });
    Some(total.saturating_add(ONE))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Zero;
    impl State for Zero {
        fn slot(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn number(&self) -> u64 {
            0
        }
        fn l1_number(&self) -> u64 {
            0
        }
        fn timestamp(&self) -> u64 {
            0
        }
    }

    #[test]
    fn recognition() {
        let tokens = vec![Address::ZERO, Address::repeat_byte(2)];
        let mut pool = Pool { address: Address::repeat_byte(1), hub: Address::repeat_byte(9), id: B256::repeat_byte(7), tokens: tokens.clone() };
        assert!(params(&Zero, &pool).is_none(), "flags");
        let mut h = [0u8; 20];
        h[18..].copy_from_slice(&HOOK_FLAGS.to_be_bytes());
        pool.address = Address::from(h);
        assert!(params(&Zero, &pool).is_none(), "key does not hash to the id");
        let mut key = [0u8; 160];
        key[32 + 12..64].copy_from_slice(tokens[1].as_slice());
        key[96..128].copy_from_slice(&U256::from(60u8).to_be_bytes::<32>());
        key[140..].copy_from_slice(&h);
        pool.id = keccak256(key);
        assert!(params(&Zero, &pool).is_none(), "the hook answers no views");
    }

    #[test]
    fn tick_math_and_finder() {
        assert_eq!(sqrt_at(0), ONE << 96usize);
        assert_eq!(sqrt_at(MIN_TICK), MIN_SQRT);
        assert_eq!(sqrt_at(MAX_TICK), MAX_SQRT);
        // TickFinder documentation: tick 6931 -> (6960, 7020); tick -6932 -> (-7020, -6960)
        let big = U256::from(10u8).pow(U256::from(20u8));
        assert_eq!(single_sided(6931, true, big).map(|r| (r.0, r.1)), Some((6960, 7020)));
        assert_eq!(single_sided(-6932, false, big).map(|r| (r.0, r.1)), Some((-7020, -6960)));
        assert_eq!(single_sided(887200, true, big), None);
    }
}
