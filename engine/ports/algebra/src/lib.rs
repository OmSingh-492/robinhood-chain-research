use alloy_primitives::{Address, B256, I256, U256, keccak256, uint};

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

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// V19: Camelot V3 / Algebra V1.9 with directional fees (factory 0x1a3c..).
/// V10: Algebra V1.0 single fee (factory 0x9c2a..).
/// Integral: Algebra Integral 1.0 - 1.2.2 (any factory: found by its interface), linked-list ticks, the fee from its
/// plugin (`Plug`), the layouts learned from the contracts' own getters (`layout`).
/// I10: Algebra Integral 1.0 (factory 0xd490..): fees written by the DataStorageOperator, limit orders.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    V19,
    V10,
    Integral,
    I10,
}

#[derive(Clone, Copy, Debug, Default)]
struct Cfg {
    a1: u16,
    a2: u16,
    b1: u32,
    b2: u32,
    g1: u16,
    g2: u16,
    vb: u32,
    vg: u16,
    base: u16,
}

pub struct Params {
    kind: Kind,
    token0: Address,
    dso: Address,
    cfg: [Cfg; 2],
    plugin: Address,
    status_ok: bool,
    lay: Lay,
}

/// How an Integral pool's plugin gives a swap its fee.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Plug {
    /// No plugin: the pool's own fee.
    None,
    /// CamelotBasePlugin, SheriffBasePlugin: the adaptive fee (where its flag is on) scaled by the sliding factors (where
    /// theirs is), returned as the pool's fee override.
    Sliding,
    /// AlgebraBasePluginV1 (Integral 1.0): the first swap of a second writes a timepoint and SETS the pool's fee to the
    /// adaptive fee there; later swaps of that second pay the pool's fee.
    Sets,
    /// AlgebraUpgradeablePlugin, NamiPluginV1Diamond (storage by namespace): the adaptive fee, then Nami's fee override
    /// module where its storage is set (`nami`), returned as the pool's fee override.
    Spaced,
}

/// Where an Integral pool and its plugin keep what a swap reads (`layout`).
#[derive(Clone, Copy, Debug)]
struct Lay {
    plug: Plug,
    /// the pool's slot of nextTickGlobal @0, prevTickGlobal @24, liquidity @48 (9; Integral 1.0: 8)
    lw: u8,
    /// plugin: timepoints[i] at tp + i
    tp: U256,
    /// plugin: timepointIndex @0, lastTimepointTimestamp @16, isInitialized @48
    ix: U256,
    /// plugin: the packed 144-bit AdaptiveFee configuration, (slot, shift)
    cfg: (U256, usize),
    /// the volatility oracle's averaging window, seconds (1 day; Sheriff: 4 hours)
    window: u32,
}

/// CamelotBasePlugin's layout (SheriffBasePlugin's too): the fee configuration in slot 0, timepoints from slot 1.
const CAMELOT: Lay = Lay { plug: Plug::Sliding, lw: 9, tp: uint!(1_U256), ix: uint!(65537_U256), cfg: (U256::ZERO, 0), window: WINDOW };

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const WINDOW: u32 = 86_400;

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
}

fn addr(s: &str) -> Address {
    s.parse().unwrap()
}

fn mask(bits: usize) -> U256 {
    if bits >= 256 { U256::MAX } else { (U256::from(1u8) << bits) - U256::from(1u8) }
}

fn lo(x: U256) -> u128 {
    let l = x.as_limbs();
    (l[1] as u128) << 64 | l[0] as u128
}

fn slot(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

/// Solidity mapping slot for key `k` (int, sign-extended) at base slot `base`.
fn mkey(k: i64, base: u64) -> U256 {
    let kw = if k < 0 { U256::MAX - U256::from((-k - 1) as u64) } else { U256::from(k as u64) };
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&kw.to_be_bytes::<32>());
    b[32..].copy_from_slice(&U256::from(base).to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn s24(x: i128) -> i32 {
    ((x << 104) >> 104) as i32
}

fn w56(x: i128) -> i128 {
    (x << 72) >> 72
}

fn m88(x: U256) -> U256 {
    x & mask(88)
}

fn m144(x: U256) -> U256 {
    x & mask(144)
}

fn m160(x: U256) -> U256 {
    x & mask(160)
}

fn div(a: i128, d: u32) -> Option<i128> {
    (d != 0).then(|| a / d as i128)
}

/// getSqrtRatioAtTick's factors (bit i + 1 of |tick|).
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

fn sqrt_at(tick: i32) -> U256 {
    let a = tick.unsigned_abs();
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { U256::from(1u8) << 128usize };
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

fn min_sqrt() -> U256 {
    U256::from(4295128739u64)
}

fn max_sqrt() -> U256 {
    uint!(0xfffd8963efd1fc6a506488495d951d5263988d26_U256)
}

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let q = p / alloy_primitives::ruint::Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let rem = p % alloy_primitives::ruint::Uint::<512, 8>::from(d);
    Some(if rem.is_zero() { r } else { r.checked_add(U256::from(1u8))? })
}

fn div_up(a: U256, b: U256) -> U256 {
    a / b + U256::from((!(a % b).is_zero()) as u8)
}

/// TokenDeltaMath.getToken0Delta
fn amount0(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    if a.is_zero() {
        return None;
    }
    let (n1, n2) = (l << 96usize, b - a);
    Some(if up { div_up(muldiv_up(n1, n2, b)?, a) } else { muldiv(n1, n2, b)? / a })
}

/// TokenDeltaMath.getToken1Delta
fn amount1(a: U256, b: U256, l: U256, up: bool) -> Option<U256> {
    let (a, b) = if a > b { (b, a) } else { (a, b) };
    let q = U256::from(1u8) << 96usize;
    if up { muldiv_up(l, b - a, q) } else { muldiv(l, b - a, q) }
}

/// PriceMovementMath.getNewPriceAfterInput (exact input only)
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
        Some(div_up(n1, n1.checked_div(p)?.checked_add(x)?))
    } else {
        let q = if x <= mask(160) { (x << 96usize).checked_div(l)? } else { muldiv(x, U256::from(1u8) << 96usize, l)? };
        let r = p.checked_add(q)?;
        (r <= mask(160)).then_some(r)
    }
}

/// PriceMovementMath.movePriceTowardsTarget, exact-input branch. Returns (price, input, output, fee).
fn mv(zf: bool, cur: U256, tgt: U256, l: U256, amt: U256, fee: u32) -> Option<(U256, U256, U256, U256)> {
    let e6 = U256::from(1_000_000u32);
    let f = U256::from(fee);
    let after = muldiv(amt, e6 - f, e6)?;
    let full = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let (np, inp, fa);
    if after >= full {
        np = tgt;
        inp = full;
        fa = muldiv_up(full, f, e6 - f)?;
    } else {
        np = next_from_input(cur, l, after, zf)?;
        if tgt != np {
            inp = if zf { amount0(np, cur, l, true)? } else { amount1(cur, np, l, true)? };
            fa = amt.checked_sub(inp)?;
        } else {
            inp = full;
            fa = muldiv_up(full, f, e6 - f)?;
        }
    }
    let out = if zf { amount1(np, cur, l, false)? } else { amount0(cur, np, l, false)? };
    Some((np, inp, out, fa))
}

fn add_delta(l: U256, d: i128) -> Option<U256> {
    if d < 0 { l.checked_sub(U256::from(d.unsigned_abs())) } else { l.checked_add(U256::from(d as u128)) }
}

fn cfg_at(s: &dyn State, a: Address, k: u64) -> Cfg {
    let w = slot(s, a, U256::from(k));
    let f = |sh: usize, n: usize| lo((w >> sh) & mask(n)) as u64;
    Cfg {
        a1: f(0, 16) as u16,
        a2: f(16, 16) as u16,
        b1: f(32, 32) as u32,
        b2: f(64, 32) as u32,
        g1: f(96, 16) as u16,
        g2: f(112, 16) as u16,
        vb: f(128, 32) as u32,
        vg: f(160, 16) as u16,
        base: f(176, 16) as u16,
    }
}

// ---- AdaptiveFee (DataStorage side) ----

/// exp(x, g, g^8) series from AdaptiveFee.exp
fn expo(x: U256, g: U256, mut h: U256) -> U256 {
    let mut lx = x;
    let mut res = h;
    h /= g;
    res += lx * h;
    h /= g;
    lx *= x;
    res += lx * h / U256::from(2u8);
    h /= g;
    lx *= x;
    res += lx * h / U256::from(6u8);
    h /= g;
    lx *= x;
    res += lx * h / U256::from(24u8);
    h /= g;
    lx *= x;
    res += lx * h / U256::from(120u8);
    h /= g;
    lx *= x;
    res += lx * h / U256::from(720u32);
    lx *= x;
    res += lx * g / U256::from(5040u32) + lx * x / U256::from(40320u32);
    res
}

fn sigmoid(x: U256, g: u16, alpha: u16, beta: U256) -> U256 {
    let g = U256::from(g);
    let g8 = g.pow(U256::from(8u8));
    let (al, six) = (U256::from(alpha), U256::from(6u8) * g);
    if x > beta {
        let x = x - beta;
        if x >= six {
            return al;
        }
        let ex = expo(x, g, g8);
        al * ex / (g8 + ex)
    } else {
        let x = beta - x;
        if x >= six {
            return U256::ZERO;
        }
        let ex = g8 + expo(x, g, g8);
        al * g8 / ex
    }
}

fn adaptive(vol: U256, vpl: U256, c: &Cfg) -> u32 {
    let mut sum = sigmoid(vol, c.g1, c.a1, U256::from(c.b1)) + sigmoid(vol, c.g2, c.a2, U256::from(c.b2));
    if sum > U256::from(u16::MAX) {
        sum = U256::from(u16::MAX);
    }
    let f = U256::from(c.base) + sigmoid(vpl, c.vg, lo(sum) as u16, U256::from(c.vb));
    lo(f & mask(16)) as u32
}

// ---- DataStorage: circular timepoint array, 2 storage slots per timepoint ----

#[derive(Clone, Copy, Default)]
struct Tp {
    init: bool,
    ts: u32,
    tc: i128,
    spl: U256,
    vol: U256,
    avg: i32,
    vpl: U256,
}

fn lte(a: u32, b: u32, t: u32) -> bool {
    let mut r = a > t;
    if r == (b > t) {
        r = a <= b;
    }
    r
}

fn vol_range(dt: i128, t0: i128, t1: i128, a0: i128, a1: i128) -> Option<U256> {
    if dt == 0 {
        return None;
    }
    let i = |x: i128| I256::try_from(x).unwrap();
    let (dt, one, two, six) = (i(dt), i(1), i(2), i(6));
    let k = i(t1 - t0) - i(a1 - a0);
    let b = i(t0 - a0) * dt;
    let sq = dt * (dt + one) * (two * dt + one);
    let seq = dt * (dt + one);
    let num = k * k * sq + six * b * k * seq + six * dt * b * b;
    Some((num / (six * dt * dt)).into_raw())
}

/// DataStorage.createNewTimepoint
fn create(last: Tp, ts: u32, tick: i32, prev: i32, liq: u128, avg: i32, vpl_add: u128) -> Option<Tp> {
    let delta = ts.wrapping_sub(last.ts);
    let d = delta as i128;
    let den = U256::from(if liq > 0 { liq } else { 1 });
    Some(Tp {
        init: true,
        ts,
        tc: w56(last.tc + tick as i128 * d),
        spl: m160(last.spl + (U256::from(delta) << 128usize) / den),
        vol: m88(last.vol + m88(vol_range(d, prev as i128, tick as i128, last.avg as i128, avg as i128)?)),
        avg,
        vpl: m144(last.vpl + U256::from(vpl_add)),
    })
}

/// DataStorageOperator storage view with at most one overlaid (just written) timepoint.
struct Dso<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Option<(u16, Tp)>,
}

impl Dso<'_> {
    fn tp(&self, i: u16) -> Tp {
        if let Some((j, t)) = self.ov
            && j == i
        {
            return t;
        }
        let w0 = slot(self.s, self.a, U256::from(2 * i as u64));
        let w1 = slot(self.s, self.a, U256::from(2 * i as u64 + 1));
        let f = |w: U256, sh: usize, n: usize| (w >> sh) & mask(n);
        Tp {
            init: !f(w0, 0, 8).is_zero(),
            ts: lo(f(w0, 8, 32)) as u32,
            tc: w56(lo(f(w0, 40, 56)) as i128),
            spl: f(w0, 96, 160),
            vol: f(w1, 0, 88),
            avg: s24(lo(f(w1, 88, 24)) as i128),
            vpl: f(w1, 112, 144),
        }
    }

    fn avg_tick(&self, time: u32, tick: i32, idx: u16, oldest: u16, last_ts: u32, last_tc: i128) -> Option<i128> {
        let o = self.tp(oldest);
        let ws = time.wrapping_sub(WINDOW);
        if lte(o.ts, ws, time) {
            if lte(last_ts, ws, time) {
                let st = self.tp(idx.wrapping_sub(1));
                if st.init { div(w56(last_tc - st.tc), last_ts.wrapping_sub(st.ts)) } else { Some(tick as i128) }
            } else {
                let sw = self.single(time, WINDOW, tick, idx, oldest, 0)?;
                div(w56(last_tc - sw.tc), last_ts.wrapping_sub(time).wrapping_add(WINDOW))
            }
        } else if last_ts == o.ts {
            Some(tick as i128)
        } else {
            div(w56(last_tc - o.tc), last_ts.wrapping_sub(o.ts))
        }
    }

    fn bsearch(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tp, Tp)> {
        let mut left = oldest as u128;
        let mut right = if last >= oldest { last as u128 } else { last as u128 + 65536 };
        let mut cur = (left + right) >> 1;
        for _ in 0..512 {
            let bo = self.tp(cur as u16);
            if bo.init {
                if lte(bo.ts, target, time) {
                    let ao = self.tp((cur + 1) as u16);
                    if ao.init {
                        if lte(target, ao.ts, time) {
                            return Some((bo, ao));
                        }
                        left = cur + 1;
                    } else {
                        return Some((bo, bo));
                    }
                } else {
                    right = cur.wrapping_sub(1);
                }
            } else {
                left = cur + 1;
            }
            cur = left.wrapping_add(right) >> 1;
        }
        None
    }

    fn single(&self, time: u32, secs: u32, tick: i32, idx: u16, oldest: u16, liq: u128) -> Option<Tp> {
        let target = time.wrapping_sub(secs);
        let last = self.tp(idx);
        if secs == 0 || lte(last.ts, target, time) {
            if last.ts == target {
                return Some(last);
            }
            let avg = s24(self.avg_tick(time, tick, idx, oldest, last.ts, last.tc)?);
            let mut prev = tick;
            if idx != oldest {
                let pl = self.tp(idx.wrapping_sub(1));
                prev = s24(div(w56(last.tc - pl.tc), last.ts.wrapping_sub(pl.ts))?);
            }
            return create(last, target, tick, prev, liq, avg, 0);
        }
        if !lte(self.tp(oldest).ts, target, time) {
            return None;
        }
        let (bo, ao) = self.bsearch(time, target, idx, oldest)?;
        if target == ao.ts {
            return Some(ao);
        }
        let mut r = bo;
        if target != bo.ts {
            let dt = ao.ts.wrapping_sub(bo.ts);
            if dt == 0 {
                return None;
            }
            let td = target.wrapping_sub(bo.ts);
            let (dtu, tdu) = (U256::from(dt), U256::from(td));
            r.tc = w56(r.tc + w56(ao.tc - bo.tc) / dt as i128 * td as i128);
            r.spl = m160(r.spl + m160(ao.spl.wrapping_sub(bo.spl)) * tdu / dtu);
            r.vol = m88(r.vol + m88(m88(ao.vol.wrapping_sub(bo.vol)) / dtu * tdu));
            r.vpl = m144(r.vpl + m144(ao.vpl.wrapping_sub(bo.vpl)) / dtu * tdu);
        }
        Some(r)
    }

    fn write(&self, idx: u16, ts: u32, tick: i32, liq: u128, vpl: u128) -> Option<(u16, Option<Tp>)> {
        let last = self.tp(idx);
        if last.ts == ts {
            return Some((idx, None));
        }
        let nidx = idx.wrapping_add(1);
        let oldest = if self.tp(nidx).init { nidx } else { 0 };
        let avg = s24(self.avg_tick(ts, tick, idx, oldest, last.ts, last.tc)?);
        let mut prev = tick;
        if idx != oldest {
            let pl = self.tp(idx.wrapping_sub(1));
            prev = s24(div(w56(last.tc - pl.tc), last.ts.wrapping_sub(pl.ts))?);
        }
        Some((nidx, Some(create(last, ts, tick, prev, liq, avg, vpl)?)))
    }

    fn averages(&self, time: u32, tick: i32, idx: u16, liq: u128) -> Option<(U256, U256)> {
        let nidx = idx.wrapping_add(1);
        let (oldest_i, oldest) = if self.tp(nidx).init { (nidx, self.tp(nidx)) } else { (0, self.tp(0)) };
        let end = self.single(time, 0, tick, idx, oldest_i, liq)?;
        if lte(oldest.ts, time.wrapping_sub(WINDOW), time) {
            let st = self.single(time, WINDOW, tick, idx, oldest_i, liq)?;
            Some((m88(end.vol.wrapping_sub(st.vol)) / U256::from(WINDOW), m144(end.vpl.wrapping_sub(st.vpl)) >> 57))
        } else if time != oldest.ts {
            let d = U256::from(time.wrapping_sub(oldest.ts));
            Some((m88(end.vol.wrapping_sub(oldest.vol)) / d, m144(end.vpl.wrapping_sub(oldest.vpl)) >> 57))
        } else {
            Some((U256::ZERO, U256::ZERO))
        }
    }
}

// ---- Tick data ----

/// V1 family: tickTable bit of the (compressed) tick, `spacing` = 1 (V1.9) or 60 (V1.0). Returns the next
/// tick in the same 256-bit row, or the row boundary (uninitialized), bounded to the tick range.
fn next_init(s: &dyn State, a: Address, tick: i32, lte_: bool, spacing: i32) -> (i32, bool) {
    let bound = |t: i32| (t * spacing).clamp(MIN_TICK, MAX_TICK);
    let row = |r: i32| s.word(a, U256::from(6u8), r as i64);
    let c = tick.div_euclid(spacing);
    if lte_ {
        let (r, b) = (c >> 8, (c & 255) as usize);
        let m = row(r) & mask(b + 1);
        if m.is_zero() { (bound(r * 256), false) } else { (bound(r * 256 + (m.bit_len() - 1) as i32), true) }
    } else {
        let t = c + 1;
        let (r, b) = (t >> 8, (t & 255) as usize);
        let w = row(r) >> b;
        if w.is_zero() { (bound(t + (255 - b as i32)), false) } else { (bound(t + w.trailing_zeros() as i32), true) }
    }
}

fn ld_v1(s: &dyn State, a: Address, t: i32) -> i128 {
    lo(slot(s, a, mkey(t as i64, 5)) >> 128usize) as i128
}

/// Integral Tick: (liquidityDelta, prevTick, nextTick) from the 4-slot struct at keccak(tick, 3).
fn tinfo(s: &dyn State, a: Address, t: i32) -> (i128, i32, i32) {
    let w = slot(s, a, mkey(t as i64, 3) + U256::from(1u8));
    (lo(w) as i128, s24(lo(w >> 128usize) as i128), s24(lo(w >> 152usize) as i128))
}

// ---- Swap loops ----

/// Camelot V3 / Algebra 1.9 and 1.0: [zeroToOne, oneToZero] fee at this timestamp. The first write of a timestamp
/// refreshes it from the DataStorageOperator; later swaps of the same timestamp keep the stored fee.
fn fee_v1(p: &Params, s: &dyn State, a: Address) -> Option<[u32; 2]> {
    let gs = slot(s, a, U256::from(2u8));
    let tick = s24(lo(gs >> 160usize) as i128);
    let (ti, z, o) = match p.kind {
        Kind::V19 => (lo(gs >> 216usize) as u16, lo(gs >> 184usize) as u32 & 0xffff, lo(gs >> 200usize) as u32 & 0xffff),
        _ => {
            let f = lo(gs >> 184usize) as u32 & 0xffff;
            (lo(gs >> 200usize) as u16, f, f)
        }
    };
    let lw = slot(s, a, U256::from(3u8));
    let (l, t) = (lo(lw & mask(128)), s.timestamp() as u32);
    let (nidx, ov) = Dso { s, a: p.dso, ov: None }.write(ti, t, tick, l, lo(lw >> 128usize))?;
    if nidx == ti {
        return Some([z, o]);
    }
    let (fz, fo) = Dso { s, a: p.dso, ov: ov.map(|v| (nidx, v)) }.fees(t, tick, nidx, l, p)?;
    Some([fz, fo])
}

fn run_v1(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, fee: Option<[u32; 2]>, probe: bool) -> Option<(U256, U256, u32, U256)> {
    let gs = slot(s, a, U256::from(2u8));
    let mut cur = gs & mask(160);
    let mut tick = s24(lo(gs >> 160usize) as i128);
    let f = match fee {
        Some(f) => f,
        None => fee_v1(p, s, a)?,
    };
    let fee = if zf { f[0] } else { f[1] };
    let mut l = slot(s, a, U256::from(3u8)) & mask(128);
    if fee >= 1_000_000 {
        return None;
    }
    let spacing = if p.kind == Kind::V10 { 60 } else { 1 };
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut rem, mut out) = (x, U256::ZERO);
    loop {
        let (nt, init) = next_init(s, a, tick, zf, spacing);
        let np_t = sqrt_at(nt);
        let start = cur;
        let tgt = if zf == (np_t < limit) { limit } else { np_t };
        let (np, inp, ov_, fa) = mv(zf, cur, tgt, l, rem, fee)?;
        rem = rem.checked_sub(inp.checked_add(fa)?)?;
        out += ov_;
        cur = np;
        if cur == np_t {
            if init {
                let d = ld_v1(s, a, nt);
                l = add_delta(l, if zf { -d } else { d })?;
            }
            tick = if zf { nt - 1 } else { nt };
        } else if cur != start {
            break;
        }
        if (rem.is_zero() && !(probe && l.is_zero())) || cur == limit {
            break;
        }
    }
    rem.is_zero().then_some((out, cur, fee, l))
}

impl Dso<'_> {
    fn fees(&self, time: u32, tick: i32, idx: u16, liq: u128, p: &Params) -> Option<(u32, u32)> {
        let (v, vpl) = self.averages(time, tick, idx, liq)?;
        let v = v / U256::from(15u8);
        Some((adaptive(v, vpl, &p.cfg[0]), adaptive(v, vpl, &p.cfg[1])))
    }
}

fn run_int(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, fee: Option<[u32; 2]>, probe: bool) -> Option<(U256, U256, u32, U256)> {
    let mut cur = slot(s, a, U256::from(2u8)) & mask(160);
    let lw = slot(s, a, U256::from(p.lay.lw));
    let (mut next, mut prev) = (s24(lo(lw) as i128), s24(lo(lw >> 24usize) as i128));
    let mut l = (lw >> 48usize) & mask(128);
    let fee = match fee {
        Some(f) => f[!zf as usize],
        None => plugin_fee(s, p, a, zf)?,
    };
    if fee >= 1_000_000 {
        return None;
    }
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut rem, mut out) = (x, U256::ZERO);
    loop {
        let nt = if zf { prev } else { next };
        let np_t = sqrt_at(nt);
        let start = cur;
        let tgt = if zf == (np_t < limit) { limit } else { np_t };
        let (np, inp, ov_, fa) = mv(zf, cur, tgt, l, rem, fee)?;
        rem = rem.checked_sub(inp.checked_add(fa)?)?;
        out += ov_;
        cur = np;
        if cur == np_t {
            let (d, pt, nx) = tinfo(s, a, nt);
            if zf {
                l = add_delta(l, -d)?;
                prev = pt;
                next = nt;
            } else {
                l = add_delta(l, d)?;
                next = nx;
                prev = nt;
            }
        } else if cur != start {
            break;
        }
        if (rem.is_zero() && !(probe && l.is_zero())) || cur == limit {
            break;
        }
    }
    rem.is_zero().then_some((out, cur, fee, l))
}

// ---- Integral plugins: fee = adaptive(volatility), x sliding factor (Camelot, Sheriff), or through Nami's override ----

/// Storage namespaces of Algebra's upgradeable plugins (VolatilityOracleStorage, DynamicFeeStorage, SecurityStorage) and
/// of Nami's FeeOverrideStorage; the EIP-1967 beacon and implementation slots.
const NS_ORACLE: U256 = uint!(0x4cc5c36a434034246042af122c958f40937cad4aaa0154d3b81e721d7b524c00_U256);
const NS_FEE: U256 = uint!(0xfbbf1a562c70d290e080160018965a1e5db682cf55e666eca8f391a4ceef9a00_U256);
const NS_SECURITY: U256 = uint!(0x9487542cdccfb581bd8b0a4955905336ba6ab384679a5f7877ee877650445f00_U256);
const NS_OVERRIDE: U256 = uint!(0x4e6a83909802af262770f859c245d2a01fddbd871c0bec861e01a093143bd600_U256);
const BEACON: U256 = uint!(0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50_U256);
const IMPLEMENTATION: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
const PL_FACT: u64 = 65538; // s_feeFactors: zeroToOne @0 (128 bits), oneToZero @128
const PL_SLIDE: u64 = 65539; // s_priceChangeFactor @0, s_baseFee @16, slidingFeeEnabled @32, securityRegistry @40

#[derive(Clone, Copy, Default)]
struct Vp {
    init: bool,
    ts: u32,
    tc: i128,
    vol: U256,
    tick: i32,
    avg: i32,
    wsi: u16,
}

/// Plugin VolatilityOracle view with at most one overlaid (just written) timepoint.
struct Vo<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Option<(u16, Vp)>,
    /// timepoints[i] at tp + i
    tp: U256,
    /// the averaging window, seconds
    w: u32,
}

impl Vo<'_> {
    fn tp(&self, i: u16) -> Vp {
        if let Some((j, t)) = self.ov
            && j == i
        {
            return t;
        }
        let w = slot(self.s, self.a, self.tp + U256::from(i));
        let f = |sh: usize, n: usize| (w >> sh) & mask(n);
        Vp {
            init: !f(0, 8).is_zero(),
            ts: lo(f(8, 32)) as u32,
            tc: w56(lo(f(40, 56)) as i128),
            vol: f(96, 88),
            tick: s24(lo(f(184, 24)) as i128),
            avg: s24(lo(f(208, 24)) as i128),
            wsi: lo(f(232, 16)) as u16,
        }
    }

    /// VolatilityOracle._getTimepointsAt
    fn at(&self, now: u32, target: u32, last: u16, mut oldest: u16) -> Option<(Vp, Vp, bool, u16)> {
        let lt = self.tp(last);
        if target == now || lte(lt.ts, target, now) {
            return Some((lt, lt, true, last));
        }
        let mut heur = false;
        if lt.ts.wrapping_sub(target) <= self.w {
            oldest = lt.wsi;
            heur = target == now.wrapping_sub(self.w);
        }
        let o = self.tp(oldest);
        if !lte(o.ts, target, now) {
            return None;
        }
        if o.ts == target {
            return Some((o, o, true, oldest));
        }
        if last == oldest.wrapping_add(1) {
            return Some((o, lt, false, oldest));
        }
        let (bo, ao, idx) = self.search(now, target, last, oldest, heur)?;
        Some((bo, ao, false, idx))
    }

    /// VolatilityOracle._binarySearchInternal
    fn search(&self, now: u32, target: u32, upper: u16, lower: u16, heur: bool) -> Option<(Vp, Vp, u16)> {
        let mut left = lower as u128;
        let mut right = if upper < lower { upper as u128 + 65536 } else { upper as u128 };
        let mut idx = if heur && right.wrapping_sub(left) > 2 { left + 1 } else { left.wrapping_add(right) >> 1 };
        let mut bo = self.tp(idx as u16);
        let mut first = true;
        for _ in 0..512 {
            if bo.init {
                if lte(bo.ts, target, now) {
                    let ao = self.tp((idx + 1) as u16);
                    if ao.init {
                        if lte(target, ao.ts, now) {
                            return Some((bo, ao, idx as u16));
                        }
                        left = idx + 1;
                    } else {
                        return Some((bo, bo, idx as u16));
                    }
                } else {
                    right = idx.wrapping_sub(1);
                }
            } else {
                left = idx + 1;
            }
            let use_h = first && heur && left == idx + 1;
            idx = if use_h && right.wrapping_sub(left) > 16 { left + 8 } else { left.wrapping_add(right) >> 1 };
            bo = self.tp(idx as u16);
            first = false;
        }
        None
    }

    /// VolatilityOracle._getTickCumulativeAt
    fn tick_cum(&self, now: u32, secs: u32, tick: i32, last: u16, oldest: u16) -> Option<(i128, u16)> {
        let target = now.wrapping_sub(secs);
        let (bo, ao, same, idx) = self.at(now, target, last, oldest)?;
        if target == bo.ts {
            return Some((bo.tc, idx));
        }
        if same {
            return Some((w56(bo.tc + tick as i128 * target.wrapping_sub(bo.ts) as i128), idx));
        }
        if target == ao.ts {
            return Some((ao.tc, idx.wrapping_add(1)));
        }
        let dt = ao.ts.wrapping_sub(bo.ts);
        let td = target.wrapping_sub(bo.ts);
        Some((w56(bo.tc + div(w56(ao.tc - bo.tc), dt)? * td as i128), idx))
    }

    /// VolatilityOracle._getAverageTick + _getAverageTickCasted (avgTick as int24, windowStartIndex as uint16)
    fn avg_casted(&self, now: u32, tick: i32, last: u16, oldest: u16, lts: u32, ltc: i128) -> Option<(i32, u16)> {
        let o = self.tp(oldest);
        let cur = w56(ltc + tick as i128 * now.wrapping_sub(lts) as i128);
        let (avg, wsi) = if !lte(o.ts, now.wrapping_sub(self.w), now) {
            if now == o.ts { (tick as i128, oldest) } else { (div(w56(cur - o.tc), now.wrapping_sub(o.ts))?, oldest) }
        } else if lte(lts, now.wrapping_sub(self.w), now) {
            (tick as i128, last)
        } else {
            let (tcs, wsi) = self.tick_cum(now, self.w, tick, last, oldest)?;
            (div(w56(cur - tcs), self.w)?, wsi)
        };
        Some((s24(avg), wsi))
    }

    /// VolatilityOracle._getVolatilityCumulativeAt
    fn vol_cum(&self, now: u32, secs: u32, tick: i32, last: u16, oldest: u16) -> Option<U256> {
        let target = now.wrapping_sub(secs);
        let (bo, ao, same, _) = self.at(now, target, last, oldest)?;
        if target == bo.ts {
            return Some(bo.vol);
        }
        if same {
            let (avg, _) = self.avg_casted(target, tick, last, oldest, bo.ts, bo.tc)?;
            let d = vol_range(target.wrapping_sub(bo.ts) as i128, tick as i128, tick as i128, bo.avg as i128, avg as i128)?;
            return Some(m88(bo.vol + m88(d)));
        }
        if target == ao.ts {
            return Some(ao.vol);
        }
        let dt = ao.ts.wrapping_sub(bo.ts);
        let td = target.wrapping_sub(bo.ts);
        Some(m88(bo.vol + m88(m88(ao.vol.wrapping_sub(bo.vol)).checked_div(U256::from(dt))? * U256::from(td))))
    }

    /// VolatilityOracle.getAverageVolatility
    fn avg_vol(&self, now: u32, tick: i32, last: u16, oldest: u16) -> Option<U256> {
        let lt = self.tp(last);
        let at_last = lt.ts == now;
        let lcum = if at_last { lt.vol } else { self.vol_cum(now, 0, tick, last, oldest)? };
        let mut ots = self.tp(oldest).ts;
        if lte(ots, now.wrapping_sub(self.w), now) {
            let start = if at_last {
                let s0 = self.tp(lt.wsi);
                ots = s0.ts;
                let s1 = self.tp(lt.wsi.wrapping_add(1));
                let dtp = s1.ts.wrapping_sub(ots);
                let num = m88(m88(s1.vol.wrapping_sub(s0.vol)) * U256::from(now.wrapping_sub(self.w).wrapping_sub(ots)));
                m88(s0.vol + m88(num.checked_div(U256::from(dtp))?))
            } else {
                self.vol_cum(now, self.w, tick, last, oldest)?
            };
            Some(m88(lcum.wrapping_sub(start)) / U256::from(self.w))
        } else if now != ots {
            let old = self.tp(oldest).vol;
            let mut den = now.wrapping_sub(ots);
            if den > 1 {
                den -= 1;
            }
            Some(m88(lcum.wrapping_sub(old)) / U256::from(den))
        } else {
            Some(U256::ZERO)
        }
    }

    /// VolatilityOracle.write
    fn write(&self, last: u16, now: u32, tick: i32) -> Option<(u16, Option<Vp>)> {
        let lt = self.tp(last);
        if lt.ts == now {
            return Some((last, None));
        }
        let idx = last.wrapping_add(1);
        let oldest = if self.tp(idx).init { idx } else { 0 };
        let (avg, mut wsi) = self.avg_casted(now, tick, last, oldest, lt.ts, lt.tc)?;
        if wsi == idx {
            wsi = wsi.wrapping_add(1);
        }
        let (ts, tc) = (now, w56(lt.tc + tick as i128 * now.wrapping_sub(lt.ts) as i128));
        let delta = now.wrapping_sub(lt.ts);
        let vol = m88(lt.vol + m88(vol_range(delta as i128, tick as i128, tick as i128, lt.avg as i128, avg as i128)?));
        Some((idx, Some(Vp { init: true, ts, tc, vol, tick, avg, wsi })))
    }
}

/// AdaptiveFee.sigmoid (plugin version, g^4 denominator)
fn psig(x: U256, g: u16, alpha: u16, beta: U256) -> U256 {
    let g = U256::from(g);
    let g4 = g.pow(U256::from(4u8));
    let (al, six) = (U256::from(alpha), U256::from(6u8) * g);
    if x > beta {
        let x = x - beta;
        if x >= six {
            return al;
        }
        let ex = pexp(x, g, g4);
        al * ex / (g4 + ex)
    } else {
        let x = beta - x;
        if x >= six {
            return U256::ZERO;
        }
        let ex = g4 + pexp(x, g, g4);
        al * g4 / ex
    }
}

/// AdaptiveFee.expXg4: table-based e^(x/g) with a 1e20 fixed-point multiplier.
fn pexp(x: U256, g: U256, g4: U256) -> U256 {
    let e20 = U256::from(100_000_000_000_000_000_000u128);
    let xdg = lo(x / g);
    let mut cv = match xdg {
        0 => U256::from(100_000_000_000_000_000_000u128),
        1 => U256::from(271_828_182_845_904_523_536u128),
        2 => U256::from(738_905_609_893_065_022_723u128),
        3 => U256::from(2_008_553_692_318_766_774_092u128),
        4 => U256::from(5_459_815_003_314_423_907_811u128),
        _ => U256::from(14_841_315_910_257_660_342_111u128),
    };
    let mut lx = x % g;
    if lx >= g / U256::from(2u8) {
        lx -= g / U256::from(2u8);
        cv = cv * U256::from(164_872_127_070_012_814_684u128) / e20;
    }
    let mut h = g4;
    let mut res = h;
    h /= g;
    let mut p = lx;
    res += p * h;
    h /= g;
    p *= lx;
    res += p * h / U256::from(2u8);
    p *= lx;
    res += (p * g * U256::from(4u8) + p * lx) / U256::from(24u8);
    res * cv / e20
}

/// CamelotBasePlugin: _getCurrentFee (AdaptiveFee.getFee on the packed 144-bit config).
fn cur_fee(v: U256, cfg_w: U256) -> u32 {
    let f = |sh: usize, n: usize| lo((cfg_w >> sh) & mask(n)) as u64;
    let (a1, a2, b1, b2, g1, g2, base) = (f(0, 16), f(16, 16), f(32, 32), f(64, 32), f(96, 16), f(112, 16), f(128, 16));
    if a1 | a2 == 0 {
        return base as u32;
    }
    let v = v / U256::from(15u8);
    let sum = psig(v, g1 as u16, a1 as u16, U256::from(b1)) + psig(v, g2 as u16, a2 as u16, U256::from(b2));
    lo(U256::from(base) + sum) as u32
}

/// CamelotBasePlugin._getFeeAndUpdateFactors (sliding fee).
fn slide(zf: bool, cur: i32, last: i32, dyn_on: bool, dfee: u32, prio: u32, sbase: u32, fac: U256) -> Option<u32> {
    let base_fee = U256::from(if dyn_on { dfee } else { sbase });
    let (f_zto, f_otz) = (fac & mask(128), (fac >> 128usize) & mask(128));
    let i = |x: U256| I256::from_raw(x);
    let two96 = U256::from(2u8) << 96usize;
    let (fz, fo) = if cur != last {
        let td = (cur as i128 - last as i128).clamp(MIN_TICK as i128, MAX_TICK as i128) as i32;
        let sq = sqrt_at(td);
        let pr = muldiv(sq, sq, U256::from(1u8) << 96usize)?;
        let ratio = i(pr) - i(U256::from(1u8) << 96usize);
        let impact = ratio.wrapping_mul(I256::try_from(prio as i128).ok()?) / I256::try_from(1000i128).ok()?;
        let n = i(f_zto).wrapping_sub(impact);
        if I256::ZERO < n && n < i(two96) {
            (n.into_raw() & mask(128), (i(f_otz).wrapping_add(impact)).into_raw() & mask(128))
        } else if n <= I256::ZERO {
            (U256::ZERO, two96)
        } else {
            (two96, U256::ZERO)
        }
    } else {
        (f_zto, f_otz)
    };
    let adj = if zf { base_fee * fz >> 96usize } else { base_fee * fo >> 96usize };
    Some(if adj > U256::from(65535u32) {
        65535
    } else if adj.is_zero() {
        1
    } else {
        lo(adj) as u32
    })
}

/// The fee (pips) a swap pays at this state: the pool's own, or what its plugin's beforeSwap makes it (`Plug`). None where
/// the swap reverts there: a plugin not initialized, a halted pool, a fee the pool's flags refuse.
fn plugin_fee(s: &dyn State, p: &Params, a: Address, zf: bool) -> Option<u32> {
    let gs = slot(s, a, U256::from(2u8));
    let (last_fee, pcfg) = (lo(gs >> 184usize) as u32 & 0xffff, lo(gs >> 200usize) as u8);
    if pcfg & 1 == 0 {
        return Some(last_fee);
    }
    if !p.status_ok || p.lay.plug == Plug::None {
        return None;
    }
    let (pl, y) = (p.plugin, p.lay);
    let idx_w = slot(s, pl, y.ix);
    let (last, lts) = (lo(idx_w & mask(16)) as u16, lo((idx_w >> 16usize) & mask(32)) as u32);
    if ((idx_w >> 48usize) & mask(8)).is_zero() {
        return None;
    }
    let cfg_w = slot(s, pl, y.cfg.0);
    let cur_tick = s24(lo((gs >> 160usize) & mask(24)) as i128);
    let now = s.timestamp() as u32;
    let vo = Vo { s, a: pl, ov: None, tp: y.tp, w: y.window };
    let last_tick = vo.tp(last).tick;
    let (lidx, ov) = if lts != now { vo.write(last, now, cur_tick)? } else { (last, None) };
    let vo2 = Vo { ov: ov.map(|t| (lidx, t)), ..vo };
    let adaptive = || {
        let oldest = if vo2.tp(lidx.wrapping_add(1)).init { lidx.wrapping_add(1) } else { 0 };
        Some(cur_fee(vo2.avg_vol(now, cur_tick, lidx, oldest)?, cfg_w >> y.cfg.1))
    };
    // Integral 1.1+: the plugin's answer is the fee where it is not 0, and the pool takes one only with its dynamic-fee flag
    let over = |fee: u32| if fee == 0 { Some(last_fee) } else { (pcfg & 128 != 0).then_some(fee) };
    match y.plug {
        Plug::None => None,
        Plug::Sliding => {
            let dyn_on = cfg_w.bit(144);
            let sl = slot(s, pl, U256::from(PL_SLIDE));
            let (prio, sbase) = (lo(sl & mask(16)) as u32, lo((sl >> 16usize) & mask(16)) as u32);
            let mut fee = if dyn_on { adaptive()? } else { 0 };
            if !((sl >> 32usize) & mask(8)).is_zero() {
                fee = slide(zf, cur_tick, last_tick, dyn_on, fee, prio, sbase, slot(s, pl, U256::from(PL_FACT)))?;
            }
            over(fee)
        }
        // (a pool without the dynamic-fee flag takes a new fee from its owner only: setFee reverts)
        Plug::Sets if lts == now => Some(last_fee),
        Plug::Sets => adaptive().filter(|&fee| fee == last_fee || pcfg & 128 != 0),
        Plug::Spaced => over(nami(s, pl, adaptive()?, zf, s.timestamp())?),
    }
}

/// NamiPluginV1Diamond's fee override module on the adaptive fee `base` (FeeOverrideModuleUpgradeable._swapFee; storage
/// never written, as under Algebra's own upgradeable plugin, leaves the fee as it is): the time segment's fee where a
/// source is set (its `segmentAt`: the one call), then, within [floor, cap], the side's premium and a timed override
/// that decays back. Layout: floor @0, cap @16, premium0For1 @32, premium1For0 @48, decayWindow @64, fee0For1 @96,
/// fee1For0 @112, expiresAt @128, sourceEnabled @168, maxDiscountBps @176; then the source; then the segments' fees.
fn nami(s: &dyn State, pl: Address, base: u32, zf: bool, now: u64) -> Option<u32> {
    let o = slot(s, pl, NS_OVERRIDE);
    let f = |sh: usize, n: usize| (o >> sh) & mask(n);
    let (mut base, bps, now) = (U256::from(base), U256::from(10_000u32), U256::from(now));
    if !f(168, 8).is_zero() {
        let src = Address::from_slice(&slot(s, pl, NS_OVERRIDE + U256::from(1u8)).to_be_bytes::<32>()[12..]);
        let r = s.call(src, &[&sel("segmentAt(uint256)")[..], &now.to_be_bytes::<32>()].concat()).filter(|r| r.len() >= 96)?;
        let w = |i: usize| U256::from_be_slice(&r[32 * i..32 * i + 32]);
        let fees = slot(s, pl, NS_OVERRIDE + U256::from(2u8));
        let of = |id: U256| if id >= U256::from(16u8) { base } else { Some((fees >> (16 * lo(id) as usize)) & mask(16)).filter(|v| !v.is_zero()).unwrap_or(base) };
        let (fee, next) = (of(w(0)), of(w(1)));
        base = if w(2).is_zero() || w(1) == w(0) {
            fee
        } else if fee > next {
            fee - (fee - next).checked_mul(w(2))? / bps
        } else {
            fee + (next - fee).checked_mul(w(2))? / bps
        };
    }
    let (floor, cap) = (f(0, 16), f(16, 16));
    if cap.is_zero() {
        return Some(lo(base) as u32 & 0xffff);
    }
    let side = base + if zf { f(32, 16) } else { f(48, 16) };
    let (mut fee, mut ov) = (side, if zf { f(96, 16) } else { f(112, 16) });
    if !ov.is_zero() {
        ov = ov.max(side.checked_sub(side * f(176, 16) / bps)?);
        let (exp, dw) = (f(128, 40), f(64, 32));
        if ov != side && now < exp {
            fee = ov;
        } else if ov != side && now < exp + dw {
            let rem = exp + dw - now;
            fee = if ov > side { side + (ov - side) * rem / dw } else { side - (side - ov) * rem / dw };
        }
    }
    Some(lo(if fee < floor { floor } else { fee.min(cap) }) as u32 & 0xffff)
}

/// An Integral pool's layout and its plugin's, each accepted only where the contracts' own getters return what its
/// slots hold: the pool's tick list head and liquidity (slot 9; Integral 1.0: 8), then for the plugin the oracle's index
/// word, its last timepoint, the fee configuration and, for the sliding fee, its factors, in the three layouts known
/// (Camelot and Sheriff; AlgebraBasePluginV1 behind its beacon; storage by namespace). The oracle's window: `window`.
fn layout(s: &dyn State, a: Address, plugin: Address, tick: i32, code: &dyn Fn(Address) -> Option<Vec<u8>>) -> Option<Lay> {
    let ret = |to: Address, d: &[u8], n: usize| s.call(to, d).filter(|r| r.len() == 32 * n);
    let word = |to: Address, sig: &str| ret(to, &sel(sig), 1).map(|r| U256::from_be_slice(&r));
    let at = |r: &[u8], i: usize| U256::from_be_slice(&r[32 * i..32 * i + 32]);
    let (liq, next, prev) = (word(a, "liquidity()")?, word(a, "nextTickGlobal()")?, word(a, "prevTickGlobal()")?);
    let lw = [9u8, 8].into_iter().find(|&k| {
        let w = slot(s, a, U256::from(k));
        w & mask(24) == next & mask(24) && (w >> 24usize) & mask(24) == prev & mask(24) && (w >> 48usize) & mask(128) == liq
    })?;
    if plugin.is_zero() {
        return Some(Lay { plug: Plug::None, lw, ..CAMELOT });
    }
    let (idx, lts, init) = (word(plugin, "timepointIndex()")?, word(plugin, "lastTimepointTimestamp()")?, word(plugin, "isInitialized()")?);
    // AlgebraFeeConfigurationU144: alpha1 @0, alpha2 @16, beta1 @32, beta2 @64, gamma1 @96, gamma2 @112, baseFee @128
    let fc = ret(plugin, &sel("feeConfig()"), 7)?;
    let packed = [0usize, 16, 32, 64, 96, 112, 128].iter().enumerate().fold(U256::ZERO, |v, (i, &sh)| v | at(&fc, i) << sh);
    // Timepoint: initialized @0, blockTimestamp @8, tickCumulative @40, volatilityCumulative @96, tick @184, averageTick
    // @208, windowStartIndex @232 (a plugin without the getter: the index word and the configuration decide)
    let last = ret(plugin, &[&sel("timepoints(uint256)")[..], &idx.to_be_bytes::<32>()].concat(), 7)
        .map(|r| [(0usize, 8usize), (8, 32), (40, 56), (96, 88), (184, 24), (208, 24), (232, 16)].iter().enumerate().fold(U256::ZERO, |v, (i, &(sh, n))| v | (at(&r, i) & mask(n)) << sh));
    let fits = |y: &Lay| {
        let w = slot(s, plugin, y.ix);
        w & mask(16) == idx
            && (w >> 16usize) & mask(32) == lts
            && ((w >> 48usize) & mask(8)).is_zero() == init.is_zero()
            && last.is_none_or(|t| slot(s, plugin, y.tp + idx) == t)
            && (slot(s, plugin, y.cfg.0) >> y.cfg.1) & mask(144) == packed
    };
    let sliding = || {
        let (ff, sl) = (ret(plugin, &sel("s_feeFactors()"), 2)?, slot(s, plugin, U256::from(PL_SLIDE)));
        (at(&ff, 0) | at(&ff, 1) << 128 == slot(s, plugin, U256::from(PL_FACT)) && word(plugin, "s_priceChangeFactor()")? == sl & mask(16) && word(plugin, "s_baseFee()")? == (sl >> 16usize) & mask(16)).then_some(())
    };
    let sets = Lay { plug: Plug::Sets, tp: uint!(54_U256), ix: uint!(65590_U256), cfg: (uint!(65590_U256), 56), ..CAMELOT };
    let spaced = Lay { plug: Plug::Spaced, tp: NS_ORACLE + U256::from(1u8), ix: NS_ORACLE, cfg: (NS_FEE, 0), ..CAMELOT };
    let y = [CAMELOT, sets, spaced].into_iter().find(|y| fits(y) && (y.plug != Plug::Sliding || sliding().is_some()))?;
    // the window: the one in the plugin's code, unless the plugin's own fee now says the other one
    let w0 = window(s, plugin, code)?;
    let theirs = word(plugin, "getCurrentFee()");
    let ours = |w: u32| {
        let vo = Vo { s, a: plugin, ov: None, tp: y.tp, w };
        let l = lo(idx) as u16;
        let oldest = if vo.tp(l.wrapping_add(1)).init { l.wrapping_add(1) } else { 0 };
        vo.avg_vol(s.timestamp() as u32, tick, l, oldest).map(|v| U256::from(cur_fee(v, slot(s, plugin, y.cfg.0) >> y.cfg.1)))
    };
    let window = [w0, if w0 == WINDOW { 14_400 } else { WINDOW }].into_iter().find(|&w| theirs.is_none() || ours(w) == theirs)?;
    Some(Lay { lw, window, ..y })
}

/// The averaging window of a plugin's VolatilityOracle library, a constant in its code (`1 days`; Sheriff: `4 hours`):
/// the plugin's own code, or behind a small proxy the implementation its EIP-1967 beacon or implementation slot names.
fn window(s: &dyn State, plugin: Address, code: &dyn Fn(Address) -> Option<Vec<u8>>) -> Option<u32> {
    let low = |v: U256| Address::from_slice(&v.to_be_bytes::<32>()[12..]);
    let mut c = code(plugin)?;
    if c.len() < 1024 {
        let (b, i) = (slot(s, plugin, BEACON), slot(s, plugin, IMPLEMENTATION));
        let imp = if b.is_zero() { i } else { U256::from_be_slice(s.call(low(b), &sel("implementation()")).filter(|r| r.len() == 32)?.as_slice()) };
        c = code(low(imp)).filter(|_| !imp.is_zero())?;
    }
    // PUSH3 86400, PUSH2 14400 (a jump target can look like the second in code that long: the first decides)
    let has = |pat: &[u8]| c.windows(pat.len()).any(|w| w == pat);
    if has(&[0x62, 0x01, 0x51, 0x80]) { Some(WINDOW) } else { has(&[0x61, 0x38, 0x40]).then_some(14_400) }
}

/// (output, final sqrt price, fee, liquidity there). `probe` (slope): when the swap ends with no liquidity left (a tick
/// crossed into an empty range) walk on, taking nothing, to the first liquid price; liquidity zero then means none before the limit.
fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, fee: Option<[u32; 2]>, probe: bool) -> Option<(U256, U256, u32, U256)> {
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if i == j || a == b || x.is_zero() {
        return None;
    }
    let zf = a == p.token0;
    match p.kind {
        Kind::Integral => run_int(p, s, pool.address, zf, x, fee, probe),
        Kind::I10 => run_i10(p, s, pool.address, zf, x, fee, b, probe),
        _ => run_v1(p, s, pool.address, zf, x, fee, probe),
    }
}

impl Params {
    /// Algebra Integral 1.0: its swap settles reserves and pending fees after the callback (ported in v3forks).
    pub fn i10(&self) -> bool {
        self.kind == Kind::I10
    }
}

/// Learned once per pool (may use State::call, e.g. for immutables stored in bytecode). `code`: a contract's code (the
/// oracle window of an Integral plugin is a constant in it).
pub fn params(s: &dyn State, p: &Pool, code: &dyn Fn(Address) -> Option<Vec<u8>>) -> Option<Params> {
    let call_addr = |to: Address, sig: &str| -> Option<Address> {
        let r = s.call(to, &sel(sig))?;
        (r.len() >= 32).then(|| Address::from_slice(&r[12..32]))
    };
    let fac = call_addr(p.address, "factory()")?;
    let token0 = call_addr(p.address, "token0()")?;
    let kind = if fac == addr("0x1a3c9b1d2f0529d97f2afc5136cc23e58f1fd35b") {
        Kind::V19
    } else if fac == addr("0x9c2abd632771b433e5e7507bcaa41ca3b25d8544") {
        Kind::V10
    } else if fac == addr("0xd490f2f6990c0291597fd1247651b4e0dcf684dd") {
        Kind::I10
    } else {
        // Algebra Integral, whoever deployed it: a six-word globalState held in slot 2, and the layouts its getters show
        let gs = s.call(p.address, &sel("globalState()")).filter(|r| r.len() == 192)?;
        let w = slot(s, p.address, U256::from(2u8));
        let tick = s24(lo((w >> 160usize) & mask(24)) as i128);
        if U256::from_be_slice(&gs[..32]) != w & mask(160) || U256::from_be_slice(&gs[32..64]) & mask(24) != (w >> 160usize) & mask(24) {
            return None;
        }
        let plugin = call_addr(p.address, "plugin()")?;
        let lay = layout(s, p.address, plugin, tick, code)?;
        // a security registry (Sheriff, Camelot: beside the sliding fee; the upgradeable plugin: its namespace): the pool
        // must be ENABLED (0) there
        let reg = match lay.plug {
            Plug::Sliding => (slot(s, plugin, U256::from(PL_SLIDE)) >> 40usize) & mask(160),
            Plug::Spaced => slot(s, plugin, NS_SECURITY) & mask(160),
            _ => U256::ZERO,
        };
        let status_ok = reg.is_zero() || {
            let r = s.call(Address::from_slice(&reg.to_be_bytes::<32>()[12..]), &[&sel("getPoolStatus(address)")[..], &[0u8; 12], p.address.as_slice()].concat())?;
            r.len() >= 32 && r[31] == 0
        };
        return Some(Params { kind: Kind::Integral, token0, dso: Address::ZERO, cfg: [Cfg::default(); 2], plugin, status_ok, lay });
    };
    let dso = call_addr(p.address, "dataStorageOperator()")?;
    let c0 = cfg_at(s, dso, 131072);
    let c1 = if kind == Kind::V19 { cfg_at(s, dso, 131073) } else { c0 };
    Some(Params { kind, token0, dso, cfg: [c0, c1], plugin: Address::ZERO, status_ok: true, lay: CAMELOT })
}

/// Swap fee [zeroToOne, oneToZero] that a swap at this state pays (V19, V10, I10). It depends only on the block timestamp
/// and the first write of that timestamp, so cache it per pool and timestamp (several L2 blocks share one timestamp).
/// Integral: what the plugin's beforeSwap makes it at this state and second, each way (None where either reverts: quote
/// computes its own).
pub fn fee(p: &Params, s: &dyn State, pool: &Pool) -> Option<[u32; 2]> {
    match p.kind {
        Kind::Integral => Some([plugin_fee(s, p, pool.address, true)?, plugin_fee(s, p, pool.address, false)?]),
        Kind::I10 => fee_i10(p, s, pool.address),
        _ => fee_v1(p, s, pool.address),
    }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// `fee`: `fee()` of this pool at this state, or None to compute it inside (same result).
/// Read storage with State::slot; use State::call only where the contract itself calls an external contract whose
/// result cannot be read from storage (say so in REPORT.md).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, fee: Option<[u32; 2]>) -> Option<U256> {
    run(p, s, pool, i, j, x, fee, false).map(|r| r.0)
}

/// Whether every swap reverts for lack of liquidity (or a plugin refusal): one unit in is not consumed in either direction.
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    let one = U256::from(1u8);
    quote(p, s, pool, 0, 1, one, None).is_none() && quote(p, s, pool, 1, 0, one, None).is_none()
}

/// Output with the local shape just after x: slope s and Moebius curvature k of the tick range the swap ends in
/// (y(x + d) = y + s d / (1 + k d) exactly until the next initialized tick); NaN inside a limit order or an empty range.
pub fn local(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, fee: Option<[u32; 2]>) -> Option<(U256, f64, f64)> {
    let (out, cur, fee, l) = run(p, s, pool, i, j, x, fee, false)?;
    let zf = *pool.tokens.get(i)? == p.token0;
    let (sp, l, g, n) = (u256_f64(cur) / 2f64.powi(96), u256_f64(l), 1.0 - fee as f64 / 1e6, f64::NAN);
    Some(if l == 0.0 { (out, n, n) } else if zf { (out, g * sp * sp, g * sp / l) } else { (out, g / (sp * sp), g / (l * sp)) })
}

/// Marginal rate d(out)/d(in) just after swapping x (right-derivative at breakpoints), in token units, as f64, never below
/// any later rate: (1 - fee) P^2 (or its inverse) at the first liquid price at or beyond the swap's end (empty ranges
/// cost nothing), 0 when nothing liquid is left. None exactly where `quote` is.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, fee: Option<[u32; 2]>) -> Option<f64> {
    let (_, cur, fee, l) = run(p, s, pool, i, j, x, fee, true)?;
    if l.is_zero() {
        return Some(0.0);
    }
    let zf = *pool.tokens.get(i)? == p.token0;
    let pr = u256_f64(cur) / 2f64.powi(96);
    // Integral 1.0: limit orders trade at fee / 2 and make the curve non-concave; fee / 2 at the first liquid price bounds every later rate
    let k = 1.0 - (if p.kind == Kind::I10 { fee / 2 } else { fee }) as f64 / 1e6;
    Some(if zf { k * pr * pr } else { k / (pr * pr) })
}

// ---------- the swap as the engine's SwapSegments (native::segments; tests/segments.rs) ----------

/// What the engine's native V3 walk needs to price a V1.9 / V1.0 swap of tokens[i] -> tokens[j] (`run_v1` steps as V3's,
/// on the tick table of raw ticks (V1.9) or ticks / 60 (V1.0), `mv` rounding as V3's `computeSwapStep`): the globalState
/// word (price, tick), liquidity, the mapping bases of the ticks and the tick table, the fee of that direction in `fee`
/// (`fee()` at this state), the spacing. None for Integral (`integral_ranges`) and a fee of 100%.
pub struct View {
    pub s0: U256,
    pub liq: U256,
    pub ticks: U256,
    pub bm: U256,
    pub fee: u32,
    pub ts: i32,
}

pub fn native_view(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, fee: [u32; 2]) -> Option<View> {
    let zf = *pool.tokens.get(i)? == p.token0 && i != j;
    let f = fee[!zf as usize];
    (matches!(p.kind, Kind::V19 | Kind::V10) && f < 1_000_000).then_some(())?;
    let a = pool.address;
    Some(View { s0: slot(s, a, U256::from(2u8)), liq: slot(s, a, U256::from(3u8)) & mask(128), ticks: U256::from(5u8), bm: U256::from(6u8), fee: f, ts: if p.kind == Kind::V10 { 60 } else { 1 } })
}

/// An Integral swap of tokens[i] -> tokens[j] as V3 ranges for the engine (`native::segments::from_ranges`): from the
/// price along its linked tick list as `run_int` steps (`mv`: V3's rounding), each liquid step (from, to, liquidity, its
/// boundary input and fee rounded up, its floored output); whether the price limit was reached; the liquidity left there;
/// the direction's fee (of `fee`). At most 10,000 ticks. None for V1.9 / V1.0, a fee of 100%, a list out of order.
#[allow(clippy::type_complexity)]
pub fn integral_ranges(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, fee: [u32; 2]) -> Option<(Vec<[U256; 5]>, bool, U256, u32)> {
    let zf = *pool.tokens.get(i)? == p.token0 && i != j;
    let (a, f) = (pool.address, fee[!zf as usize]);
    if p.kind != Kind::Integral || f >= 1_000_000 {
        return None;
    }
    let mut cur = slot(s, a, U256::from(2u8)) & mask(160);
    let lw = slot(s, a, U256::from(p.lay.lw));
    let (mut next, mut prev, mut l) = (s24(lo(lw) as i128), s24(lo(lw >> 24usize) as i128), (lw >> 48usize) & mask(128));
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let mut v = vec![];
    for _ in 0..10_000 {
        if cur == limit {
            return Some((v, true, l, f));
        }
        let nt = if zf { prev } else { next };
        let np_t = sqrt_at(nt);
        let tgt = if zf == (np_t < limit) { limit } else { np_t };
        if (zf && tgt > cur) || (!zf && tgt < cur) {
            return None;
        }
        if !l.is_zero() && tgt != cur {
            let full = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
            let fa = muldiv_up(full, U256::from(f), U256::from(1_000_000 - f))?;
            let out = if zf { amount1(tgt, cur, l, false)? } else { amount0(cur, tgt, l, false)? };
            v.push([cur, tgt, l, full.checked_add(fa)?, out]);
        }
        cur = tgt;
        if cur == np_t {
            let (d, pt, nx) = tinfo(s, a, nt);
            (l, prev, next) = if zf { (add_delta(l, -d)?, pt, nt) } else { (add_delta(l, d)?, nt, nx) };
        }
    }
    Some((v, false, l, f))
}

fn u256_f64(x: U256) -> f64 {
    let l = x.as_limbs();
    l.iter().rev().fold(0f64, |acc, &w| acc * 18446744073709551616f64 + w as f64)
}

// ---- Algebra Integral 1.0 (I10): DataStorageOperator timepoints (1 slot each, at slot i) with fees computed in write ----

fn q96() -> U256 {
    U256::from(1u8) << 96usize
}

fn q128() -> U256 {
    U256::from(1u8) << 128usize
}

#[derive(Clone, Copy, Default)]
struct Tq {
    init: bool,
    ts: u32,
    tc: i128,
    vol: U256,
    tick: i32,
    avg: i32,
    wsi: u16,
}

struct Q10<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Option<(u16, Tq)>,
}

impl Q10<'_> {
    fn tp(&self, i: u16) -> Tq {
        if let Some((j, t)) = self.ov
            && j == i
        {
            return t;
        }
        let w = slot(self.s, self.a, U256::from(i as u64));
        let f = |sh: usize, n: usize| (w >> sh) & mask(n);
        Tq {
            init: !f(0, 8).is_zero(),
            ts: lo(f(8, 32)) as u32,
            tc: w56(lo(f(40, 56)) as i128),
            vol: f(96, 88),
            tick: s24(lo(f(184, 24)) as i128),
            avg: s24(lo(f(208, 24)) as i128),
            wsi: lo(f(232, 16)) as u16,
        }
    }

    /// DataStorage._getTimepointsAt: (beforeOrAt, atOrAfter, samePoint, index); None where it reverts.
    fn at(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tq, Tq, bool, u16)> {
        let lt = self.tp(last);
        if target == time || lte(lt.ts, target, time) {
            return Some((lt, lt, true, last));
        }
        let (mut oldest, mut ot) = (oldest, self.tp(oldest));
        if !lte(ot.ts, target, time) {
            return None;
        }
        if ot.ts == target {
            return Some((ot, ot, true, oldest));
        }
        if time.wrapping_sub(target) <= WINDOW && lt.wsi != oldest {
            let wt = self.tp(lt.wsi);
            if lte(ot.ts, wt.ts, time) {
                (oldest, ot) = (lt.wsi, wt);
                if ot.ts == target {
                    return Some((ot, ot, true, oldest));
                }
            }
        }
        if last == oldest.wrapping_add(1) {
            return Some((ot, lt, false, oldest));
        }
        let (b, a, idx) = self.search(time, target, last, oldest)?;
        Some((b, a, false, idx))
    }

    /// DataStorage._binarySearch
    fn search(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tq, Tq, u16)> {
        let (mut left, mut right) = (oldest as i64, if last < oldest { last as i64 + 65536 } else { last as i64 });
        let mut idx = (left + right) >> 1;
        for _ in 0..512 {
            let bo = self.tp(idx as u16);
            if !bo.init {
                left = idx + 1;
            } else if lte(bo.ts, target, time) {
                let ao = self.tp((idx + 1) as u16);
                if !ao.init {
                    return Some((bo, bo, idx as u16));
                }
                if lte(target, ao.ts, time) {
                    return Some((bo, ao, idx as u16));
                }
                left = idx + 1;
            } else {
                right = idx - 1;
            }
            idx = (left + right) >> 1;
        }
        None
    }

    /// DataStorage._getTickCumulativeAt
    fn tick_cum(&self, time: u32, secs: u32, tick: i32, last: u16, oldest: u16) -> Option<(i128, u16)> {
        let target = time.wrapping_sub(secs);
        let (b, a, same, idx) = self.at(time, target, last, oldest)?;
        if target == b.ts {
            Some((b.tc, idx))
        } else if same {
            Some((w56(b.tc + w56(tick as i128 * target.wrapping_sub(b.ts) as i128)), idx))
        } else if target == a.ts {
            Some((a.tc, idx))
        } else {
            let q = div(w56(a.tc - b.tc), a.ts.wrapping_sub(b.ts))?;
            Some((w56(b.tc + w56(q * target.wrapping_sub(b.ts) as i128)), idx))
        }
    }

    /// DataStorage._getAverageTickCasted: (avgTick as int24, windowStartIndex as uint16)
    fn avg_tick(&self, time: u32, tick: i32, last: u16, oldest: u16, lts: u32, ltc: i128) -> Option<(i32, u16)> {
        let ws = time.wrapping_sub(WINDOW);
        let ot = self.tp(oldest);
        let (avg, wsi) = if !lte(ot.ts, ws, time) {
            let v = if lts == ot.ts { tick as i128 } else { div(w56(ltc - ot.tc), lts.wrapping_sub(ot.ts))? };
            (v, oldest)
        } else if lte(lts, ws, time) {
            let st = self.tp(last.wrapping_sub(1));
            let v = if st.init { div(w56(ltc - st.tc), lts.wrapping_sub(st.ts))? } else { tick as i128 };
            (v, last)
        } else {
            let (o, l) = if time == lts {
                let w = self.tp(last).wsi;
                (w, w.wrapping_add(1))
            } else {
                (oldest, last)
            };
            let (tcs, wsi) = self.tick_cum(time, WINDOW, tick, l, o)?;
            (div(w56(ltc - tcs), lts.wrapping_sub(time).wrapping_add(WINDOW))?, wsi)
        };
        Some((s24(avg), wsi))
    }

    /// DataStorage._getVolatilityCumulativeAt
    fn vol_at(&self, time: u32, secs: u32, tick: i32, last: u16, oldest: u16) -> Option<U256> {
        let target = time.wrapping_sub(secs);
        let (b, a, same, _) = self.at(time, target, last, oldest)?;
        if target == b.ts {
            Some(b.vol)
        } else if same {
            let (avg, _) = self.avg_tick(time, tick, last, oldest, b.ts, b.tc)?;
            let d = vol_range10(target.wrapping_sub(b.ts) as i128, b.tick as i128, tick as i128, b.avg as i128, avg as i128)?;
            Some(m88(b.vol + m88(d)))
        } else if target == a.ts {
            Some(a.vol)
        } else {
            let dt = a.ts.wrapping_sub(b.ts);
            if dt == 0 {
                return None;
            }
            let td = target.wrapping_sub(b.ts);
            Some(m88(b.vol + m88(m88(a.vol.wrapping_sub(b.vol)) / U256::from(dt) * U256::from(td))))
        }
    }

    /// DataStorage.getAverageVolatility
    fn avg_vol(&self, time: u32, tick: i32, last: u16, oldest: u16, lcum: U256) -> Option<U256> {
        let ots = self.tp(oldest).ts;
        if lte(ots, time.wrapping_sub(WINDOW), time) {
            let (mut o, mut l) = (oldest, last);
            if self.tp(last).ts == time {
                o = self.tp(last).wsi;
                if last != o {
                    l = o.wrapping_add(1);
                }
            }
            let start = self.vol_at(time, WINDOW, tick, l, o)?;
            Some(m88(lcum.wrapping_sub(start)) / U256::from(WINDOW))
        } else if time != ots {
            let old = self.tp(oldest).vol;
            let den = time.wrapping_sub(ots);
            let den = if den > 1 { den - 1 } else { den };
            Some(m88(lcum.wrapping_sub(old)) / U256::from(den))
        } else {
            Some(U256::ZERO)
        }
    }
}

fn vol_range10(dt: i128, t0: i128, t1: i128, a0: i128, a1: i128) -> Option<U256> {
    vol_range(dt, t0, t1, a0, a1)
}

/// DataStorage._createNewTimepoint
fn new_tp(last: Tq, now: u32, tick: i32, avg: i32, wsi: u16) -> Option<Tq> {
    let d = now.wrapping_sub(last.ts);
    let vr = vol_range10(d as i128, last.tick as i128, tick as i128, last.avg as i128, avg as i128)?;
    Some(Tq {
        init: true,
        ts: now,
        tc: w56(last.tc + w56(tick as i128 * d as i128)),
        vol: m88(last.vol + m88(vr)),
        tick,
        avg,
        wsi,
    })
}

/// AdaptiveFee.getFee on the 16-bit packed config (alpha1 @0, alpha2 @16, beta1 @32, beta2 @64, gamma1 @96, gamma2 @112, baseFee @128).
fn cfg10(s: &dyn State, a: Address, k: u64) -> Cfg {
    let w = slot(s, a, U256::from(k));
    let f = |sh: usize, n: usize| lo((w >> sh) & mask(n)) as u64;
    Cfg {
        a1: f(0, 16) as u16,
        a2: f(16, 16) as u16,
        b1: f(32, 32) as u32,
        b2: f(64, 32) as u32,
        g1: f(96, 16) as u16,
        g2: f(112, 16) as u16,
        vb: 0,
        vg: 0,
        base: f(128, 16) as u16,
    }
}

fn fee10(v: U256, c: &Cfg) -> u32 {
    let v = v / U256::from(15u8);
    let sum = psig(v, c.g1, c.a1, U256::from(c.b1)) + psig(v, c.g2, c.a2, U256::from(c.b2));
    lo(U256::from(c.base) + sum.min(U256::from(u16::MAX))) as u32 & 0xffff
}

/// DataStorageOperator.write: when a timepoint is written, its index and the [zeroToOne, oneToZero] fees; None when it
/// is not written (same timestamp) or reverts (the pool then keeps its stored fee).
fn dso_write10(s: &dyn State, a: Address, idx: u16, now: u32, tick: i32) -> Option<(u16, [u32; 2])> {
    let q = Q10 { s, a, ov: None };
    let last = q.tp(idx);
    if last.ts == now {
        return None;
    }
    let nidx = idx.wrapping_add(1);
    let mut oldest = if q.tp(nidx).init { nidx } else { 0 };
    let (avg, wsi) = q.avg_tick(now, tick, idx, oldest, last.ts, last.tc)?;
    let nt = new_tp(last, now, tick, avg, wsi)?;
    let q = Q10 { s, a, ov: Some((nidx, nt)) };
    if oldest == nidx {
        oldest = oldest.wrapping_add(1);
    }
    let (cz, co) = (cfg10(s, a, 65536), cfg10(s, a, 65537));
    let mut vol = None;
    let fz = if (cz.a1 | cz.a2) == 0 {
        cz.base as u32
    } else {
        let v = q.avg_vol(now, tick, nidx, oldest, nt.vol)?;
        vol = Some(v);
        fee10(v, &cz)
    };
    let fo = if (co.a1 | co.a2) == 0 {
        co.base as u32
    } else {
        let v = match vol {
            Some(v) => v,
            None => q.avg_vol(now, tick, nidx, oldest, nt.vol)?,
        };
        fee10(v, &co)
    };
    Some((nidx, [fz, fo]))
}

/// Pool side of the first swap of a timestamp: the write's fees, or the stored fees when no timepoint is written.
fn fee_i10(p: &Params, s: &dyn State, a: Address) -> Option<[u32; 2]> {
    let gs = slot(s, a, U256::from(2u8));
    let stored = [lo((gs >> 184usize) & mask(16)) as u32, lo((gs >> 200usize) & mask(16)) as u32];
    let now = s.timestamp() as u32;
    if lo(slot(s, a, U256::from(5u8)) & mask(32)) as u32 == now {
        return Some(stored);
    }
    let tick = s24(lo((gs >> 160usize) & mask(24)) as i128);
    let ti = lo((gs >> 216usize) & mask(16)) as u16;
    Some(dso_write10(s, p.dso, ti, now, tick).map_or(stored, |w| w.1))
}

#[derive(Clone, Copy, Default)]
struct Tk {
    liq_total: u128,
    liq_delta: i128,
    prev: i32,
    next: i32,
    has_lo: bool,
}

/// Tick list (ticks mapping at slot 7: 4 words per tick) with this swap's own writes overlaid.
struct Ticks10<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Vec<(i32, Tk)>,
}

impl Ticks10<'_> {
    fn get(&self, t: i32) -> Tk {
        if let Some((_, k)) = self.ov.iter().find(|(x, _)| *x == t) {
            return *k;
        }
        let base = mkey(t as i64, 7);
        let (w0, w3) = (slot(self.s, self.a, base), slot(self.s, self.a, base + U256::from(3u8)));
        Tk {
            liq_total: lo(w0),
            liq_delta: lo(w0 >> 128usize) as i128,
            prev: s24(lo(w3 & mask(24)) as i128),
            next: s24(lo((w3 >> 24usize) & mask(24)) as i128),
            has_lo: !((w3 >> 240usize) & U256::from(1u8)).is_zero(),
        }
    }

    fn set(&mut self, t: i32, k: Tk) {
        match self.ov.iter_mut().find(|(x, _)| *x == t) {
            Some(e) => e.1 = k,
            None => self.ov.push((t, k)),
        }
    }
}

/// _insertOrRemoveTick(remove) through TickManagement.removeTick: unlinks `t`, returns the new previous tick.
fn remove_tick(tk: &mut Ticks10, t: i32, prev: i32) -> Option<i32> {
    let n = tk.get(t);
    if t == MIN_TICK || t == MAX_TICK {
        tk.set(t, Tk { prev: n.prev, next: n.next, ..Tk::default() });
    } else {
        if n.prev == n.next {
            return None;
        }
        tk.set(t, Tk::default());
        let mut p_ = tk.get(n.prev);
        p_.next = n.next;
        tk.set(n.prev, p_);
        let mut q = tk.get(n.next);
        q.prev = n.prev;
        tk.set(n.next, q);
    }
    Some(if prev == t { n.prev } else { prev })
}

/// LimitOrderManagement.executeLimitOrders for an exact input: (closed, amountOut, amountIn, feeAmount); None where it reverts.
fn exec_lo(s: &dyn State, a: Address, t: i32, sp: U256, zf: bool, amt: U256, fee: u32) -> Option<(bool, U256, U256, U256)> {
    let w = slot(s, a, mkey(t as i64, 8));
    let (sell, sold) = (lo(w), lo(w >> 128usize));
    let den = U256::from(1_000_000u32);
    let price = muldiv(sp, sp, q96())?;
    let b = if zf { muldiv(amt, price, q96())? } else { muldiv(amt, q96(), price)? };
    let unsold = U256::from(sell.wrapping_sub(sold));
    let mut out = muldiv(b, den - U256::from(fee), den)?;
    let closed = out >= unsold;
    if out > unsold {
        out = unsold;
    }
    let inp = if zf { muldiv_up(out, q96(), price)? } else { muldiv_up(out, price, q96())? };
    let fa = if out == unsold { muldiv_up(inp, U256::from(fee), den)? } else { amt.checked_sub(inp)? };
    muldiv(inp, q128(), U256::from(sell))?;
    Some((closed, out, inp, fa))
}

fn balance_of(s: &dyn State, tok: Address, who: Address) -> Option<U256> {
    let mut cd = sel("balanceOf(address)").to_vec();
    cd.extend([0u8; 12]);
    cd.extend(who.as_slice());
    let r = s.call(tok, &cd)?;
    (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
}

/// Exact output of an Integral 1.0 swap (exact input). `fee`: see `quote`. `out_tok`: the output token.
fn run_i10(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, fee: Option<[u32; 2]>, out_tok: Address, probe: bool) -> Option<(U256, U256, u32, U256)> {
    let f = match fee {
        Some(f) => f,
        None => fee_i10(p, s, a)?,
    };
    let fee = if zf { f[0] } else { f[1] };
    let gs = slot(s, a, U256::from(2u8));
    let now = s.timestamp() as u32;
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let (mut cur, pct) = (gs & mask(160), lo((gs >> 232usize) & mask(8)));
    let bad_limit = if zf { limit >= cur } else { limit <= cur };
    if ((gs >> 240usize) & U256::from(1u8)).is_zero() || bad_limit || x.is_zero() || !(x >> 255usize).is_zero() {
        return None;
    }
    let lw = slot(s, a, U256::from(3u8));
    let mut liq = lw & mask(128);
    let mut prev = s24(lo((lw >> 208usize) & mask(24)) as i128);
    let cf_last = lo((lw >> 176usize) & mask(32)) as u32;
    let mut tk = Ticks10 { s, a, ov: Vec::new() };
    let mut next = if zf { prev } else { tk.get(prev).next };
    let (mut rem, mut out, mut comm) = (x, U256::ZERO, U256::ZERO);
    let mut lo_open: bool;
    let mut gap = false;
    loop {
        let np_t = sqrt_at(next);
        let step_sqrt = cur;
        let (mut init, mut in_lo) = (true, false);
        let (inp, outp, mut fa) = if step_sqrt == np_t && tk.get(next).has_lo {
            in_lo = true;
            let (closed, o, i_, f_) = exec_lo(s, a, next, cur, zf, rem, fee / 2)?;
            if closed {
                let t = tk.get(next);
                if t.liq_total == 0 {
                    prev = remove_tick(&mut tk, next, prev)?;
                    init = false;
                } else {
                    tk.set(next, Tk { has_lo: false, ..t });
                }
                in_lo = false;
            }
            (i_, o, f_)
        } else {
            let tgt = if zf == (np_t < limit) { limit } else { np_t };
            let (np, i_, o_, f_) = mv(zf, cur, tgt, liq, rem, fee)?;
            cur = np;
            (i_, o_, f_)
        };
        rem = rem.checked_sub(inp.checked_add(fa)?)?;
        out = out.checked_add(outp)?;
        lo_open = in_lo;
        if pct > 0 {
            let delta = fa.checked_mul(U256::from(pct))? / U256::from(1000u32);
            fa -= delta;
            comm += delta;
        }
        if !liq.is_zero() {
            muldiv(fa, q128(), liq)?;
        }
        if cur == np_t && !in_lo {
            if init {
                if tk.get(next).has_lo {
                    continue;
                }
                let d = tk.get(next).liq_delta;
                if zf {
                    liq = add_delta(liq, d.wrapping_neg())?;
                    prev = tk.get(prev).prev;
                } else {
                    liq = add_delta(liq, d)?;
                    prev = next;
                }
            }
            next = if zf { prev } else { tk.get(prev).next };
        } else if cur != step_sqrt {
            break;
        }
        if rem.is_zero() || cur == limit {
            if !probe || cur == limit || !liq.is_zero() || in_lo {
                break;
            }
            gap = true;
        }
    }
    if !rem.is_zero() {
        return None;
    }
    // the output token's reserve must cover the payout and any community fee transfer due now (_changeReserves)
    let (rw, pw) = (slot(s, a, U256::from(11u8)), slot(s, a, U256::from(4u8)));
    let (res, pend) = if zf { (rw >> 128usize, pw >> 128usize) } else { (rw & mask(128), pw & mask(128)) };
    let due = !comm.is_zero() && now.wrapping_sub(cf_last) >= 28_800;
    let need = out + if due { pend } else { U256::ZERO };
    if res < need {
        if gap || liq.is_zero() || balance_of(s, out_tok, a)? < need {
            return None;
        }
    }
    // an open limit order is where the next unit trades: probe says so with liquidity 1, `local` reads zero as no smooth curve
    Some((out, cur, fee, if lo_open { U256::from(probe as u8) } else { liq }))
}

// ---------- curve: proven output upper bound (cl_ports/partial_walk.md, cl_tail/partial_tail.md, cl_ports/i10_orders.md) ----------

fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    let top = (n >> s).to::<u64>();
    (top + (n != U256::from(top) << s) as u64) as f64 * f64::from_bits((1023 + s as u64) << 52)
}

fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    (n >> s).to::<u64>() as f64 * f64::from_bits((1023 + s as u64) << 52)
}

fn up(x: f64) -> f64 {
    if x == 0.0 { 0.0 } else { x.next_up() }
}

fn dn(x: f64) -> f64 {
    if x == 0.0 { 0.0 } else { x.next_down() }
}

/// Outward interval [lo, hi] around an exact real; NaN means unknown and fails every later comparison.
#[derive(Clone, Copy)]
struct Iv(f64, f64);

const NAN2: Iv = Iv(f64::NAN, f64::NAN);

impl Iv {
    fn n(x: U256) -> Iv {
        Iv(fdn(x), fup(x))
    }
    fn p(x: f64) -> Iv {
        Iv(x, x)
    }
    fn add(self, o: Iv) -> Iv {
        Iv(dn(self.0 + o.0), up(self.1 + o.1))
    }
    fn sub(self, o: Iv) -> Iv {
        Iv(dn(self.0 - o.1), up(self.1 - o.0))
    }
    fn hull(c: [f64; 4]) -> Iv {
        if c.iter().any(|v| v.is_nan()) {
            return NAN2;
        }
        Iv(dn(c.iter().copied().fold(f64::INFINITY, f64::min)), up(c.iter().copied().fold(f64::NEG_INFINITY, f64::max)))
    }
    // a nonzero product or quotient rounded to zero is unknown
    fn mul(self, o: Iv) -> Iv {
        let ab = [(self.0, o.0), (self.0, o.1), (self.1, o.0), (self.1, o.1)];
        let c = ab.map(|(a, b)| a * b);
        if ab.iter().zip(c).any(|(&(a, b), v)| v == 0.0 && a != 0.0 && b != 0.0) {
            return NAN2;
        }
        Iv::hull(c)
    }
    fn div(self, o: Iv) -> Iv {
        if !(o.0 > 0.0) {
            return NAN2;
        }
        let ab = [(self.0, o.0), (self.0, o.1), (self.1, o.0), (self.1, o.1)];
        let c = ab.map(|(a, b)| a / b);
        if ab.iter().zip(c).any(|(&(a, _), v)| v == 0.0 && a != 0.0) {
            return NAN2;
        }
        Iv::hull(c)
    }
    fn max(self, o: Iv) -> Iv {
        Iv(self.0.max(o.0), self.1.max(o.1))
    }
}

/// One Moebius piece of the real reference curve: origins (x, f), rate rho, curvature beta, gross length t.
struct Pc {
    x: Iv,
    f: Iv,
    rho: Iv,
    beta: Iv,
    t: Iv,
}

/// What lies beyond the known prefix.
#[derive(Clone, Copy)]
enum Tail {
    /// Unknown liquidity, no orders: the line at the end price.
    Line,
    /// Limit orders possible (Integral 1.0): the encoded order-rate line; the argument is floor(S^2 / Q) at the end price.
    Orders(U256),
}

/// W(z) = W0 + W1 z + W2 z^2 >= 0 on [0, t] (z = input past the piece origin) iff H(r, b) >= the piece, from outward intervals.
fn certify(c: &Pc, d: Iv, r: f64, b: f64) -> bool {
    let (rv, bv) = (Iv::p(r), Iv::p(b));
    let a = c.f.mul(c.beta).add(c.rho);
    let w0 = d.sub(bv.mul(c.x).mul(c.f));
    let w1 = rv.sub(c.rho).add(c.beta.mul(d)).sub(bv.mul(c.f.add(c.x.mul(a))));
    let w2 = rv.mul(c.beta).sub(bv.mul(a));
    let wt = w0.add(c.t.mul(w1.add(c.t.mul(w2))));
    let ends = w0.0 >= 0.0 && wt.0 >= 0.0;
    if w2.1 <= 0.0 {
        ends
    } else if w2.0 >= 0.0 && w1.0 >= 0.0 {
        w0.0 >= 0.0
    } else if w2.0 >= 0.0 && w1.add(Iv::p(2.0).mul(w2).mul(c.t)).1 <= 0.0 {
        wt.0 >= 0.0
    } else {
        w2.0 > 0.0 && ends && Iv::p(4.0).mul(w2).mul(w0).sub(w1.mul(w1)).0 >= 0.0
    }
}

/// c = 0, (r, b, k) with out(x) <= min(r x / (1 + b x), k) for every executing input, from the real reference of the exact path
/// (encoded sqrt prices, retained fraction gamma = 1 - fmin / 1e6, exact liquidity ranges `segs` = (from, to, L) in swap order):
/// per range F(z) = y + rho z / (1 + beta z); beyond the prefix every rate is at most that at its end price `end` (None: the end is
/// the price limit, nothing is paid beyond). r = the largest rate; b = the largest curvature for which H covers every piece (the
/// scan of endpoints and interior critical point, then certified by the quadratic W of each piece on outward intervals, shrunk
/// until it is); k the output capacity. All arithmetic is outward; None where anything is not finite.
fn envelope(zf: bool, fmin: u32, segs: &[(U256, U256, U256)], end: Option<U256>, tail: Tail) -> Option<(f64, f64, f64, f64)> {
    if fmin >= 1_000_000 {
        return None;
    }
    let one = |v: u64| U256::from(v);
    let (q, g) = (Iv::p(2f64.powi(96)), Iv::p((1_000_000 - fmin) as f64).div(Iv::p(1e6)));
    let (mut pcs, mut x, mut f) = (Vec::new(), Iv::p(0.0), Iv::p(0.0));
    for &(p, t, l) in segs {
        let (pp, tt, ll, dd) = (Iv::n(p), Iv::n(t), Iv::n(l), Iv::n(if p > t { p - t } else { t - p }));
        let (i, j, rho, beta) = if zf {
            (ll.mul(q).mul(dd).div(pp.mul(tt)), ll.mul(dd).div(q), g.mul(pp).mul(pp).div(q.mul(q)), g.mul(pp).div(ll.mul(q)))
        } else {
            (ll.mul(dd).div(q), ll.mul(q).mul(dd).div(pp.mul(tt)), g.mul(q).mul(q).div(pp.mul(pp)), g.mul(q).div(ll.mul(pp)))
        };
        let t = i.div(g);
        pcs.push(Pc { x, f, rho, beta, t });
        x = x.add(t);
        f = f.add(j);
    }
    let cap = f;
    let mut line = None;
    match end {
        None if pcs.is_empty() => return None,
        None => {}
        Some(s) => {
            let ss = Iv::n(s);
            let plain = if zf { g.mul(ss).mul(ss).div(q.mul(q)) } else { g.mul(q).mul(q).div(ss.mul(ss)) };
            match tail {
                Tail::Line => line = Some(plain),
                Tail::Orders(ps) => {
                    let dl = Iv::p(1e6).div(Iv::p((1_000_000 + fmin / 2) as f64));
                    line = Some(if zf { dl.mul(ss).mul(ss).div(q.mul(q)) } else { plain.max(dl.mul(q).div(Iv::n(ps.max(one(1))))) });
                }
            }
        }
    }
    compress(pcs, line, cap)
}

/// The (c, r, b, k) of the pieces `pcs` (in order) followed by `line` (the tail's rate, no cap) or by the output capacity `cap`.
fn compress(pcs: Vec<Pc>, line: Option<Iv>, cap: Iv) -> Option<(f64, f64, f64, f64)> {
    let r = pcs.iter().map(|c| c.rho.1).chain(line.map(|m| m.1)).fold(0.0, f64::max);
    let k = if line.is_some() { f64::INFINITY } else { up(cap.1) };
    if !(r.is_finite() && r > 0.0 && k >= 0.0) {
        return None;
    }
    if line.is_some() {
        // a positive curvature cannot dominate an unbounded positive-rate tail; r >= every rate and r x_e >= f_e
        return Some((0.0, r, 0.0, k));
    }
    // cancellation-free deficit d = r x - f at each piece origin (all terms are nonnegative since r >= rho)
    let rv = Iv::p(r);
    let (mut d, mut ds) = (Iv::p(0.0), Vec::new());
    for c in &pcs {
        ds.push(d);
        let a = rv.sub(c.rho);
        let a = Iv(a.0.max(0.0), a.1);
        d = d.add(a.mul(c.t)).add(c.rho.mul(c.beta).mul(c.t).mul(c.t).div(Iv::p(1.0).add(c.beta.mul(c.t))));
    }
    // the largest feasible b: minimum of phi at both ends and at the interior critical point of every piece
    let mid = |v: Iv| (v.0 + v.1) / 2.0;
    let mut b0 = f64::INFINITY;
    for (c, d) in pcs.iter().zip(&ds) {
        let (xx, ff, rho, be, t, dd) = (mid(c.x), mid(c.f), mid(c.rho), mid(c.beta), mid(c.t), mid(*d));
        let a = ff * be + rho;
        let phi = |z: f64| (dd + ((r - rho) + be * dd) * z + r * be * z * z) / ((xx + z) * (ff + a * z));
        if xx > 0.0 || ff > 0.0 {
            b0 = b0.min(phi(0.0));
        } else if r <= rho {
            b0 = b0.min(be);
        }
        b0 = b0.min(phi(t));
        let sq = (r * rho).sqrt();
        if a != sq {
            let zc = (sq * xx - ff) / (a - sq);
            if zc > 0.0 && zc < t {
                b0 = b0.min(phi(zc));
            }
        }
    }
    let ok = |b: f64| pcs.iter().zip(&ds).all(|(c, d)| certify(c, *d, r, b));
    let b = if b0.is_finite() && b0 > 0.0 {
        [0.0, 2f64.powi(-40), 2f64.powi(-34), 2f64.powi(-28), 2f64.powi(-22), 2f64.powi(-16), 2f64.powi(-10), 2f64.powi(-6)].iter().map(|s| dn(b0 * (1.0 - s))).find(|&b| b >= 0.0 && ok(b)).unwrap_or(0.0)
    } else {
        0.0
    };
    (b.is_finite() && b >= 0.0).then_some((0.0, r, b, k))
}

/// Appends the range (from, to, l) of the walk, merging with the previous one of the same liquidity (an artificial bitmap boundary).
fn seg(v: &mut Vec<(U256, U256, U256)>, from: U256, to: U256, l: U256) {
    if l.is_zero() || from == to {
        return;
    }
    match v.last_mut() {
        Some(e) if e.2 == l && e.1 == from => e.1 = to,
        _ => v.push((from, to, l)),
    }
}

const MAX_STEPS: usize = 8192;
const MAX_SEGS: usize = 48;

/// The proof's fee floor from a packed AdaptiveFee configuration word: None unless it is a valid one (alpha1 + alpha2 + base fits
/// uint16, every gamma positive; alphas 0 makes the fee the base), else min(cached, base) (round10/algebra/adaptive_fee_floor.md).
fn fee_floor(cached: u32, base: u32, alphas: u32, gammas: [u32; 3]) -> Option<u32> {
    (alphas == 0 || (alphas + base <= 65535 && gammas.iter().all(|&g| g > 0))).then_some(cached.min(base))
}

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input (c = 0), as (c, r, b, k): the exact
/// known prefix of the swap path (complete walk of the tick table / list in the swap direction, at most MAX_STEPS steps and
/// MAX_SEGS liquidity ranges) followed by the proven tail of unknown liquidity: the line at the end price, so b > 0 only where the
/// walk reaches the price limit (a finite liquidity ceiling is not claimed: this port's add_delta does not bound it). A missed
/// read voids the whole curve (the caller's miss flag). Fee floor: V19 / V10 / I10 min(cached fee, DSO baseFee) of a valid
/// configuration (live and learned); Integral 1.1 / 1.2.1 0 (its plugin fee has no proven floor). I10: the walk stops before
/// the first node with a limit order and the tail is the encoded order-rate line. None: a locked-out Integral plugin, a pool at
/// its price limit, a walk that needs a negative or wider-than-uint128 liquidity, an invalid fee configuration.
const INTEGRAL_CURVE: bool = true;

/// Whether this pool's `curve` is the one Sol audited (R14 cl_algebra): V1.9, V1.0 and Integral 1.0 (I10); Integral 1.1+
/// with its plugin frame cleared by the engine.
pub fn kind_name(p: &Params) -> String {
    if p.kind == Kind::Integral { format!("Integral {:?} window {}", p.lay.plug, p.lay.window) } else { format!("{:?}", p.kind) }
}

pub fn curve_audited(_: &Params) -> bool {
    // Integral 1.1+: the same walk and fee-free envelope, under the engine's frame guard (ports::integral_frame: pinned
    // pool code, factory-made plugin, call-free registry; review 2026-11-07)
    true
}

/// An Integral 1.1+ (Camelot) pool, whose curve counts only under its frame guard.
pub fn integral(p: &Params) -> bool {
    p.kind == Kind::Integral
}

pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (zf, segs, fmin, end, tail) = path(p, s, pool, i, j)?;
    envelope(zf, fmin, &segs, end, tail)
}

/// `curve`'s walk as output pieces (the engine's M2-PROOF.md E12; each (r, q, k): at most r z / (1 + r q z) of the share
/// z of the input it takes, and at most k), as the CL forks' (`pieces_of`). None where `curve` is, for a tail of limit
/// orders (I10: their rate is another line) and for a walk with nothing on it.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (zf, segs, fmin, end, tail) = path(p, s, pool, i, j)?;
    pieces_of(zf, fmin, &segs, end, tail, n)
}

/// `curve` and `pieces` from one walk (the engine makes both, and the walk is most of their cost: a keccak a tick).
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (zf, segs, fmin, end, tail) = path(p, s, pool, i, j)?;
    Some((envelope(zf, fmin, &segs, end, tail)?, pieces_of(zf, fmin, &segs, end, tail, n)))
}

/// The path's pieces: the first `n` liquid ranges one piece each, as `envelope` models them (the rate after the fee floor
/// where the swap enters the range, the curvature of its own liquidity, what it holds on the way); the rest of the ranges
/// the walk knows in groups of 2, 4, 8, ..., each one piece from where the swap enters the group with the largest
/// liquidity in it (E4's argument from there: rates only fall along the walk and gaps are crossed for free), capped at
/// what its ranges hold; then, from where the walk ended short of the price limit, the tail's line (no curvature, no cap).
fn pieces_of(zf: bool, fmin: u32, segs: &[(U256, U256, U256)], end: Option<U256>, tail: Tail, n: usize) -> Option<Vec<[f64; 3]>> {
    if fmin >= 1_000_000 || matches!(tail, Tail::Orders(_)) || (end.is_none() && segs.is_empty()) {
        return None;
    }
    let (q, g) = (Iv::p(2f64.powi(96)), Iv::p((1_000_000 - fmin) as f64).div(Iv::p(1e6)));
    // rate (up) and curvature (down) of liquidity l entered at sqrt price s: g u^2 and 1 / (l u), u = s / Q or Q / s
    let rq = |s: U256, l: Iv| {
        let ss = Iv::n(s);
        if zf { (g.mul(ss).mul(ss).div(q.mul(q)).1, q.div(l.mul(ss)).0) } else { (g.mul(q).mul(q).div(ss.mul(ss)).1, ss.div(l.mul(q)).0) }
    };
    // what a range holds on the way (up): token1 L (a - b) / Q going down, token0 L Q (b - a) / (a b) going up
    let hold = |&(a, b, l): &(U256, U256, U256)| {
        let (ll, dd) = (Iv::n(l), Iv::n(if a > b { a - b } else { b - a }));
        if zf { ll.mul(dd).div(q).1 } else { ll.mul(q).mul(dd).div(Iv::n(a).mul(Iv::n(b))).1 }
    };
    let (mut out, mut at, mut size) = (Vec::<[f64; 3]>::new(), 0, 1);
    while at < segs.len() {
        let gr = &segs[at..(at + size).min(segs.len())];
        let (r, c) = rq(gr[0].0, Iv::n(gr.iter().map(|x| x.2).max()?));
        out.push([r, c, gr.iter().map(hold).fold(0.0, |a, k| up(a + k))]);
        (at, size) = (at + gr.len(), if out.len() < n { 1 } else { 2 * size });
    }
    if let Some(from) = end {
        out.push([rq(from, Iv::p(1.0)).0, 0.0, f64::INFINITY]);
    }
    out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0).then_some(out)
}

/// `curve`'s walk: whether token0 goes in, the liquid ranges (from, to, L) in swap order from the current price, the fee
/// floor, where the walk ends (None: at the price limit) and what lies beyond.
#[allow(clippy::type_complexity)]
fn path(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(bool, Vec<(U256, U256, U256)>, u32, Option<U256>, Tail)> {
    let (ta, tb) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if i == j || ta == tb {
        return None;
    }
    let (a, zf) = (pool.address, ta == p.token0);
    let limit = if zf { min_sqrt() + U256::from(1u8) } else { max_sqrt() - U256::from(1u8) };
    let gs = slot(s, a, U256::from(2u8));
    let mut cur = gs & mask(160);
    if (zf && cur <= limit) || (!zf && cur >= limit) {
        return None;
    }
    let (mut segs, mut steps) = (Vec::new(), 0);
    let stop = |segs: &Vec<_>, steps: usize| steps >= MAX_STEPS || segs.len() >= MAX_SEGS;
    let fits = |l: U256| (l <= mask(128)).then_some(l);
    let adverse = |from: U256, to: U256| if zf { to <= from } else { to >= from };
    match p.kind {
        Kind::V19 | Kind::V10 => {
            let v19 = p.kind == Kind::V19;
            let d = !zf as usize;
            let cached = lo(gs >> (if v19 { 184 + 16 * d } else { 184 })) as u32 & 0xffff;
            let live = cfg_at(s, p.dso, 131072 + if v19 { d as u64 } else { 0 });
            let mut fmin = u32::MAX;
            for c in [live, p.cfg[if v19 { d } else { 0 }]] {
                fmin = fmin.min(fee_floor(cached, c.base as u32, c.a1 as u32 + c.a2 as u32, [c.g1 as u32, c.g2 as u32, c.vg as u32])?);
            }
            let spacing = if v19 { 1 } else { 60 };
            let (mut tick, mut liq) = (s24(lo(gs >> 160usize) as i128), slot(s, a, U256::from(3u8)) & mask(128));
            let end = loop {
                if cur == limit {
                    break None;
                }
                if stop(&segs, steps) {
                    break Some(cur);
                }
                steps += 1;
                let (nt, init) = next_init(s, a, tick, zf, spacing);
                let np_t = sqrt_at(nt);
                let tgt = if zf == (np_t < limit) { limit } else { np_t };
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if cur == np_t {
                    if init {
                        let d = ld_v1(s, a, nt);
                        liq = fits(add_delta(liq, if zf { -d } else { d })?)?;
                    }
                    tick = if zf { nt - 1 } else { nt };
                }
            };
            Some((zf, segs, fmin, end, Tail::Line))
        }
        Kind::Integral => {
            // Integral 1.1+ is excluded until its plugin is cleared (status_ok is a registry check only)
            if !p.status_ok || !INTEGRAL_CURVE {
                return None;
            }
            let lw = slot(s, a, U256::from(p.lay.lw));
            let (mut next, mut prev, mut liq) = (s24(lo(lw) as i128), s24(lo(lw >> 24usize) as i128), (lw >> 48usize) & mask(128));
            let end = loop {
                if cur == limit {
                    break None;
                }
                if stop(&segs, steps) {
                    break Some(cur);
                }
                steps += 1;
                let nt = if zf { prev } else { next };
                let np_t = sqrt_at(nt);
                let tgt = if zf == (np_t < limit) { limit } else { np_t };
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if cur == np_t {
                    let (d, pt, nx) = tinfo(s, a, nt);
                    if zf {
                        liq = fits(add_delta(liq, -d)?)?;
                        (prev, next) = (pt, nt);
                    } else {
                        liq = fits(add_delta(liq, d)?)?;
                        (next, prev) = (nx, nt);
                    }
                }
            };
            Some((zf, segs, 0, end, Tail::Line))
        }
        Kind::I10 => {
            if !gs.bit(240) {
                return None;
            }
            let c = cfg10(s, p.dso, 65536 + !zf as u64);
            let cached = lo((gs >> (184 + 16 * !zf as usize)) & mask(16)) as u32;
            let fmin = fee_floor(cached, c.base as u32, c.a1 as u32 + c.a2 as u32, [c.g1 as u32, c.g2 as u32, 1])?;
            let lw = slot(s, a, U256::from(3u8));
            let (mut liq, mut prev) = (lw & mask(128), s24(lo((lw >> 208usize) & mask(24)) as i128));
            let tk = Ticks10 { s, a, ov: Vec::new() };
            let mut next = if zf { prev } else { tk.get(prev).next };
            let end = loop {
                if cur == limit {
                    break None;
                }
                let (np_t, t) = (sqrt_at(next), tk.get(next));
                if stop(&segs, steps) || (cur == np_t && t.has_lo) {
                    break Some(cur);
                }
                steps += 1;
                let tgt = if zf == (np_t < limit) { limit } else { np_t };
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if cur == np_t {
                    if t.has_lo {
                        break Some(cur);
                    }
                    liq = fits(add_delta(liq, if zf { t.liq_delta.wrapping_neg() } else { t.liq_delta })?)?;
                    prev = if zf { tk.get(prev).prev } else { next };
                    next = if zf { prev } else { tk.get(prev).next };
                }
            };
            let ps = match end {
                Some(e) => muldiv(e, e, q96())?,
                None => U256::ZERO,
            };
            Some((zf, segs, fmin, end, Tail::Orders(ps)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};

    /// Interval guard: a nonzero product or quotient that rounds to zero is unknown, an exact zero stays zero.
    #[test]
    fn interval_underflow_is_unknown() {
        assert!(Iv::p(1e-200).mul(Iv::p(1e-200)).0.is_nan());
        assert!(Iv::p(1e-300).div(Iv::p(1e300)).0.is_nan());
        let z = Iv::p(0.0).mul(Iv::p(5.0));
        assert!(z.0 == 0.0 && z.1 == 0.0);
        let q = Iv::p(3.0).div(Iv::p(2.0));
        assert!(q.0 <= 1.5 && q.1 >= 1.5);
    }

    const L: u128 = 1_000_000_000_000_000_000_000_000;

    /// In-memory chain state (one pool, no external calls).
    #[derive(Default)]
    struct Mem(HashMap<(Address, B256), U256>);

    impl State for Mem {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.get(&(a, k)).copied().unwrap_or_default()
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
            Some((U256::from(1u8) << 200usize).to_be_bytes::<32>().to_vec())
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

    fn pa() -> Address {
        Address::repeat_byte(1)
    }

    fn u(x: u128) -> U256 {
        U256::from(x)
    }

    fn t24(t: i32) -> U256 {
        u((t as u32 & 0xff_ffff) as u128)
    }

    impl Mem {
        fn or(&mut self, k: U256, v: U256) {
            *self.0.entry((pa(), B256::from(k))).or_default() |= v;
        }
    }

    struct W {
        p: Params,
        m: Mem,
        pool: Pool,
        fee: [u32; 2],
        liq: u128,
    }

    /// Pool of `kind` at tick 0 (price 1) with positions (lower tick, upper tick, liquidity) and limit orders (tick, size).
    fn world(kind: Kind, pos: &[(i32, i32, u128)], orders: &[(i32, u128)]) -> W {
        let mut t: BTreeMap<i32, (i128, u128)> = BTreeMap::new(); // tick -> (net, gross)
        for &(a, b, l) in pos {
            let e = t.entry(a).or_default();
            *e = (e.0 + l as i128, e.1 + l);
            let e = t.entry(b).or_default();
            *e = (e.0 - l as i128, e.1 + l);
        }
        for o in orders {
            t.entry(o.0).or_default();
        }
        let liq = t.range(..=0).map(|(_, v)| v.0).sum::<i128>() as u128;
        let fee = if kind == Kind::Integral { [3000, 3000] } else { [3000, 2000] };
        let (sq, mut m) = (sqrt_at(0), Mem::default());
        if matches!(kind, Kind::V19 | Kind::V10) {
            let sp = if kind == Kind::V10 { 60 } else { 1 };
            m.or(U256::from(2u8), sq);
            m.or(U256::from(3u8), u(liq));
            for (&k, v) in &t {
                let c = k / sp;
                m.or(mkey((c >> 8) as i64, 6), U256::from(1u8) << (c & 255) as usize);
                m.or(mkey(k as i64, 5), u(v.0 as u128) << 128usize);
            }
        } else {
            // linked tick list with MIN/MAX sentinels
            let ks: Vec<i32> = [MIN_TICK].into_iter().chain(t.keys().copied()).chain([MAX_TICK]).collect();
            for (n, &k) in ks.iter().enumerate() {
                let (pv, nx) = (ks[n.saturating_sub(1)], ks[(n + 1).min(ks.len() - 1)]);
                let (net, gross) = t.get(&k).copied().unwrap_or_default();
                if kind == Kind::Integral {
                    m.or(mkey(k as i64, 3) + U256::from(1u8), u(net as u128) | t24(pv) << 128usize | t24(nx) << 152usize);
                } else {
                    let b = mkey(k as i64, 7);
                    m.or(b, u(gross) | u(net as u128) << 128usize);
                    m.or(b + U256::from(3u8), t24(pv) | t24(nx) << 24usize | if orders.iter().any(|o| o.0 == k) { U256::from(1u8) << 240usize } else { U256::ZERO });
                }
            }
            let at = ks.partition_point(|&k| k <= 0);
            let (pv, nx) = (ks[at - 1], ks[at]);
            if kind == Kind::Integral {
                m.or(U256::from(2u8), sq | u(fee[0] as u128) << 184usize);
                m.or(U256::from(9u8), t24(nx) | t24(pv) << 24usize | u(liq) << 48usize);
            } else {
                m.or(U256::from(2u8), sq | U256::from(1u8) << 240usize);
                m.or(U256::from(3u8), u(liq) | t24(pv) << 208usize);
                m.or(U256::from(11u8), U256::from(1u8) << 120usize | U256::from(1u8) << 248usize);
                for o in orders {
                    m.or(mkey(o.0 as i64, 8), u(o.1));
                }
            }
        }
        let tokens = vec![Address::repeat_byte(2), Address::repeat_byte(3)];
        let p = Params { kind, token0: tokens[0], dso: Address::ZERO, cfg: [Cfg::default(); 2], plugin: Address::ZERO, status_ok: true, lay: CAMELOT };
        W { p, m, pool: Pool { address: pa(), hub: Address::ZERO, id: B256::ZERO, tokens }, fee, liq }
    }

    impl W {
        fn q(&self, zf: bool, x: U256) -> Option<U256> {
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            quote(&self.p, &self.m, &self.pool, i, j, x, Some(self.fee))
        }

        fn s(&self, zf: bool, x: U256) -> Option<f64> {
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            slope(&self.p, &self.m, &self.pool, i, j, x, Some(self.fee))
        }

        /// Swap fee of this direction, and the one its slope must use (Integral 1.0: limit orders pay fee / 2).
        fn fees(&self, zf: bool) -> (u32, u32) {
            let f = self.fee[!zf as usize];
            (f, if self.p.kind == Kind::I10 { f / 2 } else { f })
        }

        /// Input that ends exactly on tick `tb` (the step helper's input plus fee), from tick 0 through the active liquidity.
        fn xb(&self, zf: bool, tb: i32) -> U256 {
            let (_, inp, _, fa) = mv(zf, sqrt_at(0), sqrt_at(tb), u(self.liq), U256::from(1u8) << 200usize, self.fee[!zf as usize]).unwrap();
            inp + fa
        }
    }

    /// (1 - fee) P at the price of `tick`, or its inverse.
    fn rate(tick: i32, zf: bool, fee: u32) -> f64 {
        let r = u256_f64(sqrt_at(tick)) / 2f64.powi(96);
        let k = 1.0 - fee as f64 / 1e6;
        if zf { k * r * r } else { k / (r * r) }
    }

    fn near(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol * b.abs()
    }

    /// quote and slope are None together; when Some, no later input gains more than slope per unit of input.
    fn bound(w: &W, zf: bool, x1: U256) {
        let (s, y1) = (w.s(zf, x1), w.q(zf, x1));
        assert_eq!(s.is_some(), y1.is_some(), "{:?} zf {zf} x1 {x1}: slope {s:?} quote {y1:?}", w.p.kind);
        let (Some(s), Some(y1)) = (s, y1) else { return };
        assert!(s.is_finite() && s >= 0.0, "{:?} zf {zf} x1 {x1}: slope {s}", w.p.kind);
        for e in 0..=24u32 {
            for m in [1u8, 3] {
                let d = U256::from(m) * U256::from(10u8).pow(U256::from(e));
                if let Some(y) = w.q(zf, x1 + d) {
                    let gain = u256_f64(y.saturating_sub(y1)); // exact difference first: outputs near 1e22 are coarser than 1e6 in f64
                    assert!(gain <= s * u256_f64(d) * (1.0 + 1e-9) + 8.0, "{:?} zf {zf} x1 {x1} d {d}: gain {gain} > slope {s} * d", w.p.kind);
                }
            }
        }
    }

    /// Output per input over the next 1e12 units (inside one range of 1e24 liquidity): the real marginal rate.
    fn fd(w: &W, zf: bool, x: U256) -> f64 {
        let d = U256::from(10u8).pow(U256::from(12u8));
        u256_f64(w.q(zf, x + d).unwrap() - w.q(zf, x).unwrap()) / u256_f64(d)
    }

    fn is(w: &W, zf: bool, x: U256, tick: i32, what: &str) {
        let (full, ef) = w.fees(zf);
        let s = w.s(zf, x).unwrap();
        assert!(near(s, rate(tick, zf, ef), 1e-9), "{:?} zf {zf} {what} x {x}: slope {s}, rate at tick {tick} {}", w.p.kind, rate(tick, zf, ef));
        assert!(near(fd(w, zf, x), rate(tick, zf, full), 1e-6), "{:?} zf {zf} {what} x {x}: real rate {}, tick {tick} {}", w.p.kind, fd(w, zf, x), rate(tick, zf, full));
        bound(w, zf, x);
    }

    /// (a), (d): the current range is empty, so the first unit (and the first that pays anything) trades at the first liquid price.
    fn gap(kind: Kind) {
        let w = world(kind, &[(-480, -240, L), (240, 480, L)], &[]);
        for zf in [true, false] {
            let t = if zf { -240 } else { 240 };
            let first = (1..64u32).find(|&x| w.q(zf, U256::from(x)).unwrap() > U256::ZERO).unwrap();
            for x in [1, first] {
                is(&w, zf, U256::from(x), t, "empty current range");
                assert!(w.s(zf, U256::from(x)).unwrap() < rate(0, zf, w.fees(zf).1) * (1.0 - 1e-3), "{kind:?} zf {zf}: not below the current price's rate");
            }
        }
    }

    /// (b), (e): x ends exactly on the tick the active range ends at; `far` is the |tick| of the first liquid price beyond it.
    fn edge(kind: Kind, pos: &[(i32, i32, u128)], far: Option<i32>) {
        let w = world(kind, pos, &[]);
        for zf in [true, false] {
            let sg = if zf { -1 } else { 1 };
            let (tb, xb) = (120 * sg, w.xb(zf, 120 * sg));
            // one unit short: still in the active range, its rate just above the tick bounds everything after
            if let Some(s) = w.s(zf, xb - U256::from(1u8)) {
                assert!(near(s, rate(tb, zf, w.fees(zf).1), 1e-9), "{kind:?} zf {zf} short of the tick: slope {s}");
            }
            bound(&w, zf, xb - U256::from(1u8));
            match far {
                None => {
                    assert_eq!(w.s(zf, xb), Some(0.0), "{kind:?} zf {zf}: nothing liquid beyond the tick");
                    // `local` is unchanged: no smooth curve in an empty range
                    let (i, j) = if zf { (0, 1) } else { (1, 0) };
                    assert!(local(&w.p, &w.m, &w.pool, i, j, xb, Some(w.fee)).unwrap().1.is_nan());
                    bound(&w, zf, xb);
                    assert_eq!((w.q(zf, xb + U256::from(1u8)), w.s(zf, xb + U256::from(1u8))), (None, None), "{kind:?} zf {zf}");
                }
                Some(f) => {
                    is(&w, zf, xb, f * sg, "on the tick");
                    is(&w, zf, xb + U256::from(1u8), f * sg, "one past the tick");
                }
            }
        }
    }

    /// (e): no liquidity in the swap direction: quote and slope are None.
    fn dry(kind: Kind) {
        for (pos, zf) in [(&[][..], true), (&[][..], false), (&[(240, 480, L)][..], true)] {
            let w = world(kind, pos, &[]);
            for x in [1u64, 1_000_000_000_000_000_000] {
                assert_eq!((w.q(zf, U256::from(x)), w.s(zf, U256::from(x))), (None, None), "{kind:?} zf {zf} x {x}");
            }
        }
        assert!(world(kind, &[(240, 480, L)], &[]).s(false, U256::from(1u8)).is_some());
    }

    macro_rules! per_kind {
        ($($n:ident: $k:expr),*) => {$(
            mod $n {
                use super::*;
                #[test]
                fn current_range_empty() {
                    gap($k)
                }
                #[test]
                fn ends_on_tick_liquid_beyond() {
                    edge($k, &[(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)], Some(120))
                }
                #[test]
                fn ends_on_tick_gap_beyond() {
                    edge($k, &[(-120, 120, L), (-480, -240, L), (240, 480, L)], Some(240))
                }
                #[test]
                fn ends_on_tick_nothing_beyond() {
                    edge($k, &[(-120, 120, L)], None)
                }
                #[test]
                fn no_liquidity() {
                    dry($k)
                }
            }
        )*};
    }

    per_kind!(v19: Kind::V19, v10: Kind::V10, integral: Kind::Integral, i10: Kind::I10);

    /// Sliding fee factors saturate at 2 << 96 (one side 0, the other twice the base fee), as in SlidingFeePlugin.
    #[test]
    fn sliding_fee_saturates_at_two() {
        let one = U256::from(1u8) << 96usize;
        let fac = one | (one << 128usize);
        assert_eq!(slide(false, 20000, 0, false, 0, 1000, 500, fac), Some(1000));
        assert_eq!(slide(true, 20000, 0, false, 0, 1000, 500, fac), Some(1));
        assert_eq!(slide(true, -20000, 0, false, 0, 1000, 500, fac), Some(932));
    }

    /// Integral 1.0 checks the output reserve against the liquidity where the swap ends (none): slope walks on to the far
    /// range but must stay None with quote.
    #[test]
    fn i10_reserve_check_follows_quote() {
        let mut w = world(Kind::I10, &[(-120, 120, L), (-480, -240, L), (240, 480, L)], &[]);
        w.m.0.insert((pa(), B256::from(U256::from(11u8))), U256::from(1u8) << 60usize | U256::from(1u8) << 188usize);
        for zf in [true, false] {
            let xb = w.xb(zf, if zf { -120 } else { 120 });
            assert_eq!((w.q(zf, xb), w.s(zf, xb)), (None, None), "zf {zf}");
        }
    }

    /// Integral 1.0 limit orders pay fee / 2 and make the curve non-concave: the bound uses fee / 2 at the first liquid price.
    /// Orders of 1e30 take every probe size; orders of 1e15 close mid-curve (alone on their tick, they unlink it).
    #[test]
    fn i10_limit_orders() {
        for sell in [10u128.pow(30), 10u128.pow(15)] {
            let w = world(Kind::I10, &[(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)], &[(-120, sell), (120, sell)]);
            for zf in [true, false] {
                let (sg, one) = (if zf { -1 } else { 1 }, U256::from(1u8));
                let xb = w.xb(zf, 120 * sg);
                let (full, half) = w.fees(zf);
                // on the tick an order is open: the next unit trades at fee / 2, above the pool's own rate there
                assert!(near(w.s(zf, xb).unwrap(), rate(120 * sg, zf, half), 1e-9));
                assert!(w.s(zf, xb).unwrap() > rate(120 * sg, zf, full) * (1.0 + 1e-4));
                assert!(near(fd(&w, zf, xb), rate(120 * sg, zf, half), 1e-6));
                for x in [xb - one, xb, xb + one] {
                    bound(&w, zf, x);
                }
                // `local` still reads zero liquidity inside an open order
                let (i, j) = if zf { (0, 1) } else { (1, 0) };
                assert!(local(&w.p, &w.m, &w.pool, i, j, xb, Some(w.fee)).unwrap().1.is_nan());
            }
            // an order alone on a tick inside an empty range is the first liquid point
            let w = world(Kind::I10, &[(-480, -240, L), (240, 480, L)], &[(-120, sell), (120, sell)]);
            for zf in [true, false] {
                let t = if zf { -120 } else { 120 };
                assert!(near(w.s(zf, U256::from(1u8)).unwrap(), rate(t, zf, w.fees(zf).1), 1e-9));
                bound(&w, zf, U256::from(1u8));
            }
        }
    }

    // ---- curve tests ----

    /// min(r x / (1 + b x), k) at x, rounded outward (c = 0).
    fn ub(t: (f64, f64, f64, f64), x: U256) -> f64 {
        assert_eq!(t.0, 0.0);
        let (xl, xu) = (fdn(x), fup(x));
        let h = if xu == 0.0 { 0.0 } else { up(up(t.1 * xu) / dn(1.0 + dn(t.2 * xl))) };
        h.min(t.3)
    }

    /// fup(out) <= the outward bound, returns fup(out) / bound (0 when both are 0).
    fn within(tag: &str, t: (f64, f64, f64, f64), x: U256, out: U256) -> f64 {
        let (o, u) = (fup(out), ub(t, x));
        assert!(o <= u, "{tag}: x {x} out {out} (as f64 up {o:e}) > bound {u:e} from {t:?}");
        if u == 0.0 { 0.0 } else { o / u }
    }

    fn sweep_sizes(q: &dyn Fn(U256) -> Option<U256>) -> Vec<U256> {
        let mut v: Vec<U256> = (0..=39u32).flat_map(|e| (1..=9u8).map(move |m| U256::from(m) * U256::from(10u8).pow(U256::from(e)))).collect();
        v.extend((40..=76u32).map(|e| U256::from(10u8).pow(U256::from(e))));
        let top = v.iter().copied().filter(|&x| q(x).is_some()).max().unwrap_or(U256::ONE);
        // the capacity edge: bisect the largest executing input between top and the next probes
        let (mut lo_, mut hi) = (top, top * U256::from(10u8));
        for _ in 0..200 {
            if hi - lo_ <= U256::ONE.max(lo_ >> 40usize) {
                break;
            }
            let m = (lo_ + hi) / U256::from(2u8);
            if q(m).is_some() { lo_ = m } else { hi = m }
        }
        v.extend([lo_ - U256::ONE.min(lo_), lo_, lo_ * U256::from(9u8) / U256::from(10u8), lo_ / U256::from(2u8), lo_ / U256::from(100u8)]);
        v.sort();
        v.dedup();
        v
    }

    /// Worst (largest) ratio over the sweep, with the number of executing sizes; every one asserted.
    fn sweep(tag: &str, t: (f64, f64, f64, f64), q: &dyn Fn(U256) -> Option<U256>) -> (f64, usize) {
        let (mut worst, mut n) = (0f64, 0);
        for x in sweep_sizes(q) {
            if let Some(out) = q(x) {
                worst = worst.max(within(tag, t, x, out));
                n += 1;
            }
        }
        (worst, n)
    }

    /// Position patterns on a 60-tick grid: lists of (lower, upper, liquidity) around tick 0.
    fn patterns() -> Vec<(&'static str, Vec<(i32, i32, u128)>)> {
        let big = 887_220;
        vec![
            ("single", vec![(-120, 120, L)]),
            ("two ranges", vec![(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)]),
            ("gaps", vec![(-120, 120, L), (-480, -240, L), (240, 480, L)]),
            ("empty current", vec![(-480, -240, L), (240, 480, L)]),
            ("full range", vec![(-big, big, 10u128.pow(18))]),
            ("full plus narrow", vec![(-big, big, 10u128.pow(12)), (-60, 60, 10u128.pow(24)), (-600, 600, 10u128.pow(20))]),
            ("thin", vec![(-120, 120, 1_000), (-600, 600, 7)]),
            ("huge", vec![(-big, big, (1u128 << 127) / 3), (-60, 60, 1u128 << 126)]),
            ("rising", vec![(-60, 60, 10u128.pow(10)), (60, 120, 10u128.pow(14)), (120, 180, 10u128.pow(18)), (180, 240, 10u128.pow(22)), (-120, -60, 10u128.pow(14)), (-180, -120, 10u128.pow(18)), (-240, -180, 10u128.pow(22))]),
            ("many", (0..40).flat_map(|k| [(-60 * (k + 1), 60 * (k + 1), 10u128.pow(15) * (1 + k as u128 % 5))]).collect()),
            ("crowded", (0..300).map(|k| (-60 * (k + 1), 60 * (k + 1), 10u128.pow(12) * (1 + k as u128 % 7))).collect()),
            ("far", vec![(-big, -887_160, 10u128.pow(20)), (887_160, big, 10u128.pow(20)), (-60, 60, 10u128.pow(9))]),
            // ten dust ranges each way, a price gap, then a range 10^12 times deeper
            ("dust before a gap", (0..10).flat_map(|k| [(-60 * (k + 1), -60 * k, 1_000 + k as u128), (60 * k, 60 * (k + 1), 1_000 + k as u128)]).chain([(-3000, -1200, 10u128.pow(15)), (1200, 3000, 10u128.pow(15))]).collect()),
        ]
    }

    /// The DSO fee configuration word at `slot`: alphas, betas, gammas, and the base fee at `base_shift`.
    fn cfgw(base: u32, base_shift: usize, wild: bool) -> U256 {
        let a = |v: u64, sh: usize| U256::from(v) << sh;
        let mut w = a(base as u64, base_shift);
        if wild {
            w |= a(2900, 0) | a(12000, 16) | a(360, 32) | a(60000, 64) | a(59, 96) | a(8500, 112);
            if base_shift == 176 {
                w |= a(1000, 128) | a(7, 160);
            }
        }
        w
    }

    fn curve_of(w: &W, zf: bool) -> Option<(f64, f64, f64, f64)> {
        let (i, j) = if zf { (0, 1) } else { (1, 0) };
        curve(&w.p, &w.m, &w.pool, i, j)
    }

    /// The DSO configuration (at the zero DSO address, base fee `fl`) and the cached fees of the fixture, as the learned Params.
    fn setup(w: &mut W, fl: u32, wild: bool) {
        let put = |w: &mut W, k: u64, v: U256| {
            w.m.0.insert((Address::ZERO, B256::from(U256::from(k))), v);
        };
        match w.p.kind {
            Kind::V19 | Kind::V10 => {
                put(w, 131072, cfgw(fl, 176, wild));
                put(w, 131073, cfgw(fl, 176, wild));
                let cached = if w.p.kind == Kind::V19 { u(3000) << 184usize | u(2000) << 200usize } else { u(2000) << 184usize };
                w.m.or(U256::from(2u8), cached);
                w.p.cfg = [cfg_at(&w.m, Address::ZERO, 131072), cfg_at(&w.m, Address::ZERO, if w.p.kind == Kind::V19 { 131073 } else { 131072 })];
            }
            Kind::I10 => {
                put(w, 65536, cfgw(fl, 128, wild));
                put(w, 65537, cfgw(fl, 128, wild));
                w.m.or(U256::from(2u8), u(3000) << 184usize | u(2000) << 200usize);
            }
            Kind::Integral => {}
        }
    }

    /// Exact swap vs the curve on every fixture, both directions, dust to beyond capacity; returns the worst ratio.
    fn fixtures(kind: Kind, floors: &[u32], wild: bool) -> f64 {
        let mut worst = 0f64;
        for (name, pos) in patterns() {
            for &fl in floors {
                let mut w = world(kind, &pos, &[]);
                setup(&mut w, fl, wild);
                for zf in [true, false] {
                    let tag = format!("{kind:?} {name} zf {zf} floor {fl}");
                    let q = |x: U256| w.q(zf, x);
                    match curve_of(&w, zf) {
                        None => assert!(kind == Kind::Integral && !INTEGRAL_CURVE || sweep_sizes(&q).iter().all(|&x| q(x).is_none()), "{tag}: None but something executes"),
                        Some(c) => {
                            assert!(c.1 > 0.0 && c.2 >= 0.0 && c.3 >= 0.0, "{tag}: {c:?}");
                            let (r, n) = sweep(&tag, c, &q);
                            assert!(n > 0, "{tag}: nothing executes under a curve");
                            worst = worst.max(r);
                        }
                    }
                }
            }
        }
        worst
    }

    #[test]
    fn curve_v19_fixtures() {
        let w = (fixtures(Kind::V19, &[2000, 1500], false), fixtures(Kind::V19, &[2000], true));
        println!("v19 fixtures worst ratio {w:?}");
    }

    #[test]
    fn curve_v10_fixtures() {
        let w = (fixtures(Kind::V10, &[2000, 1500], false), fixtures(Kind::V10, &[2000], true));
        println!("v10 fixtures worst ratio {w:?}");
    }

    #[test]
    fn curve_integral_fixtures() {
        println!("integral fixtures worst ratio {}", fixtures(Kind::Integral, &[0], false));
    }

    #[test]
    fn curve_i10_fixtures() {
        let w = (fixtures(Kind::I10, &[2000, 1000], false), fixtures(Kind::I10, &[2000], true));
        println!("i10 fixtures worst ratio {w:?}");
    }

    /// Integral 1.0 limit orders at tick nodes: the walk stops before the first order and the tail is the order-rate line.
    #[test]
    fn curve_i10_limit_orders() {
        let (mut worst, mut lines) = (0f64, 0);
        for sell in [10u128.pow(30), 10u128.pow(15), 1000] {
            for (pos, ords) in [
                (vec![(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)], vec![(-120, sell), (120, sell)]),
                (vec![(-480, -240, L), (240, 480, L)], vec![(-120, sell), (120, sell)]),
                (vec![(-120, 120, L)], vec![(60, sell), (-60, sell), (120, sell)]),
                (vec![(-120, 120, L)], vec![(0, sell)]),
            ] {
                let mut w = world(Kind::I10, &pos, &ords);
                setup(&mut w, 2000, false);
                for zf in [true, false] {
                    let c = curve_of(&w, zf).expect("a curve");
                    lines += (c.3 == f64::INFINITY) as usize;
                    let (r, n) = sweep(&format!("orders {sell} zf {zf}"), c, &|x| w.q(zf, x));
                    assert!(n > 0);
                    worst = worst.max(r);
                }
            }
        }
        assert!(lines > 10, "orders in the tail give a line (no curvature)");
        println!("i10 orders worst ratio {worst} ({lines} line curves)");
    }

    /// The two complete-quote counterexamples of i10_orders.md bounded by the order-rate line.
    #[test]
    fn curve_order_counterexamples() {
        let ps = muldiv(q96(), q96(), q96()).unwrap();
        let c = envelope(true, 60_000, &[], Some(q96()), Tail::Orders(ps)).unwrap();
        assert!(97_083.0 <= ub(c, U256::from(100_000u32)), "full order pays 97083 for 100000");
        let s = U256::from(369724490438560u64);
        let ps = muldiv(s, s, q96()).unwrap();
        assert_eq!(ps, U256::from(1u8));
        let c = envelope(false, 0, &[], Some(s), Tail::Orders(ps)).unwrap();
        assert!(fup(q96()) <= ub(c, U256::from(1u8)), "{c:?}");
    }

    /// Endpoint-only regression case: r 484, three pieces, endpoint b 181/671, optimum 1919/7260.
    #[test]
    fn curve_interior_critical_witness() {
        let r = |n: u64, d: u64| Iv::p(n as f64).div(Iv::p(d as f64));
        let pc = |x: u64, f: u64, rho: u64, beta: (u64, u64), t: u64| Pc { x: Iv::p(x as f64), f: Iv::p(f as f64), rho: Iv::p(rho as f64), beta: r(beta.0, beta.1), t: Iv::p(t as f64) };
        let pcs = vec![pc(0, 0, 484, (1, 1), 1), pc(1, 242, 121, (1, 100), 10), pc(11, 1342, 100, (1, 1), 10)];
        let cap = Iv::p(1342.0).add(r(1000, 11));
        let (c, rr, b, k) = compress(pcs, None, cap).unwrap();
        assert_eq!((c, rr), (0.0, 484.0));
        let (opt, endpoint) = (1919.0 / 7260.0, 181.0 / 671.0);
        println!("interior-critical witness: b {b:.15} optimum {opt:.15} endpoint-only {endpoint:.15} k {k}");
        assert!(b <= opt && b > opt * (1.0 - 1e-9) && b < endpoint, "b {b}");
        assert!(k >= 1342.0 + 1000.0 / 11.0);
    }

    /// CL reference vectors: a known prefix of (from, to, L), the end price, and the
    /// exact output of the full source quote with hidden liquidity beyond it.
    fn vectors(file: &str) -> Vec<serde_json::Value> {
        let path = format!("{}/mathlab/proofs/r12_followup2/cl_ports/{file}", std::env::var("HOME").unwrap_or_default());
        let Ok(o) = std::process::Command::new("zcat").arg(&path).output() else { return vec![] };
        String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }

    fn u256_of(v: &serde_json::Value) -> U256 {
        U256::from_str_radix(v.as_str().unwrap(), 10).unwrap()
    }

    #[test]
    fn curve_algebra_vectors() {
        let rows = vectors("algebra_vectors.jsonl.gz");
        if rows.is_empty() {
            println!("vectors not found: skipped");
            return;
        }
        let (mut worst, mut n) = (0f64, 0);
        for v in &rows {
            let zf = v["zf"].as_bool().unwrap();
            let segs: Vec<_> = v["segments"].as_array().unwrap().iter().map(|s| (u256_of(&s[0]), u256_of(&s[1]), u256_of(&s[2]))).collect();
            let (end, x, out) = (u256_of(&v["end"]), u256_of(&v["input"]), u256_of(&v["out"]));
            for fmin in [v["fee"].as_u64().unwrap() as u32, 0] {
                let c = envelope(zf, fmin, &segs, Some(end), Tail::Line).expect("a curve");
                worst = worst.max(within(&format!("{} {v}", v["family"]), c, x, out));
                n += 1;
            }
        }
        println!("algebra vectors: {n} bound checks over {} rows, worst ratio {worst}", rows.len());
    }

    /// The order-kernel vectors: out <= r (ain + fa) with r the encoded order-rate line at the order's price.
    #[test]
    fn curve_order_kernel_vectors() {
        let (mut worst, mut n) = (0f64, 0);
        for v in vectors("i10_vectors.jsonl.gz") {
            if v.get("ain").is_none() {
                continue;
            }
            let (zf, h) = (v["zf"].as_bool().unwrap(), v["fee"].as_u64().unwrap() as u32);
            let (s, charged, out) = (u256_of(&v["sqrt"]), u256_of(&v["ain"]) + u256_of(&v["fa"]), u256_of(&v["output"]));
            let ps = muldiv(s, s, q96()).unwrap();
            let c = envelope(zf, 2 * h, &[], Some(s), Tail::Orders(ps)).expect("a curve");
            worst = worst.max(within(&format!("order kernel {v}"), c, charged, out));
            n += 1;
        }
        println!("order kernel vectors: {n} checks, worst ratio {worst}");
    }

    /// Unsupported or unsafe states give no curve; the fee floor follows the configuration.
    #[test]
    fn curve_none_and_floor_cases() {
        let pos = [(-120, 120, L)];
        let mut w = world(Kind::V19, &pos, &[]);
        setup(&mut w, 2000, false);
        assert!(curve_of(&w, true).is_some() && curve_of(&w, false).is_some());
        assert!(curve(&w.p, &w.m, &w.pool, 0, 0).is_none() && curve(&w.p, &w.m, &w.pool, 0, 2).is_none());
        // price at its limit
        let mut at = world(Kind::V19, &pos, &[]);
        setup(&mut at, 2000, false);
        at.m.0.insert((pa(), B256::from(U256::from(2u8))), min_sqrt() + U256::from(1u8));
        assert!(curve_of(&at, true).is_none());
        // an invalid configuration: alphas without gammas
        let put = |w: &mut W, v: U256| {
            w.m.0.insert((Address::ZERO, B256::from(U256::from(131072u32))), v);
        };
        let mut a = world(Kind::V19, &pos, &[]);
        setup(&mut a, 2000, false);
        put(&mut a, U256::from(2900u32) | u(2000) << 176usize);
        a.p.cfg = [cfg_at(&a.m, Address::ZERO, 131072), cfg_at(&a.m, Address::ZERO, 131073)];
        assert!(curve_of(&a, true).is_none());
        // a lower floor retains more: a larger rate
        put(&mut a, u(100) << 176usize);
        a.p.cfg = [cfg_at(&a.m, Address::ZERO, 131072), cfg_at(&a.m, Address::ZERO, 131073)];
        let lo_fee = curve_of(&a, true).unwrap();
        put(&mut a, u(3000) << 176usize);
        a.p.cfg = [cfg_at(&a.m, Address::ZERO, 131072), cfg_at(&a.m, Address::ZERO, 131073)];
        assert!(curve_of(&a, true).unwrap().1 < lo_fee.1);
        // Integral 1.1 with a plugin that is not enabled
        let mut i = world(Kind::Integral, &pos, &[]);
        assert_eq!(curve_of(&i, true).is_some(), INTEGRAL_CURVE);
        i.p.status_ok = false;
        assert!(curve_of(&i, true).is_none());
        // no liquidity at all
        let d = world(Kind::Integral, &[], &[]);
        assert!(curve_of(&d, true).is_none() && curve_of(&d, false).is_none());
    }

    /// The most of min(r z / (1 + r q z), k) - d z over z >= 0, rounded up: what a piece adds to a line of slope d.
    fn over(p: &[f64; 3], d: f64) -> f64 {
        let (r, q, k) = (p[0], p[1], p[2]);
        if r <= d {
            return 0.0;
        }
        let free = if q > 0.0 { (r.sqrt() - d.sqrt()).powi(2) / (r * q) } else { f64::INFINITY };
        let at = if q > 0.0 { ((r / d).sqrt() - 1.0) / (r * q) } else { f64::INFINITY };
        let full = if q * k < 1.0 { k / (r * (1.0 - q * k)) } else { f64::INFINITY };
        (if at <= full { free } else { k - d * full }) * (1.0 + 1e-12)
    }

    /// `pieces` on every fixture of the kinds that get them (V19, V10, Integral; I10's tail of orders gets none), both
    /// directions, fee floors and configurations as the curve fixtures, 1, 2 and 6 ranges held: every output over a dense
    /// sweep (the curve sweep and 10% steps up to the capacity) lies under the pieces' line of every slope tried (a + d z
    /// with a the sum of each piece's most over its own line, as the engine takes it) and under the sum of their caps;
    /// `shape` gives `curve` and `pieces` as they are.
    #[test]
    fn pieces_bound_every_output() {
        let (mut n, mut tight, mut sets, mut grouped) = (0usize, 0f64, 0, 0);
        for (kind, floors, wild) in [(Kind::V19, 2000, false), (Kind::V19, 1500, false), (Kind::V19, 2000, true), (Kind::V10, 2000, false), (Kind::V10, 2000, true), (Kind::Integral, 0, false), (Kind::I10, 2000, false)] {
            for (name, pos) in patterns() {
                let mut w = world(kind, &pos, &[]);
                setup(&mut w, floors, wild);
                for zf in [true, false] {
                    let (i, j) = if zf { (0, 1) } else { (1, 0) };
                    let q = |x: U256| w.q(zf, x);
                    let mut xs = sweep_sizes(&q);
                    let top = xs.iter().copied().filter(|&x| q(x).is_some()).max().unwrap_or_default();
                    xs.extend((0..).map(|t| U256::from(1.1f64.powi(t) as u128)).take_while(|&x| x <= top.min(U256::from(u128::MAX >> 8))));
                    let outs: Vec<(f64, f64)> = xs.into_iter().filter_map(|x| q(x).map(|y| (fdn(x), fup(y)))).collect();
                    for held in [1, 2, 6] {
                        let tag = format!("{kind:?} {name} zf {zf} floor {floors} wild {wild} held {held}");
                        let got = shape(&w.p, &w.m, &w.pool, i, j, held);
                        assert_eq!(got.map(|v| (v.0, v.1)), curve_of(&w, zf).map(|c| (c, pieces(&w.p, &w.m, &w.pool, i, j, held))), "{tag}: shape is not curve and pieces");
                        let Some(v) = pieces(&w.p, &w.m, &w.pool, i, j, held) else {
                            assert!(kind == Kind::I10 || curve_of(&w, zf).is_none(), "{tag}: a curve without pieces");
                            continue;
                        };
                        assert!(kind != Kind::I10, "{tag}: pieces before limit orders");
                        (sets, grouped) = (sets + 1, grouped + (v.len() > held + 1) as usize);
                        let cap = v.iter().map(|p| p[2]).sum::<f64>();
                        assert!(outs.iter().all(|&(_, y)| y <= cap * (1.0 + 1e-12) + 1.0), "{tag}: an output above the caps of {v:?}");
                        for d in v.iter().flat_map(|p| [1.0, 0.999, 0.9, 0.5, 0.1, 1e-3, 1e-6].map(|f| p[0] * f)) {
                            let a = v.iter().map(|p| over(p, d)).sum::<f64>();
                            if !a.is_finite() {
                                continue;
                            }
                            for &(x, y) in &outs {
                                let l = a + d * x;
                                assert!(y <= l * (1.0 + 1e-12) + 1.0, "{tag}: out {y:e} at {x:e} above the line {a:e} + {d:e} z of {v:?}");
                                n += 1;
                                if y >= 1e6 {
                                    tight = tight.max(y / l);
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(sets > 300 && grouped > 50 && n > 1_000_000, "sets {sets} grouped {grouped} checks {n}");
        println!("algebra pieces: {sets} sets ({grouped} with grouped ranges), {n} outputs under their lines, closest ratio {tight}");
    }

    /// Microseconds per walk (`path`: the reads and their keccaks), `envelope`, `pieces_of`, and `curve`, `pieces`, `shape`
    /// whole, both ways, on V19's bitmap (tick spacing 1) and Integral's list: a deep pool (a position every 10 ticks, 400
    /// each way) and a sparse one (three positions, the nearest within 2,000 ticks, the walk out to the price limit).
    #[test]
    fn walk_cost() {
        let deep: Vec<(i32, i32, u128)> = (1..=400).map(|k| (-10 * k, 10 * k, 10u128.pow(15) * (1 + k as u128 % 7))).collect();
        let sparse = vec![(-2000, 2000, 10u128.pow(18)), (-200_000, 200_000, 10u128.pow(16)), (-800_000, 800_000, 10u128.pow(15))];
        for (name, pos) in [("deep", deep), ("sparse", sparse)] {
            for kind in [Kind::V19, Kind::Integral] {
                let mut w = world(kind, &pos, &[]);
                setup(&mut w, 2000, false);
                let t = |f: &dyn Fn() -> bool| {
                    let at = std::time::Instant::now();
                    assert!((0..20).all(|_| f()));
                    at.elapsed().as_secs_f64() * 1e6 / 20.0
                };
                for (i, j) in [(0, 1), (1, 0)] {
                    let (zf, segs, fmin, end, tail) = path(&w.p, &w.m, &w.pool, i, j).unwrap();
                    let (tw, te, tp) = (t(&|| path(&w.p, &w.m, &w.pool, i, j).is_some()), t(&|| envelope(zf, fmin, &segs, end, tail).is_some()), t(&|| pieces_of(zf, fmin, &segs, end, tail, 6).is_some()));
                    let (c, pc, sh) = (t(&|| curve(&w.p, &w.m, &w.pool, i, j).is_some()), t(&|| pieces(&w.p, &w.m, &w.pool, i, j, 6).is_some()), t(&|| shape(&w.p, &w.m, &w.pool, i, j, 6).is_some_and(|v| v.1.is_some())));
                    println!("{name} {kind:?} {i}->{j}: {} ranges, end {}; walk {tw:.0} us, envelope {te:.0} us, pieces_of {tp:.1} us; curve {c:.0}, pieces {pc:.0}, both from one walk {sh:.0} us", segs.len(), if end.is_some() { "cut" } else { "limit" });
                }
            }
        }
    }
}
