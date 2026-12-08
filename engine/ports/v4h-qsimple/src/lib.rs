//! Uniswap V4 pools of the QSimpleLaunch hook (verified source: QSimpleLaunch.sol and its launch blocks, QSimpleBlocks.sol):
//! exact output of an exact-input swap through the PoolManager (extreme price limit, no hook data), bit-exact.
//! The pool swaps at its static LP fee. The hook keeps floor(out * (fee / 5) / 1e6) of the output as its protocol fee and,
//! where the launch has blocks (a QSimpleBlocks clone, fixed at launch), their charges: a rate in bps on the quote leg (a
//! buy's input before the pool swap, a sell's output), a burn of a buy's output, and a charge on the output for the swap's
//! own price move against the price the L1 block opened at. The blocks never swap inside a user's swap.
use alloy_primitives::{Address, B256, I256, U256, address, keccak256, ruint::Uint, uint};

/// The transaction sender our swaps have (tx.origin): the blocks keep a last buy and a bought total per origin.
pub const ORIGIN: Address = address!("4583a83acA9719040E4acBecf1B46C9812b55888");

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: a map.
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

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const E4: U256 = uint!(10000_U256);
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

// QSimpleBlocks.Config: the place of each field `quote` reads (`config()` answers one word a field), its block switches
// (bits of `mask`) and the most one charge takes (MAX_CHARGE_BPS)
const MASK: usize = 1;
const OPEN: usize = 2;
const GUARD: usize = 3;
const SNIPE: usize = 5;
const SNIPE_FLOOR: usize = 6;
const SNIPE_DECAY: usize = 7;
const WALLET: usize = 8;
const TRADE: usize = 9;
const BLOCK_BUY: usize = 10;
const TRADE_SECS: usize = 11;
const COOL: usize = 12;
const EXIT_TOP: usize = 13;
const EXIT_FLOOR: usize = 14;
const EXIT_HORIZON: usize = 15;
const GATE: usize = 17;
const SANDWICH_MAX: usize = 18;
const IMPACT_CEIL: usize = 19;
const IMPACT_SLOPE: usize = 20;
const STORM_FLOOR: usize = 22;
const STORM_CEIL: usize = 23;
const STORM_INTERVAL: usize = 24;
const STORM_DECAY: usize = 25;
const STORM_MULT: usize = 26;
const SESSION: usize = 27;
const BUY_TAX: usize = 31;
const SELL_TAX: usize = 32;
const LAUNCH_TAX: usize = 33;
const TAX_DECAY: usize = 34;
const TIER1_BPS: usize = 35;
const TIER2_BPS: usize = 36;
const BURN: usize = 37;
const TIER1: usize = 38;
const TIER2: usize = 39;
const OPEN_DELAY: usize = 0;
const ANTI_SNIPE: usize = 1;
const WALLET_CAP: usize = 2;
const MAX_TRADE: usize = 3;
const COOLDOWN: usize = 4;
const HOLDER_GATE: usize = 5;
const EXIT_CLOCK: usize = 6;
const SANDWICH: usize = 7;
const IMPACT_FEE: usize = 8;
const STORM_FEE: usize = 9;
const SESSION_FEE: usize = 10;
const TAX: usize = 11;
const SIZE_TIERS: usize = 12;
const AUTO_BURN: usize = 13;
const MAX_CHARGE: U256 = uint!(5000_U256);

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

/// `QSimpleBlocks._priceMoveBps`: |(a 1e9 / b)^2 - 1e18| / 1e14 (None where its checked square overflows).
fn move_bps(a: U256, b: U256) -> Option<U256> {
    let r = muldiv(a, uint!(1000000000_U256), b)?;
    Some(r.checked_mul(r)?.abs_diff(uint!(1000000000000000000_U256)) / uint!(100000000000000_U256))
}

/// `QSimpleBlocks.session`: 0 regular, 1 pre-market or after hours, 2 overnight, 3 weekend, by the contract's own US
/// Eastern calendar (None where its subtraction underflows).
fn session(ts: u64) -> Option<usize> {
    const DAY: u128 = 86400;
    let ts = ts as u128;
    // (`_year` of the day, `_days` to the first of March and of November, the first Sunday from a day on)
    let z = ts / DAY + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let y = yoe + era * 400 + ((5 * doy + 2) / 153 >= 10) as u128;
    let first = |m: u128| y / 400 * 146097 + y % 400 * 365 + y % 400 / 4 - y % 400 / 100 + (153 * (m - 3) + 2) / 5 - 719468;
    let sunday = |d: u128| d + (7 - (d + 4) % 7) % 7;
    let dst = ts >= (sunday(first(3)) + 7) * DAY + 7 * 3600 && ts < sunday(first(11)) * DAY + 6 * 3600;
    let local = ts.checked_sub(if dst { 4 * 3600 } else { 5 * 3600 })?;
    let minute = local % DAY / 60;
    Some(match (local / DAY + 4) % 7 {
        6 => 3,
        0 => 3 - (minute >= 1200) as usize,
        5 if minute >= 1200 => 3,
        _ if !(240..1200).contains(&minute) => 2,
        _ => (!(570..960).contains(&minute)) as usize,
    })
}

/// Pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// A pool's launch blocks (its QSimpleBlocks clone): what its `config()`, `quoteIs0()`, `launchTime()` and `supply()`
/// answer, all fixed at launch.
struct Blocks {
    at: Address,
    c: Vec<U256>,
    quote0: bool,
    launch: U256,
    supply: U256,
    /// every launch window (open delay, holder gate, guard, launch tax, trade limit) had closed when this was learned:
    /// closed for good, so the clock is not read for them
    late: bool,
}

/// What `QSimpleBlocks.beforeSwap` leaves for the swap: its side, the seconds since launch while a launch window may be
/// open, the rate (bps of the quote leg) before size tiers, the price the L1 block opened at (0: none is kept).
struct Pre {
    buy: bool,
    t: Option<U256>,
    rate: U256,
    open: U256,
}

/// Learned once per pool. `ts`: the key's tick spacing. `origin`: the tx.origin of our swaps (`params`: ORIGIN), whose
/// last buy and bought total the launch blocks read (cooldown, wallet cap, exit clock).
pub struct Params {
    pub ts: i32,
    pub origin: Address,
    ppm: u32,
    blocks: Option<Blocks>,
}

impl Blocks {
    fn on(&self, switch: usize) -> bool {
        self.c[MASK].bit(switch)
    }

    fn slot(&self, s: &dyn State, k: u8) -> U256 {
        rd(s, self.at, U256::from(k))
    }

    /// `lastBuy` (mapping at slot 31) or `bought` (32) of the origin.
    fn of(&self, s: &dyn State, p: &Params, k: u8) -> U256 {
        rd(s, self.at, mapkey(U256::from_be_slice(p.origin.as_slice()), U256::from(k)))
    }

    fn tier(&self, quote: U256) -> U256 {
        let c = &self.c;
        if !self.on(SIZE_TIERS) {
            U256::ZERO
        } else if quote >= c[TIER2] {
            c[TIER2_BPS]
        } else if quote >= c[TIER1] {
            c[TIER1_BPS]
        } else {
            U256::ZERO
        }
    }

    /// `_storm` then `_stormRate`: the storm level as this swap leaves it, at least the floor.
    fn storm(&self, s: &dyn State, now: U256, sqrt: U256) -> Option<U256> {
        let (c, a, b) = (&self.c, self.slot(s, 28), self.slot(s, 29));
        let (seen, was) = (a & mask(64), (a >> 64usize) & mask(160));
        let (mut at, mut peak) = (b & mask(64), (b >> 64usize) & mask(16));
        let level = |peak: U256, at: U256| {
            let age = now.checked_sub(at)?;
            Some(if peak.is_zero() || age >= c[STORM_DECAY] { U256::ZERO } else { peak - peak * age / c[STORM_DECAY] })
        };
        if !was.is_zero() && now >= seen + c[STORM_INTERVAL] {
            let target = (move_bps(sqrt, was)?.checked_mul(c[STORM_MULT])? / uint!(100_U256)).min(c[STORM_CEIL]);
            if target > level(peak, at)? {
                (peak, at) = (target, now);
            }
        }
        Some(level(peak, at)?.max(c[STORM_FLOOR]))
    }

    /// `beforeSwap` (and its `_preRate`) for a swap starting at price `sqrt`; None where it reverts.
    fn before(&self, p: &Params, s: &dyn State, zf: bool, sqrt: U256) -> Option<Pre> {
        let (c, buy) = (&self.c, zf == self.quote0);
        let now = || U256::from(s.timestamp());
        let t = if self.late { None } else { Some(now().checked_sub(self.launch)?) };
        let within = |k: usize| t.is_some_and(|t| t < c[k]);
        // trading not open yet; a holders-only buy (the gate token's balance of tx.origin is not known here)
        if self.on(OPEN_DELAY) && within(OPEN) || buy && self.on(HOLDER_GATE) && within(GATE) {
            return None;
        }
        if buy && self.on(COOLDOWN) && within(GUARD) {
            let last = self.of(s, p, 31) & mask(64);
            if !last.is_zero() && now() < last + c[COOL] {
                return None;
            }
        }
        // (`refBlock`, `refSqrt`: kept from the L1 block's first swap; in a new one this swap's own start)
        let open = if self.on(SANDWICH) || self.on(IMPACT_FEE) {
            let r = self.slot(s, 27);
            if (r >> 8usize) & mask(64) == U256::from(s.l1_number()) { (r >> 72usize) & mask(160) } else { sqrt }
        } else {
            U256::ZERO
        };
        let mut rate = U256::ZERO;
        if self.on(ANTI_SNIPE) && buy && within(GUARD) {
            let t = t?;
            rate += if c[SNIPE_DECAY].is_zero() {
                c[SNIPE]
            } else if t >= c[SNIPE_DECAY] {
                c[SNIPE_FLOOR]
            } else {
                c[SNIPE] - c[SNIPE].checked_sub(c[SNIPE_FLOOR])? * t / c[SNIPE_DECAY]
            };
        }
        if self.on(EXIT_CLOCK) && !buy {
            let last = self.of(s, p, 31) & mask(64);
            let since = now().checked_sub(if last.is_zero() { self.launch } else { last })?;
            rate += if since < c[EXIT_HORIZON] { c[EXIT_TOP] - c[EXIT_TOP].checked_sub(c[EXIT_FLOOR])? * since / c[EXIT_HORIZON] } else { c[EXIT_FLOOR] };
        }
        if self.on(STORM_FEE) {
            rate += self.storm(s, now(), sqrt)?;
        }
        if self.on(SESSION_FEE) {
            rate += c[SESSION + session(s.timestamp())?];
        }
        if self.on(TAX) {
            let base = c[if buy { BUY_TAX } else { SELL_TAX }];
            rate += if !c[LAUNCH_TAX].is_zero() && within(TAX_DECAY) { c[LAUNCH_TAX] - c[LAUNCH_TAX].checked_sub(base)? * t? / c[TAX_DECAY] } else { base };
        }
        Some(Pre { buy, t, rate, open })
    }

    /// `afterSwap` for a swap whose pool legs were [quote, token] and that moved the price [from, to]: the bps of the
    /// output kept as a sell's charge, as a buy's burn and for the price move; None where it reverts.
    fn after(&self, p: &Params, s: &dyn State, q: &Pre, [quote, token]: [U256; 2], [from, to]: [U256; 2]) -> Option<(U256, U256, U256)> {
        let c = &self.c;
        let within = |k: usize| q.t.is_some_and(|t| t < c[k]);
        let sell = if q.buy { U256::ZERO } else { (q.rate + self.tier(quote)).min(MAX_CHARGE) };
        let burn = if q.buy && self.on(AUTO_BURN) { c[BURN] } else { U256::ZERO };
        let (near, far) = (from.abs_diff(q.open), to.abs_diff(q.open));
        let moved = if q.open.is_zero() {
            U256::ZERO
        } else if far > near && self.on(IMPACT_FEE) {
            (move_bps(to, from)?.checked_mul(c[IMPACT_SLOPE])? / uint!(100_U256)).min(c[IMPACT_CEIL])
        } else if far < near && self.on(SANDWICH) {
            muldiv(near - far, uint!(20000_U256), q.open)?.min(c[SANDWICH_MAX])
        } else {
            U256::ZERO
        };
        if q.buy {
            // (the buys of one L1 block, in quote; the cap widens as the snipe rate falls)
            if self.on(ANTI_SNIPE) && within(GUARD) && !c[BLOCK_BUY].is_zero() {
                let (t, r) = (q.t?, self.slot(s, 29));
                let had = if (r >> 80usize) & mask(64) == U256::from(s.l1_number()) { self.slot(s, 30) & mask(128) } else { U256::ZERO };
                let cap = if c[SNIPE_DECAY].is_zero() {
                    c[BLOCK_BUY]
                } else if t >= c[SNIPE_DECAY] {
                    U256::MAX
                } else {
                    c[BLOCK_BUY] * c[SNIPE_DECAY] / (c[SNIPE_DECAY] - t)
                };
                if had + quote > cap {
                    return None;
                }
            }
            if self.on(WALLET_CAP) && within(GUARD) && self.of(s, p, 32).checked_add(token)? > self.supply.checked_mul(c[WALLET])? / E4 {
                return None;
            }
        }
        if self.on(MAX_TRADE) && (c[TRADE_SECS].is_zero() || within(TRADE_SECS)) && token > self.supply.checked_mul(c[TRADE])? / E4 {
            return None;
        }
        Some((sell, burn, moved))
    }
}

struct W<'a> {
    s: &'a dyn State,
    p: &'a Params,
    hub: Address,
    base: U256,
    st: St,
    pr: u32,
    lp: u32,
}

impl<'a> W<'a> {
    fn new(p: &'a Params, s: &'a dyn State, pool: &Pool) -> W<'a> {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&pool.id.0);
        k[63] = 6;
        let base = U256::from_be_bytes(keccak256(k).0);
        let hub = pool.hub;
        let s0 = rd(s, hub, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, hub, base + U256::from(3u8)) & mask(128) };
        W { s, p, hub, base, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() }
    }

    fn pm(&self, k: U256) -> U256 {
        rd(self.s, self.hub, k)
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let ts = self.p.ts;
        let mut c = tick.div_euclid(ts);
        if !lte {
            c += 1;
        }
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.s.word(self.hub, self.base + U256::from(5u8), wp as i64);
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { ((c - bp as i32) * ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * ts, true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { ((c + (255 - bp as i32)) * ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * ts, true) }
        }
    }

    /// Pool.swap for exact input `x` with LP fee `lp`, on `st` (updated). Returns (amount out, unspent input).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity (they take and pay
    /// nothing) to the price where the next unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, lp: u32, probe: bool) -> Option<(U256, U256)> {
        // (no input: only to find the price where the next unit trades, `probe`)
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
        (out.bit_len() <= 127).then_some((out, rem))
    }
}

fn key_hash(p: &Pool, fee: u32, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    for (n, a) in p.tokens.iter().enumerate() {
        k[12 + 32 * n..32 * (n + 1)].copy_from_slice(a.as_slice());
    }
    k[92..96].copy_from_slice(&fee.to_be_bytes());
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(p.address.as_slice());
    keccak256(k)
}

/// QSimpleLaunch pools only, known by the hook's own answers: its permission bits (the constructor's REQUIRED_FLAGS),
/// `chain()` naming this PoolManager and the pool's quote token, `launchOf(id)` naming the pool's token, its LP fee (the
/// key's static fee, 1..=100000; the protocol's share is a fifth of it) and its launch blocks, and the key hashing to the
/// id at the hook's TICK_SPACING. The blocks' fixed facts are its getters' answers; the slots `quote` reads its running
/// state at (27..=32) are checked on the public variables around them (25, 26, 29, 30).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let h = p.address;
    if p.hub.is_zero() || p.tokens.len() != 2 || u16::from_be_bytes([h.0[18], h.0[19]]) & 0x3fff != 0x20cc {
        return None;
    }
    let ask = |to: Address, f: &str, arg: &[u8], words: usize| s.call(to, &[&keccak256(f)[..4], arg].concat()).filter(|r| r.len() == 32 * words);
    let wd = |r: &[u8], k: usize| U256::from_be_slice(&r[32 * k..32 * k + 32]);
    let (ch, l) = (ask(h, "chain()", &[], 7)?, ask(h, "launchOf(bytes32)", &p.id.0, 9)?);
    let ts = s24(wd(&ask(h, "TICK_SPACING()", &[], 1)?, 0));
    let (token, fee, token0) = (addr(wd(&l, 0)), wd(&l, 3), !wd(&l, 4).is_zero());
    if addr(wd(&ch, 0)) != p.hub || token.is_zero() || p.tokens[!token0 as usize] != token || p.tokens[token0 as usize] != addr(wd(&ch, 1)) {
        return None;
    }
    if fee.is_zero() || fee > U256::from(100_000u32) || ts <= 0 || key_hash(p, fee.to(), ts) != p.id {
        return None;
    }
    let b = addr(wd(&l, 6));
    let blocks = if b.is_zero() {
        None
    } else {
        let c: Vec<U256> = ask(b, "config()", &[], 66)?.chunks(32).take(50).map(U256::from_be_slice).collect();
        let one = |f: &str| ask(b, f, &[], 1).map(|r| wd(&r, 0));
        let (quote0, launch, supply) = (one("quoteIs0()")?, one("launchTime()")?, one("supply()")?);
        let at = |k: u8| rd(s, b, U256::from(k));
        if at(25) != quote0 | launch << 8usize || at(26) != supply || (at(29) >> 80usize) & mask(64) != one("lastBlockBuys()")? || at(30) != one("blockBuys()")? || quote0.is_zero() != token0 {
            return None;
        }
        let t = U256::from(s.timestamp()).checked_sub(launch)?;
        let windows = [(OPEN_DELAY, OPEN), (HOLDER_GATE, GATE), (ANTI_SNIPE, GUARD), (WALLET_CAP, GUARD), (COOLDOWN, GUARD), (MAX_TRADE, TRADE_SECS), (TAX, TAX_DECAY)];
        let late = windows.iter().all(|&(switch, k)| !c[MASK].bit(switch) || t >= c[k]);
        Some(Blocks { at: b, c, quote0: !quote0.is_zero(), launch, supply, late })
    };
    Some(Params { ts, origin: ORIGIN, ppm: fee.to::<u32>() / 5, blocks })
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// (output, marginal rate after it). With no input and `rate`: the rate of the first unit. The PoolManager's own balance
/// is not read: it holds every pool's tokens, far above one pool's payout.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let (zf, w) = (i == 0, W::new(p, s, pool));
    let pre = match &p.blocks {
        Some(b) => Some((b, b.before(p, s, zf, w.st.sqrt)?)),
        None => None,
    };
    // a buy's charge is kept of its input before the pool swaps the rest
    let kin = match &pre {
        Some((b, q)) if q.buy => (q.rate + b.tier(x)).min(MAX_CHARGE),
        _ => U256::ZERO,
    };
    let xs = x - x * kin / E4;
    let mut st = w.st;
    let out = if x.is_zero() {
        U256::ZERO
    } else {
        let (out, rem) = w.walk(&mut st, zf, xs, w.lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        out
    };
    let (sell, burn, moved) = match &pre {
        Some((b, q)) => b.after(p, s, q, if q.buy { [xs, out] } else { [out, x] }, [w.st.sqrt, st.sqrt])?,
        None => (U256::ZERO, U256::ZERO, U256::ZERO),
    };
    // (each charge its own floor; together at most half of the output, else the blocks revert)
    let kept = out * sell / E4 + out * burn / E4 + out * moved / E4;
    if kept > out >> 1usize {
        return None;
    }
    let net = out - out * U256::from(p.ppm) / E6 - kept;
    let slope = if !rate {
        0.0
    } else {
        // toward the reference price the sandwich charge rises, past it it falls again bp by bp (each a jump up of the
        // output): no rate bounds the gain until the price is as far beyond the reference as it started before it
        if let Some((b, q)) = &pre
            && b.on(SANDWICH)
            && (if zf { q.open < w.st.sqrt && st.sqrt + w.st.sqrt > q.open << 1usize } else { q.open > w.st.sqrt && st.sqrt + w.st.sqrt < q.open << 1usize })
        {
            return None;
        }
        let mut st = w.st;
        w.walk(&mut st, zf, xs, w.lp, true)?;
        // (the swap fee and a buy's input charge are floored: k more units in can reach the curve whole, so neither is
        // taken off)
        let sp = f64_of(st.sqrt) / 2f64.powi(96);
        let m = if st.liq.is_zero() { 0.0 } else if zf { sp * sp } else { 1.0 / (sp * sp) };
        m * (1.0 - p.ppm as f64 / 1e6 - f64_of(sell + burn + moved) / 1e4)
    };
    Some((net, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`; None where the swap reverts, stops before using all of
/// x, or reads state of a tx.origin that `Params::origin` does not name. Reads, all with State::slot: PoolManager slot0,
/// liquidity, tick bitmap words and ticks' net liquidity; of the launch blocks, by switch: slot 27 (reference block and
/// price: sandwich, impact), 28 and 29 (storm), 29 and 30 (the block's buys, inside the guard window), the origin's
/// `lastBuy` (cooldown inside the guard window, exit clock) and `bought` (wallet cap inside it). `timestamp()` while a
/// launch window was open when the pool was learned and for the exit clock, storm and session fees; `l1_number()` for
/// the reference price and the block's buys.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate just after swapping x, every charge at x in: the supremum of the rate at every larger input, the
/// charges being fixed or rising with the swap's size. None also while a larger input can still pass the sandwich
/// reference price before its charge has fallen to zero (the output then jumps up).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}
