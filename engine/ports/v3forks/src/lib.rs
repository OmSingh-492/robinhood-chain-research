use alloy_primitives::{Address, B256, I256, U256, address, keccak256, uint};
use std::cell::{Cell, OnceCell, RefCell};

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
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&kw.to_be_bytes::<32>());
        b[32..].copy_from_slice(&base.to_be_bytes::<32>());
        self.slot(a, keccak256(b))
    }
    /// The first word from `k` on (upward if `up`, else downward) that may hold a tick: the engine passes over the
    /// words it knows empty in one step. `k` is always a right answer; one past the first non-empty word never is.
    fn gap(&self, _a: Address, _base: U256, k: i64, _up: bool) -> i64 {
        k
    }
    /// A pool's `fee()` at this state and second (a Slipstream pool asks its factory's fee module for it at the start of
    /// every swap). The engine keeps the answer once per pool and state.
    fn pool_fee(&self, a: Address) -> Option<u32> {
        let r = self.call(a, &FEE)?;
        (r.len() == 32 && r[..28].iter().all(|b| *b == 0)).then(|| u32::from_be_bytes([r[28], r[29], r[30], r[31]]))
    }
    /// `f()`, which is the same for every call at this state and clock: a Dromos pool's fee before the swap's MEV tax (it
    /// depends on the state, `number()` and `timestamp()`, never on the size or the direction). The engine keeps the answer
    /// once per pool and state; `f` makes every read itself, so a memo must replay what a read of it records.
    fn fee_memo(&self, _pool: Address, f: &dyn Fn() -> Option<u32>) -> Option<u32> {
        f()
    }
    /// `token.balanceOf(who)` (the pool pays its output with token.transfer, which reverts when it holds less): the same for
    /// every call at one state.
    fn token_balance(&self, token: Address, who: Address) -> Option<U256> {
        let mut d = [0u8; 36];
        d[..4].copy_from_slice(&BALANCE_OF);
        d[16..].copy_from_slice(who.as_slice());
        let r = self.call(token, &d)?;
        (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
    }
}

/// keccak256("balanceOf(address)")[..4] and keccak256("fee()")[..4]
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const FEE: [u8; 4] = [0xdd, 0xca, 0x3f, 0x43];

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Ramses: Uniswap V3 pool with ERC-7201 namespaced storage (factory 0xd0019e86..), fee read from storage (setFee).
/// Elastic: KyberSwap Elastic (reinvestment liquidity, linked-list ticks, factory 0x5f1dddbf..).
/// Alg: Algebra "Integral 1.0" (linked-list ticks, limit orders, fees written by a DataStorageOperator), any factory.
/// V19: Algebra V1.9 / Camelot V3 pool code (tickTable, directional adaptive fees) deployed by any factory.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Ramses,
    /// Solidly V3 (Uniswap V3 layout minus the oracle: slot0 holds the fee, liquidity slot 2, ticks 3, bitmap 4).
    Solidly,
    /// Ramses V2 (beacon proxies): Uniswap V3 pool state in a struct at keccak256("states.storage").
    RamsesV2,
    /// Uniswap V3 / Pancake V3 layout (immutable fee) whose layout native math does not know.
    Uni,
    /// Dromos (Slipstream CLPool 0.7.6): Uniswap V3 layout from slot 6, the fee is `getPoolSwapHook`'s dynamic fee.
    Slip,
    /// Slipstream CLPool as Velodrome wrote it, any factory and fee module: Uniswap V3 layout found by its getters, the
    /// fee what the pool's `fee()` answers before the swap (`State::pool_fee`).
    Velo,
    Elastic,
    Alg,
    V19,
}

/// Gas price terms of the swapping transaction, read by Dromos' MEV tax module: `block.basefee` and the priority fee
/// (`tx.gasprice - block.basefee`). The default (no tip) is what `quote` and `slope` assume.
#[derive(Clone, Copy, Default, Debug)]
pub struct Gas {
    pub basefee: U256,
    pub tip: U256,
}

#[derive(Debug)]
pub struct Params {
    kind: Kind,
    ts: i32,
    fee: u32,
    factory: Address,
    dso: Address,
    /// Uni: (slot0 slot, liquidity slot, unlocked slot, unlocked bit)
    uni: (u8, u8, u8, usize),
    /// Pancake: slot of the LM pool address (its hooks run in swap and are not ported: a set one means no quote); 0 = none
    lm: u32,
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const Q96: U256 = uint!(0x1000000000000000000000000_U256);
const ONE: U256 = U256::ONE;
/// keccak256(abi.encode(uint256(keccak256("pool.storage")) - 1)) & ~0xff
const RB: U256 = uint!(0xf047b0c59244a0faf8e48cb6b6fde518e6717176152b6dd953628cd9dccb2800_U256);

/// keccak256("states.storage")
const R2: U256 = uint!(0x568f905fee3c29dbecf3583ddfaf086f7336b6bee88b499cc887c595fb7bf1da_U256);

/// Where a Uniswap-V3-shaped pool keeps (slot0, unlocked slot and bit, fee slot and shift, liquidity, ticks, bitmap).
fn lay(k: Kind, q: (u8, u8, u8, usize)) -> (U256, U256, usize, U256, usize, U256, U256, U256) {
    let u = U256::from;
    match k {
        Kind::Uni | Kind::Velo => (u(q.0), u(q.2), q.3, u(0u8), 0, u(q.1), u(q.1 + 1), u(q.1 + 2)),
        Kind::Solidly => (u(0u8), u(0u8), 208, u(0u8), 184, u(2u8), u(3u8), u(4u8)),
        Kind::Slip => (u(6u8), u(6u8), 232, u(0u8), 0, u(13u8), u(14u8), u(15u8)),
        Kind::RamsesV2 => (R2 + u(7u8), R2 + u(7u8), 240, R2 + u(5u8), 160, R2 + u(13u8), R2 + u(14u8), R2 + u(15u8)),
        _ => (RB, RB + ONE, 0, RB + ONE + ONE, 0, RB + u(8u8), RB + u(9u8), RB + u(10u8)),
    }
}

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

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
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

fn slot(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

/// Solidity mapping slot keccak(abi.encode(int key, base)) (key sign-extended).
fn mkey(k: i32, base: U256) -> U256 {
    let kw = if k < 0 { U256::MAX - U256::from((-(k as i64) - 1) as u64) } else { U256::from(k as u64) };
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&kw.to_be_bytes::<32>());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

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

fn lim(zf: bool) -> U256 {
    if zf { U256::from(4295128740u64) } else { uint!(1461446703485210103287273052203988822378723970341_U256) }
}

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    // (a product under 2^256 divides in 256 bits)
    if let Some(p) = a.checked_mul(b) {
        return Some(p / d);
    }
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let q = p / alloy_primitives::ruint::Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let (r, exact) = match a.checked_mul(b) {
        Some(p) => {
            let (q, r) = p.div_rem(d);
            (q, r.is_zero())
        }
        None => {
            let (q, r) = a.widening_mul::<256, 4, 512, 8>(b).div_rem(alloy_primitives::ruint::Uint::<512, 8>::from(d));
            if q.bit_len() > 256 {
                return None;
            }
            (U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()), r.is_zero())
        }
    };
    if exact { Some(r) } else { r.checked_add(ONE) }
}

fn div_up(a: U256, b: U256) -> U256 {
    let (q, r) = a.div_rem(b);
    q + U256::from((!r.is_zero()) as u8)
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
    if up { muldiv_up(l, b - a, Q96) } else { muldiv(l, b - a, Q96) }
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
        Some(div_up(n1, n1.checked_div(p)?.checked_add(x)?))
    } else {
        let q = if x <= mask(160) { (x << 96usize).checked_div(l)? } else { muldiv(x, Q96, l)? };
        let r = p.checked_add(q)?;
        (r <= mask(160)).then_some(r)
    }
}

/// Uniswap V3 SwapMath.computeSwapStep (= Algebra movePriceTowardsTarget), exact input: (next price, in, out, fee).
fn step(cur: U256, tgt: U256, l: U256, rem: U256, fee: u32) -> Option<(U256, U256, U256, U256)> {
    // (no liquidity: the price reaches the target and nothing is paid or taken)
    if l.is_zero() && !cur.is_zero() && !tgt.is_zero() && fee < 1_000_000 {
        return Some((tgt, U256::ZERO, U256::ZERO, U256::ZERO));
    }
    let zf = cur >= tgt;
    let e6 = U256::from(1_000_000u32);
    let less = muldiv(rem, U256::from(1_000_000 - fee), e6)?;
    let full = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let (next, mut ain) = if less >= full { (tgt, full) } else { (next_from_input(cur, l, less, zf)?, U256::ZERO) };
    let reached = next == tgt;
    if !reached {
        ain = if zf { amount0(next, cur, l, true)? } else { amount1(cur, next, l, true)? };
    }
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    let fa = if !reached { rem - ain } else { muldiv_up(ain, U256::from(fee), U256::from(1_000_000 - fee))? };
    Some((next, ain, aout, fa))
}

fn add_delta(l: U256, d: i128) -> Option<U256> {
    let r = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l.checked_add(U256::from(d as u128))? };
    (r <= mask(128)).then_some(r)
}

/// A filled exact-input swap: output, final sqrt price, the fee rate of its last step (Algebra Integral 1.0: half of it, the
/// limit-order rate), initialized ticks crossed, whether the next unit finds anything to trade against, and for Elastic (whose
/// fee is added to the liquidity of the step) the last step as (start price, liquidity, input used, target price).
struct Fill {
    out: U256,
    price: U256,
    fee: f64,
    crossed: u32,
    live: bool,
    step: Option<(U256, U256, U256, U256)>,
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

fn read_u(s: &dyn State, to: Address, sig: &str) -> Option<U256> {
    let r = s.call(to, &sel(sig))?;
    (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
}

fn read_a(s: &dyn State, to: Address, sig: &str) -> Option<Address> {
    let w = read_u(s, to, sig)?;
    Some(Address::from_slice(&w.to_be_bytes::<32>()[12..]))
}

/// Learned once per pool: the variant is recognised by its interface and confirmed by matching the view
/// functions against the storage locations `quote` will read.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    if p.tokens.len() < 2 || read_a(s, a, "token0()")? != p.tokens[0] {
        return None;
    }
    let word = |sig: &str| read_u(s, a, sig);
    let eq = |k: u64, m: usize, v: Option<U256>| v.is_some_and(|v| slot(s, a, U256::from(k)) & mask(m) == v);
    let first = |sig: &str| s.call(a, &sel(sig)).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
    let p0 = Params { kind: Kind::Ramses, ts: 0, fee: 0, factory: Address::ZERO, dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 };
    if let Some(fee) = word("swapFeeUnits()") {
        let ok = eq(3, 160, first("getPoolState()")) && eq(4, 128, first("getLiquidityState()"));
        let ts = word("tickDistance()")?;
        return (ok && fee < U256::from(100_000u32)).then(|| Params { kind: Kind::Elastic, ts: lo(ts) as i32, fee: lo(fee) as u32, factory: read_a(s, a, "factory()").unwrap_or_default(), ..p0 });
    }
    if let Some(dso) = read_a(s, a, "dataStorageOperator()") {
        let gs = s.call(a, &sel("globalState()")).unwrap_or_default();
        let ok = eq(2, 160, first("globalState()")) && eq(3, 128, word("liquidity()"));
        let kind = if word("tickSpacingLimitOrders()").is_some() { Kind::Alg } else if word("liquidityCooldown()").is_some() && gs.len() == 256 { Kind::V19 } else { return None };
        return ok.then(|| Params { kind, ts: lo(word("tickSpacing()").unwrap_or_default()) as i32, dso, ..p0 });
    }
    if word("gauge()").is_some() && word("stakedLiquidity()").is_some() {
        return slip_params(s, p).or_else(|| velo_params(s, p));
    }
    if word("fee()").is_none() && word("poolFees()").is_some() {
        let (ts, liq, s0) = (word("tickSpacing()")?, word("liquidity()")?, first("slot0()")?);
        let (w0, st) = (slot(s, a, U256::ZERO), s.call(a, &sel("slot0()"))?);
        let ok = st.len() == 128 && s0 == w0 & mask(160) && U256::from_be_slice(&st[64..96]) == (w0 >> 184usize) & mask(24) && slot(s, a, U256::from(2u8)) & mask(128) == liq;
        return (ok && !ts.is_zero()).then(|| Params { kind: Kind::Solidly, ts: lo(ts) as i32, ..p0 });
    }
    let (fee, ts, liq) = (word("fee()")?, word("tickSpacing()")?, word("liquidity()")?);
    let kind = [Kind::Ramses, Kind::RamsesV2].into_iter().find(|&k| {
        let (s0, _, _, fs, fsh, lq, _, _) = lay(k, (0, 0, 0, 0));
        // Ramses V2's fee() is the initial fee: the live fee in storage may differ
        first("slot0()").is_some_and(|v| slot(s, a, s0) & mask(160) == v) && (k == Kind::RamsesV2 || (slot(s, a, fs) >> fsh) & mask(24) == fee) && slot(s, a, lq) & mask(128) == liq
    });
    let Some(kind) = kind else {
        // Uniswap-shaped with the variables in another order: find slot0 (price in the low 160 bits), then the liquidity
        // slot (ticks and bitmap follow), and the unlocked flag in slot0 or in the slot after it (Pancake)
        let st = s.call(a, &sel("slot0()"))?;
        let pr = U256::from_be_slice(st.get(..32)?);
        let at = |k: u8| slot(s, a, U256::from(k));
        let s0 = (0u8..12).find(|&k| !pr.is_zero() && at(k) & mask(160) == pr)?;
        // no liquidity at the price (98 Pancake pools): liquidity follows feeGrowthGlobal1X128 by 2 slots, feeGrowthGlobal0X128 by 3
        let l = if liq.is_zero() {
            let g = |sig: &str, d: u8| word(sig).filter(|v| !v.is_zero()).and_then(|fg| (0u8..12).find(|&k| k > s0 && at(k) == fg).map(|k| k + d));
            g("feeGrowthGlobal0X128()", 3).or_else(|| g("feeGrowthGlobal1X128()", 2))?
        } else {
            (0u8..14).find(|&l| l != s0 && at(l) & mask(128) == liq)?
        };
        let u = [(s0, 240usize), (s0 + 1, 32)].into_iter().find(|&(u, b)| st.len() == 224 && st[223] == 1 && at(u).bit(b))?;
        let ok = fee < U256::from(1_000_000u32) && !ts.is_zero();
        // Pancake (unlocked after slot0, liquidity at 5): lmPool sits after the 65535 observations
        let lm = if u.0 != s0 && l == 5 { 65544 } else { 0 };
        let lmp = read_a(s, a, "lmPool()").unwrap_or_default();
        let ok = ok && (lm == 0 || slot(s, a, U256::from(lm)) & mask(160) == U256::from_be_slice(lmp.as_slice()));
        return ok.then(|| Params { kind: Kind::Uni, ts: lo(ts) as i32, fee: lo(fee) as u32, uni: (s0, l, u.0, u.1), lm, ..p0 });
    };
    (!ts.is_zero()).then(|| Params { kind, ts: lo(ts) as i32, ..p0 })
}

fn ramses_next(s: &dyn State, a: Address, bm: U256, tick: i32, ts: i32, lte: bool, last: &mut Option<(i64, U256)>) -> (i32, bool) {
    let mut c = tick.div_euclid(ts);
    if !lte {
        c += 1;
    }
    let (wp, bp) = (c >> 8, (c & 255) as usize);
    // (word `wp`, read once per walk: a crossing leaves the walk in its word)
    let w = match *last {
        Some((j, w)) if j == wp as i64 => w,
        _ => {
            let w = s.word(a, bm, wp as i64);
            *last = Some((wp as i64, w));
            w
        }
    };
    if lte {
        let m = w & (U256::MAX >> (255 - bp));
        if m.is_zero() { ((c - bp as i32) * ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * ts, true) }
    } else {
        let m = w & (U256::MAX << bp);
        if m.is_zero() { ((c + (255 - bp as i32)) * ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * ts, true) }
    }
}

/// RamsesV3Pool.swap (exact input) over the namespaced layout: slot0 at RB, unlocked RB+1, fee RB+2, liquidity RB+8,
/// ticks mapping RB+9, tickBitmap mapping RB+10.
fn ramses(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, probe: bool, g: Gas) -> Option<Fill> {
    let (s0, _, _, fs, fsh, ..) = lay(p.kind, p.uni);
    // (slot0 once: the Dromos fee's oracle reads it and so does the walk)
    let cell = OnceCell::new();
    let w0 = || *cell.get_or_init(|| slot(s, a, s0));
    let fee = match p.kind {
        Kind::Uni => p.fee,
        Kind::Velo => s.pool_fee(a)?,
        Kind::Slip => slip_fee(p, s, a, g, &w0)?,
        _ => lo((slot(s, a, fs) >> fsh) & mask(24)) as u32,
    };
    walk(p, s, a, zf, x, probe, fee, w0())
}

/// `ramses` at a given fee (pips); `w0`: the pool's slot0.
fn walk(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, probe: bool, fee: u32, w0: U256) -> Option<Fill> {
    let (s0, us, ub, _, _, lq, tk, bm) = lay(p.kind, p.uni);
    let unlocked = (if us == s0 { w0 } else { slot(s, a, us) }) >> ub;
    let (mut pr, mut tick, mut l) = (w0 & mask(160), s24(w0 >> 160usize), slot(s, a, lq) & mask(128));
    let limit = lim(zf);
    if p.lm != 0 && !(slot(s, a, U256::from(p.lm)) & mask(160)).is_zero() {
        return None;
    }
    if !unlocked.bit(0) || fee >= 1_000_000 || x.bit(255) || (zf && pr <= limit) || (!zf && pr >= limit) {
        return None;
    }
    let (mut rem, mut out, mut crossed) = (x, U256::ZERO, 0);
    // An empty word without liquidity moves the price to its boundary and nothing else (the next step takes the target
    // whatever the price it starts from, and fails on a zero one as it did); with liquidity it is a step as any, but the words
    // the state knows empty after it (`free`) are not read.
    let (mut last, mut free, mut ask) = (None, 0, None);
    while (!rem.is_zero() || (probe && l.is_zero())) && pr != limit {
        let wp = ((tick.div_euclid(p.ts) + !zf as i32) >> 8) as i64;
        if let Some(w) = ask.take() {
            free = skip(s, a, bm, p.ts as i64, w, zf, i64::MAX / 4).1;
        }
        let (nt, init) = if free > 0 {
            free -= 1;
            (if zf { (wp * 256 * p.ts as i64) as i32 } else { ((wp * 256 + 255) * p.ts as i64) as i32 }, false)
        } else {
            ramses_next(s, a, bm, tick, p.ts, zf, &mut last)
        };
        if !init && nt > MIN_TICK && nt < MAX_TICK {
            if l.is_zero() {
                let b = skip(s, a, bm, p.ts as i64, wp, zf, i64::MAX / 4).0;
                tick = if zf { b - 1 } else { b };
                continue;
            }
            if free == 0 {
                ask = Some(wp);
            }
        }
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        let sn = sqrt_at(nt);
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        let (np, ain, aout, fa) = step(pr, tgt, l, rem, fee)?;
        rem = rem.checked_sub(ain + fa)?;
        out += aout;
        pr = np;
        if pr == sn {
            if init {
                crossed += 1;
                let net = lo(slot(s, a, mkey(nt, tk)) >> 128usize) as i128;
                l = add_delta(l, if zf { net.checked_neg()? } else { net })?;
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    rem.is_zero().then_some(Fill { out, price: pr, fee: fee as f64 / 1e6, crossed, live: !l.is_zero(), step: None })
}

/// After the empty word `wp` was passed (down if `zf`), the boundary tick of the last of the empty words from `State::gap`
/// on that may also be passed, and how many words past `wp` that is (at most `room`): the words themselves where the state
/// knows nothing.
fn skip(s: &dyn State, a: Address, bm: U256, ts: i64, wp: i64, zf: bool, room: i64) -> (i32, i64) {
    if zf {
        let g = s.gap(a, bm, wp - 1, false).clamp(ceil_div(ceil_div(MIN_TICK as i64 + 1, ts), 256) - 1, wp - 1).max(wp - 1 - room);
        (((g + 1) * 256 * ts) as i32, wp - 1 - g)
    } else {
        let g = s.gap(a, bm, wp + 1, true).clamp(wp + 1, ((MAX_TICK as i64 - 1).div_euclid(ts) + 1).div_euclid(256)).min(wp + 1 + room);
        (((g * 256 - 1) * ts) as i32, g - wp - 1)
    }
}

fn ceil_div(a: i64, b: i64) -> i64 {
    -(-a).div_euclid(b)
}

// ---- Slipstream ----

/// A Slipstream CLPool as Velodrome wrote it, any factory and fee module: slot0 (with the unlocked flag) in slot 6, the
/// slot holding liquidity | maxLiquidityPerTick << 128 found by both values (ticks and the bitmap follow it), each
/// checked against the pool's getters. Its fee is asked of the pool (`State::pool_fee`): the module is the factory
/// manager's to replace, and three of them trade on Robinhood Chain (one unverified).
fn velo_params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let (ts, liq, mx) = (read_u(s, a, "tickSpacing()")?, read_u(s, a, "liquidity()")?, read_u(s, a, "maxLiquidityPerTick()")?);
    let (st, w0) = (s.call(a, &sel("slot0()"))?, slot(s, a, U256::from(6u8)));
    let l = (7u8..32).find(|&k| !mx.is_zero() && liq <= mask(128) && slot(s, a, U256::from(k)) == liq | mx << 128usize)?;
    let ok = st.len() == 192
        && U256::from_be_slice(&st[..32]) == w0 & mask(160)
        && U256::from_be_slice(&st[32..64]) & mask(24) == (w0 >> 160usize) & mask(24)
        && w0.bit(232)
        && !ts.is_zero()
        && s.pool_fee(a).is_some();
    ok.then(|| Params { kind: Kind::Velo, ts: lo(ts) as i32, fee: 0, factory: read_a(s, a, "factory()").unwrap_or_default(), dso: Address::ZERO, uni: (6, l, 6, 232), lm: 0 })
}

// ---- Dromos: Slipstream CLPool with a dynamic-fee swap hook ----

/// keccak(abi.encode(key, base)) for a 32-byte key.
fn wkey(k: U256, base: U256) -> U256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&k.to_be_bytes::<32>());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn s56(x: U256) -> i64 {
    (((lo(x) as u64) << 8) as i64) >> 8
}

/// Learned once per pool: the factory (slot of `tickSpacingToFee`, found by value) and the pool's hook (`getPoolSwapHook`),
/// every storage location `slip_fee` reads checked against its view. The hook's MEV tax is `mev_tax` of the
/// transaction's priority fee (zero without a tip); that the discount registry gives our transactions none is the
/// engine's frame guard (`slip_use`).
fn slip_params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let (f, ts) = (read_a(s, a, "factory()")?, read_u(s, a, "tickSpacing()")?);
    let hook = {
        let mut cd = sel("getPoolSwapHook(address)").to_vec();
        cd.extend([0u8; 12]);
        cd.extend(a.as_slice());
        let r = s.call(f, &cd)?;
        Address::from_slice(r.get(12..32)?)
    };
    let tsfee = {
        let mut cd = sel("tickSpacingToFee(int24)").to_vec();
        cd.extend(ts.to_be_bytes::<32>());
        U256::from_be_slice(s.call(f, &cd)?.get(..32)?)
    };
    let tk = (0u8..64).find(|&k| !tsfee.is_zero() && slot(s, f, mkey(lo(ts) as i32, U256::from(k))) == tsfee)?;
    let st = s.call(a, &sel("slot0()"))?;
    let (w0, liq) = (slot(s, a, U256::from(6u8)), read_u(s, a, "liquidity()")?);
    let cfg = {
        let mut cd = sel("dynamicFeeConfig(address)").to_vec();
        cd.extend([0u8; 12]);
        cd.extend(a.as_slice());
        s.call(hook, &cd)?
    };
    let w = |i: usize| U256::from_be_slice(&cfg[32 * i..32 * i + 32]);
    let packed = slot(s, hook, akey(a, U256::from(3u8)));
    let ok = st.len() == 192
        && U256::from_be_slice(&st[..32]) == w0 & mask(160)
        && slot(s, a, U256::from(13u8)) & mask(128) == liq
        && w0.bit(232)
        && cfg.len() >= 160
        && read_u(s, hook, "defaultScalingFactor()")? == slot(s, hook, U256::ZERO)
        && read_u(s, hook, "defaultFeeCap()")? == slot(s, hook, ONE)
        && read_u(s, hook, "secondsAgo()")? == slot(s, hook, U256::from(2u8)) & mask(32)
        && read_a(s, hook, "mevTaxModule()")? == Address::from_slice(&slot(s, hook, U256::from(5u8)).to_be_bytes::<32>()[12..])
        && [(0, 0, 24), (1, 24, 24), (2, 48, 64), (4, 120, 24)].iter().all(|&(i, sh, b)| w(i) == (packed >> sh) & mask(b))
        && w(3) == U256::from(packed.bit(112) as u8);
    ok.then(|| Params { kind: Kind::Slip, ts: lo(ts) as i32, fee: 0, factory: f, dso: hook, uni: (tk, 0, 0, 0), lm: 0 })
}

fn akey(a: Address, base: U256) -> U256 {
    wkey(U256::from_be_slice(a.as_slice()), base)
}

/// The pool's observation words (from slot 17), each read once: the search asks for the newest and its neighbour again.
struct Ring<'a> {
    s: &'a dyn State,
    a: Address,
    seen: RefCell<[(u32, U256); 4]>,
    at: Cell<usize>,
}

impl Ring<'_> {
    fn word(&self, i: u32) -> U256 {
        if let Some(e) = self.seen.borrow().iter().find(|e| e.0 == i) {
            return e.1;
        }
        let w = slot(self.s, self.a, U256::from(17 + i as u64));
        self.seen.borrow_mut()[self.at.get() % 4] = (i, w);
        self.at.set(self.at.get() + 1);
        w
    }
}

/// Oracle.observeSingle (Uniswap V3 library, wrapping int56 math) at `ago` seconds; None where it reverts ('OLD').
fn observe_one(r: &Ring, time: u32, ago: u32, tick: i32, idx: u32, card: u32) -> Option<i64> {
    let ob = |i: u32| {
        let w = r.word(i);
        (lo(w) as u32, s56(w >> 32usize), w.bit(248))
    };
    let tf = |l: (u32, i64, bool), t: u32| (t, (((l.1.wrapping_add(tick as i64 * t.wrapping_sub(l.0) as i64)) << 8) >> 8), true);
    let lte = |x: u32, y: u32| if x <= time && y <= time { x <= y } else { (if x > time { x as u64 } else { x as u64 + (1 << 32) }) <= (if y > time { y as u64 } else { y as u64 + (1 << 32) }) };
    if ago == 0 {
        let l = ob(idx);
        return Some(if l.0 != time { tf(l, time).1 } else { l.1 });
    }
    let target = time.wrapping_sub(ago);
    let mut b = ob(idx);
    let (bf, af);
    if lte(b.0, target) {
        (bf, af) = if b.0 == target { (b, (0, 0, false)) } else { (b, tf(b, target)) };
    } else {
        b = ob((idx + 1) % card);
        if !b.2 {
            b = ob(0);
        }
        if !lte(b.0, target) {
            return None;
        }
        let (mut l, mut r) = ((idx as u64 + 1) % card as u64, (idx as u64 + 1) % card as u64 + card as u64 - 1);
        loop {
            // consistent observations end the search within log2(card) steps; any other state (unknown slots read as zero)
            // has no answer here
            if l > r {
                return None;
            }
            let i = (l + r) / 2;
            let x = ob((i % card as u64) as u32);
            if !x.2 {
                l = i + 1;
                continue;
            }
            let y = ob(((i + 1) % card as u64) as u32);
            let t = lte(x.0, target);
            if t && lte(target, y.0) {
                (bf, af) = (x, y);
                break;
            }
            if !t { r = i.checked_sub(1)? } else { l = i + 1 }
        }
    }
    Some(if target == bf.0 {
        bf.1
    } else if target == af.0 {
        af.1
    } else {
        let (dt, td) = (af.0.wrapping_sub(bf.0) as i64, target.wrapping_sub(bf.0) as i64);
        (bf.1.wrapping_add(((af.1.wrapping_sub(bf.1)) / dt).wrapping_mul(td)) << 8) >> 8
    })
}

/// DynamicSwapFeeHook._getDynamicFee: |tick - time-weighted tick over `secondsAgo`| * scaling / 1e6 (0 where it cannot).
fn slip_dynamic(s: &dyn State, a: Address, scaling: U256, ago: u32, w0: U256) -> Option<U256> {
    if ago == 0 {
        return None;
    }
    let (tick, idx, card) = (s24(w0 >> 160usize), (lo(w0 >> 184usize) & 0xffff) as u32, (lo(w0 >> 200usize) & 0xffff) as u32);
    if card == 0 {
        return Some(U256::ZERO);
    }
    let ring = Ring { s, a, seen: RefCell::new([(u32::MAX, U256::ZERO); 4]), at: Cell::new(0) };
    let (w, now) = (ring.word((idx + 1) % card), s.timestamp() as u32);
    let oldest = if w.bit(248) { lo(w) as u32 } else { lo(ring.word(0)) as u32 };
    if ago > now.checked_sub(oldest)? {
        return Some(U256::ZERO);
    }
    let (Some(c0), Some(c1)) = (observe_one(&ring, now, ago, tick, idx, card), observe_one(&ring, now, 0, tick, idx, card)) else { return Some(U256::ZERO) };
    let d = c1.wrapping_sub(c0);
    let mut tw = (d / ago as i64) as i32;
    if d < 0 && d % ago as i64 != 0 {
        tw -= 1;
    }
    Some(U256::from(tick.abs_diff(tw)) * scaling / U256::from(1_000_000u32))
}

/// What the hook's beforeSwap gives before the MEV tax (pips, `_getFee` of the verified ArbDynamicSwapFeeHook, cast to
/// uint24 as there): the fee stored for this pool and block where one is, else its base with the dynamic part under its
/// cap, or its initial fee's; and the factory's fee for the tick spacing (the pool's default). Not modelled, and so
/// guarded by the engine's frame (`frame_ok`): a discount the registry holds for the swap's caller or tx.origin. Nor the
/// transient initial fee, which only a second swap of the pool in one transaction reads (a cycle swaps a pool once).
fn slip_use(p: &Params, s: &dyn State, a: Address, w0: &dyn Fn() -> U256) -> Option<u32> {
    s.fee_memo(a, &|| slip_calc(p, s, a, w0))
}

/// The factory's fee for the pool's tick spacing.
fn slip_tsfee(p: &Params, s: &dyn State) -> u32 {
    lo(slot(s, p.factory, mkey(p.ts, U256::from(p.uni.0))) & mask(24)) as u32
}

fn slip_calc(p: &Params, s: &dyn State, a: Address, w0: &dyn Fn() -> U256) -> Option<u32> {
    let h = p.dso;
    // (asked only where the answer is the factory's fee)
    let ts_fee = OnceCell::new();
    let tsfee = || *ts_fee.get_or_init(|| slip_tsfee(p, s));
    let bf = slot(s, h, wkey(U256::from(s.number()), akey(a, U256::from(4u8))));
    Some(lo(if !bf.is_zero() {
        bf
    } else {
        let c = slot(s, h, akey(a, U256::from(3u8)));
        let (mut base, cap, sf) = (c & mask(24), (c >> 24usize) & mask(24), (c >> 48usize) & mask(64));
        let (sf, cap) = if sf.is_zero() { (slot(s, h, U256::ZERO), slot(s, h, ONE)) } else { (sf, cap) };
        let zero_ind = U256::from(0xffffffu32);
        if base == zero_ind {
            U256::from(tsfee())
        } else {
            if base.is_zero() {
                base = U256::from(tsfee());
            }
            let ago = lo(slot(s, h, U256::from(2u8)) & mask(32)) as u32;
            let tot = (base + slip_dynamic(s, a, sf, ago, w0())?).min(cap);
            if c.bit(112) {
                let i = (c >> 120usize) & mask(24);
                if i.is_zero() { base } else if i == zero_ind { U256::from(tsfee()) } else { i }
            } else {
                tot
            }
        }
    } & mask(24)) as u32)
}

/// The swap fee (pips) the pool's hook returns for a swap at this state (beforeSwap, then the pool's cap and fallback).
fn slip_fee(p: &Params, s: &dyn State, a: Address, g: Gas, w0: &dyn Fn() -> U256) -> Option<u32> {
    let use_fee = slip_use(p, s, a, w0)?;
    // beforeSwap returns the dynamic fee plus the module's MEV tax (a uint24 sum: past it the swap reverts); the pool then
    // takes 0 as tickSpacingToFee and caps at 100_000 (SwapHookLib.beforeSwap)
    let f = use_fee.checked_add(mev_tax(s, p.dso, g)?).filter(|&f| f < 1 << 24)?;
    Some(if f == 0 { slip_tsfee(p, s) } else { f.min(100_000) })
}

/// The least fee (pips) a swap pays at this state, block and second, whatever its tip (`path`'s floor for Dromos): the tax
/// only adds to what beforeSwap gives, and the pool caps the sum at 100_000. Where beforeSwap gives 0 before the tax there
/// is none: a tax of one pip then stands in for the pool's default fee.
fn slip_floor(p: &Params, s: &dyn State, a: Address, w0: &dyn Fn() -> U256) -> Option<u32> {
    slip_use(p, s, a, w0).map(|u| u.min(100_000))
}

/// PriorityFeeMevTaxModule.getMevTax (pips) for a transaction paying `g.tip` above `g.basefee`; the hook adds it to its fee
/// (a revert inside the module is caught by the hook: 0). Another module than the verified one: None.
fn mev_tax(s: &dyn State, hook: Address, g: Gas) -> Option<u32> {
    let m = slot(s, hook, U256::from(5u8));
    if m.is_zero() {
        return Some(0);
    }
    if Address::from_slice(&m.to_be_bytes::<32>()[12..]) != address!("ce015007d03f3e3964938f11c29f24bdb0b945ab") {
        return None;
    }
    let md = Address::from_slice(&m.to_be_bytes::<32>()[12..]);
    let (w1, w2) = (slot(s, md, ONE), slot(s, md, U256::from(2u8)));
    let (mult, min_th, factor) = ((w1 >> 160usize) & mask(64), w2 & mask(96), (w2 >> 96usize) & mask(96));
    if g.tip.is_zero() {
        return Some(0); // tx.gasprice <= block.basefee
    }
    let Some(fb) = factor.checked_mul(g.basefee) else { return Some(0) };
    let th = fb.max(min_th);
    if g.tip <= th {
        return Some(0);
    }
    let tax = match (g.tip - th).checked_mul(mult) {
        Some(n) => (n / U256::from(1_000_000_000_000u64)) + U256::from(!(n % U256::from(1_000_000_000_000u64)).is_zero()),
        // the module reverts on the overflow and the pool's wrapper takes that as no tax
        None => U256::ZERO,
    };
    Some(tax.min(U256::from(100_000u32)).to::<u32>())
}

// ---- KyberSwap Elastic ----

fn u128_add(a: U256, b: U256) -> Option<U256> {
    let r = a.checked_add(b)?;
    (r <= mask(128)).then_some(r)
}

fn to_i255(x: U256) -> Option<U256> {
    (!x.bit(255)).then_some(x)
}

/// SwapMath.computeSwapStep for exact input: (used input, returned amount (negative = output), deltaL, next price).
fn elastic_step(l: U256, cur: U256, tgt: U256, fee: U256, spec: U256, tok0: bool) -> Option<(U256, I256, U256, U256)> {
    if cur == tgt {
        return Some((U256::ZERO, I256::ZERO, U256::ZERO, cur));
    }
    let two = U256::from(200_000u32);
    let d = if cur >= tgt { cur - tgt } else { tgt - cur };
    let reach = if tok0 {
        let den = two.checked_mul(tgt)?.checked_sub(fee.checked_mul(cur)?)?;
        let num = muldiv(l, two.checked_mul(d)?, den)?;
        to_i255(muldiv(num, Q96, cur)?)?
    } else {
        let den = two.checked_mul(cur)?.checked_sub(fee.checked_mul(tgt)?)?;
        let num = muldiv(l, two.checked_mul(d)?, den)?;
        to_i255(muldiv(num, cur, Q96)?)?
    };
    let (used, target) = if reach >= spec { (spec, U256::ZERO) } else { (reach, tgt) };
    let (dl, next) = if target.is_zero() {
        // the input ends inside this step: estimateIncrementalLiquidity, then calcFinalPrice
        let dl = if tok0 { muldiv(cur, used.checked_mul(fee)?, two << 96usize)? } else { muldiv(Q96, used.checked_mul(fee)?, two.checked_mul(cur)?)? };
        let next = if tok0 {
            let tmp = muldiv(used, cur, Q96)?;
            muldiv_up(l.checked_add(dl)?, cur, l.checked_add(tmp)?)?
        } else {
            let tmp = muldiv(used, Q96, cur)?;
            muldiv(l.checked_add(tmp)?, cur, l.checked_add(dl)?)?
        };
        (dl, (next <= mask(160)).then_some(next)?)
    } else {
        let next = target;
        let dl = if tok0 {
            let t1 = muldiv(l, Q96, cur)?;
            let t3 = muldiv(next, t1.checked_add(used)?, Q96)?;
            if t3 > l { t3 - l } else { U256::ZERO }
        } else {
            let t1 = muldiv(l, cur, Q96)?;
            let t3 = muldiv(t1.checked_add(used)?, Q96, next)?;
            if t3 > l { t3 - l } else { U256::ZERO }
        };
        (dl, next)
    };
    let ret = if tok0 {
        let a = I256::try_from(to_i255(muldiv_up(dl, next, Q96)?)?).ok()?;
        let b = I256::try_from(to_i255(muldiv(l, cur.checked_sub(next)?, Q96)?)?).ok()?;
        a.checked_sub(b)?
    } else {
        let a = I256::try_from(to_i255(muldiv_up(l.checked_add(dl)?, Q96, next)?)?).ok()?;
        let b = I256::try_from(to_i255(muldiv(l, Q96, cur)?)?).ok()?;
        a.checked_sub(b)?
    };
    Some((used, if ret == I256::ONE { I256::ZERO } else { ret }, dl, next))
}

fn el_node(s: &dyn State, a: Address, t: i32) -> (i32, i32) {
    let w = slot(s, a, mkey(t, ONE));
    (s24(w), s24(w >> 24usize))
}

/// Pool.swap (exact input). Storage: ticks mapping 0, initializedTicks mapping 1, poolData 3..7, totalSupply 10.
fn elastic(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256) -> Option<Fill> {
    let (w3, w4) = (slot(s, a, U256::from(3u8)), slot(s, a, U256::from(4u8)));
    let limit = lim(zf);
    let (mut pr, nearest, mut cur) = (w3 & mask(160), s24(w3 >> 160usize), s24(w3 >> 184usize));
    let (mut base, mut reinv) = (w4 & mask(128), w4 >> 128usize);
    let up = !zf;
    if (w3 >> 208usize) & U256::from(0xffu8) != U256::ZERO || x.bit(255) || (up && !(limit > pr)) || (!up && !(limit < pr)) {
        return None;
    }
    let fee = U256::from(p.fee);
    let mut next = if up { el_node(s, a, nearest).1 } else { nearest };
    let (mut spec, mut ret, mut crossed) = (x, I256::ZERO, 0);
    let (mut rts, mut last, mut gov, mut gov_units, mut fee_to) = (U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO, Address::ZERO);
    let mut st = (pr, U256::ZERO, U256::ZERO, pr);
    while !spec.is_zero() && pr != limit {
        let mut tmp = next;
        if up && tmp > 480 + cur {
            tmp = cur + 480;
        } else if !up && tmp < cur - 480 {
            tmp = cur - 480;
        }
        let ns = sqrt_at(tmp);
        let tgt = if up == (ns > limit) { limit } else { ns };
        let (used, rv, dl, np) = elastic_step(u128_add(base, reinv)?, pr, tgt, fee, spec, zf)?;
        st = (pr, u128_add(base, reinv)?, used, tgt);
        spec -= used;
        ret = ret.checked_add(rv)?;
        reinv = u128_add(reinv, dl)?;
        pr = np;
        if pr != ns {
            (pr >= MIN_SQRT && pr < MAX_SQRT).then_some(())?;
            break;
        }
        st = (pr, st.1, U256::ZERO, pr);
        cur = if up { tmp } else { tmp - 1 };
        if tmp != next {
            continue;
        }
        crossed += 1;
        if rts.is_zero() {
            let w = slot(s, a, U256::from(5u8));
            rts = slot(s, a, U256::from(10u8));
            last = w & mask(128);
            let f = slot(s, p.factory, U256::from(4u8));
            (fee_to, gov_units) = (Address::from_slice(&f.to_be_bytes::<32>()[12..]), (f >> 160usize) & mask(24));
        }
        let lpc = muldiv(base, reinv.checked_sub(last)?, base + reinv)?;
        let mint = muldiv(rts, lpc, last)?;
        if !mint.is_zero() {
            rts = rts.checked_add(mint)?;
            gov = gov.wrapping_add(mint.wrapping_mul(gov_units) / U256::from(100_000u32));
        }
        last = reinv;
        let net = lo(slot(s, a, mkey(next, U256::ZERO)) >> 128usize) as i128;
        let (n2, net) = if up { (el_node(s, a, next).1, net) } else { (el_node(s, a, next).0, net.checked_neg()?) };
        let m = U256::from(net.unsigned_abs());
        base = if net >= 0 { u128_add(base, m)? } else { base.checked_sub(m)? };
        st.1 = u128_add(base, reinv)?;
        next = n2;
    }
    if !spec.is_zero() || (!gov.is_zero() && fee_to.is_zero()) || ret.is_positive() {
        return None;
    }
    Some(Fill { out: ret.unsigned_abs(), price: pr, fee: p.fee as f64 / 1e5, crossed, live: !st.1.is_zero(), step: Some(st) })
}

// ---- Algebra "Integral 1.0": DataStorageOperator timepoints (1 slot each at slot i), fees written by `write` ----

const WINDOW: u32 = 86_400;

fn lte(a: u32, b: u32, t: u32) -> bool {
    let r = a > t;
    if r == (b > t) { a <= b } else { r }
}

fn w56(x: i128) -> i128 {
    (x << 72) >> 72
}

fn m88(x: U256) -> U256 {
    x & mask(88)
}

fn dv(a: i128, d: u32) -> Option<i128> {
    (d != 0).then(|| a / d as i128)
}

fn s24i(x: i128) -> i32 {
    ((x << 104) >> 104) as i32
}

#[derive(Clone, Copy, Default)]
struct Tp {
    init: bool,
    ts: u32,
    tc: i128,
    vol: U256,
    tick: i32,
    avg: i32,
    wsi: u16,
}

/// DataStorage._volatilityOnRange; None where dt = 0 (division by zero reverts).
fn vol_range(dt: i128, t0: i128, t1: i128, a0: i128, a1: i128) -> Option<U256> {
    let i = |x: i128| I256::try_from(x).unwrap();
    let (dt, one, six) = (i(dt), i(1), i(6));
    if dt.is_zero() {
        return None;
    }
    let k = i(t1 - t0) - i(a1 - a0);
    let b = i(t0 - a0) * dt;
    let seq = dt * (dt + one);
    let sq = seq * (i(2) * dt + one);
    let num = k * k * sq + six * b * k * seq + six * dt * b * b;
    Some((num / (six * dt * dt)).into_raw())
}

/// DataStorage._createNewTimepoint
fn new_tp(last: Tp, now: u32, tick: i32, avg: i32, wsi: u16) -> Option<Tp> {
    let d = now.wrapping_sub(last.ts);
    let vr = vol_range(d as i128, last.tick as i128, tick as i128, last.avg as i128, avg as i128)?;
    Some(Tp { init: true, ts: now, tc: w56(last.tc + w56(tick as i128 * d as i128)), vol: m88(last.vol + m88(vr)), tick, avg, wsi })
}

/// The DataStorageOperator's timepoints with at most one overlaid (just written) timepoint. Every method returns None
/// where the Solidity reverts (the pool then keeps its stored fee: the call sits in a try/catch).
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
        let w = slot(self.s, self.a, U256::from(i));
        let f = |sh: usize, n: usize| (w >> sh) & mask(n);
        Tp { init: !f(0, 8).is_zero(), ts: lo(f(8, 32)) as u32, tc: w56(lo(f(40, 56)) as i128), vol: f(96, 88), tick: s24i(lo(f(184, 24)) as i128), avg: s24i(lo(f(208, 24)) as i128), wsi: lo(f(232, 16)) as u16 }
    }

    /// _getTimepointsAt: (beforeOrAt, atOrAfter, samePoint, index)
    fn at(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tp, Tp, bool, u16)> {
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

    /// _binarySearch
    fn search(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tp, Tp, u16)> {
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

    /// _getTickCumulativeAt: (tickCumulative, index)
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
            let q = dv(w56(a.tc - b.tc), a.ts.wrapping_sub(b.ts))?;
            Some((w56(b.tc + w56(q * target.wrapping_sub(b.ts) as i128)), idx))
        }
    }

    /// _getAverageTickCasted: (avgTick as int24, windowStartIndex as uint16)
    fn avg_tick(&self, time: u32, tick: i32, last: u16, oldest: u16, lts: u32, ltc: i128) -> Option<(i32, u16)> {
        let ws = time.wrapping_sub(WINDOW);
        let ot = self.tp(oldest);
        let (avg, wsi) = if !lte(ot.ts, ws, time) {
            (if lts == ot.ts { tick as i128 } else { dv(w56(ltc - ot.tc), lts.wrapping_sub(ot.ts))? }, oldest)
        } else if lte(lts, ws, time) {
            let st = self.tp(last.wrapping_sub(1));
            (if st.init { dv(w56(ltc - st.tc), lts.wrapping_sub(st.ts))? } else { tick as i128 }, last)
        } else {
            let (o, l) = if time == lts {
                let w = self.tp(last).wsi;
                (w, w.wrapping_add(1))
            } else {
                (oldest, last)
            };
            let (tcs, wsi) = self.tick_cum(time, WINDOW, tick, l, o)?;
            (dv(w56(ltc - tcs), lts.wrapping_sub(time).wrapping_add(WINDOW))?, wsi)
        };
        Some((s24i(avg), wsi))
    }

    /// _getVolatilityCumulativeAt
    fn vol_at(&self, time: u32, secs: u32, tick: i32, last: u16, oldest: u16) -> Option<U256> {
        let target = time.wrapping_sub(secs);
        let (b, a, same, _) = self.at(time, target, last, oldest)?;
        if target == b.ts {
            Some(b.vol)
        } else if same {
            let (avg, _) = self.avg_tick(time, tick, last, oldest, b.ts, b.tc)?;
            let d = vol_range(target.wrapping_sub(b.ts) as i128, b.tick as i128, tick as i128, b.avg as i128, avg as i128)?;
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

    /// getAverageVolatility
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
            let den = time.wrapping_sub(ots);
            Some(m88(lcum.wrapping_sub(self.tp(oldest).vol)) / U256::from(if den > 1 { den - 1 } else { den }))
        } else {
            Some(U256::ZERO)
        }
    }
}

/// AdaptiveFee.expXg4: table-based e^(x/g) with a 1e20 fixed-point multiplier.
fn exp_g4(x: U256, g: U256, g4: U256) -> U256 {
    let e20 = U256::from(100_000_000_000_000_000_000u128);
    let mut cv = U256::from(match lo(x / g) {
        0 => 100_000_000_000_000_000_000u128,
        1 => 271_828_182_845_904_523_536,
        2 => 738_905_609_893_065_022_723,
        3 => 2_008_553_692_318_766_774_092,
        4 => 5_459_815_003_314_423_907_811,
        _ => 14_841_315_910_257_660_342_111,
    });
    let mut lx = x % g;
    if lx >= g / U256::from(2u8) {
        lx -= g / U256::from(2u8);
        cv = cv * U256::from(164_872_127_070_012_814_684u128) / e20;
    }
    let (mut h, mut res) = (g4 / g, g4);
    let mut p = lx;
    res += p * h;
    h /= g;
    p *= lx;
    res += p * h / U256::from(2u8);
    p *= lx;
    res += (p * g * U256::from(4u8) + p * lx) / U256::from(24u8);
    res * cv / e20
}

/// AdaptiveFee.sigmoid
fn sigmoid(x: U256, g: u16, alpha: u16, beta: U256) -> U256 {
    let g = U256::from(g);
    let (g4, al, six) = (g.pow(U256::from(4u8)), U256::from(alpha), U256::from(6u8) * g);
    if x > beta {
        if x - beta >= six {
            return al;
        }
        let ex = exp_g4(x - beta, g, g4);
        al * ex / (g4 + ex)
    } else {
        if beta - x >= six {
            return U256::ZERO;
        }
        al * g4 / (g4 + exp_g4(beta - x, g, g4))
    }
}

/// AdaptiveFee.getFee on a packed config word (alpha1 @0, alpha2 @16, beta1 @32, beta2 @64, gamma1 @96, gamma2 @112, baseFee @128).
fn adaptive_fee(v: U256, w: U256) -> u32 {
    let f = |sh: usize, n: usize| lo((w >> sh) & mask(n)) as u32;
    let v = v / U256::from(15u8);
    let sum = sigmoid(v, f(96, 16) as u16, f(0, 16) as u16, U256::from(f(32, 32))) + sigmoid(v, f(112, 16) as u16, f(16, 16) as u16, U256::from(f(64, 32)));
    (f(128, 16) + lo(sum.min(U256::from(u16::MAX))) as u32) & 0xffff
}

/// DataStorageOperator.write: the written timepoint's index and the [zeroToOne, oneToZero] fees; None when no timepoint
/// is written (same timestamp) or the call reverts.
fn dso_write(s: &dyn State, a: Address, idx: u16, now: u32, tick: i32) -> Option<(u16, [u32; 2])> {
    let q = Dso { s, a, ov: None };
    let last = q.tp(idx);
    if last.ts == now {
        return None;
    }
    let nidx = idx.wrapping_add(1);
    let mut oldest = if q.tp(nidx).init { nidx } else { 0 };
    let (avg, wsi) = q.avg_tick(now, tick, idx, oldest, last.ts, last.tc)?;
    let nt = new_tp(last, now, tick, avg, wsi)?;
    let q = Dso { s, a, ov: Some((nidx, nt)) };
    if oldest == nidx {
        oldest = oldest.wrapping_add(1);
    }
    let (cz, co) = (slot(s, a, U256::from(65536u32)), slot(s, a, U256::from(65537u32)));
    let off = |c: U256| (c & mask(32)).is_zero();
    let vol = if off(cz) && off(co) { None } else { Some(q.avg_vol(now, tick, nidx, oldest, nt.vol)?) };
    let fee = |c: U256| match vol {
        Some(v) if !off(c) => adaptive_fee(v, c),
        _ => lo((c >> 128usize) & mask(16)) as u32,
    };
    Some((nidx, [fee(cz), fee(co)]))
}

/// Swap fee [zeroToOne, oneToZero] of the first swap at this timestamp: the write's fees, or the stored ones.
fn alg_fee(p: &Params, s: &dyn State, a: Address) -> [u32; 2] {
    let gs = slot(s, a, U256::from(2u8));
    let stored = [lo((gs >> 184usize) & mask(16)) as u32, lo((gs >> 200usize) & mask(16)) as u32];
    let now = s.timestamp() as u32;
    if lo(slot(s, a, U256::from(5u8)) & mask(32)) as u32 == now {
        return stored;
    }
    dso_write(s, p.dso, lo((gs >> 216usize) & mask(16)) as u16, now, s24(gs >> 160usize)).map_or(stored, |w| w.1)
}

#[derive(Clone, Copy, Default)]
struct Tk {
    total: u128,
    delta: i128,
    prev: i32,
    next: i32,
    has_lo: bool,
}

/// The tick list (ticks mapping at slot 7, 4 words per tick) with this swap's own removals overlaid.
struct Ticks<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Vec<(i32, Tk)>,
}

impl Ticks<'_> {
    fn get(&self, t: i32) -> Tk {
        if let Some((_, k)) = self.ov.iter().find(|(x, _)| *x == t) {
            return *k;
        }
        let base = mkey(t, U256::from(7u8));
        let (w0, w3) = (slot(self.s, self.a, base), slot(self.s, self.a, base + U256::from(3u8)));
        Tk { total: lo(w0), delta: (lo(w0 >> 128usize)) as i128, prev: s24(w3), next: s24(w3 >> 24usize), has_lo: w3.bit(240) }
    }

    fn set(&mut self, t: i32, k: Tk) {
        match self.ov.iter_mut().find(|(x, _)| *x == t) {
            Some(e) => e.1 = k,
            None => self.ov.push((t, k)),
        }
    }

    /// _insertOrRemoveTick(remove): TickManagement.removeTick unlinks `t`; returns the new previous initialized tick.
    fn remove(&mut self, t: i32, prev: i32) -> Option<i32> {
        let n = self.get(t);
        if t == MIN_TICK || t == MAX_TICK {
            self.set(t, Tk { prev: n.prev, next: n.next, ..Tk::default() });
        } else {
            if n.prev == n.next {
                return None;
            }
            self.set(t, Tk::default());
            let mut a = self.get(n.prev);
            a.next = n.next;
            self.set(n.prev, a);
            let mut b = self.get(n.next);
            b.prev = n.prev;
            self.set(n.next, b);
        }
        Some(if prev == t { n.prev } else { prev })
    }
}

/// LimitOrderManagement.executeLimitOrders, exact input: (closed, amountOut, amountIn, feeAmount); None where it reverts.
fn exec_lo(s: &dyn State, a: Address, t: i32, sp: U256, zf: bool, amt: U256, fee: u32) -> Option<(bool, U256, U256, U256)> {
    let w = slot(s, a, mkey(t, U256::from(8u8)));
    let (sell, sold) = (lo(w), lo(w >> 128usize));
    let den = U256::from(1_000_000u32);
    let price = muldiv(sp, sp, Q96)?;
    let b = if zf { muldiv(amt, price, Q96)? } else { muldiv(amt, Q96, price)? };
    let unsold = U256::from(sell.wrapping_sub(sold));
    let mut out = muldiv(b, den - U256::from(fee), den)?;
    let closed = out >= unsold;
    if out > unsold {
        out = unsold;
    }
    let inp = if zf { muldiv_up(out, Q96, price)? } else { muldiv_up(out, price, Q96)? };
    let fa = if out == unsold { muldiv_up(inp, U256::from(fee), den)? } else { amt.checked_sub(inp)? };
    muldiv(inp, ONE << 128usize, U256::from(sell))?;
    Some((closed, out, inp, fa))
}

/// What AlgebraPool.swap does after `_calculateSwap`, as far as it can revert: `_updateReserves` (reserves jump to the
/// balances when either has excess and liquidity is left), the payout transfer, and `_changeReserves`: when a community fee
/// accrued and 8 hours passed, the pending fees of BOTH tokens are transferred to the vault and the reserves, which must
/// not go negative, are reduced by them. The quoter cannot see this part (its callback reverts first).
fn alg_settle(s: &dyn State, pool: &Pool, zf: bool, x: U256, out: U256, comm: U256, liq: U256, cf_last: u32, now: u32) -> Option<()> {
    let a = pool.address;
    let (rw, pw) = (slot(s, a, U256::from(11u8)), slot(s, a, U256::from(4u8)));
    let (mut r, pend) = ([rw & mask(128), rw >> 128usize], [pw & mask(128), pw >> 128usize]);
    let b = [s.token_balance(pool.tokens[0], a)?, s.token_balance(pool.tokens[1], a)?];
    if !liq.is_zero() && (b[0] > r[0] || b[1] > r[1]) {
        r = b;
    }
    let (i, o) = if zf { (0, 1) } else { (1, 0) };
    // balances and reserve deltas once the payout and the payment (exactly x) are done
    let mut bal = b;
    bal[o] = b[o].checked_sub(out)?;
    bal[i] = b[i].checked_add(x)?;
    let (mut din, mut dout) = (I256::try_from(x).ok()?, I256::try_from(out).ok()?.checked_neg()?);
    if !comm.is_zero() {
        let mut p = pend;
        p[i] = p[i].checked_add(comm)?;
        if now.wrapping_sub(cf_last) >= 28_800 || p[0] > mask(128) || p[1] > mask(128) {
            for t in [0, 1] {
                if !p[t].is_zero() {
                    bal[t] = bal[t].checked_sub(p[t])?;
                }
            }
            din = din.checked_sub(I256::try_from(p[i]).ok()?)?;
            dout = dout.checked_sub(I256::try_from(p[o]).ok()?)?;
        }
    }
    for (t, d) in [(i, din), (o, dout)] {
        if !d.is_zero() {
            let v = I256::try_from(r[t]).ok()?.checked_add(d)?;
            (!v.is_negative() && v.into_raw() <= mask(128)).then_some(())?;
        }
    }
    Some(())
}

/// AlgebraPool.swap (exact input) through SwapCalculation._calculateSwap, then the reserve checks of `_changeReserves`.
fn alg(p: &Params, s: &dyn State, pool: &Pool, zf: bool, x: U256, probe: bool) -> Option<Fill> {
    let a = pool.address;
    let fee = alg_fee(p, s, a)[!zf as usize];
    let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
    let limit = lim(zf);
    let (mut cur, pct, now) = (gs & mask(160), lo((gs >> 232usize) & mask(8)), s.timestamp() as u32);
    if !gs.bit(240) || x.bit(255) || (zf && cur <= limit) || (!zf && cur >= limit) || fee >= 1_000_000 {
        return None;
    }
    let (mut liq, mut prev) = (lw & mask(128), s24(lw >> 208usize));
    let mut tk = Ticks { s, a, ov: Vec::new() };
    let mut next = if zf { prev } else { tk.get(prev).next };
    let (mut rem, mut out, mut comm, mut crossed) = (x, U256::ZERO, U256::ZERO, 0);
    let mut open: bool;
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
                if t.total == 0 {
                    prev = tk.remove(next, prev)?;
                    init = false;
                } else {
                    tk.set(next, Tk { has_lo: false, ..t });
                }
                in_lo = false;
            }
            (i_, o, f_)
        } else {
            let tgt = if zf == (np_t < limit) { limit } else { np_t };
            let (np, i_, o_, f_) = step(cur, tgt, liq, rem, fee)?;
            cur = np;
            (i_, o_, f_)
        };
        rem = rem.checked_sub(inp.checked_add(fa)?)?;
        out = out.checked_add(outp)?;
        open = in_lo;
        if pct > 0 {
            let d = fa.checked_mul(U256::from(pct))? / U256::from(1000u32);
            fa -= d;
            comm += d;
        }
        if !liq.is_zero() {
            muldiv(fa, ONE << 128usize, liq)?;
        }
        if cur == np_t && !in_lo {
            if init {
                if tk.get(next).has_lo {
                    continue;
                }
                crossed += 1;
                let d = tk.get(next).delta;
                if zf {
                    liq = add_delta(liq, d.checked_neg()?)?;
                    prev = tk.get(prev).prev;
                } else {
                    liq = add_delta(liq, d)?;
                    prev = next;
                }
            }
            next = if zf { prev } else { tk.get(prev).next };
        } else if cur != step_sqrt {
            (cur >= MIN_SQRT && cur < MAX_SQRT).then_some(())?;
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
    alg_settle(s, pool, zf, x, out, comm, if gap { U256::ZERO } else { liq }, lo((lw >> 176usize) & mask(32)) as u32, now)?;
    // limit orders trade at fee / 2 and make the curve non-concave: fee / 2 at the first liquid price bounds every later rate
    Some(Fill { out, price: cur, fee: (fee / 2) as f64 / 1e6, crossed, live: open || !liq.is_zero(), step: None })
}

// ---- Algebra V1.9 (Camelot V3 layout, directional fees): 2-slot timepoints, fee = adaptive(volatility, volume/liquidity) ----

fn m144(x: U256) -> U256 {
    x & mask(144)
}

fn m160(x: U256) -> U256 {
    x & mask(160)
}

/// AdaptiveFee.exp: e^(x/g) as a series with denominator g^8
fn exp8(x: U256, g: U256, mut h: U256) -> U256 {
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
    res + lx * g / U256::from(5040u32) + lx * x / U256::from(40320u32)
}

fn sigmoid8(x: U256, g: u16, alpha: u16, beta: U256) -> U256 {
    let g = U256::from(g);
    let (g8, al, six) = (g.pow(U256::from(8u8)), U256::from(alpha), U256::from(6u8) * g);
    if x > beta {
        if x - beta >= six {
            return al;
        }
        let ex = exp8(x - beta, g, g8);
        al * ex / (g8 + ex)
    } else {
        if beta - x >= six {
            return U256::ZERO;
        }
        al * g8 / (g8 + exp8(beta - x, g, g8))
    }
}

/// AdaptiveFee.getFee on a packed config word (alpha1 @0, alpha2 @16, beta1 @32, beta2 @64, gamma1 @96, gamma2 @112,
/// volumeBeta @128, volumeGamma @160, baseFee @176).
fn adaptive19(vol: U256, vpl: U256, w: U256) -> u32 {
    let f = |sh: usize, n: usize| lo((w >> sh) & mask(n)) as u32;
    let sum = (sigmoid8(vol, f(96, 16) as u16, f(0, 16) as u16, U256::from(f(32, 32))) + sigmoid8(vol, f(112, 16) as u16, f(16, 16) as u16, U256::from(f(64, 32)))).min(U256::from(u16::MAX));
    (f(176, 16) + lo(sigmoid8(vpl, f(160, 16) as u16, lo(sum) as u16, U256::from(f(128, 32)))) as u32) & 0xffff
}

#[derive(Clone, Copy, Default)]
struct Tp19 {
    init: bool,
    ts: u32,
    tc: i128,
    spl: U256,
    vol: U256,
    avg: i32,
    vpl: U256,
}

/// DataStorage.createNewTimepoint
fn create19(last: Tp19, ts: u32, tick: i32, prev: i32, liq: u128, avg: i32, vpl_add: u128) -> Option<Tp19> {
    let d = ts.wrapping_sub(last.ts);
    let vr = vol_range(d as i128, prev as i128, tick as i128, last.avg as i128, avg as i128)?;
    Some(Tp19 {
        init: true,
        ts,
        tc: w56(last.tc + tick as i128 * d as i128),
        spl: m160(last.spl + (U256::from(d) << 128usize) / U256::from(liq.max(1))),
        vol: m88(last.vol + m88(vr)),
        avg,
        vpl: m144(last.vpl + U256::from(vpl_add)),
    })
}

/// DataStorageOperator storage with at most one overlaid (just written) timepoint; None where the Solidity reverts.
struct Dso19<'a> {
    s: &'a dyn State,
    a: Address,
    ov: Option<(u16, Tp19)>,
}

impl Dso19<'_> {
    fn tp(&self, i: u16) -> Tp19 {
        if let Some((j, t)) = self.ov
            && j == i
        {
            return t;
        }
        let (w0, w1) = (slot(self.s, self.a, U256::from(2 * i as u32)), slot(self.s, self.a, U256::from(2 * i as u32 + 1)));
        let f = |w: U256, sh: usize, n: usize| (w >> sh) & mask(n);
        Tp19 { init: !f(w0, 0, 8).is_zero(), ts: lo(f(w0, 8, 32)) as u32, tc: w56(lo(f(w0, 40, 56)) as i128), spl: f(w0, 96, 160), vol: f(w1, 0, 88), avg: s24i(lo(f(w1, 88, 24)) as i128), vpl: f(w1, 112, 144) }
    }

    fn avg_tick(&self, time: u32, tick: i32, idx: u16, oldest: u16, last_ts: u32, last_tc: i128) -> Option<i128> {
        let o = self.tp(oldest);
        let ws = time.wrapping_sub(WINDOW);
        if lte(o.ts, ws, time) {
            if lte(last_ts, ws, time) {
                let st = self.tp(idx.wrapping_sub(1));
                if st.init { dv(w56(last_tc - st.tc), last_ts.wrapping_sub(st.ts)) } else { Some(tick as i128) }
            } else {
                let sw = self.single(time, WINDOW, tick, idx, oldest, 0)?;
                dv(w56(last_tc - sw.tc), last_ts.wrapping_sub(time).wrapping_add(WINDOW))
            }
        } else if last_ts == o.ts {
            Some(tick as i128)
        } else {
            dv(w56(last_tc - o.tc), last_ts.wrapping_sub(o.ts))
        }
    }

    fn bsearch(&self, time: u32, target: u32, last: u16, oldest: u16) -> Option<(Tp19, Tp19)> {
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

    fn single(&self, time: u32, secs: u32, tick: i32, idx: u16, oldest: u16, liq: u128) -> Option<Tp19> {
        let target = time.wrapping_sub(secs);
        let last = self.tp(idx);
        if secs == 0 || lte(last.ts, target, time) {
            if last.ts == target {
                return Some(last);
            }
            let avg = s24i(self.avg_tick(time, tick, idx, oldest, last.ts, last.tc)?);
            let mut prev = tick;
            if idx != oldest {
                let pl = self.tp(idx.wrapping_sub(1));
                prev = s24i(dv(w56(last.tc - pl.tc), last.ts.wrapping_sub(pl.ts))?);
            }
            return create19(last, target, tick, prev, liq, avg, 0);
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

    /// DataStorageOperator.write: (new index, new timepoint) or (same index, None) when this timestamp is already written.
    fn write(&self, idx: u16, ts: u32, tick: i32, liq: u128, vpl: u128) -> Option<(u16, Option<Tp19>)> {
        let last = self.tp(idx);
        if last.ts == ts {
            return Some((idx, None));
        }
        let nidx = idx.wrapping_add(1);
        let oldest = if self.tp(nidx).init { nidx } else { 0 };
        let avg = s24i(self.avg_tick(ts, tick, idx, oldest, last.ts, last.tc)?);
        let mut prev = tick;
        if idx != oldest {
            let pl = self.tp(idx.wrapping_sub(1));
            prev = s24i(dv(w56(last.tc - pl.tc), last.ts.wrapping_sub(pl.ts))?);
        }
        Some((nidx, Some(create19(last, ts, tick, prev, liq, avg, vpl)?)))
    }

    /// (average volatility, average volume per liquidity) over the last day
    fn averages(&self, time: u32, tick: i32, idx: u16, liq: u128) -> Option<(U256, U256)> {
        let nidx = idx.wrapping_add(1);
        let (oldest_i, oldest) = if self.tp(nidx).init { (nidx, self.tp(nidx)) } else { (0, self.tp(0)) };
        let end = self.single(time, 0, tick, idx, oldest_i, liq)?;
        if lte(oldest.ts, time.wrapping_sub(WINDOW), time) {
            let st = self.single(time, WINDOW, tick, idx, oldest_i, liq)?;
            Some((m88(end.vol.wrapping_sub(st.vol)) / U256::from(WINDOW), m144(end.vpl.wrapping_sub(st.vpl)) >> 57usize))
        } else if time != oldest.ts {
            let d = U256::from(time.wrapping_sub(oldest.ts));
            Some((m88(end.vol.wrapping_sub(oldest.vol)) / d, m144(end.vpl.wrapping_sub(oldest.vpl)) >> 57usize))
        } else {
            Some((U256::ZERO, U256::ZERO))
        }
    }
}

/// tickTable (mapping at slot 6, tick bit = compressed tick, spacing 1): next initialized tick in the same 256-bit row,
/// or the row boundary (uninitialized), bounded to the tick range.
fn next_init19(s: &dyn State, a: Address, tick: i32, lte_: bool) -> (i32, bool) {
    let row = |r: i32| s.word(a, U256::from(6u8), r as i64);
    if lte_ {
        let (r, b) = (tick >> 8, (tick & 255) as usize);
        let m = row(r) & mask(b + 1);
        if m.is_zero() { ((r * 256).clamp(MIN_TICK, MAX_TICK), false) } else { ((r * 256 + (m.bit_len() - 1) as i32).clamp(MIN_TICK, MAX_TICK), true) }
    } else {
        let t = tick + 1;
        let (r, b) = (t >> 8, (t & 255) as usize);
        let w = row(r) >> b;
        if w.is_zero() { ((t + (255 - b as i32)).clamp(MIN_TICK, MAX_TICK), false) } else { ((t + w.trailing_zeros() as i32).clamp(MIN_TICK, MAX_TICK), true) }
    }
}

/// V1.9's fees [zeroToOne, oneToZero] for a swap now (globalState `gs`, liquidity word `lw`): refreshed from the
/// DataStorageOperator by the first swap of a timestamp, else the stored ones.
fn fee19(p: &Params, s: &dyn State, gs: U256, lw: U256) -> Option<[u32; 2]> {
    let (ti, stored, now, tick, l) = (lo((gs >> 216usize) & mask(16)) as u16, [lo((gs >> 184usize) & mask(16)) as u32, lo((gs >> 200usize) & mask(16)) as u32], s.timestamp() as u32, s24(gs >> 160usize), lw & mask(128));
    Some(match (Dso19 { s, a: p.dso, ov: None }).write(ti, now, tick, lo(l), lo(lw >> 128usize))? {
        (n, Some(t)) if n != ti => {
            let (v, vpl) = (Dso19 { s, a: p.dso, ov: Some((n, t)) }).averages(now, tick, n, lo(l))?;
            let v = v / U256::from(15u8);
            [adaptive19(v, vpl, slot(s, p.dso, U256::from(131072u32))), adaptive19(v, vpl, slot(s, p.dso, U256::from(131073u32)))]
        }
        _ => stored,
    })
}

/// Camelot V3 swap (exact input): fee refreshed from the DataStorageOperator by the first swap of a timestamp.
fn v19(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, probe: bool) -> Option<Fill> {
    let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
    let (mut cur, mut tick, mut l) = (gs & mask(160), s24(gs >> 160usize), lw & mask(128));
    let limit = lim(zf);
    if !gs.bit(248) || x.bit(255) || (zf && cur <= limit) || (!zf && cur >= limit) {
        return None;
    }
    let fee = fee19(p, s, gs, lw)?[!zf as usize];
    if fee >= 1_000_000 {
        return None;
    }
    let (mut rem, mut out, mut crossed) = (x, U256::ZERO, 0);
    loop {
        let (nt, init) = next_init19(s, a, tick, zf);
        let np_t = sqrt_at(nt);
        let start = cur;
        let tgt = if zf == (np_t < limit) { limit } else { np_t };
        let (np, inp, o, fa) = step(cur, tgt, l, rem, fee)?;
        rem = rem.checked_sub(inp.checked_add(fa)?)?;
        out += o;
        cur = np;
        if cur == np_t {
            if init {
                crossed += 1;
                let d = lo(slot(s, a, mkey(nt, U256::from(5u8))) >> 128usize) as i128;
                l = add_delta(l, if zf { d.checked_neg()? } else { d })?;
            }
            tick = if zf { nt - 1 } else { nt };
        } else if cur != start {
            break;
        }
        if (rem.is_zero() && !(probe && l.is_zero())) || cur == limit {
            break;
        }
    }
    rem.is_zero().then_some(Fill { out, price: cur, fee: fee as f64 / 1e6, crossed, live: !l.is_zero(), step: None })
}

/// `probe` (slope): when the swap ends with no liquidity left (a tick crossed into an empty range) walk on, taking nothing,
/// to the first liquid price; `live` tells whether there is one before the price limit.
fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, probe: bool, g: Gas) -> Option<Fill> {
    if i == j || i > 1 || j > 1 || pool.tokens.len() < 2 || x.is_zero() {
        return None;
    }
    let f = match p.kind {
        Kind::Ramses | Kind::Solidly | Kind::RamsesV2 | Kind::Uni | Kind::Slip | Kind::Velo => ramses(p, s, pool.address, i < j, x, probe, g),
        Kind::Elastic => elastic(p, s, pool.address, i < j, x),
        Kind::Alg => return alg(p, s, pool, i < j, x, probe),
        Kind::V19 => v19(p, s, pool.address, i < j, x, probe),
    }?;
    (s.token_balance(pool.tokens[j], pool.address)? >= f.out).then_some(f)
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the real swap would revert (including a pool that
/// holds less of tokens[j] than the output, and for Algebra Integral 1.0 the community-fee transfers and reserve updates
/// that follow the callback), or would not consume all of x.
/// State::call is used only for ERC20 balanceOf(pool): of tokens[j] (Ramses, Elastic, V1.9) or of both tokens (Algebra
/// Integral 1.0), because the pool pays out with token.transfer and a token's balance slot is not portable.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    quote_gas(p, s, pool, i, j, x, Gas::default())
}

/// `quote` for a transaction with gas price terms `g`: only Dromos pools read them (the MEV tax on the priority fee).
pub fn quote_gas(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, g: Gas) -> Option<U256> {
    run(p, s, pool, i, j, x, false, g).map(|f| f.out)
}

/// Whether every swap reverts for lack of liquidity (or a set LM pool, a held lock): one unit in cannot be consumed in either
/// direction, so no larger input can be either. Learning compares a port with the chain only where something executes.
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    run(p, s, pool, 0, 1, ONE, false, Gas::default()).is_none() && run(p, s, pool, 1, 0, ONE, false, Gas::default()).is_none()
}

/// Number of initialized ticks the swap of `x` crosses.
pub fn crossed(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<u32> {
    run(p, s, pool, i, j, x, false, Gas::default()).map(|f| f.crossed)
}

/// Marginal rate d(out)/d(in) just after swapping x, never below any later rate: (1 - fee) * price (or its inverse) at the
/// first liquid sqrt price at or beyond the swap's end (empty ranges cost nothing), 0 when nothing liquid is left.
/// None exactly where `quote` is.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    slope_gas(p, s, pool, i, j, x, Gas::default())
}

/// `slope` for a transaction with gas price terms `g` (see `quote_gas`).
pub fn slope_gas(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, g: Gas) -> Option<f64> {
    let f = run(p, s, pool, i, j, x, true, g)?;
    if !f.live {
        return Some(0.0);
    }
    let rate = |ps: U256| {
        let r = f64_of(ps) / f64_of(Q96);
        (1.0 - f.fee) * if i < j { r * r } else { 1.0 / (r * r) }
    };
    let Some((ps, l, a, t)) = f.step else { return Some(rate(f.price)) };
    // Elastic: the swap's last step is one closed form of (start price, liquidity, input), whose derivative is exact:
    // out = q*(L - N^2/S) style with N = L + c*a (fee as liquidity) and S = L + q*a (price move), q = price or 1/price.
    // Its rate falls below (1 - fee) P at the target price, where the next step starts (the curve is not concave there).
    let (q, l, a) = (if i < j { f64_of(ps) / f64_of(Q96) } else { f64_of(Q96) / f64_of(ps) }, f64_of(l), f64_of(a));
    let (c, n, sm) = (q * f.fee / 2.0, l + q * f.fee / 2.0 * a, l + q * a);
    Some((q * n * (n * q - 2.0 * c * sm) / (sm * sm)).max(rate(t)))
}

// ---------- the swap as the engine's SwapSegments (native::segments; tests/segments.rs) ----------

/// What the engine's native V3 walk needs to price a swap in direction `zf` of the kinds whose walk steps as V3's (the
/// Uniswap-shaped ones in their layouts, V1.9 on its tick table): the slot0 word (price, tick), liquidity, the mapping bases
/// of the ticks and the bitmap, the fee `ramses` / `v19` charge now (`Gas::default()`, as `quote`), the spacing, and what
/// the pool holds of the output token (`run`: its transfer caps the output). None for Elastic (not segment-shaped) and
/// Integral 1.0 (`alg_ranges`), and where every swap reverts (locked, a set LM pool, a fee of 100%).
pub struct View {
    pub s0: U256,
    pub liq: U256,
    pub ticks: U256,
    pub bm: U256,
    pub fee: u32,
    pub ts: i32,
    pub held: U256,
}

pub fn native_view(p: &Params, s: &dyn State, pool: &Pool, zf: bool) -> Option<View> {
    let a = pool.address;
    let held = || s.token_balance(*pool.tokens.get(zf as usize)?, a);
    match p.kind {
        Kind::Elastic | Kind::Alg => None,
        Kind::V19 => {
            let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
            let fee = fee19(p, s, gs, lw)?[!zf as usize];
            (gs.bit(248) && fee < 1_000_000).then_some(())?;
            Some(View { s0: gs, liq: lw & mask(128), ticks: U256::from(5u8), bm: U256::from(6u8), fee, ts: 1, held: held()? })
        }
        _ => {
            let (s0, us, ub, fs, fsh, lq, tk, bm) = lay(p.kind, p.uni);
            let cell = OnceCell::new();
            let w0 = || *cell.get_or_init(|| slot(s, a, s0));
            let fee = match p.kind {
                Kind::Uni => p.fee,
                Kind::Velo => s.pool_fee(a)?,
                Kind::Slip => slip_fee(p, s, a, Gas::default(), &w0)?,
                _ => lo((slot(s, a, fs) >> fsh) & mask(24)) as u32,
            };
            let w = w0();
            let unlocked = (if us == s0 { w } else { slot(s, a, us) }) >> ub;
            (unlocked.bit(0) && fee < 1_000_000 && (p.lm == 0 || (slot(s, a, U256::from(p.lm)) & mask(160)).is_zero())).then_some(())?;
            Some(View { s0: w, liq: slot(s, a, lq) & mask(128), ticks: tk, bm, fee, ts: p.ts, held: held()? })
        }
    }
}

/// An Integral 1.0 swap in direction `zf` as V3 ranges for the engine (`native::segments::from_ranges`): from the price
/// along its linked tick list as `alg` steps, each liquid step (from, to, liquidity, its boundary input and fee rounded up,
/// its floored output); whether the price limit was reached and the liquidity left there; the fee at this second; what the
/// pool holds of the output token. A tick holding a limit order ends them (not `complete`: a cap we impose): `exec_lo` fills
/// it at half the fee and, closing it, takes less of the input than the size that closes it, so the output jumps up there
/// and no continuous segment is exact. At most 10,000 ticks. None: locked, at the limit, a fee of 100%, a list out of order.
#[allow(clippy::type_complexity)]
pub fn alg_ranges(p: &Params, s: &dyn State, pool: &Pool, zf: bool) -> Option<(Vec<[U256; 5]>, bool, U256, u32, U256)> {
    if p.kind != Kind::Alg {
        return None;
    }
    let a = pool.address;
    let fee = alg_fee(p, s, a)[!zf as usize];
    let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
    let (limit, mut cur) = (lim(zf), gs & mask(160));
    if !gs.bit(240) || (zf && cur <= limit) || (!zf && cur >= limit) || fee >= 1_000_000 {
        return None;
    }
    let held = s.token_balance(*pool.tokens.get(zf as usize)?, a)?;
    let (mut liq, mut prev, tk) = (lw & mask(128), s24(lw >> 208usize), Ticks { s, a, ov: Vec::new() });
    let mut next = if zf { prev } else { tk.get(prev).next };
    let mut v = vec![];
    for _ in 0..10_000 {
        if cur == limit {
            return Some((v, true, liq, fee, held));
        }
        let np_t = sqrt_at(next);
        let tgt = if zf == (np_t < limit) { limit } else { np_t };
        if (zf && tgt > cur) || (!zf && tgt < cur) || (cur == np_t && tk.get(next).has_lo) {
            return (cur == np_t).then_some((v, false, liq, fee, held));
        }
        if !liq.is_zero() && tgt != cur {
            let full = if zf { amount0(tgt, cur, liq, true)? } else { amount1(cur, tgt, liq, true)? };
            let fa = muldiv_up(full, U256::from(fee), U256::from(1_000_000 - fee))?;
            let out = if zf { amount1(tgt, cur, liq, false)? } else { amount0(cur, tgt, liq, false)? };
            v.push([cur, tgt, liq, full.checked_add(fa)?, out]);
        }
        cur = tgt;
        if cur == np_t {
            let t = tk.get(next);
            if t.has_lo {
                return Some((v, false, liq, fee, held));
            }
            if zf {
                (liq, prev) = (add_delta(liq, t.delta.checked_neg()?)?, tk.get(prev).prev);
            } else {
                (liq, prev) = (add_delta(liq, t.delta)?, next);
            }
            next = if zf { prev } else { tk.get(prev).next };
        }
    }
    Some((v, false, liq, fee, held))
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
    /// Liquidity at most 2^128 - 1 (standard V3 uint128 liquidity), no limit orders: a Moebius range of that liquidity to the price limit.
    Finite,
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
    let mut cap = f;
    let mut line = None;
    match end {
        None if pcs.is_empty() => return None,
        None => {}
        Some(s) => {
            let ss = Iv::n(s);
            let plain = if zf { g.mul(ss).mul(ss).div(q.mul(q)) } else { g.mul(q).mul(q).div(ss.mul(ss)) };
            match tail {
                Tail::Finite => {
                    let m = Iv::n(U256::MAX >> 128usize);
                    let (pmin, pmax) = (U256::from(4295128739u64), alloy_primitives::uint!(1461446703485210103287273052203988822378723970342_U256));
                    let (beta, y, z) = if zf {
                        let ds = Iv::n(s.checked_sub(pmin)?);
                        (g.mul(ss).div(m.mul(q)), m.mul(ds).div(q), m.mul(q).mul(ds).div(g.mul(ss).mul(Iv::n(pmin))))
                    } else {
                        let ds = Iv::n(pmax.checked_sub(s)?);
                        (g.mul(q).div(m.mul(ss)), m.mul(q).mul(ds).div(ss.mul(Iv::n(pmax))), m.mul(ds).div(g.mul(q)))
                    };
                    pcs.push(Pc { x, f, rho: plain, beta, t: z });
                    cap = f.add(y);
                }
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

/// The walk's steps (bitmap words, or list nodes) and liquid ranges: every word a pool has (3,466 a side at tick
/// spacing 1), so a thin pool's path is known to its price limit and no tail of unknown liquidity stands in for ranges
/// that are not there; a deep pool's stops at 48 ranges (256 cost its bound 10 ms an edge, run 237). (64 words from run 217 to 236: each empty word then cost the
/// engine a hash and three lookups, 4 ms a Slipstream bound; it now answers them from a list, `Graph::nonzero`.)
const MAX_STEPS: usize = 8192;
const MAX_SEGS: usize = 48;

/// The proof's fee floor from a packed AdaptiveFee configuration word: None unless it is a valid one (alpha1 + alpha2 + base fits
/// uint16, every gamma positive; alphas 0 makes the fee the base), else min(cached, base) (round10/algebra/adaptive_fee_floor.md).
fn fee_floor(cached: u32, base: u32, alphas: u32, gammas: [u32; 3]) -> Option<u32> {
    (alphas == 0 || (alphas + base <= 65535 && gammas.iter().all(|&g| g > 0))).then_some(cached.min(base))
}

pub fn kind_name(p: &Params) -> String {
    format!("{:?}{}", p.kind, if p.lm != 0 { " (LM slot)" } else { "" })
}

/// Whether this pool's `curve` is the one Sol audited (R14 cl_forks/audit.md): Uni (Pancake with no LM pool), Ramses,
/// RamsesV2 and Solidly; Slip by R16's slip_curve with the fee floor of the engine's E13 in place of R16's 0 (reviews
/// 2026-11-07 and 2026-11-10), under the engine's frame guards; not Elastic, Alg or V19.
pub fn curve_audited(p: &Params) -> bool {
    matches!(p.kind, Kind::Uni | Kind::Ramses | Kind::RamsesV2 | Kind::Solidly | Kind::Slip)
}

/// A Dromos/Slipstream pool's (factory, hook), whose frame the engine checks before its curve counts.
pub fn slip_parts(p: &Params) -> Option<(Address, Address)> {
    (p.kind == Kind::Slip).then_some((p.factory, p.dso))
}

/// Whether a real output `y` for input `x` shows the pool charging at least `path`'s fee floor (Dromos, whose floor is
/// this port's reading of its hook: the engine's E13): the output never rises with the fee, so a swap that pays less than
/// the pool pays one pip under the floor was charged more than that. True where the floor is 0, and for the kinds whose
/// floor is the fee as the pool reads it.
pub fn floor_shown(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, y: U256) -> Option<bool> {
    if p.kind != Kind::Slip {
        return Some(true);
    }
    let a = pool.address;
    let cell = OnceCell::new();
    let w0 = || *cell.get_or_init(|| slot(s, a, U256::from(6u8)));
    let f = slip_floor(p, s, a, &w0)?;
    Some(f == 0 || walk(p, s, a, i < j, x, false, f - 1, w0())?.out > y)
}

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input (c = 0), as (c, r, b, k): the exact
/// known prefix of the swap path (complete walk of the bitmap / list in the swap direction, at most MAX_STEPS steps and MAX_SEGS
/// liquidity ranges) followed by the proven tail (see `envelope`). A missed read voids the whole curve (the caller's miss flag).
/// Uni / Ramses / RamsesV2 / Solidly: fee floor = the pool's fee, tail = ranges of at most 2^128 - 1 liquidity to the price limit.
/// V19 and Alg (Integral 1.0): fee floor min(cached fee, DSO baseFee); tail = the line at the end price (the order-rate line for
/// Alg, whose walk stops before the first node with a limit order). Slip: no floor above 0 in its source (a per-block
/// override, a cap that may be below base, zero meaning the default), so the floor is the fee its hook gives now before
/// the tax (`slip_floor`), the tail as Uni's. None: Elastic (reinvestment liquidity not covered), a Pancake pool with an LM
/// pool, a locked pool or one at its price limit, a walk that needs a negative liquidity.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (segs, fmin, end, tail) = path(p, s, pool, i, j, None)?;
    envelope(i < j, fmin, &segs, end, tail)
}

/// `curve`'s reference path as output pieces (the engine's M2-PROOF.md E12; each (r, q, k): at most r z / (1 + r q z) of
/// the share z of the input it takes, and at most k). None where `path` is (so wherever `curve` is), for a tail of limit
/// orders (their rate is another line) and for a path with nothing on it.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (segs, fmin, end, tail) = path(p, s, pool, i, j, None)?;
    pieces_of(i < j, fmin, &segs, end, tail, n)
}

/// `curve` and `pieces` from one walk of the path (the engine makes both, and the walk is most of their cost).
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (segs, fmin, end, tail) = path(p, s, pool, i, j, None)?;
    Some((envelope(i < j, fmin, &segs, end, tail)?, pieces_of(i < j, fmin, &segs, end, tail, n)))
}

/// The path's pieces: the first `n` liquid ranges one piece each, as `envelope` models them (the rate after the fee floor
/// where the swap enters the range, the curvature of its own liquidity, what it holds on the way); the rest of the ranges
/// the walk knows in groups of 2, 4, 8, ..., each one piece from where the swap enters the group with the largest
/// liquidity in it (E4's argument from there: rates only fall along the walk and gaps are crossed for free), capped at
/// what its ranges hold (a dust range before a price gap read as deep as the walk's end, 6 times a cycle's gain); then,
/// from where the walk ended short of the price limit, a tail of unknown ranges with the largest liquidity a pool can
/// hold (2^128 - 1), or known only by its rate as that line; no cap.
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
    // what a range holds on the way (up)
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
        let (r, c) = if matches!(tail, Tail::Line) { (rq(from, Iv::p(1.0)).0, 0.0) } else { rq(from, Iv::n(U256::MAX >> 128usize)) };
        out.push([r, c, f64::INFINITY]);
    }
    out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0).then_some(out)
}

/// Whether `line` applies: the kinds whose reference curve is reviewed concave (2026-11-08: one fee per swap, no limit
/// orders, no Elastic restarts), named here and not through `curve_audited` (Alg's orders pay above the tangent past it).
pub fn has_line(p: &Params) -> bool {
    matches!(p.kind, Kind::Uni | Kind::Ramses | Kind::RamsesV2 | Kind::Solidly | Kind::Slip)
}

/// A global supporting line a + d z of the output for every input z >= 0, taken at input x: the tangent of the reference
/// curve (`curve`'s: exact liquidity ranges, retained fraction g = 1 - fmin / 1e6 with fmin the fee floor) at the end price
/// of the swap of x, as the native CL line. The reference curve is concave (prices move one way,
/// the rate g P^2 or g / P^2 falls along it and is continuous across a crossing) and above every executed output (A2, as
/// for `curve`), so each of its tangents bounds every output. Where the swap moves no price it is (0, g S^2 / Q96^2) at the
/// current price; None where the walk turns adverse or ends at the limit first.
pub fn line(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(f64, f64)> {
    if !has_line(p) {
        return None;
    }
    let end = run(p, s, pool, i, j, x, false, Gas::default())?.price;
    let (segs, fmin, stop, _) = path(p, s, pool, i, j, Some(end))?;
    tangent(i < j, fmin, &segs, stop?)
}

/// The tangent a + d z at the curve's point of sqrt price S (at or past every range P -> N, liquidity L, of `segs`; where
/// the swap stops, the slope just after it: past an empty gap the next range's, every slope of a kink being a supergradient):
/// zf a = sum L (P - N)(P N - S^2) / (Q96 P N), d = g S^2 / Q96^2; else a = sum L Q96 (N - P)(S^2 - P N) / (P N S^2),
/// d = g Q96^2 / S^2 (the fee cancels in a: the gross input is the net over g). Sums of nonnegative terms, each factor
/// rounded outward.
fn tangent(zf: bool, fmin: u32, segs: &[(U256, U256, U256)], s: U256) -> Option<(f64, f64)> {
    if fmin >= 1_000_000 || s.is_zero() || segs.iter().any(|&(_, n, _)| if zf { n < s } else { n > s }) {
        return None;
    }
    let (q, g) = (2f64.powi(96), up(up((1_000_000 - fmin) as f64) / 1e6));
    let d = if zf {
        let h = fup(s) / q;
        up(g * up(h * h))
    } else {
        let l = fdn(s) / q;
        up(g / dn(l * l))
    };
    let mut a = 0.0;
    for &(p, n, l) in segs {
        let (lf, nf, sf) = (fup(l), fup(n), fup(s));
        a = up(a + if zf {
            let (t1, t2) = (up(fup(p - n) * nf), up(fup(n - s) * up(nf + sf)));
            up(up(up(lf * fup(p - n)) * up(t1 + t2)) / dn(q * dn(fdn(p) * fdn(n))))
        } else {
            let (t1, t2) = (up(fup(s - n) * up(sf + nf)), up(nf * fup(n - p)));
            up(up(up(up(lf * q) * fup(n - p)) * up(t1 + t2)) / dn(dn(fdn(p) * fdn(n)) * dn(fdn(s) * fdn(s))))
        });
    }
    (a.is_finite() && d.is_finite() && a >= 0.0 && d > 0.0).then_some((a, d))
}

/// `curve`'s reference path: the liquid ranges (from, to, L) in swap order from the current price, the fee floor, where it
/// ends (None: at the price limit) and what lies beyond; `upto` ends it at that sqrt price (a swap's end).
fn path(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, upto: Option<U256>) -> Option<(Vec<(U256, U256, U256)>, u32, Option<U256>, Tail)> {
    if i == j || i > 1 || j > 1 || pool.tokens.len() < 2 {
        return None;
    }
    let (a, zf) = (pool.address, i < j);
    let limit = lim(zf);
    let clip = |t: U256| match upto {
        Some(u) if (zf && u > t) || (!zf && u < t) => u,
        _ => t,
    };
    let (mut segs, mut steps) = (Vec::new(), 0);
    let stop = |segs: &Vec<_>, steps: usize| steps >= MAX_STEPS || segs.len() >= MAX_SEGS;
    // a step must not move against the swap direction
    let adverse = |from: U256, to: U256| if zf { to <= from } else { to >= from };
    match p.kind {
        Kind::Elastic => None,
        Kind::Alg => {
            let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
            let mut cur = gs & mask(160);
            if !gs.bit(240) || (zf && cur <= limit) || (!zf && cur >= limit) {
                return None;
            }
            let c = slot(s, p.dso, U256::from(65536u32 + !zf as u32));
            let f = |sh: usize, n: usize| lo((c >> sh) & mask(n)) as u32;
            let cached = lo((gs >> (184 + 16 * !zf as usize)) & mask(16)) as u32;
            let fmin = fee_floor(cached, f(128, 16), f(0, 16) + f(16, 16), [f(96, 16), f(112, 16), 1])?;
            let (mut liq, mut prev) = (lw & mask(128), s24(lw >> 208usize));
            let tk = Ticks { s, a, ov: Vec::new() };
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
                let tgt = clip(if zf == (np_t < limit) { limit } else { np_t });
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if upto == Some(cur) {
                    break Some(cur);
                }
                if cur == np_t {
                    if t.has_lo {
                        break Some(cur);
                    }
                    liq = add_delta(liq, if zf { t.delta.checked_neg()? } else { t.delta })?;
                    prev = if zf { tk.get(prev).prev } else { next };
                    next = if zf { prev } else { tk.get(prev).next };
                }
            };
            let ps = match end {
                Some(e) => muldiv(e, e, Q96)?,
                None => U256::ZERO,
            };
            Some((segs, fmin, end, Tail::Orders(ps)))
        }
        Kind::V19 => {
            let (gs, lw) = (slot(s, a, U256::from(2u8)), slot(s, a, U256::from(3u8)));
            let (mut cur, mut tick, mut liq) = (gs & mask(160), s24(gs >> 160usize), lw & mask(128));
            if !gs.bit(248) || (zf && cur <= limit) || (!zf && cur >= limit) {
                return None;
            }
            let c = slot(s, p.dso, U256::from(131072u32 + !zf as u32));
            let f = |sh: usize, n: usize| lo((c >> sh) & mask(n)) as u32;
            let cached = lo((gs >> (184 + 16 * !zf as usize)) & mask(16)) as u32;
            let fmin = fee_floor(cached, f(176, 16), f(0, 16) + f(16, 16), [f(96, 16), f(112, 16), f(160, 16)])?;
            let end = loop {
                if cur == limit {
                    break None;
                }
                if stop(&segs, steps) {
                    break Some(cur);
                }
                steps += 1;
                let (nt, init) = next_init19(s, a, tick, zf);
                let np_t = sqrt_at(nt);
                let tgt = clip(if zf == (np_t < limit) { limit } else { np_t });
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if upto == Some(cur) {
                    break Some(cur);
                }
                if cur == np_t {
                    if init {
                        let d = lo(slot(s, a, mkey(nt, U256::from(5u8))) >> 128usize) as i128;
                        liq = add_delta(liq, if zf { d.checked_neg()? } else { d })?;
                    }
                    tick = if zf { nt - 1 } else { nt };
                }
            };
            Some((segs, fmin, end, Tail::Line))
        }
        _ => {
            let (s0, us, ub, fs, fsh, lq, tk, bm) = lay(p.kind, p.uni);
            let w0 = slot(s, a, s0);
            let unlocked = (if us == s0 { w0 } else { slot(s, a, us) }) >> ub;
            // Slip: the least its hook charges in this state, block and second (`slip_floor`: the zero fee floor holds
            // whatever the fee state; this one where the port's fee is the hook's, which the engine checks against revm's
            // quotes each time it bounds the pool)
            let fmin = match p.kind {
                Kind::Uni => p.fee,
                // (one fee for the whole swap, asked before it: the floor of this state and second)
                Kind::Velo => s.pool_fee(a)?,
                Kind::Slip => slip_floor(p, s, a, &|| w0)?,
                _ => lo((slot(s, a, fs) >> fsh) & mask(24)) as u32,
            };
            let (mut cur, mut tick, mut liq) = (w0 & mask(160), s24(w0 >> 160usize), slot(s, a, lq) & mask(128));
            if (p.lm != 0 && !(slot(s, a, U256::from(p.lm)) & mask(160)).is_zero()) || !(1..=16384).contains(&p.ts) || !unlocked.bit(0) || (zf && cur <= limit) || (!zf && cur >= limit) {
                return None;
            }
            let mut last = None;
            let end = loop {
                if cur == limit {
                    break None;
                }
                if stop(&segs, steps) {
                    break Some(cur);
                }
                steps += 1;
                let (nt, init) = ramses_next(s, a, bm, tick, p.ts, zf, &mut last);
                // (a word without a tick, short of the range's end: on to the next that may hold one (`State::gap`), the
                // price where it is; the range it lies in is appended whole at the next tick, as `seg` would have merged
                // it. 3,466 empty words a side at tick spacing 1 took a Slipstream bound 2-3 ms, a walk for each clock
                // context: run 239)
                if !init && nt > MIN_TICK && nt < MAX_TICK {
                    let wp = ((tick.div_euclid(p.ts) + !zf as i32) >> 8) as i64;
                    let nx = s.gap(a, bm, if zf { wp - 1 } else { wp + 1 }, !zf).clamp((MIN_TICK.div_euclid(p.ts) >> 8) as i64, (MAX_TICK.div_euclid(p.ts) >> 8) as i64);
                    tick = if zf && nx < wp {
                        (((nx as i32) << 8) | 255) * p.ts
                    } else if !zf && nx > wp {
                        (((nx as i32) << 8) - 1) * p.ts
                    } else if zf {
                        nt - 1
                    } else {
                        nt
                    };
                    continue;
                }
                let nt = nt.clamp(MIN_TICK, MAX_TICK);
                let sn = sqrt_at(nt);
                let tgt = clip(if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn });
                adverse(cur, tgt).then_some(())?;
                seg(&mut segs, cur, tgt, liq);
                cur = tgt;
                if upto == Some(cur) {
                    break Some(cur);
                }
                if cur == sn {
                    if init {
                        let net = lo(slot(s, a, mkey(nt, tk)) >> 128usize) as i128;
                        liq = add_delta(liq, if zf { net.checked_neg()? } else { net })?;
                    }
                    tick = if zf { nt - 1 } else { nt };
                }
            };
            Some((segs, fmin, end, Tail::Finite))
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

    /// In-memory chain state: storage words and a large (below the 128-bit reserves cap) token balance for every balanceOf call.
    #[derive(Default)]
    struct Mem(HashMap<(Address, B256), U256>);

    impl State for Mem {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.get(&(a, k)).copied().unwrap_or_default()
        }
        // (as the engine: the first non-empty word that way, or one far past every word a pool has)
        fn gap(&self, a: Address, base: U256, k: i64, up: bool) -> i64 {
            (0..8000).map(|d| if up { k + d } else { k - d }).find(|&w| !self.word(a, base, w).is_zero()).unwrap_or(if up { k + 8000 } else { k - 8000 })
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
            Some((ONE << 100usize).to_be_bytes::<32>().to_vec())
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

    impl Mem {
        fn put(&mut self, a: Address, k: U256, v: U256) {
            self.0.insert((a, B256::from(k)), v);
        }

        fn or(&mut self, a: Address, k: U256, v: U256) {
            *self.0.entry((a, B256::from(k))).or_default() |= v;
        }
    }

    fn pool() -> Pool {
        Pool { address: Address::repeat_byte(1), hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::repeat_byte(2), Address::repeat_byte(3)] }
    }

    fn e18() -> U256 {
        U256::from(10u64).pow(U256::from(18u8))
    }

    /// getMevTax cases, the first three read back from the deployed module with its storage overridden (multiplier 2e9,
    /// basefee 20002000: tip 1 -> 1, tip 1e9 -> capped 100000), the rest from the source's threshold, rounding and cap.
    #[test]
    fn mev_tax_formula() {
        let (hook, md) = (Address::repeat_byte(0xaa), address!("ce015007d03f3e3964938f11c29f24bdb0b945ab"));
        let tax = |mult: u64, min: u64, fac: u64, basefee: u64, tip: U256| {
            let mut m = Mem::default();
            m.put(hook, U256::from(5u8), U256::from_be_slice(md.as_slice()));
            m.put(md, ONE, U256::from(mult) << 160usize);
            m.put(md, U256::from(2u8), U256::from(min) | U256::from(fac) << 96usize);
            mev_tax(&m, hook, Gas { basefee: U256::from(basefee), tip })
        };
        let u = |x: u64| U256::from(x);
        assert_eq!(tax(2_000_000_000, 0, 0, 20_002_000, u(0)), Some(0));
        assert_eq!(tax(2_000_000_000, 0, 0, 20_002_000, u(1)), Some(1));
        assert_eq!(tax(2_000_000_000, 0, 0, 20_002_000, u(1_000_000_000)), Some(100_000));
        assert_eq!(tax(0, 0, 0, 20_002_000, u(1_000_000_000)), Some(0)); // the deployed module: multiplier 0
        assert_eq!(tax(5_000_000_000, 1000, 2, 10, u(1000)), Some(0)); // threshold max(2 * 10, 1000)
        assert_eq!(tax(5_000_000_000, 1000, 2, 10, u(1001)), Some(1)); // ceil(1 * 5e9 / 1e12)
        assert_eq!(tax(5_000_000_000, 1000, 2, 10, u(1000 + 400)), Some(2)); // ceil(400 * 5e9 / 1e12) = 2
        assert_eq!(tax(5_000_000_000, 100, 3, 1000, u(3000)), Some(0)); // threshold 3000
        assert_eq!(tax(1 << 40, 0, 0, 1, U256::MAX), Some(0)); // product overflow: the module reverts, the wrapper takes no tax
        let mut m = Mem::default();
        assert_eq!(mev_tax(&m, hook, Gas { basefee: u(1), tip: u(9) }), Some(0)); // no module
        m.put(hook, U256::from(5u8), U256::from(7u8));
        assert_eq!(mev_tax(&m, hook, Gas::default()), None); // another module
    }

    #[test]
    fn slip_oracle_interpolates_and_extends() {
        let (p, mut m) = (pool(), Mem::default());
        let ob = |ts: u64, tc: u64| U256::from(ts) | U256::from(tc) << 32usize | ONE << 248usize;
        m.put(p.address, U256::from(17u8), ob(100, 0));
        m.put(p.address, U256::from(18u8), ob(200, 2000));
        let ring = Ring { s: &m, a: p.address, seen: RefCell::new([(u32::MAX, U256::ZERO); 4]), at: Cell::new(0) };
        assert_eq!(observe_one(&ring, 250, 100, 30, 1, 2), Some(1000));
        assert_eq!(observe_one(&ring, 250, 0, 30, 1, 2), Some(3500));
        assert_eq!(observe_one(&ring, 250, 200, 30, 1, 2), None);
    }

    #[test]
    fn tick_math_matches_known_values() {
        assert_eq!(sqrt_at(0), Q96);
        assert_eq!(sqrt_at(MIN_TICK), MIN_SQRT);
        assert_eq!(sqrt_at(MAX_TICK), MAX_SQRT);
        assert_eq!(sqrt_at(1), U256::from_str_radix("79232123823359799118286999568", 10).unwrap());
        assert_eq!(sqrt_at(-1), U256::from_str_radix("79224201403219477170569942574", 10).unwrap());
    }

    #[test]
    fn namespace_constant() {
        let inner = U256::from_be_bytes(keccak256(b"pool.storage").0) - ONE;
        let h = U256::from_be_bytes(keccak256(inner.to_be_bytes::<32>()).0);
        assert_eq!(h & !U256::from(0xffu8), RB);
        assert_eq!(Q96, ONE << 96usize);
    }

    #[test]
    fn ramses_constant_liquidity_swap() {
        let (p, mut m) = (pool(), Mem::default());
        let params = Params { kind: Kind::Ramses, ts: 60, fee: 0, factory: Address::ZERO, dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 };
        m.put(p.address, RB, Q96);
        m.put(p.address, RB + ONE, ONE);
        m.put(p.address, RB + ONE + ONE, U256::from(3000u32));
        m.put(p.address, RB + U256::from(8u8), U256::from(10u64).pow(U256::from(24u8)));
        let out = quote(&params, &m, &p, 0, 1, e18()).unwrap();
        let ideal = e18() * U256::from(997u16) / U256::from(1000u16);
        assert!(out < ideal && out > ideal - ideal / U256::from(1000u16), "0.3% fee below 1:1 minus tiny impact, got {out}");
        let r = slope(&params, &m, &p, 0, 1, e18()).unwrap();
        assert!((r - 0.997).abs() < 1e-3, "marginal rate {r}");
        assert_eq!(quote(&params, &m, &p, 0, 0, e18()), None);
    }

    /// Solidly V3, Ramses V2 and a re-ordered Uniswap layout price the same constant-liquidity pool as the Ramses layout.
    #[test]
    fn layouts_price_alike() {
        let (p, liq) = (pool(), U256::from(10u64).pow(U256::from(24u8)));
        let fee = U256::from(3000u32);
        let mut r = Mem::default();
        r.put(p.address, RB, Q96);
        r.put(p.address, RB + ONE, ONE);
        r.put(p.address, RB + ONE + ONE, fee);
        r.put(p.address, RB + U256::from(8u8), liq);
        let mk = |kind, uni| Params { kind, ts: 60, fee: 3000, factory: Address::ZERO, dso: Address::ZERO, uni, lm: 0 };
        let want = quote(&mk(Kind::Ramses, (0, 0, 0, 0)), &r, &p, 0, 1, e18()).unwrap();
        for (kind, uni, words) in [
            (Kind::Solidly, (0, 0, 0, 0), vec![(0u8, Q96 | (fee << 184usize) | (ONE << 208usize)), (2, liq)]),
            (Kind::RamsesV2, (0, 0, 0, 0), vec![(7, Q96 | (ONE << 240usize)), (5, fee << 160usize), (13, liq)]),
            (Kind::Uni, (3, 8, 3, 240), vec![(3, Q96 | (ONE << 240usize)), (8, liq)]),
        ] {
            let mut m = Mem::default();
            let base = if kind == Kind::RamsesV2 { R2 } else { U256::ZERO };
            for (k, v) in words {
                m.put(p.address, base + U256::from(k), v);
            }
            for j in [(0, 1), (1, 0)] {
                let ours = quote(&mk(kind, uni), &m, &p, j.0, j.1, e18());
                assert_eq!(ours, quote(&mk(Kind::Ramses, (0, 0, 0, 0)), &r, &p, j.0, j.1, e18()), "{kind:?} {j:?}");
            }
            assert!(want > U256::ZERO);
        }
    }

    #[test]
    fn elastic_constant_liquidity_swap() {
        let (p, mut m) = (pool(), Mem::default());
        let params = Params { kind: Kind::Elastic, ts: 60, fee: 300, factory: Address::repeat_byte(9), dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 };
        let w3 = Q96 | (U256::from((MIN_TICK as u32) & 0xff_ffff) << 160usize);
        m.put(p.address, U256::from(3u8), w3);
        m.put(p.address, U256::from(4u8), U256::from(10u64).pow(U256::from(24u8)) | (U256::from(100_000u32) << 128usize));
        m.put(p.address, mkey(MIN_TICK, ONE), U256::from((MIN_TICK as u32 & 0xff_ffff) as u64) | (U256::from((MAX_TICK as u32) & 0xff_ffff) << 24usize));
        m.put(p.address, mkey(MAX_TICK, ONE), U256::from((MIN_TICK as u32 & 0xff_ffff) as u64) | (U256::from((MAX_TICK as u32) & 0xff_ffff) << 24usize));
        for (i, j) in [(0, 1), (1, 0)] {
            let out = quote(&params, &m, &p, i, j, e18()).unwrap();
            let ideal = e18() * U256::from(997u16) / U256::from(1000u16);
            assert!(out < ideal && out > ideal - ideal / U256::from(1000u16), "0.3% fee below 1:1 minus tiny impact, got {out}");
            let r = slope(&params, &m, &p, i, j, e18()).unwrap();
            assert!((r - 0.997).abs() < 1e-3, "marginal rate {r}");
        }
    }

    #[test]
    fn adaptive_fee_is_base_when_quiet_and_capped_when_wild() {
        // alpha1 2900, alpha2 12000, beta1 360, beta2 60000, gamma1 59, gamma2 8500, base 100
        let w = U256::from(2900u32) | (U256::from(12000u32) << 16usize) | (U256::from(360u32) << 32usize) | (U256::from(60000u32) << 64usize) | (U256::from(59u32) << 96usize) | (U256::from(8500u32) << 112usize) | (U256::from(100u32) << 128usize);
        assert_eq!(adaptive_fee(U256::ZERO, w), 100);
        assert_eq!(adaptive_fee(U256::from(10u64).pow(U256::from(12u8)), w), 100 + 2900 + 12000);
        let mid = adaptive_fee(U256::from(15 * 360u32), w);
        assert!(mid > 100 + 1400 && mid < 100 + 1500, "half of the first sigmoid: {mid}");
    }

    const L: u128 = 1_000_000_000_000_000_000_000_000;

    fn u(x: u128) -> U256 {
        U256::from(x)
    }

    fn t24(t: i32) -> U256 {
        u((t as u32 & 0xff_ffff) as u128)
    }

    /// Positions (lower tick, upper tick, liquidity) and limit-order ticks -> tick -> (net, gross), and the liquidity at tick 0.
    fn ticks(pos: &[(i32, i32, u128)], orders: &[(i32, u128)]) -> (BTreeMap<i32, (i128, u128)>, u128) {
        let mut t: BTreeMap<i32, (i128, u128)> = BTreeMap::new();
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
        (t, liq)
    }

    /// Linked tick list with MIN/MAX sentinels as (tick, previous, next), and the index of the first tick above 0.
    fn list(t: &BTreeMap<i32, (i128, u128)>) -> (Vec<(i32, i32, i32)>, usize) {
        let ks: Vec<i32> = [MIN_TICK].into_iter().chain(t.keys().copied()).chain([MAX_TICK]).collect();
        let v = (0..ks.len()).map(|n| (ks[n], ks[n.saturating_sub(1)], ks[(n + 1).min(ks.len() - 1)])).collect();
        (v, ks.partition_point(|&k| k <= 0))
    }

    struct W {
        p: Params,
        m: Mem,
        pool: Pool,
        fee: [u32; 2],
        liq: u128,
    }

    /// Pool of `kind` at tick 0 (price 1) with positions, and limit orders (tick, size) (Alg).
    fn world(kind: Kind, pos: &[(i32, i32, u128)], orders: &[(i32, u128)]) -> W {
        let (t, liq) = ticks(pos, orders);
        let (pool, mut m, sq) = (pool(), Mem::default(), sqrt_at(0));
        let (a, fee) = (pool.address, if kind == Kind::Ramses { [3000, 3000] } else { [3000, 2000] });
        let p = Params { kind, ts: 60, fee: 0, factory: Address::ZERO, dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 };
        if kind == Kind::Alg {
            let (l, at) = list(&t);
            for &(k, pv, nx) in &l {
                let (net, gross) = t.get(&k).copied().unwrap_or_default();
                let b = mkey(k, U256::from(7u8));
                m.or(a, b, u(gross) | u(net as u128) << 128usize);
                m.or(a, b + U256::from(3u8), t24(pv) | t24(nx) << 24usize | if orders.iter().any(|o| o.0 == k) { ONE << 240usize } else { U256::ZERO });
            }
            m.or(a, U256::from(2u8), sq | ONE << 240usize | u(fee[0] as u128) << 184usize | u(fee[1] as u128) << 200usize);
            m.or(a, U256::from(3u8), u(liq) | t24(l[at - 1].0) << 208usize);
            m.or(a, U256::from(11u8), ONE << 120usize | ONE << 248usize);
            for o in orders {
                m.or(a, mkey(o.0, U256::from(8u8)), u(o.1));
            }
        } else if kind == Kind::Ramses {
            m.or(a, RB, sq);
            m.or(a, RB + ONE, ONE);
            m.or(a, RB + ONE + ONE, u(fee[0] as u128));
            m.or(a, RB + U256::from(8u8), u(liq));
            for (&k, v) in &t {
                m.or(a, mkey((k / 60) >> 8, RB + U256::from(10u8)), ONE << ((k / 60) & 255) as usize);
                m.or(a, mkey(k, RB + U256::from(9u8)), u(v.0 as u128) << 128usize);
            }
        } else {
            m.or(a, U256::from(2u8), sq | ONE << 248usize | u(fee[0] as u128) << 184usize | u(fee[1] as u128) << 200usize);
            m.or(a, U256::from(3u8), u(liq));
            for (&k, v) in &t {
                m.or(a, mkey(k >> 8, U256::from(6u8)), ONE << (k & 255) as usize);
                m.or(a, mkey(k, U256::from(5u8)), u(v.0 as u128) << 128usize);
            }
        }
        W { p, m, pool, fee, liq }
    }

    /// KyberSwap Elastic pool at tick 0: base liquidity from `pos`, reinvestment liquidity `reinv`, fee 0.3%.
    fn elastic_world(pos: &[(i32, i32, u128)], reinv: u128) -> W {
        let (t, liq) = ticks(pos, &[]);
        let (pool, mut m, (l, at)) = (pool(), Mem::default(), list(&t));
        let a = pool.address;
        for &(k, pv, nx) in &l {
            m.or(a, mkey(k, ONE), t24(pv) | t24(nx) << 24usize);
            m.or(a, mkey(k, U256::ZERO), u(t.get(&k).map_or(0, |v| v.0) as u128) << 128usize);
        }
        m.or(a, U256::from(3u8), Q96 | t24(l[at - 1].0) << 160usize);
        m.or(a, U256::from(4u8), u(liq) | u(reinv) << 128usize);
        m.or(a, U256::from(5u8), u(reinv));
        m.or(a, U256::from(10u8), e18());
        let p = Params { kind: Kind::Elastic, ts: 60, fee: 300, factory: Address::repeat_byte(9), dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 };
        W { p, m, pool, fee: [3000; 2], liq: liq + reinv }
    }

    impl W {
        fn q(&self, zf: bool, x: U256) -> Option<U256> {
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            quote(&self.p, &self.m, &self.pool, i, j, x)
        }

        fn s(&self, zf: bool, x: U256) -> Option<f64> {
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            slope(&self.p, &self.m, &self.pool, i, j, x)
        }

        fn crossed(&self, zf: bool, x: U256) -> Option<u32> {
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            crossed(&self.p, &self.m, &self.pool, i, j, x)
        }

        /// Swap fee of this direction, and the one its slope must use (Integral 1.0: limit orders pay fee / 2).
        fn fees(&self, zf: bool) -> (u32, u32) {
            let f = self.fee[!zf as usize];
            (f, if self.p.kind == Kind::Alg { f / 2 } else { f })
        }

        /// Input that ends exactly on tick `tb` (the step helper's input plus fee), from tick 0 through the active liquidity.
        fn xb(&self, zf: bool, tb: i32) -> U256 {
            let (_, inp, _, fa) = step(sqrt_at(0), sqrt_at(tb), u(self.liq), ONE << 200usize, self.fee[!zf as usize]).unwrap();
            inp + fa
        }

        /// Elastic: input that reaches tick `tb` in one step (a swap of exactly this lands on it or one price unit short).
        fn reach(&self, zf: bool, tb: i32) -> U256 {
            elastic_step(u(self.liq), sqrt_at(0), sqrt_at(tb), U256::from(self.p.fee), ONE << 200usize, zf).unwrap().0
        }
    }

    /// (1 - fee) P at the price of `tick`, or its inverse.
    fn rate(tick: i32, zf: bool, fee: u32) -> f64 {
        let r = f64_of(sqrt_at(tick)) / f64_of(Q96);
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
                    let gain = f64_of(y.saturating_sub(y1)); // exact difference first: outputs near 1e22 are coarser than 1e6 in f64
                    assert!(gain <= s * f64_of(d) * (1.0 + 1e-9) + 8.0, "{:?} zf {zf} x1 {x1} d {d}: gain {gain} > slope {s} * d", w.p.kind);
                }
            }
        }
    }

    /// Output per input over the next 1e12 units (inside one range of 1e24 liquidity): the real marginal rate.
    fn fd(w: &W, zf: bool, x: U256) -> f64 {
        let d = U256::from(10u8).pow(U256::from(12u8));
        f64_of(w.q(zf, x + d).unwrap() - w.q(zf, x).unwrap()) / f64_of(d)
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
            let (tb, xb, one) = (120 * sg, w.xb(zf, 120 * sg), U256::from(1u8));
            assert_eq!(w.crossed(zf, xb), Some(1), "{kind:?} zf {zf}: quote's walk must stop on the tick");
            // one unit short: still in the active range, its rate just above the tick bounds everything after
            if let Some(s) = w.s(zf, xb - one) {
                assert!(near(s, rate(tb, zf, w.fees(zf).1), 1e-9), "{kind:?} zf {zf} short of the tick: slope {s}");
            }
            bound(&w, zf, xb - one);
            match far {
                None => {
                    assert_eq!(w.s(zf, xb), Some(0.0), "{kind:?} zf {zf}: nothing liquid beyond the tick");
                    bound(&w, zf, xb);
                    assert_eq!((w.q(zf, xb + one), w.s(zf, xb + one)), (None, None), "{kind:?} zf {zf}");
                }
                Some(f) => {
                    is(&w, zf, xb, f * sg, "on the tick");
                    is(&w, zf, xb + one, f * sg, "one past the tick");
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

    per_kind!(ramses: Kind::Ramses, v19: Kind::V19, alg: Kind::Alg);

    /// Integral 1.0 checks the reserves against the liquidity where the swap ends (none): slope walks on to the far range but
    /// must stay None with quote.
    #[test]
    fn alg_reserve_check_follows_quote() {
        let mut w = world(Kind::Alg, &[(-120, 120, L), (-480, -240, L), (240, 480, L)], &[]);
        w.m.put(w.pool.address, U256::from(11u8), ONE << 60usize | ONE << 188usize);
        for zf in [true, false] {
            let xb = w.xb(zf, if zf { -120 } else { 120 });
            assert_eq!((w.q(zf, xb), w.s(zf, xb)), (None, None), "zf {zf}");
        }
    }

    /// Algebra Integral 1.0 limit orders pay fee / 2 and make the curve non-concave: the bound uses fee / 2 at the first liquid price.
    /// Orders of 1e30 take every probe size; orders of 1e15 close mid-curve (alone on their tick, they unlink it).
    #[test]
    fn alg_limit_orders() {
        for sell in [10u128.pow(30), 10u128.pow(15)] {
            let w = world(Kind::Alg, &[(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)], &[(-120, sell), (120, sell)]);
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
            }
            // an order alone on a tick inside an empty range is the first liquid point
            let w = world(Kind::Alg, &[(-480, -240, L), (240, 480, L)], &[(-120, sell), (120, sell)]);
            for zf in [true, false] {
                let t = if zf { -120 } else { 120 };
                assert!(near(w.s(zf, U256::from(1u8)).unwrap(), rate(t, zf, w.fees(zf).1), 1e-9));
                bound(&w, zf, U256::from(1u8));
            }
        }
    }

    /// Elastic: the last step is one closed form of the input, whose derivative is the rate; 1e21 is 8% of the way to the tick.
    #[test]
    fn elastic_inside_a_step() {
        let w = elastic_world(&[(-240, 240, L)], 1_000_000);
        for zf in [true, false] {
            for x in [1u128, 10u128.pow(21)] {
                let (s, r) = (w.s(zf, u(x)).unwrap(), fd(&w, zf, u(x)));
                assert!(near(s, r, 1e-6), "zf {zf} x {x}: slope {s}, real rate {r}");
                bound(&w, zf, u(x));
            }
        }
    }

    /// Elastic: crossing a tick starts a new step, whose first rate (1 - fee) P is above the end of the one before.
    #[test]
    fn elastic_step_join() {
        let w = elastic_world(&[(-240, 240, L), (-480, -240, 2 * L), (240, 480, 3 * L)], 1_000_000);
        for zf in [true, false] {
            let tb = if zf { -240 } else { 240 };
            let r = w.reach(zf, tb);
            for x in [r - U256::from(2u8), r - U256::from(1u8), r, r + U256::from(1u8), r + U256::from(2u8)] {
                bound(&w, zf, x);
            }
            assert!(near(w.s(zf, r + U256::from(2u8)).unwrap(), rate(tb, zf, 3000), 1e-9));
            assert!(w.s(zf, r - U256::from(2u8)).unwrap() >= w.s(zf, r + U256::from(2u8)).unwrap());
        }
    }

    /// Elastic: reinvestment liquidity alone is too thin to take a unit, so the unit is paid in the first range with liquidity.
    #[test]
    fn elastic_thin_range_then_liquid() {
        let w = elastic_world(&[(-480, -240, L), (240, 480, L)], 10);
        for zf in [true, false] {
            let t = if zf { -240 } else { 240 };
            is(&w, zf, U256::from(1u8), t, "thin range");
            assert!(w.s(zf, U256::from(1u8)).unwrap() < rate(0, zf, 3000) * (1.0 - 1e-3));
        }
    }

    #[test]
    fn elastic_no_liquidity() {
        let w = elastic_world(&[(240, 480, L)], 0);
        for zf in [true, false] {
            assert_eq!((w.q(zf, U256::from(1u8)), w.s(zf, U256::from(1u8))), (None, None));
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
        let top = v.iter().copied().filter(|&x| q(x).is_some()).max().unwrap_or(ONE);
        // the capacity edge: bisect the largest executing input between top and the next probes
        let (mut lo_, mut hi) = (top, top * U256::from(10u8));
        for _ in 0..200 {
            if hi - lo_ <= ONE.max(lo_ >> 40usize) {
                break;
            }
            let m = (lo_ + hi) / U256::from(2u8);
            if q(m).is_some() { lo_ = m } else { hi = m }
        }
        v.extend([lo_ - ONE.min(lo_), lo_, lo_ * U256::from(9u8) / U256::from(10u8), lo_ / U256::from(2u8), lo_ / U256::from(100u8)]);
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

    /// Exact swap vs the curve on every fixture, both directions, dust to beyond capacity; returns the worst ratio.
    fn fixtures(kind: Kind, floors: &[u32], wild: bool) -> f64 {
        let mut worst = 0f64;
        for (name, pos) in patterns() {
            let mut w = world(kind, &pos, &[]);
            for (&fl, k) in floors.iter().zip(0u32..) {
                // DSO configuration at the (zero) DSO address: base fee = the floor under test, at most the cached fee
                match kind {
                    Kind::V19 => {
                        w.m.put(Address::ZERO, U256::from(131072u32), cfgw(fl, 176, wild));
                        w.m.put(Address::ZERO, U256::from(131073u32), cfgw(fl, 176, wild));
                    }
                    Kind::Alg => {
                        w.m.put(Address::ZERO, U256::from(65536u32), cfgw(fl, 128, wild));
                        w.m.put(Address::ZERO, U256::from(65537u32), cfgw(fl, 128, wild));
                    }
                    _ => {}
                }
                for zf in [true, false] {
                    let c = curve_of(&w, zf);
                    let tag = format!("{kind:?} {name} zf {zf} floor {fl} #{k}");
                    let q = |x: U256| w.q(zf, x);
                    match c {
                        None => assert!(sweep_sizes(&q).iter().all(|&x| q(x).is_none()), "{tag}: None but something executes"),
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

    /// The supporting line (`line`) at a sweep of probe inputs bounds every executing output of every fixture, both ways,
    /// and is tight at its own input (worst ratio exact / line there reported).
    #[test]
    fn line_bounds_every_output() {
        let (mut tight, mut lines) = (f64::INFINITY, 0);
        for (name, pos) in patterns() {
            let w = world(Kind::Ramses, &pos, &[]);
            for zf in [true, false] {
                let (i, j) = if zf { (0, 1) } else { (1, 0) };
                let q = |x: U256| w.q(zf, x);
                let sizes: Vec<U256> = sweep_sizes(&q).into_iter().filter(|&x| q(x).is_some()).collect();
                for &x in sizes.iter().step_by(5) {
                    let Some((a, d)) = line(&w.p, &w.m, &w.pool, i, j, x) else { continue };
                    lines += 1;
                    for &z in &sizes {
                        let o = fup(q(z).unwrap());
                        let l = up(a + up(d * fup(z)));
                        assert!(o <= l, "{name} zf {zf}: line at {x} ({a:e} + {d:e} z) below the output {o:e} at {z}");
                    }
                    let (o, l) = (fdn(q(x).unwrap()), up(a + up(d * fup(x))));
                    if o >= 1e6 {
                        tight = tight.min(o / l);
                    }
                }
            }
        }
        assert!(lines > 100, "lines {lines}");
        println!("fork lines {lines}, worst exact / line at the probe (outputs of 1e6 units or more) {tight}");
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

    /// Far ranges and a cut walk (tick spacing 1). Two ranges: liquidity out to 40,000 ticks, six times deeper past
    /// 20,000 (79 words on: past the 64 a walk took until run 236), known to the price limit, so no tail. Over MAX_SEGS
    /// ranges: a tick every 64 out to 19,200, the liquidity L and 1.5 L by turns, cut at MAX_SEGS ranges with the tail
    /// after. In both the curve and the pieces bound every quote, those in the deeper range and past the cut included.
    #[test]
    fn far_ranges_and_a_cut_walk_are_bounded() {
        let world = |ticks: Vec<(i32, i128)>| {
            let (pool, mut m) = (pool(), Mem::default());
            let a = pool.address;
            m.or(a, RB, sqrt_at(0));
            m.or(a, RB + ONE, ONE);
            m.or(a, RB + ONE + ONE, u(3000));
            m.or(a, RB + U256::from(8u8), u(L));
            for (k, net) in ticks {
                m.or(a, mkey(k >> 8, RB + U256::from(10u8)), ONE << (k & 255) as usize);
                m.or(a, mkey(k, RB + U256::from(9u8)), u(net as u128) << 128usize);
            }
            W { p: Params { kind: Kind::Ramses, ts: 1, fee: 0, factory: Address::ZERO, dso: Address::ZERO, uni: (0, 0, 0, 0), lm: 0 }, m, pool, fee: [3000; 2], liq: L }
        };
        let two = world(vec![(-40_000, 6 * L as i128), (-20_000, -5 * (L as i128)), (20_000, 5 * L as i128), (40_000, -6 * (L as i128))]);
        let half = (L / 2) as i128;
        let many = world((1..=300).flat_map(|k| [(64 * k, if k % 2 == 1 { half } else { -half }), (-64 * k, if k % 2 == 1 { -half } else { half })]).collect());
        // (ranges the walk knows, whether it is cut, the output past which a quote is in the deeper range or past the cut:
        // the first range pays L (1 - 1.0001^-10000) at most, 48 ranges of 1.25 L on average (1 - 1.0001^-1536) of that)
        for (w, ranges, cut, far) in [(&two, 2, false, 0.64), (&many, MAX_SEGS, true, 0.2)] {
            let (mut n, mut past) = (0, 0);
            for zf in [true, false] {
                let (i, j) = if zf { (0, 1) } else { (1, 0) };
                let (segs, _, end, _) = path(&w.p, &w.m, &w.pool, i, j, None).unwrap();
                assert!(segs.len() == ranges && end.is_some() == cut, "{} ranges, cut {}", segs.len(), end.is_some());
                let (c, q) = (curve_of(w, zf).unwrap(), |x: U256| w.q(zf, x));
                let outs: Vec<(U256, U256)> = sweep_sizes(&q).into_iter().filter_map(|x| q(x).map(|y| (x, y))).collect();
                past += outs.iter().filter(|o| fdn(o.1) > far * L as f64).count();
                for held in [1, 6] {
                    let v = pieces(&w.p, &w.m, &w.pool, i, j, held).unwrap();
                    assert!(v.last().unwrap()[2].is_infinite() == cut && (cut || v.len() == 2));
                    for d in v.iter().flat_map(|p| [1.0, 0.999, 0.9, 0.5, 0.1, 1e-3].map(|f| p[0] * f)) {
                        let a = v.iter().map(|p| over(p, d)).sum::<f64>();
                        for &(x, y) in outs.iter().filter(|_| a.is_finite()) {
                            assert!(fup(y) <= ub(c, x) && fup(y) <= (a + d * fdn(x)) * (1.0 + 1e-12) + 1.0, "zf {zf} held {held}: out {y} at {x} above its bound");
                            n += 1;
                        }
                    }
                }
            }
            println!("{ranges} ranges, cut {cut}: {n} outputs under the curve and the pieces' lines, {past} of the quotes in the deeper range or past the cut");
            assert!(n > 1000 && past > 20);
        }
    }

    /// `pieces` on every fixture, both directions, 1, 2 and 6 ranges held: every executing output lies under the pieces'
    /// line of every slope tried (a + d z with a the sum of each piece's most over its own line, as the engine takes it),
    /// and the line through a piece's own rate is met to a ratio reported.
    #[test]
    fn pieces_bound_every_output() {
        let (mut n, mut tight, mut sets) = (0usize, 0f64, 0);
        for kind in [Kind::Ramses] {
            for (name, pos) in patterns() {
                let w = world(kind, &pos, &[]);
                for zf in [true, false] {
                    let (i, j) = if zf { (0, 1) } else { (1, 0) };
                    let q = |x: U256| w.q(zf, x);
                    let outs: Vec<(f64, f64)> = sweep_sizes(&q).into_iter().filter_map(|x| q(x).map(|y| (fdn(x), fup(y)))).collect();
                    for held in [1, 2, 6] {
                        let Some(v) = pieces(&w.p, &w.m, &w.pool, i, j, held) else {
                            assert!(curve_of(&w, zf).is_none(), "{kind:?} {name} zf {zf}: a curve without pieces");
                            continue;
                        };
                        sets += 1;
                        let cap = v.iter().map(|p| p[2]).sum::<f64>();
                        assert!(outs.iter().all(|&(_, y)| y <= cap * (1.0 + 1e-12) + 1.0), "{kind:?} {name} zf {zf} held {held}: an output above the caps of {v:?}");
                        let slopes: Vec<f64> = v.iter().flat_map(|p| [1.0, 0.999, 0.9, 0.5, 0.1, 1e-3, 1e-6].map(|f| p[0] * f)).collect();
                        for d in slopes {
                            let a = v.iter().map(|p| over(p, d)).sum::<f64>();
                            if !a.is_finite() {
                                continue;
                            }
                            for &(x, y) in &outs {
                                let l = a + d * x;
                                assert!(y <= l * (1.0 + 1e-12) + 1.0, "{kind:?} {name} zf {zf} held {held}: out {y:e} at {x:e} above the line {a:e} + {d:e} z of {v:?}");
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
        assert!(sets > 60 && n > 100_000, "sets {sets} checks {n}");
        println!("fork pieces: {sets} sets, {n} outputs under their lines, closest ratio {tight}");
    }

    #[test]
    fn curve_ramses_family_fixtures() {
        let w = fixtures(Kind::Ramses, &[0], false);
        println!("ramses fixtures worst ratio {w}");
    }

    #[test]
    fn curve_v19_fixtures() {
        let w = (fixtures(Kind::V19, &[2000, 1500], false), fixtures(Kind::V19, &[2000], true));
        println!("v19 fixtures worst ratio {w:?}");
    }

    #[test]
    fn curve_alg_fixtures() {
        let w = (fixtures(Kind::Alg, &[2000, 1000], false), fixtures(Kind::Alg, &[2000], true));
        println!("alg fixtures worst ratio {w:?}");
    }

    /// Integral 1.0 limit orders at tick nodes: the walk stops before the first order and the tail is the order-rate line.
    #[test]
    fn curve_alg_limit_orders() {
        let (mut worst, mut lines) = (0f64, 0);
        for sell in [10u128.pow(30), 10u128.pow(15), 1000] {
            for (pos, ords) in [
                (vec![(-120, 120, L), (-240, -120, 2 * L), (120, 240, 3 * L)], vec![(-120, sell), (120, sell)]),
                (vec![(-480, -240, L), (240, 480, L)], vec![(-120, sell), (120, sell)]),
                (vec![(-120, 120, L)], vec![(60, sell), (-60, sell), (120, sell)]),
                (vec![(-120, 120, L)], vec![(0, sell)]),
            ] {
                let mut w = world(Kind::Alg, &pos, &ords);
                w.m.put(Address::ZERO, U256::from(65536u32), cfgw(2000, 128, false));
                w.m.put(Address::ZERO, U256::from(65537u32), cfgw(2000, 128, false));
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
        println!("alg orders worst ratio {worst} ({lines} line curves)");
    }

    /// An exact fixture whose Algebra-Integral-1.0 tail would be wrong with the half-fee line: input 100000, fee 60000, order 97000.
    #[test]
    fn curve_order_counterexamples() {
        let ps = muldiv(Q96, Q96, Q96).unwrap();
        let c = envelope(true, 60_000, &[], Some(Q96), Tail::Orders(ps)).unwrap();
        assert!(97_083.0 <= ub(c, U256::from(100_000u32)), "full order pays 97083 for 100000");
        assert!(97_000.0 * (1.0 + 0.03) > ub(c, U256::from(100_000u32)) * 0.99);
        // reverse: the encoded-price order pays Q for one unit: tick -660000
        let s = U256::from(369724490438560u64);
        let ps = muldiv(s, s, Q96).unwrap();
        assert_eq!(ps, ONE);
        let c = envelope(false, 0, &[], Some(s), Tail::Orders(ps)).unwrap();
        assert!(fup(Q96) <= ub(c, ONE), "{c:?}");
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
    fn curve_forks_vectors() {
        let rows = vectors("forks_vectors.jsonl.gz");
        if rows.is_empty() {
            println!("vectors not found: skipped");
            return;
        }
        let (mut worst, mut n) = (0f64, 0);
        for v in &rows {
            let zf = v["zf"].as_bool().unwrap();
            let segs: Vec<_> = v["segments"].as_array().unwrap().iter().map(|s| (u256_of(&s[0]), u256_of(&s[1]), u256_of(&s[2]))).collect();
            let (end, x, out) = (u256_of(&v["end"]), u256_of(&v["input"]), u256_of(&v["out"]));
            let fam = v["family"].as_str().unwrap();
            for fmin in [v["fee"].as_u64().unwrap() as u32, 0] {
                for tail in [Tail::Line, Tail::Finite] {
                    // the legacy V19 (Algebra) pools are given no liquidity ceiling by the proof
                    if matches!(tail, Tail::Finite) && fam == "LegacyV19" {
                        continue;
                    }
                    let c = envelope(zf, fmin, &segs, Some(end), tail).expect("a curve");
                    worst = worst.max(within(&format!("{fam} {v}"), c, x, out));
                    n += 1;
                }
            }
        }
        println!("forks vectors: {n} bound checks over {} rows, worst ratio {worst}", rows.len());
    }

    /// The order-kernel vectors: out <= r (ain + fa) with r the encoded order-rate line at the order's price.
    #[test]
    fn curve_order_kernel_vectors() {
        let (mut worst, mut n) = (0f64, 0);
        for file in ["i10_forks_vectors.jsonl.gz", "i10_vectors.jsonl.gz"] {
            for v in vectors(file) {
                if v.get("ain").is_none() {
                    continue;
                }
                let (zf, h) = (v["zf"].as_bool().unwrap(), v["fee"].as_u64().unwrap() as u32);
                let (s, charged, out) = (u256_of(&v["sqrt"]), u256_of(&v["ain"]) + u256_of(&v["fa"]), u256_of(&v["output"]));
                let ps = muldiv(s, s, Q96).unwrap();
                // the pool passes floor(base fee / 2) as the order fee h: base fee 2h
                let c = envelope(zf, 2 * h, &[], Some(s), Tail::Orders(ps)).expect("a curve");
                worst = worst.max(within(&format!("order kernel {v}"), c, charged, out));
                n += 1;
            }
        }
        println!("order kernel vectors: {n} checks, worst ratio {worst}");
    }

    /// Unsupported or unsafe states give no curve.
    #[test]
    fn curve_none_cases() {
        let pos = [(-120, 120, L)];
        let p = pool();
        let mut w = world(Kind::Ramses, &pos, &[]);
        assert!(curve_of(&w, true).is_some());
        assert!(curve(&w.p, &w.m, &p, 0, 0).is_none() && curve(&w.p, &w.m, &p, 0, 2).is_none());
        // locked pool
        w.m.put(p.address, RB + ONE, U256::ZERO);
        assert!(curve_of(&w, true).is_none() && curve_of(&w, false).is_none());
        // price at its limit
        let mut w = world(Kind::Ramses, &pos, &[]);
        w.m.put(p.address, RB, lim(true));
        assert!(curve_of(&w, true).is_none());
        // kinds without a proof
        let e = elastic_world(&[(-240, 240, L)], 1_000_000);
        assert!(curve_of(&e, true).is_none() && curve_of(&e, false).is_none());
        let mut s = world(Kind::Ramses, &pos, &[]);
        s.p.kind = Kind::Slip;
        assert!(curve_of(&s, true).is_none());
        // a Pancake LM pool (callbacks not ported)
        let mut u = world(Kind::Ramses, &pos, &[]);
        u.p.lm = 65544;
        u.m.put(p.address, U256::from(65544u32), U256::from(5u8));
        assert!(curve_of(&u, true).is_none());
        // no liquidity at all: a complete known walk to the limit that pays nothing is no curve
        let d = world(Kind::Ramses, &[], &[]);
        assert!(curve_of(&d, true).is_none() && curve_of(&d, false).is_none());
        // an invalid fee configuration (alphas without gammas), and a fee floor below the cached one
        let mut a = world(Kind::V19, &pos, &[]);
        a.m.put(Address::ZERO, U256::from(131072u32), U256::from(2900u32) | U256::from(2000u32) << 176usize);
        assert!(curve_of(&a, true).is_none());
        a.m.put(Address::ZERO, U256::from(131072u32), U256::from(100u32) << 176usize);
        let lo_fee = curve_of(&a, true).unwrap();
        a.m.put(Address::ZERO, U256::from(131072u32), U256::from(3000u32) << 176usize);
        assert!(curve_of(&a, true).unwrap().1 < lo_fee.1, "a lower floor retains more: a larger rate");
    }

    /// A Dromos pool at tick 0 holding `l` between ticks -6000 and 6000, its hook charging `fee` (its base, nothing
    /// dynamic: no observations), with no MEV tax module.
    fn slip_world(l: u128, fee: u32) -> W {
        let (pool, mut m) = (pool(), Mem::default());
        let (a, hook) = (pool.address, Address::repeat_byte(0xaa));
        m.put(a, U256::from(6u8), sqrt_at(0) | ONE << 232usize);
        m.put(a, U256::from(13u8), u(l));
        for (k, net) in [(-6000i32, l as i128), (6000, -(l as i128))] {
            m.or(a, mkey((k / 60) >> 8, U256::from(15u8)), ONE << ((k / 60) & 255) as usize);
            m.or(a, mkey(k, U256::from(14u8)), u(net as u128) << 128usize);
        }
        m.put(hook, U256::from(2u8), u(600));
        m.put(hook, akey(a, U256::from(3u8)), u(fee as u128) | u(50_000) << 24usize | ONE << 48usize);
        W { p: Params { kind: Kind::Slip, ts: 60, fee: 0, factory: Address::repeat_byte(0xfa), dso: hook, uni: (15, 0, 0, 0), lm: 0 }, m, pool, fee: [fee; 2], liq: l }
    }

    /// E13's reading of a real output: it shows the floor only where the pool charged it (never for a lower fee, whatever
    /// the size), and does show it for the floor's own fee once a pip of fee moves the output. The review's case of
    /// 2026-11-10 (USDC to WETH at 3000, liquidity 1e18, 100 and 400 units in: one output for every fee from 1 to 2500)
    /// shows nothing.
    #[test]
    fn a_real_output_shows_the_fee_floor_or_nothing() {
        let out = |w: &W, zf: bool, x: U256, fee: u32| walk(&w.p, &w.m, w.pool.address, zf, x, false, fee, slot(&w.m, w.pool.address, U256::from(6u8))).map(|f| f.out);
        let shown = |w: &W, zf: bool, x: U256, y: U256| floor_shown(&w.p, &w.m, &w.pool, !zf as usize, zf as usize, x, y);
        let mut rng = 0x9e3779b97f4a7c15u64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let (mut cases, mut seen, mut large) = (0u32, 0u32, [0u32; 2]);
        for _ in 0..4000 {
            let (l, floor) = (10u128.pow(8 + (next() % 19) as u32) * (1 + next() as u128 % 9), 1 + (next() % 50_000) as u32);
            let (w, zf) = (slip_world(l, floor), next() % 2 == 0);
            assert_eq!(slip_floor(&w.p, &w.m, w.pool.address, &|| slot(&w.m, w.pool.address, U256::from(6u8))), Some(floor));
            let x = U256::from(10u8).pow(U256::from(next() % 22)) * U256::from(1 + next() % 9);
            // what a pool charging `real` pays: under the floor by a pip, by much, at it, above it
            for real in [floor - 1, (next() % floor as u64) as u32, floor, floor + (next() % 3000) as u32] {
                let Some(y) = out(&w, zf, x, real) else { continue };
                cases += 1;
                match shown(&w, zf, x, y) {
                    Some(true) => {
                        assert!(real >= floor, "a fee of {real} under the floor {floor} was taken for it: l {l} x {x} y {y}");
                        seen += 1;
                    }
                    _ => assert!(real < floor || out(&w, zf, x, floor - 1) == Some(y), "the floor {floor} not shown though a pip moves the output: l {l} x {x}"),
                }
                if real == floor && x >= U256::from(1_000_000u32) && y >= U256::from(1_000_000u32) {
                    large[0] += 1;
                    large[1] += (shown(&w, zf, x, y) == Some(true)) as u32;
                }
            }
        }
        println!("fee floor shown: {cases} outputs, {seen} show it, none under it; at the floor with 10^6 units each way {} of {}", large[1], large[0]);
        assert!(seen > 1000 && large[1] * 100 >= large[0] * 99);
        // the review's case: token0 6 decimals, token1 18, price 3000 (tick ~ 356100), fee floor 100 against a real 2400
        let mut w = slip_world(10u128.pow(18), 100);
        w.m.put(w.pool.address, U256::from(6u8), sqrt_at(356_100) | ONE << 232usize | t24(356_100) << 160usize);
        for x in [100u64, 400] {
            let y = out(&w, true, U256::from(x), 2400).unwrap();
            assert_eq!(out(&w, true, U256::from(x), 100), Some(y));
            assert_eq!(shown(&w, true, U256::from(x), y), Some(false));
        }
        let x = U256::from(4_000_000u64);
        assert_eq!(shown(&w, true, x, out(&w, true, x, 100).unwrap()), Some(true));
        assert_eq!(shown(&w, true, x, out(&w, true, x, 99).unwrap()), Some(false));
        // no floor above 0: nothing to show
        let z = slip_world(10u128.pow(18), 0);
        assert_eq!(slip_floor(&z.p, &z.m, z.pool.address, &|| slot(&z.m, z.pool.address, U256::from(6u8))), Some(0));
        assert_eq!(shown(&z, true, U256::from(5u8), ONE), Some(true));
    }

    /// The Moebius tail (kinds with the uint128 ceiling) is strictly tighter than the line and reaches a finite capacity.
    #[test]
    fn curve_finite_tail_beats_line() {
        let s = sqrt_at(-60);
        let segs = [(Q96, s, u(L))];
        let (fin, line) = (envelope(true, 3000, &segs, Some(s), Tail::Finite).unwrap(), envelope(true, 3000, &segs, Some(s), Tail::Line).unwrap());
        assert!(fin.2 > 0.0 && fin.3.is_finite() && line.2 == 0.0 && line.3.is_infinite());
        assert!(ub(fin, U256::from(10u8).pow(U256::from(30u8))) < ub(line, U256::from(10u8).pow(U256::from(30u8))));
    }
}
