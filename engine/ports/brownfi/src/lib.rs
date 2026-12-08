use alloy_primitives::{Address, B256, U256, address, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: a recorded fixture.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view)
    /// Execute a configured source getter as the price oracle at this block.
    fn oracle_call(&self, _from: Address, _to: Address, _data: &[u8]) -> Option<Vec<u8>> { None }
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

/// `address` is the BrownFiV3Pair, `tokens` = [token0, token1]; `hub` and `id` are unused.
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

type U512 = Uint<512, 8>;

/// The code this port reproduces: the factory's price oracle and pair config, the Pyth adapter (ERC-1967 proxy) it
/// reads, and the Pyth contract behind it. Anything else configured there gives None.
const ORACLE: Address = address!("aa9c30cafa3f2e58f12f43bb25c6834460df3a0c");
// This registered oracle-priced source exposes the same slot0()/liquidity() interface the
// BrownFi oracle uses. A pinned zero-window read needs only those two authoritative values.
const EXTERNAL_SOURCE: Address = address!("bce89ecb8dacffb22cc28361084c5f8d2e9394e4");
const CONFIG: Address = address!("d3f729d909a7e84669a35c3f25b37b4ac3487784");
const ADAPTER: Address = address!("8678b0c38edaf88e8613b49fee67b3d81175e7f6");
const ADAPTER_IMPL: Address = address!("27a1b89d60956af2118250b7941ab64a2a3ac977");
const PYTH: Address = address!("a80258eea4ba0865610eb239045737d08929c40b");
const PYTH_IMPL: Address = address!("797691c82093fe9efad6ceacb1fc3080c2a4f85a");
const IMPL: U256 = uint!(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc_U256);
const E8: U256 = uint!(100000000_U256);
const Q64: U256 = uint!(0x10000000000000000_U256);
const Q96: U256 = uint!(0x1000000000000000000000000_U256);
const Q192: U256 = uint!(0x1000000000000000000000000000000000000000000000000_U256);
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const CHAIN: u64 = 4663;
/// The price store's code -> width table (a pushed price carries two 8-bit codes; the first must map to at most the
/// oracle pool's limit).
const WIDTH: [u16; 256] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 16, 18, 20, 22,
    24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54,
    56, 58, 60, 62, 64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 84, 86,
    88, 90, 92, 94, 96, 98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 118,
    123, 128, 133, 138, 143, 148, 153, 158, 163, 168, 173, 178, 183, 188, 193, 198,
    203, 208, 213, 218, 223, 228, 233, 238, 243, 248, 253, 258, 263, 268, 273, 278,
    283, 288, 293, 298, 303, 308, 313, 318, 323, 328, 333, 338, 343, 348, 353, 358,
    363, 368, 373, 378, 383, 388, 393, 398, 403, 408, 413, 418, 423, 428, 433, 438,
    448, 458, 468, 478, 488, 498, 508, 518, 528, 538, 548, 558, 568, 578, 588, 598,
    608, 618, 628, 638, 648, 658, 668, 678, 688, 698, 708, 718, 728, 738, 748, 758,
    768, 778, 788, 798, 808, 818, 828, 838, 848, 858, 868, 878, 888, 898, 908, 918,
    928, 938, 948, 958, 968, 978, 988, 998, 1008, 1018, 1028, 1038, 1048, 1058, 1068, 1078,
    1228, 1378, 1528, 1678, 1828, 1978, 2128, 2278, 2428, 2578, 2728, 2878, 3028, 3178, 3328, 3478,
    3628, 3778, 3928, 4078, 4228, 4378, 4528, 4678, 4828, 4978, 5128, 5278, 5428, 5578, 5728, 5878,
    6028, 6178, 6328, 6478, 6628, 6778, 6928, 7078, 7228, 7378, 7528, 7678, 7828, 7978, 8128, 8278,
    8428, 8578, 8728, 8878, 9028, 9178, 9328, 9478, 9628, 9778, 9928, 10000, 10000, 10000, 10000, 10000,
];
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

fn field(w: U256, at: usize, bits: usize) -> U256 {
    (w >> at) & mask(bits)
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn au(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn ad(x: U256) -> Address {
    Address::from_slice(&x.to_be_bytes::<32>()[12..])
}

fn mapkey(k: U256, slot: U256) -> U256 {
    U256::from_be_bytes(keccak256([k.to_be_bytes::<32>(), slot.to_be_bytes::<32>()].concat()).0)
}

/// First element of a dynamic storage array whose length word is at `slot`.
fn data(slot: U256) -> U256 {
    U256::from_be_bytes(keccak256(slot.to_be_bytes::<32>()).0)
}

/// FullMath.mulDiv (None where it reverts).
fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / U512::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    if (a.widening_mul::<256, 4, 512, 8>(b) % U512::from(d)).is_zero() { Some(r) } else { r.checked_add(U256::ONE) }
}

fn pow10(n: u8) -> U256 {
    U256::from(10u8).pow(U256::from(n))
}

/// Amount in a token's decimals -> the canonical 18-decimal unit (checked).
fn to18(x: U256, d: u8) -> Option<U256> {
    if d <= 18 { x.checked_mul(pow10(18 - d)) } else { Some(x / pow10(d - 18)) }
}

/// TickMath.getSqrtRatioAtTick.
fn sqrt_at(tick: i32) -> U256 {
    let a = tick.unsigned_abs();
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { U256::ONE << 128usize };
    for (i, c) in K.iter().enumerate() {
        if a & (2 << i) != 0 {
            r = (r * c) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    (r >> 32usize) + U256::from(!(r & mask(32)).is_zero() as u8)
}

/// Uniswap V3 observation (`observations[i]` at pool slot 8 + i).
#[derive(Clone, Copy)]
struct Obs {
    ts: u32,
    tc: i64,
    spl: U256,
    init: bool,
}

fn i56(x: i128) -> i64 {
    ((x << 72) >> 72) as i64
}

fn obs(s: &dyn State, pool: Address, i: u64) -> Obs {
    let w = rd(s, pool, U256::from(8u64 + i));
    let tc = field(w, 32, 56).to::<u64>();
    Obs { ts: field(w, 0, 32).to(), tc: i56(tc as i128), spl: field(w, 88, 160), init: w.bit(248) }
}

fn transform(o: Obs, t: u32, tick: i32, liq: U256) -> Obs {
    let delta = t.wrapping_sub(o.ts);
    let l = if liq.is_zero() { U256::ONE } else { liq };
    Obs {
        ts: t,
        tc: i56(o.tc as i128 + tick as i128 * delta as i128),
        spl: (o.spl + (U256::from(delta) << 128usize) / l) & mask(160),
        init: true,
    }
}

fn lte(time: u32, a: u32, b: u32) -> bool {
    if a <= time && b <= time {
        return a <= b;
    }
    let adj = |x: u32| if x > time { x as u64 } else { x as u64 + (1 << 32) };
    adj(a) <= adj(b)
}

/// UniswapV3Pool slot0 and liquidity, read from storage.
#[derive(Clone, Copy)]
struct V3 {
    sqrt: U256,
    tick: i32,
    index: u64,
    card: u64,
    liq: U256,
}

fn v3(s: &dyn State, pool: Address) -> V3 {
    let w = rd(s, pool, U256::ZERO);
    let t = field(w, 160, 24).to::<u32>();
    V3 {
        sqrt: field(w, 0, 160),
        tick: ((t << 8) as i32) >> 8,
        index: field(w, 184, 16).to(),
        card: field(w, 200, 16).to(),
        liq: rd(s, pool, U256::from(4u8)) & mask(128),
    }
}

/// Oracle.observeSingle; None where the pool's observe reverts ('I', 'OLD').
fn observe(s: &dyn State, pool: Address, p: &V3, time: u32, ago: u32) -> Option<(i64, U256)> {
    if p.card == 0 {
        return None;
    }
    let last = obs(s, pool, p.index);
    if ago == 0 {
        let o = if last.ts != time { transform(last, time, p.tick, p.liq) } else { last };
        return Some((o.tc, o.spl));
    }
    let target = time.wrapping_sub(ago);
    let (b, a) = if lte(time, last.ts, target) {
        if last.ts == target {
            return Some((last.tc, last.spl));
        }
        (last, transform(last, target, p.tick, p.liq))
    } else {
        let mut old = obs(s, pool, (p.index + 1) % p.card);
        if !old.init {
            old = obs(s, pool, 0);
        }
        if !lte(time, old.ts, target) {
            return None;
        }
        let (mut l, mut r) = ((p.index + 1) % p.card, (p.index + 1) % p.card + p.card - 1);
        let mut found = None;
        for _ in 0..128 {
            let i = (l + r) / 2;
            let b = obs(s, pool, i % p.card);
            if !b.init {
                l = i + 1;
                continue;
            }
            let a = obs(s, pool, (i + 1) % p.card);
            let after = lte(time, b.ts, target);
            if after && lte(time, target, a.ts) {
                found = Some((b, a));
                break;
            }
            if after { l = i + 1 } else { r = i.checked_sub(1)? }
        }
        found?
    };
    if target == b.ts {
        return Some((b.tc, b.spl));
    }
    if target == a.ts {
        return Some((a.tc, a.spl));
    }
    let span = a.ts.wrapping_sub(b.ts);
    let dt = target.wrapping_sub(b.ts);
    let tc = i56(b.tc as i128 + i56((i56(a.tc as i128 - b.tc as i128) / span as i64) as i128 * dt as i128) as i128);
    let dspl = (a.spl.wrapping_sub(b.spl)) & mask(160);
    Some((tc, (b.spl + ((dspl * U256::from(dt)) / U256::from(span) & mask(160))) & mask(160)))
}

/// What the oracle reads of one AMM pool: (twap sqrt price, harmonic-mean liquidity, spot sqrt price, liquidity).
struct Rd {
    st: U256,
    hml: U256,
    ss: U256,
    l: U256,
}

/// The guard pool of an oracle-priced pool: its TWAP over `twap` seconds, as (mean tick, harmonic-mean liquidity Q128).
fn guard(s: &dyn State, pool: Address, twap: u32) -> Option<(i32, U256)> {
    let p = v3(s, pool);
    let time = s.timestamp() as u32;
    let ((tc0, spl0), (tc1, spl1)) = (observe(s, pool, &p, time, twap)?, observe(s, pool, &p, time, 0)?);
    let delta = i56(tc1 as i128 - tc0 as i128);
    let mut t = delta / twap as i64;
    if delta < 0 && delta % twap as i64 != 0 {
        t -= 1;
    }
    let d = spl1.wrapping_sub(spl0) & mask(160);
    (!d.is_zero() && t.unsigned_abs() <= MAX_TICK as u64).then_some(())?;
    Some((t as i32, muldiv(U256::from(twap), U256::ONE << 128usize, d)?))
}

/// slot0().sqrtPriceX96 and liquidity() of an oracle-priced pool: the pushed price (store word: 5-bit exponent and
/// 27-bit mantissa at bits 224.., width codes at 216 and 208, millisecond time at 8..64) as a V3 price, and a fixed
/// depth over 2·sqrtPrice. Both are 0 (the BrownFi oracle then skips the pool) when the pushed price is zero, older
/// than the pool's max age, too wide, or more than its limit away from the guard pool's TWAP. None on a configuration
/// or branch this port does not model.
fn op_read(s: &dyn State, pool: Address, op: &Op, v3s: &[Address]) -> Option<(U256, U256)> {
    let (depth, cfg) = (rd(s, pool, U256::ONE), rd(s, pool, U256::from(2u8)));
    let (max_age, width, dev_max) = (field(cfg, 0, 32), field(cfg, 32, 16), field(cfg, 56, 24));
    if depth.is_zero()
        || !(cfg >> 80usize).is_zero()
        || max_age.is_zero()
        || field(cfg, 48, 8).is_zero()
        || dev_max.is_zero()
        || rd(s, pool, U256::from(4u8)) != U256::ONE
    {
        return None;
    }
    let key = op.key;
    if field(key, 16, 80) != U256::from(CHAIN) || field(key, 0, 8) >= U256::from(4u8) || (key >> 96usize).is_zero() {
        return None;
    }
    let w = rd(s, op.store, ((key >> 96usize) << 96usize) | field(key, 8, 8));
    let price = (field(w, 224, 27) << field(w, 251, 5).to::<usize>()) & mask(64);
    let (code, ms) = (field(w, 216, 8).to::<usize>(), field(w, 8, 56));
    let now = U256::from(s.timestamp());
    let t = ms / U256::from(1000u16);
    let none = Some((U256::ZERO, U256::ZERO));
    let stale = t > now || now - t > max_age;
    if price.is_zero() || ms.is_zero() || code == 255 || U256::from(WIDTH[code]) > width || stale {
        return none;
    }
    if !rd(s, op.store, mapkey(key, U256::ONE)).is_zero() {
        return None;
    }
    let (d0, d1) = (pow10(op.dec.0), pow10(op.dec.1));
    let ratio = muldiv(price, d1 << 128usize, op.scale.checked_mul(d0)?)?;
    let sq = ratio.root(2) << 32usize;
    if ratio.is_zero() || sq < MIN_SQRT || sq >= MAX_SQRT {
        return None;
    }
    let g = data(U256::from(4u8));
    let (g0, g1) = (rd(s, pool, g), rd(s, pool, g + U256::ONE));
    let (gp, twap) = (ad(g0), field(g0, 160, 32).to::<u32>());
    if twap == 0 || !v3s.contains(&gp) {
        return None;
    }
    let (tick, hml) = guard(s, gp, twap)?;
    if hml > mask(128) || hml < g1 {
        return None;
    }
    let tp = muldiv(muldiv(sqrt_at(tick), sqrt_at(tick), Q64)?, op.scale.checked_mul(d0)?, d1 << 128usize)?;
    if tp.is_zero() {
        return None;
    }
    if muldiv_up(if price > tp { price - tp } else { tp - price }, U256::from(10000u16), tp)? > dev_max {
        return none;
    }
    let l = muldiv(depth, Q96, sq << 1usize)?;
    (!l.is_zero() && l <= mask(128)).then_some((sq, l))
}

/// Ok(None) = the oracle skips the source (its observe reverted); Err(()) = the oracle reverts (or a source this
/// port does not model).
fn read(s: &dyn State, pp: &Params, pair: Address, pool: Address) -> Result<Option<Rd>, ()> {
    let twap: u64 = field(rd(s, ORACLE, mapkey(au(pool), mapkey(au(pair), U256::from(3u8)))), 0, 32).to();
    if let Some((_, op)) = pp.ops.iter().find(|o| o.0 == pool) {
        let (sq, l) = (twap == 0).then(|| op_read(s, pool, op, &pp.v3)).flatten().ok_or(())?;
        return Ok(Some(Rd { st: sq, hml: l, ss: sq, l }));
    }
    if !pp.v3.contains(&pool) {
        if pp.external_spot && pool == EXTERNAL_SOURCE && twap == 0 {
            let slot = s.oracle_call(ORACLE, pool, &[0x38, 0x50, 0xc7, 0xbd]).ok_or(())?;
            let liquidity = s.oracle_call(ORACLE, pool, &[0x1a, 0x68, 0x65, 0x02]).ok_or(())?;
            if slot.len() != 224 || liquidity.len() != 32 { return Err(()); }
            let sqrt = word(&slot, 0).ok_or(())?;
            let l = word(&liquidity, 0).ok_or(())?;
            if sqrt > mask(160) || l > mask(128) { return Err(()); }
            return Ok(Some(Rd { st: sqrt, hml: l, ss: sqrt, l }));
        }
        return Err(());
    }
    let p = v3(s, pool);
    if twap == 0 {
        return Ok(Some(Rd { st: p.sqrt, hml: p.liq, ss: p.sqrt, l: p.liq }));
    }
    let window = twap * 30;
    if window > u32::MAX as u64 {
        return Err(());
    }
    let window = window.min(9000) as u32;
    let time = s.timestamp() as u32;
    let (Some((tc0, _)), Some((_, spl1)), Some((tc2, spl2))) =
        (observe(s, pool, &p, time, twap as u32), observe(s, pool, &p, time, window), observe(s, pool, &p, time, 0))
    else {
        return Ok(None);
    };
    let delta = i56(tc2 as i128 - tc0 as i128);
    let mut t = delta / twap as i64;
    if delta < 0 && delta % twap as i64 != 0 {
        t -= 1;
    }
    let tick = ((t as i32) << 8) >> 8;
    if tick.unsigned_abs() > MAX_TICK as u32 {
        return Err(());
    }
    let d = spl2.wrapping_sub(spl1) & mask(160);
    let hml = if d.is_zero() { U256::ZERO } else { (U256::from(window) * mask(160) / (d << 32usize)) & mask(128) };
    Ok(Some(Rd { st: sqrt_at(tick), hml, ss: p.sqrt, l: p.liq }))
}

/// Pool info the oracle keeps for each pool (slot 7 mapping): token decimals.
fn decimals(s: &dyn State, pool: Address) -> (u8, u8) {
    let w = rd(s, ORACLE, mapkey(au(pool), U256::from(7u8)) + U256::ONE);
    (field(w, 160, 8).to(), field(w, 168, 8).to())
}

/// token1 per token0 in 18-decimal units, Q96.
fn price18(sqrt: U256, (d0, d1): (u8, u8)) -> Option<U256> {
    let p = muldiv(sqrt, sqrt, Q96)?;
    if d0 > d1 { p.checked_mul(pow10(d0 - d1)) } else { Some(p / pow10(d1 - d0)) }
}

/// Price along the direction (`fwd`: token0 -> token1), 0 when the price is 0.
fn orient(p: U256, fwd: bool) -> U256 {
    if p.is_zero() || fwd { p } else { Q192 / p }
}

/// Both virtual reserves of a range (18-decimal units).
fn reserves(l: U256, sqrt: U256, (d0, d1): (u8, u8)) -> Option<Option<(U256, U256)>> {
    if l.is_zero() || sqrt.is_zero() {
        return Some(None);
    }
    Some(Some((to18(muldiv(l, Q96, sqrt)?, d0)?, to18(muldiv(l, sqrt, Q96)?, d1)?)))
}

/// Depth of a range valued in the output token of the direction (`fwd`: token1).
fn depth(l: U256, sqrt: U256, p: U256, dec: (u8, u8), fwd: bool) -> Option<U256> {
    let Some((x, y)) = reserves(l, sqrt, dec)? else { return Some(U256::ZERO) };
    if fwd { muldiv(x, p, Q96)?.checked_add(y) } else { x.checked_add(muldiv(y, orient(p, false), Q96)?) }
}

/// Depth of the second hop of a route valued in the route's input token, through the first hop's price `p1`.
fn depth2(l: U256, sqrt: U256, p2: U256, dec: (u8, u8), fwd: bool, p1: U256) -> Option<U256> {
    let Some((x, y)) = reserves(l, sqrt, dec)? else { return Some(U256::ZERO) };
    if fwd {
        let rp = muldiv(p1, p2, Q96)?;
        if rp.is_zero() {
            return None;
        }
        muldiv(x, Q96, p1)?.checked_add(muldiv(y, Q192 / rp, Q96)?)
    } else {
        muldiv(x, muldiv(p2, Q96, p1)?, Q96)?.checked_add(muldiv(y, Q96, p1)?)
    }
}

/// One direct pool: Some((price Q96, depth in quote units)) or zeros when skipped.
fn direct(s: &dyn State, pp: &Params, pair: Address, pool: Address, thr: U256) -> Option<(U256, U256)> {
    let Some(r) = read(s, pp, pair, pool).ok()? else { return Some((U256::ZERO, U256::ZERO)) };
    if r.st.is_zero() {
        return Some((U256::ZERO, U256::ZERO));
    }
    let dec = decimals(s, pool);
    let fwd = !(rd(s, ORACLE, mapkey(au(pool), mapkey(au(pair), U256::from(2u8)))) & mask(8)).is_zero();
    let (ps, pt) = (price18(r.ss, dec)?, price18(r.st, dec)?);
    let d = depth(r.l, r.ss, ps, dec, fwd)?.min(depth(r.hml, r.st, pt, dec, fwd)?);
    if !thr.is_zero() && d < thr {
        return Some((U256::ZERO, U256::ZERO));
    }
    Some((orient(pt, fwd), d))
}

/// One two-hop route: Some((price Q96, depth in quote units)) or zeros when skipped.
fn route(s: &dyn State, pp: &Params, pair: Address, w0: U256, w1: U256, thr: U256) -> Option<(U256, U256)> {
    let zero = Some((U256::ZERO, U256::ZERO));
    let (pool1, f1, pool2, f2) = (ad(w0), !field(w0, 160, 8).is_zero(), ad(w1), !field(w1, 160, 8).is_zero());
    let Some(r1) = read(s, pp, pair, pool1).ok()? else { return zero };
    if r1.st.is_zero() {
        return zero;
    }
    let dec1 = decimals(s, pool1);
    let (ps1, pt1) = (price18(r1.ss, dec1)?, price18(r1.st, dec1)?);
    let (qt1, qs1) = (orient(pt1, f1), orient(ps1, f1));
    if qt1.is_zero() || qs1.is_zero() {
        return zero;
    }
    let ds = muldiv(depth(r1.l, r1.ss, ps1, dec1, f1)?, Q96, qs1)?;
    let dt = muldiv(depth(r1.hml, r1.st, pt1, dec1, f1)?, Q96, qt1)?;
    let d1 = ds.min(dt);
    if !thr.is_zero() && d1 < thr {
        return zero;
    }
    let Some(r2) = read(s, pp, pair, pool2).ok()? else { return zero };
    if r2.st.is_zero() {
        return zero;
    }
    let dec2 = decimals(s, pool2);
    let (ps2, pt2) = (price18(r2.ss, dec2)?, price18(r2.st, dec2)?);
    let d2 = depth2(r2.l, r2.ss, ps2, dec2, f2, qs1)?.min(depth2(r2.hml, r2.st, pt2, dec2, f2, qt1)?);
    if !thr.is_zero() && d2 < thr {
        return zero;
    }
    let qt2 = orient(pt2, f2);
    if qt2.is_zero() {
        return zero;
    }
    let rp = muldiv(qt1, qt2, Q96)?;
    Some((rp, muldiv(d1.min(d2), rp, Q96)?))
}

/// The oracle's AMM price (base in quote, Q64): depth-weighted mean of every source that passes; 0 when none does.
fn amm(s: &dyn State, pair: Address, p: &Params) -> Option<U256> {
    let (mut avg, mut tot) = (U256::ZERO, U256::ZERO);
    let mut add = |price: U256, d: U256| -> Option<()> {
        if price.is_zero() || d.is_zero() {
            return Some(());
        }
        let price = price >> 32usize;
        let n = tot.checked_add(d)?;
        avg = if tot.is_zero() {
            price
        } else if price >= avg {
            avg.checked_add(muldiv(price - avg, d, n)?)?
        } else {
            avg.checked_sub(muldiv_up(avg - price, d, n)?)?
        };
        tot = n;
        Some(())
    };
    let pk = au(pair);
    let thr = rd(s, ORACLE, mapkey(pk, U256::from(4u8)));
    let n: u64 = rd(s, ORACLE, mapkey(pk, U256::ONE)).try_into().ok()?;
    let base = data(mapkey(pk, U256::ONE));
    for i in 0..n {
        let (price, d) = direct(s, p, pair, ad(rd(s, ORACLE, base + U256::from(i))), thr)?;
        add(price, d)?;
    }
    let m: u64 = rd(s, ORACLE, mapkey(pk, U256::from(6u8))).try_into().ok()?;
    if m > 0 {
        let thr = rd(s, ORACLE, mapkey(pk, U256::from(5u8)));
        let base = data(mapkey(pk, U256::from(6u8)));
        for i in 0..m {
            let (w0, w1) = (rd(s, ORACLE, base + U256::from(2 * i)), rd(s, ORACLE, base + U256::from(2 * i + 1)));
            let (price, d) = route(s, p, pair, w0, w1, thr)?;
            add(price, d)?;
        }
    }
    Some(avg)
}

/// Pyth price of a token in USD per whole token, Q64: (mid, mid + conf, max(mid - conf, 1 unit)). None where the
/// oracle reverts (no feed, stale beyond the factory's minPriceAge, price <= 0) or the exponent is not negative.
fn pyth(s: &dyn State, factory: Address, token: Address, age: U256) -> Option<[U256; 3]> {
    let feed = rd(s, factory, mapkey(au(token), U256::from(5u8)));
    let (k1, k2) = (mapkey(feed, U256::ONE), mapkey(feed, U256::from(2u8)));
    if !(rd(s, ADAPTER, k1).is_zero() && rd(s, ADAPTER, k2).is_zero() && rd(s, ADAPTER, k2 + U256::ONE).is_zero()) {
        return None;
    }
    let w = rd(s, PYTH, mapkey(feed, U256::from(12u8)));
    let pt = field(w, 0, 64);
    let now = U256::from(s.timestamp());
    if pt.is_zero() || (if now > pt { now - pt } else { pt - now }) > age {
        return None;
    }
    let expo = field(w, 64, 32).to::<u32>() as i32;
    let price = field(w, 96, 64).to::<u64>() as i64;
    let conf = field(w, 160, 64);
    if price <= 0 || !(-38..0).contains(&expo) {
        return None;
    }
    let (price, d) = (U256::from(price as u64), pow10(expo.unsigned_abs() as u8));
    let sc = |v: U256| (v << 64usize) / d;
    let mid = sc(price);
    let lo = if price > conf { sc(price - conf) } else { U256::ZERO };
    (!mid.is_zero()).then(|| [mid, sc(price + conf), lo.max(U256::ONE)])
}

/// Pair config (pair-specific when set, else the default at slots 1-4), PRECISION = 1e8 units, kappas Q64.
struct Cfg {
    kb: U256,
    kq: U256,
    lambda: U256,
    fee: U256,
    split: U256,
    compress: U256,
    ssell: U256,
    sbuy: U256,
    fixs: U256,
    dis: U256,
    sbound: U256,
    weight: U256,
    gamma: U256,
}

fn config(s: &dyn State, pair: Address) -> Cfg {
    let set = !(rd(s, CONFIG, mapkey(au(pair), U256::from(6u8))) & mask(8)).is_zero();
    let b = if set { mapkey(au(pair), U256::from(5u8)) } else { U256::ONE };
    let w = |i: u8| rd(s, CONFIG, b + U256::from(i));
    let (w2, w3) = (w(2), w(3));
    let f = |w: U256, i: usize| field(w, i, 32);
    Cfg {
        kb: w(0),
        kq: w(1),
        lambda: field(w2, 0, 64),
        fee: f(w2, 64),
        split: f(w2, 96),
        compress: f(w2, 128),
        ssell: f(w2, 160),
        sbuy: f(w2, 192),
        fixs: f(w2, 224),
        dis: f(w3, 0),
        sbound: f(w3, 32),
        weight: f(w3, 64),
        gamma: f(w3, 96),
    }
}

/// Everything a swap of the pair reads at this state.
struct Pair {
    base0: bool,
    dec: [u8; 2],
    res: [U256; 2],
    supply: U256,
    fee_to: bool,
    cfg: Cfg,
    /// pythPrice0, pythPrice1 (mid, hi, lo), AMM price, all Q64.
    py: [[U256; 3]; 2],
    amm: U256,
}

fn load(p: &Params, s: &dyn State, pool: &Pool) -> Option<Pair> {
    let a = pool.address;
    let (w4, w5, w6) = (rd(s, a, U256::from(4u8)), rd(s, a, U256::from(5u8)), rd(s, a, U256::from(6u8)));
    let f = p.factory;
    let w3 = rd(s, f, U256::from(3u8));
    if ad(w4) != pool.tokens[0]
        || ad(w5) != pool.tokens[1]
        || rd(s, a, U256::from(7u8)) != U256::ONE
        || rd(s, f, U256::ONE) != au(ORACLE)
        || rd(s, f, U256::from(2u8)) != au(CONFIG)
        || !field(w3, 160, 8).is_zero()
        || rd(s, ADAPTER, IMPL) != au(ADAPTER_IMPL)
        || rd(s, PYTH, IMPL) != au(PYTH_IMPL)
    {
        return None;
    }
    let age = rd(s, f, U256::from(4u8));
    Some(Pair {
        base0: field(w5, 168, 8) == U256::ONE,
        dec: [field(w4, 160, 8).to(), field(w5, 160, 8).to()],
        res: [field(w6, 0, 112), field(w6, 112, 112)],
        supply: rd(s, a, U256::ZERO),
        fee_to: !field(w3, 0, 160).is_zero(),
        cfg: config(s, a),
        py: [pyth(s, f, pool.tokens[0], age)?, pyth(s, f, pool.tokens[1], age)?],
        amm: amm(s, a, p)?,
    })
}

/// Oracle.getSwapPrice for one direction: (base price in quote Q64 for the swap, adjusted mid price Q64).
fn swap_price(q: &Pair, sell: bool) -> Option<(U256, U256)> {
    let c = &q.cfg;
    let (b, k) = if q.base0 { (0, 1) } else { (1, 0) };
    let rel = muldiv(q.py[b][0], Q64, q.py[k][0])?;
    if rel.is_zero() {
        return None;
    }
    let (adj, gap) = if q.amm.is_zero() {
        let (hi, lo) = (muldiv(q.py[b][1], Q64, q.py[k][2])?, muldiv(q.py[b][2], Q64, q.py[k][1])?);
        (rel, if hi > lo { hi - lo } else { lo - hi })
    } else {
        let a = muldiv(rel, c.weight, E8)?.checked_add(muldiv(q.amm, E8.checked_sub(c.weight)?, E8)?)?;
        (a, if rel > q.amm { rel - q.amm } else { q.amm - rel })
    };
    if adj.is_zero() {
        return None;
    }
    let osp = muldiv_up(gap, E8, adj)?;
    if osp > c.dis {
        return None;
    }
    let mut mid = adj;
    if !c.lambda.is_zero() {
        let bv = muldiv(to18(q.res[b], q.dec[b])?, adj, Q64)?;
        let qv = to18(q.res[k], q.dec[k])?;
        let t = bv.checked_add(qv)?;
        if !t.is_zero() {
            let cap = muldiv(Q64, c.fee, (E8 + E8).checked_add(c.fee)?)?.checked_add(muldiv(Q64, c.sbound, E8)?)?;
            let sf = muldiv(c.lambda, if bv >= qv { bv - qv } else { qv - bv }, t)?.min(cap);
            if sf >= Q64 {
                return None;
            }
            mid = if bv >= qv { muldiv(adj, Q64 - sf, Q64 + sf)? } else { muldiv(adj, Q64 + sf, Q64 - sf)? };
        }
    }
    if mid.is_zero() {
        return None;
    }
    let spread =
        c.fixs.checked_add(muldiv_up(c.compress, osp, E8)?)?.checked_add(if sell { c.ssell } else { c.sbuy })?;
    let sp = if sell {
        mid.checked_add(muldiv_up(mid, spread, E8)?)?
    } else {
        if spread >= E8 {
            return None;
        }
        mid.checked_sub(muldiv_up(mid, spread, E8)?)?
    };
    Some((sp, adj))
}

/// Factory.getSwapPrices for a swap paying out the base token (`sell`) or the quote token:
/// [sPrice0, sPrice1, pythPrice0, pythPrice1, ammPrice, adjPrice], all Q64.
pub fn prices(p: &Params, s: &dyn State, pool: &Pool, sell: bool) -> Option<[U256; 6]> {
    let q = load(p, s, pool)?;
    let (sp, adj) = swap_price(&q, sell)?;
    let sp = if q.base0 { [sp, Q64] } else { [Q64, sp] };
    Some([sp[0], sp[1], q.py[0][0], q.py[1][0], q.amm, adj])
}

/// The pair's checks for output `o` (token units) after input `xnf` (input less fee, token units): inventory
/// verification and the protocol-fee mint. `true` when the swap goes through.
fn ok(q: &Pair, sell: bool, sp: U256, xnf: U256, o: U256) -> Option<bool> {
    let c = &q.cfg;
    let (b, k) = if q.base0 { (0, 1) } else { (1, 0) };
    let (rb, rq) = (q.res[b], q.res[k]);
    let (pb, pq) = (to18(rb, q.dec[b])?, to18(rq, q.dec[k])?);
    let (nb, nq) = if sell { (rb.checked_sub(o)?, rq + xnf) } else { (rb + xnf, rq.checked_sub(o)?) };
    let (nb, nq) = (to18(nb, q.dec[b])?, to18(nq, q.dec[k])?);
    let left = sp.checked_mul(nb)?.checked_add(Q64.checked_mul(nq)?)?;
    let right = sp.checked_mul(pb)?.checked_add(Q64.checked_mul(pq)?)?;
    let penalty = if sell {
        let out = to18(o, q.dec[b])?;
        if nb.is_zero() {
            return Some(false);
        }
        let scaled = muldiv_up(c.kb, out, nb.checked_mul(U256::from(2u8))?)?;
        muldiv_up(sp, scaled.checked_mul(out)?, Q64)?
    } else {
        let out = to18(o, q.dec[k])?;
        if nq.is_zero() {
            return Some(false);
        }
        muldiv_up(c.kq, out, nq.checked_mul(U256::from(2u8))?)?.checked_mul(out)?
    };
    if left < right.checked_add(penalty)? {
        return Some(false);
    }
    if c.split.is_zero() || !q.fee_to {
        return Some(true);
    }
    let fee = muldiv(to18(xnf, q.dec[if sell { k } else { b }])?, c.fee, E8)?;
    let total = if sell { fee.checked_mul(Q64)? } else { sp.checked_mul(fee)? };
    let prot = muldiv(total, c.split, E8)?;
    let value = sp.checked_mul(nb)?.checked_add(Q64.checked_mul(nq)?)?.checked_add(total)?;
    if value <= prot {
        return Some(false);
    }
    Some(q.supply.checked_add(muldiv(q.supply, prot, value - prot)?).is_some())
}

/// The γ cutoff in output-token units (None = no cutoff).
fn cutoff(q: &Pair, sell: bool, adj: U256, xnf: U256) -> Option<Option<U256>> {
    let g = q.cfg.gamma;
    if g >= E8 {
        return Some(None);
    }
    let (b, k) = if q.base0 { (0, 1) } else { (1, 0) };
    let (pb, pq) = (to18(q.res[b], q.dec[b])?, to18(q.res[k], q.dec[k])?);
    let cut = if sell {
        let num = (E8 - g).checked_mul(pq.checked_add(to18(xnf, q.dec[k])?)?)?;
        let den = (E8 + g).checked_mul(adj)?;
        if den.is_zero() { U256::ZERO } else { pb.saturating_sub(muldiv_up(num, Q64, den)?) }
    } else {
        let num = (E8 - g).checked_mul(pb.checked_add(to18(xnf, q.dec[b])?)?)?;
        pq.saturating_sub(muldiv_up(num, adj, (E8 + g) * Q64)?)
    };
    let d = q.dec[if sell { b } else { k }];
    Some(Some(cut / pow10(18 - d)))
}

/// Largest output (token units, below the reserve) the inventory check accepts; 0 when none does. First guess: the
/// smaller root of the check without its roundings (sell P·u + P·kB·u²/(2·Q64·(B-u)) = Q64·in, buy Q64·u +
/// kQ·u²/(2·(Q-u)) = P·in, 18-decimal units), then exact steps.
fn max_out(q: &Pair, sell: bool, sp: U256, xnf: U256) -> Option<U256> {
    let c = &q.cfg;
    let (b, k) = if q.base0 { (0, 1) } else { (1, 0) };
    let (o, i) = if sell { (b, k) } else { (k, b) };
    if q.res[o] <= U256::ONE {
        return Some(U256::ZERO);
    }
    let top = q.res[o] - U256::ONE;
    let (r, input) = (to18(q.res[o], q.dec[o])?, to18(xnf, q.dec[i])?);
    let two = U256::from(2u8);
    // a·u² - b·u + c = 0: sell a = P·(2Q64 - kB), b = 2Q64·(P·B + Q64·in), c = 2Q64·Q64·in·B;
    // buy a = 2Q64 - kQ, b = 2·(Q64·Q + P·in), c = 2·P·in·Q. Smaller root 2c / (b + sqrt(b² - 4ac)).
    let est = (|| -> Option<U256> {
        let w = U512::from;
        let (m, kap, pr, rhs) = if sell { (Q64 * two, c.kb, sp, Q64) } else { (two, c.kq, Q64, sp) };
        let rhs = w(rhs).checked_mul(w(input))?;
        let a = w(Q64 * two).checked_sub(w(kap))?.checked_mul(w(if sell { sp } else { U256::ONE }))?;
        let bq = w(m).checked_mul(w(pr).checked_mul(w(r))?.checked_add(rhs)?)?;
        let cq = w(m).checked_mul(rhs)?.checked_mul(w(r))?;
        let disc = bq.checked_mul(bq)?.checked_sub(a.checked_mul(cq)?.checked_mul(w(U256::from(4u8)))?)?;
        let u = cq.checked_mul(w(two))? / bq.checked_add(disc.root(2))?.max(U512::ONE);
        let u = u / w(pow10(18 - q.dec[o]));
        (u.bit_len() <= 256).then(|| U256::from_limbs(u.as_limbs()[..4].try_into().unwrap()))
    })()
    .unwrap_or(U256::ZERO)
    .min(top);
    let pass = |o: U256| ok(q, sell, sp, xnf, o).unwrap_or(false);
    let (mut lo, mut hi);
    let mut step = U256::ONE;
    if pass(est) {
        lo = est;
        loop {
            let t = lo.saturating_add(step).min(top);
            if t == lo {
                return Some(lo);
            }
            if !pass(t) {
                hi = t;
                break;
            }
            lo = t;
            step <<= 1usize;
        }
    } else {
        hi = est;
        loop {
            let t = hi.saturating_sub(step);
            if pass(t) {
                lo = t;
                break;
            }
            if t.is_zero() {
                return Some(U256::ZERO);
            }
            hi = t;
            step <<= 1usize;
        }
    }
    while hi - lo > U256::ONE {
        let m = lo + (hi - lo) / two;
        if pass(m) { lo = m } else { hi = m }
    }
    Some(lo)
}

/// Pool-specific, learned once: the factory (immutable in the pair), the AMM pools of the oracle's lists that are
/// Uniswap V3 pools (storage layout checked against the pool's own slot0(), liquidity() and observe([0])) and the
/// oracle-priced pools among them (immutables read from their getters, model checked against slot0()/liquidity()).
pub struct Params {
    pub factory: Address,
    pub v3: Vec<Address>,
    pub ops: Vec<(Address, Op)>,
    pub external_spot: bool,
}

/// Immutables of an oracle-priced pool: price store, feed key, price scale, token decimals.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Op {
    pub store: Address,
    pub key: U256,
    pub scale: U256,
    pub dec: (u8, u8),
}

fn word(r: &[u8], i: usize) -> Option<U256> {
    r.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

fn is_v3(s: &dyn State, pool: Address) -> bool {
    let check = || -> Option<bool> {
        let p = v3(s, pool);
        let s0 = s.call(pool, &[0x38, 0x50, 0xc7, 0xbd])?;
        let l = s.call(pool, &[0x1a, 0x68, 0x65, 0x02])?;
        let mut d = vec![0x88, 0x3b, 0xdb, 0xfd];
        for v in [0x20u8, 1, 0] {
            d.extend(U256::from(v).to_be_bytes::<32>());
        }
        let o = s.call(pool, &d)?;
        let (tc, spl) = observe(s, pool, &p, s.timestamp() as u32, 0)?;
        let t = word(&s0, 1)?;
        Some(
            word(&s0, 0)? == p.sqrt
                && t == U256::from(p.tick as i64 as u64) | if p.tick < 0 { U256::MAX << 64usize } else { U256::ZERO }
                && word(&s0, 2)? == U256::from(p.index)
                && word(&s0, 3)? == U256::from(p.card)
                && word(&l, 0)? == p.liq
                && word(&o, 3)? == U256::from(tc as u64) | if tc < 0 { U256::MAX << 64usize } else { U256::ZERO }
                && word(&o, 5)? == spl,
        )
    };
    check() == Some(true)
}

/// BrownFiV3Pair only (`factory()` whose price oracle and pair config are the ones modelled here).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.tokens.len() != 2 {
        return None;
    }
    let f = ad(word(&s.call(p.address, &[0xc4, 0x5a, 0x01, 0x55])?, 0)?);
    if rd(s, f, U256::ONE) != au(ORACLE) || rd(s, f, U256::from(2u8)) != au(CONFIG) {
        return None;
    }
    let pk = au(p.address);
    let mut pools = vec![];
    let n: u64 = rd(s, ORACLE, mapkey(pk, U256::ONE)).try_into().ok()?;
    for i in 0..n {
        pools.push(ad(rd(s, ORACLE, data(mapkey(pk, U256::ONE)) + U256::from(i))));
    }
    let m: u64 = rd(s, ORACLE, mapkey(pk, U256::from(6u8))).try_into().ok()?;
    for i in 0..2 * m {
        pools.push(ad(rd(s, ORACLE, data(mapkey(pk, U256::from(6u8))) + U256::from(i))));
    }
    pools.sort();
    pools.dedup();
    let (mut v3s, mut other): (Vec<Address>, Vec<Address>) = pools.into_iter().partition(|&a| is_v3(s, a));
    let mut ops = vec![];
    let mut external_spot = false;
    for a in other.drain(..) {
        let g = ad(rd(s, a, data(U256::from(4u8))));
        if !v3s.contains(&g) && is_v3(s, g) {
            v3s.push(g);
        }
        if let Some(op) = learn_op(s, a, &v3s) {
            ops.push((a, op));
        } else if a == EXTERNAL_SOURCE {
            external_spot = true;
        }
    }
    Some(Params { factory: f, v3: v3s, ops, external_spot })
}

/// An oracle-priced pool (BrownFi's: token0 base, token1 quote): immutables from its getters, accepted when the model
/// reproduces its slot0() and liquidity() (or both revert where the model says so).
fn learn_op(s: &dyn State, a: Address, v3s: &[Address]) -> Option<Op> {
    let get = |sel: [u8; 4]| s.call(a, &sel).and_then(|r| word(&r, 0));
    if get([0x26, 0x00, 0xcd, 0x7c])? != U256::ONE {
        return None;
    }
    let op = Op {
        store: ad(get([0xb7, 0xf5, 0x7c, 0x33])?),
        key: get([0x9a, 0x17, 0x77, 0xc6])?,
        scale: get([0xe1, 0x27, 0x14, 0xae])?,
        dec: (get([0xb3, 0x1a, 0xc6, 0xe2])?.try_into().ok()?, get([0x0b, 0x77, 0x88, 0x4d])?.try_into().ok()?),
    };
    let real = get([0x38, 0x50, 0xc7, 0xbd]).zip(get([0x1a, 0x68, 0x65, 0x02]));
    (op.dec.0 <= 77 && op.dec.1 <= 77 && op_read(s, a, &op, v3s) == real).then_some(op)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` paid to the pair before `swap(amount0Out, amount1Out,
/// to)` asks for this output. None where every such request reverts.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if i > 1 || j > 1 || i == j || x.is_zero() {
        return None;
    }
    let q = load(p, s, pool)?;
    let sell = (i == 0) != q.base0;
    if q.res[i].checked_add(x)? > mask(112) {
        return None;
    }
    let (sp, adj) = swap_price(&q, sell)?;
    let xnf = muldiv(x, E8, E8 + q.cfg.fee)?;
    let cut = cutoff(&q, sell, adj, xnf)?;
    let o = max_out(&q, sell, sp, xnf)?;
    match cut {
        // Asking for more than the cutoff is clamped to it: a request of 1 pays 0 when the cutoff is 0.
        Some(c) if c <= o => ok(&q, sell, sp, xnf, c)?.then_some(c),
        _ => (!o.is_zero()).then_some(o),
    }
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Supremum of d(out)/d(in) over inputs >= x: the curve is concave (an increasing concave branch from the inventory
/// check, then the decreasing γ cutoff), so it is the right-derivative at x, floored at 0. Taken per unit of input
/// after the fee: the pair floors input·1e8/(1e8 + fee), so one more input unit can add a whole unit after the fee.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    if p.external_spot || i > 1 || j > 1 || i == j {
        return None;
    }
    let q = load(p, s, pool)?;
    let sell = (i == 0) != q.base0;
    let (sp, adj) = swap_price(&q, sell)?;
    let xnf = muldiv(x, E8, E8 + q.cfg.fee)?;
    let o = if x.is_zero() { U256::ZERO } else { quote(p, s, pool, i, j, x).unwrap_or(U256::ZERO) };
    if let Some(c) = cutoff(&q, sell, adj, xnf)?
        && !x.is_zero()
        && o >= c
    {
        return Some(0.0);
    }
    let (b, k) = if q.base0 { (0, 1) } else { (1, 0) };
    let (din, dout) = if sell { (q.dec[k], q.dec[b]) } else { (q.dec[b], q.dec[k]) };
    let (sin, sout) = (10f64.powi(18 - din as i32), 10f64.powi(18 - dout as i32));
    let (p, q64) = (f64_of(sp), 18446744073709551616.0);
    let r = f64_of(to18(q.res[if sell { b } else { k }], dout)?);
    let u = f64_of(o) * sout;
    if u >= r {
        return Some(0.0);
    }
    let bend = u * (2.0 * r - u) / (2.0 * (r - u) * (r - u));
    let rate =
        if sell { q64 / (p * (1.0 + f64_of(q.cfg.kb) / q64 * bend)) } else { p / (q64 + f64_of(q.cfg.kq) * bend) };
    Some(rate * sin / sout * (1.0 + 1e-12))
}
