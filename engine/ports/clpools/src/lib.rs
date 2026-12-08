//! Concentrated-liquidity pools that `v3forks` does not quote: a Pancake-shaped CLPool with an LM pool (`Pcs`),
//! a Uniswap V3 pool in Ramses' namespaced storage (`Rams`), Slipstream's CLPool (`Velo`), Dromos' CLPool with its
//! dynamic-fee swap hook (`Dromos`) and PheraCLPool (`Phera`). Exact-input swaps only.
use alloy_primitives::{Address, B256, U256, keccak256, uint};
use std::cell::{Cell, OnceCell, RefCell};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: a recorded block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts (the parent chain's block)
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a tick bitmap). The engine answers words it holds whole without a read.
    fn word(&self, a: Address, base: U256, k: i64) -> U256 {
        self.slot(a, B256::from(mkey(k, base)))
    }
    /// A Slipstream pool's `fee()` at this state and second (its factory's fee module, asked by the pool at the start of
    /// every swap). The engine keeps the answer once per pool and state.
    fn pool_fee(&self, a: Address) -> Option<u32> {
        let r = self.call(a, &FEE)?;
        (r.len() == 32 && r[..28].iter().all(|b| *b == 0)).then(|| u32::from_be_bytes([r[28], r[29], r[30], r[31]]))
    }
    /// Our swap's caller and tx.origin (executor and sending account): Dromos' hook discounts the fee by them.
    fn swapper(&self) -> (Address, Address) {
        (Address::ZERO, Address::ZERO)
    }
    /// The first word from `k` on (upward if `up`, else downward) of the bitmap at `base` that may hold a tick: the engine
    /// passes over the words it knows empty in one step. `k` is always a right answer; one past the first non-empty word
    /// never is.
    fn gap(&self, _a: Address, _base: U256, k: i64, _up: bool) -> i64 {
        k
    }
    /// `f()`, which is the same for every call at this state, clock and swapper: the Dromos fee of `pool` (it depends on the
    /// state, `number()`, `timestamp()` and `swapper()`, never on the size or the direction). The engine keeps the answer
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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Pancake V3 layout (slot0 0, unlocked in slot 1, liquidity 5, ticks 6, bitmap 7), immutable fee, an LM pool (slot
    /// 65544) the swap calls: `accumulateReward` once, `crossLmTick` at every initialized tick it crosses.
    Pcs,
    /// Uniswap V3 math in Ramses' namespace RB (slot0 RB, unlocked RB+1, fee RB+2, liquidity RB+8, ticks RB+9, bitmap RB+10).
    Rams,
    /// Velodrome Slipstream CLPool (slot0 6, staked liquidity 15, liquidity 16, ticks 17, bitmap 18), fee = `fee()`.
    Velo,
    /// Dromos CLPool (slot0 6, staked liquidity 12, liquidity 13, ticks 14, bitmap 15) whose fee is its swap hook's.
    Dromos,
    /// PheraCLPool (liquidity 0, slot0 7, ticks 8, bitmap 10): one step per initialized tick, launch-fee policy on buys.
    Phera,
}

#[derive(Debug)]
pub struct Params {
    kind: Kind,
    ts: i32,
    /// Pcs: the immutable fee; Phera: the base fee (feePpm)
    fee: u32,
    /// Phera: lpFeePpm
    lp: u32,
    /// Dromos: the swap hook; Phera: the launch quote token
    hook: Address,
    /// Dromos: the factory
    factory: Address,
    /// Dromos: factory slots of tickSpacingToFee, discountRegistry and the default swap hook (the per-pool hooks are the
    /// mapping after it); Phera: launch (startedAt, startedBlock)
    aux: (u64, u64, u64),
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const Q96: U256 = uint!(0x1000000000000000000000000_U256);
const ONE: U256 = U256::ONE;
/// keccak256(abi.encode(uint256(keccak256("pool.storage")) - 1)) & ~0xff
const RB: U256 = uint!(0xf047b0c59244a0faf8e48cb6b6fde518e6717176152b6dd953628cd9dccb2800_U256);
const ZERO_FEE: u32 = 0xffffff;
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

/// Where a Uniswap-shaped kind keeps slot0, the unlocked flag (slot, bit), liquidity, ticks, bitmap and staked liquidity.
struct Lay {
    s0: U256,
    lock: (U256, usize),
    liq: U256,
    ticks: U256,
    bm: U256,
    staked: Option<U256>,
}

fn lay(k: Kind) -> Lay {
    let u = |v: u64| U256::from(v);
    match k {
        Kind::Pcs => Lay { s0: u(0), lock: (u(1), 32), liq: u(5), ticks: u(6), bm: u(7), staked: None },
        Kind::Rams => Lay { s0: RB, lock: (RB + ONE, 0), liq: RB + u(8), ticks: RB + u(9), bm: RB + u(10), staked: None },
        Kind::Velo => Lay { s0: u(6), lock: (u(6), 232), liq: u(16), ticks: u(17), bm: u(18), staked: Some(u(15)) },
        Kind::Dromos => Lay { s0: u(6), lock: (u(6), 232), liq: u(13), ticks: u(14), bm: u(15), staked: Some(u(12)) },
        Kind::Phera => Lay { s0: u(7), lock: (u(7), 184), liq: u(0), ticks: u(8), bm: u(10), staked: None },
    }
}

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

fn addr(w: U256) -> Address {
    Address::from_slice(&w.to_be_bytes::<32>()[12..])
}

/// Solidity mapping slot keccak(abi.encode(int key, base)) (key sign-extended).
fn mkey(k: i64, base: U256) -> U256 {
    let kw = if k < 0 { U256::MAX - U256::from((-(k + 1)) as u64) } else { U256::from(k as u64) };
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&kw.to_be_bytes::<32>());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

/// keccak(abi.encode(address, base))
fn akey(a: Address, base: U256) -> U256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[32..].copy_from_slice(&base.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn sqrt_at(tick: i32) -> U256 {
    // TickMath depends only on the signed tick. Repeated swap sizes often cross the same boundary.
    thread_local! {
        static PRICES: [std::cell::Cell<Option<(i32, U256)>>; 64] =
            const { [const { std::cell::Cell::new(None) }; 64] };
    }
    let bucket = (tick as u32).wrapping_mul(0x9e37_79b9) >> 26;
    PRICES.with(|prices| {
        let entry = &prices[bucket as usize];
        if let Some((seen, price)) = entry.get() && seen == tick {
            return price;
        }
        let price = sqrt_at_uncached(tick);
        entry.set(Some((tick, price)));
        price
    })
}

fn sqrt_at_uncached(tick: i32) -> U256 {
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

/// The price limit our executor passes: one past the extreme in the swap's direction.
fn lim(zf: bool) -> U256 {
    if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE }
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
    let (r, rem) = match a.checked_mul(b) {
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
    if rem { Some(r) } else { r.checked_add(ONE) }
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

/// SqrtPriceMath.getNextSqrtPriceFromInput. `strict` (Phera, Solidity 0.8): the sum L*Q96 + x*P is checked and reverts on
/// overflow; Uniswap's (0.7) takes the other formula there.
fn next_from_input(p: U256, l: U256, x: U256, zf: bool, strict: bool) -> Option<U256> {
    if x.is_zero() {
        return Some(p);
    }
    if zf {
        let n1 = l << 96usize;
        if let Some(prod) = x.checked_mul(p) {
            match n1.checked_add(prod) {
                Some(den) => return muldiv_up(n1, p, den),
                None if strict => return None,
                None => {}
            }
        }
        Some(div_up(n1, n1.checked_div(p)?.checked_add(x)?))
    } else {
        let q = if x <= mask(160) { (x << 96usize).checked_div(l)? } else { muldiv(x, Q96, l)? };
        let r = p.checked_add(q)?;
        (r <= mask(160)).then_some(r)
    }
}

/// SwapMath.computeSwapStep for exact input: (next price, amount in, amount out, fee amount). Where the input left after the
/// fee falls short of the target and the price still lands on it, Uniswap books the target's whole amount in (and its
/// fee) while Phera (`phera`) books what was left; short of the target both take the rest as fee.
fn step(cur: U256, tgt: U256, l: U256, rem: U256, fee: u32, phera: bool) -> Option<(U256, U256, U256, U256)> {
    // (no liquidity: the price reaches the target and nothing is paid or taken)
    if l.is_zero() && !cur.is_zero() && !tgt.is_zero() && fee < 1_000_000 {
        return Some((tgt, U256::ZERO, U256::ZERO, U256::ZERO));
    }
    let zf = cur >= tgt;
    let (e6, f, keep) = (U256::from(1_000_000u32), U256::from(fee), U256::from(1_000_000 - fee));
    let less = muldiv(rem, keep, e6)?;
    let full = if zf { amount0(tgt, cur, l, true)? } else { amount1(cur, tgt, l, true)? };
    let (next, ain, fa) = if less >= full {
        (tgt, full, muldiv_up(full, f, keep)?)
    } else {
        let next = next_from_input(cur, l, less, zf, phera)?;
        if phera {
            (next, less, rem - less)
        } else if next == tgt {
            (tgt, full, muldiv_up(full, f, keep)?)
        } else {
            let ain = if zf { amount0(next, cur, l, true)? } else { amount1(cur, next, l, true)? };
            (next, ain, rem.checked_sub(ain)?)
        }
    };
    let aout = if zf { amount1(next, cur, l, false)? } else { amount0(cur, next, l, false)? };
    Some((next, ain, aout, fa))
}

/// LiquidityMath.addDelta: None where it reverts.
fn add_delta(l: U256, d: i128) -> Option<U256> {
    let r = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l.checked_add(U256::from(d as u128))? };
    (r <= mask(128)).then_some(r)
}

/// A crossing's liquidity net: negated going left (Solidity 0.7's wrapping negation).
fn net(zf: bool, n: i128) -> i128 {
    if zf { n.wrapping_neg() } else { n }
}

/// A filled exact-input swap: output, final sqrt price, fee rate, and whether anything is liquid at or past its end.
struct Fill {
    out: U256,
    price: U256,
    liq: U256,
    fee: f64,
    live: bool,
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

fn call_u(s: &dyn State, to: Address, data: &[u8]) -> Option<U256> {
    let r = s.call(to, data)?;
    (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
}

fn read_u(s: &dyn State, to: Address, sig: &str) -> Option<U256> {
    call_u(s, to, &sel(sig))
}

fn with_word(sig: &str, w: U256) -> Vec<u8> {
    [&sel(sig)[..], &w.to_be_bytes::<32>()[..]].concat()
}

/// Learned once per pool: the kind is recognised by its interface, then every storage location `quote` reads is checked
/// against the pool's own getters.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    if p.tokens.len() != 2 || addr(read_u(s, a, "token0()")?) != p.tokens[0] || addr(read_u(s, a, "token1()")?) != p.tokens[1] {
        return None;
    }
    let st = s.call(a, &sel("slot0()"))?;
    let w = |i: usize| st.get(32 * i..32 * i + 32).map(U256::from_be_slice);
    let at = |k: U256| slot(s, a, k);
    let (ts, liq) = (read_u(s, a, "tickSpacing()")?, read_u(s, a, "liquidity()")?);
    let ts32 = s24(ts);
    let p0 = Params { kind: Kind::Pcs, ts: ts32, fee: 0, lp: 0, hook: Address::ZERO, factory: Address::ZERO, aux: (0, 0, 0) };
    if !(1..=16384).contains(&ts32) || ts != U256::from(ts32) {
        return None;
    }
    // slot0 at `s0` (price, tick), liquidity at `l`
    let core = |s0: U256, l: Option<U256>| w(0) == Some(at(s0) & mask(160)) && w(1).map(s24) == Some(s24(at(s0) >> 160usize)) && l.is_none_or(|l| at(l) & mask(128) == liq);
    if let Some(fp) = read_u(s, a, "feePpm()") {
        // PheraCLPool: immutables by getters; storage: liquidity 0, slot0 7 (unlocked bit 184), observation index at 1037
        let (lp, cr, tr) = (read_u(s, a, "lpFeePpm()")?, read_u(s, a, "creatorFeePpm()")?, read_u(s, a, "treasuryFeePpm()")?);
        let quote = addr(read_u(s, a, "launchQuoteToken()")?);
        let ls = s.call(a, &sel("launchProtectionState()"))?;
        let lw = |i: usize| ls.get(32 * i..32 * i + 32).map(U256::from_be_slice);
        let (at_, blk) = (lw(2)?, lw(3)?);
        let ok = core(U256::from(7u8), Some(U256::ZERO))
            && st.len() == 224
            && w(6) == Some(U256::from(at(U256::from(7u8)).bit(184) as u8))
            && w(2) == Some(at(U256::from(1037u32)) & mask(16))
            && read_u(s, a, "MAX_ORACLE_OBSERVATIONS()")? == U256::from(1024u32)
            && fp == lp + cr + tr
            && fp < U256::from(1_000_000u32)
            && lw(1).map(addr) == Some(quote)
            && (quote.is_zero() || p.tokens.contains(&quote))
            && at_ <= mask(64)
            && blk <= mask(64)
            && (quote.is_zero() || policy_ok(s, a, lo(fp) as u32));
        return ok.then(|| Params { kind: Kind::Phera, fee: lo(fp) as u32, lp: lo(lp) as u32, hook: quote, aux: (lo(at_) as u64, lo(blk) as u64, 0), ..p0 });
    }
    if read_u(s, a, "gauge()").is_some() && read_u(s, a, "stakedLiquidity()").is_some() {
        let (mx, staked) = (read_u(s, a, "maxLiquidityPerTick()")?, read_u(s, a, "stakedLiquidity()")?);
        let base = st.len() == 192 && core(U256::from(6u8), None) && w(5) == Some(U256::from(at(U256::from(6u8)).bit(232) as u8));
        let slots = |sl: u64, ll: u64, tsh: usize| at(U256::from(ll)) == liq | mx << 128usize && at(U256::from(sl)) & mask(128) == staked && s24(at(U256::from(sl)) >> tsh) == ts32;
        if base && slots(12, 13, 176) {
            return dromos_params(s, a, p0);
        }
        return (base && slots(15, 16, 160) && s.pool_fee(a).is_some()).then_some(Params { kind: Kind::Velo, ..p0 });
    }
    let fee = read_u(s, a, "fee()")?;
    if let Some(lm) = read_u(s, a, "lmPool()") {
        // Pancake V3 layout: slot0 in slot 0, feeProtocol and unlocked in slot 1, liquidity 5, lmPool after 65535 observations
        let ok = st.len() == 224
            && core(U256::ZERO, Some(U256::from(5u8)))
            && w(6) == Some(U256::from(at(ONE).bit(32) as u8))
            && w(5) == Some(at(ONE) & mask(32))
            && at(U256::from(65544u32)) == lm
            && fee < U256::from(1_000_000u32);
        return ok.then(|| Params { kind: Kind::Pcs, fee: lo(fee) as u32, ..p0 });
    }
    // Ramses' namespace: slot0 RB (feeProtocol 24 bits at 232), unlocked RB+1, fee RB+2, liquidity RB+8
    let ok = st.len() == 224
        && core(RB, Some(RB + U256::from(8u8)))
        && w(6) == Some(at(RB + ONE))
        && w(5) == Some(at(RB) >> 232usize)
        && at(RB + U256::from(2u8)) & mask(24) == fee;
    ok.then_some(Params { kind: Kind::Rams, ..p0 })
}

/// The launch policy as `launch_fee` ports it, checked at inputs whose answer is the same in any block of this chain: long
/// started (the base fee) or within 3 parent blocks (at least 15,000), and a start in the future (a revert).
fn policy_ok(s: &dyn State, a: Address, base: u32) -> bool {
    let Some(pol) = read_u(s, a, "launchFeePolicy()").map(addr) else { return false };
    let ask = |b: u32, at: u64, blk: u64| {
        let cd = [&sel("launchBuyFeePpm(uint24,uint64,uint64)")[..], &U256::from(b).to_be_bytes::<32>(), &U256::from(at).to_be_bytes::<32>(), &U256::from(blk).to_be_bytes::<32>()].concat();
        call_u(s, pol, &cd).map(|v| lo(v) as u32)
    };
    [base, 500, 20_000].iter().all(|&b| ask(b, 1, 0) == Some(b) && ask(b, 1, u64::MAX >> 2) == Some(b.max(15_000))) && ask(base, u64::MAX >> 2, 0).is_none()
}

/// PheraLaunchFeePolicy.launchBuyFeePpm (from its bytecode): by whole seconds since the launch 400,000, 250,000, 150,000,
/// 90,000, 50,000, 30,000 ppm, then the base; at least max(base, 15,000) while the parent chain's block number is below
/// startedBlock + 3. None (the policy reverts) for a launch in the future.
pub fn launch_fee(base: u32, at: u64, blk: u64, now: u64, number: u64) -> Option<u32> {
    let f = match now.checked_sub(at)? {
        0 => 400_000,
        1 => 250_000,
        2 => 150_000,
        3 => 90_000,
        4 => 50_000,
        5 => 30_000,
        _ => base,
    };
    Some(if (number as u128) < blk as u128 + 3 { f.max(base.max(15_000)) } else { f })
}

/// Dromos: the hook the factory gives the pool (`getPoolSwapHook`: the pool's own entry of the mapping after the default
/// hook's slot, else the default), its storage checked against its getters (ArbDynamicSwapFeeHook's layout:
/// defaultScalingFactor 0, defaultFeeCap 1, secondsAgo 2, configs 3, block fees 4, MEV tax module 5), and the factory
/// slots of the default hook, tickSpacingToFee and discountRegistry found by value. None for a pool without a hook or a
/// factory without a registry (the slot holding zero cannot be found, and a value set there later would go unseen).
fn dromos_params(s: &dyn State, a: Address, p0: Params) -> Option<Params> {
    let f = addr(read_u(s, a, "factory()")?);
    let hook = addr(call_u(s, f, &with_word("getPoolSwapHook(address)", U256::from_be_slice(a.as_slice())))?);
    let tsfee = call_u(s, f, &with_word("tickSpacingToFee(int24)", U256::from(p0.ts)))?;
    let tk = (0u64..64).find(|&k| !tsfee.is_zero() && slot(s, f, mkey(p0.ts as i64, U256::from(k))) == tsfee)?;
    let reg = read_u(s, f, "discountRegistry()")?;
    let rk = (0u64..64).find(|&k| !reg.is_zero() && slot(s, f, U256::from(k)) == reg)?;
    let hw = U256::from_be_slice(hook.as_slice());
    let dk = (0u64..64).find(|&k| !hook.is_zero() && slot(s, f, U256::from(k)) == hw)?;
    if !(slot(s, f, akey(a, U256::from(dk + 1))).is_zero() && hook_of(s, f, a, dk) == hook) {
        return None;
    }
    let cfg = s.call(hook, &with_word("dynamicFeeConfig(address)", U256::from_be_slice(a.as_slice())))?;
    let w = |i: usize| cfg.get(32 * i..32 * i + 32).map(U256::from_be_slice);
    let packed = slot(s, hook, akey(a, U256::from(3u8)));
    let ok = read_u(s, hook, "defaultScalingFactor()")? == slot(s, hook, U256::ZERO)
        && read_u(s, hook, "defaultFeeCap()")? == slot(s, hook, ONE)
        && read_u(s, hook, "secondsAgo()")? == slot(s, hook, U256::from(2u8)) & mask(32)
        && read_u(s, hook, "mevTaxModule()")? == slot(s, hook, U256::from(5u8))
        && read_u(s, hook, "ZERO_FEE_INDICATOR()")? == U256::from(ZERO_FEE)
        && [(0, 0, 24), (1, 24, 24), (2, 48, 64), (4, 120, 24)].iter().all(|&(i, sh, b)| w(i) == Some((packed >> sh) & mask(b)))
        && w(3) == Some(U256::from(packed.bit(112) as u8));
    ok.then_some(Params { kind: Kind::Dromos, hook, factory: f, aux: (tk, rk, dk), ..p0 })
}

/// CLFactory.getPoolSwapHook: the pool's entry in the mapping after the default hook's slot `dk`, else the default.
fn hook_of(s: &dyn State, f: Address, a: Address, dk: u64) -> Address {
    match addr(slot(s, f, akey(a, U256::from(dk + 1)))) {
        Address::ZERO => addr(slot(s, f, U256::from(dk))),
        h => h,
    }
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

/// Oracle.observeSingle (Uniswap V3 library, wrapping int56 math; observations from slot 17) at `ago` seconds; None where
/// it reverts ('OLD').
fn observe_one(r: &Ring, time: u32, ago: u32, tick: i32, idx: u32, card: u32) -> Option<i64> {
    let ob = |i: u32| {
        let w = r.word(i);
        (lo(w) as u32, ((((lo(w >> 32usize) as u64) << 8) as i64) >> 8), w.bit(248))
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

/// The hook's dynamic part: |tick - TWAP tick over `ago` seconds| * scaling / 1e6, 0 where the pool's observe would revert
/// (the hook catches it) or the history is shorter than `ago`.
fn twap_part(s: &dyn State, a: Address, scaling: U256, ago: u32, w0: U256) -> Option<U256> {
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

/// The registry's discount (ppm) for a swap of `pool` by `caller` under `origin`: the caller's, else tx.origin's; each an
/// address's chain-wide discount, or its discount for this pool where it has per-pool discounts and that one is set.
fn discount(s: &dyn State, reg: Address, pool: Address, caller: Address, origin: Address) -> u32 {
    let of = |who: Address| {
        let k = akey(who, U256::from(2u8));
        let info = slot(s, reg, k);
        let chain = lo((info >> 8usize) & mask(24)) as u32;
        if info & mask(8) == U256::ZERO {
            return chain;
        }
        match lo(slot(s, reg, akey(pool, k + ONE)) & mask(24)) as u32 {
            0 => chain,
            d => d,
        }
    };
    if caller == origin {
        return of(origin);
    }
    match of(caller) {
        0 => of(origin),
        d => d,
    }
}

/// The fee a Dromos pool swaps at for our transaction (its first swap of the pool, so the hook's transient fee is unset):
/// the hook's beforeSwap (the fee stored for this pool and L2 block, discounted, else base + TWAP part under the cap,
/// discounted, or the initial fee when the config asks for one; the base 0 or ZERO_FEE meaning the factory's fee for the
/// tick spacing) plus the MEV tax (a module set: None, not ported), then the pool's 100,000 cap, 0 meaning the default.
/// None where the factory now gives the pool another hook than the one learned.
fn dromos_fee(p: &Params, s: &dyn State, a: Address, w0: &dyn Fn() -> U256) -> Option<u32> {
    let (h, f) = (p.hook, p.factory);
    if hook_of(s, f, a, p.aux.2) != h || !slot(s, h, U256::from(5u8)).is_zero() {
        return None;
    }
    // (asked only where the answer is the factory's fee)
    let ts_fee = OnceCell::new();
    let tsfee = || *ts_fee.get_or_init(|| lo(slot(s, f, mkey(p.ts as i64, U256::from(p.aux.0))) & mask(24)) as u32);
    let reg = addr(slot(s, f, U256::from(p.aux.1)));
    let (caller, origin) = s.swapper();
    let disc = |fee: U256| -> Option<U256> {
        let d = if reg.is_zero() { 0 } else { discount(s, reg, a, caller, origin) };
        if d == 0 { Some(fee) } else { muldiv_up(fee, U256::from(1_000_000u32.checked_sub(d)?), U256::from(1_000_000u32)) }
    };
    let stored = s.word(h, akey(a, U256::from(4u8)), s.number() as i64);
    let fee = if !stored.is_zero() {
        disc(stored)?
    } else {
        let c = slot(s, h, akey(a, U256::from(3u8)));
        let (mut base, cap, sf) = (c & mask(24), (c >> 24usize) & mask(24), (c >> 48usize) & mask(64));
        let (sf, cap) = if sf.is_zero() { (slot(s, h, U256::ZERO), slot(s, h, ONE)) } else { (sf, cap) };
        if base == U256::from(ZERO_FEE) {
            U256::from(tsfee())
        } else {
            if base.is_zero() {
                base = U256::from(tsfee());
            }
            let ago = lo(slot(s, h, U256::from(2u8)) & mask(32)) as u32;
            let tot = (base + twap_part(s, a, sf, ago, w0())?).min(cap);
            if c.bit(112) {
                match lo((c >> 120usize) & mask(24)) as u32 {
                    0 => base,
                    ZERO_FEE => U256::from(tsfee()),
                    i => U256::from(i),
                }
            } else {
                disc(tot)?
            }
        }
    };
    let fee = lo(fee & mask(24)) as u32;
    Some(if fee == 0 { tsfee() } else { fee.min(100_000) })
}

/// Word `k` of the bitmap, read once per walk: `last` is the one read before (a crossing leaves the walk in its word).
fn word_of(s: &dyn State, a: Address, bm: U256, k: i64, last: &mut Option<(i64, U256)>) -> U256 {
    match *last {
        Some((j, w)) if j == k => w,
        _ => {
            let w = s.word(a, bm, k);
            *last = Some((k, w));
            w
        }
    }
}

/// The next initialized tick in the swap's direction within one bitmap word, or the word's boundary.
fn next_in_word(s: &dyn State, a: Address, bm: U256, tick: i32, ts: i32, lte: bool, last: &mut Option<(i64, U256)>) -> (i32, bool) {
    let mut c = tick.div_euclid(ts);
    if !lte {
        c += 1;
    }
    let (wp, bp) = (c >> 8, (c & 255) as usize);
    let w = word_of(s, a, bm, wp as i64, last);
    if lte {
        let m = w & (U256::MAX >> (255 - bp));
        if m.is_zero() { ((c - bp as i32) * ts, false) } else { ((c - (bp as i32 - (m.bit_len() as i32 - 1))) * ts, true) }
    } else {
        let m = w & (U256::MAX << bp);
        if m.is_zero() { ((c + (255 - bp as i32)) * ts, false) } else { ((c + (m.trailing_zeros() as i32 - bp as i32)) * ts, true) }
    }
}

/// PheraCLPool._nextInitializedTick: the next initialized tick over every bitmap word, else the usable tick range's end.
fn next_any(s: &dyn State, a: Address, tick: i32, ts: i32, zf: bool, last: &mut Option<(i64, U256)>) -> (i32, bool) {
    let (lo_t, hi_t) = ((MIN_TICK / ts) * ts, (MAX_TICK / ts) * ts);
    let mut c = (tick.div_euclid(ts) + !zf as i32) as i64;
    while if zf { c >= (lo_t / ts) as i64 } else { c <= (hi_t / ts) as i64 } {
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = word_of(s, a, U256::from(10u8), wp, last);
        let m = if zf { w & (U256::MAX >> (255 - bp)) } else { w & (U256::MAX << bp) };
        if !m.is_zero() {
            return (((wp * 256 + if zf { m.bit_len() as i64 - 1 } else { m.trailing_zeros() as i64 }) * ts as i64) as i32, true);
        }
        // on to the next word that may hold a tick (`State::gap`; the next word itself where nothing is known)
        c = if zf { (s.gap(a, U256::from(10u8), wp - 1, false).clamp(-(1 << 40), wp - 1) << 8) | 255 } else { s.gap(a, U256::from(10u8), wp + 1, true).clamp(wp + 1, 1 << 40) << 8 };
    }
    (if zf { lo_t } else { hi_t }, false)
}

/// The swap loop of every kind (exact input, our executor's extreme price limit). `probe` (slope): once x is used up with no
/// liquidity left, walk on taking nothing to the first liquid price; `live` tells whether there is one.
fn walk(p: &Params, s: &dyn State, a: Address, zf: bool, x: U256, probe: bool, fee: u32, w0: U256) -> Option<Fill> {
    let l = lay(p.kind);
    let phera = p.kind == Kind::Phera;
    let (mut pr, mut tick, mut liq) = (w0 & mask(160), s24(w0 >> 160usize), slot(s, a, l.liq) & mask(128));
    let limit = lim(zf);
    let unlocked = if l.lock.0 == l.s0 { w0 } else { slot(s, a, l.lock.0) };
    if !unlocked.bit(l.lock.1) || fee >= 1_000_000 || x.bit(255) || pr.is_zero() || (zf && pr <= limit) || (!zf && pr >= limit) {
        return None;
    }
    // (read where a crossing or a step first needs them: the staked liquidity, the LM pool and its liquidity, and Phera's
    // fee growth, which every step adds its LP fee to with checked arithmetic)
    let (mut staked, mut lm, mut lml, mut fg) = (None, None, None, None);
    let (mut rem, mut out) = (x, U256::ZERO);
    // An empty word without liquidity moves the price to its boundary and nothing else (the next step takes the target
    // whatever the price it starts from, and fails on a zero one as it did); with liquidity it is a step as any, but the words
    // the state knows empty after it (`free`) are not read.
    let (mut last, mut free, mut ask) = (None, 0, None);
    while (!rem.is_zero() || (probe && liq.is_zero())) && pr != limit {
        let wp = ((tick.div_euclid(p.ts) + !zf as i32) >> 8) as i64;
        if let Some(w) = ask.take() {
            free = skip(s, a, l.bm, p.ts as i64, w, zf, i64::MAX / 4).1;
        }
        let (nt, init) = if free > 0 {
            free -= 1;
            (if zf { (wp * 256 * p.ts as i64) as i32 } else { ((wp * 256 + 255) * p.ts as i64) as i32 }, false)
        } else if phera {
            next_any(s, a, tick, p.ts, zf, &mut last)
        } else {
            next_in_word(s, a, l.bm, tick, p.ts, zf, &mut last)
        };
        if !phera && !init && nt > MIN_TICK && nt < MAX_TICK {
            if liq.is_zero() {
                let b = skip(s, a, l.bm, p.ts as i64, wp, zf, i64::MAX / 4).0;
                tick = if zf { b - 1 } else { b };
                continue;
            }
            if free == 0 {
                ask = Some(wp);
            }
        }
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        let sn = sqrt_at(nt);
        if phera && !init && sn == pr {
            // nothing left this way: with input left the pool loops without end and runs out of gas
            if rem.is_zero() {
                break;
            }
            return None;
        }
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        if phera && liq.is_zero() {
            pr = tgt;
        } else {
            let (np, ain, aout, fa) = step(pr, tgt, liq, rem, fee, phera)?;
            rem = rem.checked_sub(ain + fa)?;
            out += aout;
            if phera {
                let base = if fee == p.fee { fa } else { muldiv(fa, U256::from(p.fee), U256::from(fee))? };
                let g = fg.unwrap_or_else(|| slot(s, a, U256::from(1 + !zf as u8)));
                fg = Some(g.checked_add(muldiv(muldiv(base, U256::from(p.lp), U256::from(p.fee))?, ONE << 128usize, liq)?)?);
            }
            pr = np;
        }
        if pr == sn {
            if init {
                let k = mkey(nt as i64, l.ticks);
                let n = lo(slot(s, a, k) >> 128usize) as i128;
                liq = add_delta(liq, if phera { if zf { n.checked_neg()? } else { n } } else { net(zf, n) })?;
                if let Some(sk) = l.staked {
                    let st = staked.unwrap_or_else(|| slot(s, a, sk) & mask(128));
                    staked = Some(add_delta(st, net(zf, lo(slot(s, a, k + ONE)) as i128))?);
                }
                if p.kind == Kind::Pcs {
                    let m = *lm.get_or_insert_with(|| addr(slot(s, a, U256::from(65544u32))));
                    if !m.is_zero() {
                        let t = slot(s, m, mkey(nt as i64, ONE));
                        if !(t & mask(128)).is_zero() {
                            let v = lml.unwrap_or_else(|| slot(s, m, U256::from(2u8)) & mask(128));
                            lml = Some(add_delta(v, net(zf, lo(t >> 128usize) as i128))?);
                        }
                    }
                }
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    rem.is_zero().then_some(Fill { out, price: pr, liq, fee: fee as f64 / 1e6, live: !liq.is_zero() })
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

/// The fee (pips) the pool charges our swap at this state (`w0`: the pool's slot0).
fn fee_of(p: &Params, s: &dyn State, pool: &Pool, zf: bool, w0: &dyn Fn() -> U256) -> Option<u32> {
    let a = pool.address;
    match p.kind {
        Kind::Pcs => Some(p.fee),
        Kind::Rams => Some(lo(slot(s, a, RB + U256::from(2u8)) & mask(24)) as u32),
        Kind::Velo => s.pool_fee(a),
        Kind::Dromos => s.fee_memo(a, &|| dromos_fee(p, s, a, w0)),
        Kind::Phera if pool.tokens[!zf as usize] != p.hook || p.aux.0 == 0 => Some(p.fee),
        Kind::Phera => launch_fee(p.fee, p.aux.0, p.aux.1, s.timestamp(), s.l1_number()),
    }
}

/// The swap with its fee and its balance check (the pool pays the output with token.transfer, which reverts when it holds
/// less).
fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, probe: bool) -> Option<Fill> {
    if i == j || i > 1 || j > 1 || pool.tokens.len() != 2 || (x.is_zero() && !probe) {
        return None;
    }
    let (a, zf) = (pool.address, i < j);
    // (slot0 once: the fee's oracle reads it and so does the walk)
    let cell = OnceCell::new();
    let w0 = || *cell.get_or_init(|| slot(s, a, lay(p.kind).s0));
    let f = walk(p, s, a, zf, x, probe, fee_of(p, s, pool, zf, &w0)?, w0())?;
    (s.token_balance(pool.tokens[j], a)? >= f.out).then_some(f)
}

/// What the engine's native V3 walk needs to price this pool exactly (Pcs, Rams, Velo, Dromos: Uniswap V3 math in their
/// own layouts; tests/segments.rs): its slot0 word, liquidity, the ticks' and the bitmap's mapping bases, the fee of a swap
/// now in direction `zf`, the tick spacing, and what the pool holds of the output token (its transfer caps the output).
/// None for Phera (one step per initialized tick, a launch policy), a locked pool or a fee that reverts.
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
    if p.kind == Kind::Phera || pool.tokens.len() != 2 {
        return None;
    }
    let (a, l) = (pool.address, lay(p.kind));
    let w0 = slot(s, a, l.s0);
    let unlocked = if l.lock.0 == l.s0 { w0 } else { slot(s, a, l.lock.0) };
    let fee = fee_of(p, s, pool, zf, &|| w0)?;
    (unlocked.bit(l.lock.1) && fee < 1_000_000).then_some(())?;
    Some(View { s0: w0, liq: slot(s, a, l.liq) & mask(128), ticks: l.ticks, bm: l.bm, fee, ts: p.ts, held: s.token_balance(pool.tokens[zf as usize], a)? })
}

/// The variant recognised (Pcs, Rams, Velo, Dromos, Phera).
pub fn kind_name(p: &Params) -> String {
    format!("{:?}", p.kind)
}

/// For a Dromos pool: `(factory, hook)` for the engine's frame guard (`ports::frame_ok`).
pub fn dromos_parts(p: &Params) -> Option<(Address, Address)> {
    (p.kind == Kind::Dromos).then_some((p.factory, p.hook))
}

/// For a Dromos pool: the exact dynamic fee at `(s.number(), s.timestamp(), s.swapper())`.
pub fn dromos_fee_at(p: &Params, s: &dyn State, a: Address) -> Option<u32> {
    if p.kind != Kind::Dromos {
        return None;
    }
    dromos_fee(p, s, a, &|| slot(s, a, U256::from(6u8)))
}

/// Exact output of the pool's swap of exact input `x` of tokens[i] -> tokens[j] at our executor's extreme price limit;
/// None where it reverts (including a partial fill, which our executor reverts). Token transfer rules are not modelled.
/// State::call only for the output token's balanceOf(pool), and for Velo the pool's fee() (`State::pool_fee`).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    run(p, s, pool, i, j, x, false).map(|f| f.out)
}

/// Marginal rate d(out)/d(in) just after swapping x, never below any later rate (one fee per swap: the curve is concave):
/// (1 - fee) * price, or its inverse, at the first liquid sqrt price at or beyond the swap's end; 0 when nothing liquid is
/// left. None where `quote` is, and at x = 0 where nothing can be swapped.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let f = run(p, s, pool, i, j, x, true)?;
    if !f.live {
        return Some(0.0);
    }
    Some(fill_rate(&f, i < j))
}

fn fill_rate(f: &Fill, zero_for_one: bool) -> f64 {
    let r = f64_of(f.price) / f64_of(Q96);
    (1.0 - f.fee) * if zero_for_one { r * r } else { 1.0 / (r * r) }
}

/// Output, marginal slope, and exact local Moebius curvature `k` of the final range from the same swap walk
/// (matches `native::local`: `y(x + d) = y(x) + s d / (1 + k d)` until the next initialized tick).
/// At a dry boundary the solver takes its ordinary finite difference.
pub fn local(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, f64, f64)> {
    let f = run(p, s, pool, i, j, x, false)?;
    if !f.live || f.liq.is_zero() {
        return Some((f.out, f64::NAN, f64::NAN));
    }
    let (sp, l, g) = (f64_of(f.price) / f64_of(Q96), f64_of(f.liq), 1.0 - f.fee);
    let k = if i < j { g * sp / l } else { g / (l * sp) };
    Some((f.out, fill_rate(&f, i < j), k))
}

// ---- proven bounds (v3forks' construction: exact known prefix of the path, fee floor, a tail of the largest liquidity) ----

/// The walk's steps (bitmap words, or Phera's initialized ticks) and liquid ranges, as v3forks.
const MAX_STEPS: usize = 8192;
const MAX_SEGS: usize = 48;

/// The least fee (pips) any swap of our executor can pay at this storage, whatever the block, second, parent block, caller,
/// origin or tip: Pcs the immutable fee; Rams the fee word the swap reads; Velo 0 (its fee is the factory's replaceable fee
/// module, by second and origin); Dromos 0 (a per-block fee override of any value, caller discounts, a cap under the base,
/// zero meaning the default); Phera the immutable fee, on launch buys the least of the schedule still ahead (the base 6 s
/// after the start, else min(base, 30,000)), at least max(base, 15,000) while the parent block number stays below
/// startedBlock + 3 for 2^24 more blocks (6.4 years of 12 s Ethereum slots).
fn floor(p: &Params, s: &dyn State, pool: &Pool, zf: bool) -> u32 {
    match p.kind {
        Kind::Pcs => p.fee,
        Kind::Rams => lo(slot(s, pool.address, RB + U256::from(2u8)) & mask(24)) as u32,
        Kind::Velo | Kind::Dromos => 0,
        Kind::Phera if pool.tokens[!zf as usize] != p.hook || p.aux.0 == 0 => p.fee,
        Kind::Phera if (s.l1_number() as u128) + (1 << 24) < p.aux.1 as u128 + 3 => p.fee.max(15_000),
        Kind::Phera if s.timestamp() >= p.aux.0.saturating_add(6) => p.fee,
        Kind::Phera => p.fee.min(30_000),
    }
}

/// The swap's path from the current price without input: liquid ranges (from, to, L) in swap order, the fee floor, and where
/// the walk stopped short of the end (None: nothing can be swapped past the last range, the price limit or Phera's last
/// usable tick). The same reads as `walk`; None where a swap cannot start or a crossing needs an invalid liquidity.
fn path(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Vec<(U256, U256, U256)>, u32, Option<U256>)> {
    path_with_floor(p, s, pool, i, j, false)
}

/// `path` with optional context-bound fee floor (`ctx_fee`): for `Kind::Dromos`, uses the exact memoized
/// state+clock+swapper fee `dromos_fee` (0 fallback if hook changed or MEV tax module set), which is valid for
/// this state, clock (`s.number()`, `s.timestamp()`) and `s.swapper()` (guarded by the engine's `clocked` rollovers
/// and `frame_ok` discount check). Every other kind uses `floor()`.
fn path_with_floor(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, ctx_fee: bool) -> Option<(Vec<(U256, U256, U256)>, u32, Option<U256>)> {
    if i == j || i > 1 || j > 1 || pool.tokens.len() != 2 {
        return None;
    }
    let (a, zf, l, phera) = (pool.address, i < j, lay(p.kind), p.kind == Kind::Phera);
    let w0 = slot(s, a, l.s0);
    let fmin = if ctx_fee && p.kind == Kind::Dromos {
        s.fee_memo(a, &|| dromos_fee(p, s, a, &|| w0)).unwrap_or(0)
    } else {
        floor(p, s, pool, zf)
    };
    let (mut pr, mut tick, mut liq) = (w0 & mask(160), s24(w0 >> 160usize), slot(s, a, l.liq) & mask(128));
    let limit = lim(zf);
    let unlocked = if l.lock.0 == l.s0 { w0 } else { slot(s, a, l.lock.0) };
    if !unlocked.bit(l.lock.1) || fmin >= 1_000_000 || pr.is_zero() || (zf && pr <= limit) || (!zf && pr >= limit) {
        return None;
    }
    let mut segs = Vec::new();
    // An empty bitmap word inside the range only moves the price to its boundary, merged into the range before it: the price of
    // the last such boundary (`pend`) is computed once, where something else needs it (`primed`: the price is a boundary's).
    let (mut pend, mut primed, mut steps, ts, mut last) = (None, false, 0, p.ts as i64, None);
    while steps < MAX_STEPS {
        if pr == limit {
            return Some((segs, fmin, None));
        }
        if segs.len() >= MAX_SEGS {
            break;
        }
        steps += 1;
        let (nt, init) = if phera { next_any(s, a, tick, p.ts, zf, &mut last) } else { next_in_word(s, a, l.bm, tick, p.ts, zf, &mut last) };
        if primed && !phera && !init && nt > MIN_TICK && nt < MAX_TICK && (liq.is_zero() || segs.last().is_some_and(|e| e.1 == pr && e.2 == liq)) {
            // the words the state knows empty after this one are passed in one step each as well (`State::gap`)
            let wp = ((tick.div_euclid(p.ts) + !zf as i32) >> 8) as i64;
            let (b, extra) = skip(s, a, l.bm, ts, wp, zf, (MAX_STEPS - steps) as i64);
            steps += extra as usize;
            pend = Some(b);
            tick = if zf { b - 1 } else { b };
            continue;
        }
        if let Some(b) = pend.take() {
            pr = sqrt_at(b);
            if let (false, Some(e)) = (liq.is_zero(), segs.last_mut()) {
                e.1 = pr;
            }
        }
        let nt = nt.clamp(MIN_TICK, MAX_TICK);
        let sn = sqrt_at(nt);
        if phera && !init && sn == pr {
            return Some((segs, fmin, None));
        }
        let tgt = if (zf && sn < limit) || (!zf && sn > limit) { limit } else { sn };
        if (zf && tgt > pr) || (!zf && tgt < pr) {
            return None;
        }
        seg(&mut segs, pr, tgt, liq);
        pr = tgt;
        primed = true;
        if pr == sn {
            if init {
                let n = lo(slot(s, a, mkey(nt as i64, l.ticks)) >> 128usize) as i128;
                liq = add_delta(liq, if phera { if zf { n.checked_neg()? } else { n } } else { net(zf, n) })?;
            }
            tick = if zf { nt - 1 } else { nt };
        }
    }
    if let Some(b) = pend {
        pr = sqrt_at(b);
        if let (false, Some(e)) = (liq.is_zero(), segs.last_mut()) {
            e.1 = pr;
        }
    }
    Some((segs, fmin, Some(pr)))
}

fn ceil_div(a: i64, b: i64) -> i64 {
    -(-a).div_euclid(b)
}

/// Appends the range (from, to, l), merging with the previous one of the same liquidity (an artificial bitmap boundary).
fn seg(v: &mut Vec<(U256, U256, U256)>, from: U256, to: U256, l: U256) {
    if l.is_zero() || from == to {
        return;
    }
    match v.last_mut() {
        Some(e) if e.2 == l && e.1 == from => e.1 = to,
        _ => v.push((from, to, l)),
    }
}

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
}

/// One Moebius piece of the real reference curve: origins (x, f), rate rho, curvature beta, gross length t.
struct Pc {
    x: Iv,
    f: Iv,
    rho: Iv,
    beta: Iv,
    t: Iv,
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

/// v3forks' `envelope` with its finite tail: (0, r, b, k) with out(x) <= min(r x / (1 + b x), k) for every executing input.
/// The real reference of the path (retained fraction g = 1 - fmin / 1e6, per range F(z) = y + rho z / (1 + beta z)) is above
/// every executed output: each step's input rounds up and its fee at least the floor's, its output and next price round
/// against the swapper, gaps are crossed for free; one fee a swap, prices move one way, so it is concave. Past the prefix
/// (`end`) a range of liquidity 2^128 - 1 (the uint128 most any range holds) to the price limit. r the largest rate; b the
/// largest curvature for which H covers every piece (scanned, then certified on outward intervals); k the output capacity.
fn envelope(zf: bool, fmin: u32, segs: &[(U256, U256, U256)], end: Option<U256>) -> Option<(f64, f64, f64, f64)> {
    if fmin >= 1_000_000 {
        return None;
    }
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
    match end {
        None if pcs.is_empty() => return None,
        None => {}
        Some(s) => {
            let (ss, m) = (Iv::n(s), Iv::n(U256::MAX >> 128usize));
            let (rho, beta, y, z) = if zf {
                let ds = Iv::n(s.checked_sub(MIN_SQRT)?);
                (g.mul(ss).mul(ss).div(q.mul(q)), g.mul(ss).div(m.mul(q)), m.mul(ds).div(q), m.mul(q).mul(ds).div(g.mul(ss).mul(Iv::n(MIN_SQRT))))
            } else {
                let ds = Iv::n(MAX_SQRT.checked_sub(s)?);
                (g.mul(q).mul(q).div(ss.mul(ss)), g.mul(q).div(m.mul(ss)), m.mul(q).mul(ds).div(ss.mul(Iv::n(MAX_SQRT))), m.mul(ds).div(g.mul(q)))
            };
            pcs.push(Pc { x, f, rho, beta, t: z });
            cap = f.add(y);
        }
    }
    let r = pcs.iter().map(|c| c.rho.1).fold(0.0, f64::max);
    let k = up(cap.1);
    if !(r.is_finite() && r > 0.0 && k >= 0.0) {
        return None;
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

/// v3forks' `pieces_of` with its finite tail: the first `n` liquid ranges one piece each (rate after the fee floor where the
/// swap enters the range, curvature of its liquidity, what it holds); the rest in groups of 2, 4, 8, ..., each from where
/// the swap enters it with its largest liquidity, capped at what its ranges hold; then from where the walk stopped a tail of
/// liquidity 2^128 - 1 without cap.
fn pieces_of(zf: bool, fmin: u32, segs: &[(U256, U256, U256)], end: Option<U256>, n: usize) -> Option<Vec<[f64; 3]>> {
    if fmin >= 1_000_000 || (end.is_none() && segs.is_empty()) {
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
        let (r, c) = rq(from, Iv::n(U256::MAX >> 128usize));
        out.push([r, c, f64::INFINITY]);
    }
    out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0).then_some(out)
}

/// The proven output bound out(x) <= min(c + r x / (1 + b x), k) for every executing input x, as (c, r, b, k) (c = 0): the
/// exact known prefix of the swap path (at most MAX_STEPS steps and MAX_SEGS ranges), the fee floor of `floor`, the tail of
/// `envelope`. Every kind; None where `path` or `envelope` is. A missed read voids it (the caller's miss flag).
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (segs, fmin, end) = path(p, s, pool, i, j)?;
    envelope(i < j, fmin, &segs, end)
}

/// The same path as output pieces [r, q, k] (v3forks::pieces' contract: at most r z / (1 + r q z) of the share z of the
/// input a piece takes, and at most k), the first `n` liquid ranges one piece each.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (segs, fmin, end) = path(p, s, pool, i, j)?;
    pieces_of(i < j, fmin, &segs, end, n)
}

/// Both from one walk.
pub fn shape(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (segs, fmin, end) = path(p, s, pool, i, j)?;
    Some((envelope(i < j, fmin, &segs, end)?, pieces_of(i < j, fmin, &segs, end, n)))
}

/// Context-bound `curve` (same as `curve`, using `dromos_fee` at `(s.number(), s.timestamp(), s.swapper())` for `Kind::Dromos`).
pub fn curve_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (segs, fmin, end) = path_with_floor(p, s, pool, i, j, true)?;
    envelope(i < j, fmin, &segs, end)
}

/// Context-bound `pieces` (same as `pieces`, using `dromos_fee` for `Kind::Dromos`).
pub fn pieces_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<Vec<[f64; 3]>> {
    let (segs, fmin, end) = path_with_floor(p, s, pool, i, j, true)?;
    pieces_of(i < j, fmin, &segs, end, n)
}

/// Context-bound `shape` from one walk (using `dromos_fee` for `Kind::Dromos`).
pub fn shape_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)> {
    let (segs, fmin, end) = path_with_floor(p, s, pool, i, j, true)?;
    Some((envelope(i < j, fmin, &segs, end)?, pieces_of(i < j, fmin, &segs, end, n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phera's floor at (second, parent block) is at most every launch fee a buy can pay at any later second and parent block.
    #[test]
    fn phera_floor_below_every_later_fee() {
        struct T(u64, u64);
        impl State for T {
            fn slot(&self, _: Address, _: B256) -> U256 {
                unreachable!()
            }
            fn balance(&self, _: Address) -> U256 {
                unreachable!()
            }
            fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
                unreachable!()
            }
            fn number(&self) -> u64 {
                0
            }
            fn l1_number(&self) -> u64 {
                self.1
            }
            fn timestamp(&self) -> u64 {
                self.0
            }
        }
        let q = Address::repeat_byte(1);
        let pool = Pool { address: Address::ZERO, hub: Address::ZERO, id: B256::ZERO, tokens: vec![q, Address::repeat_byte(2)] };
        let (at, mut n) = (1_000u64, 0);
        for base in [0, 500, 15_000, 20_000, 30_000, 50_000, 500_000] {
            for blk in [0, 50, 1 << 24, (1 << 24) + 60, u64::MAX >> 2] {
                let p = Params { kind: Kind::Phera, ts: 1, fee: base, lp: 0, hook: q, factory: Address::ZERO, aux: (at, blk, 0) };
                for (now, l1) in (990..1_010).flat_map(|t| [0, 40, 47, 48, 49, 1 << 20].map(|l| (t, l))) {
                    let fl = floor(&p, &T(now, l1), &pool, true);
                    for (t2, l2) in (now..now + 12).flat_map(|t| [l1, l1 + 1, l1 + 60, l1 + (1 << 24) - 1].map(|l| (t, l))) {
                        if let Some(f) = launch_fee(base, at, blk, t2, l2) {
                            assert!(fl <= f, "base {base} blk {blk} at ({now}, {l1}) floor {fl} above {f} at ({t2}, {l2})");
                            n += 1;
                        }
                    }
                }
            }
        }
        assert!(n > 10_000);
    }
}
