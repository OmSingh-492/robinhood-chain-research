//! Uniswap V4 pools with hooks on Arbitrum One: exact output of an exact-input swap through the PoolManager
//! (unlock, swap with a negative amountSpecified, settle, take), bit-exact with the chain. The price limit is
//! MIN_SQRT_PRICE + 1 / MAX_SQRT_PRICE - 1 (as src/quote.rs); a partial fill is None; dust that rounds to 0 out is Some(0).
//! Sources: v4-core Pool.swap / SwapMath / SqrtPriceMath / TickMath / TickBitmap / Hooks, and the hook sources named on `Kind`.
use alloy_primitives::{Address, B256, I256, U256, keccak256, ruint::Uint, uint};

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

/// `address` is the pool's hook (zero: none), `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1]
/// (native ETH is the zero address).
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// What a hook does to an exact-input swap that the PoolManager's own math does not.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    /// No hook, or one that cannot change the amounts (no return-delta flags, no fee override): plain V4 math.
    Plain,
    /// Always reverts for us: KyberSwap KEM hook (hookData must carry a Kyber signature), Orket (a valsSigner signature in
    /// hookData), FORA, aggregator and blacklist hooks (only their trustedRouter may swap), Fedz (tx.origin must be the time
    /// slot's player).
    Never,
    /// beforeSwap reverts unless msg.sender == hook storage slot (perps[poolId]), then plain math.
    Gate(U256),
    /// FeeHook (RHUB): afterSwap return delta takes out * feeBps / 10000 of the output; feeBps at hook slot 2.
    Fee(U256),
    /// BVCC dynamic fee hook: afterSwap return delta takes out / 10000 unless pausedHookFee; static-fee pools only.
    Bvcc(U256),
    /// Uniswap StablePairHook: beforeSwap returns an override LP fee computed from the AMM price, the reference price
    /// and exponential decay by block number (ERC-7201 storage of the proxy).
    Stable,
    /// BackGeoOracle: afterSwap backruns when the tick left the oracle's last tick by more than 912; that needs
    /// msgSender() on the swapper, so a quote exists only without a backrun.
    Oracle,
    /// WETHHook: beforeSwap wraps/unwraps 1:1 and swaps nothing; wrapZeroForOne, balanceOf(PoolManager) slot of WETH.
    Weth(bool, Address, U256),
}

/// Learned once per pool by `params` / `params_key`; `sender` must be set to the executor before `quote`.
pub struct Params {
    pub kind: Kind,
    /// msg.sender of PoolManager.swap (the executor); only gated hooks look at it.
    pub sender: Address,
    ts: i32,
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const DYNAMIC: u32 = 0x800000;
const E6: U256 = uint!(1000000_U256);
const ONE: U256 = U256::ONE;
const STABLE_BASE: U256 = uint!(0x4e65cbff7fdec8e7b73e40370c540338cf2b602902c10f166d6a73c4a7ee9e00_U256);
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

fn word(k: i64) -> U256 {
    if k < 0 { U256::MAX - U256::from((-k - 1) as u64) } else { U256::from(k as u64) }
}

fn slot(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn mapkey(k: U256, base: U256) -> U256 {
    U256::from_be_bytes(keccak256([k.to_be_bytes::<32>(), base.to_be_bytes::<32>()].concat()).0)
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

/// TickMath.getTickAtSqrtPrice (None where it reverts).
pub fn tick_at(sqrt: U256) -> Option<i32> {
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

/// Pool state of the PoolManager for one pool id.
struct Pm<'a> {
    s: &'a dyn State,
    hub: Address,
    base: U256,
    ts: i32,
}

struct Fill {
    out: U256,
    price: U256,
    tick: i32,
    pre_tick: i32,
    liq: U256,
    fee: u32,
}

impl Pm<'_> {
    fn new<'a>(s: &'a dyn State, hub: Address, id: B256, ts: i32) -> Pm<'a> {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&id.0);
        k[63] = 6;
        Pm { s, hub, base: U256::from_be_bytes(keccak256(k).0), ts }
    }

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

    /// Pool.swap for amountSpecified = -x. `lp` overrides the LP fee read from slot0. `probe` (for `slope`): once x is spent,
    /// keep walking through ranges without liquidity (they take and pay nothing) to the price where the next unit trades.
    fn swap(&self, zf: bool, x: U256, lp: Option<u32>, probe: bool) -> Option<Fill> {
        let s0 = self.rd(self.base);
        let (sqrt, tick) = (s0 & mask(160), s24(s0 >> 160usize));
        let pf = ((s0 >> 184usize) & mask(24)).to::<u32>();
        let lp = lp.unwrap_or(((s0 >> 208usize) & mask(24)).to::<u32>());
        let pr = if zf { pf & 0xfff } else { pf >> 12 };
        if sqrt.is_zero() || lp > 1_000_000 || x.is_zero() || x.bit(127) {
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
            let started = p;
            p = np;
            if p == sn {
                if init {
                    let net = lo(self.rd(mapkey(word(nt as i64), self.base + U256::from(4u8))) >> 128usize) as i128;
                    let d = if zf { -net } else { net };
                    l = if d < 0 { l.checked_sub(U256::from(d.unsigned_abs()))? } else { l.checked_add(U256::from(d as u128))? };
                    if l > mask(128) {
                        return None;
                    }
                }
                t = if zf { nt - 1 } else { nt };
            } else if p != started {
                t = tick_at(p)?;
            }
        }
        (rem.is_zero() && !out.bit(127)).then_some(Fill { out, price: p, tick: t, pre_tick: tick, liq: l, fee })
    }
}

fn hook_flags(h: Address) -> u16 {
    u16::from_be_bytes([h[18], h[19]]) & 0x3fff
}

fn view(s: &dyn State, to: Address, sig: &str, arg: &[u8]) -> Option<Vec<u8>> {
    s.call(to, &[&sel(sig)[..], arg].concat()).filter(|r| r.len() >= 32)
}

fn w(r: &[u8], i: usize) -> U256 {
    U256::from_be_slice(&r[32 * i..32 * i + 32])
}

/// Learned once per pool from the PoolId: the key (fee, tick spacing) is recovered by hashing, the hook variant from
/// the hook's own views, confirmed against the storage locations `quote` reads. None for an unknown amount-changing hook.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.tokens.len() != 2 {
        return None;
    }
    let pm = Pm::new(s, p.hub, p.id, 1);
    let lp = ((pm.rd(pm.base) >> 208usize) & mask(24)).to::<u32>();
    for fee in [lp, DYNAMIC] {
        for ts in 1..=32767 {
            if let Some(q) = params_key(s, p, fee, ts) {
                return Some(q);
            }
        }
    }
    None
}

/// Same with the key at hand (from the Initialize event): (fee, tickSpacing) must hash to `p.id` with the hook `p.address`.
pub fn params_key(s: &dyn State, p: &Pool, fee: u32, ts: i32) -> Option<Params> {
    let mut k = [0u8; 160];
    for (n, a) in [p.tokens[0], p.tokens[1]].iter().enumerate() {
        k[12 + 32 * n..32 * (n + 1)].copy_from_slice(a.as_slice());
    }
    k[93..96].copy_from_slice(&fee.to_be_bytes()[1..]);
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(p.address.as_slice());
    if keccak256(k) != p.id || ts <= 0 {
        return None;
    }
    let (h, id) = (p.address, p.id);
    let f = hook_flags(h);
    let kid = U256::from_be_bytes(id.0);
    let to = |ok: bool, kind| if ok { Some(Params { kind, sender: Address::ZERO, ts }) } else { None };
    let (bs, bsd, asd) = (f & 0x80 != 0, f & 8 != 0, f & 4 != 0);
    if h.is_zero() {
        return to(true, Kind::Plain);
    }
    // a hook that needs what our executor cannot give: a signed quote (KEM quoteSigner, Orket valsSigner) in hookData, its
    // own router as the swapper (trustedRouter), or tx.origin the time slot's player (Fedz timeSlotSystem)
    if ["quoteSigner()", "trustedRouter()", "valsSigner()", "timeSlotSystem()"].iter().any(|f| view(s, h, f, &[]).is_some()) {
        return to(true, Kind::Never);
    }
    if let Some(r) = view(s, h, "perps(bytes32)", &id.0) {
        let sl = mapkey(kid, U256::ZERO);
        return to(slot(s, h, sl) == w(&r, 0), Kind::Gate(sl));
    }
    if let Some(r) = view(s, h, "feeBps()", &[]) {
        return to(view(s, h, "feeVault()", &[]).is_some() && slot(s, h, U256::from(2u8)) == w(&r, 0), Kind::Fee(U256::from(2u8)));
    }
    if let Some(r) = view(s, h, "dynamicConfigs(bytes32)", &id.0) {
        let sl = mapkey(kid, U256::from(5u8));
        let v = slot(s, h, sl);
        let same = r.len() >= 32 * 21 && (0..5).all(|i| (v >> (8 * i)) & U256::from(0xffu8) == w(&r, i)) && (5..18).all(|i| (v >> (40 + 16 * (i - 5))) & U256::from(0xffffu16) == w(&r, i));
        return to(same && fee != DYNAMIC, Kind::Bvcc(sl));
    }
    if let (Some(c), Some(t)) = (view(s, h, "feeConfig(bytes32)", &id.0), view(s, h, "feeState(bytes32)", &id.0)) {
        let (a, b) = (slot(s, h, mapkey(kid, STABLE_BASE)), slot(s, h, mapkey(kid, STABLE_BASE + ONE)));
        let same = c.len() >= 128 && t.len() >= 96 && a & mask(24) == w(&c, 0) && (a >> 24usize) & mask(24) == w(&c, 1) && (a >> 48usize) & mask(8) == w(&c, 2) && (a >> 56usize) & mask(160) == w(&c, 3);
        return to(same && fee == DYNAMIC && b & mask(40) == w(&t, 0) && (b >> 40usize) & mask(160) == w(&t, 1) && (b >> 200usize) == w(&t, 2), Kind::Stable);
    }
    if let Some(r) = view(s, h, "states(bytes32)", &id.0) {
        let st = slot(s, h, mapkey(kid, ONE));
        return to(r.len() >= 96 && st & mask(16) == w(&r, 0) && (st >> 16usize) & mask(16) == w(&r, 1) && (st >> 32usize) & mask(16) == w(&r, 2), Kind::Oracle);
    }
    if let (Some(a), Some(b)) = (view(s, h, "wrapZeroForOne()", &[]), view(s, h, "weth()", &[])) {
        let (weth, zf, hub) = (Address::from_slice(&b[12..32]), !w(&a, 0).is_zero(), U256::from_be_bytes(p.hub.into_word().0));
        let bal = w(&view(s, weth, "balanceOf(address)", p.hub.into_word().as_slice())?, 0);
        let sl = (0..100u8).map(U256::from).find(|&i| !bal.is_zero() && slot(s, weth, mapkey(hub, i)) == bal)?;
        let pair = if zf { (Address::ZERO, weth) } else { (weth, Address::ZERO) };
        return to((p.tokens[0], p.tokens[1]) == pair, Kind::Weth(zf, weth, sl));
    }
    if asd || bsd || (bs && fee == DYNAMIC && view(s, h, "limitOrderManager()", &[]).is_none()) {
        return None;
    }
    to(true, Kind::Plain)
}

/// LP fee override of a dynamic-fee hook's beforeSwap, or None for the stored fee.
fn stable_fee(s: &dyn State, hook: Address, id: B256, st_price: U256, zf: bool) -> Option<u32> {
    let key = U256::from_be_bytes(id.0);
    let (c, st) = (slot(s, hook, mapkey(key, STABLE_BASE)), slot(s, hook, mapkey(key, STABLE_BASE + ONE)));
    let (k, opt, tm, refp) = (c & mask(24), (c >> 24usize) & mask(24), (c >> 48usize) & mask(8), (c >> 56usize) & mask(160));
    let (dec, amm, blk) = (st & mask(40), (st >> 40usize) & mask(160), st >> 200usize);
    let now = U256::from(s.number());
    let new_block = now > blk || amm.is_zero();
    let sqrt_amm = if new_block { st_price } else { amm };
    let (e12, q48, q96) = (uint!(1000000000000_U256), ONE << 48usize, ONE << 96usize);
    let ratio = {
        let r = if sqrt_amm < refp { sqrt_amm * q48 / refp } else { refp * q48 / sqrt_amm };
        r * r
    };
    if ratio.is_zero() || opt >= E6 {
        return None;
    }
    let one_m = E6 - opt;
    let close = I256::from_raw(e12) - I256::from_raw(e12 * ratio * E6 / one_m / q96);
    let below = sqrt_amm < refp;
    let fee12 = if close <= I256::ZERO {
        if below == zf { e12.checked_sub(e12 * one_m * q96 / ratio / E6)? } else { e12.checked_sub(e12 * one_m * ratio / q96 / E6)? }
    } else {
        let far = e12 - e12 * one_m * ratio / q96 / E6;
        let d = if new_block {
            let close = close.into_raw();
            let (pd, prev) = (dec, amm);
            let start = if pd == e12 + ONE || (prev < refp) != below {
                far
            } else if below == (sqrt_amm < prev) {
                let mv = {
                    let r = if sqrt_amm < prev { sqrt_amm * q48 / prev } else { prev * q48 / sqrt_amm };
                    r * r
                };
                e12 - mv * (e12 - pd) / q96
            } else if pd > far {
                far
            } else {
                pd
            };
            let target = far.checked_sub(close * tm / U256::from(100u8))?;
            let start = start.max(target);
            let passed = if now > blk { (now - blk).saturating_to::<usize>() } else { 0 };
            let factor = if passed <= 4 {
                match passed {
                    0 => ONE << 24usize,
                    1 => k,
                    2 => (k * k) >> 24usize,
                    3 => (k * k * k) >> 48usize,
                    _ => ((k * k) * (k * k)) >> 72usize,
                }
            } else {
                let ln = ln_wad(I256::from_raw((k * uint!(1000000000000000000_U256)) >> 24usize))?;
                let log_k = (ln.wrapping_neg().into_raw() + mask(24)) >> 24usize;
                let e = I256::from_raw(((log_k << 24usize) * U256::from(passed)).wrapping_neg());
                (exp_wad(e)?.into_raw() << 24usize) / uint!(1000000000000000000_U256)
            };
            target + ((factor * (start - target)) >> 24usize)
        } else {
            dec
        };
        if below == zf { U256::ZERO } else { d }
    };
    let f6 = div_up(fee12, E6);
    Some(f6.min(U256::from(999_998u32)).to::<u32>())
}

fn sar(x: U256, n: usize) -> U256 {
    I256::from_raw(x).asr(n).into_raw()
}

fn sdiv(a: U256, b: U256) -> U256 {
    I256::from_raw(a).wrapping_div(I256::from_raw(b)).into_raw()
}

fn shr(x: U256, n: usize) -> U256 {
    if n >= 256 { U256::ZERO } else { x >> n }
}

/// Solady FixedPointMathLib.expWad (None where it reverts).
fn exp_wad(x: I256) -> Option<I256> {
    if x <= I256::from_raw(U256::ZERO.wrapping_sub(uint!(41446531673892822313_U256))) {
        return Some(I256::ZERO);
    }
    if x >= I256::from_raw(uint!(135305999368893231589_U256)) {
        return None;
    }
    let mut x = sdiv(x.into_raw() << 78usize, U256::from(5u8).pow(U256::from(18u8)));
    let ln2 = uint!(54916777467707473351141471128_U256);
    let k = sar(sdiv(x << 96usize, ln2).wrapping_add(ONE << 95usize), 96);
    x = x.wrapping_sub(k.wrapping_mul(ln2));
    let mut y = x.wrapping_add(uint!(1346386616545796478920950773328_U256));
    y = sar(y.wrapping_mul(x), 96).wrapping_add(uint!(57155421227552351082224309758442_U256));
    let mut p = y.wrapping_add(x).wrapping_sub(uint!(94201549194550492254356042504812_U256));
    p = sar(p.wrapping_mul(y), 96).wrapping_add(uint!(28719021644029726153956944680412240_U256));
    p = p.wrapping_mul(x).wrapping_add(uint!(4385272521454847904659076985693276_U256) << 96usize);
    let mut q = x.wrapping_sub(uint!(2855989394907223263936484059900_U256));
    q = sar(q.wrapping_mul(x), 96).wrapping_add(uint!(50020603652535783019961831881945_U256));
    q = sar(q.wrapping_mul(x), 96).wrapping_sub(uint!(533845033583426703283633433725380_U256));
    q = sar(q.wrapping_mul(x), 96).wrapping_add(uint!(3604857256930695427073651918091429_U256));
    q = sar(q.wrapping_mul(x), 96).wrapping_sub(uint!(14423608567350463180887372962807573_U256));
    q = sar(q.wrapping_mul(x), 96).wrapping_add(uint!(26449188498355588339934803723976023_U256));
    let r = sdiv(p, q);
    let sh = (U256::from(195u8).wrapping_sub(k)).saturating_to::<usize>();
    Some(I256::from_raw(shr(r.wrapping_mul(uint!(3822833074963236453042738258902158003155416615667_U256)), sh)))
}

/// Solady FixedPointMathLib.lnWad (x > 0).
fn ln_wad(x: I256) -> Option<I256> {
    let x = x.into_raw();
    if x.is_zero() || x.bit(255) {
        return None;
    }
    let r = 255 - (x.bit_len() - 1);
    let x = shr(x << r, 159);
    let m = |a: U256, b: U256| a.wrapping_mul(b);
    let mut p = sar(m(uint!(43456485725739037958740375743393_U256).wrapping_add(sar(m(uint!(24828157081833163892658089445524_U256).wrapping_add(sar(m(uint!(3273285459638523848632254066296_U256).wrapping_add(x), x), 96)), x), 96)), x), 96).wrapping_sub(uint!(11111509109440967052023855526967_U256));
    p = sar(m(p, x), 96).wrapping_sub(uint!(45023709667254063763336534515857_U256));
    p = sar(m(p, x), 96).wrapping_sub(uint!(14706773417378608786704636184526_U256));
    p = m(p, x).wrapping_sub(uint!(795164235651350426258249787498_U256) << 96usize);
    let mut q = uint!(5573035233440673466300451813936_U256).wrapping_add(x);
    for c in [uint!(71694874799317883764090561454958_U256), uint!(283447036172924575727196451306956_U256), uint!(401686690394027663651624208769553_U256), uint!(204048457590392012362485061816622_U256), uint!(31853899698501571402653359427138_U256), uint!(909429971244387300277376558375_U256)] {
        q = c.wrapping_add(sar(m(x, q), 96));
    }
    p = sdiv(p, q);
    p = m(uint!(1677202110996718588342820967067443963516166_U256), p);
    p = m(uint!(16597577552685614221487285958193947469193820559219878177908093499208371_U256), U256::from(159u8).wrapping_sub(U256::from(r))).wrapping_add(p);
    p = uint!(600920179829731861736702779321621459595472258049074101567377883020018308_U256).wrapping_add(p);
    Some(I256::from_raw(sar(p, 174)))
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`, and the marginal rate just after it.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j {
        return None;
    }
    let zf = i == 0;
    let (h, id) = (pool.address, pool.id);
    let pm = Pm::new(s, pool.hub, id, p.ts);
    let core = |lp: Option<u32>| {
        let f = pm.swap(zf, x, lp, false)?;
        let m = if !rate {
            0.0
        } else {
            // the price where the next unit trades (after empty ranges); no liquidity left: the rate is 0
            let n = pm.swap(zf, x, lp, true)?;
            let (g, sp) = (1.0 - n.fee as f64 / 1e6, f64_of(n.price) / 2f64.powi(96));
            if n.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) }
        };
        Some((f, m))
    };
    let cut = |bps: U256, f: Fill, m: f64| {
        let fee = f.out.checked_mul(bps)? / U256::from(10_000u16);
        Some((f.out.checked_sub(fee)?, m * (1.0 - f64_of(bps) / 1e4)))
    };
    match p.kind {
        Kind::Never => None,
        Kind::Plain => core(None).map(|(f, m)| (f.out, m)),
        Kind::Gate(sl) => (!p.sender.is_zero() && Address::from_slice(&slot(s, h, sl).to_be_bytes::<32>()[12..]) == p.sender).then(|| core(None).map(|(f, m)| (f.out, m)))?,
        Kind::Fee(sl) => core(None).and_then(|(f, m)| cut(slot(s, h, sl), f, m)),
        Kind::Bvcc(sl) => {
            let paused = (slot(s, h, sl) >> 24usize) & U256::from(0xffu8) != U256::ZERO;
            core(None).and_then(|(f, m)| if paused { Some((f.out, m)) } else { cut(ONE, f, m) })
        }
        Kind::Stable => {
            let price = pm.rd(pm.base) & mask(160);
            let fee = stable_fee(s, h, id, price, zf)?;
            core(Some(fee)).map(|(f, m)| (f.out, m))
        }
        Kind::Oracle => {
            let key = U256::from_be_bytes(id.0);
            let index = slot(s, h, mapkey(key, ONE)) & mask(16);
            let ob = slot(s, h, mapkey(key, U256::ZERO) + index);
            let (f, m) = core(None)?;
            let prev = if ob & mask(32) == U256::from(s.timestamp() as u32) { s24(ob >> 32usize) } else { f.pre_tick };
            ((f.tick - prev).abs() <= 912).then_some((f.out, m))
        }
        Kind::Weth(wzf, weth, bal) => {
            if x.is_zero() || x.bit(127) {
                return None;
            }
            let have = if zf == wzf { s.balance(pool.hub) } else { slot(s, weth, mapkey(U256::from_be_bytes(pool.hub.into_word().0), bal)) };
            (have >= x).then_some((x, 1.0))
        }
    }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// Reads PoolManager storage (slot0, liquidity, tick bitmap words, ticks) and the hook storage named on `Kind`.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x, in token units.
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
            assert_eq!(tick_at((sqrt_at(t) + sqrt_at(t + 1)) / U256::from(2u8)), Some(t));
        }
    }

    /// Reference values from solc-compiled Solady FixedPointMathLib (forge, constructor returning the results).
    #[test]
    fn solady_math() {
        let exp: [(i128, &str); 12] = [
            (0, "1000000000000000000"),
            (-1000000000000000000, "367879441171442321"),
            (-1, "999999999999999999"),
            (-123456789012345678, "883859832875249948"),
            (-5000000000000000000, "6737946999085467"),
            (-10000000000000000000, "45399929762484"),
            (-20000000000000000000, "2061153622"),
            (-41000000000000000000, "1"),
            (-41400000000000000000, "1"),
            (1000000000000000000, "2718281828459045235"),
            (3000000000000000000, "20085536923187667741"),
            (100000000000000000000, "26881171418161354484134666106240937146178367581647816351662017"),
        ];
        for (x, y) in exp {
            assert_eq!(exp_wad(I256::try_from(x).unwrap()).unwrap().to_string(), y, "exp {x}");
        }
        let ln: [(i128, &str); 12] = [
            (1000000000000000000, "0"),
            (2000000000000000000, "693147180559945309"),
            (500000000000000000, "-693147180559945310"),
            (1, "-41446531673892822313"),
            (900000000000000000, "-105360515657826302"),
            (999999999999999999, "-1"),
            (999999999990000000, "-10000000"),
            (1000000000000, "-13815510557964274105"),
            (992596805095672607, "-7430734556853403"),
            (10000000000000000000, "2302585092994045683"),
            (123456789000000000000000000, "18631401766168018033"),
            (83333333333333333, "-2484906649788000315"),
        ];
        for (x, y) in ln {
            assert_eq!(ln_wad(I256::try_from(x).unwrap()).unwrap().to_string(), y, "ln {x}");
        }
    }
}

#[cfg(test)]
mod slope_tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};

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

    const TS: i32 = 60;
    const FEE: u32 = 3000;
    const L: u128 = 1_000_000_000_000_000_000_000_000;

    /// A plain pool at `tick` (price sqrt_at(tick)) holding the liquidity ranges (lower tick, upper tick, liquidity).
    fn pool(tick: i32, ranges: &[(i32, i32, u128)]) -> (Mem, Params, Pool) {
        let (hub, id) = (Address::repeat_byte(1), B256::repeat_byte(7));
        let mut m = Mem::default();
        let base = Pm::new(&m, hub, id, TS).base;
        let at = |k: u64| B256::from(base + U256::from(k));
        m.0.insert((hub, B256::from(base)), sqrt_at(tick) | U256::from(tick as u32 & 0xff_ffff) << 160usize | U256::from(FEE) << 208usize);
        m.0.insert((hub, at(3)), U256::from(ranges.iter().filter(|r| r.0 <= tick && tick < r.1).map(|r| r.2).sum::<u128>()));
        let mut net = BTreeMap::new();
        for &(lo, hi, l) in ranges {
            *net.entry(lo).or_insert(0i128) += l as i128;
            *net.entry(hi).or_insert(0i128) -= l as i128;
        }
        for (t, n) in net {
            let c = t.div_euclid(TS);
            let k = B256::from(mapkey(word((c >> 8) as i64), base + U256::from(5u8)));
            let w = m.0.get(&(hub, k)).copied().unwrap_or_default() | ONE << (c & 255) as usize;
            m.0.insert((hub, k), w);
            m.0.insert((hub, B256::from(mapkey(word(t as i64), base + U256::from(4u8)))), U256::from(n as u128) << 128usize | U256::from(n.unsigned_abs()));
        }
        let tokens = vec![Address::repeat_byte(2), Address::repeat_byte(3)];
        (m, Params { kind: Kind::Plain, sender: Address::ZERO, ts: TS }, Pool { address: Address::ZERO, hub, id, tokens })
    }

    /// (1 - fee) * price at the tick (token1 per token0 for zf, its inverse otherwise).
    fn rate(tick: i32, zf: bool) -> f64 {
        let p = f64_of(sqrt_at(tick)) / 2f64.powi(96);
        (1.0 - FEE as f64 / 1e6) * if zf { p * p } else { 1.0 / (p * p) }
    }

    /// Input of the step from `p0` that ends exactly on the price `tgt` through liquidity `l`.
    fn x_to(p0: U256, tgt: U256, l: u128) -> U256 {
        let (next, ain, _, fa) = step(p0, tgt, U256::from(l), ONE << 120usize, FEE).unwrap();
        assert_eq!(next, tgt);
        ain + fa
    }

    /// slope(x) bounds the gain of every larger input (up to rounding: 8 units each side), and is the tangent of the
    /// curve over a small step inside the first liquid range.
    fn check(p: &Params, m: &Mem, pl: &Pool, zf: bool, x: U256, s: f64) {
        let (i, j) = if zf { (0, 1) } else { (1, 0) };
        let q = quote(p, m, pl, i, j, x).unwrap();
        for k in 0..=26u32 {
            for c in [1u64, 3] {
                let d = U256::from(c) * U256::from(10u8).pow(U256::from(k));
                if let Some(q2) = quote(p, m, pl, i, j, x + d) {
                    let gain = f64_of(q2.saturating_sub(q));
                    assert!(gain <= s * (f64_of(d) + 8.0) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {gain} above slope {s}");
                }
            }
        }
        let d = U256::from(10u64).pow(U256::from(15u8));
        if let (Some(q2), true) = (quote(p, m, pl, i, j, x + d), s > 1e-3) {
            let fd = f64_of(q2 - q) / f64_of(d);
            assert!((fd - s).abs() / s < 1e-6, "x {x}: slope {s} against difference {fd}");
        }
    }

    #[test]
    fn current_range_empty() {
        for far in [600, 99_000] {
            let (e, f) = (far + 1020 - 1020 % TS, far);
            let (m, p, pl) = pool(0, &[(-e, -f, L), (f, e, L)]);
            for (zf, t) in [(true, -f), (false, f)] {
                let (i, j) = if zf { (0, 1) } else { (1, 0) };
                for x in [1u64, 1000] {
                    let s = slope(&p, &m, &pl, i, j, U256::from(x)).unwrap();
                    assert!((s / rate(t, zf) - 1.0).abs() < 1e-9, "far {far} zf {zf} x {x}: slope {s} rate {}", rate(t, zf));
                    assert!(s < rate(0, zf) * 0.99);
                    check(&p, &m, &pl, zf, U256::from(x), s);
                }
            }
        }
    }

    #[test]
    fn ends_on_tick() {
        for zf in [true, false] {
            let t = |d: i32| if zf { -d } else { d };
            let rg = |a: i32, b: i32, l: u128| if zf { (-b, -a, l) } else { (a, b, l) };
            let (i, j) = if zf { (0, 1) } else { (1, 0) };
            for (beyond, next) in [(Some(rg(600, 1200, L)), Some(600)), (Some(rg(1200, 1800, 2 * L)), Some(1200)), (None, None)] {
                let (m, p, pl) = pool(t(10), &[Some(rg(0, 600, L)), beyond].into_iter().flatten().collect::<Vec<_>>());
                let xb = x_to(sqrt_at(t(10)), sqrt_at(t(600)), L);
                let s = slope(&p, &m, &pl, i, j, xb - U256::from(1000u64)).unwrap();
                assert!((s / rate(t(600), zf) - 1.0).abs() < 1e-9, "before the tick: {s}");
                for x in [xb, xb + ONE, xb + U256::from(1_000_000u64)] {
                    match next {
                        Some(d) => {
                            let s = slope(&p, &m, &pl, i, j, x).unwrap();
                            assert!((s / rate(t(d), zf) - 1.0).abs() < 1e-9, "zf {zf} beyond {d} x {x}: slope {s} rate {}", rate(t(d), zf));
                            check(&p, &m, &pl, zf, x, s);
                        }
                        None if x == xb => assert_eq!(slope(&p, &m, &pl, i, j, x), Some(0.0)),
                        None => assert_eq!((quote(&p, &m, &pl, i, j, x), slope(&p, &m, &pl, i, j, x)), (None, None)),
                    }
                }
            }
        }
    }

    #[test]
    fn no_liquidity_that_way() {
        let (m, p, pl) = pool(0, &[(600, 1200, L)]);
        assert_eq!((quote(&p, &m, &pl, 0, 1, ONE), slope(&p, &m, &pl, 0, 1, ONE)), (None, None));
        assert!(slope(&p, &m, &pl, 1, 0, ONE).is_some());
        let (m, p, pl) = pool(0, &[]);
        for (i, j) in [(0, 1), (1, 0)] {
            assert_eq!((quote(&p, &m, &pl, i, j, ONE), slope(&p, &m, &pl, i, j, ONE)), (None, None));
        }
    }
}

/// What `quote` keeps around the PoolManager's own swap in direction i, for `ports::segments` (the first pass): the LP
/// fee its walk runs at (None: the stored one) and the parts of the input taken before it and of the output after it,
/// each rounded separately as `quote` rounds it (num / den of the amount). Every other condition of `quote` (a refusal,
/// a cap) is left to `quote` itself, which the engine's segments are cut by (`Segments::trim`).
pub fn shares(p: &Params, s: &dyn State, pool: &Pool, i: usize) -> Option<(Option<u32>, Vec<(u64, u64)>, Vec<(u64, u64)>)> {
    if i > 1 {
        return None;
    }
    let (h, zf) = (pool.address, i == 0);
    match p.kind {
        // (Oracle: the PoolManager's swap, refused past a tick move of 912: a cap `trim` finds)
        Kind::Plain | Kind::Gate(_) | Kind::Oracle => Some((None, vec![], vec![])),
        Kind::Fee(sl) => Some((None, vec![], vec![(slot(s, h, sl).saturating_to(), 10_000)])),
        Kind::Bvcc(sl) => Some((None, vec![], if (slot(s, h, sl) >> 24usize) & U256::from(0xffu8) != U256::ZERO { vec![] } else { vec![(1, 10_000)] })),
        Kind::Stable => {
            let pm = Pm::new(s, pool.hub, pool.id, p.ts);
            Some((Some(stable_fee(s, h, pool.id, pm.rd(pm.base) & mask(160), zf)?), vec![], vec![]))
        }
        Kind::Never | Kind::Weth(..) => None,
    }
}

/// A WETH hook's swap (`Kind::Weth`): what it wraps or unwraps 1:1, at most what the PoolManager holds of the output
/// (`quote`'s `have`): the cap of one affine segment of rate 1. None for every other kind.
pub fn wrap_cap(p: &Params, s: &dyn State, pool: &Pool, i: usize) -> Option<U256> {
    let Kind::Weth(wzf, weth, bal) = p.kind else { return None };
    let zf = i == 0;
    (i <= 1).then(|| if zf == wzf { s.balance(pool.hub) } else { slot(s, weth, mapkey(U256::from_be_bytes(pool.hub.into_word().0), bal)) })
}
