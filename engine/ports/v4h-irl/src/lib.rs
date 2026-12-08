use alloy_primitives::{Address, B256, I256, U256, address, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures pinned to one block.
pub trait State {
    fn executor(&self) -> Address { address!("e10bb3d42f39d1e063c04ff5b3fac977031104bc") }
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

/// Hook permission bits (low 14 of its address): beforeSwap, afterSwap, beforeSwapReturnDelta, afterSwapReturnDelta.
const FLAGS: u16 = 0x00cc;
/// MAX_TX_AMOUNT, MAX_WALLET_AMOUNT (10M, 20M IRL).
const MAX_TX: U256 = uint!(10000000000000000000000000_U256);
const MAX_WALLET: U256 = uint!(20000000000000000000000000_U256);
/// OpenZeppelin v5 ERC20 storage namespace (balances at its base).
const OZ: U256 = uint!(0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00_U256);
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

/// Learned once per pool: the key's tick spacing, the side of WETH (the hook's `weth`), and the bases of the balance
/// mappings of WETH and of the other token (where the PoolManager's `balanceOf` sits; None if not found).
pub struct Params {
    pub ts: i32,
    pub weth0: bool,
    pub wbal: U256,
    pub tbal: Option<U256>,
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
    fn new(p: &Params, s: &'a dyn State, pool: &Pool) -> W<'a> {
        let base = mapkey(U256::from_be_bytes(pool.id.0), U256::from(6u8));
        let s0 = rd(s, pool.hub, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, pool.hub, base + U256::from(3u8)) & mask(128) };
        W { s, pm: pool.hub, ts: p.ts, base, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() }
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

    /// Pool.swap for exact input `x` at the pool's LP fee plus any protocol fee, on `st` (updated): (amount out, unspent input).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity to the price where the next
    /// unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, probe: bool) -> Option<(U256, U256)> {
        if st.sqrt.is_zero() || self.lp > 1_000_000 || (x.is_zero() && !probe) || x.bit_len() > 127 {
            return None;
        }
        let (pr, lp) = (if zf { self.pr & 0xfff } else { self.pr >> 12 }, self.lp);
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

fn view(s: &dyn State, to: Address, data: &[u8]) -> Option<Vec<u8>> {
    s.call(to, data).filter(|d| d.len() >= 32)
}

fn get(s: &dyn State, to: Address, sig: &str) -> Option<U256> {
    view(s, to, &keccak256(sig.as_bytes())[..4]).map(|d| U256::from_be_slice(&d[..32]))
}

fn aw(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

/// Base of `token`'s balance mapping (OZ v5 namespace or slot 0..63): the one holding `holder`'s `balanceOf`.
fn bal_base(s: &dyn State, token: Address, holder: Address) -> Option<U256> {
    let mut d = keccak256(b"balanceOf(address)")[..4].to_vec();
    d.extend_from_slice(&aw(holder).to_be_bytes::<32>());
    let b = U256::from_be_slice(&view(s, token, &d)?[..32]);
    if b.is_zero() {
        return None;
    }
    std::iter::once(OZ).chain((0..64u8).map(U256::from)).find(|&k| rd(s, token, mapkey(aw(holder), k)) == b)
}

/// IRLUniswapV4Hook: permission bits 0x00cc, `poolManager()` == hub, `weth()` one of the tokens, its constants
/// (PROGRAMMABLE_FEE_BPS 30, MAX_TX_AMOUNT, MAX_WALLET_AMOUNT, LAUNCH_TAX_DURATION 1 day), and its storage layout checked
/// against its getters (slot 3 bytes 0/1 = limitsEnabled / launchTaxEnabled, slot 4 bits 160.. = callbackGasLimit, slot 8 =
/// launchTimestamp); tick spacing from the key hash.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let h = p.address;
    if p.tokens.len() != 2 || (lo(aw(h)) as u16) & 0x3fff != FLAGS || get(s, h, "poolManager()")? != aw(p.hub) {
        return None;
    }
    let c = [("PROGRAMMABLE_FEE_BPS()", U256::from(30)), ("MAX_TX_AMOUNT()", MAX_TX), ("MAX_WALLET_AMOUNT()", MAX_WALLET), ("LAUNCH_TAX_DURATION()", U256::from(86400))];
    let (s3, s4) = (rd(s, h, U256::from(3)), rd(s, h, U256::from(4)));
    let l = [
        ("limitsEnabled()", s3 & mask(8)),
        ("launchTaxEnabled()", (s3 >> 8usize) & mask(8)),
        ("callbackGasLimit()", (s4 >> 160usize) & mask(32)),
        ("launchTimestamp()", rd(s, h, U256::from(8))),
    ];
    if c.iter().chain(l.iter()).any(|&(f, v)| get(s, h, f) != Some(v)) {
        return None;
    }
    let weth = get(s, h, "weth()")?;
    let weth0 = weth == aw(p.tokens[0]);
    if !weth0 && weth != aw(p.tokens[1]) {
        return None;
    }
    let s0 = rd(s, p.hub, mapkey(U256::from_be_bytes(p.id.0), U256::from(6u8)));
    let lp: u32 = ((s0 >> 208usize) & mask(24)).to();
    let ts = [lp, 0x800000].into_iter().find_map(|fee| (1..=32767).find(|&ts| key_hash(p, fee, ts) == p.id))?;
    let wbal = bal_base(s, p.tokens[!weth0 as usize], p.hub)?;
    Some(Params { ts, weth0, wbal, tbal: bal_base(s, p.tokens[weth0 as usize], p.hub) })
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// (output, marginal rate after it). Tax rate r = 10% while the launch tax is active (launchTaxEnabled, slot 3 byte 1, and
/// not 1 day past launchTimestamp, slot 8, when set), else 4%; always taken in WETH from the PoolManager (needs its WETH
/// balance >= the tax). Buy (WETH in): beforeSwap takes floor(x r / 100), the core swaps the rest exact in. Sell: the core
/// swaps x; afterSwap takes floor(out r / 100) of the WETH output. While limitsEnabled (slot 3 byte 0): the token side of
/// the core swap <= MAX_TX_AMOUNT and on a buy our executor's token balance + output <= MAX_WALLET_AMOUNT. None during
/// the hook's own buyback (slot 4 byte 24), on a partial fill or overflow. With no input and `rate`: the spot rate.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let h = pool.address;
    let s3 = rd(s, h, U256::from(3));
    if !((rd(s, h, U256::from(4)) >> 192usize) & mask(8)).is_zero() {
        return None;
    }
    let (limits, tax) = (!(s3 & mask(8)).is_zero(), !((s3 >> 8usize) & mask(8)).is_zero());
    let lt = rd(s, h, U256::from(8));
    let r = U256::from(if tax && (lt.is_zero() || U256::from(s.timestamp()) < lt + U256::from(86400)) { 10 } else { 4 });
    let (zf, buy) = (i == 0, (i == 0) == p.weth0);
    let (weth, tok) = (pool.tokens[!p.weth0 as usize], pool.tokens[p.weth0 as usize]);
    let pmw = rd(s, weth, mapkey(aw(pool.hub), p.wbal));
    let w = W::new(p, s, pool);
    let core = if buy { x - x * r / U256::from(100) } else { x };
    let out = if x.is_zero() {
        U256::ZERO
    } else {
        let mut st = w.st;
        let (out, rem) = w.walk(&mut st, zf, core, false)?;
        if !rem.is_zero() {
            return None;
        }
        let fee = if buy { x * r / U256::from(100) } else { out * r / U256::from(100) };
        if fee > pmw || (limits && if buy { out > MAX_TX || rd(s, tok, mapkey(aw(s.executor()), p.tbal?)) + out > MAX_WALLET } else { x > MAX_TX }) {
            return None;
        }
        if buy { out } else { out - fee }
    };
    let slope = if !rate {
        0.0
    } else {
        let mut st = w.st;
        w.walk(&mut st, zf, core, true)?;
        let sp = f64_of(st.sqrt) / 2f64.powi(96);
        let m = if st.liq.is_zero() { 0.0 } else if zf { sp * sp } else { 1.0 / (sp * sp) };
        if buy { m } else { m * (1.0 - f64_of(r) / 100.0) }
    };
    Some((out, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` swapped by our executor with empty hookData (the hook's
/// trader = our executor). Reads with State::slot only: hook slots 3, 4, 8; the PoolManager's WETH balance; on a buy while
/// limits are on, our executor's token balance; PoolManager slot0, liquidity, tick bitmap words and ticks' net liquidity;
/// the block timestamp (launch tax window).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate just after swapping x: price^(+-2) where the core swap ends, LP fee not deducted; times (1 - r/100) on a
/// sell (its floor adds at most one unit); a buy's tax floor can add one input unit, so no factor there.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}

/// What `quote` keeps around the PoolManager's own swap in direction i, for `ports::segments` (the first pass): the LP
/// fee its walk runs at (None: the stored one) and the parts of the input taken before it and of the output after it,
/// each rounded separately as `quote` rounds it (num / den of the amount). Every other condition of `quote` (a refusal,
/// a cap) is left to `quote` itself, which the engine's segments are cut by (`Segments::trim`).
pub fn shares(p: &Params, s: &dyn State, pool: &Pool, i: usize) -> Option<(Option<u32>, Vec<(u64, u64)>, Vec<(u64, u64)>)> {
    if i > 1 {
        return None;
    }
    let h = pool.address;
    let (s3, lt) = (rd(s, h, U256::from(3)), rd(s, h, U256::from(8)));
    let tax = !((s3 >> 8usize) & mask(8)).is_zero();
    let r = if tax && (lt.is_zero() || U256::from(s.timestamp()) < lt + U256::from(86400)) { 10 } else { 4 };
    Some(if (i == 0) == p.weth0 { (None, vec![(r, 100)], vec![]) } else { (None, vec![], vec![(r, 100)]) })
}
