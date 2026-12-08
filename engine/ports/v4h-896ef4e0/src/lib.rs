use alloy_primitives::{Address, B256, I256, U256, address, keccak256, ruint::Uint, uint};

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

/// `address` is the hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1].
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


/// What the model needs about the deployed hook (unverified code: read from its bytecode and real swaps, see REPORT.md).
/// `exec`: the swap's sender (our executor) and `origin`: tx.origin (our sender), the keys of the hook's two per-address
/// maps. `hi`: the executor's transaction leaves the hook more gas than its threshold (word 11) and at most the chain's
/// maximum transaction gas, which is the only window where the fee is the fixed one (word 12) and the swap is not treated as
/// a simulation. `max_tx`: ArbGasInfo.getMaxTxGasLimit() (None: the call did not answer).
pub struct Params {
    pub ts: i32,
    pub exec: Address,
    pub origin: Address,
    pub hi: bool,
    pub max_tx: Option<u64>,
}

/// Our executor and the EOA that sends its transactions.
pub const EXECUTOR: Address = address!("f5b233731fdd5e84026fe923ccc18ee3876673b5");
pub const ORIGIN: Address = address!("4583a83aca9719040e4acbecf1b46c9812b55888");
const ARB_GAS_INFO: Address = address!("000000000000000000000000000000000000006c");
const OVERRIDE: u32 = 0x40_0000;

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
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(&pool.id.0);
        k[63] = 6;
        let base = U256::from_be_bytes(keccak256(k).0);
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

    /// Pool.swap for exact input `x` with LP fee `lp`, on `st` (updated). Returns (amount out, unspent input, swap fee).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity to the price where the
    /// next unit trades.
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

fn key_hash(c: [Address; 3], fee: U256, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    k[12..32].copy_from_slice(c[0].as_slice());
    k[44..64].copy_from_slice(c[1].as_slice());
    k[92..96].copy_from_slice(&fee.to_be_bytes::<32>()[28..]);
    k[96..128].copy_from_slice(&word(ts as i64).to_be_bytes::<32>());
    k[140..160].copy_from_slice(c[2].as_slice());
    keccak256(k)
}

fn arg(d: &[u8], i: usize) -> Option<U256> {
    d.get(32 * i..32 * i + 32).map(U256::from_be_slice)
}

fn addr(d: &[u8], i: usize) -> Option<Address> {
    arg(d, i).filter(|w| w.bit_len() <= 160).map(|w| Address::from_word(w.into()))
}

/// Recognised by its address flags (0x583: beforeSwap, afterAdd/RemoveLiquidity and their delta flags) and its own views:
/// poolManager() 0xdc4c90d3, poolId() 0xefb1ef0a, the PoolKey view 0x182148ef (currency0, currency1, fee 0x800000 = dynamic,
/// tickSpacing, hook) hashing to the pool id, and the 8-word fee table 0xba13a572. The hook serves exactly one pool.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let h = p.address;
    let b = h.as_slice();
    if p.tokens.len() != 2 || (u16::from_be_bytes([b[18], b[19]]) & 0x3fff) != 0x583 {
        return None;
    }
    let view = |sel: u32| s.call(h, &sel.to_be_bytes());
    let k = view(0x182148ef)?;
    let ts = arg(&k, 3).map(s24)?;
    let c = [addr(&k, 0)?, addr(&k, 1)?, addr(&k, 4)?];
    let ok = addr(&view(0xdc4c90d3)?, 0)? == p.hub
        && arg(&view(0xefb1ef0a)?, 0)? == U256::from_be_bytes(p.id.0)
        && view(0xba13a572)?.len() == 256
        && c == [p.tokens[0], p.tokens[1], h]
        && arg(&k, 2)? == U256::from(0x80_0000u32)
        && ts > 0
        && key_hash(c, U256::from(0x80_0000u32), ts) == p.id;
    let max_tx = s.call(ARB_GAS_INFO, &[0xaa, 0xe1, 0xcd, 0x4c]).and_then(|r| arg(&r, 0)).and_then(|v| u64::try_from(v).ok());
    ok.then_some(Params { ts, exec: EXECUTOR, origin: ORIGIN, hi: true, max_tx })
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// beforeSwap's lpFee override for the executor's REAL transaction (hook code, in order): not enabled (word 0 byte 26) or a
/// pool other than its own (word 4): no override; sender flagged in the map at word 8: no override; word 5 low byte set:
/// unmodelled (the real hook reverts with a division by zero); a flagged entry (bit 24..31 of the word) of the sender then
/// tx.origin in the map at word 9: its low 24 bits; else with word 11 set and the gas above it: word 12's low 24 bits; else,
/// word 10 bit 122 set: a fee drawn from three tiers by the block's hash (unmodelled); else word 0's bits 160..183. The
/// override flag 0x400000 is set and the pool manager validates the rest (at most 1,000,000). `None` = reverts or unmodelled.
fn lp_override(p: &Params, s: &dyn State, pool: &Pool) -> Option<Option<u32>> {
    let h = pool.address;
    let h0 = rd(s, h, U256::ZERO);
    if ((h0 >> 208usize) & U256::from(0xffu8)).is_zero() || rd(s, h, U256::from(4u8)) != U256::from_be_bytes(pool.id.0) {
        return Some(None);
    }
    let by = |a: Address, base: u8| rd(s, h, mapkey(U256::from_be_bytes(B256::left_padding_from(a.as_slice()).0), U256::from(base)));
    if !(by(p.exec, 8) & U256::from(0xffu8)).is_zero() {
        return Some(None);
    }
    if !(rd(s, h, U256::from(5u8)) & U256::from(0xffu8)).is_zero() {
        return None;
    }
    let fee = [p.exec, p.origin].into_iter().map(|a| by(a, 9)).find(|v| !((*v >> 24usize) & U256::from(0xffu8)).is_zero()).map(|v| lo(v) as u32 & 0xff_ffff);
    let fee = match fee {
        Some(f) => f,
        None if !rd(s, h, U256::from(11u8)).is_zero() && p.hi && p.max_tx.is_none_or(|m| rd(s, h, U256::from(11u8)) < U256::from(m)) => lo(rd(s, h, U256::from(12u8))) as u32 & 0xff_ffff,
        None if rd(s, h, U256::from(10u8)).bit(122) => return None,
        None => ((h0 >> 160usize) & mask(24)).to(),
    };
    let lp = (fee | OVERRIDE) & !OVERRIDE;
    (lp <= 1_000_000).then_some(Some(lp))
}

/// (the gas the hook must see above, the most it may see): the executor's transaction gas limit has to leave the hook a
/// gas amount in (first, second]: above, the fixed fee applies; at the second the hook takes the call for a simulation.
pub fn gas_window(p: &Params, s: &dyn State, pool: &Pool) -> Option<(u64, u64)> {
    Some((u64::try_from(rd(s, pool.address, U256::from(11u8))).ok()?, p.max_tx?))
}

/// (output, marginal rate after it).
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let w = W::new(p, s, pool);
    let lp = lp_override(p, s, pool)?.unwrap_or(w.lp);
    let zf = i == 0;
    let out = if x.is_zero() {
        U256::ZERO
    } else {
        let mut st = w.st;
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

/// Exact output of tokens[i] -> tokens[j] for exact input `x` through the pool and the hook, for the executor's REAL
/// transaction (not a simulation, gas as `Params::hi` says), the input settled at any point of the unlock. Reads State::slot
/// only: PoolManager slot0, liquidity, tick bitmap words and ticks' net liquidity; hook words 0, 4, 5, 10, 11, 12 and the
/// entries of the two maps (8: sender, 9: sender and tx.origin). None where the swap reverts or is not modelled: x = 0 or
/// >= 2^127, a partial fill, an LP fee above 1,000,000, the hook's unmodelled states (see `lp_override`).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate after x: (1 - fee) times the pool's price^(+-2) at the end price. The curve is concave (one fixed fee for
/// the whole swap), so this bounds every later rate; at x = 0 it is the spot rate.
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
    Some((lp_override(p, s, pool)?, vec![], vec![]))
}
