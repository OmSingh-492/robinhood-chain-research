//! SatsfunHook (Uniswap V4 hook 0x8067..a0cc, Etherscan-verified, solc 0.8.26): a plain V4 pool (LP fee 0) whose hook taxes
//! the "pair" currency of every swap by the token's taxBps: exact input in the pair is taxed before the swap (tax = x*bps/1e4 taken,
//! the pool swaps x - tax), exact input out of the pair after it (net = out - out*bps/1e4). The tax is split into owed balances
//! and optionally pushed to the token (holders) inside the swap.
use alloy_primitives::{Address, B256, I256, U256, keccak256, ruint::Uint, uint};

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

const PM: Address = alloy_primitives::address!("360e68faccca8ca495c1b759fd9eee466db9fb32");
const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const MIN_SQRT: U256 = uint!(4295128739_U256);
const MAX_SQRT: U256 = uint!(1461446703485210103287273052203988822378723970342_U256);
const DYNAMIC_FEE: u32 = 0x800000;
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


fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// A V4 pool inside the PoolManager (Pool.swap on slot0, liquidity, tick bitmap and ticks read with State::slot).
struct Book<'a> {
    s: &'a dyn State,
    base: U256,
    ts: i32,
    st: St,
    pr: u32,
    lp: u32,
}

/// keccak256(abi.encode(PoolKey)) for the pool: the PoolId.
fn key_id(p: &Pool, fee: u32, ts: i32) -> B256 {
    let mut k = [0u8; 160];
    k[12..32].copy_from_slice(p.tokens[0].as_slice());
    k[44..64].copy_from_slice(p.tokens[1].as_slice());
    k[93..96].copy_from_slice(&fee.to_be_bytes()[1..]);
    k[96..128].copy_from_slice(&U256::from(ts as u32).to_be_bytes::<32>());
    k[140..160].copy_from_slice(p.address.as_slice());
    keccak256(k)
}

/// Tick spacing of the pool's key (the key's fee is the slot0 LP fee for a static fee, or the dynamic flag).
fn find_ts(s: &dyn State, p: &Pool) -> Option<i32> {
    let base = U256::from_be_bytes(keccak256([p.id.0, U256::from(6u8).to_be_bytes::<32>()].concat()).0);
    let lp: u32 = ((rd(s, PM, base) >> 208usize) & mask(24)).to();
    (1..=32767).find(|&ts| [lp, DYNAMIC_FEE].iter().any(|&f| key_id(p, f, ts) == p.id))
}

impl<'a> Book<'a> {
    fn new(s: &'a dyn State, pool: &Pool, ts: i32) -> Option<Book<'a>> {
        if pool.hub != PM || pool.tokens.len() != 2 {
            return None;
        }
        let base = U256::from_be_bytes(keccak256([pool.id.0, U256::from(6u8).to_be_bytes::<32>()].concat()).0);
        let s0 = rd(s, PM, base);
        let st = St { sqrt: s0 & mask(160), tick: s24(s0 >> 160usize), liq: rd(s, PM, base + U256::from(3u8)) & mask(128) };
        (!st.sqrt.is_zero()).then_some(Book { s, base, ts, st, pr: ((s0 >> 184usize) & mask(24)).to(), lp: ((s0 >> 208usize) & mask(24)).to() })
    }

    fn pm(&self, k: U256) -> U256 {
        rd(self.s, PM, k)
    }

    fn next_tick(&self, tick: i32, lte: bool) -> (i32, bool) {
        let ts = self.ts;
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

    /// Pool.swap for exact input `x` with LP fee `lp` (protocol fee from slot0), on `st` (updated). Returns (amount out,
    /// unspent input, swap fee). `probe` (for `slope`): once x is spent keep walking through ranges without liquidity.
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

    /// Plain swap: (output, marginal-rate factor g * price^(+-2) after the swap) for exact input x; None on partial fill.
    fn swap(&self, zf: bool, x: U256, rate: bool) -> Option<(U256, f64)> {
        let mut st = self.st;
        let (out, rem, fee) = self.walk(&mut st, zf, x, self.lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        let m = if !rate {
            0.0
        } else {
            let mut st = self.st;
            self.walk(&mut st, zf, x, self.lp, true)?;
            let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
            if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) }
        };
        Some((out, m))
    }

    /// Most of token j the pool's ranges can hold in total (every range entirely in j, rounded up): bounds any payout of j.
    fn cap(&self, j: usize) -> Option<U256> {
        let ts = self.ts as i64;
        let (mut liq, mut prev, mut tot) = (0i128, MIN_TICK, U256::ZERO);
        let (lo_w, hi_w) = ((MIN_TICK as i64).div_euclid(ts) >> 8, (MAX_TICK as i64).div_euclid(ts) >> 8);
        let range = |liq: i128, a: i32, b: i32, tot: &mut U256| -> Option<()> {
            if liq > 0 && a < b {
                let (pa, pb, l) = (sqrt_at(a), sqrt_at(b), U256::from(liq as u128));
                *tot = tot.checked_add(if j == 0 { amount0(pa, pb, l, true)? } else { amount1(pa, pb, l, true)? })?;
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
}

/// Learned once per pool: the key's tick spacing and the hook's registered tax (immutable after registerToken).
pub struct Params {
    ts: i32,
    bps: u64,
    pair_is0: bool,
}

const BPS: u64 = 10_000;
const CONFIGS: u8 = 3; // storage slot of `mapping(address token => Config) configs`

/// Hook storage slot of configs[token] (first of its words).
fn cfg_slot(token: Address) -> U256 {
    mapkey(U256::from_be_slice(token.as_slice()), U256::from(CONFIGS))
}

pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.hub != PM || p.tokens.len() != 2 {
        return None;
    }
    let ts = find_ts(s, p)?;
    let (a, b) = (p.tokens[0], p.tokens[1]);
    let h = p.address;
    // Satsfun-style Config: word 0 = creator | taxBps << 160, word 1 = pair | exists << 160 | toBurn << 168 [| toHolders << 184]
    let find = |token: Address, pair: Address, pair_is0: bool| {
        let (w0, w1) = (rd(s, h, cfg_slot(token)), rd(s, h, cfg_slot(token) + ONE));
        (w1.bit(160) && addr(w1 & mask(160)) == pair).then(|| Params { ts, bps: ((w0 >> 160usize) & mask(16)).to(), pair_is0 })
    };
    find(b, a, true).or_else(|| find(a, b, false))
}

fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || x.bit(127) || pool.hub != PM {
        return None;
    }
    let zf = i == 0;
    let bps = U256::from(p.bps);
    // the tax is on the pair currency: taken from the input before the swap, or from the output after it
    let pair_in = zf == p.pair_is0;
    let xs = if pair_in { x - x * bps / U256::from(BPS) } else { x };
    if xs.is_zero() {
        return None;
    }
    if pair_in && x != xs {
        // poolManager.take(pair, hook, tax) pays the tax from the PoolManager's own balance of the pair currency
        let pair = pool.tokens[i];
        let mut d = vec![0x70, 0xa0, 0x82, 0x31];
        d.extend(U256::from_be_slice(PM.as_slice()).to_be_bytes::<32>());
        let held = if pair.is_zero() { s.balance(PM) } else { U256::from_be_slice(s.call(pair, &d)?.get(..32)?) };
        if x - xs > held {
            return None;
        }
    }
    let (out, m) = Book::new(s, pool, p.ts)?.swap(zf, xs, rate)?;
    let net = if pair_in { out } else { out - out * bps / U256::from(BPS) };
    Some((net, m * (1.0 - p.bps as f64 / BPS as f64)))
}

/// Upper bound on the token `j` any exact-input swap can pay out: the pool's ranges hold at most this much of j in total
/// (every range entirely in j, rounded up); the tax only reduces what the swapper gets. Reads the whole tick bitmap.
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    if j > 1 {
        return None;
    }
    Book::new(s, pool, p.ts)?.cap(j)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`; None if the swap would revert or not consume all of x.
/// Reads with State::slot only: the hook's configs[token] (in `params`), PoolManager pool slot0, liquidity, tick bitmap
/// words and ticks' liquidityNet along the swap; State::call only for balanceOf(PoolManager) of the pair currency on a taxed pair input. No block or time dependence. Not modelled: reverts inside the hook's
/// reward distribution (an external call into the token to credit holders, when the registration has a holders share).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x: price after the swap * (1 - pool fee) * (1 - tax). Concave: the pool's
/// marginal rate is price*(1-fee), the price only moves against the trade and does not depend on liquidity; the tax factor
/// is constant (its floor adds at most one unit of noise), so the rate after x is the supremum of later rates.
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
        }
    }
}
