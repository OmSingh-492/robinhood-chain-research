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

/// Pool price state that swaps move.
#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    tick: i32,
    liq: U256,
}

/// What a hook adds to an exact-input swap in one direction, in the forms hook fees take: an LP fee in place of the stored
/// one (a dynamic-fee pool's override), a share of the input kept before the swap, a share of the output kept after it
/// (each floor(amount * num / den); den 0: none).
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Dir {
    pub lp: Option<u32>,
    pub tin: (u64, u64),
    pub tout: (u64, u64),
    /// the LP fee the hook sets depends on the amount: asked at each quote's own amount (`quote_at`'s `now`)
    pub each: bool,
}

/// Learned once per pool: the key's tick spacing and, per direction (0: currency0 in), what the hook adds; None: a
/// direction no form reproduces (it carries nothing).
pub struct Params {
    pub ts: i32,
    pub dir: [Option<Dir>; 2],
}

/// The shares a hook may keep are tried over these denominators (bps, pips, percent, per mille, 1e5, wad): the first that
/// fits every sample with one numerator.
const DENS: [u64; 6] = [10_000, 1_000_000, 100, 1_000, 100_000, 1_000_000_000_000_000_000];

fn share(v: U256, s: (u64, u64)) -> Option<U256> {
    if s.1 == 0 { Some(U256::ZERO) } else { muldiv(v, U256::from(s.0), U256::from(s.1)) }
}

fn part(s: (u64, u64)) -> f64 {
    if s.1 == 0 { 0.0 } else { s.0 as f64 / s.1 as f64 }
}

struct W<'a> {
    s: &'a dyn State,
    p: &'a Params,
    /// the PoolManager the pool lives in (the pool's hub: no chain's address is written here)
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

    /// Pool.swap for exact input `x` with LP fee `lp`, on `st` (updated). Returns (amount out, unspent input, swap fee).
    /// `probe` (for `slope`): once x is spent, keep walking through ranges without liquidity (they take and pay
    /// nothing) to the price where the next unit trades.
    fn walk(&self, st: &mut St, zf: bool, x: U256, lp: u32, probe: bool) -> Option<(U256, U256, u32)> {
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
        (out.bit_len() <= 127).then_some((out, rem, fee))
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

/// Take hook (0x0d36..): word 1 = other currency, bps via getter 0x1464fed9 (immutable). A hook without that getter is a
/// pure pass-through (0xc3c7.., whose proxy helper returns empty deltas): bps 0. None unless the key fee is the static slot0 lpFee and the hook's stored currency is one of the pool's two.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.hub.is_zero() || p.tokens.len() != 2 {
        return None;
    }
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(&p.id.0);
    k[63] = 6;
    let s0 = rd(s, p.hub, U256::from_be_bytes(keccak256(k).0));
    let fee: u32 = ((s0 >> 208usize) & mask(24)).to();
    let ts = (1..=32767).find(|&ts| key_hash(p, fee, ts) == p.id)?;
    let (fee_tok, bps) = match s.call(p.address, &[0x14, 0x64, 0xfe, 0xd9]) {
        Some(b) => (1 - p.tokens.iter().position(|t| *t == addr(rd(s, p.address, U256::ONE)))?, U256::from_be_slice(&b)),
        None => (0, U256::ZERO),
    };
    if bps > E4 {
        return None;
    }
    // the taxed currency in: its share is kept before the swap; out: after it
    let b: u64 = bps.to();
    let mut dir = [Some(Dir::default()); 2];
    if b > 0 {
        dir[fee_tok] = Some(Dir { tin: (b, 10_000), ..Dir::default() });
        dir[1 - fee_tok] = Some(Dir { tout: (b, 10_000), ..Dir::default() });
    }
    Some(Params { ts, dir })
}

/// A hook's forms found from what our own execution gets: `ours(i, j, x)` is the real swap's output for exact input x
/// (None: it reverts or pays nothing), `key` the pool key's (fee, tick spacing), `sizes` the inputs to try per direction.
/// Per direction the simplest form that reproduces EVERY sample to the unit: the PoolManager's own math at the stored LP
/// fee; at another LP fee (a dynamic-fee pool's override); with a share of the output kept; with a share of the input
/// kept. At least 3 sizes must execute, and a share must be fixed to one numerator by them (a large enough sample);
/// else the direction is None. None when neither direction has a form. A form is tried only where the PoolManager lets
/// a hook do it: another LP fee on a dynamic-fee key with a beforeSwap hook, a share of the input with the before-swap
/// delta permission, a share of the output with either delta permission (the hook address's flag bits). Nothing here is
/// read from the hook: what it does is learned, never tabled; the engine's audit and every plan's own simulation keep
/// checking it.
pub fn learned(s: &dyn State, p: &Pool, key: (u32, i32), ours: &dyn Fn(usize, usize, U256) -> Option<U256>, sizes: [&[U256]; 2]) -> Option<Params> {
    if p.hub.is_zero() || p.tokens.len() != 2 || key.1 <= 0 || key_hash(p, key.0, key.1) != p.id {
        return None;
    }
    let mut q = Params { ts: key.1, dir: [None; 2] };
    let flags = u16::from_be_bytes([p.address.0[18], p.address.0[19]]) & 0x3fff;
    // (what the hook may change: the LP fee, the input, the output)
    let may = (key.0 == 0x800000 && flags & 0x80 != 0, flags & 0x8 != 0, flags & 0xc != 0);
    for i in 0..2 {
        let samples: Vec<(U256, U256)> = sizes[i].iter().filter(|x| !x.is_zero() && x.bit_len() <= 127).filter_map(|&x| ours(i, 1 - i, x).filter(|r| !r.is_zero()).map(|r| (x, r))).collect();
        if samples.len() < 3 {
            continue;
        }
        let d = {
            let w = W::new(&q, s, p);
            let zf = i == 0;
            // the manager's own math for input x at LP fee lp (None: no fill)
            let out = |x: U256, lp: u32| -> Option<U256> {
                let mut st = w.st;
                let (o, rem, _) = w.walk(&mut st, zf, x, lp, false)?;
                rem.is_zero().then_some(o)
            };
            fit(&samples, w.lp, &out, may)
        };
        // (kept only where the form as `quote` runs it gives every sample: the fit and the quote are one arithmetic)
        q.dir[i] = d;
        // (a fee asked at each amount is checked by the caller, who can ask the hook)
        if d.is_some_and(|d| !d.each) && !samples.iter().all(|&(x, r)| quote(&q, s, p, i, 1 - i, x) == Some(r)) {
            q.dir[i] = None;
        }
    }
    q.dir.iter().any(|d| d.is_some()).then_some(q)
}

/// The simplest form under which `out` (the manager's math: input, LP fee -> output) gives every sample (input, output).
fn fit(samples: &[(U256, U256)], stored: u32, out: &dyn Fn(U256, u32) -> Option<U256>, may: (bool, bool, bool)) -> Option<Dir> {
    // the manager's own math at the stored fee
    if samples.iter().all(|&(x, r)| out(x, stored) == Some(r)) {
        return Some(Dir::default());
    }
    // another LP fee: the fees under which each sample comes out right are an interval (the output falls as the fee rises);
    // where every sample has one but no fee serves them all, the hook's fee depends on the amount (asked at each, `each`)
    let (mut lo, mut hi, mut each) = if may.0 { (0u32, 999_999u32, Some(0u32)) } else { (1, 0, None) };
    for &(x, r) in samples.iter().filter(|_| may.0) {
        // the least fee paying at most r, the greatest paying at least r
        let (mut a, mut b) = (0u32, 1_000_000u32);
        while a < b {
            let m = (a + b) / 2;
            if out(x, m).is_some_and(|y| y > r) { a = m + 1 } else { b = m }
        }
        let first = a;
        let (mut a, mut b) = (first, 1_000_000u32);
        while a < b {
            let m = (a + b) / 2;
            if out(x, m).is_some_and(|y| y >= r) { a = m + 1 } else { b = m }
        }
        if first > 999_999 || a == first || out(x, first) != Some(r) {
            (lo, hi, each) = (1, 0, None);
            break;
        }
        (lo, hi, each) = (lo.max(first), hi.min(a - 1), each.map(|_| first));
    }
    if lo <= hi {
        // (the interval's low end; where the samples leave more than one fee the largest sample has fixed the rest)
        return Some(Dir { lp: Some(lo), ..Dir::default() });
    }
    if let Some(f) = each {
        return Some(Dir { lp: Some(f), each: true, ..Dir::default() });
    }
    // a share of the output kept: floor(n * num / den) = n - r on every sample, for one num
    let nat: Option<Vec<(U256, U256)>> = samples.iter().map(|&(x, r)| out(x, stored).filter(|n| *n >= r).map(|n| (n, n - r))).collect();
    if let Some(v) = nat.filter(|_| may.2)
        && let Some(sh) = one_share(&v)
    {
        return Some(Dir { tout: sh, ..Dir::default() });
    }
    // a share of the input kept: the inputs that pay exactly r are an interval [a, b]; floor(x * num / den) in [x - b, x - a]
    if !may.1 {
        return None;
    }
    let mut v = vec![];
    for &(x, r) in samples {
        let (mut a, mut b) = (U256::ZERO, x);
        while a < b {
            let m = (a + b) >> 1usize;
            if out(m, stored).is_some_and(|y| y >= r) { b = m } else { a = m + ONE }
        }
        let least = a;
        if out(least, stored) != Some(r) {
            return None;
        }
        let (mut a, mut b) = (least, x);
        while a < b {
            let m = (a + b + ONE) >> 1usize;
            if out(m, stored).is_some_and(|y| y <= r) { a = m } else { b = m - ONE }
        }
        v.push((x, x - a, x - least));
    }
    DENS.iter().find_map(|&den| {
        let d = U256::from(den);
        // num with fee_lo <= floor(x num / den) <= fee_hi: num in [ceil(fee_lo den / x), ceil((fee_hi + 1) den / x) - 1]
        let (mut lo, mut hi) = (U256::ZERO, d);
        for &(x, flo, fhi) in &v {
            lo = lo.max(div_up(flo.checked_mul(d)?, x));
            hi = hi.min(div_up((fhi + ONE).checked_mul(d)?, x).checked_sub(ONE)?);
        }
        (lo == hi && !lo.is_zero() && lo < d).then(|| Dir { tin: (lo.to::<u64>(), den), ..Dir::default() })
    })
}

/// The one share num/den (den of `DENS`) with floor(n * num / den) = t for every (n, t), where the samples fix it.
fn one_share(v: &[(U256, U256)]) -> Option<(u64, u64)> {
    DENS.iter().find_map(|&den| {
        let d = U256::from(den);
        let (mut lo, mut hi) = (U256::ZERO, d);
        for &(n, t) in v {
            if n.is_zero() {
                return None;
            }
            lo = lo.max(div_up(t.checked_mul(d)?, n));
            hi = hi.min(div_up((t + ONE).checked_mul(d)?, n).checked_sub(ONE)?);
        }
        (lo == hi && !lo.is_zero() && lo < d).then(|| (lo.to::<u64>(), den))
    })
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// (output, marginal rate after it). With no input and `rate`: the rate of the first unit, the largest of the curve (the
/// engine's spot bound). The PoolManager's own balance is not read: it holds every pool's tokens, far above one pool's
/// payout, and a model that read it would move with every swap of any pool.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool, now: Option<[Option<u32>; 2]>) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let (zf, d) = (i == 0, p.dir[i]?);
    let w = W::new(p, s, pool);
    // an LP fee the hook sets: its answer at this state where the caller asked it (`now`; None there: no override now, no
    // quote), else the one learned
    let lp = match (d.lp, now) {
        (Some(_), Some(f)) => f[i]?,
        (lp, _) => lp.unwrap_or(w.lp),
    };
    let xs = x.checked_sub(share(x, d.tin)?)?;
    let net = if x.is_zero() {
        U256::ZERO
    } else {
        let mut st = w.st;
        let (out, rem, _) = w.walk(&mut st, zf, xs, lp, false)?;
        if !rem.is_zero() {
            return None;
        }
        out - share(out, d.tout)?
    };
    let slope = if !rate {
        0.0
    } else {
        let mut st = w.st;
        let (_, _, fee) = w.walk(&mut st, zf, xs, lp, true)?;
        let (g, sp) = (1.0 - fee as f64 / 1e6, f64_of(st.sqrt) / 2f64.powi(96));
        let m = if st.liq.is_zero() { 0.0 } else if zf { g * sp * sp } else { g / (sp * sp) };
        m * (1.0 - part(d.tin)) * (1.0 - part(d.tout))
    };
    Some((net, slope))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`. Reads with State::slot only: PoolManager slot0,
/// liquidity, tick bitmap words and ticks' net liquidity.
/// No clock. Taxed currency in: x - floor(x*bps/1e4) is swapped (the PoolManager must hold the take); taxed currency out:
/// out - floor(out*bps/1e4) is paid. Not modelled (unreadable from storage): the hook's helper may revert for an
/// unauthorised source (`sourceStatus()` is 1 at the tested block).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false, None).map(|r| r.0)
}

/// Marginal rate just after swapping x: (1 - bps/1e4) times the pool's (1 - fee) * price^(+-2) at the end price.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true, None).map(|r| r.1)
}

/// `quote` and `slope` with the LP fees the hook answers at this state (`asked`), per direction.
pub fn quote_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, now: [Option<u32>; 2]) -> Option<U256> {
    eval(p, s, pool, i, j, x, false, Some(now)).map(|r| r.0)
}

pub fn slope_at(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, now: [Option<u32>; 2]) -> Option<f64> {
    eval(p, s, pool, i, j, x, true, Some(now)).map(|r| r.1)
}

/// Whether a direction's form is an LP fee of the hook's own (a dynamic-fee pool's override): a fee the hook can change
/// from one swap to the next, so the engine asks it at each state (`before_swap`, `override_of`) and never trusts
/// the one learned.
pub fn asks(p: &Params) -> bool {
    p.dir.iter().flatten().any(|d| d.lp.is_some())
}

/// Whether direction i's LP fee is asked at each quote's own amount (`Dir::each`).
pub fn each(p: &Params, i: usize) -> bool {
    p.dir.get(i).copied().flatten().is_some_and(|d| d.each)
}

/// The call the PoolManager makes before a swap of this pool by `sender` (exact input `x`, direction `zf`): beforeSwap
/// (sender, key with the dynamic-fee flag, (zeroForOne, -x, the price limit), no hook data).
pub fn before_swap(p: &Params, pool: &Pool, sender: Address, zf: bool, x: U256) -> Vec<u8> {
    let w = |v: U256| v.to_be_bytes::<32>();
    let a = |x: Address| w(U256::from_be_slice(x.as_slice()));
    let mut d = keccak256(b"beforeSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),bytes)")[..4].to_vec();
    for v in [a(sender), a(pool.tokens[0]), a(pool.tokens[1]), w(U256::from(0x800000u32)), word(p.ts as i64).to_be_bytes::<32>(), a(pool.address), w(U256::from(zf as u8)), w(U256::ZERO.wrapping_sub(x)), w(if zf { MIN_SQRT + ONE } else { MAX_SQRT - ONE }), w(U256::from(0x140u32)), w(U256::ZERO)] {
        d.extend(v);
    }
    d
}

/// The LP fee in a beforeSwap answer (selector, delta, fee): Some where the hook overrides it (flag 0x400000), keeps no
/// delta of its own and the fee is one a pool can charge.
pub fn override_of(r: &[u8]) -> Option<u32> {
    let fee = U256::from_be_slice(r.get(64..96)?);
    let lp = (fee & U256::from(0x3fffffu32)).to::<u32>();
    (r.len() == 96 && r[32..64].iter().all(|b| *b == 0) && fee >> 24usize == U256::ZERO && fee.bit(22) && lp <= 1_000_000).then_some(lp)
}
