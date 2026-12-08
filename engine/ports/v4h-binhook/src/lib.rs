use alloy_primitives::{Address, B256, U256, keccak256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: fixtures pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); only `params` uses it
    fn number(&self) -> u64; // L2 block number
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts
    fn timestamp(&self) -> u64;
    /// Word `k` of the mapping at slot `base` (a bin bitmap). The engine answers words it holds whole without a read.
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

/// Hook permission bits (low 14 of its address): beforeInitialize, beforeAddLiquidity, beforeSwap, beforeSwapReturnDelta.
const FLAGS: u16 = 0x2888;
const ONE: U256 = U256::ONE;
/// The swap as SwapSegments (the first pass).
pub mod segments;

const Q128: U256 = uint!(0x100000000000000000000000000000000_U256);
const E6: U256 = uint!(1000000_U256);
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

fn bits(x: U256, at: usize, n: usize) -> u64 {
    lo((x >> at) & mask(n)) as u64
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
    let mut r = if a & 1 != 0 { uint!(0xfffcb933bd6fad37aa2d162d1a594001_U256) } else { Q128 };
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

fn muldiv(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn muldiv_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = muldiv(a, b, d)?;
    let rem = a.widening_mul::<256, 4, 512, 8>(b) % Uint::<512, 8>::from(d);
    if rem.is_zero() { Some(r) } else { r.checked_add(ONE) }
}

fn f64_of(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Learned once per pool: the key's tick spacing (from the key hash), its base fee and whether the protocol fee
/// controller names a collector (`TOKEN_JAR()`: one 32-byte word, a clean nonzero address); without one the hook charges
/// no protocol fee.
pub struct Params {
    pub ts: i32,
    pub fee: u32,
    pub collector: bool,
}

/// The pool's slot0 in the hook (`_pools[id].slot0`, one word) after `_refreshVolatility` at the block's timestamp.
struct Slot {
    active: i32,
    control: u64,
    maxacc: u64,
    vref: u64,
    rbin: i32,
}

impl Slot {
    fn read(s: &dyn State, w: U256) -> Option<Slot> {
        if bits(w, 0, 8) == 0 {
            return None;
        }
        let active = s24(w >> 8usize);
        let (filter, decay, red) = (bits(w, 32, 16), bits(w, 48, 16), bits(w, 64, 16));
        let (control, maxacc, acc) = (bits(w, 80, 24), bits(w, 104, 24), bits(w, 128, 24));
        let (mut vref, mut rbin, last) = (bits(w, 152, 24), s24(w >> 176usize), bits(w, 200, 40));
        if control != 0 {
            let now = s.timestamp();
            let elapsed = now.saturating_sub(last);
            if elapsed >= filter {
                vref = if elapsed >= decay { 0 } else { (acc * red).div_ceil(10_000) };
                rbin = active;
            }
        }
        Some(Slot { active, control, maxacc, vref, rbin })
    }

    /// `_binFee`: base + surcharge(accumulator of the bin), limited to 10x base and to MAX_FEE (100,000 pips).
    fn fee(&self, base: u32, bin: i32, ts: i32) -> u64 {
        let base = base as u64;
        if self.control == 0 {
            return base;
        }
        let acc = (self.vref + (bin as i64 - self.rbin as i64).unsigned_abs() * 10_000).min(self.maxacc);
        let sur = if acc == 0 {
            0
        } else {
            let mv = U256::from(acc * ts as u64);
            lo(muldiv_up(mv * mv, U256::from(self.control), uint!(100000000000000_U256)).unwrap().min(U256::from(u64::MAX))) as u64
        };
        base.saturating_add(sur).min((base * 10).min(100_000))
    }
}

/// `BinMath.priceX128FromSqrtPriceX96(getSqrtPriceAtTick(bin * ts))`.
fn price(bin: i32, ts: i32) -> U256 {
    let q = sqrt_at(bin * ts);
    muldiv(q, q, ONE << 64usize).unwrap()
}

struct W<'a> {
    s: &'a dyn State,
    h: Address,
    base: U256,
}

impl W<'_> {
    /// (reserve0, reserve1) of `_pools[id].bins[bin]`.
    fn bin(&self, bin: i32) -> (U256, U256) {
        let w = rd(self.s, self.h, mapkey(word(bin as i64), self.base + U256::from(2u8)));
        (w & mask(128), w >> 128usize)
    }

    /// TickBitmap.nextInitializedTickWithinOneWord(tick, 1, lte) on `_pools[id].bitmap`.
    fn within(&self, tick: i32, lte: bool) -> (i32, bool) {
        let c = if lte { tick } else { tick + 1 };
        let (wp, bp) = (c >> 8, (c & 255) as usize);
        let w = self.s.word(self.h, self.base + U256::from(3u8), wp as i64);
        if lte {
            let m = w & mask(bp + 1);
            if m.is_zero() { (c - bp as i32, false) } else { (c - (bp as i32 - (m.bit_len() as i32 - 1)), true) }
        } else {
            let m = w & !((ONE << bp) - ONE);
            if m.is_zero() { (c + (255 - bp as i32), false) } else { (c + (m.trailing_zeros() as i32 - bp as i32), true) }
        }
    }

    /// `_nextBin`: the next bin with shares strictly past `bin`, never beyond the pool's used range; None = InsufficientLiquidity.
    fn next(&self, bin: i32, zf: bool) -> Option<i32> {
        let range = rd(self.s, self.h, self.base + ONE);
        if zf {
            let (mut n, f) = self.within(bin - 1, true);
            if f {
                return Some(n);
            }
            let lowest = s24(range);
            let mut cur = n - 1;
            while cur >= lowest {
                let (m, f) = self.within(cur, true);
                if f {
                    return Some(m);
                }
                n = m;
                cur = n - 1;
            }
        } else {
            let (n, f) = self.within(bin, false);
            if f {
                return Some(n);
            }
            let highest = s24(range >> 24usize);
            let mut cur = n;
            while cur < highest {
                let (m, f) = self.within(cur, false);
                if f {
                    return Some(m);
                }
                cur = m;
            }
        }
        None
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

fn aw(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn get(s: &dyn State, to: Address, sig: &str, arg: Option<B256>) -> Option<Vec<u8>> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    if let Some(a) = arg {
        d.extend_from_slice(&a.0);
    }
    view(s, to, &d)
}

fn w0(d: &[u8], k: usize) -> Option<U256> {
    d.get(32 * k..32 * k + 32).map(U256::from_be_slice)
}

fn pools_base(id: B256) -> U256 {
    mapkey(U256::from_be_bytes(id.0), U256::from(3u8))
}

/// BinHookV2: permission bits 0x2888, `version()` == 2, `poolManager()` == hub, `getPool(id)` created and equal to the
/// `_pools` slot it is read from (ERC6909's three mappings, then `_pools` at slot 3), an ERC-20 currency0; base fee =
/// the PoolManager's slot0 LP fee (static: the hook refuses dynamic fees), tick spacing from the key hash.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let h = p.address;
    if p.tokens.len() != 2 || p.tokens[0].is_zero() || (lo(aw(h)) as u16) & 0x3fff != FLAGS {
        return None;
    }
    if w0(&get(s, h, "version()", None)?, 0)? != U256::from(2u8) || w0(&get(s, h, "poolManager()", None)?, 0)? != aw(p.hub) {
        return None;
    }
    let g = get(s, h, "getPool(bytes32)", Some(p.id))?;
    let sw = rd(s, h, pools_base(p.id));
    if w0(&g, 0)? != ONE || bits(sw, 0, 8) != 1 || s24(w0(&g, 1)?) != s24(sw >> 8usize) {
        return None;
    }
    let s0 = rd(s, p.hub, mapkey(U256::from_be_bytes(p.id.0), U256::from(6u8)));
    let fee = bits(s0, 208, 24) as u32;
    let ts = (fee <= 100_000).then(|| (1..=32767).find(|&ts| key_hash(p, fee, ts) == p.id))??;
    let ctl = w0(&get(s, p.hub, "protocolFeeController()", None)?, 0)?;
    let collector = !ctl.is_zero()
        && s.call(Address::from_word(B256::from(ctl)), &[0xe0, 0xef, 0x2b, 0x4b]).is_some_and(|d| d.len() == 32 && {
            let w = U256::from_be_slice(&d);
            w >> 160usize == U256::ZERO && !w.is_zero()
        });
    Some(Params { ts, fee, collector })
}

/// Best rate (out per in, after fees) at any bin from `bin` on in the swap's direction: price falls bin by bin the way
/// the swap moves, the fee is at least the base fee; bins are scanned until price x (1 - base fee) cannot beat the best.
fn best(p: &Params, sl: &Slot, bin: i32, zf: bool, pr: u32) -> f64 {
    let (mut b, mut top) = (bin, 0f64);
    let rate = |b: i32, fee: u64| {
        let px = f64_of(price(b, p.ts)) / 2f64.powi(128);
        (if zf { px } else { 1.0 / px }) * (1.0 - fee as f64 / 1e6) * (1.0 - pr as f64 / 1e6)
    };
    let lim = 665_454 / p.ts;
    while (-lim..=lim).contains(&b) {
        top = top.max(rate(b, sl.fee(p.fee, b, p.ts)));
        if rate(b, p.fee as u64) <= top && b != bin {
            break;
        }
        b += if zf { -1 } else { 1 };
    }
    top
}

/// (output, supremum of the marginal rate past it). beforeSwap fills the whole exact input on the bins (BinMath.swapStep,
/// output floored, fee per bin rounded up, the bin fee from `_binFee` after `_refreshVolatility` at the block's
/// timestamp), the PoolManager swaps zero, then the hook keeps the protocol fee ceil(out * rate / 1e6) of the output.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 || (x.is_zero() && !rate) || x.bit_len() > 127 {
        return None;
    }
    let zf = i == 0;
    let w = W { s, h: pool.address, base: pools_base(pool.id) };
    let sl = Slot::read(s, rd(s, w.h, w.base))?;
    let s0 = rd(s, pool.hub, mapkey(U256::from_be_bytes(pool.id.0), U256::from(6u8)));
    let pr = if p.collector { bits(s0, if zf { 184 } else { 196 }, 12) as u32 } else { 0 };
    let (mut bin, mut rem, mut out) = (sl.active, x, U256::ZERO);
    while !rem.is_zero() {
        let (r0, r1) = w.bin(bin);
        let (avail, rin) = if zf { (r1, r0) } else { (r0, r1) };
        if !avail.is_zero() {
            let px = price(bin, p.ts);
            let fee = U256::from(sl.fee(p.fee, bin, p.ts));
            let net = if zf { muldiv_up(avail, Q128, px)? } else { muldiv_up(avail, px, Q128)? };
            let gross = net + muldiv_up(net, fee, E6 - fee)?;
            let (sin, sout) = if rem >= gross {
                (gross, avail)
            } else {
                let n = rem - muldiv_up(rem, fee, E6)?;
                (rem, (if zf { muldiv(n, px, Q128)? } else { muldiv(n, Q128, px)? }).min(avail))
            };
            if (rin + sin).bit_len() > 128 {
                return None;
            }
            out += sout;
            rem -= sin;
        }
        if !rem.is_zero() {
            bin = w.next(bin, zf)?;
        }
    }
    let got = out - if pr == 0 { U256::ZERO } else { muldiv_up(out, U256::from(pr), E6)? };
    if got.bit_len() > 127 {
        return None;
    }
    Some((got, if rate { best(p, &sl, bin, zf, pr) } else { 0.0 }))
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x` swapped by our executor. Reads with State::slot only: the
/// hook's `_pools[id]` slot0, used-bin range, bins and bitmap words; the PoolManager's slot0 (protocol fee); the clock.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Supremum of the marginal rate at inputs >= x: the best bin rate from the bin where x ends, on in the swap direction.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}
