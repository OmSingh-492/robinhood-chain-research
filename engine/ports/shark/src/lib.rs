//! Poolshark Limit pools (family Shark): bit-exact port of `pool.swap(.., exactIn = true, ..)`.
//! Source versions (bytecode of the deployed implementation, its SwapCall and Ticks libraries equals the compile of):
//!   V0 0x215afe9a  poolshark-protocol/limit master 5e789ee (solc 0.8.13): no dynamic fee (FEE_DELTA_CONST = 0)
//!   V1 0x8212ce17  branch arb-mainnet 1fcd0e5 (solc 0.8.18): FEE_DELTA_CONST = owner.feeDeltaConst()
//!   V2 0x23105bea  arb-mainnet c43e4ad: V1 + `NextPriceExceeded` revert on a partial step
//!   V3 0xb9a8cf9d  arb-mainnet a48c891: V2 + fee const = owner.feeDeltaConsts(pool)
//!   V4 0x47a71509  branch mode-mainnet 506df9c: V3 + saturating accumulator subtraction
use alloy_primitives::ruint::Uint;
use alloy_primitives::{keccak256, Address, B256, I256, U256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn token_balance(&self, token: Address, account: Address) -> Option<U256> {
        let mut data = vec![0x70, 0xa0, 0x82, 0x31];
        data.extend_from_slice(account.into_word().as_slice());
        let word = self.call(token, &data)?;
        (word.len() == 32).then(|| U256::from_be_slice(&word))
    }
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ver {
    V0,
    V1,
    V2,
    V3,
    V4,
}

/// Immutables of the pool (appended clone arguments) and the source version of its implementation.
#[derive(Clone, Debug)]
pub struct Params {
    pub ver: Ver,
    pub owner: Address,
    pub token0: Address,
    pub token1: Address,
    pub min: U256,
    pub max: U256,
    pub genesis: u32,
    pub spacing: i32,
    pub fee: u32,
}

const IMPLS: [([u8; 20], Ver); 5] = [
    (hex20(*b"215afe9a2d7e1f8b82d221213d880f7e28e1dd03"), Ver::V0),
    (hex20(*b"8212ce17d271ed2378cc59bd234b670db7ad301e"), Ver::V1),
    (hex20(*b"23105bead9cc26a01946f4b8b3477a3876476640"), Ver::V2),
    (hex20(*b"b9a8cf9d5f31ba815ddaeba4098a40e643318826"), Ver::V3),
    (hex20(*b"47a71509a9b580cbe7e7bffa363491ce1249e05b"), Ver::V4),
];

/// Authenticated Poolshark clone family. Its executable prefix copies exactly 130
/// bytes of immutable arguments before delegating to the embedded implementation.
pub fn clone_implementation(code: &[u8]) -> Option<(Address, Ver, B256)> {
    const PREFIX: &[u8] = &alloy_primitives::hex!("36602c57343d527f9e4ac34f21c619cefc926c8bd93b54bf5a39c7ab2127a895af1cc0691d7e3dff593da1005b363d3d373d3d3d3d610082806062363936013d73");
    const SUFFIX: &[u8] = &alloy_primitives::hex!("5af43d3d93803e606057fd5bf3");
    const HASHES: [B256; 5] = [
        alloy_primitives::b256!("08052a3c6ad8a5008173cb2be058f16323b39b758a6588390a958af251f3eb0a"),
        alloy_primitives::b256!("aa272ef497d20e450649d649fc936a1d1cc842a23ad9447598083a98ea5add17"),
        alloy_primitives::b256!("3ae71e735be1f6f3c0ae242402b3e3a503efd48534c7978d872434b083db957e"),
        alloy_primitives::b256!("0258eb7fc8c9602cb029d844a598836576b78b14ac1e09abc3e3bfc35bcaded7"),
        alloy_primitives::b256!("a54748bedae8d801c987a2c791027fa736434940981ed1ea81ff018c297c23b7"),
    ];
    if code.len() != 228 || !code.starts_with(PREFIX) || &code[85..98] != SUFFIX || code[226..] != [0,130] {
        return None;
    }
    let address = Address::from_slice(&code[65..85]);
    IMPLS.iter().zip(HASHES).find(|((a, _), _)| a.as_slice() == address.as_slice())
        .map(|((_, version), hash)| (address, *version, hash))
}

/// The implementation links Solidity libraries at fixed addresses. Eleven
/// PUSH20 operands in the authenticated implementation and one transitive link
/// cover the deployed library graph. Check all hashes once at registration.
pub fn libraries_match(version: Ver, implementation: &[u8], mut code_hash: impl FnMut(Address) -> Option<B256>) -> Option<bool> {
    let (locations, nested, expected) = match version {
        Ver::V0 => ([5401, 4081, 3150, 3028, 2465, 2673, 2828, 3303, 3900, 3611, 3829],
            alloy_primitives::address!("414b73f989e7ca0653b5c98186749a348405e6d5"),
            alloy_primitives::b256!("3fb443049436aa858c1e54e40f2d284c4baddc01f6429d2fb0e5d88680145c83")),
        Ver::V1 => ([3637, 3178, 2468, 3780, 3325, 2853, 4032, 5355, 3056, 3851, 2698],
            alloy_primitives::address!("f04bf4e3e8157ba5b91bfda16e21be770e7ac790"),
            alloy_primitives::b256!("0f96b14a05dc83dd3d7a326ca5b0b212f396e19e0a3a1b2fe22d4fb5421a9438")),
        Ver::V2 => ([3637, 2853, 3178, 3325, 4032, 2468, 2698, 3056, 3780, 3851, 5355],
            alloy_primitives::address!("5288b2873578d01244228f5219f068c7a8438cf6"),
            alloy_primitives::b256!("bf443963651df628f7dbe596b580de653dbfb02e40e3bce3d82dddcaf6956110")),
        Ver::V3 => ([2468, 3325, 4032, 3851, 3178, 3637, 2698, 3780, 5355, 2853, 3056],
            alloy_primitives::address!("6620cd0c464c380cf02f8fe60e2d522e61856390"),
            alloy_primitives::b256!("cf66e43d5eac7c4eb67865fef021ac132a62a0b00a4f17403b5e053e2f2dbb99")),
        Ver::V4 => ([3851, 2698, 3325, 3637, 5355, 4032, 3056, 3780, 2853, 3178, 2468],
            alloy_primitives::address!("3550021855427e27b41aa6b75322bda417421086"),
            alloy_primitives::b256!("838ea67a092f6e1c323c6466bfe669e675ca86a741e01d46698ad2edf156a437")),
    };
    let mut hashes = Vec::with_capacity(12 * 32);
    for loc in locations {
        if implementation.get(loc - 1) != Some(&0x73) { return None; }
        let address = Address::from_slice(implementation.get(loc..loc+20)?);
        hashes.extend_from_slice(code_hash(address)?.as_slice());
    }
    hashes.extend_from_slice(code_hash(nested)?.as_slice());
    Some(keccak256(hashes) == expected)
}

const fn hex20(s: [u8; 40]) -> [u8; 20] {
    const fn d(c: u8) -> u8 {
        if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
    }
    let mut o = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        o[i] = d(s[2 * i]) << 4 | d(s[2 * i + 1]);
        i += 1;
    }
    o
}

const MIN_TICK: i32 = -887272;
const MAX_TICK: i32 = 887272;
const RANGE_TICK: u8 = 1;
const LIMIT_TICK: u8 = 2;
const LIMIT_POOL: u8 = 4;
const SAMPLES: u64 = 23; // first slot of samples[65535]
const TICKS: u64 = 65558; // slot of the `ticks` mapping
const RANGE_MAP: u64 = 13;
const LIMIT_MAP: u64 = 18;

// ---------------------------------------------------------------- integer helpers

type U512 = Uint<512, 8>;

fn u(v: u64) -> U256 {
    U256::from(v)
}

fn mask(bytes: usize) -> U256 {
    (U256::from(1u8) << (8 * bytes)) - U256::from(1u8)
}

fn bits(v: U256, off: usize, len: usize) -> U256 {
    (v >> (8 * off)) & mask(len)
}

/// Sign-extend the `len`-byte field at byte offset `off`.
fn sbits(v: U256, off: usize, len: usize) -> i128 {
    let r = bits(v, off, len).to::<u128>() as i128;
    let sh = 128 - 8 * len as u32;
    (r << sh) >> sh
}

fn mul_div(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        return Some(p / d);
    }
    let q = a.widening_mul::<256, 4, 512, 8>(b) / U512::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn mul_div_up(a: U256, b: U256, d: U256) -> Option<U256> {
    let r = mul_div(a, b, d)?;
    let rem = match a.checked_mul(b) {
        Some(p) => p % d,
        None => U256::from_limbs((a.widening_mul::<256, 4, 512, 8>(b) % U512::from(d)).as_limbs()[..4].try_into().unwrap()),
    };
    if rem.is_zero() { Some(r) } else { r.checked_add(U256::from(1u8)) }
}

/// OverflowMath.divRoundingUp (assembly: division by zero gives 0).
fn div_up(x: U256, y: U256) -> U256 {
    if y.is_zero() {
        return U256::ZERO;
    }
    x / y + U256::from(!(x % y).is_zero() as u8)
}

/// Value range of an intN (checked arithmetic of Solidity).
fn fit(v: i128, n: u32) -> Option<i128> {
    let m = 1i128 << (n - 1);
    (v >= -m && v < m).then_some(v)
}

fn to_i24(v: i128) -> i32 {
    (((v as i32) << 8) >> 8) as i32
}

fn rd(s: &dyn State, a: Address, k: U256) -> U256 {
    s.slot(a, B256::from(k))
}

fn map_slot(key: U256, base: u64) -> U256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&key.to_be_bytes::<32>());
    b[32..].copy_from_slice(&u(base).to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

fn tick_key(t: i32) -> U256 {
    if t >= 0 { u(t as u64) } else { U256::ZERO.wrapping_sub(u((-(t as i64)) as u64)) }
}

// ---------------------------------------------------------------- ConstantProduct

fn max_tick(sp: i32) -> i32 {
    MAX_TICK / sp * sp
}

fn min_tick(sp: i32) -> i32 {
    MIN_TICK / sp * sp
}

pub fn sqrt_at(tick: i32, sp: i32) -> Option<U256> {
    let a = tick.unsigned_abs();
    if a > max_tick(sp) as u32 {
        return None;
    }
    let h = |s: &str| U256::from_str_radix(s, 16).unwrap();
    const K: [&str; 19] = [
        "fff97272373d413259a46990580e213a",
        "fff2e50f5f656932ef12357cf3c7fdcc",
        "ffe5caca7e10e4e61c3624eaa0941cd0",
        "ffcb9843d60f6159c9db58835c926644",
        "ff973b41fa98c081472e6896dfb254c0",
        "ff2ea16466c96a3843ec78b326b52861",
        "fe5dee046a99a2a811c461f1969c3053",
        "fcbe86c7900a88aedcffc83b479aa3a4",
        "f987a7253ac413176f2b074cf7815e54",
        "f3392b0822b70005940c7a398e4b70f3",
        "e7159475a2c29b7443b29c7fa6e889d9",
        "d097f3bdfd2022b8845ad8f792aa5825",
        "a9f746462d870fdf8a65dc1f90e061e5",
        "70d869a156d2a1b890bb3df62baf32f7",
        "31be135f97d08fd981231505542fcfa6",
        "9aa508b5b7a84e1c677de54f3e99bc9",
        "5d6af8dedb81196699c329225ee604",
        "2216e584f5fa1ea926041bedfe98",
        "48a170391f7dc42444e8fa2",
    ];
    let mut r = if a & 1 != 0 { h("fffcb933bd6fad37aa2d162d1a594001") } else { U256::from(1u8) << 128usize };
    for (i, c) in K.iter().enumerate() {
        if a & (2 << i) != 0 {
            r = (r * h(c)) >> 128usize;
        }
    }
    if tick > 0 {
        r = U256::MAX / r;
    }
    Some((r >> 32usize) + U256::from(!(r & u(u32::MAX as u64)).is_zero() as u8))
}

/// ConstantProduct.getTickAtPrice (reverts outside [min, max] and when tickHi leaves the tick range).
pub fn tick_at_price(price: U256, min: U256, max: U256, sp: i32) -> Option<i32> {
    if price < min || price > max {
        return None;
    }
    let ratio = price << 32usize;
    let msb = ratio.bit_len() as i32 - 1;
    let mut r = if msb >= 128 { ratio >> (msb - 127) as usize } else { ratio << (127 - msb) as usize };
    let mut log2 = I256::try_from((msb as i128 - 128) << 64).unwrap();
    for i in 0..14 {
        r = (r * r) >> 127usize;
        let f = r >> 128usize;
        log2 |= I256::from_raw(f << (63 - i) as usize);
        r >>= f.to::<usize>();
    }
    let c = I256::from_raw(U256::from_str_radix("255738958999603826347141", 10).unwrap());
    let l = log2.wrapping_mul(c);
    let lo = I256::from_raw(U256::from_str_radix("3402992956809132418596140100660247210", 10).unwrap());
    let hi = I256::from_raw(U256::from_str_radix("291339464771989622907027621153398088495", 10).unwrap());
    let cut = |v: I256| to_i24(v.asr(128).as_i64() as i128);
    let (t_lo, t_hi) = (cut(l.wrapping_sub(lo)), cut(l.wrapping_add(hi)));
    Some(if t_lo == t_hi || sqrt_at(t_hi, sp)? > price { t_lo } else { t_hi })
}

/// ConstantProduct.getPrice: the square of a Q64.96 sqrt price (kept as is below 2^48).
fn get_price(sp: U256) -> U256 {
    if sp >= U256::from(1u8) << 48usize { mul_div(sp, sp, U256::from(1u8) << 96usize).unwrap() } else { sp }
}

fn get_dy(l: U256, lo: U256, up: U256, round_up: bool) -> Option<U256> {
    if l.is_zero() {
        return Some(U256::ZERO);
    }
    let q96 = U256::from(1u8) << 96usize;
    if round_up { mul_div_up(l, up.wrapping_sub(lo), q96) } else { mul_div(l, up.wrapping_sub(lo), q96) }
}

fn get_dx(l: U256, lo: U256, up: U256, round_up: bool) -> Option<U256> {
    if l.is_zero() {
        return Some(U256::ZERO);
    }
    let n = l << 96usize;
    if round_up {
        Some(div_up(mul_div_up(n, up.wrapping_sub(lo), up)?, lo))
    } else {
        Some(mul_div(n, up.wrapping_sub(lo), up)?.checked_div(lo)?)
    }
}

/// ConstantProduct.getNewPrice for exactIn.
fn get_new_price(price: U256, l: U256, amount: U256, zf: bool) -> Option<U256> {
    if zf {
        let pad = l << 96usize;
        mul_div_up(pad, price, pad.checked_add(price.checked_mul(amount)?)?)
    } else {
        price.checked_add(((amount << 96usize).checked_div(l))?)
    }
}

// ---------------------------------------------------------------- TickMap

fn round(t: i32, h: i32) -> i32 {
    t / h * h
}

/// TickMap.getIndices: (tickIndex, wordIndex, blockIndex); None where it reverts.
fn indices(tick: i32, sp: i32) -> Option<(U256, U256, U256)> {
    if tick > MAX_TICK || tick < MIN_TICK {
        return None;
    }
    let h = sp / 2;
    let t = if tick % h != 0 { round(tick, h) } else { tick };
    let d = round(t, h) - round(MIN_TICK, h);
    if d < 0 {
        return None;
    }
    let ti = u((d / h) as u64);
    let (wi, bi) = (ti >> 8usize, ti >> 16usize);
    (bi <= u(255)).then_some((ti, wi, bi))
}

/// TickMap._tick
fn tick_of(index: U256, sp: i32) -> Option<i32> {
    let lim = (round(MAX_TICK, sp) * 2) as u32 as u64 * 2 % (1 << 24);
    if index > u(lim) {
        return None;
    }
    Some(to_i24(index.to::<u64>() as i128 * (sp / 2) as i128 + round(MIN_TICK, sp / 2) as i128))
}

fn msb(x: U256) -> Option<U256> {
    (!x.is_zero()).then(|| u(x.bit_len() as u64 - 1))
}

fn lsb(x: U256) -> Option<U256> {
    (!x.is_zero()).then(|| u(x.trailing_zeros() as u64))
}

/// TickMap.roundHalf (tick part)
fn round_half(tick: i32, price: U256, sp: i32) -> Option<i32> {
    let mut r = tick / sp * sp;
    let rp = sqrt_at(r, sp)?;
    if price == rp {
        return Some(r);
    }
    if r > 0 {
        r += sp / 2;
    } else if r < 0 {
        r += if rp < price { sp / 2 } else { -(sp / 2) };
    } else if price > rp {
        r += sp / 2;
    } else if price < rp {
        r -= sp / 2;
    }
    Some(r)
}

// ---------------------------------------------------------------- the swap

#[derive(Clone, Copy)]
struct Sample {
    ts: u32,
    tsa: i64,
    spl: U256,
}

/// SwapCache plus the memory copy of globalState, mirrored field by field from Ticks.swap.
pub struct Walk<'a> {
    p: &'a Params,
    s: &'a dyn State,
    a: Address,
    zf: bool,
    ts: u32,
    // globalState
    pool_liq: u128,
    pool_tick: i32,
    si: u16,
    sc: u16,
    fg: [U256; 2],
    psf: [u16; 2],
    p0: (U256, u128, i32),
    p1: (U256, u128, i32),
    // cache
    pub price: U256,
    pub liquidity: U256,
    pub amount_left: U256,
    pub input: U256,
    pub output: U256,
    pub cross_price: U256,
    average_price: U256,
    spl: U256,
    tsa: i64,
    fee_amount: u128,
    cross_tick: i32,
    pub cross_status: u8,
    pub cross: bool,
    price_limit: U256,
    fee_const: Option<u32>,
    pub trace: Option<Vec<(U256, i32, u8)>>,
}

impl<'a> Walk<'a> {
    /// Prologue of SwapCall.perform / Ticks.swap: load globalState, first `_iterate`, `Samples.getLatest`.
    pub fn new(p: &'a Params, s: &'a dyn State, a: Address, zf: bool, x: U256) -> Option<Self> {
        if x > U256::from(u128::MAX) {
            return None;
        }
        let g: Vec<U256> = (0..13).map(|k| rd(s, a, u(k))).collect();
        if bits(g[12], 24, 1) == u(2) {
            return None; // ReentrancyGuardReentrantCall
        }
        let lim = |v6: U256, v7: U256, v8: U256| (bits(v6, 0, 20), bits(v7, 0, 16).to::<u128>(), sbits(v8, 2, 3) as i32);
        let mut w = Walk {
            p,
            s,
            a,
            zf,
            ts: s.timestamp() as u32,
            pool_liq: bits(g[5], 0, 16).to::<u128>(),
            pool_tick: sbits(g[5], 23, 3) as i32,
            si: bits(g[0], 0, 2).to::<u16>(),
            sc: bits(g[0], 2, 2).to::<u16>(),
            fg: [bits(g[1], 0, 25), bits(g[2], 0, 25)],
            psf: [bits(g[5], 26, 2).to::<u16>(), bits(g[5], 28, 2).to::<u16>()],
            p0: lim(g[6], g[7], g[8]),
            p1: lim(g[9], g[10], g[11]),
            price: bits(g[4], 0, 20),
            liquidity: U256::ZERO,
            amount_left: x,
            input: U256::ZERO,
            output: U256::ZERO,
            cross_price: U256::ZERO,
            average_price: U256::ZERO,
            spl: U256::ZERO,
            tsa: 0,
            fee_amount: 0,
            cross_tick: sbits(g[5], 23, 3) as i32,
            cross_status: 0,
            cross: true,
            price_limit: if zf { p.min } else { p.max },
            fee_const: None,
            trace: None,
        };
        w.iterate(true)?;
        let (avg, spl, tsa) = w.latest()?;
        (w.average_price, w.spl, w.tsa) = (avg, spl, tsa);
        Some(w)
    }

    /// The `while (cache.cross)` loop of Ticks.swap.
    pub fn run(&mut self) -> Option<()> {
        while self.cross {
            self.step()?;
        }
        Some(())
    }

    pub fn step(&mut self) -> Option<()> {
        self.quote_single()?;
        if self.cross {
            if let Some(t) = self.trace.as_mut() {
                t.push((self.input, self.cross_tick, self.cross_status));
            }
            self.cross_ticks()?;
        }
        Some(())
    }

    /// Epilogue of Ticks.swap that can revert; Some(output) only when all of x was consumed.
    pub fn finish(&self, x: U256) -> Option<U256> {
        let (min, max) = (self.p.min, self.p.max);
        if self.price >= U256::from(1u8) << 160usize || self.liquidity >> 128usize != U256::ZERO {
            return None;
        }
        if self.price != self.cross_price {
            tick_at_price(self.price, min, max, self.p.spacing)?;
        }
        (self.input == x).then_some(self.output)
    }

    fn sample(&self, i: U256) -> Option<Sample> {
        if i >= u(65535) {
            return None;
        }
        let v = rd(self.s, self.a, u(SAMPLES) + i);
        Some(Sample { ts: bits(v, 0, 4).to::<u32>(), tsa: sbits(v, 4, 7) as i64, spl: bits(v, 11, 20) })
    }

    fn tm(&self, base: u64) -> (U256, impl Fn(U256) -> U256 + '_, impl Fn(U256) -> U256 + '_) {
        let (s, a) = (self.s, self.a);
        (rd(s, a, u(base)), move |b: U256| rd(s, a, map_slot(b, base + 1)), move |w: U256| rd(s, a, map_slot(w, base + 2)))
    }

    /// TickMap.previous
    fn previous(&self, base: u64, mut tick: i32, inclusive: bool) -> Option<i32> {
        let sp = self.p.spacing;
        let h = sp / 2;
        if (tick % h != 0 || inclusive) && tick < max_tick(sp) - h {
            if tick >= 0 || (inclusive && tick % h == 0) {
                tick += h;
            }
        }
        let (ti, mut wi, mut bi) = indices(tick, sp)?;
        let (blocks, words, ticks) = self.tm(base);
        let one = U256::from(1u8);
        let mut word = ticks(wi) & ((one << (ti & u(255)).to::<usize>()) - one);
        if word.is_zero() {
            let mut block = words(bi) & ((one << (wi & u(255)).to::<usize>()) - one);
            if block.is_zero() {
                let bm = blocks & ((one << bi.to::<usize>()) - one);
                if bm.is_zero() {
                    return Some(tick);
                }
                bi = msb(bm)?;
                block = words(bi);
            }
            wi = (bi << 8usize) | msb(block)?;
            word = ticks(wi);
        }
        tick_of((wi << 8usize) | msb(word)?, sp)
    }

    /// TickMap.next
    fn next(&self, base: u64, mut tick: i32, inclusive: bool) -> Option<i32> {
        let sp = self.p.spacing;
        let h = sp / 2;
        if inclusive && tick % sp != 0 {
            if tick > 0 && tick % sp <= h {
                tick -= 1;
            } else if tick < 0 && tick % sp <= -h {
                tick -= 1;
            } else {
                tick -= h;
            }
        }
        if tick % h != 0 && tick < 0 && tick > min_tick(sp) + h {
            tick -= h;
        }
        let (ti, mut wi, mut bi) = indices(tick, sp)?;
        let (blocks, words, ticks) = self.tm(base);
        let one = U256::from(1u8);
        let low = |n: U256| (one << (n + one).to::<usize>()).wrapping_sub(one);
        let mut word = U256::ZERO;
        if ti & u(255) != u(255) {
            word = ticks(wi) & !low(ti & u(255));
        }
        if word.is_zero() {
            let mut block = U256::ZERO;
            if bi & u(255) != u(255) {
                block = words(bi) & !low(wi & u(255));
            }
            if block.is_zero() {
                let bm = blocks & !(one << (bi + one).to::<usize>()).wrapping_sub(one);
                if bm.is_zero() {
                    return Some(tick);
                }
                bi = lsb(bm)?;
                block = words(bi);
            }
            wi = (bi << 8usize) | lsb(block)?;
            word = ticks(wi);
        }
        tick_of((wi << 8usize) | lsb(word)?, sp)
    }

    fn map_has(&self, base: u64, tick: i32) -> Option<bool> {
        let (ti, wi, _) = indices(tick, self.p.spacing)?;
        let (_, _, ticks) = self.tm(base);
        let w = ticks(wi);
        Some(w | (U256::from(1u8) << (ti & u(255)).to::<usize>()) == w)
    }

    fn tick_slot(&self, t: i32, off: u64) -> U256 {
        rd(self.s, self.a, map_slot(tick_key(t), TICKS) + u(off))
    }

    fn limit_price_at(&self, t: i32) -> Option<U256> {
        let at = bits(self.tick_slot(t, 4), 0, 20);
        if at.is_zero() { sqrt_at(t, self.p.spacing) } else { Some(at) }
    }

    /// Ticks._iterate
    fn iterate(&mut self, inclusive: bool) -> Option<()> {
        let (sp, zf) = (self.p.spacing, self.zf);
        let lp = if zf { self.p1 } else { self.p0 };
        let before = if zf { self.price > lp.0 } else { self.price < lp.0 };
        if before {
            self.liquidity = u128_to_u256(self.pool_liq);
            self.cross_tick = round_half(self.cross_tick, self.price, sp)?;
            self.cross_tick = if zf { self.previous(RANGE_MAP, self.cross_tick, inclusive)? } else { self.next(RANGE_MAP, self.cross_tick, inclusive)? };
            self.cross_price = sqrt_at(self.cross_tick, sp)?;
            if (zf && lp.0 >= self.cross_price) || (!zf && lp.0 <= self.cross_price) {
                self.cross_status = LIMIT_POOL;
                if lp.0 == self.cross_price {
                    self.cross_status |= RANGE_TICK;
                } else {
                    self.cross_tick = lp.2;
                    self.cross_price = lp.0;
                }
            } else {
                self.cross_status = RANGE_TICK;
            }
        } else {
            self.liquidity = u128_to_u256(self.pool_liq) + u128_to_u256(lp.1);
            self.cross_tick = round_half(self.cross_tick, self.price, sp)?;
            let (range_ahead, limit_ahead);
            if self.cross_status == LIMIT_POOL && self.cross_tick % sp != 0 && self.map_has(LIMIT_MAP, self.cross_tick)? {
                limit_ahead = self.cross_tick;
                range_ahead = self.cross_tick + if zf { -(sp / 2) } else { sp / 2 };
            } else if zf {
                range_ahead = self.previous(RANGE_MAP, self.cross_tick, inclusive)?;
                limit_ahead = self.previous(LIMIT_MAP, self.cross_tick, inclusive)?;
            } else {
                range_ahead = self.next(RANGE_MAP, self.cross_tick, inclusive)?;
                limit_ahead = self.next(LIMIT_MAP, self.cross_tick, inclusive)?;
            }
            let range_first = if zf { range_ahead >= limit_ahead } else { range_ahead <= limit_ahead };
            // zeroForOne assigns the status, oneForZero ORs it into the previous one (as the contract does)
            if range_first {
                self.cross_tick = range_ahead;
                self.cross_status = if zf { RANGE_TICK } else { self.cross_status | RANGE_TICK };
                if range_ahead == limit_ahead {
                    self.cross_status |= LIMIT_TICK;
                }
                self.cross_price = sqrt_at(self.cross_tick, sp)?;
            } else {
                self.cross_tick = limit_ahead;
                self.cross_status = if zf { LIMIT_TICK } else { self.cross_status | LIMIT_TICK };
                self.cross_price = self.limit_price_at(self.cross_tick)?;
            }
        }
        Some(())
    }
}

fn u128_to_u256(v: u128) -> U256 {
    U256::from(v)
}

impl<'a> Walk<'a> {
    fn lte(&self, a: u32, b: u32) -> bool {
        let now = self.ts;
        if a <= now && b <= now {
            return a <= b;
        }
        let (mut ao, mut bo) = (a as u64, b as u64);
        if a <= now {
            ao += 1 << 32;
        }
        if b <= now {
            bo += 1 << 32;
        }
        ao <= bo
    }

    /// Samples._build
    fn build(&self, s: Sample, ts: u32, tick: i32, liq: u128) -> Option<Sample> {
        let dt = ts.checked_sub(s.ts)? as i128;
        let tsa = fit(s.tsa as i128 + fit(tick as i128 * (dt as i32 as i128), 56)?, 56)?;
        let spl = s.spl + (u(dt as u64) << 128usize) / u128_to_u256(liq.max(1));
        (spl < U256::from(1u8) << 160usize).then_some(Sample { ts, tsa: tsa as i64, spl })
    }

    fn bsearch(&self, target: u32) -> Option<(Sample, Sample)> {
        let len = self.sc as u64;
        let mut old = (self.si.checked_add(1)? as u64).checked_rem(len)?;
        let mut new = old + len - 1;
        for _ in 0..10_000 {
            let index = (old + new) / 2;
            let first = self.sample(u(index % len))?;
            if first.ts == 0 {
                old = index + 1;
                continue;
            }
            let second = self.sample(u((index + 1) % len))?;
            let (after, before) = (self.lte(first.ts, target), self.lte(target, second.ts));
            if after && before {
                return Some((first, second));
            }
            if !after {
                new = index.checked_sub(1)?;
            } else {
                old = index + 1;
            }
        }
        None
    }

    fn adjacent(&self, mut first: Sample, target: u32) -> Option<(Sample, Sample)> {
        if self.lte(first.ts, target) {
            return if first.ts == target {
                Some((first, Sample { ts: 0, tsa: 0, spl: U256::ZERO }))
            } else {
                Some((first, self.build(first, target, self.pool_tick, self.pool_liq)?))
            };
        }
        first = self.sample(u((self.si.checked_add(1)? as u64).checked_rem(self.sc as u64)?))?;
        if first.ts == 0 {
            first = self.sample(U256::ZERO)?;
        }
        if !self.lte(first.ts, target) {
            return None; // SampleLengthNotAvailable
        }
        self.bsearch(target)
    }

    /// Samples.getSingle
    fn single(&self, ago: u32) -> Option<(i64, U256)> {
        let mut latest = self.sample(u(self.si as u64))?;
        if ago == 0 {
            if latest.ts.checked_add(2)? <= self.ts {
                latest = self.build(latest, self.ts, self.pool_tick, self.pool_liq)?;
            }
            return Some((latest.tsa, latest.spl));
        }
        let target = self.ts.checked_sub(ago)?;
        let (first, second) = self.adjacent(latest, target)?;
        if target == first.ts {
            return Some((first.tsa, first.spl));
        }
        if target == second.ts {
            return Some((second.tsa, second.spl));
        }
        let std = second.ts.checked_sub(first.ts)? as i32 as i128;
        let td = target.checked_sub(first.ts)? as i32 as i128;
        let diff = self.minus56(second.tsa, first.tsa)?;
        let tsa = fit(first.tsa as i128 + fit(fit(diff.checked_div(std)?, 56)? * td, 56)?, 56)?;
        let sd = if self.p.ver == Ver::V4 { second.spl.saturating_sub(first.spl) } else { second.spl.checked_sub(first.spl)? };
        let q = sd.checked_mul(u((td & ((1 << 56) - 1)) as u64))?.checked_div(u(std as u32 as u64))?;
        let spl = first.spl + (q & mask(20));
        (spl < U256::from(1u8) << 160usize).then_some((tsa as i64, spl))
    }

    /// int56 subtraction: checked, or saturating in V4 (SafeCast.safeMinusInt56)
    fn minus56(&self, a: i64, b: i64) -> Option<i128> {
        let d = a as i128 - b as i128;
        if self.p.ver == Ver::V4 { Some(d.clamp(-(1 << 55), (1 << 55) - 1)) } else { fit(d, 56) }
    }

    /// Samples.getLatest: (averagePrice, secondsPerLiquidityAccum, tickSecondsAccum)
    fn latest(&self) -> Option<(U256, U256, i64)> {
        let el = self.ts.checked_sub(self.p.genesis)?;
        let td = if el >= 6 { 6 } else { el };
        let (tsa, spl) = self.single(0)?;
        let (base, _) = self.single(td)?;
        let diff = self.minus56(tsa, base)?;
        let avg = if td == 6 { diff / 6 } else { (tsa as i128).checked_div(td as i128)? };
        Some((sqrt_at(to_i24(avg), self.p.spacing)?, spl, tsa))
    }

    /// owner.feeDeltaConst(s)(): read from the owner's storage (the contract calls it, in FeeMath.calculate)
    fn delta_const(&mut self) -> u128 {
        if let Some(c) = self.fee_const {
            return c as u128;
        }
        let o = self.p.owner;
        let c = match self.p.ver {
            Ver::V0 => 0,
            Ver::V1 | Ver::V2 => bits(rd(self.s, o, u(2)), 20, 2).to::<u32>(),
            Ver::V3 | Ver::V4 => {
                let k = U256::from_be_bytes(self.a.into_word().0);
                let own = bits(rd(self.s, o, map_slot(k, 3)), 0, 2).to::<u32>();
                if own != 0 { own } else { bits(rd(self.s, o, u(2)), 20, 2).to::<u32>() }
            }
        };
        self.fee_const = Some(c);
        c as u128
    }

    /// FeeMath.calculate (exactIn) followed by the accumulation into input / output
    fn fee_calc(&mut self, amount_in: U256, mut amount_out: U256) -> Option<()> {
        let zf = self.zf;
        if self.pool_liq != 0 {
            let mut swap_fee = u(self.p.fee as u64);
            let c = self.delta_const();
            if c != 0 {
                let min = get_price(self.p.min);
                let (price, last) = (get_price(self.price).max(min), get_price(self.average_price).max(min));
                let gap = if price > last { price - last } else { last - price };
                let numer = u((c / (self.p.spacing as u128)) as u64);
                let delta = mul_div(numer, gap.checked_mul(u(1_000_000))?, last)?.min(u(4_000_000));
                let adj = mul_div(delta, swap_fee, u(1_000_000))?;
                swap_fee = if zf == (price < last) {
                    swap_fee + adj
                } else if delta < u(1_000_000) {
                    swap_fee - adj
                } else {
                    U256::ZERO
                };
            }
            let range = mul_div(amount_out, u128_to_u256(self.pool_liq), self.liquidity)?;
            let fee = mul_div_up(range, swap_fee, u(1_000_000))?;
            amount_out = amount_out.checked_sub(fee)?;
            self.fee_amount = self.fee_amount.checked_add(u128::try_from(fee).ok()?)?;
            let accrued = mul_div(fee, u(self.psf[zf as usize] as u64), u(10_000))?;
            let net = fee.checked_sub(accrued)?;
            let growth = mul_div(net, U256::from(1u8) << 128usize, u128_to_u256(self.pool_liq))? & mask(25);
            let g = self.fg[zf as usize].checked_add(growth)?;
            if g >> 200usize != U256::ZERO {
                return None;
            }
            self.fg[zf as usize] = g;
        }
        self.input = self.input.checked_add(amount_in)?;
        self.output = self.output.checked_add(amount_out)?;
        Some(())
    }

    /// Ticks._quoteSingle (exactIn)
    fn quote_single(&mut self) -> Option<()> {
        let zf = self.zf;
        let (min, max) = (self.p.min, self.p.max);
        if (if zf { self.price_limit >= self.price } else { self.price_limit <= self.price })
            || (zf && self.price == min)
            || (!zf && self.price == max)
            || (self.amount_left.is_zero() && !self.liquidity.is_zero())
        {
            self.cross = false;
            return Some(());
        }
        let m160 = mask(20);
        let (l, price) = (self.liquidity, self.price);
        let mut next = self.cross_price;
        let (amount_in, amount_out);
        if zf {
            if next < self.price_limit {
                next = self.price_limit;
            }
            let amount_max = get_dx(l, next, price, true)?;
            if self.amount_left < amount_max {
                let np = get_new_price(price, l, self.amount_left, true)?;
                if self.p.ver >= Ver::V2 && np < next {
                    return None; // NextPriceExceeded
                }
                amount_in = self.amount_left;
                amount_out = get_dy(l, np, price, false)?;
                self.amount_left = U256::ZERO;
                self.cross = false;
                self.price = np & m160;
            } else {
                amount_in = amount_max;
                amount_out = get_dy(l, next, price, false)?;
                self.amount_left -= amount_max;
                self.cross = next == self.cross_price;
                self.price = next & m160;
            }
        } else {
            if next > self.price_limit {
                next = self.price_limit;
            }
            let amount_max = get_dy(l, price, next, true)?;
            if self.amount_left < amount_max {
                let np = get_new_price(price, l, self.amount_left, false)?;
                if self.p.ver >= Ver::V2 && np > next {
                    return None; // NextPriceExceeded
                }
                amount_in = self.amount_left;
                amount_out = get_dx(l, price, np, false)?;
                self.amount_left = U256::ZERO;
                self.cross = false;
                self.price = np & m160;
            } else {
                amount_in = amount_max;
                amount_out = get_dx(l, price, next, false)?;
                self.amount_left -= amount_max;
                self.cross = next == self.cross_price;
                self.price = next & m160;
            }
        }
        self.fee_calc(amount_in, amount_out)
    }

    /// Ticks._cross: liquidity changes at the tick (storage writes of the swap do not influence later reads)
    fn cross_ticks(&mut self) -> Option<()> {
        let (zf, sp) = (self.zf, self.p.spacing);
        let v4 = self.p.ver == Ver::V4;
        let t = self.cross_tick;
        if self.cross_status & RANGE_TICK != 0 {
            if !zf || (!self.amount_left.is_zero() && self.price_limit < self.cross_price) {
                let (o0, o1, o2, o3) = (self.tick_slot(t, 0), self.tick_slot(t, 1), self.tick_slot(t, 2), self.tick_slot(t, 3));
                self.fg[0].checked_sub(bits(o0, 0, 25))?;
                self.fg[1].checked_sub(bits(o1, 0, 25))?;
                if !v4 {
                    fit(self.tsa as i128 - sbits(o2, 20, 7), 56)?;
                    self.spl.checked_sub(bits(o2, 0, 20))?;
                }
                let d = sbits(o3, 0, 16);
                let m = d.wrapping_abs() as u128;
                if zf != (d >= 0) {
                    self.liquidity = self.liquidity.wrapping_add(u128_to_u256(m));
                    self.pool_liq = self.pool_liq.wrapping_add(m);
                } else {
                    self.liquidity = self.liquidity.wrapping_sub(u128_to_u256(m));
                    self.pool_liq = self.pool_liq.wrapping_sub(m);
                }
            } else {
                self.cross = false;
            }
        }
        if self.cross_status & LIMIT_TICK != 0 {
            let (min, max) = (min_tick(sp), max_tick(sp));
            let h = sp / 2;
            if t > max || t < min || t % h != 0 || (((round(t, h) - round(MIN_TICK, h)) / h) >> 11) > 2046 {
                return None; // EpochMap.getIndices
            }
            let d = sbits(self.tick_slot(t, 5), 0, 16);
            let lim = if zf { &mut self.p1.1 } else { &mut self.p0.1 };
            if d >= 0 {
                *lim = lim.checked_add(d as u128)?;
                self.liquidity = self.liquidity.checked_add(u128_to_u256(d as u128))?;
            } else {
                let m = d.checked_neg()? as u128;
                *lim = lim.checked_sub(m)?;
                self.liquidity = self.liquidity.checked_sub(u128_to_u256(m))?;
            }
        }
        if self.cross_status & LIMIT_POOL != 0 {
            let l = if zf { self.p1.1 } else { self.p0.1 };
            if l > 0 {
                self.liquidity = self.liquidity.checked_add(u128_to_u256(l))?;
            }
        }
        if self.cross {
            self.iterate(false)?;
        }
        Some(())
    }
}

// ---------------------------------------------------------------- API

fn zero_for_one(p: &Params, pool: &Pool, i: usize, j: usize) -> Option<bool> {
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if a == p.token0 && b == p.token1 {
        Some(true)
    } else if a == p.token1 && b == p.token0 {
        Some(false)
    } else {
        None
    }
}

/// Learned once per pool: `immutables()` of the clone (owner, price bounds, genesis, tick spacing, swap fee) and the
/// source version of its implementation (None for an implementation that was not compared with the source).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let d = s.call(p.address, &keccak256("immutables()")[..4])?;
    if d.len() != 352 {
        return None;
    }
    let w = |i: usize| U256::from_be_slice(&d[32 * i..32 * i + 32]);
    let a = |i: usize| Address::from_slice(&d[32 * i + 12..32 * i + 32]);
    let ver = IMPLS.iter().find(|(x, _)| a(1).as_slice() == x)?.1;
    let r = Params { ver, owner: a(0), token0: a(5), token1: a(6), min: w(3), max: w(4), genesis: w(8).to::<u32>(), spacing: sbits(w(9), 0, 2) as i32, fee: w(10).to::<u32>() };
    (p.tokens.len() == 2 && zero_for_one(&r, p, 0, 1).is_some() && r.spacing >= 2).then_some(r)
}

/// The output of a swap that ran to completion, if the pool can pay it: `transferOut` reverts when the pool holds less of
/// tokens[j] than the output (a pool whose liquidity accounting exceeds its balance, e.g. 0xEbE0), the only token state read.
fn payable(w: &Walk, s: &dyn State, pool: &Pool, j: usize, x: U256) -> Option<U256> {
    let out = w.finish(x)?;
    if out.is_zero() {
        return Some(out);
    }
    (s.token_balance(*pool.tokens.get(j)?, pool.address)? >= out).then_some(out)
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let mut w = Walk::new(p, s, pool.address, zero_for_one(p, pool, i, j)?, x)?;
    w.run()?;
    payable(&w, s, pool, j, x)
}

/// Inputs (cumulative) at which a full-size swap reaches each tick it crosses: (input, tick, status bits).
pub fn crossings(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Vec<(U256, i32, u8)>> {
    let mut w = Walk::new(p, s, pool.address, zero_for_one(p, pool, i, j)?, U256::from(u128::MAX))?;
    w.trace = Some(vec![]);
    let _ = w.run();
    w.trace
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// d(out)/d(in) of the real-valued swap in the region the walk is in: price^2 (or 1/price^2) times
/// (1 - fee * range liquidity / total liquidity). `gross` leaves out the fee.
fn rate(w: &Walk, gross: bool) -> f64 {
    if w.liquidity.is_zero() {
        return 0.0;
    }
    let pf = fl(w.price) / 79228162514264337593543950336.0;
    let g = if w.zf { pf * pf } else { 1.0 / (pf * pf) };
    if gross { g } else { g * (1.0 - w.p.fee as f64 / 1e6 * w.pool_liq as f64 / fl(w.liquidity)) }
}

/// (right-derivative after x, supremum of the marginal rates over every input >= x). The net marginal rate is
/// price^2 * (1 - fee * range share): the gross rate falls monotonically along the swap, the fee factor is constant in
/// a region and jumps up where limit liquidity joins, so the output is concave only while no such region lies ahead.
/// With a dynamic fee (owner's constant != 0) the supremum is the gross rate (fee 0 is its lower bound).
pub fn slope_parts(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(f64, f64)> {
    let zf = zero_for_one(p, pool, i, j)?;
    let mut w = Walk::new(p, s, pool.address, zf, x)?;
    w.run()?;
    payable(&w, s, pool, j, x)?;
    let big = U256::from(u128::MAX);
    // a zeroForOne swap that ends exactly on a range tick does not cross it: the next unit does (limit parts are done)
    if zf && !w.cross && w.price == w.cross_price && w.cross_status & RANGE_TICK != 0 && w.amount_left.is_zero() {
        (w.cross_status, w.amount_left, w.cross) = (RANGE_TICK, big, true);
        w.cross_ticks()?;
    }
    let dynamic = w.delta_const() != 0;
    let local = rate(&w, dynamic);
    let mut best = local;
    for _ in 0..4096 {
        if rate(&w, true) <= best {
            break;
        }
        (w.amount_left, w.cross) = (big, true);
        if w.step().is_none() {
            break;
        }
        best = best.max(rate(&w, dynamic));
        if !w.cross {
            break;
        }
    }
    Some((local, best))
}

/// Marginal rate d(out)/d(in) just after swapping x, raised to the supremum of all later marginal rates (the engine's
/// tangent bound needs a slope that no later rate exceeds); equal to the right-derivative while the output is concave.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    slope_parts(p, s, pool, i, j, x).map(|v| v.1)
}
