use alloy_primitives::{Address, B256, U256, keccak256, ruint::Uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

#[derive(Clone)]
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

/// Immutables: tokenA side, token scales (10^(18-decimals)), directional fees (D18) and tickSpacing.
pub struct Params {
    pub a_first: bool,
    pub scale: [U256; 2],
    pub fee: [U256; 2],
    pub spacing: u64,
}

const ONE: u128 = 1_000_000_000_000_000_000;
const MAX_TICK: u64 = 322_378;
/// the most ticks a quote walks from the active one (as `curve` looks for liquidity)
const WALK: i64 = 5_000;
// TickMath.sol factors for bits 1..=18 of the sub-tick index (bit 0 starts from fffcb933...).
const SUB: [u128; 18] = [
    0xfff97272373d41fd789c8cb37ffcaa1c,
    0xfff2e50f5f656ac9229c67059486f389,
    0xffe5caca7e10e81259b3cddc7a064941,
    0xffcb9843d60f67b19e8887e0bd251eb7,
    0xff973b41fa98cd2e57b660be99eb2c4a,
    0xff2ea16466c9838804e327cb417cafcb,
    0xfe5dee046a99d51e2cc356c2f617dbe0,
    0xfcbe86c7900aecf64236ab31f1f9dcb5,
    0xf987a7253ac4d9194200696907cf2e37,
    0xf3392b0822b88206f8abe8a3b44dd9be,
    0xe7159475a2c578ef4f1d17b2b235d480,
    0xd097f3bdfd254ee83bdd3f248e7e785e,
    0xa9f746462d8f7dd10e744d913d033333,
    0x70d869a156ddd32a39e257bc3f50aa9b,
    0x31be135f97da6e09a19dc367e3b6da40,
    0x9aa508b5b7e5a9780b0cc4e25d61a56,
    0x5d6af8dedbcb3a6ccb7ce618d14225,
    0x2216e584f630389b2052b8db590e,
];

fn one() -> U256 {
    U256::from(ONE)
}

fn e36() -> U256 {
    one() * one()
}

fn u1() -> U256 {
    U256::from(1u8)
}

/// Math.mulDivDown: x*y must fit in 256 bits (else revert); denominator 0 is treated as 1.
fn mdd(x: U256, y: U256, d: U256) -> Option<U256> {
    let z = x.checked_mul(y)?;
    Some(z / if d.is_zero() { u1() } else { d })
}

/// Math.mulDivUp: same overflow rule; rounds up when there is a remainder.
fn mdu(x: U256, y: U256, d: U256) -> Option<U256> {
    let z = x.checked_mul(y)?;
    if z.is_zero() {
        return Some(U256::ZERO);
    }
    Some((z - u1()) / if d.is_zero() { u1() } else { d } + u1())
}

/// OpenZeppelin mulDiv(x, y, max(1, k)): full 512-bit product, floor, result must fit in 256 bits.
fn mfd(x: U256, y: U256, k: U256) -> Option<U256> {
    let d = if k.is_zero() { u1() } else { k };
    if let Some(p) = x.checked_mul(y) {
        return Some(p / d);
    }
    let q = x.widening_mul::<256, 4, 512, 8>(y) / Uint::<512, 8>::from(d);
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

fn clip(x: U256, y: U256) -> U256 {
    if x < y { U256::ZERO } else { x - y }
}

fn inv_floor(x: U256) -> Option<U256> {
    if x.is_zero() { None } else { Some(e36() / x) }
}

/// Math.invCeil is assembly: division by zero gives 0 there, so invCeil(0) = 1.
fn inv_ceil(d: U256) -> U256 {
    if d.is_zero() { u1() } else { (e36() - u1()) / d + u1() }
}

/// Math.sqrt (solmate): EVM semantics, so sqrt(0) = 0 and division by zero yields 0.
fn sqrt(x: U256) -> U256 {
    let mut y = x;
    let mut z = U256::from(181u8);
    if y >= u1() << 136usize {
        y >>= 128usize;
        z <<= 64usize;
    }
    if y >= u1() << 72usize {
        y >>= 64usize;
        z <<= 32usize;
    }
    if y >= u1() << 40usize {
        y >>= 32usize;
        z <<= 16usize;
    }
    if y >= u1() << 24usize {
        y >>= 16usize;
        z <<= 8usize;
    }
    z = z.wrapping_mul(y + U256::from(65536u32)) >> 18usize;
    let q = |z: U256| if z.is_zero() { U256::ZERO } else { x / z };
    for _ in 0..7 {
        z = z.wrapping_add(q(z)) >> 1usize;
    }
    z - U256::from((q(z) < z) as u8)
}

/// TickMath.tickSqrtPrice: sub-tick = |tick| * tickSpacing must be <= MAX_TICK, else revert (None).
fn tick_sqrt(spacing: u64, t: i64) -> Option<U256> {
    let sub = t.unsigned_abs().checked_mul(spacing)?;
    if sub > MAX_TICK {
        return None;
    }
    let mut r = if sub & 1 != 0 { U256::from(0xfffcb933bd6fad9d3af5f0b9f25db4d6u128) } else { u1() << 128usize };
    for (i, c) in SUB.iter().enumerate() {
        if sub & (2u64 << i) != 0 {
            r = (r * U256::from(*c)) >> 128usize;
        }
    }
    if t > 0 {
        r = U256::MAX / r;
    }
    Some((r * U256::from(ONE)) >> 128usize)
}

/// TickMath.getTickL: liquidity of one tick from its reserves and edge prices.
fn tick_l(ra: U256, rb: U256, sl: U256, su: U256) -> Option<U256> {
    let diff = su - sl;
    let bump: usize = if (ra >> 78usize).is_zero() && (rb >> 78usize).is_zero() { 57 } else { 0 };
    let (ra, rb) = (ra << bump, rb << bump);
    let e = one();
    if rb.is_zero() {
        return Some(mdd(ra, e, diff)? >> bump);
    }
    if ra.is_zero() {
        return Some(mdd(mdd(rb, sl, e)?, su, diff)? >> bump);
    }
    let b = mdd(ra, e, su)?.wrapping_add(mdd(rb, sl, e)?) >> 1usize;
    let inner = mfd(b, b, e)?.wrapping_add(mfd(mfd(rb, ra, e)?, diff, su)?);
    let num = b.wrapping_add(sqrt(inner).wrapping_mul(U256::from(1_000_000_000u64)));
    Some(mfd(num, su, diff)? >> bump)
}

/// TickMath.getTickSqrtPriceAndL: (sqrt price, liquidity) of one tick from its reserves.
fn price_l(ra: U256, rb: U256, sl: U256, su: U256) -> Option<(U256, U256)> {
    let l = tick_l(ra, rb, sl, su)?;
    let p = if ra.is_zero() {
        sl
    } else if rb.is_zero() {
        su
    } else {
        let x = ra.wrapping_add(mdd(l, sl, one())?);
        let y = rb.wrapping_add(mdd(l, one(), su)?);
        let q = mdd(x, one(), y)?;
        sqrt(one().wrapping_mul(q)).max(sl).min(su)
    };
    Some((p, l))
}

/// Maverick remainingBinInputSpaceGivenOutput.
fn bin_in_space(l: U256, out: U256, sp: U256, a_in: bool) -> Option<U256> {
    let out_l = if l.is_zero() { U256::ZERO } else { mdu(out, one(), l)? };
    if a_in {
        mdu(out, sp, inv_floor(sp)?.checked_sub(out_l)?)
    } else {
        let den = mdd(sp, sp.checked_sub(out_l)?, one())?;
        mdu(out, one(), den)
    }
}

/// One tick of the exact-in swap. Returns (deltaInErc, deltaOutErc, excess, deltaInBinInternal, bin input used).
fn exact_in(sp: U256, l: U256, out_res: U256, amt: U256, a_in: bool, fee: U256, prot: u64) -> Option<(U256, U256, U256, U256, U256)> {
    let mut bin = bin_in_space(l, out_res, sp, a_in)?;
    let user = mdd(amt, one().checked_sub(fee)?, one())?;
    let (din, fb, excess) = if user < bin {
        bin = user;
        (amt, amt - user, U256::ZERO)
    } else {
        let fb = mdu(bin, fee, one().checked_sub(fee)?)?;
        let din = bin.checked_add(fb)?;
        (din, fb, clip(amt, din))
    };
    let dint = if prot != 0 { clip(din, mdu(fb, U256::from(prot), U256::from(1000u16))?) } else { din };
    if !excess.is_zero() {
        return Some((din, out_res, excess, dint, bin));
    }
    let in_l = mdu(bin, one(), l.checked_add(u1())?)?;
    let (num, den) = if a_in { (inv_floor(sp)?, in_l.checked_add(sp)?) } else { (sp, in_l.checked_add(inv_ceil(sp))?) };
    Some((din, out_res.min(mdd(bin, num, den)?), U256::ZERO, dint, bin))
}

/// `ticks` mapping at slot 3 (int32 key, sign-extended). TickState word 0 = reserveA | reserveB << 128.
fn tick_key(t: i64) -> B256 {
    let mut b = [0u8; 64];
    if t < 0 {
        b[..28].fill(0xff);
    }
    b[28..32].copy_from_slice(&(t as i32).to_be_bytes());
    b[63] = 3;
    B256::from(U256::from_be_bytes(keccak256(b).0))
}

fn reserves(s: &dyn State, a: Address, t: i64) -> (U256, U256) {
    let w = s.slot(a, tick_key(t));
    (w & U256::from(u128::MAX), w >> 128usize)
}

/// Pool slot 5: activeTick at bit 168, isLocked at bit 200, protocolFeeRatioD3 at bit 240.
fn head(s: &dyn State, a: Address) -> Option<(i64, u64)> {
    let w = s.slot(a, B256::from(U256::from(5u8)));
    if !((w >> 200usize) & u1()).is_zero() {
        return None;
    }
    let active = (w >> 168usize).as_limbs()[0] as u32 as i32 as i64;
    Some((active, (w >> 240usize).as_limbs()[0] & 0xff))
}

/// Walks active ticks in the swap direction like MaverickV2Pool.swap (ticks past the representable range are a
/// revert). Returns (amountOut, (last tick, its sqrt price, liquidity, bin input, output-side reserve after the trade))
/// when the whole input is consumed within WALK ticks of the active one, else None (no quote: no arbitrage moves a
/// price that far, and walking every empty tick to the range's end cost up to 0.2 s a quote, run 179).
fn walk(p: &Params, s: &dyn State, pool: &Pool, a_in: bool, x: U256, active: i64, prot: u64) -> Option<(U256, (i64, U256, U256, U256, U256))> {
    let dir: i64 = if a_in { 1 } else { -1 };
    let m = (MAX_TICK / p.spacing) as i64;
    let (si, so) = if a_in { (0, 1) } else { (1, 0) };
    let fee = p.fee[si];
    let mut excess = x.checked_mul(p.scale[si])?;
    let (mut din_t, mut dout_t) = (U256::ZERO, U256::ZERO);
    let mut t = active;
    let mut last = (t, U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO);
    while !excess.is_zero() {
        if t.abs() > m || (t - active).abs() > WALK {
            return None;
        }
        let (ra, rb) = reserves(s, pool.address, t);
        if ra.is_zero() && rb.is_zero() {
            t += dir;
            continue;
        }
        let (sl, su) = (tick_sqrt(p.spacing, t)?, tick_sqrt(p.spacing, t + 1)?);
        let (sp, l) = price_l(ra, rb, sl, su)?;
        let out_res = if a_in { rb } else { ra };
        let (din, dout, ex, _, bin) = exact_in(sp, l, out_res, excess, a_in, fee, prot)?;
        din_t = din_t.checked_add(din)?;
        dout_t = dout_t.checked_add(dout)?;
        excess = ex;
        last = (t, sp, l, bin, if a_in { clip(rb, dout) } else { clip(ra, dout) });
        if !excess.is_zero() {
            t += dir;
        }
    }
    let amt_in = din_t / p.scale[si];
    let amt_out = dout_t / p.scale[so];
    (amt_in == x).then_some((amt_out, last))
}

/// Shared by quote and slope: (amountOut, a_in, the last tick as returned by `walk`).
fn run(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, bool, (i64, U256, U256, U256, U256))> {
    if x.is_zero() || pool.tokens.len() != 2 || i == j || i > 1 || j > 1 {
        return None;
    }
    let a_in = (i == 0) == p.a_first;
    let (active, prot) = head(s, pool.address)?;
    let (out, last) = walk(p, s, pool, a_in, x, active, prot)?;
    Some((out, a_in, last))
}

/// Learned once per pool from immutables (State::call is allowed here, not in quote).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let call = |sig: &str, arg: Option<bool>| -> Option<U256> {
        let mut d = keccak256(sig)[..4].to_vec();
        if let Some(b) = arg {
            d.extend_from_slice(&U256::from(b as u8).to_be_bytes::<32>());
        }
        let r = s.call(p.address, &d)?;
        (r.len() >= 32).then(|| U256::from_be_slice(&r[..32]))
    };
    let ta = Address::from_word(B256::from(call("tokenA()", None)?));
    let a_first = if p.tokens.first() == Some(&ta) {
        true
    } else if p.tokens.get(1) == Some(&ta) {
        false
    } else {
        return None;
    };
    if !call("permissionedSwap()", None)?.is_zero() {
        return None;
    }
    let spacing: u64 = u64::try_from(call("tickSpacing()", None)?).ok()?;
    Some(Params {
        a_first,
        scale: [call("tokenAScale()", None)?, call("tokenBScale()", None)?],
        fee: [call("fee(bool)", Some(true))?, call("fee(bool)", Some(false))?],
        spacing,
    })
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
/// Storage only: pool slot 5 (activeTick, protocolFeeRatioD3, isLocked) and word 0 of each walked tick.
/// Time: block.timestamp is not read. The TWA update and bin movement run after the swap amounts are fixed.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    run(p, s, pool, i, j, x).map(|r| r.0)
}

fn up(x: f64) -> f64 {
    x.next_up()
}
fn dn(x: f64) -> f64 {
    if x > 0.0 { x.next_down() } else { x.max(0.0) }
}
/// The least f64 at or above n, and the greatest at or below it.
fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let sh = b - 53;
    let top = (n >> sh).to::<u64>();
    (top + (n != U256::from(top) << sh) as u64) as f64 * f64::from_bits((1023 + sh as u64) << 52)
}
fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let sh = b - 53;
    (n >> sh).to::<u64>() as f64 * f64::from_bits((1023 + sh as u64) << 52)
}

/// Proven bound out <= r x over every input (E10 form; review 2026-11-07): the output is concave in the input, as each
/// tick's bin formula has d(out)/d(bin) = 1/(bin/L + p)^2 (A in) or 1/(bin/L + 1/p)^2 (B in), every later tick lies past
/// the last (tick_sqrt is monotone, a tick's price lies in its range, and a tick holding only the output token is
/// entered at its near edge), and the walk rounds outputs down; so the marginal at no input in the first tick holding
/// output bounds every later one: r = (1 - f) s_in / (s_out p^2) A in, (1 - f) s_in p^2 / s_out B in (p = sqrt price /
/// 1e18, f the immutable fee), rounded up. (0, r, 0, inf): the engine caps it by the pool's balance. None where the pool
/// is locked or no tick within 5,000 in the swap direction holds output.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    if pool.tokens.len() != 2 || i == j || i > 1 || j > 1 {
        return None;
    }
    let a_in = (i == 0) == p.a_first;
    let (active, _) = head(s, pool.address)?;
    let (dir, m) = (if a_in { 1i64 } else { -1 }, (MAX_TICK / p.spacing) as i64);
    let mut t = active;
    for _ in 0..WALK {
        if t.abs() > m {
            return None;
        }
        let (ra, rb) = reserves(s, pool.address, t);
        if !(if a_in { rb } else { ra }).is_zero() {
            let (sp, _) = price_l(ra, rb, tick_sqrt(p.spacing, t)?, tick_sqrt(p.spacing, t + 1)?)?;
            let r = rate(p, a_in, sp);
            return (r.is_finite() && r > 0.0).then_some((0.0, r, 0.0, f64::INFINITY));
        }
        t += dir;
    }
    None
}

/// `curve`'s rate at sqrt price sp (rounded up): nondecreasing in the price for B in, nonincreasing for A in.
fn rate(p: &Params, a_in: bool, sp: U256) -> f64 {
    let (si, so) = if a_in { (0, 1) } else { (1, 0) };
    let keep = up(1.0 - dn(fdn(p.fee[si]) / 1e18));
    let (lo, hi) = (dn(fdn(sp) / 1e18), up(fup(sp) / 1e18));
    if a_in { up(up(keep * fup(p.scale[si])) / dn(fdn(p.scale[so]) * dn(lo * lo))) } else { up(up(up(keep * fup(p.scale[si])) * up(hi * hi)) / fdn(p.scale[so])) }
}

/// The pieces walk at most this many sub-ticks (1.0001 in price each: 2.6%) past the first tick holding output.
const SPAN: u64 = 256;

/// The walk as output pieces (the engine's M2-PROOF.md E12, c = 0). Tick t pays at most min(H_{r,q}(z), k) of its share
/// z = din / s_in of the input (din its gross scaled input; the shares sum to x, the walk floors only the summed output):
/// with bin <= (1 - f) din and in_l >= bin / (L + 1), its bin formula is at most that Moebius, r = `rate` at its price,
/// q = s_out p / (L + 1) A in, s_out / (p (L + 1)) B in (down), k = its output reserve / s_out (up); a drained tick pays k
/// at its exact drain input z_D, so q is kept at most 1/k - 1/(r z_D) (H(z_D) >= k), 0 where L = 0. Straight, r z bounds
/// every tick (bin_space >= out / (the rate before scaling), its denominators being at most 1e36/sp resp. sp^2/1e18). The
/// first n ticks holding output are pieces of their own, the next in groups of 2, 4, 8, ... at their largest rate up to
/// their summed caps; past SPAN every tick lies beyond the edge the walk stopped at (`curve`'s monotone ticks), so one
/// uncapped piece at that edge's rate; none where the walk ends (the range's end, WALK, a tick it cannot price: no quote
/// passes it). None where `curve` is.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, n: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    if pool.tokens.len() != 2 || i == j || i > 1 || j > 1 {
        return None;
    }
    let a_in = (i == 0) == p.a_first;
    let (active, _) = head(s, pool.address)?;
    let (dir, m) = (if a_in { 1i64 } else { -1 }, (MAX_TICK / p.spacing) as i64);
    let (si, so) = if a_in { (0, 1) } else { (1, 0) };
    let (fee, sc) = (p.fee[si], fdn(p.scale[so]));
    let keep = one().checked_sub(fee)?;
    let (mut v, mut t, mut first): (Vec<[f64; 3]>, i64, Option<i64>) = (vec![], active, None);
    let tail = loop {
        if t.abs() > m || (t - active).abs() > WALK {
            break None;
        }
        if first.is_some_and(|f| (t - f).unsigned_abs() * p.spacing > SPAN) {
            break Some(rate(p, a_in, tick_sqrt(p.spacing, if a_in { t } else { t + 1 })?));
        }
        let (ra, rb) = reserves(s, pool.address, t);
        let out = if a_in { rb } else { ra };
        if !out.is_zero() {
            let Some((sp, l)) = tick_sqrt(p.spacing, t).zip(tick_sqrt(p.spacing, t + 1)).and_then(|(lo, hi)| price_l(ra, rb, lo, hi)) else { break None };
            let Some(bin) = bin_in_space(l, out, sp, a_in) else { break None };
            let (r, k, lf) = (rate(p, a_in, sp), up(fup(out) / sc), fup(l.saturating_add(u1())));
            let q = if a_in { dn(dn(sc * dn(fdn(sp) / 1e18)) / lf) } else { dn(sc / up(up(fup(sp) / 1e18) * lf)) };
            let zd = mdu(bin, fee, keep).and_then(|fb| bin.checked_add(fb)).map(|d| dn(fdn(d) / fup(p.scale[si])));
            v.push([r, if l.is_zero() { 0.0 } else { zd.map_or(q, |z| q.min(dn(dn(1.0 / k) - up(1.0 / dn(r * z))))) }, k]);
            first.get_or_insert(t);
        }
        t += dir;
    };
    let mut out: Vec<[f64; 3]> = v.iter().take(n).copied().collect();
    let (mut at, mut size) = (n, 2);
    while at < v.len() {
        let end = (at + size).min(v.len());
        out.push(v[at..end].iter().fold([0.0, 0.0, 0.0], |a, x| [a[0].max(x[0]), 0.0, up(a[2] + x[2])]));
        (at, size) = (end, size * 2);
    }
    out.extend(tail.map(|r| [r, 0.0, f64::INFINITY]));
    (!out.is_empty() && out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite() && x[2] >= 0.0)).then_some((0.0, out))
}

/// Marginal rate d(out)/d(in) just after swapping x (right-derivative at breakpoints), in token units, as f64.
/// The last tick's bin formula, differentiated at the bin it took: A-in (1-f)/(bin/L + p)^2, B-in (1-f)/(bin/L + 1/p)^2,
/// with p the tick's sqrt price before the trade. If that tick has no output side left, the next input moves on to the next
/// tick with some (at its entry price); if there is none, nothing is left to buy beyond x and the slope is 0.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let (_, a_in, (mut t, mut sp, mut l, mut bin, post_out)) = run(p, s, pool, i, j, x)?;
    let dir: i64 = if a_in { 1 } else { -1 };
    let m = (MAX_TICK / p.spacing) as i64;
    let (si, so) = if a_in { (0, 1) } else { (1, 0) };
    let (mut skip, t0) = (post_out.is_zero(), t);
    while skip {
        t += dir;
        if t.abs() > m {
            return Some(0.0);
        }
        // no tick with output within WALK: unknown (no claim), not 0
        if (t - t0).abs() > WALK {
            return None;
        }
        let (ra, rb) = reserves(s, pool.address, t);
        let out_res = if a_in { rb } else { ra };
        if out_res.is_zero() {
            continue;
        }
        // a tick the real swap cannot price (past the representable range) ends the curve too
        let Some(v) = tick_sqrt(p.spacing, t).zip(tick_sqrt(p.spacing, t + 1)).and_then(|(lo, hi)| price_l(ra, rb, lo, hi)) else { return Some(0.0) };
        (sp, l) = v;
        bin = U256::ZERO;
        skip = false;
    }
    let f = |v: U256| v.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64);
    let pr = f(sp) / 1e18;
    let bl = f(bin) / (f(l) + 1.0);
    let den = if a_in { bl + pr } else { bl + 1.0 / pr };
    let r = (1.0 - f(p.fee[si]) / 1e18) / (den * den) * f(p.scale[si]) / f(p.scale[so]);
    r.is_finite().then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mock(HashMap<(Address, B256), U256>);

    impl State for Mock {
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

    const POOL: Address = Address::repeat_byte(0xa0);
    const SP: u64 = 100; // each tick is 1% in price
    const FEE: [f64; 2] = [0.003, 0.001]; // A in, B in
    const E6: u64 = 1_000_000_000_000;
    /// (reserves of a tick, token A first, scales of A and B). The exact quote has output cliffs of up to 5e-19 x reserves where a
    /// tick drains, so the upper-bound check gets that much slack on top of 8 (which is all it needs only for 1e20 reserves); 6-decimal sides need deep pools for the
    /// forward difference (a tick of 1e28 holds a liquidity of 2e31).
    const CASES: [(u128, bool, [u64; 2]); 6] = [
        (10u128.pow(20), true, [1, 1]),
        (10u128.pow(20), false, [1, 1]),
        (10u128.pow(28), true, [1, 1]),
        (10u128.pow(28), false, [1, 1]),
        (10u128.pow(28), true, [E6, 1]),
        (10u128.pow(28), false, [1, E6]),
    ];

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    fn f(x: U256) -> f64 {
        x.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64)
    }

    /// Pool with the active tick and ticks (tick, reserveA, reserveB).
    fn pool(a_first: bool, sc: [u64; 2], active: i64, ticks: &[(i64, u128, u128)]) -> (Mock, Params, Pool) {
        let mut m = HashMap::new();
        m.insert((POOL, B256::from(U256::from(5u8))), U256::from(active as i32 as u32) << 168usize);
        for &(t, ra, rb) in ticks {
            m.insert((POOL, tick_key(t)), U256::from(ra) | U256::from(rb) << 128usize);
        }
        let fee = FEE.map(|x| U256::from((x * 1e18) as u64));
        let p = Params { a_first, scale: sc.map(U256::from), fee, spacing: SP };
        (Mock(m), p, Pool { address: POOL, hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::repeat_byte(1), Address::repeat_byte(2)] })
    }

    fn sq(t: i64) -> f64 {
        f(tick_sqrt(SP, t).unwrap()) / 1e18
    }

    /// Rate in token units of a tick whose sqrt price is `p` where the swap enters it (the lower edge for A in, the upper for B in).
    fn rate(sc: [u64; 2], a_in: bool, p: f64) -> f64 {
        if a_in { (1.0 - FEE[0]) / (p * p) * sc[0] as f64 / sc[1] as f64 } else { (1.0 - FEE[1]) * p * p * sc[1] as f64 / sc[0] as f64 }
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!(((a - b) / b).abs() <= tol, "{a} vs {b}");
    }

    fn q(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> Option<U256> {
        quote(p, s, pl, i, 1 - i, x)
    }

    fn sl(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256) -> Option<f64> {
        slope(p, s, pl, i, 1 - i, x)
    }

    /// Smallest of 1, 10, 100, ... the pool quotes.
    fn x1(p: &Params, s: &Mock, pl: &Pool, i: usize) -> U256 {
        (0..30).map(ten).find(|&x| q(p, s, pl, i, x).is_some()).expect("some input fills")
    }

    /// slope(x) must be Some and bound every later increment of the exact quote (with `big`'s slack); returns it.
    fn bound(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256, big: u128) -> f64 {
        let sl = sl(p, s, pl, i, x).expect("slope");
        let q1 = q(p, s, pl, i, x).expect("quote");
        for e in 0..=24 {
            for m in [1u64, 2, 5] {
                let d = ten(e) * U256::from(m);
                if let Some(q2) = q(p, s, pl, i, x + d) {
                    let dq = f(q2.checked_sub(q1).expect("monotone"));
                    assert!(dq <= sl * f(d) * (1.0 + 1e-9) + 8.0 + 1e-18 * (big as f64).max(f(q2)), "x {x} d {d}: gain {dq} above slope {sl}");
                }
            }
        }
        sl
    }

    /// Forward difference over d inputs worth 1e9 outputs or 1e-12 of the output so far (`r` = the expected rate): the rounding
    /// noise of the quote (about 1e-19 of the output so far) stays below 1e-6 of the step, the price move far below.
    fn fd(p: &Params, s: &Mock, pl: &Pool, i: usize, x: U256, r: f64) -> f64 {
        let d = U256::from((1e9f64.max(f(q(p, s, pl, i, x).unwrap()) * 1e-12) / r) as u128 + 1);
        f(q(p, s, pl, i, x + d).unwrap() - q(p, s, pl, i, x).unwrap()) / f(d)
    }

    /// Token index that swaps A in (or B in) for this token order.
    fn idx(a_first: bool, a_in: bool) -> usize {
        (a_in != a_first) as usize
    }

    /// (A) the active tick has nothing to pay out: the first unit trades at the first liquid tick, not at the current price.
    #[test]
    fn empty_active_tick() {
        for (big, a_first, sc) in CASES {
            for (a_in, ticks, first, cur) in [(true, [(0, big, 0), (3, 0, 3 * big)], 3, 1), (false, [(0, 0, big), (-3, 3 * big, 0)], -2, 0)] {
                let (m, p, pl) = pool(a_first, sc, 0, &ticks);
                let i = idx(a_first, a_in);
                let x = x1(&p, &m, &pl, i);
                let s = bound(&p, &m, &pl, i, x, big);
                close(s, rate(sc, a_in, sq(first)), 1e-9);
                close(s, fd(&p, &m, &pl, i, x, s), 1e-6);
                assert!(s < rate(sc, a_in, sq(cur)) * 0.995, "{s} not below the current rate");
            }
        }
    }

    /// Smallest x that drains the tick `t0` (or no longer fills).
    fn drain(p: &Params, s: &Mock, pl: &Pool, i: usize, t0: i64) -> U256 {
        let (mut lo, mut hi) = (U256::ZERO, ten(34));
        while hi - lo > U256::from(1u8) {
            let m = (lo + hi) >> 1usize;
            if run(p, s, pl, i, 1 - i, m).is_none_or(|r| r.2.0 != t0 || r.2.4.is_zero()) { hi = m } else { lo = m }
        }
        hi
    }

    /// (B) a swap that drains the active tick, with a liquid neighbour, an empty gap, or nothing beyond.
    #[test]
    fn drained_tick() {
        for (big, a_first, sc) in CASES {
            for a_in in [true, false] {
                let i = idx(a_first, a_in);
                for (name, beyond) in [("adjacent", Some(1)), ("gap", Some(2)), ("none", None)] {
                    let mut ticks = vec![(0, big, big)];
                    ticks.extend(beyond.map(|n| if a_in { (n, 0, 3 * big) } else { (-n, 3 * big, 0) }));
                    let (m, p, pl) = pool(a_first, sc, 0, &ticks);
                    let xb = drain(&p, &m, &pl, i, 0);
                    let edge = if a_in { sq(1) } else { sq(0) }; // price at the far end of the active tick
                    close(bound(&p, &m, &pl, i, xb - U256::from(2u8), big), rate(sc, a_in, edge), 1e-8);
                    if let Some(n) = beyond {
                        let first = if a_in { sq(n) } else { sq(1 - n) }; // the neighbour's entry price
                        let far = xb + U256::from((big / 1_000_000_000_000 / sc[!a_in as usize] as u128).max(1));
                        for x in [xb, xb + U256::from(1u8), xb + ten(6), far] {
                            close(bound(&p, &m, &pl, i, x, big), rate(sc, a_in, first), 1e-8);
                        }
                        // just past the drain the quote is flat for a while (the bin space rounds up), then runs at that rate
                        close(sl(&p, &m, &pl, i, far).unwrap(), fd(&p, &m, &pl, i, far, rate(sc, a_in, first)), 1e-6);
                    } else {
                        // the largest x that still fills: its tick is drained (slope 0), or a few units of dust remain (then the tick's rate bounds it)
                        let xm = (0..3).map(|k| xb - U256::from(k as u8)).find(|&x| q(&p, &m, &pl, i, x).is_some()).unwrap();
                        let (s, dust) = (bound(&p, &m, &pl, i, xm, big), !run(&p, &m, &pl, i, 1 - i, xm).unwrap().2.4.is_zero());
                        assert!(if dust { s <= rate(sc, a_in, edge) * (1.0 + 1e-8) } else { s == 0.0 }, "{name}: slope {s} dust {dust}");
                        assert_eq!((q(&p, &m, &pl, i, xm + ten(34)), sl(&p, &m, &pl, i, xm + ten(34))), (None, None));
                    }
                }
            }
        }
    }

    /// The slope is the right-derivative everywhere on a multi-tick curve: forward differences inside one tick.
    #[test]
    fn sweep() {
        for (big, a_first, sc) in CASES {
            let ticks: Vec<_> = (1..=4).map(|n| (n, 0, big * n as u128)).chain((1..=4).map(|n| (-n, big * n as u128, 0))).chain([(0, big, big)]).collect();
            let (m, p, pl) = pool(a_first, sc, 0, &ticks);
            for a_in in [true, false] {
                let i = idx(a_first, a_in);
                for e in 4..40 {
                    for k in [1u64, 3] {
                        let x = ten(e / 2) * U256::from(k) * if e % 2 == 1 { U256::from(10u8) } else { U256::from(1u8) };
                        let Some(s) = sl(&p, &m, &pl, i, x) else { continue };
                        let d = U256::from((1e9 / s) as u128 + 1);
                        let (a, b) = (run(&p, &m, &pl, i, 1 - i, x), run(&p, &m, &pl, i, 1 - i, x + d));
                        if let (Some(a), Some(b)) = (a, b) {
                            if a.2.0 == b.2.0 && !a.2.4.is_zero() && s > 0.0 {
                                close(s, fd(&p, &m, &pl, i, x, s), 1e-5);
                            }
                        }
                        if q(&p, &m, &pl, i, x).is_some() && sl(&p, &m, &pl, i, x).is_some() {
                            bound(&p, &m, &pl, i, x, big);
                        }
                    }
                }
            }
        }
    }

    /// What a piece (r, q, k) absorbs at slope d, and the most it pays less d z (rounded up; the cap binds only where the
    /// free optimum is clearly past it).
    fn take(w: &[f64; 3], d: f64) -> (f64, f64) {
        let [r, q, k] = *w;
        if r <= d {
            return (0.0, 0.0);
        }
        if q == 0.0 {
            return (k / r, if k.is_finite() { up(k * up(1.0 - dn(d / r))) } else { f64::INFINITY });
        }
        let (zs, zk) = (((r / d).sqrt() - 1.0) / (r * q), if q * k < 1.0 { k / (r * (1.0 - q * k)) } else { f64::INFINITY });
        if zs >= zk * (1.0 + 1e-9) { (zk, up(k - dn(dn(d * k) / up(r * up(1.0 - dn(q * k)))))) } else { (zs, up(up(up(up(r.sqrt()) - dn(d.sqrt())).powi(2)) / dn(r * q))) }
    }

    /// The pieces' line of slope d at x: c + the gains + d x (rounded up).
    fn at_slope(c: f64, v: &[[f64; 3]], d: f64, x: f64) -> f64 {
        up(v.iter().fold(c, |a, w| up(a + take(w, d).1)) + up(d * x))
    }

    /// The slope at which the pieces absorb x (bisection in log space; any slope gives a line above the outputs).
    fn absorb(v: &[[f64; 3]], x: f64) -> f64 {
        let hi = v.iter().map(|w| w[0]).fold(0.0, f64::max);
        let lo = v.iter().filter(|w| w[2].is_infinite() && w[1] == 0.0).map(|w| w[0]).fold(hi * 1e-30, f64::max);
        let (mut a, mut b) = (lo.ln(), hi.ln());
        for _ in 0..64 {
            let mid = (a + b) / 2.0;
            if v.iter().map(|w| take(w, mid.exp()).0).sum::<f64>() > x { a = mid } else { b = mid }
        }
        b.exp().max(lo)
    }

    /// A ladder each way from the active tick 0 (both tokens, uneven): a dust tick, an empty tick, a tick holding only the
    /// input token, then `len` ticks of uneven depth (some dust) with a gap every fifth.
    fn ladder(big: u128, len: i64) -> Vec<(i64, u128, u128)> {
        let mut v = vec![(0, big, big / 3), (1, 0, big / 1000), (3, big / 7, 0), (-1, big / 1000, 0), (-3, 0, big / 7)];
        for n in (4..len).filter(|n| n % 5 != 2) {
            let w = if n % 7 == 0 { big / 1_000_000 } else { big / 10 * (1 + (n * 7919 % 13) as u128) };
            v.extend([(n, 0, w), (-n, w, 0)]);
        }
        v
    }

    /// `pieces` against the exact walk: ladders at spacings 100, 10 and 1 (the walk stopping inside them: groups and a tail),
    /// the ends of the representable ticks (no tail), every scale case, both directions, three fee pairs, 1, 2 and 6 ticks
    /// held. Every quote (rounded up) lies under the pieces' line of every slope tried (each piece's rate scaled by 1,
    /// 0.999, 0.5, 0.01, and where they absorb the input) and under c plus their caps; c = 0 and no piece is steeper than
    /// `curve`, whose rate the first piece has.
    #[test]
    fn pieces_bound_every_output() {
        let top = (MAX_TICK / SP) as i64;
        let (mut n, mut lines, mut tight, mut tails, mut groups) = (0u64, 0u64, 0f64, 0u64, 0u64);
        for (big, a_first, sc) in CASES {
            for (spacing, len, active) in [(SP, 9, 0), (10, 40, 0), (1, 300, 0), (SP, 0, top - 1), (SP, 0, -top)] {
                let ticks = if len > 0 { ladder(big, len) } else if active > 0 { vec![(top - 1, big, big), (top, 0, big)] } else { vec![(-top, big, big), (2 - top, big, 0)] };
                if spacing == 1 && sc != [1, 1] {
                    continue;
                }
                for fee in [FEE, [0.0, 0.0], [0.01, 0.0005]] {
                    let (m, mut p, pl) = pool(a_first, sc, active, &ticks);
                    (p.spacing, p.fee) = (spacing, fee.map(|x| U256::from((x * 1e18) as u64)));
                    for a_in in [true, false] {
                        let i = idx(a_first, a_in);
                        let Some(cv) = curve(&p, &m, &pl, i, 1 - i) else { continue };
                        // inputs 7% apart until the pool no longer fills, and around the drain of each of the first ticks walked
                        let (mut outs, mut none) = (vec![], 0);
                        for x in (0..).map(|e| 1.07f64.powi(e)).take_while(|&x| x < 1e36).map(|x| U256::from(x as u128)) {
                            let y = q(&p, &m, &pl, i, x);
                            none = if y.is_none() && !outs.is_empty() { none + 1 } else { 0 };
                            if none == 3 {
                                break;
                            }
                            outs.extend(y.map(|y| (fdn(x), fup(y))));
                        }
                        let walked: Vec<i64> = ticks.iter().map(|t| t.0).filter(|&t| if a_in { t >= active } else { t <= active }).collect();
                        for t0 in walked.into_iter().take(8) {
                            let xb = drain(&p, &m, &pl, i, t0);
                            for x in (0..5u8).map(|k| (xb + U256::from(k)).saturating_sub(U256::from(2u8))).chain([xb + ten(3)]) {
                                outs.extend(q(&p, &m, &pl, i, x).map(|y| (fdn(x), fup(y))));
                            }
                        }
                        assert!(outs.len() > 50, "{spacing} {active} a_in {a_in}: {} outputs", outs.len());
                        for held in [1, 2, 6] {
                            let (c, v) = pieces(&p, &m, &pl, i, 1 - i, held).expect("pieces");
                            assert!(c == 0.0 && v[0][0] == cv.1 && v.iter().all(|w| w[0] <= cv.1), "{v:?} vs curve {cv:?}");
                            tails += v.iter().any(|w| w[2].is_infinite()) as u64;
                            groups += v.iter().filter(|w| w[1] == 0.0 && w[2].is_finite()).count() as u64;
                            let caps = v.iter().fold(c, |a, w| up(a + w[2]));
                            let ds: Vec<f64> = v.iter().flat_map(|w| [1.0, 0.999, 0.5, 0.01].map(|g| w[0] * g)).collect();
                            for &(x, y) in &outs {
                                assert!(y <= caps, "{spacing} {active} a_in {a_in} held {held}: {y} above the caps {caps} at {x}");
                                let d = absorb(&v, x);
                                let l = at_slope(c, &v, d, x);
                                for &e in ds.iter().chain([d].iter()) {
                                    let le = at_slope(c, &v, e, x);
                                    assert!(y <= le, "{spacing} {active} a_in {a_in} held {held} fee {fee:?}: {y} above the line of slope {e} ({le}) at {x}: {v:?}");
                                    lines += 1;
                                }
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
        println!("{n} outputs under their pieces ({lines} lines, {tails} with a tail, {groups} groups), closest ratio {tight}");
        assert!(n > 100_000 && tails > 0 && groups > 0);
    }

    /// (C) nothing to buy in the swap direction, a locked pool, and the end of the representable ticks.
    #[test]
    fn no_liquidity() {
        let (big, one) = (10u128.pow(22), U256::from(1_000_000u32));
        for (a_in, ticks) in [(true, vec![]), (true, vec![(0, big, 0), (-2, 0, big), (-3, big, 0)]), (false, vec![(0, 0, big), (2, big, 0)])] {
            let (m, p, pl) = pool(true, [1, 1], 0, &ticks);
            let i = idx(true, a_in);
            assert_eq!((q(&p, &m, &pl, i, one), sl(&p, &m, &pl, i, one)), (None, None));
        }
        let (mut m, p, pl) = pool(true, [1, 1], 0, &[(0, big, big)]);
        m.0.insert((POOL, B256::from(U256::from(5u8))), U256::from(1u8) << 200usize);
        assert_eq!((q(&p, &m, &pl, 0, one), sl(&p, &m, &pl, 0, one)), (None, None));
        // the last tick the real swap can price (sqrt of tick 3223 does not exist): a swap that drains tick 3222 ends the curve
        let top = (MAX_TICK / SP) as i64;
        let (m, p, pl) = pool(true, [1, 1], top - 1, &[(top - 1, 10u128.pow(18), 10u128.pow(18)), (top, 0, big)]);
        let xb = drain(&p, &m, &pl, 0, top - 1);
        assert_eq!((q(&p, &m, &pl, 0, xb - U256::from(2u8)).is_some(), sl(&p, &m, &pl, 0, xb)), (true, Some(0.0)));
        assert_eq!(q(&p, &m, &pl, 0, xb * U256::from(2u8)), None);
    }
}
