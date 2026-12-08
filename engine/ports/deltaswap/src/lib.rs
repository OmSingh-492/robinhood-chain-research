//! DeltaSwap V1 pair (GammaSwap, factory 0xCb85E122...): constant product whose fee (0 or the factory's dsFee, in 1/1000)
//! depends on the trade's liquidity against the pair's liquidity EMAs. Ported from the verified DeltaSwapPair source.
use alloy_primitives::{Address, B256, U256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256;      // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn number(&self) -> u64;    // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

pub struct Params { t: [Address; 2], fac: Address }

const FACTORY: &str = "0xCb85E1222f715a81b8edaeB73b28182fa37cffA8";

fn u(x: u64) -> U256 { U256::from(x) }
fn key(n: u64) -> B256 { B256::from(u(n).to_be_bytes::<32>()) }
fn addr_of(v: U256) -> Address { Address::from_word(B256::from(v.to_be_bytes::<32>())) }
/// `bits` bits of `v` from bit `lo`.
fn field(v: U256, lo: usize, bits: usize) -> U256 { (v >> lo) & ((U256::from(1u8) << bits) - U256::from(1u8)) }

/// Learned once per pool: a pair of the DeltaSwap factory (slot 5), its tokens (slots 6, 7).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let fac = addr_of(s.slot(a, key(5)));
    let t = [addr_of(s.slot(a, key(6))), addr_of(s.slot(a, key(7)))];
    let ok = p.tokens.len() == 2 && (p.tokens[0] == t[0] && p.tokens[1] == t[1] || p.tokens[0] == t[1] && p.tokens[1] == t[0]);
    (fac == FACTORY.parse::<Address>().ok()? && ok).then_some(Params { t, fac })
}

/// Reserves (in, out) and the pair's EMA state.
struct St { ri: U256, ro: U256, lema: U256, tema: U256, tsum: U256, tblock: U256, fee: U256, thr: U256 }

fn state(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<St> {
    if i == j || i > 1 || j > 1 || s.slot(pool.address, key(15)) != u(1) {
        return None; // unlocked flag
    }
    let (s9, s10, s11) = (s.slot(pool.address, key(9)), s.slot(pool.address, key(10)), s.slot(pool.address, key(11)));
    let r = [field(s10, 144, 112), field(s11, 0, 112)];
    let tin0 = pool.tokens[i] == p.t[0];
    let (ri, ro) = if tin0 { (r[0], r[1]) } else { (r[1], r[0]) };
    let fs = s.slot(p.fac, key(3));
    Some(St { ri, ro, lema: field(s9, 0, 112), tema: field(s9, 144, 112), tsum: field(s10, 0, 112), tblock: field(s10, 112, 32), fee: field(fs, 168, 8), thr: field(fs, 176, 8) })
}

fn sqrt(y: U256) -> U256 {
    if y > u(3) {
        let (mut z, mut x) = (y, y / u(2) + u(1));
        while x < z {
            z = x;
            x = (y / x + x) / u(2);
        }
        z
    } else if y.is_zero() { U256::ZERO } else { u(1) }
}

/// DSMath.calcTradeLiquidity for an input of one token (the other side is 0).
fn trade_liq(x: U256, ri: U256, ro: U256) -> Option<U256> {
    let a = x / u(2);
    Some(sqrt(a.checked_mul(a.checked_mul(ro)?.checked_div(ri)?)?))
}

/// calcTradingFee for an input of tl: dsFee or 0 (the EMA update of _updateLiquidityTradedEMA included).
fn fee(c: &St, tl: U256, n: u64) -> Option<U256> {
    let diff = u(n).checked_sub(c.tblock)?;
    let sum = if diff > U256::ZERO { tl } else { c.tsum + tl };
    let last = if diff > u(50) { U256::ZERO } else { c.tema };
    let ema = if last.is_zero() { sum } else { sum * u(20) / u(100) + last * u(80) / u(100) };
    let m = tl.max(ema);
    Some(if m >= c.lema.checked_mul(c.thr)? / u(1000) { c.fee } else { U256::ZERO })
}

/// Exact output for the largest `out` the pair's swap accepts for an input x; None if it would revert.
fn out(c: &St, x: U256, n: u64) -> Option<U256> {
    let tl = trade_liq(x, c.ri, c.ro).filter(|t| !t.is_zero())?; // ZERO_TRADE_LIQUIDITY
    let f = fee(c, tl, n)?;
    let bi = c.ri.checked_add(x)?;
    if bi >= U256::from(1u8) << 112usize {
        return None;
    }
    let a = bi.checked_mul(u(1000))?.checked_sub(x.checked_mul(f)?)?;
    let k = c.ri.checked_mul(c.ro)?.checked_mul(u(1000))?;
    let m = k.checked_div(a)? + U256::from(!(k % a).is_zero());
    c.ro.checked_sub(m).filter(|y| !y.is_zero())
}

fn up(x: f64) -> f64 { x.next_up() }
fn dn(x: f64) -> f64 { if x > 0.0 { x.next_down() } else { x.max(0.0) } }

/// The least f64 at or above n (its top 53 bits, plus one if any lower bit is set), and the greatest at or below it.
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

/// Proven upper bound out(x) <= min(c + r x / (1 + b x), k) over every input of tokens[i]: the
/// fee-free constant product of the reserves, c = 0, r = Ro/Ri, b = 1/Ri, k = Ro; a balance of the input token above its
/// reserve counts as input to the next swap and adds at most r times that surplus (subadditive concave curve). Outward.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let c = state(p, s, pool, i, j)?;
    if c.ri.is_zero() || c.ro.is_zero() {
        return None;
    }
    let mut d = vec![0x70, 0xa0, 0x82, 0x31];
    d.extend([0u8; 12]);
    d.extend(pool.address.as_slice());
    let bal = s.call(pool.tokens[i], &d).filter(|v| v.len() >= 32).map(|v| U256::from_be_slice(&v[..32]))?;
    let r = up(fup(c.ro) / fdn(c.ri));
    let e = bal.saturating_sub(c.ri);
    Some((if e.is_zero() { 0.0 } else { up(r * fup(e)) }, r, dn(1.0 / fup(c.ri)), fup(c.ro)))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    out(&state(p, s, pool, i, j)?, x, s.l1_number())
}

fn fl(v: U256) -> f64 { v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64) }

/// d(out)/d(in) of the fee-g curve (g = 1000 - fee) at x.
fn dcurve(ri: f64, ro: f64, x: f64, g: f64) -> f64 {
    let a = 1000.0 * ri + g * x;
    1000.0 * g * ri * ro / (a * a)
}

/// Supremum of the marginal rate over every input >= x. The curve is concave within a fee level and the fee only rises
/// with the input (a step at xt, the least input whose fee is dsFee), so it is the zero-fee rate at x if x < xt, or the
/// dsFee rate at max(x, xt).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let c = state(p, s, pool, i, j)?;
    let n = s.l1_number();
    if c.ri.is_zero() || c.ro.is_zero() {
        return None;
    }
    let paid = |v: U256| trade_liq(v, c.ri, c.ro).filter(|t| !t.is_zero()).and_then(|t| fee(&c, t, n)).is_some_and(|f| !f.is_zero());
    let top = U256::from(1u8) << 112usize;
    let xt = if paid(u(1)) { u(1) } else if !paid(top) { top } else {
        let (mut lo, mut hi) = (u(1), top);
        while hi - lo > u(1) {
            let mid = (lo + hi) / u(2);
            if paid(mid) { hi = mid } else { lo = mid }
        }
        hi
    };
    let (ri, ro, g1) = (fl(c.ri), fl(c.ro), 1000.0 - fl(c.fee));
    let paid_rate = dcurve(ri, ro, fl(x.max(xt)), g1);
    Some(if x < xt { paid_rate.max(dcurve(ri, ro, fl(x), 1000.0)) } else { paid_rate })
}
