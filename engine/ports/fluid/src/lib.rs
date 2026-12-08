use alloy_primitives::{address, keccak256, uint, Address, B256, I256, U256};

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

const NATIVE: Address = address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");
const fn n(v: u64) -> U256 { U256::from_limbs([v, 0, 0, 0]) }
const ONE: U256 = n(1);
const E4: U256 = n(10_000);
const E6: U256 = n(1_000_000);
const E8: U256 = n(100_000_000);
const E12: U256 = n(1_000_000_000_000);
const E18: U256 = n(1_000_000_000_000_000_000);
const E25: U256 = uint!(10_000_000_000_000_000_000_000_000_U256);
const E27: U256 = uint!(1_000_000_000_000_000_000_000_000_000_U256);
const E38: U256 = uint!(100_000_000_000_000_000_000_000_000_000_000_000_000_U256);
const E50: U256 = uint!(100_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_U256);
const E54: U256 = uint!(1_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_000_U256);
const CAP: U256 = uint!(170141183460469231731687303715884105727_U256); // int128.max (Liquidity MAX_TOKEN_AMOUNT_CAP)

/// Pool immutables (`constantsView`, `constantsView2`) and the Liquidity storage keys of this pool.
pub struct Params {
    liq: Address,
    deployer: Address,
    token: [Address; 2],
    prec: [[U256; 2]; 2], // [token][numerator, denominator]: adjusted (12 decimals) = amount * num / den
    sup: [B256; 2],       // Liquidity _userSupplyData[token][pool]
    bor: [B256; 2],       // Liquidity _userBorrowData[token][pool]
    ex: [B256; 2],        // Liquidity _exchangePricesAndConfig[token]
    tot: [B256; 2],       // Liquidity _totalAmounts[token]
    cfg: [B256; 2],       // Liquidity _configs2[token]
}

impl Params {
    pub fn tokens(&self) -> [Address; 2] { self.token }
}

fn bits(v: U256, lo: usize, w: usize) -> U256 { (v >> lo) & ((ONE << w) - ONE) }
/// BigNumber with 8 exponent bits to normal: `(x >> 8) << (x & 0xff)`.
fn bn(v: U256) -> U256 { (v >> 8usize) << (v.as_limbs()[0] & 0xff) as usize }
fn key(a: Address, slot: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[56..].copy_from_slice(&slot.to_be_bytes());
    keccak256(b)
}
fn word(d: &[u8], i: usize) -> U256 { U256::from_be_slice(&d[i * 32..i * 32 + 32]) }
fn diff(a: U256, b: U256) -> U256 { if a > b { a - b } else { b - a } }

/// BigMathMinified.toBigNumber(v, coefficientSize, 8, roundUp); None where it reverts (exponent overflow).
fn to_big(v: U256, cs: usize, up: bool) -> Option<U256> {
    let mut e = v.bit_len().max(cs) - cs;
    let mut c = v >> e;
    if up && e > 0 {
        c += ONE;
        if c == ONE << cs {
            c = ONE << (cs - 1);
            e += 1;
        }
    }
    (e < 256).then(|| (c << 8usize) + U256::from(e))
}

/// solmate FixedPointMathLib.sqrt (floor), same steps as the contract.
fn sqrt(x: U256) -> U256 {
    if x.is_zero() {
        return x;
    }
    let (mut y, mut z) = (x, n(181));
    for (t, sh) in [(uint!(0x10000000000000000000000000000000000_U256), 128usize), (uint!(0x1000000000000000000_U256), 64), (uint!(0x10000000000_U256), 32), (uint!(0x1000000_U256), 16)] {
        if y >= t {
            y >>= sh;
            z <<= sh / 2;
        }
    }
    z = z.wrapping_mul(y + n(65536)) >> 18usize;
    for _ in 0..7 {
        z = (z + x / z) >> 1usize;
    }
    if x / z < z { z - ONE } else { z }
}

/// solmate mulDivUp(x, y, d): None where it reverts.
fn mul_div_up(x: U256, y: U256, d: U256) -> Option<U256> {
    let p = x.checked_mul(y)?;
    let q = p.checked_div(d)?;
    Some(if p % d > U256::ZERO { q + ONE } else { q })
}

/// LiquidityCalcs.calcExchangePrices (unchecked in Solidity): (supply, borrow) exchange price accrued to `now`.
fn ex_prices(w: U256, now: U256) -> Option<(U256, U256)> {
    let (mut sup, mut bor) = (bits(w, 91, 64), bits(w, 155, 64));
    if sup.is_zero() || bor.is_zero() {
        return None;
    }
    let rate = bits(w, 0, 16);
    let secs = now.wrapping_sub(bits(w, 58, 33));
    let bratio = bits(w, 234, 15);
    if secs.is_zero() || rate.is_zero() || bratio == ONE {
        return Some((sup, bor));
    }
    let yr = n(31_536_000);
    bor = bor.wrapping_add(bor.wrapping_mul(rate).wrapping_mul(secs) / (yr * E4));
    let mut t = bits(w, 219, 15);
    if t == ONE {
        return Some((sup, bor));
    }
    let util = bits(w, 30, 14);
    if (t & ONE) == ONE {
        t >>= 1usize;
        t = util.wrapping_mul(E27.wrapping_add(E27.wrapping_mul(E4).checked_div(t)?)) / E4;
    } else {
        t >>= 1usize;
        t = E27.wrapping_mul(util).wrapping_mul(E4 + t) / E8;
    }
    let br = bratio >> 1usize;
    let br = if (bratio & ONE) == ONE { br * E27 / (E4 + br) } else { E27.wrapping_sub(br * E27 / (E4 + br)) };
    t = E4.wrapping_mul(t).wrapping_mul(br) / E54;
    t = rate.wrapping_mul(t).wrapping_mul(E4.wrapping_sub(bits(w, 16, 14)));
    sup = sup.wrapping_add(sup.wrapping_mul(t).wrapping_mul(secs) / (yr * E12));
    Some((sup, bor))
}

/// LiquidityCalcs.calcWithdrawalLimitBeforeOperate; None where Solidity divides by zero or overflows.
fn wd_limit(d: U256, user: U256, now: U256) -> Option<U256> {
    let last = bn(bits(d, 65, 64));
    if last.is_zero() {
        return Some(U256::ZERO);
    }
    let maxw = bits(d, 162, 14).wrapping_mul(user) / E4;
    let el = now.wrapping_sub(bits(d, 129, 33));
    let t = maxw.checked_mul(el)?.checked_div(bits(d, 176, 24))?;
    let cur = if last > t { last - t } else { U256::ZERO };
    Some(cur.max(user.wrapping_sub(maxw)))
}

/// LiquidityCalcs.calcBorrowLimitBeforeOperate (the version deployed in the Liquidity user module).
fn bd_limit(d: U256, user: U256, now: U256) -> Option<U256> {
    let maxexp = user.wrapping_mul(bits(d, 162, 14)) / E4;
    let maxexpanded = user.wrapping_add(maxexp);
    let el = now.wrapping_sub(bits(d, 129, 33));
    let cur = maxexp.checked_mul(el)?.checked_div(bits(d, 176, 24))?.checked_add(bn(bits(d, 65, 64)))?;
    let cur = cur.min(maxexpanded);
    let base = bn(bits(d, 200, 18));
    if cur < base {
        return Some(base);
    }
    Some(cur.min(bn(bits(d, 218, 18))))
}

/// _calculateReservesOutsideRange (checked): (xa, yb).
fn outside_range(gp: U256, pa: U256, rx: U256, ry: U256) -> Option<(U256, U256)> {
    let p1 = pa.checked_sub(gp)?;
    let p2 = gp.checked_mul(rx)?.checked_add(ry.checked_mul(E27)?)?.checked_div(p1.checked_mul(n(2))?)?;
    let p3 = rx.checked_mul(ry)?;
    let p3 = if p3 < E50 { p3 * E27 / p1 } else { (p3 / p1).checked_mul(E27)? };
    let xa = p2.checked_add(sqrt(p3.checked_add(p2.checked_mul(p2)?)?))?;
    Some((xa, xa.checked_mul(gp)? / E27))
}

/// _calculateDebtReserves (checked, signed quadratic): (rx, ry, irx, iry).
fn debt_reserves(gp: U256, pb: U256, dx: U256, dy: U256) -> Option<(U256, U256, U256, U256)> {
    let p1 = I256::from_raw(dx.checked_mul(gp)?).checked_sub(I256::from_raw(dy.checked_mul(E27)?))?.checked_div(I256::from_raw(E27 * n(2)))?;
    let p2 = dx.checked_mul(dy)?;
    let p2 = if p2 < E50 { p2.checked_mul(pb)? / E27 } else { (p2 / E27).checked_mul(pb)? };
    let ry = p1.checked_add(I256::from_raw(sqrt(p2.checked_add(p1.checked_mul(p1)?.into_raw())?)))?;
    if ry.is_negative() {
        return None; // uint(negative) overflows the next multiplication
    }
    let ry = ry.into_raw();
    let iry = ry.checked_mul(E27)?.checked_sub(dx.checked_mul(pb)?)?;
    if iry < E6 {
        return None;
    }
    let iry = if ry < E25 { ry.checked_mul(ry)? * E27 / iry } else { ry.checked_mul(ry)?.checked_div(iry / E27)? };
    let irx = iry.checked_mul(dx)?.checked_div(ry)?.checked_sub(dx)?;
    let rx = irx.checked_mul(dy)?.checked_div(iry.checked_add(dy)?)?;
    Some((rx, ry, irx, iry))
}

/// _swapRoutingIn: how much of `t` goes through the collateral pool (signed, truncating); all checked.
fn routing_in(t: U256, x: U256, y: U256, x2: U256, y2: U256) -> Option<I256> {
    let xy = sqrt(x.checked_mul(y)?.checked_mul(E18)?);
    let xy2 = sqrt(x2.checked_mul(y2)?.checked_mul(E18)?);
    let a = I256::from_raw(y2.checked_mul(xy)?.checked_add(t.checked_mul(xy)?)?).checked_sub(I256::from_raw(y.checked_mul(xy2)?))?;
    a.checked_div(I256::from_raw(xy.checked_add(xy2)?))
}

/// _getAmountOut (unchecked, wrapping products).
fn amount_out(a_in: U256, i_in: U256, i_out: U256) -> Option<U256> {
    a_in.wrapping_mul(i_out).checked_div(i_in.wrapping_add(a_in))
}

/// shift.sol `_calcShiftingDone`: linear move from `old` to `cur` over `d` seconds, `t` elapsed.
fn shift_to(cur: U256, old: U256, t: U256, d: U256) -> Option<U256> {
    if cur > old {
        old.checked_add(cur.checked_sub(old)?.checked_mul(t)?.checked_div(d)?)
    } else {
        old.checked_sub((old - cur).checked_mul(t)?.checked_div(d)?)
    }
}

/// AddressCalcs.addressCalc: address of the contract the deployer created with this nonce.
fn addr_calc(from: Address, nonce: U256) -> Address {
    if nonce.is_zero() {
        return Address::ZERO;
    }
    let k = (nonce.bit_len() + 7) / 8;
    let nb = nonce.to_be_bytes::<32>();
    let small = nonce <= n(0x7f);
    let mut d = vec![0xc0 + 22 + if small { 0 } else { k as u8 }, 0x94];
    d.extend_from_slice(from.as_slice());
    if small {
        d.push(nb[31]);
    } else {
        d.push(0x80 + k as u8);
        d.extend_from_slice(&nb[32 - k..]);
    }
    Address::from_slice(&keccak256(&d)[12..])
}

/// What one swap reads, at one block and time.
struct Cx<'a> {
    s: &'a dyn State,
    p: &'a Params,
    pool: Address,
    now: U256,
    dv: U256, // slot 0 dexVariables
    d2: U256, // slot 1 dexVariables2
}

impl Cx<'_> {
    fn pool_slot(&self, i: u64) -> U256 { self.s.slot(self.pool, B256::from(U256::from(i))) }
    fn center_call(&self, nonce: U256) -> Option<U256> {
        let o = self.s.call(addr_calc(self.p.deployer, nonce), &keccak256(b"centerPrice()")[..4])?;
        (o.len() >= 32).then(|| word(&o, 0))
    }
    /// shift.sol `_calcRangeShifting` (slot 7 low 128 bits): ranges move linearly for `duration` seconds, then the targets.
    fn range_shift(&self, up: U256, lo: U256) -> Option<(U256, U256)> {
        let r = self.pool_slot(7);
        let (ou, ol, du, st) = (bits(r, 0, 20), bits(r, 20, 20), bits(r, 40, 20), bits(r, 60, 33));
        if st + du < self.now {
            return Some((up, lo));
        }
        let t = self.now.checked_sub(st)?;
        Some((shift_to(up, ou, t, du)?, shift_to(lo, ol, t, du)?))
    }
    /// shift.sol `_calcThresholdShifting` (slot 7 high 128 bits).
    fn thr_shift(&self, ut: U256, lt: U256, tt: U256) -> Option<(U256, U256, U256)> {
        let r = self.pool_slot(7) >> 128usize;
        let (ou, ol, du, st, ot) = (bits(r, 0, 20), bits(r, 20, 20), bits(r, 40, 20), bits(r, 60, 33), bits(r, 93, 24));
        if st + du < self.now {
            return Some((ut, lt, tt));
        }
        let t = self.now.checked_sub(st)?;
        Some((shift_to(ut, ou, t, du)?, shift_to(lt, ol, t, du)?, shift_to(tt, ot, t, du)?))
    }
    /// shift.sol `_calcCenterPrice` (slot 8): the external price, approached at `percent` per `time` since the last interaction.
    fn center_shift(&self) -> Option<U256> {
        let mut old = bn(bits(self.dv, 81, 40));
        let sh = self.pool_slot(8);
        let (start, pct, time) = (bits(sh, 0, 33), bits(sh, 33, 20), bits(sh, 53, 20));
        let from = bits(self.dv, 121, 33).max(start);
        let mut new = self.center_call(bits(self.d2, 112, 30))?;
        let shift = old.checked_mul(pct)?.checked_mul(self.now.checked_sub(from)?)?.checked_div(time.checked_mul(E6)?)?;
        if new > old {
            old = old.checked_add(shift)?;
            if new > old {
                new = old;
            }
        } else {
            old = if old > shift { old - shift } else { U256::ZERO };
            if new < old {
                new = old;
            }
        }
        Some(new)
    }
}

struct Pex { center: U256, up: U256, lo: U256, gm: U256, exw: [U256; 2], ex: [(U256, U256); 2] }

/// `_getPricesAndExchangePrices`: center price (external / shifting / threshold-driven), ranges, Liquidity exchange prices.
fn pex(c: &Cx) -> Option<Pex> {
    let d2 = c.d2;
    let mut center = if bits(d2, 248, 1).is_zero() {
        let nonce = bits(d2, 112, 30);
        if nonce.is_zero() { bn(bits(c.dv, 81, 40)) } else { c.center_call(nonce)? }
    } else {
        c.center_shift()?
    };
    let ranges = |c: &Cx| -> Option<(U256, U256)> {
        let (up, lo) = (bits(d2, 27, 20), bits(d2, 47, 20));
        if bits(d2, 26, 1) == ONE { c.range_shift(up, lo) } else { Some((up, lo)) }
    };
    let prices = |center: U256, (up, lo): (U256, U256)| Some((center.wrapping_mul(E6).checked_div(E6.wrapping_sub(up))?, center.wrapping_mul(E6.wrapping_sub(lo)) / E6));
    let (mut up, mut lo) = prices(center, ranges(c)?)?;
    let mut changed = false;
    if !bits(d2, 68, 20).is_zero() {
        let (mut ut, mut lt, mut st) = (bits(d2, 68, 10), bits(d2, 78, 10), bits(d2, 88, 24));
        if bits(d2, 67, 1) == ONE {
            (ut, lt, st) = c.thr_shift(ut, lt, st)?;
        }
        let last = bn(bits(c.dv, 41, 40));
        let el = c.now.wrapping_sub(bits(c.dv, 121, 33));
        let k = n(1000);
        if last > center.wrapping_add(up.wrapping_sub(center).wrapping_mul(k.wrapping_sub(ut)) / k) {
            center = if el < st { center.wrapping_add(up.wrapping_sub(center).wrapping_mul(el) / st) } else { up };
            changed = true;
        } else if last < center.wrapping_sub(center.wrapping_sub(lo).wrapping_mul(k.wrapping_sub(lt)) / k) {
            center = if el < st { center.wrapping_sub(center.wrapping_sub(lo).wrapping_mul(el) / st) } else { lo };
            changed = true;
        }
    }
    let maxc = bn(bits(d2, 172, 28));
    let minc = bn(bits(d2, 200, 28));
    if center > maxc {
        (center, changed) = (maxc, true);
    } else if center < minc {
        (center, changed) = (minc, true);
    }
    if changed {
        (up, lo) = prices(center, ranges(c)?)?;
    }
    let gm = if up < E38 { sqrt(up.wrapping_mul(lo)) } else { sqrt((up / E18).wrapping_mul(lo / E18)).wrapping_mul(E18) };
    let exw = [c.s.slot(c.p.liq, c.p.ex[0]), c.s.slot(c.p.liq, c.p.ex[1])];
    Some(Pex { center, up, lo, gm, exw, ex: [ex_prices(exw[0], c.now)?, ex_prices(exw[1], c.now)?] })
}

/// `_getLiquidityCollateral` / `_getLiquidityDebt` for token `t`: the pool's Liquidity position in adjusted (12 decimal) units.
fn position(p: &Params, t: usize, d: U256, price: U256) -> U256 {
    let mut v = bn(bits(d, 1, 64));
    if (d & ONE) == ONE {
        v = v.wrapping_mul(price) / E12;
    }
    v.wrapping_mul(p.prec[t][0]) / p.prec[t][1]
}

/// [real0, real1, imag0, imag1] of the smart collateral pool.
fn collateral(c: &Cx, pe: &Pex) -> Option<[U256; 4]> {
    let s = [0, 1].map(|t| position(c.p, t, c.s.slot(c.p.liq, c.p.sup[t]), pe.ex[t].0));
    let [i0, i1] = if pe.gm < E27 {
        let (xa, yb) = outside_range(pe.gm, pe.up, s[0], s[1])?;
        [xa, yb]
    } else {
        let (xa, yb) = outside_range(E54 / pe.gm, E54.checked_div(pe.lo)?, s[1], s[0])?;
        [yb, xa]
    };
    Some([s[0], s[1], i0.wrapping_add(s[0]), i1.wrapping_add(s[1])])
}

/// [real0, real1, imag0, imag1] of the smart debt pool.
fn debt(c: &Cx, pe: &Pex) -> Option<[U256; 4]> {
    let d = [0, 1].map(|t| position(c.p, t, c.s.slot(c.p.liq, c.p.bor[t]), pe.ex[t].1));
    if pe.gm < E27 {
        let (rx, ry, irx, iry) = debt_reserves(pe.gm, pe.lo, d[0], d[1])?;
        Some([rx, ry, irx, iry])
    } else {
        let (rx, ry, irx, iry) = debt_reserves(E54 / pe.gm, E54.checked_div(pe.up)?, d[1], d[0])?;
        Some([ry, rx, iry, irx])
    }
}

/// `_verifyToken0Reserves` (`v0`) / `_verifyToken1Reserves` with MINIMUM_LIQUIDITY_SWAP = 1e4; None = revert.
fn verify(t0: U256, t1: U256, center: U256, v0: bool) -> Option<()> {
    let m = E4;
    if v0 {
        (t0 >= t1.checked_mul(E27)?.checked_div(center.checked_mul(m)?)?).then_some(())
    } else {
        (t1 >= t0.checked_mul(center)?.checked_div(E27 * m)?).then_some(())
    }
}

/// `_priceDiffCheck`: the new price must be within 5% of the old one (in 1e18 ratio terms).
fn price_ok(old: U256, new: U256) -> bool {
    old.checked_mul(E18).and_then(|v| v.checked_div(new)).is_some_and(|q| q >= n(950_000_000_000_000_000) && q <= n(1_050_000_000_000_000_000))
}

/// Liquidity `operate` (deployed user module) for one token of the pool. `sup`/`bor` are signed native amounts
/// (+ deposit/borrow, - withdraw/payback); `paid` = the amount the pool transfers in (msg.value or transferFrom);
/// `to` = (withdrawTo set, borrowTo set). Returns the utilization stored in the exchange price word afterwards.
fn operate(c: &Cx, t: usize, exw: U256, sup: I256, bor: I256, paid: Option<U256>, to: (bool, bool)) -> Option<U256> {
    let (p, s, now) = (c.p, c.s, c.now);
    let zero = I256::ZERO;
    let in128 = |v: I256| if v.is_negative() { v.unsigned_abs() <= ONE << 127usize } else { v.unsigned_abs() < ONE << 127usize };
    if (sup.is_zero() && bor.is_zero()) || !in128(sup) || !in128(bor) || (sup < zero && !to.0) || (bor > zero && !to.1) {
        return None;
    }
    if s.slot(p.liq, B256::from(ONE)) == n(2) {
        return None; // reentrancy guard
    }
    let inflow = (if sup > zero { sup.unsigned_abs() } else { U256::ZERO }) + (if bor < zero { bor.unsigned_abs() } else { U256::ZERO });
    if let Some(x) = paid {
        if x < inflow || x > inflow * n(10_100) / E4 {
            return None; // TransferAmountOutOfBounds (1% tolerance for the revenue cut)
        }
    }
    let (sex, bex) = ex_prices(exw, now)?;
    let tw = s.slot(p.liq, p.tot[t]);
    let (mut rs, mut fs, mut rb, mut fb) = (bn(bits(tw, 0, 64)), bn(bits(tw, 64, 64)), bn(bits(tw, 128, 64)), bn(tw >> 192usize));
    let mut tw2 = tw;
    let put = |w: U256, lo: usize, v: U256| (w & !(mask64() << lo)) | (v << lo);
    // max new amount vs existing total: _checkMaxOperateAmountRatio
    let ratio_ok = |new: U256, total: U256, up: bool| {
        let lim = if up { total.wrapping_mul(E4) } else { total / n(2) };
        !(new > ONE << 80usize && new > lim)
    };
    if !sup.is_zero() {
        let d = s.slot(p.liq, p.sup[t]);
        if d.is_zero() || bits(d, 255, 1) == ONE {
            return None;
        }
        let with_interest = (d & ONE) == ONE;
        let up = sup > zero;
        let amt = sup.unsigned_abs();
        let mut us = bn(bits(d, 1, 64));
        let wl = wd_limit(d, us, now)?;
        let delta = if !with_interest { amt } else if up { amt * E12 / sex } else { mul_div_up(amt, E12, sex)? };
        us = if up { us.checked_add(delta)? } else { us.checked_sub(delta)? };
        if !up && us < wl {
            return None; // WithdrawalLimitReached
        }
        if to_big(us, 56, false)? == bits(d, 1, 64) {
            return None; // OperateAmountInsufficient
        }
        let cur = if with_interest { rs } else { fs };
        if !ratio_ok(delta, cur, up) {
            return None;
        }
        let nv = if up { cur.checked_add(delta)? } else { cur.saturating_sub(delta) };
        if !with_interest && nv > CAP {
            return None;
        }
        let w = put(tw2, if with_interest { 0 } else { 64 }, to_big(nv, 56, false)?);
        if w == tw2 {
            return None;
        }
        tw2 = w;
        if with_interest { rs = nv } else { fs = nv }
    }
    if !bor.is_zero() {
        let d = s.slot(p.liq, p.bor[t]);
        if d.is_zero() || bits(d, 255, 1) == ONE {
            return None;
        }
        let with_interest = (d & ONE) == ONE;
        let up = bor > zero;
        let amt = bor.unsigned_abs();
        let mut ub = bn(bits(d, 1, 64));
        let bl = bd_limit(d, ub, now)?;
        let delta = if !with_interest { amt } else if up { mul_div_up(amt, E12, bex)? } else { amt * E12 / bex };
        ub = if up { ub.checked_add(delta)? } else { ub.checked_sub(delta)? };
        if up && ub > bl {
            return None; // BorrowLimitReached
        }
        if to_big(ub, 56, true)? == bits(d, 1, 64) {
            return None; // OperateAmountInsufficient
        }
        let cur = if with_interest { rb } else { fb };
        if !ratio_ok(delta, cur, up) {
            return None;
        }
        let nv = if up { cur.checked_add(delta)? } else { cur.saturating_sub(delta) };
        if !with_interest && nv > CAP {
            return None;
        }
        if put(tw2, if with_interest { 128 } else { 192 }, to_big(nv, 56, true)?) == tw2 {
            return None;
        }
        if with_interest { rb = nv } else { fb = nv }
    }
    let m3 = rs.checked_mul(sex)? / E12;
    let m4 = rb.checked_mul(bex)? / E12;
    if (m3 > CAP && sup > zero) || (m4 > CAP && bor > zero) {
        return None;
    }
    let (st, bt) = (fs.checked_add(m3)?, fb.checked_add(m4)?);
    let ratio = |a: U256, b: U256, tot: U256| -> U256 {
        if a > b { (b * E4 / a) << 1usize } else if a < b { ((a * E4 / b) << 1usize) | ONE } else if !tot.is_zero() { E4 << 1usize } else { U256::ZERO }
    };
    let (r3, r4) = (ratio(m3, fs, st), ratio(m4, fb, bt));
    let util = if st.is_zero() { U256::ZERO } else { bt.checked_mul(E4)? / st };
    if !st.is_zero() && bor > zero {
        let max_u = if bits(exw, 249, 1) == ONE { bits(s.slot(p.liq, p.cfg[t]), 0, 14) } else { E4 };
        if util > max_u {
            return None; // MaxUtilizationReached
        }
    }
    // Liquidity rewrites the exchange price word only on a time or threshold trigger; otherwise the old utilization stays.
    let (old_u, thr) = (bits(exw, 30, 14), bits(exw, 44, 14));
    let moved = |new: U256, old: U256| if (old & ONE) == (new & ONE) { diff(new >> 1usize, old >> 1usize) > thr } else { true };
    let write = now > bits(exw, 58, 33) + n(86_400) || diff(util, old_u) > thr || moved(r3, bits(exw, 219, 15)) || moved(r4, bits(exw, 234, 15));
    if write && (sex > mask64() || bex > mask64() || util > mask(14)) {
        return None;
    }
    let out = (if sup < zero { sup.unsigned_abs() } else { U256::ZERO }) + (if bor > zero { bor.unsigned_abs() } else { U256::ZERO });
    if !out.is_zero() && !funded(c, t, out, st.saturating_sub(bt)) {
        return None; // the token transfer out fails
    }
    Some(if write { util } else { old_u })
}

fn mask64() -> U256 { mask(64) }
fn mask(w: usize) -> U256 { (ONE << w) - ONE }

/// Does Liquidity hold `out` of token `t`? Its balance is always >= supply - borrow (the rest is revenue), so the
/// token's balanceOf is only called when `out` takes more than half of that.
fn funded(c: &Cx, t: usize, out: U256, free: U256) -> bool {
    if out * n(2) <= free {
        return true;
    }
    if c.p.token[t] == NATIVE {
        return c.s.balance(c.p.liq) >= out;
    }
    let mut d = keccak256(b"balanceOf(address)")[..4].to_vec();
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(c.p.liq.as_slice());
    c.s.call(c.p.token[t], &d).is_some_and(|o| o.len() >= 32 && word(&o, 0) >= out)
}

/// The most of token `t` Liquidity lets this pool withdraw and borrow now, in the token's units: `operate` reverts where
/// the pool's supply would end under its withdrawal limit (us - ceil(amt 1e12 / price) < limit) or its debt over its
/// borrow limit, so a leg's output is at most the room left times the exchange price, rounded down; 0 where the pool
/// has no such position there or it is paused (any amount reverts). None where a limit's own arithmetic fails.
fn room(c: &Cx, t: usize, exw: U256) -> Option<(U256, U256)> {
    let (sex, bex) = ex_prices(exw, c.now)?;
    let side = |d: U256, left: &dyn Fn(U256) -> Option<U256>, ex: U256| -> Option<U256> {
        if d.is_zero() || bits(d, 255, 1) == ONE {
            return Some(U256::ZERO);
        }
        let r = left(bn(bits(d, 1, 64)))?;
        if (d & ONE) == ONE { r.checked_mul(ex).map(|v| v / E12) } else { Some(r) }
    };
    let (ds, db) = (c.s.slot(c.p.liq, c.p.sup[t]), c.s.slot(c.p.liq, c.p.bor[t]));
    Some((side(ds, &|u| Some(u.saturating_sub(wd_limit(ds, u, c.now)?)), sex)?, side(db, &|u| Some(bd_limit(db, u, c.now)?.saturating_sub(u)), bex)?))
}

/// What the slope needs from one swap: the two legs (input, imaginary reserves in/out) and the routing weight.
struct Out { out: U256, d: usize, fee: U256, col: (U256, U256, U256), dbt: (U256, U256, U256), w: f64 }

/// What every swap tokens[d] -> tokens[1 - d] prices from now: prices, the fee field, the switches and the oriented
/// [in_real, out_real, in_imag, out_imag] of the collateral and debt pools (zero when off); None where each reverts (paused,
/// entered, not initialized).
struct Book<'a> { c: Cx<'a>, pe: Pex, fee: U256, on: (bool, bool), cr: [U256; 4], dr: [U256; 4] }

impl Book<'_> {
    /// The enabled legs (collateral, debt) of a swap to tokens[1 - d], each with the most Liquidity lets it pay now
    /// (`room`: the collateral leg's output is withdrawn, the debt leg's borrowed; no limit taken where it cannot be read)
    /// and the output reserve it must keep (`kept`).
    fn legs(&self, d: usize) -> [(bool, [U256; 4], U256, U256); 2] {
        let (w, b) = room(&self.c, 1 - d, self.pe.exw[1 - d]).unwrap_or((U256::MAX, U256::MAX));
        [(self.on.0, self.cr, w, kept(self.cr[0], self.pe.center, d)), (self.on.1, self.dr, b, kept(self.dr[0], self.pe.center, d))]
    }
}

/// The real output reserve a leg must keep (adjusted units): after its part of the swap `verify` wants it at 1/1e4 of
/// the input reserve's value at the center price or more, and the input reserve only grows; 0 where that value
/// cannot be computed (the swap then reverts in `verify` itself).
fn kept(in_real: U256, center: U256, d: usize) -> U256 {
    let v = if d == 0 { in_real.checked_mul(center).map(|v| v / (E27 * E4)) } else { in_real.checked_mul(E27).and_then(|v| v.checked_div(center.checked_mul(E4)?)) };
    v.unwrap_or(U256::ZERO)
}

fn dir(p: &Params, pool: &Pool, i: usize, j: usize) -> Option<usize> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == p.token[0] && tj == p.token[1] { Some(0) } else if ti == p.token[1] && tj == p.token[0] { Some(1) } else { None }
}

fn book<'a>(p: &'a Params, s: &'a dyn State, pool: &Pool, d: usize) -> Option<Book<'a>> {
    let mut c = Cx { s, p, pool: pool.address, now: U256::from(s.timestamp()), dv: U256::ZERO, d2: U256::ZERO };
    (c.dv, c.d2) = (c.pool_slot(0), c.pool_slot(1));
    let d2 = c.d2;
    if bits(d2, 255, 1) == ONE || (c.dv & ONE) == ONE || bits(d2, 0, 2).is_zero() {
        return None;
    }
    let pe = pex(&c)?;
    let on = (bits(d2, 0, 1) == ONE, bits(d2, 1, 1) == ONE);
    let orient = |r: [U256; 4]| if d == 0 { r } else { [r[1], r[0], r[3], r[2]] };
    let cr = if on.0 { orient(collateral(&c, &pe)?) } else { [U256::ZERO; 4] };
    let dr = if on.1 { orient(debt(&c, &pe)?) } else { [U256::ZERO; 4] };
    Some(Book { c, pe, fee: bits(d2, 2, 17), on, cr, dr })
}

fn swap(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<Out> {
    let d = dir(p, pool, i, j)?;
    let zf = d == 0;
    let adj = x.wrapping_mul(p.prec[d][0]) / p.prec[d][1];
    if adj < E6 || adj > mask(96) || x < n(100) || x > mask(128) {
        return None;
    }
    let Book { c, pe, fee, on: (col_on, debt_on), cr, dr } = book(p, s, pool, d)?;
    let d2 = c.d2;
    let rcut = E8.wrapping_sub(bits(d2, 19, 7).wrapping_mul(fee));
    let fee_s = E6.wrapping_sub(fee);
    if adj > cr[2].wrapping_add(dr[2]) / n(2) {
        return None; // SwapInLimitingAmounts
    }
    let routing = if col_on && debt_on { routing_in(adj, cr[3], cr[2], dr[3], dr[2])? } else { I256::ZERO };
    let adj_i = I256::from_raw(adj);
    let zero = I256::ZERO;
    let (dep, pay) = if adj_i > routing && routing > zero {
        (routing.into_raw(), adj - routing.into_raw())
    } else if (col_on && !debt_on) || routing >= adj_i {
        (adj, U256::ZERO)
    } else {
        (U256::ZERO, adj) // debt only, or routing <= 0
    };
    let (mut out_d, mut out_p) = (U256::ZERO, U256::ZERO);
    if !dep.is_zero() {
        out_d = amount_out(dep.checked_mul(fee_s)? / E6, cr[2], cr[3])?;
        let (t0, t1) = if zf { (cr[0].checked_add(dep)?, cr[1].checked_sub(out_d)?) } else { (cr[1].checked_sub(out_d)?, cr[0].checked_add(dep)?) };
        verify(t0, t1, pe.center, !zf)?;
    }
    if !pay.is_zero() {
        out_p = amount_out(pay.checked_mul(fee_s)? / E6, dr[2], dr[3])?;
        let (t0, t1) = if zf { (dr[0].checked_add(pay)?, dr[1].checked_sub(out_p)?) } else { (dr[1].checked_sub(out_p)?, dr[0].checked_add(pay)?) };
        verify(t0, t1, pe.center, !zf)?;
    }
    let (dep2, pay2) = (dep.checked_mul(rcut)? / E8, pay.checked_mul(rcut)? / E8);
    let price = if dep2 > pay2 {
        if zf {
            cr[3].checked_sub(out_d)?.checked_mul(E27)?.checked_div(cr[2].checked_add(dep2)?)?
        } else {
            cr[2].checked_add(dep2)?.checked_mul(E27)?.checked_div(cr[3].checked_sub(out_d)?)?
        }
    } else if zf {
        dr[3].checked_sub(out_p)?.checked_mul(E27)?.checked_div(dr[2].checked_add(pay2)?)?
    } else {
        dr[2].checked_add(pay2)?.checked_mul(E27)?.checked_div(dr[3].checked_sub(out_p)?)?
    };
    let (pin, pout) = (p.prec[d], p.prec[1 - d]);
    let to_in = |v: U256| v.wrapping_mul(pin[1]) / pin[0];
    let to_out = |v: U256| v.wrapping_mul(pout[1]) / pout[0];
    let amount = to_out(out_d).wrapping_add(to_out(out_p));
    // Liquidity: deposit + payback of the input token (pulling `x`), then withdraw + borrow of the output token.
    operate(&c, d, pe.exw[d], I256::from_raw(to_in(dep2)), -I256::from_raw(to_in(pay2)), Some(x), (false, false))?;
    let util_out = operate(&c, 1 - d, pe.exw[1 - d], -I256::from_raw(to_out(out_d)), I256::from_raw(to_out(out_p)), None, (!dep.is_zero(), !pay.is_zero()))?;
    let hook = bits(d2, 142, 30);
    if !hook.is_zero() {
        let mut data = keccak256(b"dexPrice(uint256,bool,address,address,uint256)")[..4].to_vec();
        for w in [n(1), U256::from(zf as u8), U256::from_be_slice(p.token[0].as_slice()), U256::from_be_slice(p.token[1].as_slice()), price] {
            data.extend_from_slice(&w.to_be_bytes::<32>());
        }
        // try/catch: a reverting hook is skipped; an undecodable answer or `false` reverts the swap
        if let Some(o) = s.call(addr_calc(p.deployer, hook), &data) {
            if o.len() < 32 || word(&o, 0) != ONE {
                return None;
            }
        }
    }
    let ul = bits(d2, if zf { 238 } else { 228 }, 10);
    if ul < n(1000) && util_out > ul * n(10) {
        return None; // LiquidityLayerTokenUtilizationCapReached
    }
    // _updateOracle
    let ok = if c.now == bits(c.dv, 121, 33) {
        let old_c = bn(bits(c.dv, 81, 40));
        pe.center >= (E8 - ONE) * old_c / E8 && pe.center <= (E8 + ONE) * old_c / E8 && price_ok(bn(bits(c.dv, 1, 40)), price)
    } else {
        c.now > bits(c.dv, 121, 33) && price_ok(bn(bits(c.dv, 41, 40)), price)
    };
    ok.then_some(Out { out: amount, d, fee: fee_s, col: (dep, cr[2], cr[3]), dbt: (pay, dr[2], dr[3]), w: weight(&cr, &dr, col_on && debt_on) })
}

/// d(collateral input)/d(total input) = xy / (xy + x2y2) from the routing formula (1 when only one pool is enabled).
fn weight(cr: &[U256; 4], dr: &[U256; 4], both: bool) -> f64 {
    if !both {
        return 1.0;
    }
    let g = |a: U256, b: U256| f64::from(a).sqrt() * f64::from(b).sqrt();
    let (a, b) = (g(cr[2], cr[3]), g(dr[2], dr[3]));
    a / (a + b)
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert.
/// Time enters only through `State::timestamp()`: range / threshold / center price shifts, the threshold-driven center
/// drift since the last interaction, Liquidity exchange price accrual, withdrawal / borrow limit expansion, and the
/// same-block oracle guard. `State::call` is used for the external center price contract (`centerPrice()`), a hook
/// (`dexPrice`), and `balanceOf(Liquidity)` only when the output takes over half of Liquidity's free balance.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    swap(p, s, pool, i, j, x).map(|o| o.out)
}

/// Proven bound out(x) <= min(r x / (1 + b x), k) over every exact-input swap.
/// Each enabled leg pays at most B z / (A + z) of its share z of the input (A = X / (q s_a), B = Y / s_b; X, Y its
/// imaginary reserves in and out, q the kept fee, s the 12-decimal scales), so over every split r = max B/A, b = r / sum B
/// and k = sum over the legs of the least of floor((real out reserve - what it must keep) / s_b) (`kept`)
/// and what Liquidity lets the leg pay now (`room`: withdrawal and borrow limits, both clock-driven). Outward from the
/// exact integers.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let d = dir(p, pool, i, j)?;
    let b = book(p, s, pool, d)?;
    envelope(E6.checked_sub(b.fee)?, p.prec[d], p.prec[1 - d], b.legs(d))
}

/// The same legs one by one, as output pieces (the engine's M2-PROOF.md E12, c = 0): for every exact-input swap now, the
/// output is at most the sum over the legs of min(r z / (1 + r q z), k) at some split of the input. Per enabled leg that
/// can pay, r = B/A (up) and q = 1 / M (down) with M = ceil(B), so r z / (1 + r q z) >= B z / (A + z) (§8.3, 8.4), and k
/// its own cap as `curve` takes it (`leg`: its real out reserve less what it must keep, and what Liquidity lets it pay):
/// the swap floors each leg's output by itself after the checked subtraction from that leg's reserve (8.12), and its
/// shares are nonnegative and sum to floor(s_a x) / s_a <= x whatever the routing gives (8.1, 8.3). None where `curve` is.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    let d = dir(p, pool, i, j)?;
    let b = book(p, s, pool, d)?;
    let fs = E6.checked_sub(b.fee)?;
    let mut v = vec![];
    for (_, l, most, keep) in b.legs(d).into_iter().filter(|x| x.0) {
        let (r, m, k) = leg(fs, p.prec[d], p.prec[1 - d], l, most, keep)?;
        if !m.is_zero() {
            v.push([r, dn(1.0 / fup(m)), fup(k)]);
        }
    }
    (!v.is_empty() && v.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] > 0.0)).then_some((0.0, v))
}

/// One enabled leg [in_real, out_real, in_imag, out_imag]: its rate B/A (up), M = ceil(B) and its cap, the least of
/// floor((out_real - keep) / s_b) (`kept`) and `most` (what Liquidity lets it pay, `room`); None where X + n could
/// wrap (8.9).
fn leg(fs: U256, [na, da]: [U256; 2], [nb, db]: [U256; 2], l: [U256; 4], most: U256, keep: U256) -> Option<(f64, U256, U256)> {
    if fs.is_zero() || l[2].is_zero() || l[2] > U256::MAX - mask(96) {
        return None;
    }
    let y = l[3].checked_mul(db)?;
    let r = up(up(up(up(fup(fs) * fup(na)) * fup(l[3])) * fup(db)) / dn(dn(dn(1e6 * fdn(da)) * fdn(l[2])) * fdn(nb)));
    Some((r, y / nb + U256::from(!(y % nb).is_zero() as u8), (l[1].saturating_sub(keep).checked_mul(db)? / nb).min(most)))
}

fn envelope(fs: U256, pa: [U256; 2], pb: [U256; 2], legs: [(bool, [U256; 4], U256, U256); 2]) -> Option<(f64, f64, f64, f64)> {
    let (mut r, mut m, mut k) = (0f64, U256::ZERO, U256::ZERO);
    for (_, l, most, keep) in legs.into_iter().filter(|x| x.0) {
        let (ri, mi, ki) = leg(fs, pa, pb, l, most, keep)?;
        (r, m, k) = (r.max(ri), m.checked_add(mi)?, k.checked_add(ki)?);
    }
    let m = fup(m);
    (r > 0.0 && r.is_finite() && m > 0.0 && m.is_finite()).then(|| (0.0, r, dn(r / m), fup(k)))
}

fn up(x: f64) -> f64 { x.next_up() }
fn dn(x: f64) -> f64 { if x > 0.0 { x.next_down() } else { 0.0 } }
/// The least f64 at or above n.
fn fup(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    let top = (n >> s).to::<u64>();
    (top + (n != U256::from(top) << s) as u64) as f64 * f64::from_bits((1023 + s as u64) << 52)
}
/// The greatest f64 at or below n.
fn fdn(n: U256) -> f64 {
    let b = n.bit_len();
    if b <= 53 {
        return n.to::<u64>() as f64;
    }
    let s = b - 53;
    (n >> s).to::<u64>() as f64 * f64::from_bits((1023 + s as u64) << 52)
}

/// Learned once per pool: `constantsView()` / `constantsView2()`; the Liquidity keys of this pool.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let cv = s.call(p.address, &keccak256(b"constantsView()")[..4])?;
    let pr = s.call(p.address, &keccak256(b"constantsView2()")[..4])?;
    if cv.len() < 18 * 32 || pr.len() < 4 * 32 {
        return None;
    }
    let b256 = |i: usize| B256::from(word(&cv, i));
    let addr = |i: usize| Address::from_slice(&cv[i * 32 + 12..i * 32 + 32]);
    let token = [addr(9), addr(10)];
    let q = Params {
        liq: addr(1),
        deployer: addr(8),
        token,
        prec: [[word(&pr, 0), word(&pr, 1)], [word(&pr, 2), word(&pr, 3)]],
        sup: [b256(11), b256(13)],
        bor: [b256(12), b256(14)],
        ex: [b256(15), b256(16)],
        tot: [key(token[0], 7), key(token[1], 7)],
        cfg: [key(token[0], 11), key(token[1], 11)],
    };
    (q.prec.iter().all(|r| !r[1].is_zero() && !r[0].is_zero()) && q.liq != Address::ZERO).then_some(q)
}

/// Marginal rate d(out)/d(in) just after swapping x, from the continuous curves of the legs the swap uses
/// (both legs weighted by the routing formula's share). Right derivative, token units.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let o = swap(p, s, pool, i, j, x)?;
    let f = f64::from(o.fee) / 1e6;
    let leg = |(a, xi, yo): (U256, U256, U256)| {
        let (a, xi, yo) = (f64::from(a), f64::from(xi), f64::from(yo));
        f * yo * xi / ((xi + f * a) * (xi + f * a))
    };
    let (c, d) = (o.col.0 > U256::ZERO, o.dbt.0 > U256::ZERO);
    let m = match (c, d) {
        (true, true) => o.w * leg(o.col) + (1.0 - o.w) * leg(o.dbt),
        (true, false) => leg(o.col),
        _ => leg(o.dbt),
    };
    let (pin, pout) = (p.prec[o.d], p.prec[1 - o.d]);
    Some(m * f64::from(pout[1]) / f64::from(pout[0]) * f64::from(pin[0]) / f64::from(pin[1]))
}

#[cfg(test)]
mod unit {
    use super::*;
    // floor sqrt by integer Newton from above (independent of the solmate port)
    fn isqrt(x: U256) -> U256 {
        if x.is_zero() { return x; }
        let mut r = ONE << ((x.bit_len() + 1) / 2);
        loop { let y = (r + x / r) >> 1usize; if y >= r { return r; } r = y; }
    }
    #[test]
    fn sqrt_is_floor() {
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut next = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        for i in 0..200_000u64 {
            let bitsn = (next() % 257) as usize;
            let x = U256::from_limbs([next(), next(), next(), next()]) >> (256 - bitsn.max(1));
            let x = if i % 7 == 0 { x | ONE } else { x };
            assert_eq!(sqrt(x), isqrt(x), "x {x}");
            let r = isqrt(x);
            if r < (ONE << 127usize) {
                for d in [r * r, r * r + ONE, (r + ONE) * (r + ONE) - ONE] {
                    assert_eq!(sqrt(d), isqrt(d), "perfect square edge {d}");
                }
            }
        }
        for x in 0..70_000u64 { assert_eq!(sqrt(U256::from(x)), isqrt(U256::from(x))); }
        assert_eq!(sqrt(U256::MAX), (ONE << 128usize) - ONE);
    }
    #[test]
    fn constants() {
        let p = |e: usize| (0..e).fold(ONE, |a, _| a * n(10));
        for (c, e) in [(E4, 4), (E6, 6), (E8, 8), (E12, 12), (E18, 18), (E25, 25), (E27, 27), (E38, 38), (E50, 50), (E54, 54)] {
            assert_eq!(c, p(e), "1e{e}");
        }
        assert_eq!(CAP, (ONE << 127usize) - ONE);
    }
    #[test]
    fn big_numbers() {
        assert_eq!(to_big(U256::ZERO, 56, false), Some(U256::ZERO));
        let v = (ONE << 80usize) + n(12345);
        let b = to_big(v, 56, false).unwrap();
        assert_eq!(bn(b), (v >> 25usize) << 25usize);
        let up = to_big(v, 56, true).unwrap();
        assert_eq!(bn(up), ((v >> 25usize) + ONE) << 25usize);
        assert_eq!(to_big((ONE << 56usize) - ONE, 56, true), Some(((ONE << 56usize) - ONE) << 8usize));
    }
    /// The envelope (8.6, 8.7, 8.12) above the exact-input legs (8.1) at every split of the input: random imaginary and real
    /// reserves, fees, one or both legs, 12-decimal scales of 6- and 18-decimal tokens.
    #[test]
    fn envelope_bounds_every_split() {
        let mut seed = 0x51ed27u64;
        let mut next = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        let (mut n_, mut worst) = (0u32, 0f64);
        for _ in 0..3000 {
            let mut sc = || if next() % 2 == 0 { [E6, ONE] } else { [ONE, E6] };
            let (pa, pb) = (sc(), sc());
            let fs = E6 - U256::from(next() % 100_000);
            let mut leg = || {
                let (x, y) = (U256::from(next() % (1 << 40) + 1) * U256::from(next() % 1_000_000 + 1), U256::from(next() % (1 << 40) + 1) * U256::from(next() % 1_000_000 + 1));
                (next() % 4 != 0, [U256::ZERO, y / U256::from(next() % 4 + 1), x, y], U256::MAX, U256::ZERO)
            };
            let legs = [leg(), leg()];
            let Some((c, r, b, k)) = envelope(fs, pa, pb, legs) else { continue };
            for _ in 0..60 {
                let x = U256::from(next() % (1 << 62) + 1);
                let t = x * pa[0] / pa[1];
                let t0 = match (legs[0].0, legs[1].0) { (true, true) => t * U256::from(next() % 1001) / U256::from(1000u32), (true, false) => t, _ => U256::ZERO };
                let (mut out, mut ok) = (U256::ZERO, true);
                for (l, ti) in [(legs[0].1, t0), (legs[1].1, t - t0)] {
                    let ni = ti * fs / E6;
                    let ui = ni * l[3] / (l[2] + ni);
                    ok &= ui <= l[1];
                    out += ui * pb[1] / pb[0];
                }
                if !ok || out.is_zero() { continue; }
                let h = up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k);
                assert!(fup(out) <= h, "out {out} above {h} at x {x}: {legs:?} fs {fs} {pa:?} {pb:?}");
                worst = worst.max(fdn(out) / h);
                n_ += 1;
            }
        }
        println!("{n_} split outputs under the envelope, closest ratio {worst}");
        assert!(n_ > 20_000 && worst > 0.99);
    }

    /// Storage words at time 1; no call answers.
    struct Mem(std::collections::HashMap<(Address, B256), U256>);
    impl State for Mem {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 1 }
    }

    /// A T1 pool that never existed, center price `center` (1e27 = 1) with ranges of `range` (1e6 = 100%) each way: token0
    /// of 6 decimals, token1 of 18; `col` / `debt` its supply / borrow of each token in adjusted (12-decimal) units (None:
    /// that leg is off), interest free, no limit in the way; Liquidity holds 1000 times the pool's amounts.
    fn world(col: Option<[u128; 2]>, debt: Option<[u128; 2]>, fee: u64, range: u64, center: U256) -> (Mem, Params, Pool) {
        let (liq, pa, t) = (Address::repeat_byte(7), Address::repeat_byte(9), [Address::repeat_byte(1), Address::repeat_byte(2)]);
        let k = |i: u8| [B256::repeat_byte(i), B256::repeat_byte(i + 1)];
        let p = Params { liq, deployer: Address::ZERO, token: t, prec: [[E6, ONE], [ONE, E6]], sup: k(1), bor: k(3), ex: k(5), tot: k(7), cfg: k(9) };
        let big = |v: U256, cs: usize| to_big(v, cs, false).unwrap();
        let mut m = std::collections::HashMap::new();
        // slot 0: last price and center price (40-bit big numbers at 41 and 81), last interaction at time 0
        m.insert((pa, B256::ZERO), big(center, 32) << 41usize | big(center, 32) << 81usize);
        // slot 1: the legs on, fee at 2, ranges at 27 and 47, center price limits at 172 and 200, utilization limits off at 228 and 238
        let on = U256::from(col.is_some() as u8) | U256::from(debt.is_some() as u8) << 1usize;
        m.insert((pa, B256::from(ONE)), on | n(fee) << 2usize | n(range) << 27usize | n(range) << 47usize | big(E38, 20) << 172usize | big(ONE, 20) << 200usize | n(1000) << 228usize | n(1000) << 238usize);
        for i in 0..2 {
            let raw = |v: Option<[u128; 2]>| v.map_or(U256::ZERO, |v| if i == 0 { U256::from(v[0]) / E6 } else { U256::from(v[1]) * E6 });
            let (s, b) = (raw(col), raw(debt));
            // user supply and borrow amounts at 1; borrow: expand duration 1 at 176, base limit at 200 as large as it goes
            m.insert((liq, p.sup[i]), big(s, 56) << 1usize);
            m.insert((liq, p.bor[i]), big(b, 56) << 1usize | ONE << 176usize | big(E50, 10) << 200usize);
            // exchange prices 1e12 (supply at 91, borrow at 155), no rate; totals: interest-free supply at 64, borrow at 192
            m.insert((liq, p.ex[i]), E12 << 91usize | E12 << 155usize);
            m.insert((liq, p.tot[i]), big((s + b + ONE) * n(1000), 56) << 64usize | to_big(b * n(2), 56, true).unwrap() << 192usize);
        }
        (Mem(m), p, Pool { address: pa, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() })
    }

    /// The most of min(r z / (1 + r q z), k) - d z over z >= 0, rounded up: nothing at a rate of d or less; else the free
    /// optimum (sqrt r - sqrt d)^2 / (r q) at z* = (sqrt(r / d) - 1) / (r q), or k - d z_k where the cap is certainly
    /// met first (z_k = k / (r (1 - q k)) <= z*); at d = 0 the least of 1 / q and k.
    fn over(p: &[f64; 3], d: f64) -> f64 {
        let (r, q, k) = (p[0], p[1], p[2]);
        if r <= d {
            return 0.0;
        }
        if d == 0.0 {
            return up(1.0 / q).min(k);
        }
        let s = up(up(r.sqrt()) - dn(d.sqrt()));
        let free = up(up(s * s) / dn(r * q));
        let zs = dn(dn(dn(dn(r / d).sqrt()) - 1.0) / up(r * q));
        let den = dn(1.0 - up(q * k));
        if den > 0.0 && up(k / dn(r * den)) <= zs { up(k - dn(d * dn(k / up(r * up(1.0 - dn(q * k)))))).min(free) } else { free.min(k) }
    }

    /// Liquidity's limits in the way (`room`): the pool may withdraw a tenth of its supply and borrow a twentieth of its
    /// debt. Every output that executes lies under the curve's cap and under the pieces' lines (as below), the cap is
    /// under what the reserves alone give, and with one leg the last input that executes pays its cap to a hundredth.
    #[test]
    fn limits_cap_every_output() {
        let e = |v: u128| v * 10u128.pow(15);
        let big = |v: U256, cs: usize| to_big(v, cs, false).unwrap();
        let (mut sets, mut n_, mut full) = (0, 0u32, 1f64);
        for (col, debt) in [(Some([e(1000), e(1000)]), None), (None, Some([e(100), e(100)])), (Some([e(1600), e(400)]), Some([e(30), e(150)]))] {
            for (fee, range, center) in [(100, 10_000, E27), (3000, 2_000, E27 * n(5) / n(2))] {
                let (mut m, p, pl) = world(col, debt, fee, range, center);
                let free = [curve(&p, &m, &pl, 0, 1).unwrap().3, curve(&p, &m, &pl, 1, 0).unwrap().3];
                for t in 0..2 {
                    // the withdrawal limit last at 9/10 of the supply and the borrow limit at 21/20 of the debt, each
                    // expanding by a fifth over 1000 s from time 0; no base limit, the largest one as large as it goes
                    let (ws, wb) = (m.0[&(p.liq, p.sup[t])], m.0[&(p.liq, p.bor[t])]);
                    let (us, ub) = (bn(bits(ws, 1, 64)), bn(bits(wb, 1, 64)));
                    m.0.insert((p.liq, p.sup[t]), bits(ws, 0, 65) | big(us * n(9) / n(10), 56) << 65usize | n(2000) << 162usize | n(1000) << 176usize);
                    m.0.insert((p.liq, p.bor[t]), bits(wb, 0, 65) | big(ub * n(21) / n(20), 56) << 65usize | n(2000) << 162usize | n(1000) << 176usize | big(E50, 10) << 218usize);
                }
                for i in 0..2 {
                    let q = |x: U256| quote(&p, &m, &pl, i, 1 - i, x).map(|y| (x, y));
                    let mut outs: Vec<(U256, U256)> = (0..).map(|t| U256::from(1.02f64.powi(t) as u128)).take_while(|&x| x < E27).filter_map(q).collect();
                    let (Some((c, v)), Some(cv)) = (pieces(&p, &m, &pl, i, 1 - i), curve(&p, &m, &pl, i, 1 - i)) else { panic!("{col:?} {debt:?} {i}: no pieces") };
                    assert!(outs.len() > 100 && cv.3 < free[i] / 5.0, "{col:?} {debt:?} {i}: {} outputs, cap {} of {}", outs.len(), cv.3, free[i]);
                    let (mut lo, mut hi) = (outs[outs.len() - 1].0, outs[outs.len() - 1].0 * n(51) / n(50) + ONE);
                    while hi - lo > ONE {
                        let mid = (lo + hi) >> 1usize;
                        if q(mid).is_some() { lo = mid } else { hi = mid }
                    }
                    outs.extend(q(lo));
                    let caps = v.iter().map(|x| x[2]).sum::<f64>();
                    if v.len() == 1 {
                        full = full.min(fup(outs[outs.len() - 1].1) / caps);
                    }
                    sets += 1;
                    for d in v.iter().flat_map(|x| (0..=40).map(|k| x[0] * 2f64.powf(-k as f64 / 2.0))).chain([0.0]) {
                        let a = v.iter().fold(c, |a, x| up(a + over(x, d)));
                        for &(x, y) in &outs {
                            assert!(fup(y) <= cv.3 && fup(y) <= caps && fup(y) <= up(a + up(d * fdn(x))), "{col:?} {debt:?} {i}: out {y} at {x} above the cap {} or the line {a:e} + {d:e} x of {v:?}", cv.3);
                            n_ += 1;
                        }
                    }
                }
            }
        }
        println!("fluid limits: {sets} sets, {n_} outputs under their caps and lines; one leg: the last output is {full} of its cap");
        assert!(sets == 12 && n_ > 20_000 && full > 0.99 && full <= 1.0, "{sets} {n_} {full}");
    }

    /// `pieces` against the exact `quote` (E12): collateral alone, debt alone, and both legs at different prices and
    /// depths, at center prices 1 and 2.5 (the two reserve formulas), ranges of 1% and 0.2%, fees of 0.01% and 0.3%, both
    /// directions. Every output (rounded up, at its input rounded down) lies under the pieces' line of every slope tried
    /// (each piece's rate times 2^(-k/4): every line within 4% of the pieces' own curve; and 0); and at every tested input the pieces' most over the splits
    /// of the input is at most what `curve` gives there.
    #[test]
    fn pieces_bound_every_output() {
        let (mut n_, mut tight, mut gain, mut full, mut least, mut sets) = (0u32, 0f64, 1f64, 0f64, 1f64, 0);
        let e = |v: u128| v * 10u128.pow(15);
        let legs = [(Some([e(1000), e(1000)]), None), (None, Some([e(100), e(100)])), (Some([e(1600), e(400)]), Some([e(30), e(150)])), (Some([e(3), e(5000)]), Some([e(900), e(200)])), (Some([e(700), e(1)]), None), (None, Some([e(2), e(90)]))];
        for (col, debt) in legs {
            for (fee, range, center) in [(100, 10_000, E27), (3000, 2_000, E27), (100, 10_000, E27 * n(5) / n(2)), (3000, 2_000, E27 * n(2) / n(5))] {
                let (m, p, pl) = world(col, debt, fee, range, center);
                for i in 0..2 {
                    let q = |x: U256| quote(&p, &m, &pl, i, 1 - i, x).map(|y| (x, y));
                    let mut outs: Vec<(U256, U256)> = (0..).map(|t| U256::from(1.02f64.powi(t) as u128)).take_while(|&x| x < E27).filter_map(q).collect();
                    let (Some((c, v)), Some(cv)) = (pieces(&p, &m, &pl, i, 1 - i), curve(&p, &m, &pl, i, 1 - i)) else { panic!("{col:?} {debt:?} {i}: no pieces") };
                    assert!(c == 0.0 && v.len() == col.is_some() as usize + debt.is_some() as usize && outs.len() > 100, "{col:?} {debt:?} {i}: {v:?}, {} outputs", outs.len());
                    // (and the last input that executes past the sweep's: the closest to the caps)
                    let (mut lo, mut hi) = (outs[outs.len() - 1].0, outs[outs.len() - 1].0 * n(51) / n(50) + ONE);
                    while hi - lo > ONE {
                        let mid = (lo + hi) >> 1usize;
                        if q(mid).is_some() { lo = mid } else { hi = mid }
                    }
                    outs.extend(q(lo));
                    full = full.max(fup(outs[outs.len() - 1].1) / v.iter().map(|x| x[2]).sum::<f64>());
                    if v.len() == 1 {
                        least = least.min(fup(outs[outs.len() - 1].1) / v[0][2]);
                    }
                    sets += 1;
                    for d in v.iter().flat_map(|x| (0..=80).map(|k| x[0] * 2f64.powf(-k as f64 / 4.0))).chain([0.0]) {
                        let a = v.iter().fold(c, |a, x| up(a + over(x, d)));
                        for &(x, y) in &outs {
                            let l = up(a + up(d * fdn(x)));
                            assert!(fup(y) <= l, "{col:?} {debt:?} {i}: out {y} at {x} above the line {a:e} + {d:e} x of {v:?}");
                            n_ += 1;
                            tight = tight.max(fup(y) / l);
                        }
                    }
                    // never looser than the curve: the pieces' most over the splits of x (concave in the share: ternary search)
                    let piece = |p: &[f64; 3], z: f64| (p[0] * z / (1.0 + p[0] * p[1] * z)).min(p[2]);
                    for x in outs.iter().map(|o| fup(o.0)) {
                        let split = |z: f64| piece(&v[0], z) + v.get(1).map_or(0.0, |w| piece(w, x - z));
                        let (mut a, mut b) = (0.0, x);
                        for _ in 0..200 {
                            let (m1, m2) = (a + (b - a) / 3.0, b - (b - a) / 3.0);
                            if split(m1) < split(m2) { a = m1 } else { b = m2 }
                        }
                        let (s, cx) = (split(a).max(split(b)), (cv.1 * x / (1.0 + cv.2 * x)).min(cv.3));
                        assert!(s <= cx * (1.0 + 1e-12), "{col:?} {debt:?} {i}: pieces {s:e} above the curve {cx:e} at {x:e}");
                        if v.len() == 2 {
                            gain = gain.min(s / cx);
                        }
                    }
                }
            }
        }
        println!("fluid pieces: {sets} sets, {n_} outputs under their lines, closest ratio {tight}, the most of the caps paid {full} (one leg: the least {least}); two legs: pieces down to {gain} of the curve");
        assert!(sets == 48 && n_ > 100_000 && tight > 0.999 && tight <= 1.0 && full > 0.999 && gain < 0.999, "{sets} {n_} {tight} {full} {gain}");
    }
}
