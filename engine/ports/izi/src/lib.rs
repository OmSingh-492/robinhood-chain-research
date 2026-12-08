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

pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

/// iZiSwapPool layout (izumiFinance/iZiSwap-core; checked against the getters): slot 0 leftMostPt|rightMostPt,
/// slot 2 tokenX, slot 3 tokenY|fee|pointDelta, slot 6 sqrtRate_96, slot 7 state (sqrtPrice|currentPoint|..|locked),
/// slot 8 state.liquidity|liquidityX, mappings at 10 pointBitmap, 11 points, 12 orderOrEndpoint, 13 limitOrderData.
pub struct Params { tx: Address, ty: Address, fee: u32, pd: i32, left: i32, right: i32, rate: U256, kx: Option<B256>, ky: Option<B256> }

type U512 = Uint<512, 8>;
const E6: u32 = 1_000_000;
const MIN_SQRT: u64 = 4_295_128_739;
const BIT0: u128 = 0xfffcb933bd6fad37aa2d162d1a594001;
const KB: [u128; 19] = [
    0xfff97272373d413259a46990580e213a, 0xfff2e50f5f656932ef12357cf3c7fdcc, 0xffe5caca7e10e4e61c3624eaa0941cd0,
    0xffcb9843d60f6159c9db58835c926644, 0xff973b41fa98c081472e6896dfb254c0, 0xff2ea16466c96a3843ec78b326b52861,
    0xfe5dee046a99a2a811c461f1969c3053, 0xfcbe86c7900a88aedcffc83b479aa3a4, 0xf987a7253ac413176f2b074cf7815e54,
    0xf3392b0822b70005940c7a398e4b70f3, 0xe7159475a2c29b7443b29c7fa6e889d9, 0xd097f3bdfd2022b8845ad8f792aa5825,
    0xa9f746462d870fdf8a65dc1f90e061e5, 0x70d869a156d2a1b890bb3df62baf32f7, 0x31be135f97d08fd981231505542fcfa6,
    0x9aa508b5b7a84e1c677de54f3e99bc9, 0x5d6af8dedb81196699c329225ee604, 0x2216e584f5fa1ea926041bedfe98,
    0x48a170391f7dc42444e8fa2,
];

fn mask(bits: usize) -> U256 { (U256::from(1u8) << bits) - U256::from(1u8) }
fn pow96() -> U256 { U256::from(1u8) << 96usize }
fn lo128(v: U256) -> u128 { let l = v.as_limbs(); l[0] as u128 | (l[1] as u128) << 64 }
fn to128(v: U256) -> Option<u128> { (v.bit_len() <= 128).then(|| lo128(v)) }
fn lo160(v: U256) -> U256 { v & mask(160) }
fn f64_of(v: U256) -> f64 { v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64) }
fn sext24(v: U256) -> i32 { let x = (v.as_limbs()[0] & 0xff_ffff) as u32; ((x << 8) as i32) >> 8 }
fn i24(v: i64) -> Option<i32> { (-(1i64 << 23)..(1i64 << 23)).contains(&v).then_some(v as i32) }
fn word(b: B256) -> U256 { U256::from_be_bytes(b.0) }
fn sign256(v: i128) -> U256 { if v < 0 { U256::ZERO.wrapping_sub(U256::from(v.unsigned_abs())) } else { U256::from(v as u128) } }
fn sl(n: u64) -> B256 { B256::from(U256::from(n)) }
fn at(b: B256, n: u64) -> B256 { B256::from(word(b).wrapping_add(U256::from(n))) }
fn max_sqrt() -> U256 { U256::from_str_radix("fffd8963efd1fc6a506488495d951d5263988d26", 16).unwrap() }

/// Mapping slot for an int24/int16 key (sign-extended to 32 bytes).
fn mslot(k: i32, slot: u64) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&[if k < 0 { 0xff } else { 0 }; 32]);
    b[28..32].copy_from_slice(&k.to_be_bytes());
    b[56..].copy_from_slice(&slot.to_be_bytes());
    keccak256(b)
}

/// LogPowMath.getSqrtPrice: sqrt(1.0001^point) as a Q96 number; reverts (None) beyond |point| = 887272.
fn sqrt_price(pt: i32) -> Option<U256> {
    let a = pt.unsigned_abs();
    if a > 887272 {
        return None;
    }
    let mut v = if a & 1 != 0 { U256::from(BIT0) } else { U256::from(1u8) << 128usize };
    for i in 1..20 {
        if (a >> i) & 1 != 0 {
            v = (v * U256::from(KB[i - 1])) >> 128usize;
        }
    }
    if pt > 0 {
        v = U256::MAX.checked_div(v)?;
    }
    Some(lo160((v >> 32usize) + if (v & U256::from(u32::MAX)).is_zero() { U256::ZERO } else { U256::from(1u8) }))
}

/// LogPowMath.getLogSqrtPriceFloor (binary log2 approximation, then one of two candidate points).
fn log_floor(sp: U256) -> Option<i32> {
    if sp < U256::from(MIN_SQRT) || sp >= max_sqrt() {
        return None;
    }
    let s = sp << 32usize;
    let m = s.bit_len() - 1;
    let mut x = if m >= 128 { s >> (m - 127) } else { s << (127 - m) };
    let mut l2: i128 = ((m as i128) - 128) << 64;
    for k in (50..=63).rev() {
        x = (x * x) >> 127usize;
        let y = x >> 128usize;
        if y == U256::from(1u8) {
            l2 |= 1i128 << k;
        }
        x >>= if y.is_zero() { 0usize } else { 1 };
    }
    let p = sign256(l2).wrapping_mul(U256::from(255738958999603826347141u128));
    let lf = sext24((p.wrapping_sub(U256::from(3402992956809132418596140100660247210u128))) >> 128usize);
    let lu = sext24((p.wrapping_add(U256::from(291339464771989622907027621153398088495u128))) >> 128usize);
    Some(if lf == lu || sqrt_price(lu)? > sp { lf } else { lu })
}

/// MulDivMath.mulDivFloor: exact floor(a*b/d); reverts (None) if d == 0 or the result exceeds 256 bits.
fn mdf(a: U256, b: U256, d: U256) -> Option<U256> {
    let q = a.widening_mul::<256, 4, 512, 8>(b).checked_div(U512::from(d))?;
    narrow(q)
}

/// MulDivMath.mulDivCeil.
fn mdc(a: U256, b: U256, d: U256) -> Option<U256> {
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let dd = U512::from(d);
    let q = p.checked_div(dd)? + if (p % dd).is_zero() { U512::ZERO } else { U512::from(1u8) };
    narrow(q)
}

fn narrow(q: U512) -> Option<U256> {
    (q.bit_len() <= 256).then(|| U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()))
}

/// Local mulDivCeil in SwapMathX2Y: checked a*b first, then ceil.
fn mdc_loc(a: U256, b: U256, c: U256) -> Option<U256> {
    let v = a.checked_mul(b)?;
    let q = v.checked_div(c)?;
    if (v % c).is_zero() { Some(q) } else { q.checked_add(U256::from(1u8)) }
}

/// AmountMath.getAmountY.
fn amount_y(l: u128, sl: U256, sr: U256, rate: U256, up: bool) -> Option<U256> {
    let num = sr.checked_sub(sl)?;
    let den = rate.checked_sub(pow96())?;
    if up { mdc(U256::from(l), num, den) } else { mdf(U256::from(l), num, den) }
}

/// AmountMath.getAmountX.
fn amount_x(l: u128, lp: i32, rp: i32, sr: U256, rate: U256, up: bool) -> Option<U256> {
    let pl = sqrt_price(i24(rp as i64 - lp as i64)?)?;
    let pm1 = lo160(sr.checked_mul(pow96())?.checked_div(rate)?);
    let num = pl.checked_sub(pow96())?;
    let den = sr.checked_sub(pm1)?;
    if up { mdc(U256::from(l), num, den) } else { mdf(U256::from(l), num, den) }
}

fn mul_fee(a: u128, fee: u32) -> Option<u128> {
    let den = E6.checked_sub(fee)?;
    Some(lo128(U256::from(a) * U256::from(den) / U256::from(E6)))
}

/// feeAmount = ceil(cost * fee / (1e6 - fee)), truncated to uint128 as in the swap modules.
fn ceil_fee(cost: u128, fee: u32) -> Option<u128> {
    let den = E6.checked_sub(fee)?;
    let num = U256::from(cost) * U256::from(fee);
    let q = lo128(num.checked_div(U256::from(den))?);
    if (num % U256::from(den)).is_zero() { Some(q) } else { q.checked_add(1) }
}

/// Liquidity.liquidityAddDelta (checked, and int128.min negation reverts).
fn add_delta(l: u128, d: i128) -> Option<u128> {
    if d == i128::MIN {
        return None;
    }
    if d < 0 { l.checked_sub(d.unsigned_abs()) } else { l.checked_add(d as u128) }
}

#[derive(Clone, Copy)]
struct St {
    sqrt: U256,
    cur: i32,
    liq: u128,
    lx: u128,
}

struct Xr {
    fin: bool,
    cost: u128,
    acq: U256,
    fpt: i32,
    fsq: U256,
    lx: u128,
}

struct Rc {
    cost: u128,
    acq: U256,
    done: bool,
    loc: i32,
    sq: U256,
}

fn x2y_at_price(ax: u128, sp: U256, cy: u128) -> Option<(u128, u128)> {
    let l = mdf(U256::from(ax), sp, pow96())?;
    let mut acq = to128(mdf(l, sp, pow96())?)?;
    if acq > cy {
        acq = cy;
    }
    let l = mdc(U256::from(acq), pow96(), sp)?;
    Some((lo128(mdc(l, pow96(), sp)?), acq))
}

fn x2y_liq(ax: u128, sp: U256, liq: u128, lx: u128) -> Option<(u128, U256, u128)> {
    let liq_y = liq.checked_sub(lx)?;
    let t = lo128(mdf(U256::from(ax), sp, pow96())?.min(U256::from(liq_y)));
    let cost = mdc_loc(U256::from(t), pow96(), sp)?;
    Some((lo128(cost), mdf(U256::from(t), sp, pow96())?, lx.checked_add(t)?))
}

fn x2y_rc(liq: u128, sl: U256, lp: i32, sr: U256, rp: i32, rate: U256, ax: u128) -> Option<Rc> {
    let pm1 = lo160(mdc_loc(sr, pow96(), rate)?);
    let pml = sqrt_price(i24(rp as i64 - lp as i64)?)?;
    let max_x = mdc_loc(U256::from(liq), pml.checked_sub(pow96())?, sr.checked_sub(pm1)?)?;
    if max_x <= U256::from(ax) {
        return Some(Rc { cost: lo128(max_x), acq: amount_y(liq, sl, sr, rate, false)?, done: true, loc: 0, sq: U256::ZERO });
    }
    let d = sr.checked_sub(pm1)?;
    let sv = lo160(U256::from(ax).checked_mul(d)?.checked_div(U256::from(liq))?.checked_add(pow96())?);
    let mut loc = i24(rp as i64 - log_floor(sv)? as i64)?.min(rp).max(i24(lp as i64 + 1)?);
    if loc == rp {
        loc = i24(loc as i64 - 1)?;
        return Some(Rc { cost: 0, acq: U256::ZERO, done: false, loc, sq: sqrt_price(loc)? });
    }
    let pmloc = sqrt_price(i24(rp as i64 - loc as i64)?)?;
    let cx = mdc_loc(U256::from(liq), pmloc.checked_sub(pow96())?, sr.checked_sub(pm1)?)?;
    let cost = lo128(cx.min(U256::from(ax)));
    loc = i24(loc as i64 - 1)?;
    let sq = sqrt_price(loc)?;
    let a1 = lo160(sq + sq.checked_mul(rate.checked_sub(pow96())?)?.checked_div(pow96())?);
    Some(Rc { cost, acq: amount_y(liq, a1, sr, rate, false)?, done: false, loc, sq })
}

fn x2y_range(st: &mut St, lp: i32, rate: U256, mut ax: u128) -> Option<Xr> {
    let mut r = Xr { fin: false, cost: 0, acq: U256::ZERO, fpt: 0, fsq: U256::ZERO, lx: 0 };
    let has_y = st.lx < st.liq;
    if has_y && (st.lx > 0 || lp == st.cur) {
        let (cx, ay, nlx) = x2y_liq(ax, st.sqrt, st.liq, st.lx)?;
        r.cost = cx;
        r.acq = ay;
        r.lx = nlx;
        if nlx < st.liq || cx >= ax {
            r.fin = true;
            r.fpt = st.cur;
            r.fsq = st.sqrt;
        } else {
            ax -= cx;
        }
    } else if has_y {
        st.cur = i24(st.cur as i64 + 1)?;
        st.sqrt = lo160(st.sqrt + st.sqrt.checked_mul(rate.checked_sub(pow96())?)?.checked_div(pow96())?);
    } else {
        r.lx = st.lx;
    }
    if r.fin {
        return Some(r);
    }
    if lp < st.cur {
        let sl = sqrt_price(lp)?;
        let rc = x2y_rc(st.liq, sl, lp, st.sqrt, st.cur, rate, ax)?;
        r.cost = r.cost.checked_add(rc.cost)?;
        ax = ax.checked_sub(rc.cost)?;
        r.acq = r.acq.checked_add(rc.acq)?;
        if rc.done {
            r.fin = ax == 0;
            r.fpt = lp;
            r.fsq = sl;
            r.lx = st.liq;
        } else {
            let (lc, la, nlx) = x2y_liq(ax, rc.sq, st.liq, 0)?;
            r.cost = r.cost.checked_add(lc)?;
            r.acq = r.acq.checked_add(la)?;
            r.fin = true;
            r.fsq = rc.sq;
            r.fpt = rc.loc;
            r.lx = nlx;
        }
    } else {
        r.fpt = st.cur;
        r.fsq = st.sqrt;
    }
    Some(r)
}

fn y2x_at_price(ay: u128, sp: U256, cx: u128) -> Option<(u128, u128)> {
    let l = mdf(U256::from(ay), pow96(), sp)?;
    let acq = lo128(mdf(l, pow96(), sp)?.min(U256::from(cx)));
    let l = mdc(U256::from(acq), sp, pow96())?;
    Some((lo128(mdc(l, sp, pow96())?), acq))
}

fn y2x_liq(ay: u128, sp: U256, lx: u128) -> Option<(u128, U256, u128)> {
    let maxt = U256::from(ay).checked_mul(pow96())?.checked_div(sp)?;
    let t = lo128(maxt.min(U256::from(lx)));
    let cost = lo128(mdc(U256::from(t), sp, pow96())?);
    let acq = U256::from(t).checked_mul(pow96())?.checked_div(sp)?;
    Some((cost, acq, lx.checked_sub(t)?))
}

fn y2x_rc(liq: u128, sl: U256, lp: i32, sr: U256, rp: i32, rate: U256, ay: u128) -> Option<Rc> {
    let max_y = amount_y(liq, sl, sr, rate, true)?;
    if max_y <= U256::from(ay) {
        return Some(Rc { cost: lo128(max_y), acq: amount_x(liq, lp, rp, sr, rate, false)?, done: true, loc: 0, sq: U256::ZERO });
    }
    let t = mdf(U256::from(ay), rate.checked_sub(pow96())?, U256::from(liq))?;
    let sv = lo160(t.checked_add(sl)?);
    let loc = log_floor(sv)?.max(lp).min(i24(rp as i64 - 1)?);
    let sq = sqrt_price(loc)?;
    if loc == lp {
        return Some(Rc { cost: 0, acq: U256::ZERO, done: false, loc, sq });
    }
    let cy = amount_y(liq, sl, sq, rate, true)?;
    Some(Rc { cost: lo128(cy.min(U256::from(ay))), acq: amount_x(liq, lp, loc, sq, rate, false)?, done: false, loc, sq })
}

fn y2x_range(st: &mut St, rp: i32, rate: U256, mut ay: u128) -> Option<Xr> {
    let mut r = Xr { fin: false, cost: 0, acq: U256::ZERO, fpt: 0, fsq: U256::ZERO, lx: 0 };
    if st.lx < st.liq {
        let (cy, ax, nlx) = y2x_liq(ay, st.sqrt, st.lx)?;
        r.cost = cy;
        r.acq = ax;
        r.lx = nlx;
        if nlx > 0 || cy >= ay {
            r.fin = true;
            r.fpt = st.cur;
            r.fsq = st.sqrt;
            return Some(r);
        }
        ay -= cy;
        st.cur = i24(st.cur as i64 + 1)?;
        if st.cur == rp {
            r.fpt = st.cur;
            r.fsq = sqrt_price(rp)?;
            return Some(r);
        }
        st.sqrt = lo160(st.sqrt + st.sqrt.checked_mul(rate.checked_sub(pow96())?)?.checked_div(pow96())?);
    }
    let sr = sqrt_price(rp)?;
    let rc = y2x_rc(st.liq, st.sqrt, st.cur, sr, rp, rate, ay)?;
    r.cost = r.cost.checked_add(rc.cost)?;
    ay = ay.checked_sub(rc.cost)?;
    r.acq = r.acq.checked_add(rc.acq)?;
    if rc.done {
        r.fin = ay == 0;
        r.fpt = rp;
        r.fsq = sr;
    } else {
        let (lc, la, nlx) = y2x_liq(ay, rc.sq, st.liq)?;
        r.cost = r.cost.checked_add(lc)?;
        r.acq = r.acq.checked_add(la)?;
        r.lx = nlx;
        r.fin = true;
        r.fsq = rc.sq;
        r.fpt = rc.loc;
    }
    Some(r)
}

struct Ctx<'a> {
    s: &'a dyn State,
    a: Address,
    p: &'a Params,
}

impl Ctx<'_> {
    fn get(&self, k: B256) -> U256 {
        self.s.slot(self.a, k)
    }

    fn state(&self) -> Option<St> {
        let (w7, w8) = (self.get(sl(7)), self.get(sl(8)));
        if !((w7 >> 232usize) & U256::from(0xffu8)).is_zero() {
            return None;
        }
        Some(St { sqrt: w7 & mask(160), cur: sext24(w7 >> 160usize), liq: lo128(w8), lx: lo128(w8 >> 128usize) })
    }

    /// Pool.getOrderOrEndptVal: 0 for points that are not multiples of pointDelta.
    fn oe(&self, pt: i32) -> i32 {
        if pt % self.p.pd != 0 { 0 } else { sext24(self.get(mslot(pt / self.p.pd, 12))) }
    }

    fn sell_x(&self, pt: i32) -> u128 {
        lo128(self.get(mslot(pt, 13)))
    }

    fn sell_y(&self, pt: i32) -> u128 {
        lo128(self.get(at(mslot(pt, 13), 3)) >> 128usize)
    }

    fn liq_delta(&self, pt: i32) -> i128 {
        lo128(self.get(mslot(pt, 11)) >> 128usize) as i128
    }

    /// PointBitmap.nearestLeftOneOrBoundary.
    fn left_pt(&self, pt: i32) -> Option<i32> {
        let pd = self.p.pd;
        let mut m = pt / pd;
        if pt < 0 && pt % pd != 0 {
            m -= 1;
        }
        let b = (m & 0xff) as u32;
        let mask_b = (U256::from(1u8) << b as usize) - U256::from(1u8) + (U256::from(1u8) << b as usize);
        let ones = self.get(mslot((m >> 8) as i16 as i32, 10)) & mask_b;
        let r = if ones.is_zero() { m - b as i32 } else { m - (b - (ones.bit_len() as u32 - 1)) as i32 };
        i24(r as i64 * pd as i64)
    }

    /// PointBitmap.nearestRightOneOrBoundary.
    fn right_pt(&self, pt: i32) -> Option<i32> {
        let pd = self.p.pd;
        let mut m = pt / pd;
        if pt < 0 && pt % pd != 0 {
            m -= 1;
        }
        m += 1;
        let b = (m & 0xff) as u32;
        let ones = self.get(mslot((m >> 8) as i16 as i32, 10)) & !((U256::from(1u8) << b as usize) - U256::from(1u8));
        let r = if ones.is_zero() {
            m + (255 - b) as i32
        } else {
            m + ones.trailing_zeros() as i32 - b as i32
        };
        i24(r as i64 * pd as i64)
    }

    /// Walk of `swapX2Y`: (amountX, amountY, unconsumed input, final state, a limit order is left at the final point).
    fn x2y(&self, mut amt: u128) -> Option<(U256, U256, u128, St, bool)> {
        let (f, rate) = (self.p.fee, self.p.rate);
        let mut st = self.state()?;
        let (mut ax, mut ay) = (U256::ZERO, U256::ZERO);
        let (mut fin, mut ol) = (false, false);
        let mut fl = self.oe(st.cur);
        while self.p.left <= st.cur && !fin {
            if fl & 2 != 0 {
                let an = mul_fee(amt, f)?;
                ol = true;
                if an > 0 {
                    let cy = self.sell_y(st.cur);
                    let (cost, acq) = x2y_at_price(an, st.sqrt, cy)?;
                    ol = acq < cy;
                    if ol || cost >= an {
                        fin = true;
                    }
                    let fa = if cost >= an { amt.checked_sub(cost)? } else { ceil_fee(cost, f)? };
                    amt = amt.checked_sub(cost.checked_add(fa)?)?;
                    ax += U256::from(cost) + U256::from(fa);
                    ay += U256::from(acq);
                } else {
                    fin = true;
                }
            }
            if fin {
                break;
            }
            let ss = i24(st.cur as i64 - 1)?;
            if fl & 1 != 0 {
                let an = mul_fee(amt, f)?;
                if an > 0 {
                    if st.liq > 0 {
                        let cur = st.cur;
                        let r = x2y_range(&mut st, cur, rate, an)?;
                        fin = r.fin;
                        let fa = if r.cost >= an { amt.checked_sub(r.cost)? } else { ceil_fee(r.cost, f)? };
                        ax += U256::from(r.cost) + U256::from(fa);
                        ay += r.acq;
                        amt = amt.checked_sub(r.cost.checked_add(fa)?)?;
                        st.cur = r.fpt;
                        st.sqrt = r.fsq;
                        st.lx = r.lx;
                    }
                    if !fin {
                        st.liq = add_delta(st.liq, self.liq_delta(st.cur).checked_neg()?)?;
                        st.cur = i24(st.cur as i64 - 1)?;
                        st.sqrt = sqrt_price(st.cur)?;
                        st.lx = 0;
                    }
                } else {
                    fin = true;
                }
            }
            if fin || st.cur < self.p.left {
                break;
            }
            let mut np = self.left_pt(ss)?;
            if np < self.p.left {
                np = self.p.left;
            }
            let nv = self.oe(np);
            if st.liq == 0 {
                st.cur = np;
                st.sqrt = sqrt_price(np)?;
                fl = nv;
            } else {
                let an = mul_fee(amt, f)?;
                if an > 0 {
                    let r = x2y_range(&mut st, np, rate, an)?;
                    fin = r.fin;
                    let fa = if r.cost >= an { amt.checked_sub(r.cost)? } else { ceil_fee(r.cost, f)? };
                    ay += r.acq;
                    ax += U256::from(r.cost) + U256::from(fa);
                    amt = amt.checked_sub(r.cost.checked_add(fa)?)?;
                    st.cur = r.fpt;
                    st.sqrt = r.fsq;
                    st.lx = r.lx;
                } else {
                    fin = true;
                }
                fl = if st.cur == np { nv } else { 0 };
            }
            ol = fl & 2 != 0;
            if st.cur <= self.p.left {
                break;
            }
        }
        // input left only where the swap stopped at the pool's bound (a partial fill); a remainder too small to price
        // is kept by the pool, which our callback pays in full
        Some((ax, ay, if fin { 0 } else { amt }, st, ol))
    }

    /// Walk of `swapY2X`, same tuple as `x2y`.
    fn y2x(&self, mut amt: u128) -> Option<(U256, U256, u128, St, bool)> {
        let (f, rate, high) = (self.p.fee, self.p.rate, self.p.right);
        let mut st = self.state()?;
        let (mut ax, mut ay) = (U256::ZERO, U256::ZERO);
        let (mut fin, mut ol) = (false, false);
        let mut fl = self.oe(st.cur);
        while st.cur < high && !fin {
            if fl & 2 != 0 {
                let an = mul_fee(amt, f)?;
                ol = true;
                if an > 0 {
                    let cx = self.sell_x(st.cur);
                    let (cost, acq) = y2x_at_price(an, st.sqrt, cx)?;
                    ol = acq < cx;
                    if ol || cost >= an {
                        fin = true;
                    }
                    let fa = if cost >= an { amt.checked_sub(cost)? } else { ceil_fee(cost, f)? };
                    amt = amt.checked_sub(cost.checked_add(fa)?)?;
                    ay += U256::from(cost) + U256::from(fa);
                    ax += U256::from(acq);
                } else {
                    fin = true;
                }
            }
            if fin {
                break;
            }
            let mut np = self.right_pt(st.cur)?;
            let mut nv = self.oe(np);
            if np > high {
                nv = 0;
                np = high;
            }
            if st.liq == 0 {
                st.cur = np;
                st.sqrt = sqrt_price(np)?;
                if nv & 1 != 0 {
                    st.liq = add_delta(st.liq, self.liq_delta(np))?;
                    st.lx = st.liq;
                }
                fl = nv;
            } else {
                let an = mul_fee(amt, f)?;
                if an > 0 {
                    let r = y2x_range(&mut st, np, rate, an)?;
                    fin = r.fin;
                    let fa = if r.cost >= an { amt.checked_sub(r.cost)? } else { ceil_fee(r.cost, f)? };
                    ax += r.acq;
                    ay += U256::from(r.cost) + U256::from(fa);
                    amt = amt.checked_sub(r.cost.checked_add(fa)?)?;
                    st.cur = r.fpt;
                    st.sqrt = r.fsq;
                    st.lx = r.lx;
                } else {
                    fin = true;
                }
                if st.cur == np {
                    if nv & 1 != 0 {
                        st.liq = add_delta(st.liq, self.liq_delta(np))?;
                    }
                    st.lx = st.liq;
                }
                fl = if st.cur == np { nv } else { 0 };
            }
            ol = fl & 2 != 0;
        }
        // input left only where the swap stopped at the pool's bound (a partial fill); a remainder too small to price
        // is kept by the pool, which our callback pays in full
        Some((ax, ay, if fin { 0 } else { amt }, st, ol))
    }

    /// Sqrt price of the point where the next unit of input trades after `x2y` ended in `st` (`ol`: its limit order, flagged
    /// in the walk, is not used up), zero when nothing is left. Walks on without input like `x2y`: past the exhausted point
    /// and empty ranges. A flagged order counts only if it sells the token the swap buys.
    fn next_x2y(&self, st: St, ol: bool) -> Option<U256> {
        if (ol && self.sell_y(st.cur) > 0) || st.liq > st.lx {
            return Some(st.sqrt);
        }
        let (left, mut cur, mut liq) = (self.p.left, st.cur, st.liq);
        let mut ep = self.oe(cur) & 1 != 0;
        loop {
            if ep {
                liq = add_delta(liq, self.liq_delta(cur).checked_neg()?)?;
            }
            cur = i24(cur as i64 - 1)?;
            if cur < left {
                return Some(U256::ZERO);
            }
            if liq > 0 {
                return sqrt_price(cur);
            }
            cur = self.left_pt(cur)?.max(left);
            if cur <= left {
                return Some(U256::ZERO);
            }
            let nv = self.oe(cur);
            if nv & 2 != 0 && self.sell_y(cur) > 0 {
                return sqrt_price(cur);
            }
            ep = nv & 1 != 0;
        }
    }

    /// Same for `y2x`.
    fn next_y2x(&self, st: St, ol: bool) -> Option<U256> {
        let (high, mut cur, mut liq) = (self.p.right, st.cur, st.liq);
        if cur >= high {
            return Some(U256::ZERO);
        }
        if (ol && self.sell_x(st.cur) > 0) || st.lx > 0 {
            return Some(st.sqrt);
        }
        loop {
            let np = self.right_pt(cur)?.min(high);
            if liq > 0 && cur + 1 < np {
                return sqrt_price(cur + 1);
            }
            cur = np;
            if cur >= high {
                return Some(U256::ZERO);
            }
            let nv = self.oe(cur);
            if nv & 1 != 0 {
                liq = add_delta(liq, self.liq_delta(cur))?;
            }
            if liq > 0 || (nv & 2 != 0 && self.sell_x(cur) > 0) {
                return sqrt_price(cur);
            }
        }
    }
}

/// Runs the walk for `amt` (exact input). Returns (amountX, amountY, unconsumed input, final state, order left there).
fn run(c: &Ctx, x2y: bool, amt: u128) -> Option<(U256, U256, u128, St, bool)> {
    if x2y { c.x2y(amt) } else { c.y2x(amt) }
}

fn direction(p: &Params, pool: &Pool, i: usize, j: usize) -> Option<bool> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if (ti, tj) == (p.tx, p.ty) {
        Some(true)
    } else if (ti, tj) == (p.ty, p.tx) {
        Some(false)
    } else {
        None
    }
}

/// Storage key of `holder`'s balance in ERC20 `token`: the mapping slot whose word equals balanceOf(holder).
/// None when the holder's balance is zero (no way to tell the slot) or no slot below 128 matches (WETH: 51).
fn bal_key(s: &dyn State, token: Address, holder: Address) -> Option<B256> {
    let mut d = vec![0x70, 0xa0, 0x82, 0x31];
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(holder.as_slice());
    let want = U256::from_be_slice(s.call(token, &d)?.get(..32)?);
    if want.is_zero() {
        return None;
    }
    (0..128u64).find_map(|k| {
        let mut b = [0u8; 64];
        b[12..32].copy_from_slice(holder.as_slice());
        b[56..].copy_from_slice(&k.to_be_bytes());
        let key = keccak256(b);
        (s.slot(token, key) == want).then_some(key)
    })
}

/// Learned once per pool. The getter checks reject pools whose layout differs from the one above.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let (w0, w2, w3, w6) = (s.slot(a, sl(0)), s.slot(a, sl(2)), s.slot(a, sl(3)), s.slot(a, sl(6)));
    let tok = |w: U256| Address::from_slice(&w.to_be_bytes::<32>()[12..]);
    let call = |sel: [u8; 4]| -> Option<U256> { s.call(a, &sel).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32])) };
    let fee = lo128((w3 >> 160usize) & mask(24)) as u32;
    let pd = sext24(w3 >> 184usize);
    let (tx, ty) = (tok(w2), tok(w3));
    if call([0xdd, 0xca, 0x3f, 0x43])? != U256::from(fee)
        || sext24(call([0x58, 0xc5, 0x1c, 0xe6])?) != pd
        || call([0x16, 0xdc, 0x16, 0x5b])? != w2 & mask(160)
        || call([0xb7, 0xd1, 0x9f, 0xc4])? != w3 & mask(160)
        || pd <= 0
        || fee >= E6
    {
        return None;
    }
    Some(Params { tx, ty, fee, pd, left: sext24(w0), right: sext24(w0 >> 24usize), rate: w6 & mask(160), kx: bal_key(s, tx, a), ky: bal_key(s, ty, a) })
}

/// Shared by quote and slope: (output, X->Y, final state of the walk, a limit order is left at its point).
fn walk(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<(U256, bool, St, bool)> {
    let dir = direction(p, pool, i, j)?;
    if x.is_zero() || x > U256::from(u128::MAX) {
        return None;
    }
    let (ax, ay, rem, st, ol) = run(&Ctx { s, a: pool.address, p }, dir, lo128(x))?;
    let (out, used, tok, key) = if dir { (ay, ax, p.ty, p.ky) } else { (ax, ay, p.tx, p.kx) };
    let bal = s.slot(tok, key?);
    (rem == 0 && !out.is_zero() && !used.is_zero() && out <= bal).then_some((out, dir, st, ol))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or stop at the pool's bound
/// point before using x (a partial fill: our executor reverts). Reverts also when the pool cannot pay the output (balance read from storage, bal_key learned in `params`).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    walk(p, s, pool, i, j, x).map(|w| w.0)
}

/// Marginal rate d(out)/d(in) just after swapping x (right-derivative), in token units: (1 - fee) * price of the point where
/// the next unit trades (X->Y) or its inverse (Y->X). Exact, the fee is constant. That point is the last one of the walk, or,
/// if the swap used it up, the next liquid one (empty points and ranges are crossed for free); 0 when nothing is left.
/// A limit order trades at its point's price, so it adds no kink: the curve is concave. None exactly where `quote` is None.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let (_, dir, st, ol) = walk(p, s, pool, i, j, x)?;
    let c = Ctx { s, a: pool.address, p };
    // if the look-ahead fails (overflow beyond x, where larger swaps revert) the last point's price is still an upper bound
    let sq = (if dir { c.next_x2y(st, ol) } else { c.next_y2x(st, ol) }).unwrap_or(st.sqrt);
    if sq.is_zero() {
        return Some(0.0);
    }
    let (r, g) = (f64_of(sq) / 2f64.powi(96), 1.0 - p.fee as f64 / 1e6);
    Some(if dir { g * r * r } else { g / (r * r) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    type Mem = HashMap<(Address, B256), U256>;
    struct Mock(Mem);
    type T = (Mock, Params, Pool);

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

    const A: Address = Address::repeat_byte(0xa0);
    const FEE: u32 = 400;
    const PD: i32 = 8;
    const L: u128 = 1_000_000_000_000_000_000_000_000; // a point holds ~1e24 of either token

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    fn u24(v: i32) -> U256 {
        U256::from(v as u32 & 0xff_ffff)
    }

    /// Bitmap bit and orderOrEndpoint flag (1 endpoint, 2 limit order) of a point.
    fn mark(m: &mut Mem, pt: i32, flag: u32) {
        let k = pt / PD;
        *m.entry((A, mslot((k >> 8) as i16 as i32, 10))).or_default() |= U256::from(1u8) << (k & 0xff) as usize;
        *m.entry((A, mslot(k, 12))).or_default() |= U256::from(flag);
    }

    /// Pool at point `cur` with liquidityX `lx`, positions (low, high, liquidity) over [low, high), limit orders (point, sell X, sell Y).
    fn pool(cur: i32, lx: u128, pos: &[(i32, i32, u128)], ord: &[(i32, u128, u128)]) -> T {
        let (mut m, mut dl) = (Mem::new(), HashMap::<i32, i128>::new());
        for &(lo, hi, l) in pos {
            *dl.entry(lo).or_default() += l as i128;
            *dl.entry(hi).or_default() -= l as i128;
        }
        for (&pt, &d) in &dl {
            m.insert((A, mslot(pt, 11)), U256::from(d as u128) << 128usize);
            mark(&mut m, pt, 1);
        }
        for &(pt, sx, sy) in ord {
            m.insert((A, mslot(pt, 13)), U256::from(sx));
            m.insert((A, at(mslot(pt, 13), 3)), U256::from(sy) << 128usize);
            mark(&mut m, pt, 2);
        }
        let liq: u128 = pos.iter().filter(|q| q.0 <= cur && cur < q.1).map(|q| q.2).sum();
        m.insert((A, sl(0)), u24(-4000) | u24(4000) << 24usize);
        m.insert((A, sl(7)), sqrt_price(cur).unwrap() | u24(cur) << 160usize);
        m.insert((A, sl(8)), U256::from(liq) | U256::from(lx) << 128usize);
        let (tx, ty, kx, ky) = (Address::repeat_byte(1), Address::repeat_byte(2), B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        m.insert((tx, kx), U256::MAX >> 1usize);
        m.insert((ty, ky), U256::MAX >> 1usize);
        let p = Params { tx, ty, fee: FEE, pd: PD, left: -4000, right: 4000, rate: sqrt_price(1).unwrap(), kx: Some(kx), ky: Some(ky) };
        (Mock(m), p, Pool { address: A, hub: Address::ZERO, id: B256::ZERO, tokens: vec![tx, ty] })
    }

    /// Rate of a point's price for the pool's fee: X->Y (price) or Y->X (1 / price).
    fn rate(pt: i32, x2y: bool) -> f64 {
        let (r, g) = (f64_of(sqrt_price(pt).unwrap()) / 2f64.powi(96), 1.0 - FEE as f64 / 1e6);
        if x2y { g * r * r } else { g / (r * r) }
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!(((a - b) / b).abs() <= tol, "{a} vs {b}");
    }

    fn q(t: &T, i: usize, x: U256) -> Option<U256> {
        quote(&t.1, &t.0, &t.2, i, 1 - i, x)
    }

    fn sp(t: &T, i: usize, x: u128) -> Option<f64> {
        slope(&t.1, &t.0, &t.2, i, 1 - i, U256::from(x))
    }

    /// Smallest of 1, 10, 100, ... the pool quotes.
    fn x1(t: &T, i: usize) -> u128 {
        (0..30).map(|e| lo128(ten(e))).find(|&x| q(t, i, U256::from(x)).is_some()).expect("some input fills")
    }

    /// slope is Some exactly where quote is and bounds every later increment of the exact quote; returns it.
    fn bound(t: &T, i: usize, x: u128) -> Option<f64> {
        let (s, q1) = (sp(t, i, x), q(t, i, U256::from(x)));
        assert_eq!(s.is_some(), q1.is_some(), "x {x}");
        for e in 0..=24 {
            for m in [1u64, 2, 5] {
                let d = ten(e) * U256::from(m);
                if let (Some(q2), Some(s), Some(q1)) = (q(t, i, U256::from(x) + d), s, q1) {
                    let gain = f64_of(q2.saturating_sub(q1)); // near a range's end the closed form and the per-point path differ by ~15 units at outputs of 4e26
                    assert!(gain <= s * (f64_of(d) + 8.0) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {gain} above slope {s}");
                }
            }
        }
        s
    }

    /// Forward difference of the exact quote over 1e12 inputs (far below a point's capacity): the rate of the point trading next.
    fn fd(t: &T, i: usize, x: u128) -> f64 {
        let d = 1_000_000_000_000u128;
        f64_of(q(t, i, U256::from(x + d)).unwrap() - q(t, i, U256::from(x)).unwrap()) / d as f64
    }

    /// Smallest input whose input net of the fee is `an`.
    fn input_for(an: u128) -> u128 {
        let mut x = lo128(U256::from(an) * U256::from(E6) / U256::from(E6 - FEE)) - 2;
        while mul_fee(x, FEE).unwrap() < an {
            x += 1;
        }
        x
    }

    /// Input that uses up the points [lo, hi) of constant liquidity exactly: X->Y entering at hi - 1, Y->X entering at lo.
    fn drain(x2y: bool, lo: i32, hi: i32, l: u128) -> u128 {
        let r = sqrt_price(1).unwrap();
        let (mut st, end) = if x2y { (St { sqrt: sqrt_price(hi - 1).unwrap(), cur: hi - 1, liq: l, lx: 0 }, lo) } else { (St { sqrt: sqrt_price(lo).unwrap(), cur: lo, liq: l, lx: l }, hi) };
        input_for(if x2y { x2y_range(&mut st, end, r, u128::MAX) } else { y2x_range(&mut st, end, r, u128::MAX) }.unwrap().cost)
    }

    /// (A) the current point is empty: the first unit trades at the first liquid point, not at the current price.
    #[test]
    fn empty_current_point() {
        for (i, cur, pos, first) in [(0, 1003, vec![(400, 800, L), (200, 400, 2 * L)], 799), (1, 3, vec![(400, 800, L), (800, 1200, 2 * L)], 400)] {
            let t = pool(cur, 0, &pos, &[]);
            let x = x1(&t, i);
            assert!(x > 1, "the first unit is below the fee-free minimum");
            let s = bound(&t, i, x).unwrap();
            close(s, rate(first, i == 0), 1e-9);
            close(s, fd(&t, i, x), 1e-6);
            assert!(s < rate(cur, i == 0) * 0.999, "{s} not below the current rate");
        }
    }

    /// (B) the swap uses up a range exactly: x - 1, x, x + 1 with a liquid neighbour, an empty gap and nothing beyond.
    #[test]
    fn range_used_up() {
        // (direction, current point, swap range, its last point, [(neighbour, first point of liquidity beyond)])
        for (i, cur, last, nb) in [(0, 1003, 400, [(vec![(200, 400, 2 * L)], 399), (vec![(-400, 0, 3 * L)], -1)]), (1, 3, 799, [(vec![(800, 1200, 2 * L)], 800), (vec![(1200, 1600, 3 * L)], 1200)])] {
            let xs = drain(i == 0, 400, 800, L);
            for (name, beyond) in [("adjacent", Some(&nb[0])), ("gap", Some(&nb[1])), ("none", None)] {
                let t = pool(cur, 0, &[&[(400, 800, L)][..], beyond.map_or(&[][..], |b| &b.0)].concat(), &[]);
                for x in [xs - 2, xs - 1] {
                    close(bound(&t, i, x).unwrap(), rate(last, i == 0), 1e-9);
                }
                for x in [xs, xs + 1, xs + 2] {
                    let s = bound(&t, i, x);
                    match beyond {
                        Some(&(_, first)) => close(s.unwrap(), rate(first, i == 0), 1e-9),
                        None => assert_eq!(s, q(&t, i, U256::from(x)).map(|_| 0.0), "{name}: nothing left beyond x"),
                    }
                }
                assert_eq!(sp(&t, i, xs), Some(beyond.map_or(0.0, |b| rate(b.1, i == 0))));
                if let Some(&(_, first)) = beyond {
                    close(bound(&t, i, xs + 1_000_000).unwrap(), rate(first, i == 0), 1e-9);
                    close(sp(&t, i, xs).unwrap(), fd(&t, i, xs), 1e-6);
                } else {
                    assert_eq!(bound(&t, i, xs + 1_000_000), None);
                }
            }
        }
    }

    /// (B') the swap uses up the current point, which was partly used before: the first branch of the range walk.
    #[test]
    fn current_point_used_up() {
        for (i, cur, lx, last, next) in [(0, 799, 3 * L / 10, 799, 798), (1, 401, L / 4, 401, 402)] {
            let t = pool(cur, lx, &[(400, 800, L)], &[]);
            let sq = sqrt_price(cur).unwrap();
            let cost = if i == 0 { x2y_liq(u128::MAX, sq, L, lx).unwrap().0 } else { y2x_liq(u128::MAX, sq, lx).unwrap().0 };
            let xs = input_for(cost);
            close(bound(&t, i, xs - 1).unwrap(), rate(last, i == 0), 1e-9);
            for x in [xs, xs + 1] {
                close(bound(&t, i, x).unwrap(), rate(next, i == 0), 1e-9);
            }
            close(sp(&t, i, xs).unwrap(), fd(&t, i, xs), 1e-6);
        }
    }

    /// (C) nothing to trade against in the swap direction: quote and slope are None.
    #[test]
    fn no_liquidity() {
        for (i, cur) in [(0, 3), (1, 1003)] {
            let t = pool(cur, 0, &[(400, 800, L)], &[]);
            for e in 0..30 {
                assert_eq!((q(&t, i, ten(e)), sp(&t, i, lo128(ten(e)))), (None, None));
            }
        }
    }

    /// Limit orders trade at their point's price: partly used, used up exactly (the next unit goes on to a second order, which
    /// counts only if it sells what the swap buys, or to the liquidity).
    #[test]
    fn limit_order() {
        for (i, cur, pt, pt2, next) in [(0, 1003, 1000, 904, 799), (1, 3, 200, 304, 400)] {
            for second in [None, Some(true), Some(false)] {
                let (sq, cy) = (sqrt_price(pt).unwrap(), 5 * L);
                let side = |c: u128, right: bool| if (i == 0) == right { (0, c) } else { (c, 0) }; // (sell X, sell Y)
                let mut ord = vec![(pt, side(cy, true))];
                ord.extend(second.map(|r| (pt2, side(L, r))));
                let t = pool(cur, 0, &[(400, 800, L)], &ord.iter().map(|&(p, (sx, sy))| (p, sx, sy)).collect::<Vec<_>>());
                let cost = if i == 0 { x2y_at_price(1 << 100, sq, cy).unwrap().0 } else { y2x_at_price(1 << 100, sq, cy).unwrap().0 };
                let xs = input_for(cost);
                for x in [xs / 2, xs - 1000] {
                    close(bound(&t, i, x).unwrap(), rate(pt, i == 0), 1e-9);
                }
                close(sp(&t, i, xs / 2).unwrap(), fd(&t, i, xs / 2), 1e-6);
                for x in [xs, xs + 1] {
                    close(bound(&t, i, x).unwrap(), rate(if second == Some(true) { pt2 } else { next }, i == 0), 1e-9);
                }
            }
        }
    }

    /// Thin liquidity: every point holds ~1e9, so a chord of the curve spans many kinks; slope is still the first point's rate.
    #[test]
    fn thin_liquidity() {
        for (i, cur, first) in [(0, 1203, 1199), (1, 3, 200)] {
            let t = pool(cur, 0, &[(200, 400, 1_000_000_000), (400, 800, 1_000_000_000), (800, 1200, 1_000_000_000)], &[]);
            close(bound(&t, i, x1(&t, i)).unwrap(), rate(first, i == 0), 1e-9);
        }
    }
}
