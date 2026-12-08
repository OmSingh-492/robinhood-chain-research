use alloy_primitives::{Address, B256, U256, address, keccak256, uint};

pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256;
    fn balance(&self, a: Address) -> U256;
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>;
    fn number(&self) -> u64;
    fn l1_number(&self) -> u64;
    fn timestamp(&self) -> u64;
}

pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

#[derive(Clone, Copy, Debug)]
pub struct Params {
    a: U256,
    lr: U256,
    base0: U256,
    pow: U256,
    bp: U256,
    cp: U256,
    pool: Address,
    k: usize,
    tk: [Address; 2],
    bk: [Option<B256>; 2],
}

const FEED: Address = address!("0xFdB631F5EE196F0ed6FAa767959853A9F217697D");
const TOP: U256 = U256::from_limbs([0, 0, 0, 1 << 63]);
const E18: U256 = uint!(1000000000000000000_U256);
const E36: U256 = uint!(1000000000000000000000000000000000000_U256);
const P95: U256 = uint!(39614081257132168796771975168_U256);
const P96: U256 = uint!(79228162514264337593543950336_U256);
const LN2: U256 = uint!(54916777467707473351141471128_U256);
const K1: U256 = uint!(1346386616545796478920950773328_U256);
const K2: U256 = uint!(57155421227552351082224309758442_U256);
const K3: U256 = uint!(94201549194550492254356042504812_U256);
const K4: U256 = uint!(28719021644029726153956944680412240_U256);
const K5: U256 = uint!(4385272521454847904659076985693276_U256);
const Q0: U256 = uint!(2855989394907223263936484059900_U256);
const Q1: U256 = uint!(50020603652535783019961831881945_U256);
const Q2: U256 = uint!(533845033583426703283633433725380_U256);
const Q3: U256 = uint!(3604857256930695427073651918091429_U256);
const Q4: U256 = uint!(14423608567350463180887372962807573_U256);
const Q5: U256 = uint!(26449188498355588339934803723976023_U256);
const SS: U256 = uint!(3822833074963236453042738258902158003155416615667_U256);
const EXP_LO: U256 = U256::ZERO.wrapping_sub(uint!(41446531673892821376_U256));
const EXP_HI: U256 = uint!(135305999368893231589_U256);
const WAD_LO: U256 = U256::ZERO.wrapping_sub(uint!(42139678854452767551_U256));
const P5_18: U256 = uint!(3814697265625_U256);
const MAXCHG: U256 = uint!(1250000000000000000_U256);
const LIM: U256 = uint!(800000000000000000_U256);
const QUARTER: U256 = uint!(250000000000000000_U256);

fn one() -> U256 {
    U256::from(1u8)
}
fn mask(bits: usize) -> U256 {
    (one() << bits) - one()
}
fn neg(a: U256) -> U256 {
    U256::ZERO.wrapping_sub(a)
}
fn sneg(a: U256) -> Option<U256> {
    (a != TOP).then(|| neg(a))
}
fn m(a: U256, b: U256) -> Option<U256> {
    a.checked_mul(b)
}
fn ad(a: U256, b: U256) -> Option<U256> {
    a.checked_add(b)
}
fn sb(a: U256, b: U256) -> Option<U256> {
    a.checked_sub(b)
}
fn dv(a: U256, b: U256) -> Option<U256> {
    a.checked_div(b)
}
fn ud(a: U256, b: U256) -> U256 {
    if b.is_zero() { U256::ZERO } else { a / b }
}
fn fl(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}
fn slt(a: U256, b: U256) -> bool {
    (a ^ TOP) < (b ^ TOP)
}
fn sdiv(a: U256, b: U256) -> U256 {
    if b.is_zero() {
        return U256::ZERO;
    }
    let (na, nb) = (a.bit(255), b.bit(255));
    let q = (if na { neg(a) } else { a }) / (if nb { neg(b) } else { b });
    if na != nb { neg(q) } else { q }
}
fn smul(a: U256, b: U256) -> Option<U256> {
    let (na, nb) = (a.bit(255), b.bit(255));
    let p = (if na { neg(a) } else { a }).checked_mul(if nb { neg(b) } else { b })?;
    if na != nb { (p <= TOP).then(|| neg(p)) } else { (p < TOP).then_some(p) }
}
fn sar(a: U256, n: usize) -> U256 {
    if n >= 256 {
        return if a.bit(255) { !U256::ZERO } else { U256::ZERO };
    }
    if a.bit(255) { !((!a) >> n) } else { a >> n }
}
/// Vyper `shift(a, s)` on a uint256 with an int256 shift `s`.
fn shift(a: U256, s: U256) -> U256 {
    let (left, t) = if s.bit(255) { (false, neg(s)) } else { (true, s) };
    if t >= U256::from(256u16) {
        return U256::ZERO;
    }
    if left { a << t.to::<usize>() } else { a >> t.to::<usize>() }
}
fn isqrt(n: U256) -> U256 {
    if n.is_zero() {
        return U256::ZERO;
    }
    let mut x = one() << ((256 - n.leading_zeros() + 1) / 2);
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

fn sl(s: &dyn State, a: Address, k: u64) -> U256 {
    s.slot(a, B256::from(U256::from(k)))
}
/// Vyper HashMap slot: keccak(slot ++ key).
fn mslot(s: &dyn State, a: Address, base: u64, k: U256) -> U256 {
    let h = keccak256([U256::from(base).to_be_bytes::<32>(), k.to_be_bytes::<32>()].concat());
    s.slot(a, B256::from(U256::from_be_bytes(h.0)))
}
fn cd(sig: &str, args: &[U256]) -> Vec<u8> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    for a in args {
        d.extend_from_slice(&a.to_be_bytes::<32>());
    }
    d
}
fn word(v: &[u8], k: usize) -> Option<U256> {
    Some(U256::from_be_slice(v.get(k * 32..k * 32 + 32)?))
}
fn callu(s: &dyn State, a: Address, sig: &str, args: &[U256]) -> Option<U256> {
    word(&s.call(a, &cd(sig, args))?, 0)
}
fn addr(w: U256) -> Address {
    Address::from_word(B256::from(w))
}
fn si(n: i64) -> U256 {
    if n < 0 { neg(U256::from(n.unsigned_abs())) } else { U256::from(n as u64) }
}

/// Port of snekmate wad_exp (used by the tricrypto oracle via MATH.wad_exp).
fn wad_exp(x: U256) -> Option<U256> {
    if !slt(WAD_LO, x) {
        return Some(U256::ZERO);
    }
    if !slt(x, EXP_HI) {
        return None;
    }
    let mut v = sdiv(x << 78, P5_18);
    let k = sar(sdiv(v << 96, LN2).wrapping_add(P95), 96);
    v = v.wrapping_sub(k.wrapping_mul(LN2));
    let y = sar(v.wrapping_add(K1).wrapping_mul(v), 96).wrapping_add(K2);
    let pp = sar(y.wrapping_add(v).wrapping_sub(K3).wrapping_mul(y), 96).wrapping_add(K4).wrapping_mul(v).wrapping_add(K5 << 96);
    let mut q = sar(v.wrapping_sub(Q0).wrapping_mul(v), 96).wrapping_add(Q1);
    q = sar(q.wrapping_mul(v), 96).wrapping_sub(Q2);
    q = sar(q.wrapping_mul(v), 96).wrapping_add(Q3);
    q = sar(q.wrapping_mul(v), 96).wrapping_sub(Q4);
    q = sar(q.wrapping_mul(v), 96).wrapping_add(Q5);
    let r = sdiv(pp, q);
    Some(shr_u(r.wrapping_mul(SS), U256::from(195u8).wrapping_sub(k)))
}

fn shr_u(a: U256, t: U256) -> U256 {
    if t >= U256::from(256u16) { U256::ZERO } else { a >> t.to::<usize>() }
}

/// Port of the LLAMMA `_p_oracle_up(n)` exp (solmate-based) with `base` = `_base_price()`.
fn p_up(lr: U256, base: U256, n: U256) -> Option<U256> {
    let power = smul(sneg(n)?, lr)?;
    if !(slt(EXP_LO, power) && slt(power, EXP_HI)) {
        return None;
    }
    let mut x = sdiv(power.wrapping_mul(P96), E18);
    let k = sdiv(sdiv(x.wrapping_mul(P96), LN2).wrapping_add(P95), P96);
    x = x.wrapping_sub(k.wrapping_mul(LN2));
    let y = sdiv(x.wrapping_add(K1).wrapping_mul(x), P96).wrapping_add(K2);
    let mut pp = sdiv(y.wrapping_add(x).wrapping_sub(K3).wrapping_mul(y), P96).wrapping_add(K4);
    pp = pp.wrapping_mul(x).wrapping_add(K5 << 96);
    let mut qq = x.wrapping_sub(Q0);
    qq = sdiv(qq.wrapping_mul(x), P96).wrapping_add(Q1);
    qq = sdiv(qq.wrapping_mul(x), P96).wrapping_sub(Q2);
    qq = sdiv(qq.wrapping_mul(x), P96).wrapping_add(Q3);
    qq = sdiv(qq.wrapping_mul(x), P96).wrapping_sub(Q4);
    qq = sdiv(qq.wrapping_mul(x), P96).wrapping_add(Q5);
    let e = sdiv(pp, qq).wrapping_mul(SS);
    let ex = shift(e, k.wrapping_sub(U256::from(195u8)));
    if ex <= U256::from(1000u16) {
        return None;
    }
    Some(ud(m(base, ex)?, E18))
}

fn rate_mul(s: &dyn State, amm: Address, ts: u64) -> Option<U256> {
    let dt = U256::from(ts).checked_sub(sl(s, amm, 5))?;
    let inner = E18.checked_add(m(sl(s, amm, 4), dt)?)?;
    Some(ud(m(sl(s, amm, 6), inner)?, E18))
}

fn base_price(s: &dyn State, amm: Address, ts: u64, bp0: U256) -> Option<U256> {
    Some(ud(m(bp0, rate_mul(s, amm, ts)?)?, E18))
}

fn get_y0(a: U256, x: U256, y: U256, po: U256, pu: U256) -> Option<U256> {
    if po.is_zero() {
        return None;
    }
    let am1 = a - one();
    let mut b = U256::ZERO;
    if !x.is_zero() {
        b = ud(m(m(pu, am1)?, x)?, po);
    }
    if !y.is_zero() {
        b = ad(b, ud(m(dv(m(a, m(po, po)?)?, pu)?, y)?, E18))?;
    }
    if !x.is_zero() && !y.is_zero() {
        let t = ud(m(m(a.wrapping_mul(U256::from(4u8)), po)?, y)?, E18);
        let dd = ad(m(b, b)?, m(t, x)?)?;
        let sq = isqrt(dd);
        Some(ud(m(ad(b, sq)?, E18)?, a.wrapping_mul(U256::from(2u8)).wrapping_mul(po)))
    } else {
        Some(ud(m(b, E18)?, a.wrapping_mul(po)))
    }
}

fn dyn_fee(a: U256, po: U256, pu: U256) -> Option<U256> {
    let am1 = a - one();
    let cd_ = ud(m(ud(m(po, po)?, pu), po)?, pu);
    let cu = ud(m(ud(m(cd_, a)?, am1), a)?, am1);
    if po < cd_ {
        return Some(ud(m(cd_ - po, QUARTER)?, cd_));
    }
    if po > cu {
        return Some(ud(m(po - cu, QUARTER)?, po));
    }
    Some(U256::ZERO)
}

/// Oracle ratio limiter of the AMM (`limit_p_o`): returns (limited price, dynamic-fee ratio).
fn limit_p_o(s: &dyn State, amm: Address, ts: u64, p: U256) -> Option<(U256, U256)> {
    let el = U256::from(ts).checked_sub(sl(s, amm, 14))?;
    let dt = U256::from(120u8) - el.min(U256::from(120u8));
    let (mut pn, mut ratio) = (p, U256::ZERO);
    if !dt.is_zero() {
        let (old, oldr) = (sl(s, amm, 12), sl(s, amm, 13));
        if p > old {
            ratio = ud(m(old, E18)?, p);
            if ratio < LIM {
                pn = ud(m(old, MAXCHG)?, E18);
                ratio = LIM;
            }
        } else {
            ratio = ud(m(p, E18)?, old);
            if ratio < LIM {
                pn = ud(m(old, E18)?, MAXCHG);
                ratio = LIM;
            }
        }
        let r3 = ratio.wrapping_mul(ratio).wrapping_mul(ratio);
        let t = E18.wrapping_add(oldr).wrapping_sub(ud(r3, E36));
        ratio = ud(t.wrapping_mul(dt), U256::from(120u8)).min(E18 - one());
    }
    Some((pn, ratio))
}

/// Tricrypto `price_oracle(k)`: EMA of the pool's cached prices, from its storage plus MATH.wad_exp.
fn tri_price(s: &dyn State, pool: Address, k: usize, ts: u64) -> Option<U256> {
    if k > 1 {
        return None;
    }
    let un = |w: U256| (w >> (128 * k)) & mask(128);
    let po = un(sl(s, pool, 4));
    let now = U256::from(ts);
    let last = sl(s, pool, 6);
    if last >= now {
        return Some(po);
    }
    let ps = un(sl(s, pool, 3));
    let ma = sl(s, pool, 18) & mask(64);
    let q = dv(m(now - last, E18)?, ma)?;
    if q.bit(255) {
        return None;
    }
    let alpha = wad_exp(neg(q))?;
    let lp = un(sl(s, pool, 5));
    dv(ad(m(lp.min(m(ps, U256::from(2u8))?), sb(E18, alpha)?)?, m(po, alpha)?)?, E18)
}

/// CryptoFromPool sequencer check via the Chainlink proxy and aggregator storage; reverts -> None.
fn feed_ok(s: &dyn State, ts: u64) -> Option<()> {
    let agg = addr((sl(s, FEED, 2) >> 16usize) & mask(160));
    if !sl(s, FEED, 5).is_zero() {
        return None;
    }
    if !((sl(s, agg, 1) >> 160usize) & U256::from(255u8)).is_zero() {
        let key = keccak256([U256::from_be_slice(FEED.as_slice()).to_be_bytes::<32>(), U256::from(2u8).to_be_bytes::<32>()].concat());
        if s.slot(agg, B256::from(U256::from_be_bytes(key.0))).is_zero() {
            return None;
        }
    }
    let fs = sl(s, agg, 4);
    if (fs & mask(80)).is_zero() || !((fs >> 80usize) & U256::from(255u8)).is_zero() {
        return None;
    }
    let started = (fs >> 88usize) & mask(64);
    (U256::from(ts) >= started + U256::from(3988u16)).then_some(())
}

fn oracle_raw(s: &dyn State, p: &Params, ts: u64) -> Option<U256> {
    feed_ok(s, ts)?;
    dv(m(tri_price(s, p.pool, p.k, ts)?, E18)?, E18)
}

/// Port of `calc_swap_out` (pump: crvUSD in; dump: collateral in). Returns (in, out) before precision division, and for the
/// band the swap ended in: d(out)/d(in) there after its fee (raw units; inv / (curve x + dx)^2 / anti) and how much more
/// input the band takes (in scaled units) before the swap moves on. (0.0, 0) when the swap did not end in a band.
fn calc_out(p: &Params, s: &dyn State, amm: Address, base: U256, pump: bool, amount: U256, po: U256, dr: U256, pin: U256, pout: U256) -> Option<(U256, U256, f64, U256)> {
    let (a, am1) = (p.a, p.a - one());
    let (min_b, max_b) = (sl(s, amm, 8), sl(s, amm, 9));
    let mut n2 = sl(s, amm, 7);
    let mut pu = p_up(p.lr, base, n2)?;
    let (mut x, mut y) = (mslot(s, amm, 15, n2), mslot(s, amm, 16, n2));
    let mut left = amount;
    let fee = sl(s, amm, 2).max(dr);
    let (mut tin, mut tout) = (U256::ZERO, U256::ZERO);
    let (mut rate, mut cap) = (0.0, U256::ZERO);
    let rt = |inv: U256, d: U256, anti: U256| fl(inv) / fl(d) / fl(d) * 1e18 / fl(anti) * fl(pin) / fl(pout);
    let mut j = 50u64;
    for i in 0..1074u64 {
        let (mut f, mut g, mut inv) = (U256::ZERO, U256::ZERO, U256::ZERO);
        let mut dfee = fee;
        if !x.is_zero() || !y.is_zero() {
            if j == 50 {
                j = 0;
            }
            let y0 = get_y0(a, x, y, po, pu)?;
            f = ud(m(dv(m(m(a, y0)?, po)?, pu)?, po)?, E18);
            g = ud(m(m(am1, y0)?, pu)?, po);
            inv = m(ad(f, x)?, ad(g, y)?)?;
            dfee = dyn_fee(a, po, pu)?.max(fee);
        }
        let anti = ud(E36, E18 - dfee.min(E18 - one()));
        let pr = ud(m(pu, E18)?, po);
        if pump {
            if !y.is_zero() && !g.is_zero() {
                let xd = sb(sb(ud(inv, g), f)?, x)?;
                let dx = ud(m(xd, anti)?, E18);
                if dx >= left {
                    let xd2 = ud(m(left, E18)?, anti);
                    let d = ad(f, ad(x, xd2)?)?;
                    let lt = ad(sb(dv(inv, d)?, g)?, one())?;
                    tout = ad(tout, sb(y, lt.min(y))?)?;
                    tin = amount;
                    (rate, cap) = (rt(inv, d, anti), dx - left);
                    break;
                }
                let dx = dx.max(one());
                left = sb(left, dx)?;
                tin = ad(tin, dx)?;
                tout = ad(tout, y)?;
            }
            if i != 1073 {
                if n2 == max_b || j == 49 || pr < ud(E36, p.pow) {
                    break;
                }
                n2 = n2.wrapping_add(one());
                pu = ud(m(pu, am1)?, a);
                x = U256::ZERO;
                y = mslot(s, amm, 16, n2);
            }
        } else {
            if !x.is_zero() && !f.is_zero() {
                let yd = sb(sb(ud(inv, f), g)?, y)?;
                let dy = ud(m(yd, anti)?, E18);
                if dy >= left {
                    let yd2 = ud(m(left, E18)?, anti);
                    let d = ad(g, ad(y, yd2)?)?;
                    let lt = ad(sb(dv(inv, d)?, f)?, one())?;
                    tout = ad(tout, sb(x, lt.min(x))?)?;
                    tin = amount;
                    (rate, cap) = (rt(inv, d, anti), dy - left);
                    break;
                }
                let dy = dy.max(one());
                left = sb(left, dy)?;
                tin = ad(tin, dy)?;
                tout = ad(tout, x)?;
            }
            if i != 1073 {
                if n2 == min_b || j == 49 || pr > p.pow {
                    break;
                }
                n2 = n2.wrapping_sub(one());
                pu = ud(m(pu, a)?, am1);
                x = mslot(s, amm, 15, n2);
                y = U256::ZERO;
            }
        }
        if j != 50 {
            j += 1;
        }
    }
    let pin_r = ud(tin.wrapping_add(pin.wrapping_sub(one())), pin).wrapping_mul(pin);
    Some((pin_r, ud(tout, pout).wrapping_mul(pout), rate, cap))
}

/// Shared by quote and slope: (out, marginal rate just after x; the rate is computed only with `rate`).
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, rate: bool) -> Option<(U256, f64)> {
    if i + j != 1 || x.is_zero() {
        return None;
    }
    let (amm, ts) = (pool.address, s.timestamp());
    let (po, dr) = limit_p_o(s, amm, ts, oracle_raw(s, p, ts)?)?;
    let base = base_price(s, amm, ts, p.base0)?;
    let (pin, pout) = if i == 0 { (p.bp, p.cp) } else { (p.cp, p.bp) };
    let walk = |amount| calc_out(p, s, amm, base, i == 0, amount, po, dr, pin, pout);
    let amount = m(x, pin)?;
    let (ia, oa, r, cap) = walk(amount)?;
    let (xin, out) = (ud(ia, pin), ud(oa, pout));
    let o = 1 - i;
    let bal = s.slot(p.tk[o], p.bk[o]?);
    if !(xin == x && !out.is_zero() && out <= bal) {
        return None;
    }
    // The next band can have a lower dynamic fee, so its entry rate can exceed the end rate of this one (see `slope`). The walk
    // enters it with one more unit than this band takes; 0 when no band is left (or the walk fails there: larger swaps revert).
    let next = if rate { ad(amount, cap).and_then(|a| ad(a, one())).and_then(walk).map_or(0.0, |w| w.2) } else { 0.0 };
    Some((out, if cap.is_zero() { next } else { r.max(next) }))
}

/// Exact output of `exchange(i, j, x, 0)` at the state's block; None where it reverts or does not consume all of x.
/// Also None when the pool holds less of the output token than the output (the transfer would revert).
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x, in raw units, an upper bound of every later marginal rate: the right-derivative
/// of the band the swap ends in, (1 - dfee) * inv / (f + x + dx)^2 * pin / pout, or the next band's entry rate if that is higher.
/// A swap that uses its band up exactly (dx == left) gets the next band's entry rate (0 if no band is left). The dynamic fee
/// dfee = max(dyn_fee(po, pu), fee) depends on the band's pu, so it changes at band boundaries and falls when the swap moves
/// the price toward the oracle: the curve is then not concave. Entry rates fall from band to band (the price steps by
/// ((A-1)/A)^2, more than the fee can recover), so only the next band can exceed the end rate of this one.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    eval(p, s, pool, i, j, x, true).map(|r| r.1)
}

/// LOG_A_RATIO = ln(A/(A-1))*1e18 is an immutable; pin it by matching the AMM's own p_oracle_up outputs.
fn log_ratio(s: &dyn State, amm: Address, a: U256, b: U256) -> Option<U256> {
    let af = a.to::<u64>() as f64;
    let l0 = ((af / (af - 1.0)).ln() * 1e18).round() as i128;
    let obs: Vec<(U256, U256)> = [1i64, -1, 50, -50, 200].iter().map(|&n| Some((si(n), callu(s, amm, "p_oracle_up(int256)", &[si(n)])?))).collect::<Option<_>>()?;
    let mut found = None;
    for d in -300i128..=300 {
        let lr = U256::from((l0 + d) as u128);
        if obs.iter().all(|(n, want)| p_up(lr, b, *n) == Some(*want)) {
            if found.is_some() {
                return None;
            }
            found = Some(lr);
        }
    }
    found
}

/// Storage key of `holder`'s balance in ERC20 `token`: the mapping slot whose word equals balanceOf(holder).
/// Tries both key orders (Solidity keccak(key, slot), Vyper keccak(slot, key)). None when the balance is zero.
fn bal_key(s: &dyn State, token: Address, holder: Address) -> Option<B256> {
    let mut d = vec![0x70, 0xa0, 0x82, 0x31];
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(holder.as_slice());
    let want = U256::from_be_slice(s.call(token, &d)?.get(..32)?);
    if want.is_zero() {
        return None;
    }
    let hw = U256::from_be_slice(holder.as_slice()).to_be_bytes::<32>();
    (0..128u64).find_map(|k| {
        let kw = U256::from(k).to_be_bytes::<32>();
        [[hw, kw].concat(), [kw, hw].concat()].into_iter().find_map(|pre| {
            let key = keccak256(pre);
            (s.slot(token, key) == want).then_some(key)
        })
    })
}

pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let amm = p.address;
    let a = callu(s, amm, "A()", &[])?;
    if a < U256::from(2u8) {
        return None;
    }
    let coin = |k: u64| callu(s, amm, "coins(uint256)", &[U256::from(k)]).map(addr);
    let (c0, c1) = (coin(0)?, coin(1)?);
    if p.tokens.len() < 2 || p.tokens[0] != c0 || p.tokens[1] != c1 {
        return None;
    }
    let dec = |t: Address| callu(s, t, "decimals()", &[]).filter(|d| *d <= U256::from(18u8));
    let bp = U256::from(10u8).pow(U256::from(18u8) - dec(c0)?);
    let cp = U256::from(10u8).pow(U256::from(18u8) - dec(c1)?);
    let oracle = addr(callu(s, amm, "price_oracle_contract()", &[])?);
    let pool = addr(callu(s, oracle, "POOL()", &[])?);
    if !callu(s, oracle, "BORROWED_IX()", &[])?.is_zero() || callu(s, oracle, "N_COINS()", &[])? != U256::from(3u8) || !callu(s, oracle, "NO_ARGUMENT()", &[])?.is_zero() {
        return None;
    }
    let cix = callu(s, oracle, "COLLATERAL_IX()", &[])?;
    if cix != one() && cix != U256::from(2u8) {
        return None;
    }
    let ts = s.timestamp();
    let b = callu(s, amm, "get_base_price()", &[])?;
    let rm = rate_mul(s, amm, ts)?;
    let base0 = dv(ad(m(b, E18)?, sb(rm, one())?)?, rm)?;
    if ud(m(base0, rm)?, E18) != b {
        return None;
    }
    let lr = log_ratio(s, amm, a, b)?;
    let mut pow = E18;
    for _ in 0..50 {
        pow = ud(m(pow, a)?, a - one());
    }
    let pr = Params { a, lr, base0, pow, bp, cp, pool, k: (cix - one()).to::<usize>(), tk: [c0, c1], bk: [bal_key(s, c0, amm), bal_key(s, c1, amm)] };
    let raw = oracle_raw(s, &pr, ts)?;
    if callu(s, oracle, "price()", &[])? != raw {
        return None;
    }
    let (po, dr) = limit_p_o(s, amm, ts, raw)?;
    if callu(s, amm, "price_oracle()", &[])? != po || callu(s, amm, "dynamic_fee()", &[])? != sl(s, amm, 2).max(dr) {
        return None;
    }
    Some(pr)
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
            TS
        }
    }

    const AMM: Address = Address::repeat_byte(0xa0);
    const TRI: Address = Address::repeat_byte(0xb0);
    const AGG: Address = Address::repeat_byte(0xc0);
    const TK: [Address; 2] = [Address::repeat_byte(1), Address::repeat_byte(2)];
    const TS: u64 = 1_800_000_000;
    const FEE: u128 = 6_000_000_000_000_000; // 0.6%
    const E: u128 = 1_000_000_000_000_000_000;
    const Y: u128 = 2_000 * E; // collateral in a full band
    const X: u128 = 6_000_000 * E; // crvUSD in a full band

    struct T {
        s: Mock,
        p: Params,
        pl: Pool,
        po: U256,
    }

    fn ten(k: u32) -> U256 {
        U256::from(10u8).pow(U256::from(k))
    }

    /// AMM (A = 100, bands 1% apart from 3300) at oracle price `po`: active band `n0`, bands `lo..=hi` open, bands (n, x, y),
    /// collateral precision `cp`. The oracle limiter and the rate multiplier are neutral.
    fn amm(po: u128, (n0, lo, hi): (i64, i64, i64), bands: &[(i64, u128, u128)], cp: u64) -> T {
        let w = |k: u64| B256::from(U256::from(k));
        let mut e = vec![(AGG, w(4), 1), (TRI, w(4), po), (TRI, w(6), TS as u128), (AMM, w(2), FEE), (AMM, w(5), TS as u128), (AMM, w(6), E)];
        e.extend([(AMM, w(7), n0 as u128), (AMM, w(8), lo as u128), (AMM, w(9), hi as u128)]);
        for &(n, x, y) in bands {
            let k = |b: u64| keccak256([U256::from(b).to_be_bytes::<32>(), si(n).to_be_bytes::<32>()].concat());
            e.extend([(AMM, k(15), x), (AMM, k(16), y)]);
        }
        let (k0, k1) = (B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        let mut m: HashMap<_, _> = e.into_iter().map(|(a, k, v)| ((a, k), U256::from(v))).collect();
        m.insert((FEED, w(2)), U256::from_be_slice(AGG.as_slice()) << 16usize);
        m.extend([((TK[0], k0), U256::MAX >> 1usize), ((TK[1], k1), U256::MAX >> 1usize)]);
        let a = U256::from(100u8);
        let pow = (0..50).fold(E18, |v, _| v * a / (a - one()));
        let p = Params { a, lr: U256::from(((100f64 / 99.0).ln() * 1e18) as u128), base0: U256::from(3300 * E), pow, bp: one(), cp: U256::from(cp), pool: TRI, k: 0, tk: TK, bk: [Some(k0), Some(k1)] };
        T { s: Mock(m), p, pl: Pool { address: AMM, hub: Address::ZERO, id: B256::ZERO, tokens: TK.to_vec() }, po: U256::from(po) }
    }

    /// Raw-unit rate of band n for pump (crvUSD in) or dump, where the swap enters it or where it ends in it, after the band's
    /// fee: the band's AMM price is cd at its bottom and cu at its top (po^3 / pu^2 and po^3 / pd^2); pump rises, dump falls.
    fn rate(t: &T, n: i64, pump: bool, entry: bool) -> f64 {
        let (a, pu) = (t.p.a, p_up(t.p.lr, t.p.base0, si(n)).unwrap());
        let cd = ud(m(ud(m(t.po, t.po).unwrap(), pu), t.po).unwrap(), pu);
        let cu = ud(m(ud(m(cd, a).unwrap(), a - one()), a).unwrap(), a - one());
        let f = 1.0 - fl(dyn_fee(a, t.po, pu).unwrap().max(U256::from(FEE))) / 1e18;
        let price = fl(if pump == entry { cd } else { cu }) / 1e18;
        let cp = fl(t.p.cp);
        if pump { f / price / cp } else { f * price * cp }
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!(((a - b) / b).abs() <= tol, "{a} vs {b}");
    }

    fn q(t: &T, i: usize, x: U256) -> Option<U256> {
        quote(&t.p, &t.s, &t.pl, i, 1 - i, x)
    }

    fn sp(t: &T, i: usize, x: U256) -> Option<f64> {
        slope(&t.p, &t.s, &t.pl, i, 1 - i, x)
    }

    /// Smallest of 1, 10, 100, ... the pool quotes.
    fn x1(t: &T, i: usize) -> U256 {
        (0..30).map(ten).find(|&x| q(t, i, x).is_some()).expect("some input fills")
    }

    /// calc_out for x: (in, out, rate of the band it ends in, input that band still takes), all in scaled units.
    fn walk(t: &T, i: usize, x: U256) -> (U256, U256, f64, U256) {
        let (po, dr) = limit_p_o(&t.s, AMM, TS, oracle_raw(&t.s, &t.p, TS).unwrap()).unwrap();
        let base = base_price(&t.s, AMM, TS, t.p.base0).unwrap();
        let (pin, pout) = if i == 0 { (t.p.bp, t.p.cp) } else { (t.p.cp, t.p.bp) };
        calc_out(&t.p, &t.s, AMM, base, i == 0, x * pin, po, dr, pin, pout).unwrap()
    }

    /// slope is Some exactly where quote is and bounds every later increment of the exact quote; returns it.
    fn bound(t: &T, i: usize, x: U256) -> Option<f64> {
        let (s, q1) = (sp(t, i, x), q(t, i, x));
        assert_eq!(s.is_some(), q1.is_some(), "x {x}");
        for e in 0..=24 {
            for m in [1u64, 2, 5] {
                let d = ten(e) * U256::from(m);
                if let (Some(q2), Some(s), Some(q1)) = (q(t, i, x + d), s, q1) {
                    let gain = fl(q2.saturating_sub(q1));
                    assert!(gain <= s * (fl(d) + 8.0) * (1.0 + 1e-9) + 8.0, "x {x} d {d}: gain {gain} above slope {s}");
                }
            }
        }
        s
    }

    /// Forward difference over d inputs worth 1e15 outputs, at most 1e20 inputs (`r` = the expected rate): an input unit is worth
    /// up to 3e3 outputs (the fee floors the net input), so rounding stays below 1e-6, the price move (a band holds ~6e24) too.
    fn fd(t: &T, i: usize, x: U256, r: f64) -> f64 {
        let d = U256::from((1e15 / r).min(1e20) as u128 + 1);
        fl(q(t, i, x + d).unwrap() - q(t, i, x).unwrap()) / fl(d)
    }

    /// (A) the active band is empty: the first unit trades in the first band with liquidity, not at the current price.
    #[test]
    fn empty_active_band() {
        for cp in [1u64, 10_000_000_000] {
            let pump = amm(3000 * E, (9, 0, 20), &[(10, 0, Y), (11, 0, Y), (12, 0, Y)], cp);
            let dump = amm(3000 * E, (11, 0, 20), &[(10, X, 0), (9, X, 0), (8, X, 0)], cp);
            for (t, i, first, cur) in [(&pump, 0, 10, 9), (&dump, 1, 10, 11)] {
                let x = x1(t, i);
                let s = bound(t, i, x).unwrap();
                close(s, rate(t, first, i == 0, true), 1e-9);
                close(s, fd(t, i, x, s), 1e-6);
                assert!(s < rate(t, cur, i == 0, true) * 0.999, "{s} not below the current rate");
            }
        }
    }

    /// Active band `n0` (1e6 crvUSD, 300 collateral) and, if `next`, a full band there; bands stop at the active one when it is the last.
    fn two(po: u128, pump: bool, n0: i64, next: Option<i64>) -> T {
        let (lo, hi) = match (next, pump) {
            (Some(_), _) => (0, 99),
            (None, true) => (0, n0),
            (None, false) => (n0, 99),
        };
        let mut bands = vec![(n0, 1_000_000 * E, 300 * E)];
        bands.extend(next.map(|n| if pump { (n, 0, Y) } else { (n, X, 0) }));
        amm(po, (n0, lo, hi), &bands, 1)
    }

    /// (B) the swap uses up the active band exactly: x - 1, x, x + 1 with a liquid neighbour, an empty gap and nothing beyond.
    /// The next band's fee is higher here, so its entry rate is below the end rate of the active band.
    #[test]
    fn band_used_up() {
        for (pump, n0, step) in [(true, 10, 1), (false, 8, -1)] {
            let i = if pump { 0 } else { 1 };
            for (name, next) in [("adjacent", Some(n0 + step)), ("gap", Some(n0 + 2 * step)), ("none", None)] {
                let t = two(3000 * E, pump, n0, next);
                let xs = ten(12) + walk(&t, i, ten(12)).3;
                assert_eq!((walk(&t, i, xs).3, walk(&t, i, xs - one()).3), (U256::ZERO, one()), "{name}: x is where the band is used up");
                let (end, entry) = (rate(&t, n0, pump, false), next.map_or(0.0, |n| rate(&t, n, pump, true)));
                assert!(entry < end * 0.999 || next.is_none());
                for x in [xs - U256::from(2u8), xs - one()] {
                    close(bound(&t, i, x).unwrap(), end, 1e-8);
                }
                match next {
                    Some(_) => {
                        for x in [xs, xs + one(), xs + ten(6)] {
                            close(bound(&t, i, x).unwrap(), entry, 1e-8);
                        }
                        close(sp(&t, i, xs).unwrap(), fd(&t, i, xs, entry), 1e-6);
                    }
                    None => assert_eq!((bound(&t, i, xs), q(&t, i, xs + one())), (Some(0.0), None), "{name}: liquidity ends at x"),
                }
            }
        }
    }

    /// (C) nothing to trade against in the swap direction: quote and slope are None.
    #[test]
    fn no_liquidity() {
        let pump = amm(3000 * E, (9, 0, 20), &[(9, 1_000_000 * E, 0), (10, X, 0)], 1);
        let dump = amm(3000 * E, (9, 0, 20), &[(9, 0, 300 * E), (8, 0, Y), (10, 0, Y)], 1);
        for (t, i) in [(&pump, 0), (&dump, 1)] {
            for e in 0..30 {
                assert_eq!((q(t, i, ten(e)), sp(t, i, ten(e))), (None, None));
            }
        }
    }

    /// The dynamic fee depends on the band: it falls when the swap moves toward the oracle, and the curve is then not concave.
    /// slope must still bound the later marginal rates: the next band's entry rate exceeds the end rate of the active band.
    #[test]
    fn fee_falls_across_bands() {
        for (pump, po, n0, step) in [(true, 2700, 9, 1), (false, 3330, 3, -1)] {
            let i = if pump { 0 } else { 1 };
            let t = two(po * E, pump, n0, Some(n0 + step));
            let (end, entry) = (rate(&t, n0, pump, false), rate(&t, n0 + step, pump, true));
            assert!(entry > end * 1.004, "{entry} not above {end}");
            let entries: Vec<f64> = (0..8).map(|k| rate(&t, n0 + k * step, pump, true)).collect();
            assert!(entries.windows(2).all(|e| e[1] < e[0]), "entry rates must fall: {entries:?}");
            let x = ten(12) + walk(&t, i, ten(12)).3 - one();
            close(walk(&t, i, x).2, end, 1e-8);
            close(bound(&t, i, x).unwrap(), entry, 1e-8);
            let d = ten(12);
            assert!(fl(q(&t, i, x + d).unwrap() - q(&t, i, x).unwrap()) > end * (fl(d) + 8.0) * (1.0 + 1e-9) + 8.0, "the end rate alone would be no bound");
        }
    }
}
