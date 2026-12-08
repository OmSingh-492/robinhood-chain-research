//! EulerSwap hooks (Uniswap V4 beforeSwap-return-delta hook that is itself an EVC operator of an Euler account), exact
//! output of an exact-input swap through the PoolManager, bit-exact. Two Etherscan-verified source generations:
//! v1 ("EulerSwap v1": immutable Params appended to calldata, read with getParams(); curve f/fInverse with Math.mulDiv/sqrt)
//! and v2 (static params appended, dynamic params in hook storage, per-direction fees, minReserves, optional swap hook,
//! saturating curve math). Swap hooks (dynamic params swapHookedOperations != 0) are not ported: quote returns None.
use alloy_primitives::{Address, B256, U256, ruint::Uint, uint};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); `quote` uses it for the EVC operator flag and the EVK vault views
    fn number(&self) -> u64; // L2 block number (what ArbSys.arbBlockNumber() returns)
    fn l1_number(&self) -> u64; // what `block.number` returns inside contracts on Arbitrum (the L1 block)
    fn timestamp(&self) -> u64;
}

/// `address` is the pool's hook, `hub` the PoolManager, `id` the PoolId, `tokens` = [currency0, currency1].
pub struct Pool {
    pub address: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
}

const PM: Address = alloy_primitives::address!("360e68faccca8ca495c1b759fd9eee466db9fb32");
const STORE: U256 = uint!(0xae890085f98619e96ae34ba28d74baa4a4f79785b58fd4afcd3dc0338b79df91_U256);
const STORE2: U256 = uint!(0x10ee9b31f73104ff2cf413742414a498e1f7b56c11cb512bca58a9c50727bb58_U256);
const E18: U256 = uint!(1000000000000000000_U256);
const M112: U256 = U256::from_limbs([u64::MAX, 0xffff_ffff_ffff, 0, 0]);

/// Immutable parts: EVC, vaults, Euler account and (v1) the whole curve; for v2 the curve is read from hook storage per call.
pub struct Params {
    evc: Address,
    sv: [Address; 2],
    bv: [Address; 2],
    acct: Address,
    v1: Option<Curve>,
}

/// Curve parameters in force (v1: immutable; v2: DynamicParams storage). `fee`, `min` are per asset index.
#[derive(Clone)]
struct Curve {
    eq: [U256; 2],
    min: [U256; 2],
    px: U256,
    py: U256,
    cx: U256,
    cy: U256,
    fee: [U256; 2],
    expiration: U256,
    ops: U256,
}

const DYN: U256 = uint!(0xca4da3477ca592c011a91679daaaf19e95f02a3a91537965b17e4113575fb219_U256);

fn w(d: &[u8], i: usize) -> U256 {
    U256::from_be_slice(&d[32 * i..32 * i + 32])
}

fn a(x: U256) -> Address {
    Address::from_slice(&x.to_be_bytes::<32>()[12..])
}

fn muldiv(x: U256, y: U256, d: U256, up: bool) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    let p = x.widening_mul::<256, 4, 512, 8>(y);
    let (q, r) = (p / Uint::<512, 8>::from(d), p % Uint::<512, 8>::from(d));
    if q.bit_len() > 256 {
        return None;
    }
    let q = U256::from_limbs(q.as_limbs()[..4].try_into().unwrap());
    if up && !r.is_zero() { q.checked_add(U256::ONE) } else { Some(q) }
}

fn ceil_div(x: U256, y: U256) -> Option<U256> {
    if y.is_zero() { None } else if x.is_zero() { Some(x) } else { Some((x - U256::ONE) / y + U256::ONE) }
}

fn sqrt_up(x: U256) -> U256 {
    let r = x.root(2);
    if r * r < x { r + U256::ONE } else { r }
}

/// CurveLib.f: y on the curve for x <= x0 (unchecked arithmetic, reverts on mulDiv overflow, > uint248 or division by zero).
fn f(x: U256, px: U256, py: U256, x0: U256, y0: U256, c: U256) -> Option<U256> {
    let v = muldiv(px.wrapping_mul(x0.wrapping_sub(x)), c.wrapping_mul(x).wrapping_add((E18.wrapping_sub(c)).wrapping_mul(x0)), x.wrapping_mul(E18), true)?;
    if v > (U256::ONE << 248usize) - U256::ONE {
        return None;
    }
    Some(y0.wrapping_add(v.wrapping_add(py.wrapping_sub(U256::ONE)) / py))
}

fn bits(mut x: U256) -> u32 {
    let mut b = 0;
    while !x.is_zero() {
        x >>= 1usize;
        b += 1;
    }
    b
}

/// CurveLib.fInverse (y > y0 guaranteed by the caller).
fn f_inv(y: U256, px: U256, py: U256, x0: U256, y0: U256, c: U256) -> Option<U256> {
    let term1 = muldiv(py.wrapping_mul(E18), y - y0, px, true)?;
    let term2 = (c + c).wrapping_sub(E18).wrapping_mul(x0); // two's complement int256
    let diff = term1.wrapping_sub(term2);
    let neg_diff = diff.bit(255);
    let abs = if neg_diff { diff.wrapping_neg() } else { diff };
    let b_neg = neg_diff; // B = diff / 1e18 truncating toward zero, sign kept
    let abs_b = abs / E18;
    let b_pos = !b_neg && !abs_b.is_zero();
    let cc = muldiv(E18 - c, x0.wrapping_mul(x0), E18, true)?;
    let four_ac = muldiv(U256::from(4u8) * c, cc, E18, true)?;
    let sqrt = if abs_b < uint!(1000000000000000000000000000000000000_U256) {
        sqrt_up(abs_b.wrapping_mul(abs_b).wrapping_add(four_ac))
    } else {
        let bt = bits(abs_b);
        let scale = if bt > 128 { U256::ONE << (bt - 128) as usize } else { U256::ONE };
        let sq = muldiv(abs_b / scale, abs_b, scale, true)?;
        sqrt_up(sq.wrapping_add(four_ac / (scale * scale))).wrapping_mul(scale)
    };
    let x = if !b_pos {
        muldiv(abs_b.wrapping_add(sqrt), E18, c + c, true)?.wrapping_add(U256::ONE)
    } else {
        ceil_div(cc + cc, abs_b.wrapping_add(sqrt))?.wrapping_add(U256::ONE)
    };
    Some(if x >= x0 { x0 } else { x })
}

fn m(x: U256) -> U256 {
    x & M112
}

fn sat_sub(x: u32, y: u32) -> u32 {
    x.saturating_sub(y)
}

/// (a*b) >> s truncated to 256 bits (FullMath.unsafeMulShift), optionally rounded up (unsafeMulShiftUp).
fn mul_shift(a: U256, b: U256, s: usize, up: bool) -> U256 {
    let p = a.widening_mul::<256, 4, 512, 8>(b);
    let r = U256::from_limbs((p >> s).as_limbs()[..4].try_into().unwrap());
    let low = p & ((Uint::<512, 8>::ONE << s) - Uint::<512, 8>::ONE);
    if up && !low.is_zero() { r.wrapping_add(U256::ONE) } else { r }
}

/// v2 CurveLib.f: saturating, returns U256::MAX instead of reverting when the result exceeds uint112.
fn f2(x: U256, px: U256, py: U256, x0: U256, y0: U256, c: U256) -> U256 {
    let out = if c == E18 {
        let n = x0.wrapping_sub(x).wrapping_mul(px);
        y0.wrapping_add(n / py + U256::from(!(n % py).is_zero() as u8))
    } else {
        let a = px.wrapping_mul(x0.wrapping_sub(x));
        let b = c.wrapping_mul(x).wrapping_add(E18.wrapping_sub(c).wrapping_mul(x0));
        let d = E18.wrapping_mul(x).wrapping_mul(py);
        let v = muldiv(a, b, d, true).unwrap_or(U256::MAX);
        y0.saturating_add(v)
    };
    if out > M112 { U256::MAX } else { out }
}

/// v2 CurveLib.fInverse (unchecked 256-bit arithmetic, shifted square root).
fn f_inv2(y: U256, px: U256, py: U256, x0: U256, y0: U256, cx: U256) -> U256 {
    let t1 = E18.wrapping_mul(y.wrapping_sub(y0).wrapping_mul(py).wrapping_add(x0.wrapping_mul(px)));
    let t2 = (cx << 1usize).wrapping_mul(x0).wrapping_mul(px);
    let (sign, diff) = if t1 < t2 { (true, t2 - t1) } else { (false, t1 - t2) };
    let abs_b = (diff / px).wrapping_add(U256::from((sign && !(diff % px).is_zero()) as u8));
    let shift = sat_sub(bits(abs_b), 127).max(sat_sub(bits(x0.wrapping_mul(uint!(3814697265625_U256))), 109)) as usize;
    let ts = shift << 1;
    let k = cx.wrapping_mul(E18.wrapping_sub(cx)) << 2usize;
    let xx = x0.wrapping_mul(x0);
    let x = if sign {
        let disc = mul_shift(abs_b, abs_b, ts, true).wrapping_add(mul_shift(k, xx, ts, true));
        let sq = sqrt_up(disc) << shift;
        let n = abs_b.wrapping_add(sq);
        let d = cx << 1usize;
        if d.is_zero() { U256::ZERO } else { n / d + U256::from(!(n % d).is_zero() as u8) }
    } else {
        let disc = mul_shift(abs_b, abs_b, ts, false).wrapping_add(mul_shift(k, xx, ts, false));
        let sq = disc.root(2) << shift;
        let d = abs_b.wrapping_add(sq);
        let a = E18.wrapping_sub(cx) << 1usize;
        if d.is_zero() {
            U256::ZERO
        } else {
            let p = a.widening_mul::<256, 4, 512, 8>(xx);
            let (q, r) = (p / Uint::<512, 8>::from(d), p % Uint::<512, 8>::from(d));
            U256::from_limbs(q.as_limbs()[..4].try_into().unwrap()).wrapping_add(U256::from(!r.is_zero() as u8))
        }
    };
    if x > x0 { x.wrapping_sub(U256::ONE) } else { x }
}

fn call1(s: &dyn State, to: Address, sel: [u8; 4], args: &[U256]) -> Option<U256> {
    let mut d = sel.to_vec();
    for x in args {
        d.extend(x.to_be_bytes::<32>());
    }
    let r = s.call(to, &d)?;
    (r.len() >= 32).then(|| w(&r, 0))
}

fn u(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

/// Learned once per pool. v1: getParams() (curve included). v2: getStaticParams(). None for any other hook.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.hub != PM || p.tokens.len() != 2 {
        return None;
    }
    let evc = a(w(&s.call(p.address, &[0xa7, 0x03, 0x54, 0xa1])?, 0));
    if let Some(d) = s.call(p.address, &[0x5e, 0x61, 0x5a, 0x6b]).filter(|d| d.len() == 32 * 12) {
        let g = |i| w(&d, i);
        let c = Curve { eq: [g(3), g(4)], min: [U256::ZERO; 2], px: g(5), py: g(6), cx: g(7), cy: g(8), fee: [g(9); 2], expiration: U256::ZERO, ops: U256::ZERO };
        return Some(Params { evc, sv: [a(g(0)), a(g(1))], bv: [Address::ZERO; 2], acct: a(g(2)), v1: Some(c) });
    }
    let d = s.call(p.address, &[0x74, 0xe7, 0x50, 0xbb]).filter(|d| d.len() == 32 * 6)?;
    let g = |i| a(w(&d, i));
    Some(Params { evc, sv: [g(0), g(1)], bv: [g(2), g(3)], acct: g(4), v1: None })
}

/// v2 DynamicParams from hook storage (5 slots); v1: the immutable curve.
fn curve(p: &Params, s: &dyn State, h: Address) -> Curve {
    if let Some(c) = &p.v1 {
        return c.clone();
    }
    let r = |k: usize| s.slot(h, B256::from(DYN + U256::from(k)));
    let (s0, s1, s2, s3) = (r(0), r(1), r(2), r(3));
    let b = |x: U256, o: usize, n: usize| (x >> o) & (U256::MAX >> (256 - n));
    Curve {
        eq: [b(s0, 0, 112), b(s0, 112, 112)],
        min: [b(s1, 0, 112), b(s1, 112, 112)],
        px: b(s2, 0, 80),
        py: b(s2, 80, 80),
        cx: b(s2, 160, 64),
        cy: b(s3, 0, 64),
        fee: [b(s3, 64, 64), b(s3, 128, 64)],
        expiration: b(s3, 192, 40),
        ops: b(s3, 232, 8),
    }
}

fn rd(p: &Params, s: &dyn State, h: Address) -> U256 {
    s.slot(h, B256::from(if p.v1.is_some() { STORE } else { STORE2 }))
}

fn supplied(p: &Params, s: &dyn State, k: usize) -> Option<U256> {
    let sh = call1(s, p.sv[k], [0x70, 0xa0, 0x82, 0x31], &[u(p.acct)])?;
    if sh.is_zero() { Some(sh) } else { call1(s, p.sv[k], [0x07, 0xa2, 0xd1, 0x3a], &[sh]) }
}

fn decode_cap(enc: U256) -> U256 {
    if enc.is_zero() { U256::MAX } else { U256::from(10u8).wrapping_pow(enc & U256::from(63u8)).wrapping_mul(enc >> 6usize) / U256::from(100u8) }
}

/// QuoteLib.findCurvePoint for v2 (all four branches); `i0` = asset 0 is the input.
fn find2(c: &Curve, r: [U256; 2], amount: U256, exact_in: bool, i0: bool) -> U256 {
    let (px, py, x0, y0, cx, cy) = (c.px, c.py, c.eq[0], c.eq[1], c.cx, c.cy);
    let g0 = |xn: U256| if xn <= x0 { f2(xn, px, py, x0, y0, cx) } else { f_inv2(xn, py, px, y0, x0, cy) };
    let g1 = |yn: U256| if yn <= y0 { f2(yn, py, px, y0, x0, cy) } else { f_inv2(yn, px, py, x0, y0, cx) };
    let sub = |a: U256, b: U256| if a > b { a - b } else { U256::ZERO };
    match (exact_in, i0) {
        (true, true) => sub(r[1], g0(r[0] + amount)),
        (true, false) => sub(r[0], g1(r[1] + amount)),
        (false, true) => if r[1] <= amount { U256::MAX } else { sub(g1(r[1] - amount), r[0]) },
        (false, false) => if r[0] <= amount { U256::MAX } else { sub(g0(r[0] - amount), r[1]) },
    }
}

struct Lim {
    r: [U256; 2],
    inl: U256,
    out: U256,
}

/// QuoteLib.calcLimits for input asset index `i` (v1 and v2).
fn limits(p: &Params, s: &dyn State, pool: &Pool, c: &Curve, i: usize) -> Option<Lim> {
    let sv = rd(p, s, pool.address);
    let r = [m(sv), m(sv >> 112usize)];
    let (j, me) = (1 - i, u(p.acct));
    let v2 = p.v1.is_none();
    let mut inl = M112;
    let mut out = M112;
    let mut md = call1(s, p.sv[i], [0x40, 0x2d, 0x26, 0x7d], &[me])?;
    if !v2 {
        md = md.checked_add(call1(s, p.sv[i], [0xd2, 0x83, 0xe7, 0x5f], &[me])?)?;
    } else if !p.bv[i].is_zero() {
        md = md.checked_add(call1(s, p.bv[i], [0xd2, 0x83, 0xe7, 0x5f], &[me])?)?;
    }
    inl = inl.min(md);
    out = out.min(if v2 { r[j].checked_sub(c.min[j])? } else { r[j] });
    let vo = p.sv[j];
    if !v2 {
        out = out.min(call1(s, vo, [0x96, 0x1b, 0xe3, 0x91], &[])?);
        let enc = w(&s.call(vo, &[0x18, 0xe2, 0x2d, 0x98])?, 1) & U256::from(0xffffu32);
        let tb = call1(s, vo, [0x47, 0xbd, 0x37, 0x18], &[])?;
        let cap = decode_cap(enc);
        let mut mw = if tb > cap { U256::ZERO } else { cap - tb };
        if mw < out {
            mw = mw.checked_add(supplied(p, s, j)?)?;
            out = out.min(mw);
        }
    } else {
        let bo = p.bv[j];
        let bal = supplied(p, s, j)?;
        let cash = call1(s, vo, [0x96, 0x1b, 0xe3, 0x91], &[])?;
        if bal > cash || vo == bo {
            out = out.min(cash);
        } else {
            let mut cl = bal;
            if !bo.is_zero() {
                cl = cl.checked_add(call1(s, bo, [0x96, 0x1b, 0xe3, 0x91], &[])?)?;
            }
            out = out.min(cl);
        }
        if !bo.is_zero() {
            let cap = decode_cap(w(&s.call(bo, &[0x18, 0xe2, 0x2d, 0x98])?, 1) & U256::from(0xffffu32));
            if cap != U256::MAX {
                let tb = call1(s, bo, [0x47, 0xbd, 0x37, 0x18], &[])?;
                out = out.min(bal.checked_add(if tb > cap { U256::ZERO } else { cap - tb })?);
            }
        }
        let fee = c.fee[i];
        let i0 = i == 0;
        let inl2 = find2(c, r, out, false, i0);
        if inl2 <= M112 {
            if inl2 < inl {
                inl = inl2 * E18 / (E18 - fee);
            }
        } else {
            let out2 = find2(c, r, inl * (E18 - fee) / E18, true, i0);
            if out2 < out {
                out = out2;
                let inl3 = find2(c, r, out, false, i0).checked_mul(E18)? / (E18 - fee);
                if inl3 < inl {
                    inl = inl3;
                }
            }
        }
    }
    Some(Lim { r, inl, out })
}

fn authorized(p: &Params, s: &dyn State, h: Address) -> Option<bool> {
    Some(!call1(s, p.evc, [0x16, 0x47, 0x29, 0x2a], &[u(p.acct), u(h)])?.is_zero())
}

/// (output, new reserve of the output asset, new reserve of the input asset) or None if the swap reverts.
fn eval(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, gate: bool) -> Option<(U256, U256, U256)> {
    if i > 1 || j > 1 || i == j || x.is_zero() || pool.hub != PM || x > M112 {
        return None;
    }
    let sv = rd(p, s, pool.address);
    if (sv >> 224usize) != U256::ONE || !authorized(p, s, pool.address)? {
        return None;
    }
    let c = curve(p, s, pool.address);
    let v2 = p.v1.is_none();
    if v2 {
        // swap hooks (getFee / beforeSwap / afterSwap targets) are arbitrary contracts: not modelled
        if !c.ops.is_zero() || (!c.expiration.is_zero() && c.expiration <= U256::from(s.timestamp())) || c.fee[i] >= E18 {
            return None;
        }
    }
    // poolManager.take(input, hook, x) pays x from the PoolManager's own balance of the input token
    let held = if pool.tokens[i].is_zero() { s.balance(PM) } else { call1(s, pool.tokens[i], [0x70, 0xa0, 0x82, 0x31], &[u(PM)])? };
    if x > held {
        return None;
    }
    let xin = x - x * c.fee[i] / E18;
    let l = limits(p, s, pool, &c, i)?;
    let (r_in, r_out) = (l.r[i], l.r[j]);
    let (pi, pj, ci, cj) = if i == 0 { (c.px, c.py, c.cx, c.cy) } else { (c.py, c.px, c.cy, c.cx) };
    let (e_in, e_out) = (c.eq[i], c.eq[j]);
    let n_in = r_in + xin;
    let n_out = match (v2, n_in <= e_in) {
        (false, true) => f(n_in, pi, pj, e_in, e_out, ci)?,
        (false, false) => f_inv(n_in, pj, pi, e_out, e_in, cj)?,
        (true, true) => f2(n_in, pi, pj, e_in, e_out, ci),
        (true, false) => f_inv2(n_in, pj, pi, e_out, e_in, cj),
    };
    let out = if r_out > n_out { r_out - n_out } else { U256::ZERO };
    if xin > l.inl || out > l.out || (gate && out > supplied(p, s, j)?) {
        return None;
    }
    let (n0, n1) = if i == 0 { (n_in, r_out - out) } else { (r_out - out, n_in) };
    verify(&c, v2, n0, n1).then_some((out, r_out - out, n_in))
}

fn verify(c: &Curve, v2: bool, n0: U256, n1: U256) -> bool {
    if n0 > M112 || n1 > M112 || (v2 && (n0 < c.min[0] || n1 < c.min[1])) {
        return false;
    }
    let ff = |x, px, py, x0, y0, cc| if v2 { Some(f2(x, px, py, x0, y0, cc)) } else { f(x, px, py, x0, y0, cc) };
    if n0 >= c.eq[0] {
        if n1 >= c.eq[1] {
            return true;
        }
        ff(n1, c.py, c.px, c.eq[1], c.eq[0], c.cy).is_some_and(|v| n0 >= v)
    } else {
        if n1 < c.eq[1] {
            return false;
        }
        ff(n0, c.px, c.py, c.eq[0], c.eq[1], c.cx).is_some_and(|v| n1 >= v)
    }
}

/// Upper bound on the token `j` any exact-input swap can pay out now (either direction, any size): QuoteLib.computeQuote
/// requires quote <= outLimit, where outLimit = min(uint112 max, the pool's virtual reserve of j (minus minReserve in v2),
/// the j vault's cash, the borrow-cap room plus the account's supply there, and in v2 the curve-implied limit), so every
/// payout is bounded by it. The hook pays only through the vaults, nothing else can be paid. Costs the vault views of `quote`.
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    if j > 1 || pool.hub != PM {
        return None;
    }
    let c = curve(p, s, pool.address);
    Some(limits(p, s, pool, &c, 1 - j)?.out)
}

/// Most of token j a swap can pay by withdrawing the account's supply alone (no borrow): min(cap, supply). Beyond it the
/// hook borrows from the vault and the EVC account-health check (oracle prices, E_AccountLiquidity) decides: not modelled,
/// `quote` returns None there.
pub fn free(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    Some(cap(p, s, pool, j)?.min(supplied(p, s, j)?))
}

/// True if the Euler account has a controller (debt) enabled: then every withdraw/deposit/borrow of a swap is followed by the EVC
/// account-health check (oracle prices, E_AccountLiquidity), which `quote` does not model; a swap can revert on it in any direction.
pub fn indebted(p: &Params, s: &dyn State) -> Option<bool> {
    let r = s.call(p.evc, &[&[0xfd, 0x60, 0x46, 0xd7][..], &u(p.acct).to_be_bytes::<32>()].concat())?;
    Some(r.len() >= 64 && !w(&r, 1).is_zero())
}

/// Halted: the hook is locked (status != 1), the operator is no longer installed on the account, or (v2) the curve has
/// expired. Arbitrary swap hooks are unsupported, not evidence that real swaps fail; an unknown authorization is
/// likewise not a rejection proof.
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    let c = curve(p, s, pool.address);
    if p.v1.is_none() && !c.ops.is_zero() { return false; }
    if (rd(p, s, pool.address) >> 224usize) != U256::ONE { return true; }
    match authorized(p, s, pool.address) {
        None => false,
        Some(false) => true,
        Some(true) => p.v1.is_none() && !c.expiration.is_zero() && c.expiration <= U256::from(s.timestamp()),
    }
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// Exact output of tokens[i] -> tokens[j] for exact input `x`; None if the swap would revert (operator missing, hook locked,
/// expired, limits, curve violation, PoolManager short of the input token) or would borrow (see `free`) or has a swap hook.
/// Reads: hook slots STORE (reserves, status) and, v2, the 5 DynamicParams slots; calls: EVC.isAccountOperatorAuthorized,
/// ERC20.balanceOf(PoolManager), and the EVK vault views the hook itself calls (maxDeposit, debtOf, cash, caps, totalBorrows,
/// balanceOf, convertToAssets). Not modelled: vault-internal reverts beyond those views, health check when borrowing.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, true).map(|r| r.0)
}

/// `quote` without the borrow gate: the exact output if the swap does not revert; when it must borrow from the vault (output above
/// `free`) the account-health check can still revert it and is not modelled.
pub fn quote_borrow(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    eval(p, s, pool, i, j, x, false).map(|r| r.0)
}

/// Marginal rate d(out)/d(in) just after swapping x: (1 - fee) * |dy/dx| of the continuous curve at the new reserves.
/// Curve y = y0 + (px/py)(x0-x)(c + (1-c)x0/x) for x <= x0 has dy/dx = -(px/py)(c + (1-c)(x0/x)^2); beyond x0 the mirror curve.
/// Both rates fall as x grows and agree at x0 (px/py), and the fee factor is constant, so the output is concave in the input
/// and the rate after x is the supremum of all later rates (rounding noise of one unit aside).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let (_, n_out, n_in) = eval(p, s, pool, i, j, x, false)?;
    let c = curve(p, s, pool.address);
    let (pi, pj, ci, cj) = if i == 0 { (c.px, c.py, c.cx, c.cy) } else { (c.py, c.px, c.cy, c.cx) };
    let one = |k: U256, e: U256, r: U256| fl(k) / 1e18 + (1.0 - fl(k) / 1e18) * (fl(e) / fl(r)).powi(2);
    let rate = if n_in <= c.eq[i] { fl(pi) / fl(pj) * one(ci, c.eq[i], n_in) } else { fl(pi) / fl(pj) / one(cj, c.eq[j], n_out) };
    Some(rate * (1.0 - fl(c.fee[i]) / 1e18))
}

#[cfg(test)]
mod halt_tests {
    use super::*;

    struct Mock { ops: u8, expiration: u64, status: u64, authorized: Option<bool> }
    impl State for Mock {
        fn slot(&self, _: Address, key: B256) -> U256 {
            if key == B256::from(STORE2) { U256::from(self.status) << 224usize }
            else if key == B256::from(DYN + U256::from(3u8)) {
                (U256::from(self.ops) << 232usize) | (U256::from(self.expiration) << 192usize)
            } else { U256::ZERO }
        }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> {
            self.authorized.map(|yes| U256::from(yes as u8).to_be_bytes::<32>().to_vec())
        }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 1000 }
    }

    #[test]
    fn unsupported_hook_and_unknown_authorization_are_not_halt_proofs() {
        let p = Params { evc: Address::ZERO, sv: [Address::ZERO; 2], bv: [Address::ZERO; 2], acct: Address::ZERO, v1: None };
        let pool = Pool { address: Address::with_last_byte(1), hub: PM, id: B256::ZERO, tokens: vec![] };
        let mut state = Mock { ops: 1, expiration: 0, status: 1, authorized: Some(true) };
        assert!(!halted(&p, &state, &pool));
        // No assumptions about arbitrary hook behavior, even with another modeled rejection condition.
        state.expiration = 999;
        assert!(!halted(&p, &state, &pool));
        state.ops = 0;
        assert!(halted(&p, &state, &pool));
        state.expiration = 0;
        state.authorized = None;
        assert!(!halted(&p, &state, &pool));
        state.authorized = Some(false);
        assert!(halted(&p, &state, &pool));
        state.authorized = None;
        state.status = 0;
        assert!(halted(&p, &state, &pool));
    }
}
