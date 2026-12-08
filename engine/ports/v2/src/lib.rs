use alloy_primitives::{keccak256, Address, B256, U256};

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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { Camelot, Aegis, Lizard, Solunea, Pair13, Pair13b, Pair22, Pool19, Gen }

/// Gen layout: reserves at slot rs (two slots, or one uint112 pair when packed) and where the fee comes from.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Lay { rs: u64, packed: bool, src: Src }
/// Fee source: a pool slot, a factory slot (slot, form) or a constant learned from getAmountOut (immutable or in code).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Src { Pool(u64, Form), Fac(u64, Form), Const(Fee) }
#[derive(Clone, Copy, PartialEq, Debug)]
enum Form { Div, Bps, Ppm, Uni(u64) }

pub struct Params { kind: Kind, t: [Address; 2], d: [U256; 2], stable: bool, fac: Address, lay: Lay }

impl Params {
    /// A stable-curve pair (x^3 y + y^3 x), not constant product.
    pub fn stable(&self) -> bool {
        self.stable
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fee { Dir(U256), Div(U256), Bps(U256), Ppm(U256), Uni(U256, u64) }

impl Form {
    fn fee(self, v: U256) -> Fee { match self { Form::Div => Fee::Div(v), Form::Bps => Fee::Bps(v), Form::Ppm => Fee::Ppm(v), Form::Uni(d) => Fee::Uni(v, d) } }
}

#[derive(Clone, Copy)]
struct Ctx { kind: Kind, r: [U256; 2], d: [U256; 2], fee: Fee, stable: bool, tin0: bool }

/// Fee as (f, D) when the pair uses the Uniswap form x*(D-f)*ro / (ri*D + x*(D-f)).
fn uni(f: Fee) -> Option<(U256, U256)> {
    match f { Fee::Dir(f) => Some((f, u(100_000))), Fee::Uni(f, d) => Some((f, u(d))), _ => None }
}

/// Checked (Solidity 0.8 / SafeMath) or wrapping (plain Solidity 0.5 CamelotPair) arithmetic.
#[derive(Clone, Copy)]
struct Ar(bool);

impl Ar {
    fn m(self, a: U256, b: U256) -> Option<U256> { if self.0 { a.checked_mul(b) } else { Some(a.wrapping_mul(b)) } }
    fn a(self, a: U256, b: U256) -> Option<U256> { if self.0 { a.checked_add(b) } else { Some(a.wrapping_add(b)) } }
    fn s(self, a: U256, b: U256) -> Option<U256> { if self.0 { a.checked_sub(b) } else { Some(a.wrapping_sub(b)) } }
}

fn u(x: u64) -> U256 { U256::from(x) }
fn e18() -> U256 { u(1_000_000_000_000_000_000) }
fn dv(a: U256, b: U256) -> Option<U256> { a.checked_div(b) }
fn key(n: u64) -> B256 { B256::from(U256::from(n).to_be_bytes::<32>()) }
fn mkey(a: Address, base: u64) -> B256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[32..].copy_from_slice(&U256::from(base).to_be_bytes::<32>());
    keccak256(b)
}
fn addr_of(v: U256) -> Address { Address::from_word(B256::from(v.to_be_bytes::<32>())) }
fn f13() -> Address { "0xce9240869391928253ed9cc9bcb8cb98cb5b0722".parse().unwrap() }
fn cv(s: &dyn State, a: Address, sig: &str, args: &[u8]) -> Option<Vec<u8>> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    d.extend_from_slice(args);
    s.call(a, &d)
}
fn word(d: &[u8], i: usize) -> Option<U256> { d.get(32 * i..32 * i + 32).map(U256::from_be_slice) }
fn word_addr(d: &[u8], i: usize) -> Option<Address> { d.get(32 * i + 12..32 * i + 32).map(Address::from_slice) }

/// Learned once per pool: token order, decimals (or precision multipliers), stable flag, factory when needed.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let t = [word_addr(&cv(s, a, "token0()", &[])?, 0)?, word_addr(&cv(s, a, "token1()", &[])?, 0)?];
    if p.tokens.len() != 2 || !(p.tokens[0] == t[0] && p.tokens[1] == t[1] || p.tokens[0] == t[1] && p.tokens[1] == t[0]) {
        return None;
    }
    let has = |sig: &str| cv(s, a, sig, &[]).is_some();
    let (kind, d, stable, fac) = if has("token0FeePercent()") {
        let name = String::from_utf8_lossy(&cv(s, a, "name()", &[])?).into_owned();
        let kind = if name.contains("Aegis") { Kind::Aegis } else { Kind::Camelot };
        let d = [word(&cv(s, a, "precisionMultiplier0()", &[])?, 0)?, word(&cv(s, a, "precisionMultiplier1()", &[])?, 0)?];
        (kind, d, false, Address::ZERO)
    } else {
        let Some(m) = cv(s, a, "metadata()", &[]) else { return layout(s, p, t) };
        let (d, stable) = ([word(&m, 0)?, word(&m, 1)?], !word(&m, 4)?.is_zero());
        let fits = |rs: u64| s.slot(a, key(rs)) == word(&m, 2).unwrap_or_default() && s.slot(a, key(rs + 1)) == word(&m, 3).unwrap_or_default();
        if has("swapFee()") {
            let (kind, rs) = if has("treasuryFee()") { (Kind::Solunea, 10) } else if has("treasury()") { (Kind::Lizard, 9) } else { (Kind::Pair13b, 9) };
            if !fits(rs) {
                return layout(s, p, t);
            }
            (kind, d, stable, Address::ZERO)
        } else if has("poolFees()") {
            (Kind::Pool19, d, stable, addr_of(s.slot(a, key(16))))
        } else if has("feeSplit()") {
            // (the 0.8.22 Pair's reserves in slots 16 and 17; a later Pair packs them with its own fee: the generic layout)
            if !fits(16) {
                return layout(s, p, t);
            }
            (Kind::Pair22, d, stable, addr_of(s.slot(a, key(12))))
        } else if has("isStable()") {
            let f = f13();
            let mut q = [0u8; 32];
            q[12..].copy_from_slice(a.as_slice());
            if cv(s, f, "isPair(address)", &q)?.last() != Some(&1) {
                return layout(s, p, t);
            }
            (Kind::Pair13, d, stable, f)
        } else {
            return layout(s, p, t);
        }
    };
    Some(Params { kind, t, d, stable, fac, lay: Lay { rs: 0, packed: false, src: Src::Const(Fee::Bps(U256::ZERO)) } })
}

/// Solidly/V2 forks whose fee is not behind a known getter. Reserves are found by scanning the pool slots (two slots, or
/// one packed uint112 pair); the fee by the known layouts, then every pool and factory slot in each form, then a constant
/// (immutable or in code) searched over common values. Accepted only when the model equals the pair's own getAmountOut at
/// two sizes in both directions, so a pair of another layout is never taken.
fn layout(s: &dyn State, p: &Pool, t: [Address; 2]) -> Option<Params> {
    let a = p.address;
    let (d, stable, r) = if let Some(m) = cv(s, a, "metadata()", &[]) {
        ([word(&m, 0)?, word(&m, 1)?], !word(&m, 4)?.is_zero(), [word(&m, 2)?, word(&m, 3)?])
    } else {
        let g = cv(s, a, "getReserves()", &[])?;
        let st = cv(s, a, "stable()", &[]).and_then(|v| word(&v, 0)).is_some_and(|w| !w.is_zero());
        if st {
            return None;
        }
        ([e18(); 2], false, [word(&g, 0)?, word(&g, 1)?])
    };
    if r.iter().any(|v| v.is_zero()) {
        return None;
    }
    let fac = cv(s, a, "factory()", &[]).and_then(|v| word_addr(&v, 0)).unwrap_or_default();
    let pool = Pool { address: a, hub: p.hub, id: p.id, tokens: t.to_vec() };
    let mut obs = vec![];
    for i in 0..2 {
        for (div, add) in [(100_000u64, 7u64), (997, 3), (100, 1), (30, 0), (1_000_000, 1), (1, 0), (1, 1), (1, 2), (1, 3)] {
            let x = (r[i] / u(div) + u(add) + [U256::ZERO, r[i] * u(2), r[i] * u(1000) + u(13), r[i] * u(100_000) + u(7)][if div == 1 { add as usize } else { 0 }]).max(u(1));
            let mut arg = x.to_be_bytes::<32>().to_vec();
            arg.extend_from_slice(&[0u8; 12]);
            arg.extend_from_slice(t[i].as_slice());
            // an input the pair itself rejects (e.g. beyond its uint112 range) says nothing about the fee
            if let Some(want) = cv(s, a, "getAmountOut(uint256,address)", &arg).and_then(|v| word(&v, 0)) {
                obs.push((i, x, want));
            }
        }
    }
    if obs.iter().filter(|o| !o.2.is_zero()).count() < 6 {
        return None;
    }
    let mask = (U256::from(1u8) << 224usize) - U256::from(1u8);
    let packed = (r[0] | (r[1] << 112usize)) & mask;
    let rss: Vec<(u64, bool)> = (0..40).filter_map(|k| {
        let v = s.slot(a, key(k));
        if v == r[0] && s.slot(a, key(k + 1)) == r[1] { Some((k, false)) } else if v & mask == packed { Some((k, true)) } else { None }
    }).collect();
    // (a pair whose getAmountOut returns one unit under its swap's maximum, for safety, is fitted on that maximum: the
    // engine's exactness test against our own execution decides the unit)
    let fits = |q: &Params| {
        obs.iter().all(|&(i, x, want)| ctx(q, s, &pool, i, 1 - i).and_then(|c| out(&c, x)).filter(|y| !y.is_zero()).is_some_and(|y| !want.is_zero() && (y == want || y == want + U256::from(1u8))))
    };
    let mk = |lay: Lay| Params { kind: Kind::Gen, t, d, stable, fac, lay };
    let priors = [(9, Src::Pool(7, Form::Div)), (17, Src::Pool(4, Form::Ppm)), (20, Src::Pool(17, Form::Ppm))];
    for &(rs, packed) in &rss {
        if let Some(&(_, src)) = priors.iter().find(|(r, _)| *r == rs && !packed) {
            let q = mk(Lay { rs, packed, src });
            if fits(&q) {
                return Some(q);
            }
        }
    }
    let uni = [1000u64, 10_000, 100_000, 1_000_000];
    // the pair's or factory's own fee getter is authoritative: a storage slot holding that value, else a constant
    let mut got: Vec<(U256, bool)> = vec![];
    for (to, sg, arg) in [(a, "fee()", None), (a, "swapFee()", None), (a, "getFee()", None), (fac, "getFee(bool)", Some(stable)), (fac, "fee(bool)", Some(stable))] {
        let mut b = [0u8; 32];
        b[31] = arg.unwrap_or(false) as u8;
        if let Some(v) = cv(s, to, sg, if arg.is_some() { &b } else { &[] }).and_then(|v| word(&v, 0)) {
            if !v.is_zero() && v <= u(10_000_000) && !got.contains(&(v, to == a)) {
                got.push((v, to == a));
            }
        }
    }
    for (v, on_pool) in got {
        for &(rs, packed) in &rss {
            for f in [Form::Bps, Form::Ppm, Form::Div].into_iter().chain(uni.into_iter().map(Form::Uni)).filter(|f| !(stable && matches!(f, Form::Uni(_)))) {
                let hit = |ad: Address| (0..40u64).find(|&k| s.slot(ad, key(k)) == v && (ad != a || k != rs && (k != rs + 1 || packed)));
                // a pool getter may read an immutable (a factory slot of the same value is a coincidence), a factory getter its own slot
                let srcs = [on_pool.then(|| hit(a).map(|k| Src::Pool(k, f))).flatten(), (!on_pool && !fac.is_zero()).then(|| hit(fac).map(|k| Src::Fac(k, f))).flatten(), Some(Src::Const(f.fee(v)))];
                for src in srcs.into_iter().flatten() {
                    let q = mk(Lay { rs, packed, src });
                    if fits(&q) {
                        return Some(q);
                    }
                }
            }
        }
    }
    let forms = [Form::Bps, Form::Ppm, Form::Div].into_iter().chain(uni.into_iter().map(Form::Uni)).filter(|f| !(stable && matches!(f, Form::Uni(_))));
    let forms: Vec<Form> = forms.collect();
    for &(rs, packed) in &rss {
        for fo in [false, true] {
            if fo && fac.is_zero() {
                continue;
            }
            for k in 0..40u64 {
                let v = s.slot(if fo { fac } else { a }, key(k));
                if v.is_zero() || v > u(10_000_000) || !fo && (k == rs || k == rs + 1 && !packed) {
                    continue;
                }
                for &f in &forms {
                    let q = mk(Lay { rs, packed, src: if fo { Src::Fac(k, f) } else { Src::Pool(k, f) } });
                    if fits(&q) {
                        return Some(q);
                    }
                }
            }
        }
        let consts = (0..=1000u64).map(|b| Fee::Bps(u(b)))
            .chain((1..=300u64).map(|b| Fee::Uni(u(b), 10_000)))
            .chain((1..=30).map(|b| Fee::Uni(u(b), 1000)))
            .chain((1..=30_000u64).map(|b| Fee::Ppm(u(b))))
            .chain((1..=300u64).map(|b| Fee::Uni(u(b), 100_000)))
            .filter(|f| !(stable && matches!(f, Fee::Uni(..))));
        for f in consts {
            let q = mk(Lay { rs, packed, src: Src::Const(f) });
            if fits(&q) {
                return Some(q);
            }
        }
    }
    None
}

fn ctx(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Ctx> {
    let (ti, tj) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ti == tj || !p.t.contains(&ti) || !p.t.contains(&tj) {
        return None;
    }
    let (a, tin0) = (pool.address, ti == p.t[0]);
    let sl = |n: u64| s.slot(a, key(n));
    let (r, fee, stable) = match p.kind {
        Kind::Camelot | Kind::Aegis => {
            let v = sl(8);
            let m = (U256::from(1u8) << 112usize) - U256::from(1u8);
            let f = |sh: usize| (v >> sh) & u(0xffff);
            let fee = Fee::Dir(if tin0 { f(224) } else { f(240) });
            ([v & m, (v >> 112usize) & m], fee, !((sl(12) & u(0xff)).is_zero()))
        }
        Kind::Lizard => ([sl(9), sl(10)], Fee::Div(sl(8)), p.stable),
        Kind::Solunea => ([sl(10), sl(11)], Fee::Div(sl(9)), p.stable),
        Kind::Pair13 => {
            let fee = s.slot(p.fac, key(if p.stable { 152 } else { 153 }));
            ([sl(8), sl(9)], Fee::Bps(fee), p.stable)
        }
        Kind::Pair13b => ([sl(9), sl(10)], Fee::Bps(sl(7)), p.stable),
        Kind::Pair22 => {
            let pf = s.slot(p.fac, mkey(a, 12));
            let fee = if pf.is_zero() { s.slot(p.fac, key(if p.stable { 4 } else { 5 })) } else { pf };
            ([sl(16), sl(17)], Fee::Bps(fee), p.stable)
        }
        Kind::Gen => {
            let Lay { rs, packed, src } = p.lay;
            let fee = match src {
                Src::Pool(k, f) => f.fee(sl(k)),
                Src::Fac(k, f) => f.fee(s.slot(p.fac, key(k))),
                Src::Const(f) => f,
            };
            let r = if packed {
                let (v, m) = (sl(rs), (U256::from(1u8) << 112usize) - U256::from(1u8));
                [v & m, (v >> 112usize) & m]
            } else {
                [sl(rs), sl(rs + 1)]
            };
            (r, fee, p.stable)
        }
        Kind::Pool19 => {
            let cf = s.slot(p.fac, mkey(a, 8));
            let fee = if cf == u(420) {
                U256::ZERO
            } else if !cf.is_zero() {
                cf
            } else {
                s.slot(p.fac, key(if p.stable { 1 } else { 2 }))
            };
            ([sl(20), sl(21)], Fee::Bps(fee), p.stable)
        }
    };
    Some(Ctx { kind: p.kind, r, d: p.d, fee, stable, tin0 })
}

/// Solidly `_k` (stable invariant x^3y + xy^3, scaled by decimals); always checked in every variant.
fn k_inv(x: U256, y: U256, d0: U256, d1: U256) -> Option<U256> {
    let (xs, ys) = (dv(x.checked_mul(e18())?, d0)?, dv(y.checked_mul(e18())?, d1)?);
    let a = dv(xs.checked_mul(ys)?, e18())?;
    let b = dv(xs.checked_mul(xs)?, e18())?.checked_add(dv(ys.checked_mul(ys)?, e18())?)?;
    dv(a.checked_mul(b)?, e18())
}

/// Pool (0.8.19) `_f`, a different rounding from the other variants.
fn f19(x0: U256, y: U256) -> Option<U256> {
    let a = dv(x0.checked_mul(y)?, e18())?;
    let b = dv(x0.checked_mul(x0)?, e18())?.checked_add(dv(y.checked_mul(y)?, e18())?)?;
    dv(a.checked_mul(b)?, e18())
}

fn cube(ar: Ar, x: U256) -> Option<U256> { dv(ar.m(dv(ar.m(x, x)?, e18())?, x)?, e18()) }

fn f(ar: Ar, x0: U256, y: U256) -> Option<U256> {
    let t = dv(ar.m(dv(ar.m(y, y)?, e18())?, y)?, e18())?;
    let a = dv(ar.m(x0, t)?, e18())?;
    let b = dv(ar.m(cube(ar, x0)?, y)?, e18())?;
    ar.a(a, b)
}

fn dd(ar: Ar, x0: U256, y: U256) -> Option<U256> {
    let t = dv(ar.m(ar.m(u(3), x0)?, dv(ar.m(y, y)?, e18())?)?, e18())?;
    ar.a(t, cube(ar, x0)?)
}

/// Newton solve for y with f(x0, y) = xy. Mirrors the Solidity loops, including the Pool variant's zero-step cases.
fn get_y(ar: Ar, x0: U256, xy: U256, mut y: U256, d0: U256, d1: U256, p19: bool) -> Option<U256> {
    for _ in 0..255 {
        let yp = y;
        if p19 {
            let k = f19(x0, y)?;
            if k < xy {
                let mut dy = dv(ar.m(xy - k, e18())?, dd(ar, x0, y)?)?;
                if dy.is_zero() {
                    let y1 = y.checked_add(u(1))?;
                    if k_inv(x0, y1, d0, d1)? > xy {
                        return Some(y1);
                    }
                    dy = u(1);
                }
                y = y.checked_add(dy)?;
            } else {
                let mut dy = dv(ar.m(k - xy, e18())?, dd(ar, x0, y)?)?;
                if dy.is_zero() {
                    if k == xy || f19(x0, y.checked_sub(u(1))?)? < xy {
                        return Some(y);
                    }
                    dy = u(1);
                }
                y = y.checked_sub(dy)?;
            }
        } else {
            let k = f(ar, x0, y)?;
            y = if k < xy {
                ar.a(y, dv(ar.m(xy - k, e18())?, dd(ar, x0, y)?)?)?
            } else {
                ar.s(y, dv(ar.m(k - xy, e18())?, dd(ar, x0, y)?)?)?
            };
            let diff = if y > yp { ar.s(y, yp)? } else { ar.s(yp, y)? };
            if diff <= u(1) {
                return Some(y);
            }
        }
    }
    if p19 { None } else { Some(y) }
}

fn stable_out(c: &Ctx, ar: Ar, xf: U256) -> Option<U256> {
    let [d0, d1] = c.d;
    let xy = k_inv(c.r[0], c.r[1], d0, d1)?;
    let (s0, s1) = (dv(ar.m(c.r[0], e18())?, d0)?, dv(ar.m(c.r[1], e18())?, d1)?);
    let (ra, rb, ain, dout) = if c.tin0 {
        (s0, s1, dv(ar.m(xf, e18())?, d0)?, d1)
    } else {
        (s1, s0, dv(ar.m(xf, e18())?, d1)?, d0)
    };
    let y = ar.s(rb, get_y(ar, ar.a(ain, ra)?, xy, rb, d0, d1, c.kind == Kind::Pool19)?)?;
    dv(ar.m(y, dout)?, e18())
}

/// getAmountOut(x, tokenIn) of the pair, from the chain state in `c`.
fn up(x: f64) -> f64 { x.next_up() }
fn dn(x: f64) -> f64 { if x > 0.0 { x.next_down() } else { x.max(0.0) } }
/// The least f64 at or above n: its top 53 bits, plus one if any lower bit is set, scaled by an exact power of two.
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

/// Volatile pair: out(x) <= c + r x / (1 + b x), the constant-product curve after the fee (M2 bounds v1) with r = g ro/ri,
/// b = g/ri, g = num/den exact. The Uniswap form floors once (no allowance up); the others subtract a floored fee, so their input is
/// ceil(g x) and the output can sit up to the spot rate ro/ri above (M2 round-6 V2 ledger). Upper values (c, r, cap) convert up,
/// lower ones (b, denominators) down, every f64 operation rounds outward. Stable pairs: None.
fn ctx_curve(c: &Ctx) -> Option<(f64, f64, f64, f64)> {
    let (ri, ro) = if c.tin0 { (c.r[0], c.r[1]) } else { (c.r[1], c.r[0]) };
    if c.stable || ri.is_zero() || ro.is_zero() {
        return None;
    }
    let (num, den, spot) = match c.fee {
        Fee::Dir(f) => (u(100_000).checked_sub(f)?, u(100_000), false),
        Fee::Uni(f, d) => (u(d).checked_sub(f)?, u(d), false),
        Fee::Div(w) => (w.checked_sub(u(1))?, w, true),
        Fee::Bps(b) => (u(10_000).checked_sub(b)?, u(10_000), true),
        Fee::Ppm(f) => (u(1_000_000).checked_sub(f)?, u(1_000_000), true),
    };
    if num.is_zero() {
        return None;
    }
    let (gu, gl) = (up(fup(num) / fdn(den)), dn(fdn(num) / fup(den)));
    let allow = if spot { up(fup(ro) / fdn(ri)) } else { 0.0 };
    Some((up(allow + 1.0), up(up(gu * fup(ro)) / fdn(ri)), dn(gl / fup(ri)), fup(ro)))
}

/// State-derived upper bound out(x) <= min(c + r x / (1 + b x), cap) over every input (see ctx_curve).
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    if halted(p, s) {
        return None;
    }
    ctx_curve(&ctx(p, s, pool, i, j)?)
}

fn out(c: &Ctx, x: U256) -> Option<U256> {
    let ar = Ar(c.kind != Kind::Camelot);
    let (ri, ro) = if c.tin0 { (c.r[0], c.r[1]) } else { (c.r[1], c.r[0]) };
    if let (false, Some((f, big))) = (c.stable, uni(c.fee)) {
        let xs = x.checked_mul(big.checked_sub(f)?)?;
        return dv(xs.checked_mul(ro)?, ri.checked_mul(big)?.checked_add(xs)?);
    }
    let xf = match c.fee {
        Fee::Dir(f) => x.checked_sub(dv(x.checked_mul(f)?, u(100_000))?)?,
        Fee::Uni(f, big) => x.checked_sub(dv(x.checked_mul(f)?, u(big))?)?,
        Fee::Div(w) => x.checked_sub(dv(x, w)?)?,
        Fee::Bps(b) => x.checked_sub(dv(x.checked_mul(b)?, u(10_000))?)?,
        Fee::Ppm(f) => x.checked_sub(dv(x.checked_mul(f)?, u(1_000_000))?)?,
    };
    if c.stable { stable_out(c, ar, xf) } else { dv(xf.checked_mul(ro)?, ri.checked_add(xf)?) }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if halted(p, s) {
        return None;
    }
    // a pair reverts on a zero output (INSUFFICIENT_OUTPUT_AMOUNT)
    out(&ctx(p, s, pool, i, j)?, x).filter(|y| !y.is_zero())
}

/// Marginal rate d(out)/d(in) at x. The contract floors its fee, so the fee-adjusted input has local slope 1 in x,
/// and the rate is analytic: the constant-product derivative, or implicit differentiation of the stable curve.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    if halted(p, s) {
        return None;
    }
    let c = ctx(p, s, pool, i, j)?;
    let q = out(&c, x).filter(|y| !y.is_zero())?;
    let fl = |v: U256| v.as_limbs().iter().rev().fold(0.0, |acc, &l| acc * 18446744073709551616.0 + l as f64);
    let (ri, ro) = (fl(if c.tin0 { c.r[0] } else { c.r[1] }), fl(if c.tin0 { c.r[1] } else { c.r[0] }));
    if !c.stable {
        if let Some((f, big)) = uni(c.fee) {
            let (big, dd) = (fl(big), fl(big) - fl(f));
            let den = ri * big + fl(x) * dd;
            return Some(dd * ro * ri * big / (den * den));
        }
    }
    let xf = match c.fee {
        Fee::Dir(f) => x.checked_sub(dv(x.checked_mul(f)?, u(100_000))?)?,
        Fee::Uni(f, big) => x.checked_sub(dv(x.checked_mul(f)?, u(big))?)?,
        Fee::Div(w) => x.checked_sub(dv(x, w)?)?,
        Fee::Bps(b) => x.checked_sub(dv(x.checked_mul(b)?, u(10_000))?)?,
        Fee::Ppm(f) => x.checked_sub(dv(x.checked_mul(f)?, u(1_000_000))?)?,
    };
    let xf = fl(xf);
    if !c.stable {
        let den = ri + xf;
        return Some(ro * ri / (den * den));
    }
    let (din, dout) = if c.tin0 { (fl(c.d[0]), fl(c.d[1])) } else { (fl(c.d[1]), fl(c.d[0])) };
    let x1 = ri * 1e18 / din + xf * 1e18 / din;
    let y1 = ro * 1e18 / dout - fl(q) * 1e18 / dout;
    let num = 3.0 * x1 * x1 * y1 + y1 * y1 * y1;
    let den = x1 * x1 * x1 + 3.0 * x1 * y1 * y1;
    Some(dout / din * num / den)
}

/// A paused factory reverts every swap of its Gen pairs ("Pair: PAUSE"); the flag is read by call (storage slot not identified).
fn halted(p: &Params, s: &dyn State) -> bool {
    p.kind == Kind::Gen && !p.fac.is_zero() && cv(s, p.fac, "isPaused()", &[]).and_then(|v| word(&v, 0)).is_some_and(|w| !w.is_zero())
}

#[cfg(test)]
mod curve_tests {
    use super::*;

    #[test]
    fn curve_bounds_every_volatile_output() {
        // every fee form, both directions, reserves over 24 decades, sizes from 1 unit to far past the reserves: the
        // integer output stays under the bound
        let fees = [Fee::Dir(u(300)), Fee::Uni(u(30), 10_000), Fee::Div(u(400)), Fee::Bps(u(25)), Fee::Ppm(u(3000)), Fee::Bps(U256::ZERO)];
        let fl = |v: U256| v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64);
        let mut n = 0u32;
        for fee in fees {
            for (r0, r1) in [(1e6, 3e9), (1e18, 2e18), (5e24, 1e12), (1e30, 1e30)] {
                for tin0 in [true, false] {
                    let c = Ctx { kind: Kind::Gen, r: [U256::from(r0 as u128), U256::from(r1 as u128)], d: [u(1), u(1)], fee, stable: false, tin0 };
                    let (cc, r, b, _) = ctx_curve(&c).unwrap();
                    for t in 0..300 {
                        let x = 1.3f64.powi(t);
                        if x > 1e32 {
                            break;
                        }
                        let Some(y) = out(&c, U256::from(x as u128)) else { continue };
                        let h = cc + r * x / (1.0 + b * x);
                        assert!(fl(y) <= h, "{fee:?} {r0} {r1} {tin0}: {} above {h} at {x}", fl(y));
                        n += 1;
                    }
                }
            }
        }
        println!("{n} outputs under the bound");
    }

    #[test]
    fn audit_r1_cap_rounds_up() {
        // Rounding regression cases: ri = 1, input 2 ro (or ro for the small one), exact output ro - 1 above the nearest-rounded cap
        let bound = |(c, r, b, k): (f64, f64, f64, f64), x: U256| up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(k);
        let fees = [Fee::Dir(u(300)), Fee::Uni(u(30), 10_000), Fee::Div(u(400)), Fee::Bps(u(25)), Fee::Ppm(u(3000)), Fee::Bps(U256::ZERO)];
        let small = (U256::from(1u8) << 55usize) + u(3);
        let cases = [(Fee::Bps(U256::ZERO), small, small)].into_iter().chain(fees.into_iter().flat_map(|f| [small, (U256::from(1u8) << 100usize) + (U256::from(1u8) << 40usize)].map(|ro| (f, ro, ro * u(2)))));
        for (fee, ro, x) in cases {
            for tin0 in [true, false] {
                let r = if tin0 { [u(1), ro] } else { [ro, u(1)] };
                let c = Ctx { kind: Kind::Gen, r, d: [u(1), u(1)], fee, stable: false, tin0 };
                let y = out(&c, x).unwrap();
                assert_eq!(y, ro - u(1));
                assert!(fup(y) <= bound(ctx_curve(&c).unwrap(), x), "{fee:?} {ro} {tin0}");
            }
        }
    }
}

/// The pair as `ports::segments` (the first pass) prices it, a volatile pair only: its reserves in and out, the curve's
/// fee as a / b on the input (the Uniswap form floor(x a ro / (ri b + x a))), and the parts of the input taken before a
/// fee-free curve (each floor(x num / den)). `form_tests.rs`: `out` equals that formula on every input.
pub fn form(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, u64, u64, Vec<(u64, u64)>)> {
    if halted(p, s) {
        return None;
    }
    form_of(&ctx(p, s, pool, i, j)?)
}

fn form_of(c: &Ctx) -> Option<(U256, U256, u64, u64, Vec<(u64, u64)>)> {
    let (ri, ro) = if c.tin0 { (c.r[0], c.r[1]) } else { (c.r[1], c.r[0]) };
    if c.stable {
        return None;
    }
    let n = |v: U256| u64::try_from(v).ok();
    if let Some((f, big)) = uni(c.fee) {
        return Some((ri, ro, n(big.checked_sub(f)?)?, n(big)?, vec![]));
    }
    let part = match c.fee {
        Fee::Div(w) => (1, n(w)?),
        Fee::Bps(b) => (n(b)?, 10_000),
        Fee::Ppm(f) => (n(f)?, 1_000_000),
        _ => return None,
    };
    Some((ri, ro, 1, 1, vec![part]))
}

#[cfg(test)]
mod form_tests;
