use alloy_primitives::{Address, B256, U256, keccak256};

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
enum Kind { Dvm, Dsp, Dpp, Gsp, Magic, V1 }

/// Learned once per pool. `fee`: DIP3 fee-impl flags (1 = _kjudge check, 2 = dvm/dsp 25% MT ratio).
/// `orc`: price source of a V2 pool (0 stored `_I_`, 1 DPP Oracle: `_O_` when `_IS_ORACLE_ENABLED`, 2 GSP with `_O_`). `bal`: per pool token, the
/// ERC20 balances mapping index when balanceOf(pool) is a plain storage word (else State::call). `rs`: reserves slot; `mtf`: GSP's `_MT_FEE_BASE_`/`_MT_FEE_QUOTE_` slots.
pub struct Params { kind: Kind, ver: &'static str, base: Address, model: Address, fee: u8, oracle: Address, oracle_const: bool, min: bool, orc: u8, bal: [Option<u64>; 2], rs: u64, mtf: [u64; 2] }

const MAGIC_FEE_IMPL: Address = alloy_primitives::address!("223D9ba9278AB3b38bBA727f49037180128FB0c9");

fn one() -> U256 { U256::from(10u64).pow(U256::from(18u64)) }
fn one2() -> U256 { U256::from(10u64).pow(U256::from(36u64)) }
fn sel(sig: &str) -> Vec<u8> { keccak256(sig.as_bytes())[..4].to_vec() }
fn key(n: u64) -> B256 { B256::from(U256::from(n)) }
fn word(v: &[u8]) -> Option<U256> { Some(U256::from_be_slice(v.get(..32)?)) }
fn addr(v: U256) -> Address { Address::from_slice(&v.to_be_bytes::<32>()[12..]) }
fn fld(v: U256, off: usize, n: usize) -> U256 {
    let v = v >> (8 * off);
    if n >= 32 { v } else { v & ((U256::from(1u8) << (8 * n)) - U256::from(1u8)) }
}
fn pad(a: Address) -> [u8; 32] { let mut b = [0u8; 32]; b[12..].copy_from_slice(a.as_slice()); b }
fn f64u(v: U256) -> f64 { v.as_limbs().iter().rev().fold(0f64, |a, &l| a * 18446744073709551616.0 + l as f64) }

fn decode_string(r: &[u8]) -> Option<String> {
    let off = usize::try_from(word(r)?).ok()?;
    let len = usize::try_from(word(r.get(off..)?)?).ok()?;
    String::from_utf8(r.get(off + 32..off + 32 + len)?.to_vec()).ok()
}

fn sqrt(x: U256) -> U256 {
    if x.is_zero() { return x; }
    let (mut y, mut z) = (x, x / U256::from(2u8) + U256::from(1u8));
    while z < y {
        y = z;
        z = (x / z + z) / U256::from(2u8);
    }
    y
}

fn mulf(a: U256, d: U256) -> Option<U256> { Some(a.checked_mul(d)? / one()) }
fn divf(a: U256, d: U256) -> Option<U256> { a.checked_mul(one())?.checked_div(d) }
fn divc(a: U256, d: U256) -> Option<U256> {
    let t = a.checked_mul(one())?;
    let q = t.checked_div(d)?;
    Some(if (t % d).is_zero() { q } else { q + U256::from(1u8) })
}
fn mulc(a: U256, d: U256) -> Option<U256> {
    let t = a.checked_mul(d)?;
    let q = t / one();
    Some(if (t % one()).is_zero() { q } else { q + U256::from(1u8) })
}
fn recip(i: U256) -> Option<U256> { one2().checked_div(i) }

/// PMM state (V2 PMMPricing). `strict`: Solidity 0.8 (overflow reverts) vs 0.6 SafeMath (fallback branch).
#[derive(Clone, Copy)]
struct Pmm { i: U256, k: U256, b: U256, q: U256, b0: U256, q0: U256, r: u8, strict: bool }

impl Pmm {
    fn adjust(&mut self) -> Option<()> {
        match self.r {
            2 => self.q0 = self.target(self.q, self.b.checked_sub(self.b0)?, self.i)?,
            1 => self.b0 = self.target(self.b, self.q.checked_sub(self.q0)?, recip(self.i)?)?,
            _ => {}
        }
        Some(())
    }

    fn target(&self, v1: U256, delta: U256, i: U256) -> Option<U256> {
        let k = self.k;
        if k.is_zero() { return v1.checked_add(mulf(i, delta)?); }
        if v1.is_zero() { return Some(U256::ZERO); }
        let ki = U256::from(4u8).checked_mul(k)?.checked_mul(i)?;
        let sq = if ki.is_zero() {
            one()
        } else if self.strict {
            sqrt(ki.checked_mul(delta)?.checked_div(v1)?.checked_add(one2())?)
        } else {
            let p = ki.wrapping_mul(delta);
            if p / ki == delta {
                sqrt(p.checked_div(v1)?.checked_add(one2())?)
            } else {
                sqrt(ki.checked_div(v1)?.checked_mul(delta)?.checked_add(one2())?)
            }
        };
        let premium = divf(sq.checked_sub(one())?, k.checked_mul(U256::from(2u8))?)?.checked_add(one())?;
        mulf(v1, premium)
    }

    fn integrate(&self, v0: U256, v1: U256, v2: U256, i: U256, k: U256) -> Option<U256> {
        if v0.is_zero() { return None; }
        let fair = i.checked_mul(v1.checked_sub(v2)?)?;
        if k.is_zero() { return Some(fair / one()); }
        let vv = v0.checked_mul(v0)?.checked_div(v1)?;
        let penalty = mulf(k, divf(vv, v2)?)?;
        one().checked_sub(k)?.checked_add(penalty)?.checked_mul(fair)?.checked_div(one2())
    }

    fn solve_trade(&self, v0: U256, v1: U256, delta: U256, i: U256, k: U256) -> Option<U256> {
        if v0.is_zero() { return None; }
        if delta.is_zero() { return Some(U256::ZERO); }
        if k.is_zero() {
            let m = mulf(i, delta)?;
            return Some(if m > v1 { v1 } else { m });
        }
        if k == one() {
            let idelta = i.checked_mul(delta)?;
            let temp = if idelta.is_zero() {
                U256::ZERO
            } else if self.strict {
                idelta.checked_mul(v1)?.checked_div(v0.checked_mul(v0)?)?
            } else {
                let p = idelta.wrapping_mul(v1);
                if p / idelta == v1 {
                    p.checked_div(v0.checked_mul(v0)?)?
                } else {
                    delta.checked_mul(v1)?.checked_div(v0)?.checked_mul(i)?.checked_div(v0)?
                }
            };
            return v1.checked_mul(temp)?.checked_div(temp.checked_add(one())?);
        }
        let part2 = k.checked_mul(v0)?.checked_div(v1)?.checked_mul(v0)?.checked_add(i.checked_mul(delta)?)?;
        let ba = one().checked_sub(k)?.checked_mul(v1)?;
        let (ba, bsig) = if ba >= part2 { (ba - part2, false) } else { (part2 - ba, true) };
        let ba = ba / one();
        let sq0 = mulf(one().checked_sub(k)?.checked_mul(U256::from(4u8))?, mulf(k, v0)?.checked_mul(v0)?)?;
        let root = sqrt(ba.checked_mul(ba)?.checked_add(sq0)?);
        let den = one().checked_sub(k)?.checked_mul(U256::from(2u8))?;
        let num = if bsig {
            let n = root.checked_sub(ba)?;
            if n.is_zero() { return None; }
            n
        } else {
            ba.checked_add(root)?
        };
        let v2 = divc(num, den)?;
        Some(if v2 > v1 { U256::ZERO } else { v1 - v2 })
    }

    fn one_sell_base(&self, x: U256) -> Option<U256> { self.solve_trade(self.q0, self.q0, x, self.i, self.k) }
    fn below_sell_base(&self, x: U256) -> Option<U256> { self.solve_trade(self.q0, self.q, x, self.i, self.k) }
    fn above_sell_base(&self, x: U256) -> Option<U256> { self.integrate(self.b0, self.b.checked_add(x)?, self.b, self.i, self.k) }
    fn one_sell_quote(&self, x: U256) -> Option<U256> { self.solve_trade(self.b0, self.b0, x, recip(self.i)?, self.k) }
    fn above_sell_quote(&self, x: U256) -> Option<U256> { self.solve_trade(self.b0, self.b, x, recip(self.i)?, self.k) }
    fn below_sell_quote(&self, x: U256) -> Option<U256> { self.integrate(self.q0, self.q.checked_add(x)?, self.q, recip(self.i)?, self.k) }

    /// PMMPricing.sellBaseToken: (receiveQuote, newR)
    fn sell_base(&self, x: U256) -> Option<(U256, u8)> {
        match self.r {
            0 => Some((self.one_sell_base(x)?, 2)),
            1 => {
                let bp = self.b0.checked_sub(self.b)?;
                let br = self.q.checked_sub(self.q0)?;
                if x < bp {
                    let r = self.above_sell_base(x)?;
                    Some((if r > br { br } else { r }, 1))
                } else if x == bp {
                    Some((br, 0))
                } else {
                    Some((br.checked_add(self.one_sell_base(x.checked_sub(bp)?)?)?, 2))
                }
            }
            _ => Some((self.below_sell_base(x)?, 2)),
        }
    }

    /// PMMPricing.sellQuoteToken: (receiveBase, newR)
    fn sell_quote(&self, x: U256) -> Option<(U256, u8)> {
        match self.r {
            0 => Some((self.one_sell_quote(x)?, 1)),
            1 => Some((self.above_sell_quote(x)?, 1)),
            _ => {
                let qp = self.q0.checked_sub(self.q)?;
                let br = self.b.checked_sub(self.b0)?;
                if x < qp {
                    let r = self.below_sell_quote(x)?;
                    Some((if r > br { br } else { r }, 2))
                } else if x == qp {
                    Some((br, 0))
                } else {
                    Some((br.checked_add(self.one_sell_quote(x.checked_sub(qp)?)?)?, 1))
                }
            }
        }
    }
}

fn slot_fields(s: &dyn State, a: Address, slot: u64) -> U256 { s.slot(a, key(slot)) }

/// Learned once per pool. Uses `call` only for immutable-like getters and the V1 oracle probe.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let base = addr(word(&s.call(p.address, &sel("_BASE_TOKEN_()"))?)?);
    let ver = s.call(p.address, &sel("version()")).and_then(|r| decode_string(&r));
    let (kind, fee, ver) = match ver.as_deref() {
        Some("DVM 1.0.2") => (Kind::Dvm, 3, "DVM 1.0.2"),
        Some("DSP 1.0.1") => (Kind::Dsp, 3, "DSP 1.0.1"),
        Some("DPP 1.0.0") => (Kind::Dpp, 1, "DPP 1.0.0"),
        Some("DPP Advanced 1.0.0") => (Kind::Dpp, 0, "DPP Advanced 1.0.0"),
        Some("DPP Advanced 1.1.0") => (Kind::Dpp, 0, "DPP Advanced 1.1.0"),
        Some("DPP Oracle 1.1.0") => (Kind::Dpp, 0, "DPP Oracle 1.1.0"),
        Some("GSP 1.0.1") => (Kind::Gsp, 0, "GSP 1.0.1"),
        Some("GSP 1.0.2") => (Kind::Gsp, 0, "GSP 1.0.2"),
        Some("DPP Advanced 1.1.1") => (Kind::Dpp, 0, "DPP Advanced 1.1.1"),
        Some("MagicLP 1.0.0") => (Kind::Magic, 0, "MagicLP 1.0.0"),
        Some(_) => return None,
        None => (Kind::V1, 0, "DODO V1"),
    };
    if kind == Kind::V1 {
        let oracle = addr(word(&s.call(p.address, &sel("_ORACLE_()"))?)?);
        let price = word(&s.call(oracle, &sel("getPrice()"))?)?;
        let oracle_const = slot_fields(s, oracle, 0) == price;
        return Some(Params { kind, ver, base, model: Address::ZERO, fee, oracle, oracle_const, min: false, orc: 0, bal: [None; 2], rs: 0, mtf: [0; 2] });
    }
    let model = if kind == Kind::Gsp {
        Address::ZERO
    } else {
        addr(word(&s.call(p.address, &sel("_MT_FEE_RATE_MODEL_()"))?)?)
    };
    // DPP Advanced: sellBase/sellQuote require the input >= _MIN_BASE_SWAP_AMOUNT_ / _MIN_QUOTE_SWAP_AMOUNT_ (slots 10, 11,
    // owner-settable, so read on every quote)
    let getter = |sig: &str| s.call(p.address, &sel(sig)).and_then(|r| word(&r));
    let min = getter("_MIN_BASE_SWAP_AMOUNT_()").is_some_and(|v| v == slot_fields(s, p.address, 10)) && getter("_MIN_QUOTE_SWAP_AMOUNT_()").is_some_and(|v| v == slot_fields(s, p.address, 11));
    let orc = if ver == "DPP Oracle 1.1.0" { 1 } else if kind == Kind::Gsp && s.call(p.address, &sel("_O_()")).is_some() { 2 } else { 0 };
    let rs = match kind { Kind::Dvm | Kind::Dsp | Kind::Magic => 3, _ => 5 };
    let mtf = if orc == 2 { [22, 23] } else { [21, 22] };
    let mut bal = [None; 2];
    for k in 0..2.min(p.tokens.len()) {
        let b = balance_call(s, p.tokens[k], p.address)?;
        bal[k] = (0..64u64).find(|&n| !b.is_zero() && balance_word(s, p.tokens[k], p.address, n) == b);
    }
    Some(Params { kind, ver, base, model, fee, oracle: Address::ZERO, oracle_const: false, min, orc, bal, rs, mtf })
}

fn balance_call(s: &dyn State, tok: Address, who: Address) -> Option<U256> {
    word(&s.call(tok, &[&sel("balanceOf(address)")[..], &pad(who)[..]].concat())?)
}

fn balance_word(s: &dyn State, tok: Address, who: Address, n: u64) -> U256 {
    s.slot(tok, B256::from(U256::from_be_bytes(keccak256([&pad(who)[..], &pad_u(n)[..]].concat()).0))) & ((U256::from(1u8) << 255usize) - U256::from(1u8))
}

/// balanceOf(pool) of pool.tokens[k]: the learned mapping word, else the token's own view (rebasing tokens such as Aave aTokens).
fn balance(p: &Params, s: &dyn State, pool: &Pool, k: usize) -> Option<U256> {
    match p.bal.get(k)? {
        Some(n) => Some(balance_word(s, pool.tokens[k], pool.address, *n)),
        None => balance_call(s, pool.tokens[k], pool.address),
    }
}

impl Params {
    pub fn describe(&self) -> &'static str { self.ver }
    pub fn base(&self) -> Address { self.base }
    pub fn is_v1(&self) -> bool { self.kind == Kind::V1 }
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if a == b || x.is_zero() { return None; }
    let sell_base = if a == p.base { true } else if b == p.base { false } else { return None };
    if p.kind == Kind::V1 { return quote_v1(p, s, pool.address, sell_base, x); }
    v2(p, s, pool, i, sell_base, x).map(|r| r.0)
}

/// A V2 swap as the contract runs it after the pre-transfer: input = balanceOf(pool, tokenIn) + x - (GSP: its accrued mt fee) - reserve (so a balance
/// above the reserve, e.g. an aToken's interest, is credited), the pay-out transfers must be covered by the out-token balance, and `_setReserve` must
/// fit 112 bits. Returns (net output, the PMM move, effective input).
fn v2(p: &Params, s: &dyn State, pool: &Pool, i: usize, sell_base: bool, x: U256) -> Option<(U256, (Pmm, U256, u8, U256, U256), U256)> {
    let a = pool.address;
    let gsp = p.kind == Kind::Gsp;
    let (mt_in, mt_out) = if !gsp { (U256::ZERO, U256::ZERO) } else if sell_base { (s.slot(a, key(p.mtf[0])), s.slot(a, key(p.mtf[1]))) } else { (s.slot(a, key(p.mtf[1])), s.slot(a, key(p.mtf[0]))) };
    let held = balance(p, s, pool, i)?.checked_add(x)?.checked_sub(mt_in)?;
    if held >= U256::from(1u8) << 112usize { return None; }
    let rv = slot_fields(s, a, p.rs);
    let u = held.checked_sub(fld(rv, if sell_base { 0 } else { 14 }, 14))?;
    if p.min && u < slot_fields(s, a, if sell_base { 10 } else { 11 }) { return None; }
    let mv = pmm_swap(p, s, a, sell_base, u)?;
    let mtf = mulf(mv.1, mv.4)?;
    let net = mv.1.checked_sub(mulf(mv.1, mv.3)?)?.checked_sub(mtf)?;
    if balance(p, s, pool, 1 - i)? < net.checked_add(mtf)?.checked_add(mt_out)? { return None; }
    Some((net, mv, u))
}

/// Marginal rate d(out)/d(in) just after swapping x, in raw units: the PMM's marginal price at the state the swap ends in, times
/// (1 - lp - mt). The price falls along the curve (and the fees are fixed), so this is also the largest later rate. Selling base:
/// price quote/base; selling quote: its inverse. ONE: i; ABOVE_ONE (base short of B0): i (1 - k + k (B0 / B)^2); BELOW_ONE: i / (1 - k + k (Q0 / Q)^2).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let sell_base = pool.tokens[i] == p.base;
    let e = 1e18;
    let (price, lp, mt) = if p.kind == Kind::V1 {
        let v = v1_state(p, s, pool.address)?;
        let (nb, nq) = v.expected()?;
        let (pr, bq) = if sell_base {
            let (recv, newr) = v.sell_base_move(x)?;
            (newr, (f64u(v.bb) + f64u(x), f64u(v.qb) - f64u(recv)))
        } else {
            let buy = v.buy_amount(quote(p, s, pool, i, j, x)?)?;
            let (pay, newr) = v.buy_move(buy)?;
            (newr, (f64u(v.bb) - f64u(buy), f64u(v.qb) + f64u(pay)))
        };
        let (lp, mt) = (f64u(v.lp) / e, f64u(v.mt) / e);
        let price = pmm_price(f64u(v.price) / e, f64u(v.k) / e, pr, (bq.0, f64u(nb)), (bq.1, f64u(nq)));
        // buying base: out(x) inverts the cost of buy = out (1 + lp + mt), so d out / dx = 1 / (price (1 + lp + mt))
        return Some(if sell_base { price * (1.0 - lp - mt) } else { 1.0 / (price * (1.0 + lp + mt)) });
    } else {
        let (st, recv, newr, lp, mt) = v2(p, s, pool, i, sell_base, x)?.1;
        let u = v2(p, s, pool, i, sell_base, x)?.2;
        let (b, q) = if sell_base { (f64u(st.b) + f64u(u), f64u(st.q) - f64u(recv)) } else { (f64u(st.b) - f64u(recv), f64u(st.q) + f64u(u)) };
        (pmm_price(f64u(st.i) / e, f64u(st.k) / e, newr, (b, f64u(st.b0)), (q, f64u(st.q0))), f64u(lp) / e, f64u(mt) / e)
    };
    Some(if sell_base { price } else { 1.0 / price } * (1.0 - lp - mt))
}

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

/// [lo, hi] enclosing the true value; every operation rounds outward (+, -, *, / correctly rounded, one ulp; sqrt too). Where an operand
/// interval holds zero a quotient is unbounded. NaN (inf - inf, 0 * inf) widens to everything, so the caller's finiteness check rejects it.
#[derive(Clone, Copy)]
struct Iv(f64, f64);
const ALL: Iv = Iv(f64::NEG_INFINITY, f64::INFINITY);
fn iv(n: U256) -> Iv { Iv(fdn(n), fup(n)) }
fn hull(p: [f64; 4]) -> Iv {
    if p.iter().any(|v| v.is_nan()) { return ALL; }
    Iv(p.iter().cloned().fold(f64::INFINITY, f64::min).next_down(), p.iter().cloned().fold(f64::NEG_INFINITY, f64::max).next_up())
}
fn mk(l: f64, h: f64) -> Iv { if l.is_nan() || h.is_nan() { ALL } else { Iv(l, h) } }
impl std::ops::Add for Iv {
    type Output = Iv;
    fn add(self, o: Iv) -> Iv {
        let l = self.0 + o.0;
        mk(if self.0 >= 0.0 && o.0 >= 0.0 { dn(l) } else { l.next_down() }, up(self.1 + o.1))
    }
}
impl std::ops::Sub for Iv {
    type Output = Iv;
    fn sub(self, o: Iv) -> Iv { mk((self.0 - o.1).next_down(), (self.1 - o.0).next_up()) }
}
impl std::ops::Mul for Iv {
    type Output = Iv;
    fn mul(self, o: Iv) -> Iv {
        if self.0 >= 0.0 && o.0 >= 0.0 {
            let z = |a: f64, b: f64| if a == 0.0 || b == 0.0 { 0.0 } else { a * b };
            return Iv(dn(z(self.0, o.0)), up(z(self.1, o.1)));
        }
        hull([self.0 * o.0, self.0 * o.1, self.1 * o.0, self.1 * o.1])
    }
}
impl std::ops::Div for Iv {
    type Output = Iv;
    fn div(self, o: Iv) -> Iv {
        if o.0 <= 0.0 && o.1 >= 0.0 {
            return ALL;
        }
        if self.0 >= 0.0 && o.0 > 0.0 {
            return Iv(dn(self.0 / o.1), up(self.1 / o.0));
        }
        hull([self.0 / o.0, self.0 / o.1, self.1 / o.0, self.1 / o.1])
    }
}
impl Iv {
    fn sq(self) -> Iv {
        let (a, b) = (self.0 * self.0, self.1 * self.1);
        if self.0 >= 0.0 { Iv(dn(a), up(b)) } else if self.1 <= 0.0 { Iv(dn(b), up(a)) } else { Iv(0.0, up(a.max(b))) }
    }
}

/// Continuous PMM majorant before fees, out(x) <= c0 + r x / (1 + b x), from the adjusted state (M2 bounds v1), as (r, b, c0). Moving away
/// from the target (Form I: kappa x = D (1 - k + a / (1 - D/V)), a = k V0^2/V^2, m = 1 - k + a) phi rises, so b = phi(0+) = kappa a / (m^2 V).
/// Restoring it the kernel pays at most br (the exact surplus Q - Q0 or B - B0, whatever the rounded target width) before the target and
/// br + ONE(x - xt) after, so c0 = br and (r, b) are the far side's Form I at ONE (kappa, kappa k / V0); with no far side the output stays
/// under br (any positive r). Every quantity is an outward interval from integers (K == 0, K == E decided on integers, 1 - k = (E - K) / E).
fn pmm_curve(st: &Pmm, sell_base: bool) -> Option<(f64, f64, f64)> {
    let e = Iv(1e18, 1e18);
    let k = iv(st.k) / e;
    let omk = iv(one().checked_sub(st.k)?) / e;
    let kap = if sell_base { iv(st.i) / e } else { e / iv(st.i) };
    let form1 = |v: U256, v0: U256| -> Option<(Iv, Iv)> {
        if v.is_zero() {
            return None;
        }
        let a = k * (iv(v0) / iv(v)).sq();
        let m = omk + a;
        Some((kap / m, kap * a / (m * m * iv(v))))
    };
    // R: 0 ONE, 1 ABOVE_ONE (base short), 2 BELOW_ONE (quote short)
    let (away, (v, v0), br) = match (st.r, sell_base) {
        (0, true) => (true, (st.q0, st.q0), U256::ZERO),
        (0, false) => (true, (st.b0, st.b0), U256::ZERO),
        (2, true) => (true, (st.q, st.q0), U256::ZERO),
        (1, false) => (true, (st.b, st.b0), U256::ZERO),
        (1, true) => (false, (st.q0, st.q0), st.q.checked_sub(st.q0)?),
        (2, false) => (false, (st.b0, st.b0), st.b.checked_sub(st.b0)?),
        _ => return None,
    };
    let (r, b) = if !away && v.is_zero() { (kap, Iv(0.0, 0.0)) } else { form1(v, v0)? };
    Some((r.1, b.0.max(0.0), fup(br)))
}

/// State-derived upper bound out(x) <= min(c + r x / (1 + b x), cap) over every raw input x (M2 bounds v1); V2 kinds only (V1 prices
/// fees differently). A balance above the reserve is credited as input: the concave curve gives out(x + d) <= out(d) + out(x). The
/// integer kernels add at most: SolveQuadratic 3/(2(1-k)) + 1/(2 sqrt(k(1-k))) units up, GeneralIntegrate none; the two fee floors 2.
/// Upper values (c, r, cap) convert up, lower ones (b, denominators) down, every f64 operation rounds outward.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let (st, sell_base, g, d, allow) = frame(p, s, pool, i, j)?;
    let (r, b, c0) = pmm_curve(&st, sell_base)?;
    let c = up(up(g * up(up(c0 + at(r, b, d)) + allow)) + 2.0);
    let r = up(g * r);
    (r > 0.0 && r.is_finite() && c.is_finite() && b.is_finite()).then_some(())?;
    Some((c, r, b, fup(balance(p, s, pool, j)?)))
}

/// What `curve` and `pieces` share of a V2 swap tokens[i] -> tokens[j] now: the adjusted state, whether it sells base, the
/// share g of the output kept after both fees (up), the balance above the reserve (credited as input) and the integer
/// kernels' allowance in output units.
fn frame(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(Pmm, bool, f64, U256, f64)> {
    let (ta, tb) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    if ta == tb || p.kind == Kind::V1 {
        return None;
    }
    let sell_base = if ta == p.base { true } else if tb == p.base { false } else { return None };
    let a = pool.address;
    let (st, _, _, lp, mt) = pmm_swap(p, s, a, sell_base, U256::ZERO)?;
    let gn = one().checked_sub(lp.checked_add(mt)?)?;
    let mt_in = if p.kind == Kind::Gsp { s.slot(a, key(p.mtf[if sell_base { 0 } else { 1 }])) } else { U256::ZERO };
    let d = balance(p, s, pool, i)?.saturating_sub(mt_in).saturating_sub(fld(slot_fields(s, a, p.rs), if sell_base { 0 } else { 14 }, 14));
    (!gn.is_zero()).then(|| (st, sell_base, up(fup(gn) / 1e18), d, allowance(st.k)))
}

/// What the integer kernels can pay above the continuous curve, in output units (`curve`).
fn allowance(k: U256) -> f64 {
    if k.is_zero() || k >= one() {
        return 2.0;
    }
    let (om, k) = (fdn(one() - k), fdn(k));
    up(up(up(2e18 / om) + up(1e18 / dn(dn(om * k).sqrt()))) + 2.0)
}

/// The side that restores the target, before fees (`pieces`): its piece's rate (up) and curvature (down), and the most
/// the kernel pays at the target above the curve there (up). None where the swap moves away from the target.
fn near(st: &Pmm, sell_base: bool) -> Option<(f64, f64, f64)> {
    let (v, v0, br) = match (st.r, sell_base) {
        (1, true) => (st.b, st.b0, st.q.checked_sub(st.q0)?),
        (2, false) => (st.q, st.q0, st.b.checked_sub(st.b0)?),
        _ => return None,
    };
    if v.is_zero() || v0 < v {
        return None;
    }
    let e = Iv(1e18, 1e18);
    let (k, omk) = (iv(st.k) / e, iv(one().checked_sub(st.k)?) / e);
    let kap = if sell_base { iv(st.i) / e } else { e / iv(st.i) };
    let (al, w) = (kap * omk, kap * k * iv(v0).sq() / iv(v));
    // the least the curve pays at the target, f(V0 - V) = (V0 - V)(a + w / V0)
    let least = (iv(v0 - v) * (al + w / iv(v0))).0.max(0.0);
    Some(((al + w / iv(v)).1, (w / ((al * iv(v0) + w) * (al * iv(v) + w))).0.max(0.0), up(fup(br) - least).max(0.0)))
}

/// r d / (1 + b d) at the integer d, rounded up (b a lower value).
fn at(r: f64, b: f64, d: U256) -> f64 {
    up(up(r * fup(d)) / dn(1.0 + dn(b * fdn(d))))
}

/// The curve's two sides of its target as output pieces (M2-PROOF.md E12): out(x) <= c + min(P1(x1), k1) + P2(x2) for some
/// split x1 + x2 <= x, each piece (r, q, k) standing for min(r z / (1 + r q z), k). Only where the swap restores the target
/// (R above ONE selling base, below ONE selling quote): `curve` bounds that whole side by the surplus br as a constant.
/// Before the target the kernel pays `integrate`, kappa x (1 - k + k V0^2 / (V (V + x))) rounded down (V the reserve short
/// of its target V0), and at most br. With a = kappa (1 - k) and w = kappa k V0^2 / V that is f(x) = x (a + w / (V + x)),
/// and 1/f(x) - 1/(r1 x) = w / ((a (V + x) + w)(a V + w)) falls as x grows: on [0, V0 - V] f lies under P1 with
/// r1 = a + w / V and q1 = w / ((a V0 + w)(a V + w)), which meets it at both ends. At the target the kernel pays br, which
/// the rounded target can put above f(V0 - V): that jump J goes to the constant. Past it: br and the far side from ONE
/// (`pmm_curve`'s Form I, P2; none where that side holds nothing). The constant is `curve`'s without br: J, the balance
/// above the reserve credited at both pieces (the whole is concave from 0, so out(x + d) <= out(x) + out(d)), the kernels'
/// allowance, times g, and the two fee floors. Values outward from the integers, as `curve`.
pub fn pieces(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    let (st, sell_base, g, d, allow) = frame(p, s, pool, i, j)?;
    let (r1, q1, jump) = near(&st, sell_base)?;
    let (r2, b2, br) = pmm_curve(&st, sell_base)?;
    let far = !(if sell_base { st.q0 } else { st.b0 }).is_zero();
    let c = up(up(g * up(up(up(jump + at(r1, dn(r1 * q1), d).min(br)) + if far { at(r2, b2, d) } else { 0.0 }) + allow)) + 2.0);
    let mut out = vec![[up(g * r1), dn(q1 / g), up(g * br)]];
    if far {
        out.push([up(g * r2), dn(b2 / up(g * r2)), f64::INFINITY]);
    }
    (c.is_finite() && out.iter().all(|x| x[0] > 0.0 && x[0].is_finite() && x[1] >= 0.0 && x[1].is_finite())).then_some((c, out))
}

fn pmm_price(i: f64, k: f64, newr: u8, (b, b0): (f64, f64), (q, q0): (f64, f64)) -> f64 {
    match newr {
        0 => i,
        1 => i * (1.0 - k + k * (b0 / b).powi(2)),
        _ => i / (1.0 - k + k * (q0 / q).powi(2)),
    }
}

/// The PMM move of a V2 swap: the adjusted state, the receive amount before fees, the region the swap ends in, and the lp and mt fee rates.
fn pmm_swap(p: &Params, s: &dyn State, a: Address, sell_base: bool, x: U256) -> Option<(Pmm, U256, u8, U256, U256)> {
    let f = |slot: u64, off: usize, n: usize| fld(slot_fields(s, a, slot), off, n);
    let rst = |v: U256| -> Option<u8> { let v = v.to::<u64>(); (v <= 2).then_some(v as u8) };
    let (mut st, lp, mt) = match p.kind {
        Kind::Dvm => {
            // DVM stores no R: getPMMState forces ABOVE_ONE with Q0 = 0 and B0 derived in adjust()
            let st = Pmm { b: f(3, 0, 14), q: f(3, 14, 14), k: f(15, 0, 32), i: f(16, 0, 32), b0: U256::ZERO, q0: U256::ZERO, r: 1, strict: false };
            (st, f(13, 0, 32), U256::ZERO)
        }
        Kind::Dsp => {
            let st = Pmm { b: f(3, 0, 14), q: f(3, 14, 14), b0: f(5, 0, 14), q0: f(5, 14, 14), r: rst(f(5, 28, 4))?, k: f(16, 0, 32), i: f(17, 0, 32), strict: false };
            (st, f(15, 0, 32), U256::ZERO)
        }
        Kind::Dpp => {
            let st = Pmm { b: f(5, 0, 14), q: f(5, 14, 14), b0: f(6, 0, 14), q0: f(6, 14, 14), r: rst(f(6, 28, 4))?, k: f(9, 0, 8), i: f(9, 8, 16), strict: false };
            (st, f(8, 20, 8), U256::ZERO)
        }
        Kind::Gsp => {
            let st = Pmm { b: f(5, 0, 14), q: f(5, 14, 14), b0: f(7, 0, 14), q0: f(7, 14, 14), r: rst(f(7, 28, 4))?, k: f(18, 0, 32), i: f(19, 0, 32), strict: true };
            (st, f(17, 0, 32), f(16, 0, 32))
        }
        Kind::Magic => {
            let st = Pmm { b: f(3, 0, 14), q: f(3, 14, 14), b0: f(4, 0, 14), q0: f(4, 14, 14), r: rst(f(4, 28, 4))?, k: f(7, 0, 32), i: f(8, 0, 32), strict: true };
            (st, f(6, 0, 32), U256::ZERO)
        }
        Kind::V1 => return None,
    };
    let orc = match p.orc { 1 if fld(slot_fields(s, a, 1), 23, 1) != U256::ZERO => addr(slot_fields(s, a, 10)), 2 => addr(slot_fields(s, a, 20)), _ => Address::ZERO };
    if !orc.is_zero() { st.i = word(&s.call(orc, &[&sel("prices(address)")[..], &pad(p.base)[..]].concat())?)?; }
    st.adjust()?;
    let (recv, newr) = if sell_base { st.sell_base(x)? } else { st.sell_quote(x)? };
    let (lp, mt) = match p.kind {
        Kind::Gsp => (lp, mt),
        Kind::Magic => {
            let imp = addr(slot_fields(s, p.model, 2));
            if imp.is_zero() {
                (lp, U256::ZERO)
            } else if imp == MAGIC_FEE_IMPL {
                let mt = (lp + U256::from(1u8)) / U256::from(2u8);
                (lp - mt, mt)
            } else {
                return None;
            }
        }
        _ => (lp, dip3_mt(p, s, a, &st, lp)?),
    };
    Some((st, recv, newr, lp, mt))
}

/// DIP3 fee impl (deployed FeeRateDIP3Impl.getFeeRate) behind FeeRateModel.getFeeRate(trader).
fn dip3_mt(p: &Params, s: &dyn State, pool: Address, st: &Pmm, lp: U256) -> Option<U256> {
    let imp = addr(slot_fields(s, p.model, 2));
    if imp.is_zero() { return Some(U256::ZERO); }
    if p.fee & 1 != 0 && st.k.is_zero() && (st.b.is_zero() || st.q.is_zero()) { return None; }
    let spec_key = keccak256([&pad(pool)[..], &pad_u(4)[..]].concat());
    let spec = s.slot(imp, B256::from(U256::from_be_bytes(spec_key.0)));
    if !spec.is_zero() { return Some(spec); }
    if p.fee & 2 == 0 { return Some(U256::ZERO); }
    let ratio = s.slot(imp, key(2));
    let mt = lp.checked_mul(ratio)? / U256::from(100u8);
    Some(if lp.checked_add(mt)? >= one() { U256::ZERO } else { mt })
}

fn pad_u(n: u64) -> [u8; 32] { U256::from(n).to_be_bytes::<32>() }

/// V1 (dodo.sol + Pricing/Trader + DODOMath v1). Price: oracle storage (const oracle) or oracle.getPrice() via call.
fn v1_state(p: &Params, s: &dyn State, a: Address) -> Option<V1> {
    let f = |slot: u64, off: usize, n: usize| fld(slot_fields(s, a, slot), off, n);
    let price = if p.oracle_const {
        slot_fields(s, p.oracle, 0)
    } else {
        word(&s.call(p.oracle, &sel("getPrice()"))?)?
    };
    let v = V1 {
        price,
        k: f(13, 0, 32),
        lp: f(11, 0, 32),
        mt: f(12, 0, 32),
        rst: f(14, 0, 1).to::<u64>(),
        tb: f(15, 0, 32),
        tq: f(16, 0, 32),
        bb: f(17, 0, 32),
        qb: f(18, 0, 32),
    };
    (v.rst <= 2).then_some(v)
}

fn quote_v1(p: &Params, s: &dyn State, a: Address, sell_base: bool, x: U256) -> Option<U256> {
    let v = v1_state(p, s, a)?;
    // tradeAllowed (slot 1, byte 25), sellingAllowed / buyingAllowed (slot 3, bytes 1 / 0), then the balance limits (slots 4 / 5) in the transfer-in
    if fld(slot_fields(s, a, 1), 25, 1).is_zero() || fld(slot_fields(s, a, 3), if sell_base { 1 } else { 0 }, 1).is_zero() { return None; }
    if sell_base {
        let out = v.sell_base(x)?;
        (v.bb.checked_add(x)? <= slot_fields(s, a, 4)).then_some(out)
    } else {
        // quote -> base: largest base amount whose buy cost (incl. fees) <= x; search bounded by base balance
        let (mut lo, mut hi) = (U256::ZERO, v.bb);
        while lo < hi {
            let mid = (lo + hi + U256::from(1u8)) >> 1usize;
            match v.buy_base(mid) {
                Some(pay) if pay <= x => lo = mid,
                _ => hi = mid - U256::from(1u8),
            }
        }
        // the swap buys `lo` (0 included) and reverts where its own query does (e.g. SUB_ERROR at 0 in BELOW_ONE)
        let pay = v.buy_base(lo)?;
        (v.qb.checked_add(pay)? <= slot_fields(s, a, 5)).then_some(lo)
    }
}

struct V1 { price: U256, k: U256, lp: U256, mt: U256, rst: u64, tb: U256, tq: U256, bb: U256, qb: U256 }

impl V1 {
    fn gi(&self, v0: U256, v1: U256, v2: U256) -> Option<U256> {
        let fair = mulf(self.price, v1.checked_sub(v2)?)?;
        let vv = divc(v0.checked_mul(v0)?.checked_div(v1)?, v2)?;
        let penalty = mulf(self.k, vv)?;
        mulf(fair, one().checked_sub(self.k)?.checked_add(penalty)?)
    }

    fn solve_trade(q0: U256, q1: U256, delta: U256, sig: bool, k: U256) -> Option<U256> {
        let mut kq = mulf(k, q0)?.checked_mul(q0)?.checked_div(q1)?;
        let mut b = mulf(one().checked_sub(k)?, q1)?;
        if sig { b = b.checked_add(delta)?; } else { kq = kq.checked_add(delta)?; }
        let minus = b >= kq;
        b = if minus { b - kq } else { kq - b };
        let sq0 = mulf(one().checked_sub(k)?.checked_mul(U256::from(4u8))?, mulf(k, q0)?.checked_mul(q0)?)?;
        let root = sqrt(b.checked_mul(b)?.checked_add(sq0)?);
        let den = one().checked_sub(k)?.checked_mul(U256::from(2u8))?;
        let num = if minus { b.checked_add(root)? } else { root.checked_sub(b)? };
        if sig { divf(num, den) } else { divc(num, den) }
    }

    fn solve_target(v1: U256, k: U256, fair: U256) -> Option<U256> {
        let a = divc(mulf(k, fair)?.checked_mul(U256::from(4u8))?, v1)?;
        let root = sqrt(a.checked_add(one())?.checked_mul(one())?);
        let premium = divc(root.checked_sub(one())?, k.checked_mul(U256::from(2u8))?)?;
        mulf(v1, one().checked_add(premium)?)
    }

    fn expected(&self) -> Option<(U256, U256)> {
        match self.rst {
            0 => Some((self.tb, self.tq)),
            2 => {
                let spare = self.bb.checked_sub(self.tb)?;
                let fair = mulf(spare, self.price)?;
                let nq = Self::solve_target(self.qb, self.k, fair)?.checked_sub(self.qb)?;
                Some((self.tb, self.qb.checked_add(nq)?))
            }
            _ => {
                let spare = self.qb.checked_sub(self.tq)?;
                let fair = divf(spare, self.price)?;
                let nb = Self::solve_target(self.bb, self.k, fair)?.checked_sub(self.bb)?;
                Some((self.bb.checked_add(nb)?, self.tq))
            }
        }
    }

    /// (receive amount before fees, region the swap ends in: 0 ONE, 1 ABOVE_ONE, 2 BELOW_ONE)
    fn sell_base_move(&self, x: U256) -> Option<(U256, u8)> {
        let (nb, nq) = self.expected()?;
        Some(match self.rst {
            0 => (nq.checked_sub(Self::solve_trade(nq, nq, mulf(self.price, x)?, false, self.k)?)?, 2),
            1 => {
                let bp = nb.checked_sub(self.bb)?;
                let br = self.qb.checked_sub(nq)?;
                if x < bp {
                    let r = self.gi(nb, self.bb.checked_add(x)?, self.bb)?;
                    (if r > br { br } else { r }, 1)
                } else if x == bp {
                    (br, 0)
                } else {
                    let d = x.checked_sub(bp)?;
                    (br.checked_add(nq.checked_sub(Self::solve_trade(nq, nq, mulf(self.price, d)?, false, self.k)?)?)?, 2)
                }
            }
            _ => (self.qb.checked_sub(Self::solve_trade(nq, self.qb, mulf(self.price, x)?, false, self.k)?)?, 2),
        })
    }

    fn sell_base(&self, x: U256) -> Option<U256> {
        let recv = self.sell_base_move(x)?.0;
        let lpf = mulf(recv, self.lp)?;
        let mtf = mulf(recv, self.mt)?;
        recv.checked_sub(lpf)?.checked_sub(mtf)
    }

    fn one_buy(&self, amount: U256, tb: U256) -> Option<U256> {
        if amount >= tb { return None; }
        self.gi(tb, tb, tb - amount)
    }

    fn buy_base(&self, amount: U256) -> Option<U256> {
        Some(self.buy_move(self.buy_amount(amount)?)?.0)
    }

    /// The base amount taken from the curve to pay out `amount` (fees included).
    fn buy_amount(&self, amount: U256) -> Option<U256> {
        amount.checked_add(mulf(amount, self.lp)?)?.checked_add(mulf(amount, self.mt)?)
    }

    /// (quote paid, region the buy ends in) for taking `buy` base from the curve.
    fn buy_move(&self, buy: U256) -> Option<(U256, u8)> {
        let (nb, nq) = self.expected()?;
        match self.rst {
            0 => Some((self.one_buy(buy, nb)?, 1)),
            1 => {
                if buy >= self.bb { return None; }
                Some((self.gi(nb, self.bb, self.bb - buy)?, 1))
            }
            _ => {
                let back_pay = nq.checked_sub(self.qb)?;
                let back_recv = self.bb.checked_sub(nb)?;
                if buy < back_recv {
                    let q2 = Self::solve_trade(nq, self.qb, mulc(self.price, buy)?, true, self.k)?;
                    Some((q2.checked_sub(self.qb)?, 2))
                } else if buy == back_recv {
                    Some((back_pay, 0))
                } else {
                    Some((back_pay.checked_add(self.one_buy(buy - back_recv, nb)?)?, 1))
                }
            }
        }
    }
}

/// Whether every swap, any size and direction, reverts for a reason independent of the input. V1: `_TRADE_ALLOWED_` (slot 1 byte 25) false, or
/// buying and selling both disallowed (slot 3 bytes 0, 1), or its oracle's `getPrice()` reverting (external call; unless read from storage).
/// DPP Oracle / GSP with `_O_`: `_IS_ORACLE_ENABLED` (slot 1 byte 23) and `_O_` (slot 10 / 20) read from storage, and the oracle's `prices(base)`
/// reverting (external call, may read the clock). MagicLP: `_PROTOCOL_OWNED_POOL_ && _PAUSED_` (slot 0 bytes 22, 21; our executor is no operator).
/// GSP: OpenZeppelin `_status` (slot 0) == 2. DVM, DSP, DPP and DPP Advanced have no pause and no external price: never halted.
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    let a = pool.address;
    let price_fails = |o: Address| s.call(o, &[&sel("prices(address)")[..], &pad(p.base)[..]].concat()).and_then(|r| word(&r)).is_none();
    match p.kind {
        Kind::V1 => {
            let g = slot_fields(s, a, 3);
            fld(slot_fields(s, a, 1), 25, 1).is_zero() || (fld(g, 0, 1).is_zero() && fld(g, 1, 1).is_zero()) || (!p.oracle_const && s.call(p.oracle, &sel("getPrice()")).and_then(|r| word(&r)).is_none())
        }
        Kind::Magic => !fld(slot_fields(s, a, 0), 22, 1).is_zero() && !fld(slot_fields(s, a, 0), 21, 1).is_zero(),
        _ => {
            if p.kind == Kind::Gsp && slot_fields(s, a, 0) == U256::from(2u8) { return true; }
            match p.orc {
                1 => !fld(slot_fields(s, a, 1), 23, 1).is_zero() && price_fails(addr(slot_fields(s, a, 10))),
                2 => price_fails(addr(slot_fields(s, a, 20))),
                _ => false,
            }
        }
    }
}

#[cfg(test)]
mod bound_regressions {
    use super::*;

    #[test]
    fn state_curve_bounds_every_pmm_output() {
        // integer PMM receive amounts (before fees) stay under the majorant plus its rounding allowance: all three regions,
        // both sides, k from 0 to 1, prices over nine decades, sizes from 1 unit to past the reserves
        let (mut n, mut tight) = (0u32, f64::INFINITY);
        for kk in [0u64, 1, 30, 500, 900, 999, 1000] {
            for ip in [1u64, 1000, 1_000_000_000] {
                for r in 0..3u8 {
                    let (b, q) = (U256::from(10u128.pow(21)), U256::from(10u128.pow(21) * 7 / 3));
                    let mut st = Pmm { i: U256::from(ip) * U256::from(10u64.pow(15)), k: one() / U256::from(1000u16) * U256::from(kk), b, q, b0: b, q0: q, r, strict: false };
                    match r {
                        1 => st.q0 = q * U256::from(4u8) / U256::from(5u8),
                        2 => st.b0 = b * U256::from(4u8) / U256::from(5u8),
                        _ => {}
                    }
                    st.adjust().unwrap();
                    for sell_base in [true, false] {
                        let (rr, bb, c0) = pmm_curve(&st, sell_base).unwrap();
                        let k = f64u(st.k) / 1e18;
                        let up = if k > 0.0 && k < 1.0 { 2.0 / (1.0 - k) + 1.0 / ((1.0 - k) * k).sqrt() + 2.0 } else { 2.0 };
                        for t in 0..400 {
                            let x = 1.25f64.powi(t);
                            if x > 1e30 {
                                break;
                            }
                            let out = if sell_base { st.sell_base(U256::from(x as u128)) } else { st.sell_quote(U256::from(x as u128)) };
                            let Some((y, _)) = out else { continue };
                            let (y, h) = (f64u(y), up + c0 + rr * x / (1.0 + bb * x));
                            assert!(y <= h * (1.0 + 1e-12), "k {kk} i {ip} r {r} base {sell_base} x {x}: out {y} above {h}");
                            n += 1;
                            if y > 1e6 {
                                tight = tight.min(h / y);
                            }
                        }
                    }
                }
            }
        }
        println!("{n} outputs under the bound; closest ratio {tight}");
    }

    #[test]
    fn restoring_side_lies_under_its_pieces() {
        // the integer kernels' receive amounts (before fees) against `pieces`: the input split at the target between the
        // restoring side's piece (capped at the surplus) and the far side's, plus the jump at the target and the allowance.
        // Both restoring directions, k from 0 to 1, prices over nine decades, reserves from 10^4 to 10^24 units, the target
        // from just next to the reserve to 50 times it, inputs from 1 unit to past the target (and around it)
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut next = |m: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % m };
        let (mut n, mut tight, mut jumps) = (0u32, f64::INFINITY, (0.0f64, 0.0f64));
        for case in 0..6000u32 {
            let kk = [0u64, 1, 30, 500, 900, 999, 1000][(case % 7) as usize];
            let (ip, dec) = ([1u64, 1000, 1_000_000_000][next(3) as usize], [4u32, 9, 15, 18, 24][next(5) as usize]);
            // the reserve short of its target, and the other side's surplus over its own
            let short = U256::from(10u128.pow(dec)) * U256::from(1 + next(999)) / U256::from(1000u16);
            let over = U256::from(10u128.pow(dec)) * U256::from(1 + next(5000)) / U256::from(100u16);
            let sell_base = case % 2 == 0;
            let i = U256::from(ip) * U256::from(10u64.pow(15));
            let k = one() / U256::from(1000u16) * U256::from(kk);
            let rest = U256::from(next(3)) * U256::from(10u128.pow(dec)) / U256::from(2u8);
            let mut st = if sell_base {
                Pmm { i, k, b: short, q: rest + over, b0: U256::ZERO, q0: rest, r: 1, strict: case % 4 < 2 }
            } else {
                Pmm { i, k, b: rest + over, q: short, b0: rest, q0: U256::ZERO, r: 2, strict: case % 4 < 2 }
            };
            if st.adjust().is_none() {
                continue;
            }
            let (Some((r1, q1, jump)), Some((r2, b2, br))) = (near(&st, sell_base), pmm_curve(&st, sell_base)) else { continue };
            let (v, v0, far) = if sell_base { (st.b, st.b0, st.q0) } else { (st.q, st.q0, st.b0) };
            let (xt, allow) = (v0 - v, allowance(st.k));
            // (a target within a few units of the reserve is all jump: the surplus is paid at once)
            if xt >= U256::from(1_000_000u32) {
                jumps = (jumps.0.max(jump), jumps.1.max(jump / br.max(1.0)));
            }
            let mut xs: Vec<U256> = (0..230).map(|t| U256::from(1.35f64.powi(t) as u128)).collect();
            xs.extend([1u64, 2, 3, 7, 1000].iter().flat_map(|&o| [xt.saturating_sub(U256::from(o)), xt + U256::from(o)]));
            xs.push(xt);
            for x in xs.into_iter().filter(|x| !x.is_zero()) {
                let out = if sell_base { st.sell_base(x) } else { st.sell_quote(x) };
                let Some((y, _)) = out else { continue };
                let (z1, z2) = (f64u(x.min(xt)), f64u(x.saturating_sub(xt)));
                let h = jump + allow + (r1 * z1 / (1.0 + r1 * q1 * z1)).min(br) + if far.is_zero() { 0.0 } else { r2 * z2 / (1.0 + b2 * z2) };
                let y = f64u(y);
                assert!(y <= h * (1.0 + 1e-12), "case {case} k {kk} i {ip} base {sell_base} v {v} v0 {v0} x {x}: out {y} above {h} (jump {jump})");
                n += 1;
                if y > 1e6 && x < xt {
                    tight = tight.min(h / y);
                }
            }
        }
        println!("{n} outputs under their pieces; closest ratio before the target {tight}; largest jump at a target 10^6 units or more away {:.3e} units, {:.3e} of the surplus", jumps.0, jumps.1);
        assert!(n > 100_000);
    }

    #[test]
    fn integer_quadratic_output_can_exceed_continuous_jensen_upper() {
        // Admissible PMM arithmetic inputs, not an observed on-chain opportunity.
        // Internal discriminant rounding prevents using the continuous bound
        // without a separately proved integer-error allowance.
        let mut st = Pmm {
            i: one(), k: one() / U256::from(100u8), b: U256::from(9655u64),
            q: U256::from(19575u64), b0: U256::ZERO, q0: U256::from(1000u64),
            r: 1, strict: false,
        };
        st.adjust().unwrap();
        assert_eq!(st.b0, U256::from(27885u64));
        let input = U256::from(107u64);
        let output = st.sell_quote(input).unwrap().0;
        assert_eq!(output, U256::from(102u64));

        // i=1, k=1/100. m=M/(100*B^2), p=B0^2/M.
        // Jensen output = 100*B^2*M*x / (M^2+100*B*B0^2*x).
        let hundred = U256::from(100u8);
        let m = U256::from(99u8) * st.b * st.b + st.b0 * st.b0;
        let numerator = hundred * st.b * st.b * m * input;
        let denominator = m * m + hundred * st.b * st.b0 * st.b0 * input;
        assert!(U256::from(100u64) * denominator > numerator);
        assert!(output * denominator > numerator);
    }

    #[test]
    fn floored_output_fee_can_exceed_continuous_fee_adjustment() {
        let gross = U256::from(333u64);
        let fee_rate = one() * U256::from(3u8) / U256::from(1000u64);
        let net = gross - mulf(gross, fee_rate).unwrap();
        assert_eq!(net, gross);
        assert!(net * one() > gross * (one() - fee_rate));
    }

    struct Mk(std::collections::HashMap<(Address, B256), U256>);
    impl State for Mk {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 0 }
    }

    /// A DSP pool (base = tokens[0]) with zero fees and the given reserves, targets, R, K, I; balances held = reserves.
    fn dsp(b: U256, q: U256, b0: U256, q0: U256, r: u64, k: U256, i: U256) -> (Params, Mk, Pool) {
        let (pa, base, quote) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let p = Params { kind: Kind::Dsp, ver: "DSP 1.0.1", base, model: Address::ZERO, fee: 3, oracle: Address::ZERO, oracle_const: false, min: false, orc: 0, bal: [Some(0), Some(0)], rs: 3, mtf: [21, 22] };
        let mut m = std::collections::HashMap::new();
        m.insert((pa, key(3)), b | (q << 112usize));
        m.insert((pa, key(5)), b0 | (q0 << 112usize) | (U256::from(r) << 224usize));
        m.insert((pa, key(16)), k);
        m.insert((pa, key(17)), i);
        for (t, v) in [(base, b), (quote, q)] {
            m.insert((t, B256::from(U256::from_be_bytes(keccak256([&pad(pa)[..], &pad_u(0)[..]].concat()).0))), v);
        }
        (p, Mk(m), Pool { address: pa, hub: Address::ZERO, id: B256::ZERO, tokens: vec![base, quote] })
    }

    #[test]
    fn pieces_bound_every_quote_with_fees_and_a_donated_balance() {
        // `pieces` end to end through `quote` (review 2026-11-10): the lp fee, a balance above the reserve credited as
        // input, both restoring directions. Every output is at most the constant plus the best split of the input between
        // the pieces (a scan of splits, with the ends and the first piece's cap: at most the true supremum)
        let mut seed = 0x2545f4914f6cdd1du64;
        let mut next = |m: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % m };
        let (mut n, mut made, mut tight) = (0u32, 0u32, f64::INFINITY);
        for case in 0..1500u32 {
            let kk = [0u64, 1, 30, 500, 900, 999, 1000][(case % 7) as usize];
            let (ip, dec) = ([1u64, 1000, 1_000_000_000][next(3) as usize], [9u32, 15, 18, 21][next(4) as usize]);
            let unit = U256::from(10u128.pow(dec));
            let (short, over, rest) = (unit * U256::from(1 + next(999)) / U256::from(1000u16), unit * U256::from(1 + next(5000)) / U256::from(100u16), unit * U256::from(next(3)) / U256::from(2u8));
            let sell_base = case % 2 == 0;
            let (i, k) = (U256::from(ip) * U256::from(10u64.pow(15)), one() / U256::from(1000u16) * U256::from(kk));
            let (b, q, b0, q0, r) = if sell_base { (short, rest + over, U256::ZERO, rest, 1) } else { (rest + over, short, rest, U256::ZERO, 2) };
            let (p, mut s, pool) = dsp(b, q, b0, q0, r, k, i);
            let (ti, tj) = if sell_base { (0, 1) } else { (1, 0) };
            // an lp fee up to 1%, and two cases in three a balance of the input token above its reserve
            s.0.insert((pool.address, key(15)), one() / U256::from(10_000u16) * U256::from(next(100)));
            let d = if case % 3 == 0 { U256::ZERO } else { unit * U256::from(next(1000)) / U256::from(100_000u32) };
            s.0.insert((pool.tokens[ti], B256::from(U256::from_be_bytes(keccak256([&pad(pool.address)[..], &pad_u(0)[..]].concat()).0))), short + d);
            let Some((c, v)) = pieces(&p, &s, &pool, ti, tj) else { continue };
            made += 1;
            let piece = |p: &[f64; 3], z: f64| (p[0] * z / (1.0 + p[0] * p[1] * z)).min(p[2]);
            for t in 0..120 {
                let x = U256::from(1.5f64.powi(t) as u128);
                let Some(y) = quote(&p, &s, &pool, ti, tj, x) else { continue };
                let (xf, y) = (f64u(x), f64u(y));
                // where the first piece reaches its cap
                let full = if v[0][1] * v[0][2] < 1.0 { v[0][2] / (v[0][0] * (1.0 - v[0][1] * v[0][2])) } else { f64::INFINITY };
                let best = (0..=400).map(|t| xf * t as f64 / 400.0).chain([full.min(xf)]).map(|z| piece(&v[0], z) + v.get(1).map_or(0.0, |w| piece(w, xf - z))).fold(0.0, f64::max);
                assert!(y <= (c + best) * (1.0 + 1e-12) + 1.0, "case {case} k {kk} base {sell_base} d {d} x {x}: out {y} above {c} + {best}");
                n += 1;
                if y > 1e6 {
                    tight = tight.min((c + best) / y);
                }
            }
        }
        println!("{made} states with pieces, {n} quotes under them; closest ratio {tight}");
        assert!(made > 1000 && n > 50_000);
    }

    /// min(c + r x / (1 + b x), cap) with outward rounding, against fup of the exact output
    fn covers(p: &Params, s: &Mk, pool: &Pool, i: usize, j: usize, x: U256, want: U256) {
        let y = quote(p, s, pool, i, j, x).unwrap();
        assert_eq!(y, want);
        let (c, r, b, cap) = curve(p, s, pool, i, j).unwrap();
        let h = up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(cap);
        assert!(fup(y) <= h, "output {y} above bound {h}");
    }

    #[test]
    fn audit_r1_near_one_k_branches_on_integers() {
        // K = E - d, balanced reserves E, input 1: output floor(E / 2d) (the float K rounded to 1 and took the 2.0 endpoint)
        for d in 1..=64u64 {
            let e = one();
            let (p, s, pool) = dsp(e, e, e, e, 0, e - U256::from(d), e);
            covers(&p, &s, &pool, 0, 1, U256::from(1u8), e / U256::from(2 * d));
        }
    }

    #[test]
    fn audit_r1_transition_surplus() {
        // R = ABOVE_ONE, target width 0 but surplus Q - Q0 = E/2: output br + ONE(1) = 1499999999500000001
        let e = one();
        let (w, br) = (U256::from(10u8).pow(U256::from(27u8)), e / U256::from(2u8));
        let (p, s, pool) = dsp(e, w + br, e, w, 1, br, one2());
        covers(&p, &s, &pool, 0, 1, U256::from(1u8), U256::from(1499999999500000001u64));
        // predecessor: from R = ONE, selling E/2 quote leaves ABOVE_ONE with zero base paid at these scales
        let st = Pmm { i: one2(), k: br, b: e, q: w, b0: e, q0: w, r: 0, strict: false };
        assert_eq!(st.sell_quote(br).unwrap(), (U256::ZERO, 1));
    }

    #[test]
    fn audit_r1_cap_rounds_up() {
        // Q = 2^55 + 3, K = 0, R = ONE: selling Q base pays Q; the nearest-rounded cap was 3 below
        let q = (U256::from(1u8) << 55usize) + U256::from(3u8);
        let (p, s, pool) = dsp(U256::from(1u8), q, U256::from(1u8), q, 0, U256::ZERO, one());
        covers(&p, &s, &pool, 0, 1, q, q);
    }
}
