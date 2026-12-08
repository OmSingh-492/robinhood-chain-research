use alloy_primitives::{Address, B256, U256, keccak256};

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

/// Where an array's element 0 lives: `Seq(slot)` (consecutive) or `Hash(slot)` (keccak(slot) + i, Vyper 0.2 and Solidity).
#[derive(Clone, Copy, Debug)]
enum Arr {
    Seq(u64),
    Hash(u64),
}

#[derive(Clone, Debug)]
enum Bal {
    Store(Arr),
    Token { admin: Arr, gauge: Option<Address> },
    Ng { stored: Arr, admin: Arr, rebasing: bool },
    /// ETH / token pool whose token rate is an oracle's `latestAnswer()`; the stored balances include no admin fees (Vyper 0.3.1, coin 0 is native ETH)
    Feed { at: Arr, feed: Address },
}

#[derive(Clone, Debug)]
struct Base {
    addr: Address,
    rates: [U256; 2],
    bal: Arr,
    a: u64,
    ts: u64,
}

#[derive(Clone, Debug)]
pub struct Params {
    n: usize,
    coins: Vec<Address>,
    rates: Vec<U256>,
    oracle: bool,
    v037: bool,
    dxn: bool,
    bal: Bal,
    a: u64,
    ap: U256,
    fee: u64,
    admin: Option<u64>,
    offpeg: Option<u64>,
    sol: bool,
    base: Option<Base>,
}

const BASE_GAUGE: Address = alloy_primitives::address!("0xbF7E49483881C76487b0989CD7d9A8239B20CA41");
/// The factory that deployed every stableswap-NG pool we track; its `get_pool_asset_types` is the only on-chain trace of the immutable asset types.
const ETH: Address = alloy_primitives::address!("0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");
const NG_FACTORY: Address = alloy_primitives::address!("0x9AF14D26075f142eb3F292D5065EB3faa646167b");

fn p18() -> U256 {
    U256::from(10u64).pow(U256::from(18u64))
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

fn dynarr(v: &[u8]) -> Option<Vec<U256>> {
    let n = word(v, 1)?.to::<usize>();
    (0..n).map(|k| word(v, 2 + k)).collect()
}

fn callu(s: &dyn State, a: Address, sig: &str, args: &[U256]) -> Option<U256> {
    word(&s.call(a, &cd(sig, args))?, 0)
}

fn sl(s: &dyn State, a: Address, k: u64) -> U256 {
    s.slot(a, B256::from(U256::from(k)))
}

fn arr(s: &dyn State, a: Address, at: Arr, i: usize) -> U256 {
    match at {
        Arr::Seq(b) => sl(s, a, b + i as u64),
        Arr::Hash(h) => {
            let base = U256::from_be_bytes(keccak256(U256::from(h).to_be_bytes::<32>()).0);
            s.slot(a, B256::from(base + U256::from(i)))
        }
    }
}

fn within1(a: U256, b: U256) -> bool {
    if a > b { a - b <= U256::from(1u8) } else { b - a <= U256::from(1u8) }
}

fn coins_of(s: &dyn State, a: Address) -> Option<Vec<Address>> {
    let mut v = Vec::new();
    for i in 0..8u64 {
        match s.call(a, &cd("coins(uint256)", &[U256::from(i)])).and_then(|r| word(&r, 0)) {
            Some(w) if !w.is_zero() => v.push(Address::from_word(B256::from(w))),
            _ => break,
        }
    }
    (v.len() >= 2).then_some(v)
}

fn decimals_rates(s: &dyn State, coins: &[Address]) -> Option<Vec<U256>> {
    coins
        .iter()
        .map(|c| {
            let d = if *c == ETH { U256::from(18u8) } else { callu(s, *c, "decimals()", &[])? };
            Some(U256::from(10u64).pow(U256::from(36u64).checked_sub(d)?))
        })
        .collect()
}

fn ramp(s: &dyn State, a: Address, k: u64) -> Option<U256> {
    let (a0, a1, t0, t1) = (sl(s, a, k), sl(s, a, k + 1), sl(s, a, k + 2), sl(s, a, k + 3));
    let ts = U256::from(s.timestamp());
    if ts < t1 {
        let (num, den) = (ts.checked_sub(t0)?, t1.checked_sub(t0)?);
        if a1 > a0 {
            a0.checked_add((a1 - a0).checked_mul(num)?.checked_div(den)?)
        } else {
            a0.checked_sub((a0 - a1).checked_mul(num)?.checked_div(den)?)
        }
    } else {
        Some(a1)
    }
}

/// get_D / Solidity get_D. `sol` selects the Solidity D_P order (Saddle, Pancake).
fn get_d(xp: &[U256], a: U256, ap: U256, sol: bool) -> Option<U256> {
    let n = U256::from(xp.len());
    let mut s = U256::ZERO;
    for x in xp {
        s = s.checked_add(*x)?;
    }
    if s.is_zero() {
        return Some(U256::ZERO);
    }
    let ann = a.checked_mul(n)?;
    let mut d = s;
    for _ in 0..255 {
        let mut dp = d;
        for x in xp {
            dp = if sol { dp.checked_mul(d)?.checked_div(x.checked_mul(n)?)? } else { dp.checked_mul(d)?.checked_div(*x)? };
        }
        if !sol {
            dp = dp.checked_div(n.pow(n))?;
        }
        let prev = d;
        let num = ann.checked_mul(s)?.checked_div(ap)?.checked_add(dp.checked_mul(n)?)?.checked_mul(d)?;
        let den = ann.checked_sub(ap)?.checked_mul(d)?.checked_div(ap)?.checked_add((n + U256::from(1u8)).checked_mul(dp)?)?;
        d = num.checked_div(den)?;
        if within1(d, prev) {
            return Some(d);
        }
    }
    None
}

fn get_y(i: usize, j: usize, x: U256, xp: &[U256], a: U256, d: U256, ap: U256) -> Option<U256> {
    let n = U256::from(xp.len());
    let ann = a.checked_mul(n)?;
    let (mut c, mut s) = (d, U256::ZERO);
    for (k, xk) in xp.iter().enumerate() {
        let v = if k == i {
            x
        } else if k != j {
            *xk
        } else {
            continue;
        };
        s = s.checked_add(v)?;
        c = c.checked_mul(d)?.checked_div(v.checked_mul(n)?)?;
    }
    c = c.checked_mul(d)?.checked_mul(ap)?.checked_div(ann.checked_mul(n)?)?;
    let b = s.checked_add(d.checked_mul(ap)?.checked_div(ann)?)?;
    let mut y = d;
    for _ in 0..255 {
        let prev = y;
        y = y.checked_mul(y)?.checked_add(c)?.checked_div(y.checked_mul(U256::from(2u8))?.checked_add(b)?.checked_sub(d)?)?;
        if within1(y, prev) {
            return Some(y);
        }
    }
    None
}

fn base_vp(s: &dyn State, b: &Base) -> Option<U256> {
    let xp: Vec<U256> = (0..2).map(|k| Some(b.rates[k].checked_mul(arr(s, b.addr, b.bal, k))? / p18())).collect::<Option<_>>()?;
    let d = get_d(&xp, ramp(s, b.addr, b.a)?, U256::from(100u64), false)?;
    d.checked_mul(p18())?.checked_div(sl(s, b.addr, b.ts))
}

fn held(s: &dyn State, coin: Address, me: Address) -> Option<U256> {
    word(&s.call(coin, &cd("balanceOf(address)", &[U256::from_be_slice(me.as_slice())]))?, 0)
}

fn balances(p: &Params, s: &dyn State, me: Address) -> Option<Vec<U256>> {
    (0..p.n)
        .map(|k| match &p.bal {
            Bal::Store(b) | Bal::Feed { at: b, .. } => Some(arr(s, me, *b, k)),
            Bal::Ng { stored, admin, rebasing } => {
                let base = if *rebasing { held(s, p.coins[k], me)? } else { arr(s, me, *stored, k) };
                base.checked_sub(arr(s, me, *admin, k))
            }
            Bal::Token { admin, gauge } => {
                let holder = if k == 1 { gauge.unwrap_or(p.coins[k]) } else { p.coins[k] };
                let held = word(&s.call(holder, &cd("balanceOf(address)", &[U256::from_be_slice(me.as_slice())]))?, 0)?;
                held.checked_sub(arr(s, me, *admin, k))
            }
        })
        .collect()
}

fn dyn_fee(xpi: U256, xpj: U256, fee: U256, offpeg: U256) -> Option<U256> {
    let fd = U256::from(10_000_000_000u64);
    if offpeg <= fd {
        return Some(fee);
    }
    let xps2 = (xpi.checked_add(xpj)?).checked_pow(U256::from(2u8))?;
    let k = (offpeg - fd).checked_mul(U256::from(4u8))?.checked_mul(xpi)?.checked_mul(xpj)?.checked_div(xps2)?;
    offpeg.checked_mul(fee)?.checked_div(k.checked_add(fd)?)
}

impl Params {
    pub fn family(&self) -> &'static str {
        match (self.offpeg.is_some(), self.sol, self.ap == U256::from(1u8), self.base.is_some()) {
            (true, ..) => "ng",
            (_, true, true, _) => "pancake",
            (_, true, _, _) => "saddle",
            (_, _, _, true) => "meta",
            _ => "vyper",
        }
    }
}

pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let me = p.address;
    if callu(s, me, "offpeg_fee_multiplier()", &[]).is_some() {
        // NG metapools (BASE_POOL) keep their balances in another layout: not modelled
        if callu(s, me, "BASE_POOL()", &[]).is_some() {
            return None;
        }
        let coins = coins_of(s, me)?;
        let n = coins.len();
        let rates = decimals_rates(s, &coins)?;
        let types = s.call(NG_FACTORY, &cd("get_pool_asset_types(address)", &[U256::from_be_slice(me.as_slice())])).and_then(|r| dynarr(&r)).filter(|t| t.len() == n);
        let has = |t: &[U256], v: u8| t.iter().any(|x| *x == U256::from(v));
        // a reverting stored_rates() (stale oracle, failing vault) means a rate source exists: every swap reverts while it does
        let oracle = types.as_ref().is_some_and(|t| has(t, 1) || has(t, 3)) || s.call(me, &cd("stored_rates()", &[])).and_then(|r| dynarr(&r)).is_none_or(|r| r != rates);
        let mut out = Params { dxn: false, n, coins, rates, oracle, v037: false, bal: Bal::Ng { stored: Arr::Seq(2), admin: Arr::Seq(17), rebasing: false }, a: 12, ap: U256::from(100u64), fee: 10, admin: None, offpeg: Some(11), sol: false, base: None };
        let want: Vec<U256> = (0..n).map(|k| callu(s, me, "balances(uint256)", &[U256::from(k)])).collect::<Option<_>>()?;
        let order = match &types { Some(t) => vec![has(t, 2)], None => vec![false, true] };
        // the pool's own balances() view must reproduce the layout and the balance rule chosen
        return order.into_iter().find_map(|rebasing| {
            out.bal = Bal::Ng { stored: Arr::Seq(2), admin: Arr::Seq(17), rebasing };
            (balances(&out, s, me).as_ref() == Some(&want)).then(|| out.clone())
        });
    }
    if callu(s, me, "getAPrecise()", &[]).is_some() {
        let raw = s.call(me, &cd("swapStorage()", &[]))?;
        let ss: Vec<U256> = (0..5).map(|k| word(&raw, k)).collect::<Option<_>>()?;
        let base = [51u64, 201].into_iter().find(|&b| sl(s, me, b) == ss[0] && sl(s, me, b + 1) == ss[1] && sl(s, me, b + 4) == ss[4])?;
        let clone = sl(s, me, base + 6) > U256::from(1u8) << 100;
        let (pre, bal) = if clone { (base + 8, base + 9) } else { (base + 9, base + 10) };
        let n = sl(s, me, pre).to::<usize>();
        let rates = (0..n).map(|k| arr(s, me, Arr::Hash(pre), k).checked_mul(p18())).collect::<Option<Vec<_>>>()?;
        return Some(Params { dxn: false, n, coins: vec![], rates, oracle: false, v037: false, bal: Bal::Store(Arr::Hash(bal)), a: base, ap: U256::from(100u64), fee: base + 4, admin: Some(base + 5), offpeg: None, sol: true, base: None });
    }
    if callu(s, me, "RATES(uint256)", &[U256::ZERO]).is_some() {
        let rates = vec![sl(s, me, 4), sl(s, me, 5)];
        return Some(Params { dxn: false, n: 2, coins: vec![], rates, oracle: false, v037: false, bal: Bal::Store(Arr::Seq(8)), a: 14, ap: U256::from(1u8), fee: 10, admin: None, offpeg: None, sol: true, base: None });
    }
    vyper(s, p)
}

fn find_arr(s: &dyn State, a: Address, want: &[U256]) -> Option<Arr> {
    (0..40u64).flat_map(|k| [Arr::Seq(k), Arr::Hash(k)]).find(|&c| (0..want.len()).all(|k| arr(s, a, c, k) == want[k]))
}

fn vyper(s: &dyn State, p: &Pool) -> Option<Params> {
    let me = p.address;
    let coins = coins_of(s, me)?;
    let n = coins.len();
    let fee_v = callu(s, me, "fee()", &[])?;
    let fee = (0..16u64).find(|&k| !fee_v.is_zero() && sl(s, me, k) == fee_v)?;
    let (a0, a1, t0, t1) = (callu(s, me, "initial_A()", &[])?, callu(s, me, "future_A()", &[])?, callu(s, me, "initial_A_time()", &[])?, callu(s, me, "future_A_time()", &[])?);
    let a = (fee + 1..fee + 6).find(|&k| sl(s, me, k) == a0 && sl(s, me, k + 1) == a1 && sl(s, me, k + 2) == t0 && sl(s, me, k + 3) == t1)?;
    let v037 = callu(s, me, "last_price()", &[]).is_some();
    let rates = decimals_rates(s, &coins)?;
    let is_meta = callu(s, coins[1], "get_virtual_price()", &[]).is_some();
    let base = if is_meta { Some(meta_base(s, coins[1])?) } else { None };
    let want: Vec<U256> = (0..n).map(|k| callu(s, me, "balances(uint256)", &[U256::from(k)])).collect::<Option<_>>()?;
    let bal = match find_arr(s, me, &want) {
        Some(at) if coins[0] == ETH && callu(s, me, "oracle()", &[]).is_some() => {
            let feed = Address::from_word(B256::from(callu(s, me, "oracle()", &[])?));
            return Some(Params { dxn: true, n, coins, rates, oracle: false, v037, bal: Bal::Feed { at, feed }, a, ap: U256::from(100u64), fee, admin: None, offpeg: None, sol: false, base });
        }
        Some(at) => Bal::Store(at),
        None => {
            let admin_want: Vec<U256> = (0..n).map(|k| callu(s, me, "admin_balances(uint256)", &[U256::from(k)])).collect::<Option<_>>()?;
            let admin = find_arr(s, me, &admin_want)?;
            let mut out = Params { dxn: false, n, coins: coins.clone(), rates: rates.clone(), oracle: false, v037, bal: Bal::Token { admin, gauge: None }, a, ap: U256::from(100u64), fee, admin: None, offpeg: None, sol: false, base: base.clone() };
            if balances(&out, s, me).as_ref() != Some(&want) {
                out.bal = Bal::Token { admin, gauge: Some(BASE_GAUGE) };
                if balances(&out, s, me)? != want {
                    return None;
                }
            }
            out.dxn = pick_dxn(&out, s, me);
            return Some(out);
        }
    };
    let mut out = Params { dxn: false, n, coins, rates, oracle: false, v037, bal, a, ap: U256::from(100u64), fee, admin: None, offpeg: None, sol: false, base };
    out.dxn = pick_dxn(&out, s, me);
    Some(out)
}

/// The D_P order of a Vyper template: the sources of the 2-coin plain templates (0.2.12 to 0.3.7) divide `D * D / x0 * D / x1 / N^N`, every 3- and
/// 4-coin plain template and every metapool divides `D_P * D / (x * N)` per coin. The pool's virtual price decides when it separates the two
/// (it often does not: the orders differ by a wei or two of D), the template rule otherwise.
fn pick_dxn(p: &Params, s: &dyn State, me: Address) -> bool {
    let (plain, per_coin) = (vp_matches(p, s, me, false) == Some(true), vp_matches(p, s, me, true) == Some(true));
    if plain != per_coin { per_coin } else { p.n != 2 || p.base.is_some() }
}

/// Does D (under the given D_P variant) reproduce the pool's own get_virtual_price() = D * 1e18 / totalSupply?
fn vp_matches(p: &Params, s: &dyn State, me: Address, dxn: bool) -> Option<bool> {
    let mut rates = p.rates.clone();
    if let Some(b) = &p.base {
        rates[1] = base_vp(s, b)?;
    }
    let bal = balances(p, s, me)?;
    let xp: Vec<U256> = (0..p.n).map(|k| rates[k].checked_mul(bal[k]).map(|v| v / p18())).collect::<Option<_>>()?;
    let d = get_d(&xp, ramp(s, me, p.a)?, p.ap, dxn)?;
    let ts = callu(s, me, "totalSupply()", &[])?;
    Some(d.checked_mul(p18())?.checked_div(ts)? == callu(s, me, "get_virtual_price()", &[])?)
}

fn meta_base(s: &dyn State, b: Address) -> Option<Base> {
    let ts_v = callu(s, b, "totalSupply()", &[])?;
    let ts = (0..40u64).find(|&k| sl(s, b, k) == ts_v)?;
    let (a0, a1, t0, t1) = (callu(s, b, "initial_A()", &[])?, callu(s, b, "future_A()", &[])?, callu(s, b, "initial_A_time()", &[])?, callu(s, b, "future_A_time()", &[])?);
    let a = (0..40u64).find(|&k| sl(s, b, k) == a0 && sl(s, b, k + 1) == a1 && sl(s, b, k + 2) == t0 && sl(s, b, k + 3) == t1)?;
    let want = [callu(s, b, "balances(uint256)", &[U256::ZERO])?, callu(s, b, "balances(uint256)", &[U256::from(1u8)])?];
    let bal = (0..40u64).flat_map(|k| [Arr::Seq(k), Arr::Hash(k)]).find(|&c| arr(s, b, c, 0) == want[0] && arr(s, b, c, 1) == want[1])?;
    let r = decimals_rates(s, &coins_of(s, b)?)?;
    let base = Base { addr: b, rates: [r[0], r[1]], bal, a, ts };
    (base_vp(s, &base)? == callu(s, b, "get_virtual_price()", &[])?).then_some(base)
}

/// Rates, normalized balances and the current A that a swap prices against.
fn pool_xp(p: &Params, s: &dyn State, me: Address) -> Option<(Vec<U256>, Vec<U256>, U256)> {
    let mut rates = p.rates.clone();
    if p.oracle {
        rates = dynarr(&s.call(me, &cd("stored_rates()", &[]))?)?;
    }
    if let Bal::Feed { feed, .. } = &p.bal {
        rates[1] = callu(s, *feed, "latestAnswer()", &[]).filter(|v| *v < U256::from(1u8) << 255usize)?;
    }
    if let Some(b) = &p.base {
        rates[1] = base_vp(s, b)?;
    }
    let bal = balances(p, s, me)?;
    let xp: Vec<U256> = (0..p.n).map(|k| rates[k].checked_mul(bal[k]).map(|v| v / p18())).collect::<Option<_>>()?;
    Some((rates, xp, ramp(s, me, p.a)?))
}

pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let me = pool.address;
    if i == j || i >= p.n || j >= p.n {
        return None;
    }
    if matches!(p.bal, Bal::Feed { .. }) && !sl(s, me, p.a + 9).is_zero() {
        return None;
    }
    let (rates, xp, a) = pool_xp(p, s, me)?;
    let fee = sl(s, me, p.fee);
    let fd = U256::from(10_000_000_000u64);
    let d = get_d(&xp, a, p.ap, p.sol || p.dxn)?;
    let xi = xp[i].checked_add(x.checked_mul(rates[i])? / p18())?;
    let y = get_y(i, j, xi, &xp, a, d, p.ap)?;
    let dy = xp[j].checked_sub(y)?.checked_sub(U256::from(1u8))?;
    let adm = match p.admin {
        Some(k) => sl(s, me, k),
        None => U256::from(5_000_000_000u64),
    };
    let rj = rates[j];
    let (out, ok) = if let Some(m) = p.offpeg {
        let f = dyn_fee((xp[i] + xi) / U256::from(2u8), (xp[j] + y) / U256::from(2u8), fee, sl(s, me, m))?;
        let out = dy.checked_sub(dy.checked_mul(f)? / fd)?.checked_mul(p18())? / rj;
        let avail = match &p.bal {
            Bal::Ng { rebasing: true, .. } => held(s, p.coins[j], me)?,
            Bal::Ng { stored, .. } => arr(s, me, *stored, j),
            _ => return None,
        };
        (out, avail >= out)
    } else {
        let dyf = dy.checked_mul(fee)? / fd;
        let out = dy.checked_sub(dyf)?.checked_mul(p18())? / rj;
        let admin = dyf.checked_mul(adm)? / fd * p18() / rj;
        (out, store_ok(p, s, me, j, out.checked_add(admin)?))
    };
    // exchange() prices the post-swap xp (oracle update) before moving tokens: these checks make quote None where it reverts.
    let mut post = xp.clone();
    post[i] = xi;
    post[j] = y;
    if p.offpeg.is_some() {
        get_p_checked(&post, a, d)?;
        if d >= U256::from(1u8) << 128usize {
            return None;
        }
    }
    if p.v037 {
        let v = get_p_v037(&post, a, d)?;
        if !v.is_zero() && v >= U256::from(1u8) << 128usize {
            return None;
        }
    }
    ok.then_some(out)
}

/// Vyper 0.3.7 `_get_p` (checked) as run by `save_p` inside `exchange`; the price is then packed with an assert < 2^128.
fn get_p_v037(xp: &[U256], a: U256, d: U256) -> Option<U256> {
    let n = U256::from(xp.len());
    let ann = a.checked_mul(n)?;
    let mut dr = d.checked_div(n.pow(n))?;
    for x in xp {
        dr = dr.checked_mul(d)?.checked_div(*x)?;
    }
    let t0 = ann.checked_mul(xp[0])?.checked_div(U256::from(100u64))?;
    let num = p18().checked_mul(t0.checked_add(dr.checked_mul(xp[0])?.checked_div(xp[1])?)?)?;
    num.checked_div(t0.checked_add(dr)?)
}

/// Vyper `_get_p` with checked 256-bit arithmetic, as run by `upkeep_oracles` inside `exchange`.
fn get_p_checked(xp: &[U256], a: U256, d: U256) -> Option<()> {
    let n = U256::from(xp.len());
    let ann = a.checked_mul(n)?;
    let mut dr = d.checked_div(n.pow(n))?;
    for x in xp {
        dr = dr.checked_mul(d)?.checked_div(*x)?;
    }
    let xp0_a = ann.checked_mul(xp[0])?.checked_div(U256::from(100u64))?;
    for x in &xp[1..] {
        let t = dr.checked_mul(xp[0])?.checked_div(*x)?;
        p18().checked_mul(xp0_a.checked_add(t)?)?.checked_div(xp0_a.checked_add(dr)?)?;
    }
    Some(())
}

/// The swap reverts when it would take more than the template's stored balance of coin `j` (storage templates).
fn store_ok(p: &Params, s: &dyn State, me: Address, j: usize, need: U256) -> bool {
    match &p.bal {
        Bal::Store(b) => arr(s, me, *b, j) >= need,
        Bal::Feed { .. } => if j == 0 { s.balance(me) >= need } else { held(s, p.coins[1], me).is_some_and(|h| h >= need) },
        _ => true,
    }
}

fn fl(v: U256) -> f64 {
    v.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// A bound (never below) on the marginal output per input at every input from x on, in token units. With X the input coin's reserve (xp units) and
/// m = -dy/dX the fee-free rate, out = g (1 - f), g = xp_j - y, so the rate is r = m (1 - f) - g f'. Facts for the real-valued curve:
/// (1) y(X) is convex (the invariant's level set bounds the convex set {A n^n sum x - D^(n+1)/(n^n prod x) >= const}), so m only falls;
/// (2) fixed fee: r = m (1 - f), and the right-derivative m(X0) (1 - f) bounds everything beyond. Off-peg fee: f = o f0 / (o - (o-1) t^2) with
/// t = (u - w)/(u + w), u = (xp_i + X)/2, w = (xp_j + y)/2 the pair the fee sees. t' = (w + m u)/(u + w)^2 > 0, so t only rises, |t| falls up to the
/// balance point u = w, f falls (g, 1 - f rise) and f' < 0 there; past it f' >= 0, so r <= m (1 - f) <= m_bal (1 - f0), f0 the fee at balance.
/// (3) On a cell [a, b] before balance: m <= m_a, 1 - f <= 1 - f_b (1 - f0 for the cell holding the balance point), g <= g_b, and
/// |f'| = 2 o f0 (o-1) |t| t' / (o - (o-1) t^2)^2 <= 2 o f0 (o-1) |t_a| T / (o - (o-1) t_a^2)^2 with t' <= T = (w_a + m_a u_b) / L^2,
/// L = (u + w)_a - max(m_a - 1, 0) (X_b - X_a)/2 <= u + w (u + w is convex in X). So r <= m_a (1 - f_b) + g_b max|f'| on the cell; the answer is the
/// largest cell bound (cells grow 1.1x from the swap's end), times 1 + 1e-8 for the f64 arithmetic.
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let me = pool.address;
    let (rates, xp, a) = pool_xp(p, s, me)?;
    let d = get_d(&xp, a, p.ap, p.sol || p.dxn)?;
    let (n, df, ann) = (p.n as f64, fl(d), fl(a) * p.n as f64 / fl(p.ap));
    let f0 = fl(sl(s, me, p.fee)) / 1e10;
    let o = p.offpeg.map(|k| fl(sl(s, me, k)) / 1e10).filter(|o| *o > 1.0);
    let (xi0, xj0) = (fl(xp[i]), fl(xp[j]));
    // (m, g, u, w) once the input coin's reserve is xi
    let at = |xi: U256| -> Option<(f64, f64, f64, f64)> {
        let y = get_y(i, j, xi, &xp, a, d, p.ap)?;
        let mut v: Vec<f64> = xp.iter().map(|t| fl(*t)).collect();
        (v[i], v[j]) = (fl(xi), fl(y));
        let dp = v.iter().fold(df, |dp, t| dp * df / (t * n));
        Some(((ann + dp / v[i]) / (ann + dp / v[j]), xj0 - v[j], (xi0 + v[i]) / 2.0, (xj0 + v[j]) / 2.0))
    };
    let phi = |u: f64, w: f64, o: f64| o * f0 / (1.0 + (o - 1.0) * 4.0 * u * w / ((u + w) * (u + w)));
    let xi = xp[i].checked_add(x.checked_mul(rates[i])? / p18())?;
    let (ma, ga, ua, wa) = at(xi)?;
    let mut best = ma * (1.0 - o.map_or(f0, |o| phi(ua, wa, o)));
    if let Some(o) = o.filter(|_| ua < wa) {
        let (mut xa, mut dx, mut cell) = (xi, xi - xp[i], (ma, ga, ua, wa));
        for _ in 0..2000 {
            dx += dx / U256::from(10u8) + U256::from(1u8);
            let Some(xb) = xp[i].checked_add(dx) else { break };
            let Some((mb, gb, ub, wb)) = at(xb) else { break };
            let (ma, _, ua, wa) = cell;
            let ta = (ua - wa) / (ua + wa);
            let l = ua + wa - (ma - 1.0).max(0.0) * (fl(xb) - fl(xa)) / 2.0;
            let tp = (wa + ma * ub) / (l * l);
            let fp = 2.0 * o * f0 * (o - 1.0) * ta.abs() * tp / ((o - (o - 1.0) * ta * ta).powi(2));
            let fb = if ub < wb { phi(ub, wb, o) } else { f0 };
            best = best.max(ma * (1.0 - fb) + gb * fp);
            if ub >= wb {
                break;
            }
            (xa, cell) = (xb, (mb, gb, ub, wb));
        }
    }
    Some(best * (1.0 + 1e-8) * fl(rates[i]) / fl(rates[j]))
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
    fn sqrt(self) -> Iv { if self.1 < 0.0 { ALL } else { Iv(dn(self.0.max(0.0).sqrt()), up(self.1.sqrt())) } }
}

/// M2 bounds v1: out(x) <= c + r x / (1 + b x) for every raw input x, as (c, r, b, cap). An off-peg (NG) fee is never below the base
/// fee (4 xi xj / (xi + xj)^2 <= 1), so the base fee bounds every family; rates are the swap's own. With the other coins fixed, get_y solves y (a + y + alpha) = beta / a, a = xp_i: the pair curve a y (a + y + alpha)
/// = beta is symmetric in (a, y). From its point (a, y) now, h = a + y + alpha = beta / (a y): the rate r = y (a + h) / (a (y + h)) and
/// b = phi(0+) = h ((a - y)^2 + (a + h)(y + h)) / (a (y + h)^2 (a + h)) for a >= y, else phi(y - a) = h / (a (y + h)) (the mirror
/// point, where phi turns: Lemma M, U; the lower of the two where the intervals leave a vs y open). Integer slack: get_y's floored c is at least (1 - eps) of the real one and its Newton stops
/// above root - 1, so the output exceeds the real curve's by at most eps y; the fee's floor adds 1. Every value is an outward interval from
/// the integers (balances, D, rates, fee): c, r, cap take the upper end, b the lower end.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    // a metapool's rate is its base pool's virtual price: a cycle through both moves it (F1), so none for now
    if i == j || i >= p.n || j >= p.n || p.base.is_some() {
        return None;
    }
    let me = pool.address;
    let (rates, xp, a) = pool_xp(p, s, me)?;
    let d = get_d(&xp, a, p.ap, p.sol || p.dxn)?;
    let bal = balances(p, s, me)?;
    let (n, zero, one, two) = (Iv(p.n as f64, p.n as f64), Iv(0.0, 0.0), Iv(1.0, 1.0), Iv(2.0, 2.0));
    let (df, ap, ann) = (iv(d), iv(p.ap), iv(a) * n);
    let x: Vec<Iv> = xp.iter().map(|v| iv(*v)).collect();
    let tot = x.iter().fold(zero, |s, v| s + *v);
    if x.iter().any(|v| !(v.0 > 0.0)) || !(df.0 > 0.0 && ann.0 > 0.0) || rates[i].is_zero() || rates[j].is_zero() {
        return None;
    }
    let others = || (0..p.n).filter(move |&k| k != i && k != j);
    let beta = others().fold(df * df * df * ap / (n * n * ann), |v, k| v * df / (n * x[k]));
    let bb = x[i] + others().fold(zero, |s, k| s + x[k]) + df * ap / ann - df;
    let (xa, cc) = (x[i], beta / x[i]);
    let disc = (bb.sq() + Iv(4.0, 4.0) * cc).sqrt();
    let ys = if bb.0 > 0.0 { two * cc / (bb + disc) } else { (disc - bb) / two };
    // an output coin under 1e-5 of the pool: f64 no longer resolves its curve
    if !(ys.0 > 1e-5 * tot.1) {
        return None;
    }
    let h = beta / (xa * ys);
    let (ah, yh) = (xa + h, ys + h);
    let rn = ys * ah / (xa * yh);
    let (b1, b2) = (h * ((xa - ys).sq() + ah * yh) / (xa * yh.sq() * ah), h / (xa * yh));
    let bn = if xa.0 >= ys.1 { b1 } else if xa.1 < ys.0 { b2 } else { Iv(b1.0.min(b2.0), b1.1.max(b2.1)) };
    // eps(X) = sum of 1 / (each floored value of get_y's chain, real): those from the input coin on scale with X / a; X y <= ((a + y) / 2)^2
    let (mut cr, mut pre, mut post, mut seen) = (df, zero, zero, false);
    for k in (0..p.n).filter(|&k| k != j) {
        cr = cr * df / (x[k] * n);
        seen |= k == i;
        if seen { post = post + one / (cr * xa) } else { pre = pre + one / cr }
    }
    post = post + one / (cr * df * ap / (ann * n) * xa);
    let dust = (pre * ys + post * ((xa + ys) / two).sq()).1.min(ys.1);
    let fr = iv(U256::from(10_000_000_000u64).checked_sub(U256::from(sl(s, me, p.fee)))?) / Iv(1e10, 1e10);
    let (si, sj) = (iv(rates[i]) / Iv(1e18, 1e18), iv(rates[j]) / Iv(1e18, 1e18));
    let c = ((fr * Iv(0.0, up((x[j] - ys).1.max(0.0) + dust)) + one) / sj).1;
    Some((up(c + 1.0), (fr * rn * si / sj).1, (bn * si).0.max(0.0), fup(bal[j])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct M(HashMap<B256, U256>);
    impl State for M {
        fn slot(&self, _: Address, k: B256) -> U256 {
            self.0.get(&k).copied().unwrap_or_default()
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
            1000
        }
    }

    #[test]
    fn curve_bounds_every_plain_output() {
        // 2-4 coins, mixed decimals, A from 1 to 5000, three D orders, fees 0 to 1%, balances from even to 1000x apart, sizes
        // from 1 unit to far past the reserves: the integer output stays under the bound
        let pool = Pool { address: Address::ZERO, hub: Address::ZERO, id: B256::ZERO, tokens: vec![] };
        let decs = [18u32, 6, 18, 8];
        let (mut n_out, mut tight) = (0u32, 0f64);
        for n in 2..=4usize {
            for (sol, dxn, ap, ng) in [(false, false, 100u64, false), (false, true, 100, false), (true, false, 100, false), (true, false, 1, false), (false, false, 100, true)] {
                for a_real in [1u64, 10, 100, 2000, 5000] {
                    for fee in [0u64, 4_000_000, 100_000_000] {
                        for skew in [1.0f64, 3.0, 50.0, 1000.0, 1e-3] {
                            for size in [1e3f64, 1e7, 1e9] {
                                let rates: Vec<U256> = (0..n).map(|k| U256::from(10u8).pow(U256::from(36 - decs[k]))).collect();
                                let mut st = HashMap::new();
                                for k in 0..n {
                                    let tokens = size * if k == 1 { skew } else { 1.0 + 0.1 * k as f64 };
                                    let raw = tokens * 10f64.powi(decs[k] as i32);
                                    st.insert(B256::from(U256::from(k as u64)), U256::from(raw as u128));
                                }
                                st.insert(B256::from(U256::from(21u64)), U256::from(a_real * ap));
                                st.insert(B256::from(U256::from(30u64)), U256::from(fee));
                                st.insert(B256::from(U256::from(31u64)), U256::from(50_000_000_000u64));
                                let s = M(st);
                                let bal = if ng { Bal::Ng { stored: Arr::Seq(0), admin: Arr::Seq(40), rebasing: false } } else { Bal::Store(Arr::Seq(0)) };
                                let p = Params { n, coins: vec![], rates, oracle: false, v037: false, dxn, bal, a: 20, ap: U256::from(ap), fee: 30, admin: None, offpeg: ng.then_some(31), sol, base: None };
                                for (i, j) in [(0, 1), (1, 0), (n - 1, 0)] {
                                    let Some((c, r, b, k)) = curve(&p, &s, &pool, i, j) else {
                                        assert!(skew != 1.0, "no bound for an even pool");
                                        continue;
                                    };
                                    for t in 0..400 {
                                        let x = 1.25f64.powi(t);
                                        if x > 1e38 {
                                            break;
                                        }
                                        let Some(y) = quote(&p, &s, &pool, i, j, U256::from(x as u128)) else { continue };
                                        let hb = (c + r * x / (1.0 + b * x)).min(k);
                                        assert!(fl(y) <= hb, "n {n} sol {sol} dxn {dxn} ap {ap} ng {ng} A {a_real} fee {fee} skew {skew} size {size} {i}->{j}: {} above {hb} at {x}", fl(y));
                                        if fl(y) > 1e6 && hb < 0.5 * k {
                                            tight = tight.max(fl(y) / hb);
                                        }
                                        n_out += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        println!("{n_out} outputs under the bound, closest ratio {tight}");
    }

    #[test]
    fn audit_r1_cap_rounds_up() {
        // two coins N = 2^55 + 3, A 1 (a 100, ap 100), fee 0, input 1e36: output N - 1, nearest-rounded cap 2^55
        let n = (U256::from(1u8) << 55usize) + U256::from(3u8);
        let mut st = HashMap::new();
        for k in 0..2u64 {
            st.insert(B256::from(U256::from(k)), n);
        }
        st.insert(B256::from(U256::from(21u64)), U256::from(100u64));
        let s = M(st);
        let rates = vec![p18(); 2];
        let p = Params { n: 2, coins: vec![], rates, oracle: false, v037: false, dxn: false, bal: Bal::Store(Arr::Seq(0)), a: 20, ap: U256::from(100u64), fee: 30, admin: None, offpeg: None, sol: false, base: None };
        let pool = Pool { address: Address::ZERO, hub: Address::ZERO, id: B256::ZERO, tokens: vec![] };
        let x = U256::from(10u8).pow(U256::from(36u8));
        assert_eq!(quote(&p, &s, &pool, 0, 1, x).unwrap(), n - U256::from(1u8));
        let (c, r, b, cap) = curve(&p, &s, &pool, 0, 1).unwrap();
        let h = up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(cap);
        assert!(fup(n - U256::from(1u8)) <= h, "above bound {h}");
    }
}
