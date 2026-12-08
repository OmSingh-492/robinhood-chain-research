//! Balancer V3 StablePool swaps (Arbitrum One; other pool kinds: halt detection only): Vault swap accounting (scaling, WITH_RATE tokens, yield fees, pause
//! windows), StableMath, and the StableSurge dynamic fee.
use alloy_primitives::{Address, B256, U256, keccak256};

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
    fn code(&self, _address: Address) -> Option<Vec<u8>> { None }
    fn code_hash(&self, address: Address) -> Option<B256> { Some(keccak256(self.code(address)?)) }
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

#[derive(Clone, Debug)]
pub struct Params {
    vault: Address,
    cfg: B256,                       // Vault._poolConfigBits[pool]
    bal: Vec<B256>,                  // Vault._poolTokenBalances[pool][k]
    tok: Vec<(bool, Address, bool)>, // TokenInfo: (WITH_RATE, rateProvider, paysYieldFees)
    dec: Vec<U256>,                  // decimal scaling factors
    surge: Option<(Address, B256)>,  // StableSurge hook and its _surgeFeePoolData[pool] slot
    weights: Vec<U256>,              // a weighted pool's normalized weights (immutable); empty: a StablePool
    min_balances: Vec<U256>,         // WeightedPool V2 per-token minimum balances in scaled units
    virtual_pool: Option<VirtualPool>,
    certified_weighted_input: bool,    // recognized pool and Vault runtimes; no external rate or swap hook
    buf_end: u64,                    // Vault._vaultBufferPeriodEndTime
    buf_dur: u64,                    // Vault._vaultBufferPeriodDuration
    min_trade: U256,                 // Vault._MINIMUM_TRADE_AMOUNT
}

#[derive(Clone, Debug)]
struct VirtualPool {
    hook: Address,
    hook_slot: B256,
    balances: Vec<B256>,
}

/// Equal-weight and virtual-balance pools as segments (the first pass).
pub mod form;

const ONE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const AMP_PRECISION: U256 = U256::from_limbs([1000, 0, 0, 0]);
const FEE: U256 = U256::from_limbs([100_000_000_000, 0, 0, 0]); // stored 24-bit fees scale by 1e11
const MAX_FEE: U256 = U256::from_limbs([999_999_000_000_000_000, 0, 0, 0]); // 99.9999%
const MASK64: U256 = U256::from_limbs([u64::MAX, 0, 0, 0]);
const MASK128: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);
const SURGE: &str = "0x7c1b7A97BfAcD39975dE53e989A16c7BC4C78275";
const GET_RATE: [u8; 4] = [0x67, 0x9a, 0xef, 0xce];

fn u(x: u64) -> U256 {
    U256::from(x)
}

fn sl(n: u64) -> B256 {
    B256::from(u(n))
}

fn word(d: &[u8], i: usize) -> U256 {
    d.get(i * 32..i * 32 + 32).map(U256::from_be_slice).unwrap_or_default()
}

fn sel(sig: &str) -> Vec<u8> {
    keccak256(sig.as_bytes())[..4].to_vec()
}

fn cd_addr(sig: &str, a: Address) -> Vec<u8> {
    [sel(sig), a.into_word().to_vec()].concat()
}

fn kslot(key: B256, base: B256) -> B256 {
    keccak256([key.as_slice(), base.as_slice()].concat())
}

fn fld(w: U256, off: usize, bits: usize) -> U256 {
    (w >> off) & ((u(1) << bits) - u(1))
}

// FixedPoint (solidity-utils, 1e18); None = revert.
fn mul_down(a: U256, b: U256) -> Option<U256> {
    Some(a.checked_mul(b)? / ONE)
}

fn mul_up(a: U256, b: U256) -> Option<U256> {
    let p = a.checked_mul(b)?;
    Some(if p.is_zero() { p } else { (p - u(1)) / ONE + u(1) })
}

fn div_down(a: U256, b: U256) -> Option<U256> {
    a.checked_mul(ONE)?.checked_div(b)
}

fn div_up_raw(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() {
        None
    } else if a.is_zero() {
        Some(U256::ZERO)
    } else {
        Some(u(1) + (a - u(1)) / b)
    }
}

fn complement(x: U256) -> U256 {
    if x < ONE { ONE - x } else { U256::ZERO }
}

// Vault.ScalingHelpers.computeRateRoundUp.
fn rate_up(r: U256) -> Option<U256> {
    if (r / ONE) * ONE == r { Some(r) } else { r.checked_add(u(1)) }
}

// StableMath.computeInvariant (ROUND_DOWN).
fn invariant(amp: U256, b: &[U256]) -> Option<U256> {
    let n = u(b.len() as u64);
    let sum = b.iter().try_fold(U256::ZERO, |a, x| a.checked_add(*x))?;
    if sum.is_zero() {
        return Some(U256::ZERO);
    }
    let att = amp.checked_mul(n)?;
    let mut d = sum;
    for _ in 0..255 {
        let mut dp = d;
        for x in b {
            dp = dp.checked_mul(d)?.checked_div(x.checked_mul(n)?)?;
        }
        let prev = d;
        let num = att.checked_mul(sum)?.checked_div(AMP_PRECISION)?.checked_add(dp.checked_mul(n)?)?.checked_mul(d)?;
        let den = att.checked_sub(AMP_PRECISION)?.checked_mul(d)?.checked_div(AMP_PRECISION)?.checked_add((n + u(1)).checked_mul(dp)?)?;
        d = num.checked_div(den)?;
        if (d > prev && d - prev <= u(1)) || (d <= prev && prev - d <= u(1)) {
            return Some(d);
        }
    }
    None
}

// StableMath.computeBalance: new balance of token t that keeps the invariant at `inv`.
fn bal_out(amp: U256, b: &[U256], inv: U256, t: usize) -> Option<U256> {
    let n = u(b.len() as u64);
    let att = amp.checked_mul(n)?;
    let mut sum = b[0];
    let mut pd = b[0].checked_mul(n)?;
    for x in &b[1..] {
        pd = pd.checked_mul(*x)?.checked_mul(n)?.checked_div(inv)?;
        sum = sum.checked_add(*x)?;
    }
    sum = sum.checked_sub(b[t])?;
    let inv2 = inv.checked_mul(inv)?;
    let c = div_up_raw(inv2.checked_mul(AMP_PRECISION)?, att.checked_mul(pd)?)?.checked_mul(b[t])?;
    let bb = sum.checked_add(inv.checked_mul(AMP_PRECISION)?.checked_div(att)?)?;
    let mut y = div_up_raw(inv2.checked_add(c)?, inv.checked_add(bb)?)?;
    for _ in 0..255 {
        let prev = y;
        y = div_up_raw(y.checked_mul(y)?.checked_add(c)?, y.checked_mul(u(2))?.checked_add(bb)?.checked_sub(inv)?)?;
        if (y > prev && y - prev <= u(1)) || (y <= prev && prev - y <= u(1)) {
            return Some(y);
        }
    }
    None
}

// StableMath.computeOutGivenExactIn (balances are not mutated in the caller).
fn out_in(amp: U256, b: &[U256], i: usize, j: usize, x: U256, inv: U256) -> Option<U256> {
    let mut v = b.to_vec();
    v[i] = v[i].checked_add(x)?;
    let fb = bal_out(amp, &v, inv, j)?;
    v[i] -= x;
    v[j].checked_sub(fb)?.checked_sub(u(1))
}

// StableSurgeMedianMath.calculateImbalance.
fn imbalance(b: &[U256]) -> Option<U256> {
    let mut s = b.to_vec();
    s.sort();
    let m = s.len() / 2;
    let med = if s.len() % 2 == 0 { s[m - 1].checked_add(s[m])? / u(2) } else { s[m] };
    let (mut tot, mut diff) = (U256::ZERO, U256::ZERO);
    for x in b {
        tot = tot.checked_add(*x)?;
        diff = diff.checked_add(if *x > med { *x - med } else { med - *x })?;
    }
    div_down(diff, tot)
}

// StablePool._getAmplificationParameter from the packed AmplificationState slot.
fn amp_at(packed: U256, ts: u64) -> Option<U256> {
    let (start, end) = (packed & MASK64, (packed >> 64) & MASK64);
    let (t0, t1) = (fld(packed, 128, 32).saturating_to::<u64>(), fld(packed, 160, 32).saturating_to::<u64>());
    if ts >= t1 {
        return Some(end);
    }
    let dt = u(ts.checked_sub(t0)?);
    let span = u(t1 - t0);
    Some(if end > start { start + (end - start) * dt / span } else { start - (start - end) * dt / span })
}

// StableSurgeHook (deployed v2): dynamic swap fee from the imbalance after the swap, for the pre-fee amount.
fn surge_fee(live: &[U256], amp: U256, i: usize, j: usize, xs: U256, st: U256, thr: U256, max: U256) -> Option<U256> {
    if max < st {
        return Some(st);
    }
    let out = out_in(amp, live, i, j, xs, invariant(amp, live)?)?;
    let mut nb = live.to_vec();
    nb[i] = nb[i].checked_add(xs)?;
    nb[j] = nb[j].checked_sub(out)?;
    let (old, new) = (imbalance(live)?, imbalance(&nb)?);
    if new.is_zero() || !(new > old && new > thr) {
        return Some(st);
    }
    st.checked_add(mul_down(max.checked_sub(st)?, div_down(new.checked_sub(thr)?, complement(thr))?)?)
}

/// Vault and pool state at one block that a swap reads (everything but the input amount).
pub struct Snapshot {
    live: Vec<U256>,
    rates: Vec<U256>,
    raw: Vec<U256>,
    amp: U256,
    fee: U256,
    surge: Option<(U256, U256)>,
    agg: U256,
    rec: bool,
    static_weighted: bool,
    virtual_balances: Option<Vec<U256>>,
}

fn rate(s: &dyn State, provider: Address) -> Option<U256> {
    let d = s.call(provider, &GET_RATE)?;
    (d.len() >= 32).then(|| word(&d, 0))
}

// Vault.swap prelude: pause checks, PoolData load with yield-fee accrual, live balances, amp.
pub fn snapshot(p: &Params, s: &dyn State, address: Address) -> Option<Snapshot> {
    let n = p.bal.len();
    if n == 0 {
        return None;
    }
    let v = p.vault;
    if s.slot(v, sl(7)).bit(1) && s.timestamp() <= p.buf_end {
        return None;
    }
    let c = s.slot(v, p.cfg);
    if !c.bit(0) || !c.bit(1) {
        return None;
    }
    let lim = fld(c, 130, 32).saturating_to::<u64>() as u128 + p.buf_dur as u128;
    if lim > u32::MAX as u128 || (c.bit(2) && (s.timestamp() as u128) <= lim) {
        return None;
    }
    let rec = c.bit(3);
    let rates = (0..n).map(|k| if p.tok[k].0 { rate(s, p.tok[k].1) } else { Some(ONE) }).collect::<Option<Vec<_>>>()?;
    let (mut raw, mut der) = (vec![U256::ZERO; n], vec![U256::ZERO; n]);
    for k in 0..n {
        let w = s.slot(v, p.bal[k]);
        raw[k] = w & MASK128;
        der[k] = w >> 128;
    }
    let mut live = (0..n).map(|k| mul_down(raw[k].checked_mul(p.dec[k])?, rates[k])).collect::<Option<Vec<_>>>()?;
    let agy = fld(c, 66, 24) * FEE;
    if agy > U256::ZERO && !rec {
        for k in 0..n {
            if p.tok[k].0 && p.tok[k].2 && live[k] > der[k] {
                let f = div_down(mul_up(live[k] - der[k], agy)?, p.dec[k].checked_mul(rates[k])?)?;
                if !f.is_zero() {
                    raw[k] = raw[k].checked_sub(f)?;
                    live[k] = mul_down(raw[k].checked_mul(p.dec[k])?, rates[k])?;
                }
            }
        }
    }
    let virtual_balances = if let Some(model) = &p.virtual_pool {
        if !virtual_flags(c) || Address::from_word(B256::from(s.slot(v, model.hook_slot))) != model.hook
            || s.slot(address, sl(6)) != U256::from_be_bytes(model.hook.into_word().0)
            || s.slot(address, sl(5)) != u(n as u64) || fld(s.slot(model.hook, sl(0)), 0, 8) != U256::ZERO
            || p.dec.iter().enumerate().any(|(i, &d)| d != u(10).pow(fld(c, 90 + 5*i, 5))) { return None; }
        Some(model.balances.iter().map(|&slot| s.slot(address, slot)).collect())
    } else { None };
    let amp = if p.weights.is_empty() {
        let packed = s.slot(address, sl(6));
        if fld(packed, 160, 32).is_zero() { (packed >> 64) & MASK64 } else { amp_at(packed, s.timestamp())? }
    } else { U256::ZERO };
    let surge = p.surge.map(|(h, slot)| {
        let w = s.slot(h, slot);
        (w & MASK64, (w >> 64) & MASK64)
    });
    let static_weighted = p.certified_weighted_input && !c.bit(9) && !c.bit(11) && !c.bit(12) && !c.bit(13)
        && p.dec.iter().enumerate().all(|(t, &d)| d == u(10).pow(fld(c, 90 + 5 * t, 5)));
    Some(Snapshot { live, rates, raw, amp, fee: fld(c, 18, 24) * FEE, surge, agg: fld(c, 42, 24) * FEE, rec, static_weighted, virtual_balances })
}

/// True when preparing the registered model reads only storage and the block timestamp.
pub fn slot_only(p: &Params) -> bool {
    !p.bal.is_empty() && p.tok.iter().all(|t| !t.0)
}

/// Input-independent reads are already in the worker snapshot. Each condition below is a
/// necessary Vault or WeightedPool check for this exact input. Other failures stay unknown.
pub fn impossible_weighted_input(p: &Params, k: &Snapshot, i: usize, j: usize, x: U256) -> bool {
    if (!k.static_weighted && k.virtual_balances.is_none()) || i == j || i >= k.live.len() || j >= k.live.len() {
        return false;
    }
    let Some(input) = x.checked_mul(p.dec[i]) else { return false };
    let Some(net) = mul_up(input, k.fee).and_then(|fee| input.checked_sub(fee)) else { return false };
    if net < p.min_trade { return true; }
    if let Some(reserves) = &k.virtual_balances {
        return virtual_out(reserves[i], reserves[j], net, k.live[j]).is_some_and(|y| y < p.min_trade);
    }
    let Some(reserve) = k.live[i].checked_add(u(1)) else { return false };
    let Some(limit) = mul_down(reserve, u(300_000_000_000_000_000)) else { return false };
    reserve < p.min_balances[i] || k.live[j] < p.min_balances[j] || net > limit
}

// The virtual callback rounds the retained fraction upward, then scales the
// complementary fraction down. Its hard floor is one million *scaled* units.
fn virtual_out(vi: U256, vo: U256, net: U256, live_out: U256) -> Option<U256> {
    if vi.is_zero() || vo.is_zero() { return None; }
    let retained = div_up_raw(vi.checked_mul(ONE)?, vi.checked_add(net)?)?;
    Some(mul_down(vo, complement(retained))?.min(live_out.saturating_sub(u(1_000_000))))
}

/// Price one input on the same immutable state used to prepare the snapshot.
pub fn quote_at(p: &Params, k: &Snapshot, i: usize, j: usize, x: U256) -> Option<U256> {
    let n = k.live.len();
    if i == j || i >= n || j >= n || x.is_zero() {
        return None;
    }
    let (di, dj) = (p.dec[i], p.dec[j]);
    let xs = mul_down(x.checked_mul(di)?, k.rates[i])?;
    let fee = match k.surge {
        None => k.fee,
        Some((thr, max)) => surge_fee(&k.live, k.amp, i, j, xs, k.fee, thr, max)?,
    };
    if fee > MAX_FEE {
        return None;
    }
    let fee_amt = mul_up(xs, fee)?;
    let net = xs.checked_sub(fee_amt)?;
    if net < p.min_trade {
        return None;
    }
    // (WeightedPool.onSwap: WeightedMath.computeOutGivenExactIn, V2's formula with the power shortcuts)
    let out_s = if let Some(reserves) = &k.virtual_balances {
        // Deployed equal-weight callback uses divUp followed by mulDown and caps the output at
        // the spendable live balance. It updates only its virtual pair. The authenticated hook
        // credits part of the fee to the input reserve without adjusting the Vault payout.
        let (vi, vo) = (reserves[i], reserves[j]);
        if vi > MASK128 || vo > MASK128 || xs > MASK128 || k.agg > ONE { return None; }
        virtual_out(vi, vo, net, k.live[j])?
    } else if p.weights.is_empty() {
        out_in(k.amp, &k.live, i, j, net, invariant(k.amp, &k.live)?)?
    } else {
        let bi = if p.min_balances.is_empty() { k.live[i] } else {
            let rounded = k.live[i].checked_add(u(1))?;
            if rounded < p.min_balances[i] { return None; }
            rounded
        };
        let y = balancer_v2::weighted_out(bi, p.weights[i], k.live[j], p.weights[j], net, true)?;
        if !p.min_balances.is_empty() && k.live[j].checked_sub(y)? < p.min_balances[j] { return None; }
        y
    };
    if out_s < p.min_trade {
        return None;
    }
    let out = div_down(out_s, dj.checked_mul(rate_up(k.rates[j])?)?)?;
    if out > k.raw[j] {
        return None;
    }
    let agg_raw = if k.rec { U256::ZERO } else { mul_down(div_down(fee_amt, di.checked_mul(k.rates[i])?)?, k.agg)? };
    let new_i = k.raw[i].checked_add(x)?.checked_sub(agg_raw)?;
    let new_j = k.raw[j] - out;
    if new_i > MASK128 || mul_down(new_i.checked_mul(di)?, k.rates[i])? > MASK128 {
        return None;
    }
    if mul_down(new_j.checked_mul(dj)?, k.rates[j])? > MASK128 {
        return None;
    }
    Some(out)
}

/// Learned once per pool: pool and token layout, scaling, rate providers, hooks, buffer and minimum-trade constants. A pool that is not a
/// supported StablePool or weighted pool (Gyro, ReClamm, LBP, unknown hook or token type) gets empty `bal`: `quote` is None, `halted` still proves
/// a pause or an uninitialized pool from the Vault alone, which holds for every pool kind and hook (the Vault checks it first).
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    // the pool's own vault (the canonical one or another deployment of it: the port is kept only where it is exactly what
    // the real swap pays, `ports::learn`)
    let v = p.hub;
    if v.is_zero() {
        return None;
    }
    let buf_end = word(&s.call(v, &sel("getBufferPeriodEndTime()"))?, 0).saturating_to::<u64>();
    let buf_dur = word(&s.call(v, &sel("getBufferPeriodDuration()"))?, 0).saturating_to::<u64>();
    let min_trade = word(&s.call(v, &sel("getMinimumTradeAmount()"))?, 0);
    let cfg = kslot(p.address.into_word(), sl(0));
    let virtual_pool = virtual_pool(s, p, cfg);
    let ((surge, tok, dec, bal), weights, min_balances) = match stable(s, p, v, cfg, true, false) {
        Some(l) => (l, vec![], vec![]),
        None => weighted(s, p, v, cfg, virtual_pool.is_some()).unwrap_or_default(),
    };
    let certified_weighted_input = !min_balances.is_empty() && surge.is_none() && tok.iter().all(|t| !t.0) &&
        s.code_hash(v).is_some_and(|hash| [
            alloy_primitives::b256!("02ee236740390bf7c44c08a7bc2ac1b13bbaab35217f5c5f4e5f3dd2e7b7f12b"),
            alloy_primitives::b256!("b479a76976b62d7e3917e8829b79157f7e436174b43ddcd0856261e12eb0eb5c"),
        ].contains(&hash));
    Some(Params { vault: v, cfg, bal, tok, dec, surge, weights, min_balances, virtual_pool, certified_weighted_input, buf_end, buf_dur, min_trade })
}

type Layout = (Option<(Address, B256)>, Vec<(bool, Address, bool)>, Vec<U256>, Vec<B256>);

/// A weighted pool (any pool that gives one normalized weight a token, with no hook on its swaps or fee): its layout in the
/// Vault as a StablePool's, and the weights.
fn weighted(s: &dyn State, p: &Pool, v: Address, cfg: B256, virtual_pool: bool) -> Option<(Layout, Vec<U256>, Vec<U256>)> {
    let d = s.call(p.address, &sel("getNormalizedWeights()"))?;
    let o = word(&d, 0).saturating_to::<usize>() / 32;
    let w: Vec<U256> = (0..word(&d, o).saturating_to::<usize>().min(8)).map(|t| word(&d, o + 1 + t)).collect();
    let l = stable(s, p, v, cfg, false, virtual_pool)?;
    if w.len() != p.tokens.len() || w.iter().any(|x| x.is_zero()) || l.0.is_some() { return None; }
    if virtual_pool {
        if w.iter().any(|&weight| weight != w[0]) || l.1.iter().any(|t| t.0) { return None; }
        return Some((l, w, vec![]));
    }
    let code = s.code(p.address)?;
    let min_balances = if let Some(minima) = weighted_v2_minima(code, p.address, v, &w) {
        minima
    } else {
        match s.call(p.address, &sel("getMinTokenBalances()")) {
            None => vec![],
            Some(data) if data.is_empty() => vec![],
            _ => return None,
        }
    };
    Some((l, w, min_balances))
}

// solc immutableReferences from the WeightedPool V2 deployment. All copies
// of each value must agree. The final hash covers every opcode, PUSH width,
// static operand and metadata byte outside these compiler-declared words.
fn take_immutable(code: &mut [u8], locations: &[usize]) -> Option<U256> {
    let first = *locations.first()?;
    let expected = U256::from_be_slice(code.get(first..first + 32)?);
    for &location in locations {
        if code.get(location - 1) != Some(&0x7f) { return None; }
        let word = code.get_mut(location..location + 32)?;
        if U256::from_be_slice(word) != expected { return None; }
        word.fill(0);
    }
    Some(expected)
}

fn weighted_v2_minima(mut code: Vec<u8>, pool: Address, vault: Address, weights: &[U256]) -> Option<Vec<U256>> {
    let template = match code.len() {
        16_995 => alloy_primitives::b256!("42b7952847239c4e0bb7d98833d36e15435863df26ffcd0e6414ef7fde53abd3"),
        17_119 => alloy_primitives::b256!("83527d709d0ba9b95a047d2a8b9e09655440d0a5b82443dc8de76e965b19dcd4"),
        _ => return None,
    };
    if !(2..=8).contains(&weights.len()) { return None; }
    let vault_word = take_immutable(&mut code, &[1477, 2418, 2619, 3280, 4812, 619, 1200, 1671, 3540, 4418, 5893, 6545, 7271, 9251, 10949, 11865])?;
    let owner = take_immutable(&mut code, &[11056])?;
    let count = take_immutable(&mut code, &[11347])?;
    if vault_word != U256::from_be_bytes(vault.into_word().0) || owner != U256::from_be_bytes(pool.into_word().0)
        || count != u(weights.len() as u64) { return None; }
    // EIP-712 metadata and short ERC-20 names, independent of swap pricing.
    for loc in [11103, 11307, 11182, 11220, 4477, 4519] { take_immutable(&mut code, &[loc])?; }
    const WEIGHTS: [[usize; 2]; 8] = [[10116,11391],[10161,11434],[10206,11486],[10251,11538],
        [10296,11590],[10341,11642],[10386,11697],[10429,11747]];
    const MINIMA: [[usize; 3]; 8] = [[10511,11928,12364],[10615,11971,12415],[10662,12023,12475],[10709,12075,12535],
        [10756,12127,12597],[10803,12179,12657],[10850,12234,12717],[10889,12284,12777]];
    let mut minima = Vec::with_capacity(weights.len());
    for index in 0..8 {
        let weight = take_immutable(&mut code, &WEIGHTS[index])?;
        let minimum = take_immutable(&mut code, &MINIMA[index])?;
        if let Some(&reported) = weights.get(index) {
            if weight != reported { return None; }
            minima.push(minimum);
        }
    }
    (keccak256(&code) == template).then_some(minima)
}

fn virtual_flags(c: U256) -> bool {
    !c.bit(9) && !c.bit(11) && !c.bit(12) && c.bit(13)
}

fn virtual_pool(s: &dyn State, p: &Pool, cfg: B256) -> Option<VirtualPool> {
    let c = s.slot(p.hub, cfg);
    if !virtual_flags(c) || ![alloy_primitives::b256!("beaf4fa47876f10f477dea1c55f71637800398032d3fa015ad099a8902dbf776"),
        alloy_primitives::b256!("7c94afa052958b80a86224be90c6c416e96e695c5df35d6551644b20b6cc7244")].contains(&s.code_hash(p.address)?)
        || s.code_hash(p.hub)? != alloy_primitives::b256!("53905d920ffc17adb85368e01cd596493de0d7555d7b761b688b0793ca47f496") { return None; }
    let hook_slot = kslot(p.address.into_word(), sl(2));
    let hook = Address::from_word(B256::from(s.slot(p.hub, hook_slot)));
    if s.code_hash(hook)? != alloy_primitives::b256!("a16c566343a2d69453f1676332aec4cdaf982be35135b5c3bc579bc79374864c") { return None; }
    let base = U256::from_be_bytes(keccak256(sl(5)).0);
    let balances = (0..p.tokens.len()).map(|i| B256::from(base + u(i as u64))).collect();
    Some(VirtualPool { hook, hook_slot, balances })
}

fn stable(s: &dyn State, p: &Pool, v: Address, cfg: B256, amp: bool, virtual_pool: bool) -> Option<Layout> {
    let a = p.address;
    let pw = a.into_word();
    if amp {
        s.call(a, &sel("getAmplificationParameter()"))?;
    }
    let d = s.call(v, &cd_addr("getPoolTokens(address)", a))?;
    let o = word(&d, 0).saturating_to::<usize>() / 32;
    let toks: Vec<Address> = (0..word(&d, o).saturating_to::<usize>()).map(|t| Address::from_word(B256::from(word(&d, o + 1 + t)))).collect();
    if toks != p.tokens || toks.len() < 2 {
        return None;
    }
    let c = s.slot(v, cfg);
    if c.bit(12) || (c.bit(13) && !virtual_pool) {
        return None; // before/after swap hooks: not ported
    }
    let surge = if c.bit(11) {
        let hook = Address::from_word(B256::from(s.slot(v, kslot(pw, sl(2)))));
        if hook != SURGE.parse::<Address>().ok()? {
            return None;
        }
        Some((hook, kslot(pw, sl(1))))
    } else {
        None
    };
    let mut tok = Vec::new();
    for t in &toks {
        let w = s.slot(v, kslot(t.into_word(), kslot(pw, sl(4))));
        let ty = fld(w, 0, 8);
        if ty > u(1) {
            return None;
        }
        tok.push((ty == u(1), Address::from_word(B256::from(fld(w, 8, 160))), w.bit(168)));
    }
    let dec = (0..toks.len()).map(|t| u(10).pow(fld(c, 90 + 5 * t, 5))).collect();
    let bal_base = kslot(pw, sl(5));
    let bal = (0..toks.len()).map(|t| kslot(B256::from(u(t as u64)), bal_base)).collect();
    Some((surge, tok, dec, bal))
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert or not consume all of x.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    quote_at(p, &snapshot(p, s, pool.address)?, i, j, x)
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

fn float_bounds(n: U256) -> (f64, f64) {
    let shift = n.bit_len().saturating_sub(53);
    let top = (n >> shift).to::<u64>();
    let fractional = n != U256::from(top) << shift;
    let scale = f64::from_bits((1023 + shift as u64) << 52);
    (top as f64 * scale, (top + u64::from(fractional)) as f64 * scale)
}

/// Upper bound `min(rate * x / (1 + curvature * x), cap)` on the Vault's
/// raw output amount for a single swap. Token settlement and effects of other
/// swaps in the same transaction are outside this calculation.
pub fn vault_payout_bound(p: &Params, state: &Snapshot, i: usize, j: usize) -> Option<(f64, f64, f64)> {
    if i == j || i >= state.live.len() || j >= state.live.len() { return None; }
    let input_factor = p.dec[i];
    let output_factor = p.dec[j];
    let (rate, curvature, minimum_balance) = if let Some(reserves) = &state.virtual_balances {
        let retained = ONE.checked_sub(state.fee)?;
        let (virtual_in, virtual_out) = (reserves[i], reserves[j]);
        if virtual_in.is_zero() || virtual_out.is_zero() { return None; }
        let (retained_lo, retained_hi) = float_bounds(retained);
        let (input_lo, input_hi) = float_bounds(virtual_in);
        let (_, out_hi) = float_bounds(virtual_out);
        let rate = ((retained_hi / 1e18).next_up() / input_lo).next_up();
        let curvature = ((retained_lo / 1e18).next_down() / input_hi).next_down().max(0.0);
        ((rate * out_hi).next_up(), curvature, u(1_000_000))
    } else if state.static_weighted {
        // The deployed pool adds one scaled unit before pricing and limits
        // net input to 30% of that rounded reserve. WeightedMath rounds out down.
        let reserve = state.live[i].checked_add(u(1))?;
        let (rate, curvature) = balancer_v2::weighted_curve(reserve, state.live[j], p.weights[i], p.weights[j], state.fee)?;
        (rate, curvature, p.min_balances[j])
    } else {
        return None;
    };
    let (in_lo, in_hi) = float_bounds(input_factor);
    let (out_lo, _) = float_bounds(output_factor);
    if in_lo <= 0.0 || out_lo <= 0.0 || !rate.is_finite() || rate <= 0.0 { return None; }
    let cap = state.live[j].saturating_sub(minimum_balance) / output_factor;
    let cap = cap.min(state.raw[j]);
    Some((((rate * in_hi).next_up() / out_lo).next_up(), (curvature * in_lo).next_down().max(0.0), float_bounds(cap).1))
}

/// Marginal rate d(out)/d(in) just after swapping x (f64): implicit differentiation of the invariant at the post-swap point,
/// -dy/dxi = (Ann + D_P / xi) / (Ann + D_P / xj), times (1 - fee) and the scaling. The fee is the static one: a StableSurge fee is
/// never lower, so for a pool with the hook this is an upper bound of every later rate (loose by the surge).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    if !supports_slope(p) { return None; }
    let k = snapshot(p, s, pool.address)?;
    quote_at(p, &k, i, j, x)?;
    let (di, dj) = (p.dec[i], p.dec[j]);
    let xs = mul_down(x.checked_mul(di)?, k.rates[i])?;
    let fee = match k.surge {
        None => k.fee,
        Some((thr, max)) => surge_fee(&k.live, k.amp, i, j, xs, k.fee, thr, max)?,
    };
    let net = xs.checked_sub(mul_up(xs, fee)?)?;
    let scale = (1.0 - fl(k.fee) / 1e18) * fl(di) * fl(k.rates[i]) / (fl(dj) * fl(k.rates[j]));
    if !p.weights.is_empty() {
        // out = bo (1 - (bi / (bi + a))^(wi / wo)): d out / d a = bo (wi / wo) (bi / (bi + a))^(wi / wo) / (bi + a)
        let bi = if p.min_balances.is_empty() { k.live[i] } else { k.live[i].checked_add(u(1))? };
        let (bi, bo, e) = (fl(bi), fl(k.live[j]), fl(p.weights[i]) / fl(p.weights[j]));
        return Some(bo * e * (bi / (bi + fl(net))).powf(e) / (bi + fl(net)) * scale);
    }
    let d = invariant(k.amp, &k.live)?;
    let mut post = k.live.clone();
    post[i] = post[i].checked_add(net)?;
    post[j] = bal_out(k.amp, &post, d, j)?;
    let (n, df) = (post.len() as f64, fl(d));
    let v: Vec<f64> = post.iter().map(|t| fl(*t)).collect();
    let dp = v.iter().fold(df, |dp, t| dp * df / (t * n));
    let ann = fl(k.amp) * n / fl(AMP_PRECISION);
    let m = (ann + dp / v[i]) / (ann + dp / v[j]);
    Some(m * scale)
}

/// The current slope model applies to ordinary Stable and Weighted pools.
pub fn supports_slope(p: &Params) -> bool {
    p.virtual_pool.is_none()
}

/// A weighted pool's bound out(x) <= min(c + r x / (1 + b x), cap) over every input, as (c, r, b, cap): V2's weighted
/// curve (the same WeightedMath, the fee off the input first) on the raw balances the Vault holds, for tokens scaled by
/// their decimals alone (no rate provider: a rate-scaled token breaks it); the cap is what the pool holds.
pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let n = p.weights.len();
    if p.virtual_pool.is_some() || i == j || i >= n || j >= n || p.tok[i].0 || p.tok[j].0 {
        return None;
    }
    let k = snapshot(p, s, pool.address)?;
    let (r, b) = balancer_v2::weighted_curve(k.raw[i], k.raw[j], p.weights[i], p.weights[j], k.fee)?;
    Some((1.0, r, b, fl(k.raw[j]).next_up()))
}

/// Whether every exact-input swap reverts for an input-independent reason. Reads Vault slot 7 bit 1 (vault paused) with the clock against
/// the buffer end; Vault _poolConfigBits[pool] bits 0-1 (registered, initialized) and bit 2 (paused) with the clock against pause window end
/// (bits 130-161) + buffer duration.
pub fn halted(p: &Params, s: &dyn State, _pool: &Pool) -> bool {
    if s.slot(p.vault, sl(7)).bit(1) && s.timestamp() <= p.buf_end {
        return true;
    }
    let c = s.slot(p.vault, p.cfg);
    if !c.bit(0) || !c.bit(1) {
        return true;
    }
    c.bit(2) && (s.timestamp() as u128) <= fld(c, 130, 32).saturating_to::<u64>() as u128 + p.buf_dur as u128
}
