//! Balancer V2 swap math (Arbitrum One): WeightedPool, StablePool, ComposableStablePool, regular swaps only.
use alloy_primitives::{Address, B256, I256, U256, keccak256};
use std::sync::OnceLock;

/// Read-only chain state at one block. Production: the engine's state mirror. Tests: RPC pinned to one block.
pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256; // eth_getStorageAt
    fn balance(&self, a: Address) -> U256; // native ETH balance
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>; // eth_call (view); avoid in `quote`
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

#[derive(Clone, Debug, Default)]
pub struct Params {
    stable: bool,
    spec: u8,
    bpt: Option<usize>,
    sf: Vec<U256>,
    w: Vec<U256>,
    fee: U256,
    paused: bool,
    buffer_end: u64,
    amp: (U256, U256, u64, u64),
    shortcuts: bool,
    inv_up: bool,
    ecl: Option<Box<Ecl>>,
    mp: Option<(u64, u64)>,
    vs: u64,                      // clone Vaults keep the balance maps this many slots later
    vp: Option<(u64, u64)>,       // Vault _paused slot (bit 0) and Vault buffer end
    sw: Option<(u64, usize)>,     // slot and bit of the swaps-enabled flag (managed pool, LBP)
    lbp: Option<u64>,             // LBP _poolState slot
    g2: Option<Box<G2>>,          // Gyro 2-CLP
    rc: Option<Box<Rc>>,          // ComposableStablePool token rate caches
    lin: Option<(usize, usize, U256, U256)>, // LinearPool: main index, wrapped index, lower and upper target
}

/// Rate providers by token index (zero = none), base scaling factors (decimals only), slot base of the pool's `_tokenRateCaches` mapping (keyed by token index).
#[derive(Clone, Debug)]
pub struct Rc {
    rp: Vec<Address>,
    bsf: Vec<U256>,
    base: u64,
}

#[derive(Clone, Debug)]
pub struct G2 {
    alpha: U256,
    beta: U256,
    rp: [Address; 2],
}

impl Params {
    /// A two-token 50/50 weighted pool (constant product with a fee).
    pub fn two_constant(&self) -> bool {
        !self.stable && self.ecl.is_none() && self.bpt.is_none() && self.w.len() == 2 && self.w[0] == self.w[1]
    }
}

const ONE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const TWO: U256 = U256::from_limbs([2_000_000_000_000_000_000, 0, 0, 0]);
const FOUR: U256 = U256::from_limbs([4_000_000_000_000_000_000, 0, 0, 0]);
const MAX_IN_RATIO: U256 = U256::from_limbs([300_000_000_000_000_000, 0, 0, 0]);
const AMP_PRECISION: U256 = U256::from_limbs([1000, 0, 0, 0]);

fn u(x: u64) -> U256 {
    U256::from(x)
}

fn p(x: u128) -> I256 {
    I256::from_raw(U256::from(x))
}

fn dec(s: &str) -> I256 {
    I256::from_raw(U256::from_str_radix(s, 10).unwrap())
}

// FixedPoint (1e18 scale), exactly as solidity-utils/FixedPoint.sol; None = revert.
fn mul_down(a: U256, b: U256) -> Option<U256> {
    Some(a.checked_mul(b)? / ONE)
}

fn mul_up(a: U256, b: U256) -> Option<U256> {
    let q = a.checked_mul(b)?;
    Some(if q.is_zero() { q } else { (q - u(1)) / ONE + u(1) })
}

fn div_down(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() {
        None
    } else if a.is_zero() {
        Some(U256::ZERO)
    } else {
        Some(a.checked_mul(ONE)? / b)
    }
}

fn div_up(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() {
        None
    } else if a.is_zero() {
        Some(U256::ZERO)
    } else {
        Some((a.checked_mul(ONE)? - u(1)) / b + u(1))
    }
}

fn complement(x: U256) -> U256 {
    if x < ONE { ONE - x } else { U256::ZERO }
}

fn pow_up(x: U256, y: U256, shortcuts: bool) -> Option<U256> {
    if shortcuts && y == ONE {
        return Some(x);
    }
    if shortcuts && y == TWO {
        return mul_up(x, x);
    }
    if shortcuts && y == FOUR {
        let s = mul_up(x, x)?;
        return mul_up(s, s);
    }
    let raw = lem_pow(x, y)?;
    let err = mul_up(raw, u(10000))?.checked_add(u(1))?;
    raw.checked_add(err)
}

const X: [&str; 12] = ["128000000000000000000", "64000000000000000000", "3200000000000000000000", "1600000000000000000000", "800000000000000000000", "400000000000000000000", "200000000000000000000", "100000000000000000000", "50000000000000000000", "25000000000000000000", "12500000000000000000", "6250000000000000000", ];
const A: [&str; 12] = ["38877084059945950922200000000000000000000000000000000000", "6235149080811616882910000000", "7896296018268069516100000000000000", "888611052050787263676000000", "298095798704172827474000", "5459815003314423907810", "738905609893065022723", "271828182845904523536", "164872127070012814685", "128402541668774148407", "113314845306682631683", "106449445891785942956", ];

fn xa() -> &'static ([I256; 12], [I256; 12]) {
    static C: OnceLock<([I256; 12], [I256; 12])> = OnceLock::new();
    C.get_or_init(|| (X.map(dec), A.map(dec)))
}

fn ln36(x: I256) -> I256 {
    let (one36, x) = (p(1_000_000_000_000_000_000_000_000_000_000_000_000), x * p(1_000_000_000_000_000_000));
    let z = (x - one36) * one36 / (x + one36);
    let z2 = z * z / one36;
    let mut num = z;
    let mut s = num;
    for d in [3, 5, 7, 9, 11, 13, 15] {
        num = num * z2 / one36;
        s += num / p(d);
    }
    s * p(2)
}

fn ln(mut a: I256) -> Option<I256> {
    let one18 = p(1_000_000_000_000_000_000);
    let one20 = p(100_000_000_000_000_000_000);
    if a <= I256::ZERO {
        return None;
    }
    if a < one18 {
        return Some(-ln(one18 * one18 / a)?);
    }
    let (xs, aa) = xa();
    let mut sum = I256::ZERO;
    if a >= aa[0] * one18 {
        a /= aa[0];
        sum += xs[0];
    }
    if a >= aa[1] * one18 {
        a /= aa[1];
        sum += xs[1];
    }
    sum *= p(100);
    a *= p(100);
    for k in 2..12 {
        if a >= aa[k] {
            a = a * one20 / aa[k];
            sum += xs[k];
        }
    }
    let z = (a - one20) * one20 / (a + one20);
    let z2 = z * z / one20;
    let mut num = z;
    let mut s = num;
    for d in [3, 5, 7, 9, 11] {
        num = num * z2 / one20;
        s += num / p(d);
    }
    s *= p(2);
    Some((sum + s) / p(100))
}

fn exp(x: I256) -> Option<I256> {
    let one18 = p(1_000_000_000_000_000_000);
    let one20 = p(100_000_000_000_000_000_000);
    if x < -p(41_000_000_000_000_000_000) || x > p(130_000_000_000_000_000_000) {
        return None;
    }
    if x.is_negative() {
        return Some(one18 * one18 / exp(-x)?);
    }
    let (xs, a) = xa();
    let mut x = x;
    let mut first = I256::try_from(1i64).unwrap();
    if x >= xs[0] {
        x -= xs[0];
        first = a[0];
    } else if x >= xs[1] {
        x -= xs[1];
        first = a[1];
    }
    x *= p(100);
    let mut product = one20;
    for k in 2..10 {
        if x >= xs[k] {
            x -= xs[k];
            product = product * a[k] / one20;
        }
    }
    let mut series = one20;
    let mut term = x;
    series += term;
    for d in 2..=12 {
        term = term * x / one20 / p(d);
        series += term;
    }
    Some((product * series / one20 * first) / p(100))
}

fn lem_pow(x: U256, y: U256) -> Option<U256> {
    if y.is_zero() {
        return Some(ONE);
    }
    if x.is_zero() {
        return Some(U256::ZERO);
    }
    if x.bit(255) || y >= (U256::from(1u8) << 254) / U256::from(10u64).pow(U256::from(20u64)) {
        return None;
    }
    let one18 = p(1_000_000_000_000_000_000);
    let (xi, yi) = (I256::from_raw(x), I256::from_raw(y));
    let lxy = if p(900_000_000_000_000_000) < xi && xi < p(1_100_000_000_000_000_000) {
        let l = ln36(xi);
        (l / one18).wrapping_mul(yi).wrapping_add((l % one18).wrapping_mul(yi) / one18)
    } else {
        ln(xi)?.wrapping_mul(yi)
    } / one18;
    if lxy < -p(41_000_000_000_000_000_000) || lxy > p(130_000_000_000_000_000_000) {
        return None;
    }
    Some(exp(lxy)?.into_raw())
}

// Math.sol (checked add/mul, rounding divisions) used by the StableMath pool code.
fn idiv_down(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() { None } else { Some(a / b) }
}

fn idiv_up(a: U256, b: U256) -> Option<U256> {
    if b.is_zero() {
        None
    } else if a.is_zero() {
        Some(U256::ZERO)
    } else {
        Some(u(1) + (a - u(1)) / b)
    }
}

/// WeightedMath's out given exact in (V2's _calcOutGivenIn; V3's computeOutGivenExactIn with `shortcuts`), 18-decimal
/// fixed point; None where it reverts (an input above 30% of its balance).
pub fn weighted_out(bi: U256, wi: U256, bo: U256, wo: U256, ai: U256, shortcuts: bool) -> Option<U256> {
    if ai > mul_down(bi, MAX_IN_RATIO)? {
        return None;
    }
    let base = div_up(bi, bi.checked_add(ai)?)?;
    let power = pow_up(base, div_down(wi, wo)?, shortcuts)?;
    mul_down(bo, complement(power))
}

fn amp_now(p: &Params, now: u64) -> U256 {
    let (sv, ev, t0, t1) = p.amp;
    if now >= t1 {
        return ev;
    }
    let dt = U256::from(now.saturating_sub(t0));
    let span = U256::from(t1 - t0);
    if ev > sv { sv + (ev - sv) * dt / span } else { sv - (sv - ev) * dt / span }
}

fn invariant(amp: U256, b: &[U256], up: bool) -> Option<U256> {
    let n = u(b.len() as u64);
    let mut sum = U256::ZERO;
    for x in b {
        sum = sum.checked_add(*x)?;
    }
    if sum.is_zero() {
        return Some(U256::ZERO);
    }
    let att = amp.wrapping_mul(n);
    let mut d = sum;
    for _ in 0..255 {
        let prev = d;
        if up {
            // StableMath v1 (StablePool without recovery mode): P_D form, roundUp = true.
            let mut pd = b[0].wrapping_mul(n);
            for x in &b[1..] {
                pd = idiv_up(mul_checked(mul_checked(pd, *x)?, n)?, d)?;
            }
            let num = mul_checked(mul_checked(n, d)?, d)?.checked_add(idiv_up(mul_checked(mul_checked(att, sum)?, pd)?, AMP_PRECISION)?)?;
            let den = mul_checked(n + u(1), d)?.checked_add(idiv_down(mul_checked(att.wrapping_sub(AMP_PRECISION), pd)?, AMP_PRECISION)?)?;
            d = idiv_up(num, den)?;
        } else {
            let mut dp = d;
            for x in b {
                dp = idiv_down(mul_checked(dp, d)?, mul_checked(*x, n)?)?;
            }
            let num = mul_checked(idiv_down(mul_checked(att, sum)?, AMP_PRECISION)?.checked_add(mul_checked(dp, n)?)?, d)?;
            let den = idiv_down(mul_checked(att.wrapping_sub(AMP_PRECISION), d)?, AMP_PRECISION)?.checked_add(mul_checked(n + u(1), dp)?)?;
            d = idiv_down(num, den)?;
        }
        if (d > prev && d - prev <= u(1)) || (d <= prev && prev - d <= u(1)) {
            return Some(d);
        }
    }
    None
}

fn mul_checked(a: U256, b: U256) -> Option<U256> {
    a.checked_mul(b)
}

fn token_balance(amp: U256, b: &[U256], d: U256, t: usize) -> Option<U256> {
    let n = u(b.len() as u64);
    let att = amp.wrapping_mul(n);
    let mut sum = b[0];
    let mut pd = b[0].wrapping_mul(n);
    for x in &b[1..] {
        pd = idiv_down(mul_checked(mul_checked(pd, *x)?, n)?, d)?;
        sum = sum.checked_add(*x)?;
    }
    sum = sum.wrapping_sub(b[t]);
    let inv2 = mul_checked(d, d)?;
    let c = mul_checked(mul_checked(idiv_up(inv2, mul_checked(att, pd)?)?, AMP_PRECISION)?, b[t])?;
    let bb = sum.checked_add(mul_checked(idiv_down(d, att)?, AMP_PRECISION)?)?;
    let mut y = idiv_up(inv2.checked_add(c)?, d.checked_add(bb)?)?;
    for _ in 0..255 {
        let prev = y;
        y = idiv_up(mul_checked(y, y)?.checked_add(c)?, mul_checked(y, u(2))?.checked_add(bb)?.checked_sub(d)?)?;
        if y > prev {
            if y - prev <= u(1) {
                return Some(y);
            }
        } else if prev - y <= u(1) {
            return Some(y);
        }
    }
    None
}

fn stable_out(amp: U256, b: &[U256], i: usize, j: usize, amt: U256, d: U256) -> Option<U256> {
    let mut bb = b.to_vec();
    bb[i] = bb[i].checked_add(amt)?;
    let fin = token_balance(amp, &bb, d, j)?;
    b[j].checked_sub(fin)?.checked_sub(u(1))
}

fn h(k: [u8; 32], base: U256) -> U256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&k);
    let base_bytes: [u8; 32] = base.to_be_bytes();
    b[32..].copy_from_slice(&base_bytes);
    U256::from_be_bytes(keccak256(b).0)
}

fn word(d: &[u8], i: usize) -> U256 {
    d.get(i * 32..i * 32 + 32).map(U256::from_be_slice).unwrap_or_default()
}

fn arr(d: &[u8]) -> Vec<U256> {
    let o = word(d, 0).saturating_to::<usize>() / 32;
    let n = word(d, o).saturating_to::<usize>();
    (0..n).map(|k| word(d, o + 1 + k)).collect()
}

fn sel(sig: &str) -> Vec<u8> {
    keccak256(sig.as_bytes())[..4].to_vec()
}

fn scaling(s: &dyn State, pool: &Pool) -> Option<Vec<U256>> {
    if let Some(d) = s.call(pool.address, &sel("getScalingFactors()")) {
        let v = arr(&d);
        if v.len() == pool.tokens.len() {
            return Some(v);
        }
    }
    pool.tokens
        .iter()
        .map(|t| {
            if *t == pool.address {
                return Some(ONE);
            }
            let dec = word(&s.call(*t, &sel("decimals()"))?, 0).saturating_to::<u32>();
            (dec <= 18).then(|| ONE * U256::from(10u64).pow(U256::from(18 - dec)))
        })
        .collect()
}

/// Learned once per pool: pool kind, specialization, scaling, weights, fee, pause window, amp ramp.
fn params_in(s: &dyn State, p: &Pool) -> Option<Params> {
    let a = p.address;
    let n = p.tokens.len();
    let spec = p.id[21];
    let fee = word(&s.call(a, &sel("getSwapFeePercentage()"))?, 0);
    let (paused, buffer_end) = match s.call(a, &sel("getPausedState()")) {
        Some(d) => (!word(&d, 0).is_zero(), word(&d, 2).saturating_to::<u64>()),
        None => (false, 0),
    };
    // ManagedPool (v2 code, whatever version() says) or LBP: weights move with the clock inside one _poolState word.
    if let Some(gw) = s.call(a, &sel("getGradualWeightUpdateParams()")) {
        let (t0, t1) = (word(&gw, 0), word(&gw, 1));
        let en = word(&s.call(a, &sel("getSwapEnabled()"))?, 0);
        let m32 = U256::from(u32::MAX);
        let managed = s.call(a, &[sel("getCircuitBreakerState(address)"), p.tokens.iter().find(|t| **t != a)?.into_word().0.to_vec()].concat()).is_some();
        if managed {
            let cb_set = |t: &Address| s.call(a, &[sel("getCircuitBreakerState(address)"), t.into_word().0.to_vec()].concat()).is_none_or(|d| d.iter().any(|b| *b != 0));
            let st = s.slot(a, B256::from(u(MP_PS)));
            // Layout check against the pool's own getters (not the version string): weight window and swap flag.
            if (st & m32) != t0 || ((st >> 32) & m32) != t1 || U256::from(st.bit(252)) != en || p.tokens.iter().any(cb_set) {
                return None;
            }
            // The ManagedPool registers its own BPT as a Vault token: pairs with it are join/exit swaps (not ported, quote = None).
            return Some(Params { stable: false, spec, bpt: p.tokens.iter().position(|t| *t == a), sf: scaling(s, p)?, w: vec![], fee, paused, buffer_end, amp: Default::default(), shortcuts: true, inv_up: false, ecl: None, mp: Some((MP_PS, MP_TS)), sw: Some((MP_PS, 252)), ..Default::default() });
        }
        // LBP: _poolState holds swapEnabled (bit 0), 31-bit start weights, 16-bit end weights, start and end time; find its slot by the getters.
        let ps = (0..24u64).find(|k| {
            let v = s.slot(a, B256::from(u(*k)));
            ((v >> 192usize) & m32) == t0 && ((v >> 224usize) & m32) == t1 && U256::from(v.bit(0)) == en
        })?;
        let sf = scaling(s, p)?;
        if sf.len() != n {
            return None;
        }
        return Some(Params { stable: false, spec, bpt: None, sf, w: vec![], fee, paused, buffer_end, amp: Default::default(), shortcuts: false, inv_up: false, ecl: None, mp: None, lbp: Some(ps), sw: Some((ps, 0)), ..Default::default() });
    }
    // Gyro 2-CLP (TWO_TOKEN): the dummy 50/50 getNormalizedWeights must not be read as a weighted pool.
    if let Some(d) = s.call(a, &sel("getSqrtParameters()")) {
        if n != 2 {
            return None;
        }
        let rp = |f: &str| s.call(a, &sel(f)).and_then(|r| r.get(12..32).map(Address::from_slice)).unwrap_or(Address::ZERO);
        let sf = p.tokens.iter().map(|t| {
            let dec = word(&s.call(*t, &sel("decimals()"))?, 0).saturating_to::<u32>();
            (dec <= 18).then(|| ONE * U256::from(10u64).pow(U256::from(18 - dec)))
        }).collect::<Option<Vec<_>>>()?;
        let g = G2 { alpha: word(&d, 0), beta: word(&d, 1), rp: [rp("rateProvider0()"), rp("rateProvider1()")] };
        return Some(Params { stable: false, spec, bpt: None, sf, w: vec![], fee, paused, buffer_end, amp: Default::default(), shortcuts: false, inv_up: false, ecl: None, mp: None, g2: Some(Box::new(g)), ..Default::default() });
    }
    if let Some(d) = s.call(a, &sel("getECLPParams()")) {
        let i = |k: usize| I256::from_raw(word(&d, k));
        let rp = |f: &str| s.call(a, &sel(f)).and_then(|r| r.get(12..32).map(Address::from_slice)).unwrap_or(Address::ZERO);
        let ecl = Ecl {
            c: i(2),
            s: i(3),
            lam: i(4),
            ta: (i(5), i(6)),
            tb: (i(7), i(8)),
            u: i(9),
            v: i(10),
            w: i(11),
            z: i(12),
            dsq: i(13),
            rp: [rp("rateProvider0()"), rp("rateProvider1()")],
        };
        if n != 2 {
            return None;
        }
        // Base scaling only: the rate providers are applied per quote (GyroECLPPool._scalingFactor).
        let sf = p.tokens.iter().map(|t| {
            let dec = word(&s.call(*t, &sel("decimals()"))?, 0).saturating_to::<u32>();
            (dec <= 18).then(|| ONE * U256::from(10u64).pow(U256::from(18 - dec)))
        }).collect::<Option<Vec<_>>>()?;
        return Some(Params { stable: false, spec, bpt: None, sf, w: vec![], fee, paused, buffer_end, amp: Default::default(), shortcuts: false, inv_up: false, ecl: Some(Box::new(ecl)), mp: None, ..Default::default() });
    }
    if let Some(d) = s.call(a, &sel("getNormalizedWeights()")) {
        let w = arr(&d);
        let sf = scaling(s, p)?;
        if w.len() != n || sf.len() != n {
            return None;
        }
        let shortcuts = s.call(a, &sel("getScalingFactors()")).is_some();
        return Some(Params { stable: false, spec, bpt: None, sf, w, fee, paused, buffer_end, amp: Default::default(), shortcuts, inv_up: false, ecl: None, mp: None, ..Default::default() });
    }
    if let (Some(m), Some(w), Some(t)) = (s.call(a, &sel("getMainIndex()")), s.call(a, &sel("getWrappedIndex()")), s.call(a, &sel("getTargets()"))) {
        let (m, w) = (word(&m, 0).saturating_to::<usize>(), word(&w, 0).saturating_to::<usize>());
        return (m < n && w < n && p.tokens.contains(&a)).then(|| Params { spec, fee, paused, buffer_end, lin: Some((m, w, word(&t, 0), word(&t, 1))), ..Default::default() });
    }
    s.call(a, &sel("getAmplificationParameter()"))?;
    let rp = s.call(a, &sel("getRateProviders()")).map(|d| arr(&d)).filter(|v| v.iter().any(|x| !x.is_zero()));
    if rp.is_some() && !p.tokens.contains(&a) {
        return None;
    }
    let bpt = match s.call(a, &sel("getBptIndex()")) {
        Some(d) => {
            let k = word(&d, 0).saturating_to::<usize>();
            (p.tokens.get(k) == Some(&a)).then_some(k)?;
            Some(k)
        }
        None => None,
    };
    let slot = 9;
    let packed = s.slot(a, B256::from(u(slot)));
    let mask = u(u64::MAX);
    let field = |o: usize| (packed >> o) & mask;
    let amp = (field(0), field(64), field(128).saturating_to::<u64>(), field(192).saturating_to::<u64>());
    if amp_now(&Params { amp, ..Default::default() }, s.timestamp()) != word(&s.call(a, &sel("getAmplificationParameter()"))?, 0) {
        return None;
    }
    let (sf, rc) = match rp {
        Some(v) if v.len() == n => {
            let bsf = p.tokens.iter().map(|t| {
                if *t == a {
                    return Some(ONE);
                }
                let dec = word(&s.call(*t, &sel("decimals()"))?, 0).saturating_to::<u32>();
                (dec <= 18).then(|| ONE * U256::from(10u64).pow(U256::from(18 - dec)))
            }).collect::<Option<Vec<_>>>()?;
            let k = v.iter().position(|x| !x.is_zero())?;
            let c = s.call(a, &[sel("getTokenRateCache(address)"), p.tokens[k].into_word().0.to_vec()].concat())?;
            let want = word(&c, 0) | (word(&c, 1) << 96usize) | (word(&c, 2) << 192usize) | (word(&c, 3) << 224usize);
            let base = (0..40u64).find(|b| s.slot(a, B256::from(h(u(k as u64).to_be_bytes(), u(*b)))) == want)?;
            let rp = v.iter().map(|x| Address::from_word(B256::from(*x))).collect();
            (vec![], Some(Box::new(Rc { rp, bsf, base })))
        }
        Some(_) => return None,
        None => (scaling(s, p)?, None),
    };
    if rc.is_none() && sf.len() != n {
        return None;
    }
    let inv_up = n > 2 && s.call(a, &sel("version()")).is_none() && s.call(a, &sel("inRecoveryMode()")).is_none();
    Some(Params { stable: true, spec, bpt, sf, w: vec![], fee, paused, buffer_end, amp, shortcuts: true, inv_up, ecl: None, mp: None, rc, ..Default::default() })
}

fn totals(s: &dyn State, p: &Pool, spec: u8, vs: u64) -> Option<Vec<(U256, U256)>> {
    let m = (U256::from(1u8) << 112) - u(1);
    let pack = |w: U256| {
        let c = w & m;
        (c + ((w >> 112) & m), c)
    };
    let vault = p.hub;
    match spec {
        0 => {
            let base = h(p.id.0, u(1 + vs));
            (0..p.tokens.len())
                .map(|k| {
                    let key: [u8; 32] = u(k as u64).to_be_bytes();
                    Some(pack(s.slot(vault, B256::from(h(key, base + u(1)) + u(1)))))
                })
                .collect()
        }
        1 => {
            let base = h(p.id.0, u(7 + vs));
            p.tokens.iter().map(|t| Some(pack(s.slot(vault, B256::from(h(t.into_word().0, base)))))).collect()
        }
        2 => {
            let (ta, tb) = if p.tokens[0] < p.tokens[1] { (p.tokens[0], p.tokens[1]) } else { (p.tokens[1], p.tokens[0]) };
            let pair = keccak256([ta.as_slice(), tb.as_slice()].concat());
            let sb = h(pair.0, h(p.id.0, u(9 + vs)) + u(2));
            let (sc, sm) = (s.slot(vault, B256::from(sb)), s.slot(vault, B256::from(sb + u(1))));
            let a = ((sc & m) + (sm & m), sc & m);
            let b = (((sc >> 112) & m) + ((sm >> 112) & m), (sc >> 112) & m);
            Some(if p.tokens[0] == ta { vec![a, b] } else { vec![b, a] })
        }
        _ => None,
    }
}

fn scaled(p: &Params, tot: &[U256]) -> Option<Vec<U256>> {
    tot.iter().zip(&p.sf).map(|(t, sf)| mul_down(*t, *sf)).collect()
}

fn skip(p: &Params, k: usize) -> usize {
    match p.bpt {
        Some(b) if k > b => k - 1,
        _ => k,
    }
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

fn scaled_in(p: &Params, x: U256, i: usize) -> Option<U256> {
    let amt = x.checked_sub(mul_up(x, p.fee)?)?;
    mul_down(amt, p.sf[i])
}

fn live(p: &Params, now: u64) -> bool {
    !(p.paused && now <= p.buffer_end)
}

// Vault BalanceAllocation.toBalance: cash + managed must stay below 2^112.
const LIM112: U256 = U256::from_limbs([0, 1 << 48, 0, 0]);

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

/// Weighted pool (not managed, LBP, Gyro or ECLP): out(x) <= min(c + r x / (1 + b x), cap) over every input (M2 bounds v1).
/// In z = (1 - fee) x / R_in the curve is R_out (1 - (1 + z)^-w), w = w_in / w_out (the scaling factors cancel). phi_z falls for
/// w < 1 and rises for w > 1 (sign of sinh(w u) - w sinh u, u = ln(1 + z) / 2), from (w + 1)/2 toward w; the pool reverts above
/// z = 0.3 (MAX_IN_RATIO), so b_z = phi_z(0.3) for w < 1, (w + 1)/2 for w > 1. Every rounding favours the pool. Upper values (r) convert
/// up, lower ones (b, denominators) down, every f64 operation rounds outward, no powf/exp/ln: for w < 1,
/// b_z(w) = w / (1 - 1.3^-w) - 10/3 rises with w (u / (1 - e^-u) rises), so the lower weight ratio wl bounds it, and 1.3^-w is convex in w,
/// so each tangent 1.3^-w0 (1 - (w - w0) ln 1.3) at w0 in {0, 1/4, .., 1} lies below it (ln 1.3 in [LL, LU]); the best tangent wins.
pub fn weighted_curve(ri: U256, ro: U256, wi: U256, wo: U256, fee: U256) -> Option<(f64, f64)> {
    const LL: f64 = 0.262364264467491; // <= ln 1.3 <= LU
    const LU: f64 = 0.26236426446749106;
    let gn = ONE.checked_sub(fee)?;
    if gn.is_zero() || ri.is_zero() || ro.is_zero() || wi.is_zero() || wo.is_zero() {
        return None;
    }
    let (gu, gl) = (up(fup(gn) / 1e18), dn(fdn(gn) / 1e18));
    let (wu, wl) = (up(fup(wi) / fdn(wo)), dn(fdn(wi) / fup(wo)));
    let bz = if wl >= 1.0 {
        dn(dn(wl + 1.0) / 2.0)
    } else {
        let h = up(13.0 / 10.0);
        let (r2, t) = (up(h.sqrt()), |x: f64| dn(1.0 / x));
        let (q2, q4) = (t(r2), t(up(r2.sqrt())));
        let mut best = 0.0f64;
        for (w0, t0) in [(0.0, 1.0), (0.25, q4), (0.5, q2), (0.75, dn(q4 * q2)), (1.0, t(h))] {
            let f = if wl >= w0 { dn(1.0 - up(up(wl - w0) * LU)) } else { dn(1.0 + dn(dn(w0 - wl) * LL)) };
            let den = up(1.0 - dn(t0 * f));
            if f > 0.0 && den > 0.0 {
                best = best.max(dn(dn(wl / den) - up(10.0 / 3.0)));
            }
        }
        best
    };
    Some((up(up(up(gu * fup(ro)) * wu) / fdn(ri)), dn(dn(bz * gl) / fup(ri))))
}

/// The StableSwap pair curve of coins i, j (the others fixed) from its point now, as outward intervals: x (balances), an = A n, d = D. With beta = D^(n+1) /
/// (an n^n prod others) and alpha = sum others + D / an - D, y (a + y + alpha) = beta / a; h = beta / (a y). Returns (y now, r, b) of
/// the Moebius upper bound r t / (1 + b t) on y - y(a + t): b = phi(0+) for a >= y, else phi(y - a) (Lemma M, U); where a vs y is
/// undecided by the intervals, the lower of the two. None: f64 cannot resolve an output coin under 1e-5 of the pool.
fn pair_curve(x: &[Iv], an: Iv, d: Iv, i: usize, j: usize) -> Option<(Iv, Iv, Iv)> {
    let (n, zero, two) = (Iv(x.len() as f64, x.len() as f64), Iv(0.0, 0.0), Iv(2.0, 2.0));
    let tot = x.iter().fold(zero, |s, v| s + *v);
    if x.iter().any(|v| !(v.0 > 0.0)) || !(an.0 > 0.0 && d.0 > 0.0) {
        return None;
    }
    let others = || (0..x.len()).filter(move |&k| k != i && k != j);
    let beta = others().fold(d * d * d / (n * n * an), |v, k| v * d / (n * x[k]));
    let bb = x[i] + others().fold(zero, |s, k| s + x[k]) + d / an - d;
    let (a, cc) = (x[i], beta / x[i]);
    let disc = (bb.sq() + Iv(4.0, 4.0) * cc).sqrt();
    let y = if bb.0 > 0.0 { two * cc / (bb + disc) } else { (disc - bb) / two };
    if !(y.0 > 1e-5 * tot.1) {
        return None;
    }
    let h = beta / (a * y);
    let (ah, yh) = (a + h, y + h);
    let b1 = h * ((a - y).sq() + ah * yh) / (a * yh.sq() * ah);
    let b2 = h / (a * yh);
    let b = if a.0 >= y.1 { b1 } else if a.1 < y.0 { b2 } else { Iv(b1.0.min(b2.0), b1.1.max(b2.1)) };
    Some((y, y * ah / (a * yh), b))
}

/// A stable pool's (c, r, b) from its scaled balances `bu` (no BPT), for input scaling sfi, output sfo (M2 bounds v1): every rounding
/// of StableMath favours the pool (P_D floored, c ceiled, b floored, Newton ceiled), so the output is at most x_j - y(real) - 1 at the
/// fee-taken, scaled input; c covers x_j above the curve's y now (the interval of y holds the f64 error).
fn stable_cfb(bu: &[U256], amp: U256, inv_up: bool, i: usize, j: usize, fee: U256, sfi: U256, sfo: U256) -> Option<(f64, f64, f64)> {
    let d = invariant(amp, bu, inv_up)?;
    let bal: Vec<Iv> = bu.iter().map(|v| iv(*v)).collect();
    let (y, r, b) = pair_curve(&bal, iv(amp) * Iv(bal.len() as f64, bal.len() as f64) / Iv(1000.0, 1000.0), iv(d), i, j)?;
    let e = Iv(1e18, 1e18);
    let (g, si, so) = (iv(ONE.checked_sub(fee)?) / e, iv(sfi) / e, iv(sfo) / e);
    let c = Iv(0.0, (bal[j] - y).1.max(0.0)) / so;
    Some((up(c.1 + 1.0), (g * r * si / so).1, (b * g * si).0.max(0.0)))
}

pub fn curve(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(f64, f64, f64, f64)> {
    let n = pool.tokens.len();
    if p.stable && p.mp.is_none() && p.g2.is_none() && p.ecl.is_none() && p.lbp.is_none() && p.bpt != Some(i) && p.bpt != Some(j) && i != j && i < n && j < n && p.sf.len() == n && live(p, s.timestamp()) {
        let (totv, cash): (Vec<U256>, Vec<U256>) = totals(s, pool, p.spec, p.vs)?.into_iter().unzip();
        let bu: Vec<U256> = scaled(p, &totv)?.into_iter().enumerate().filter(|(k, _)| Some(*k) != p.bpt).map(|(_, v)| v).collect();
        let (c, r, b) = stable_cfb(&bu, amp_now(p, s.timestamp()), p.inv_up, skip(p, i), skip(p, j), p.fee, p.sf[i], p.sf[j])?;
        return Some((c, r, b, fup(cash[j])));
    }
    if p.stable || p.mp.is_some() || p.g2.is_some() || p.ecl.is_some() || p.lbp.is_some() || p.bpt.is_some() || i == j || i >= n || j >= n || p.w.len() != n || !live(p, s.timestamp()) {
        return None;
    }
    // covered only for canonical integer-decimal scaling (scaling factor 10^k * 1e18); a rate-scaled token
    // breaks the bound (reserves (11, 10000), scales (1.5e18, 1e18): exact 1578 above the bound)
    let e18 = U256::from(10u64).pow(U256::from(18u8));
    let canon = |f: &U256| f % e18 == U256::ZERO && (0u8..=18).any(|k| f / e18 == U256::from(10u64).pow(U256::from(k)));
    if !(p.sf.get(i).is_some_and(canon) && p.sf.get(j).is_some_and(canon)) {
        return None;
    }
    let tot = totals(s, pool, p.spec, p.vs)?;
    let (r, b) = weighted_curve(tot[i].0, tot[j].0, p.w[i], p.w[j], p.fee)?;
    Some((1.0, r, b, fup(tot[j].1)))
}

// LinearMath (nominal main balance: fees on the part of the real balance outside [lower, upper]); rate is ONE because the wrapped rate is in its scaling factor.
fn to_nominal(r: U256, l: &(usize, usize, U256, U256), fee: U256) -> Option<U256> {
    if r < l.2 {
        r.checked_sub(mul_down(l.2 - r, fee)?)
    } else if r <= l.3 {
        Some(r)
    } else {
        r.checked_sub(mul_down(r - l.3, fee)?)
    }
}

fn from_nominal(n: U256, l: &(usize, usize, U256, U256), fee: U256) -> Option<U256> {
    if n < l.2 {
        div_down(n.checked_add(mul_down(fee, l.2)?)?, ONE.checked_add(fee)?)
    } else if n <= l.3 {
        Some(n)
    } else {
        div_down(n.checked_sub(mul_down(fee, l.3)?)?, ONE.checked_sub(fee)?)
    }
}

/// LinearPool main <-> wrapped swap (BaseGeneralPool.onSwap, GIVEN_IN); swaps with the pool's own BPT are not ported (None).
fn linear_out(p: &Params, l: &(usize, usize, U256, U256), s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    if !live(p, s.timestamp()) || !((i == l.0 && j == l.1) || (i == l.1 && j == l.0)) {
        return None;
    }
    let sf = arr(&s.call(pool.address, &sel("getScalingFactors()"))?);
    let tot = totals(s, pool, p.spec, p.vs)?;
    if tot[i].0.checked_add(x)? >= LIM112 {
        return None;
    }
    let main = mul_down(tot[l.0].0, *sf.get(l.0)?)?;
    let amt = mul_down(x, *sf.get(i)?)?;
    let out = if i == l.0 {
        to_nominal(main.checked_add(amt)?, l, p.fee)?.checked_sub(to_nominal(main, l, p.fee)?)?
    } else {
        main.checked_sub(from_nominal(to_nominal(main, l, p.fee)?.checked_sub(amt)?, l, p.fee)?)?
    };
    let out = div_down(out, *sf.get(j)?)?;
    (out <= tot[j].1).then_some(out)
}

/// LinearPool: main-in out = to_nominal(main + a) - to_nominal(main) (slope 1 + fee below the lower target, 1 inside, 1 - fee above the upper);
/// wrapped-in out = main - from_nominal(to_nominal(main) - a) (slope 1 / (1 + fee), 1, 1 / (1 - fee) as the nominal balance falls through the targets).
/// Both fall as the swap grows (concave), so the right-derivative here is the supremum over larger inputs.
fn linear_slope(p: &Params, l: &(usize, usize, U256, U256), s: &dyn State, pool: &Pool, i: usize, x: U256) -> Option<f64> {
    let sf = arr(&s.call(pool.address, &sel("getScalingFactors()"))?);
    let main = mul_down(totals(s, pool, p.spec, p.vs)?[l.0].0, sf[l.0])?;
    let amt = mul_down(x, sf[i])?;
    let f = fl(p.fee) / 1e18;
    let k = if i == l.0 {
        let m = main.checked_add(amt)?;
        if m < l.2 { 1.0 + f } else if m < l.3 { 1.0 } else { 1.0 - f }
    } else {
        let n = to_nominal(main, l, p.fee)?.checked_sub(amt)?;
        if n <= l.2 { 1.0 / (1.0 + f) } else if n <= l.3 { 1.0 } else { 1.0 / (1.0 - f) }
    };
    Some(k * fl(sf[i]) / fl(sf[if i == l.0 { l.1 } else { l.0 }]))
}

/// ComposableStablePool._cacheTokenRatesIfNecessary then _scalingFactors: a cache past its expiry (block.timestamp > expires) is
/// replaced by the provider's getRate() (an external call, not in storage); otherwise the cached rate (low 96 bits of the word) is used.
fn rated(p: &Params, s: &dyn State, pool: &Pool) -> Option<Params> {
    let r = p.rc.as_ref()?;
    let sf = (0..r.rp.len())
        .map(|k| {
            if r.rp[k].is_zero() {
                return Some(r.bsf[k]);
            }
            let c = s.slot(pool.address, B256::from(h(u(k as u64).to_be_bytes(), u(r.base))));
            let rate = if u(s.timestamp()) > c >> 224usize { word(&s.call(r.rp[k], &sel("getRate()"))?, 0) } else { c & ((U256::from(1u8) << 96usize) - u(1)) };
            mul_down(r.bsf[k], rate)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Params { sf, rc: None, ..p.clone() })
}

/// Exact output for exact input `x` of tokens[i] -> tokens[j]; None if the swap would revert.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let q;
    let p = if p.rc.is_some() {
        q = rated(p, s, pool)?;
        &q
    } else {
        p
    };
    let n = pool.tokens.len();
    if let Some(l) = &p.lin {
        return linear_out(p, l, s, pool, i, j, x);
    }
    if i == j || i >= n || j >= n || p.sf.len() != n || p.bpt == Some(i) || p.bpt == Some(j) || !live(p, s.timestamp()) {
        return None;
    }
    let tot = totals(s, pool, p.spec, p.vs)?;
    let (totv, cash): (Vec<U256>, Vec<U256>) = tot.iter().copied().unzip();
    if totv[i].checked_add(x)? >= LIM112 {
        return None;
    }
    if let Some((ps, ts)) = p.mp {
        return managed_out(p, s, pool, i, j, x, ps, ts, &totv, cash[j]);
    }
    if let Some(g) = &p.g2 {
        let out = g2_out(p, g, s, [totv[0], totv[1]], i, x)?;
        return (out <= cash[j]).then_some(out);
    }
    if let Some(e) = &p.ecl {
        let out = eclp_out(e, [totv[0], totv[1]], x, i == 0, eclp_sf(p, e, s)?, p.fee)?;
        return (out <= cash[j]).then_some(out);
    }
    let amt = scaled_in(p, x, i)?;
    let out = if !p.stable {
        let (wi, wo) = match p.lbp {
            Some(ps) => lbp_w(s, pool, ps, i, j)?,
            None => (p.w[i], p.w[j]),
        };
        let o = weighted_out(mul_down(totv[i], p.sf[i])?, wi, mul_down(totv[j], p.sf[j])?, wo, amt, p.shortcuts)?;
        div_down(o, p.sf[j])?
    } else {
        let bal: Vec<U256> = scaled(p, &totv)?.into_iter().enumerate().filter(|(k, _)| Some(*k) != p.bpt).map(|(_, v)| v).collect();
        let amp = amp_now(p, s.timestamp());
        let d = invariant(amp, &bal, p.inv_up)?;
        div_down(stable_out(amp, &bal, skip(p, i), skip(p, j), amt, d)?, p.sf[j])?
    };
    // Vault decreaseCash: the output cannot exceed the output token's cash.
    (out <= cash[j]).then_some(out)
}

/// Marginal rate d(out)/d(in) just after swapping x: the derivative of the real-valued curve, which is concave for every kind here (fixed
/// fee), so also the largest later rate. Weighted and managed: bo r (bi / (bi + a))^r / (bi + a), r = wi / wo. Stable: implicit
/// differentiation of the invariant, (Ann + D_P / xi) / (Ann + D_P / xj). E-CLP: of the ellipse a X^2 + b Y^2 + 2 g X Y = r^2 (see eclp_slope).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let q;
    let p = if p.rc.is_some() {
        q = rated(p, s, pool)?;
        &q
    } else {
        p
    };
    quote(p, s, pool, i, j, x)?;
    if let Some(l) = &p.lin {
        return linear_slope(p, l, s, pool, i, x);
    }
    let totv: Vec<U256> = totals(s, pool, p.spec, p.vs)?.iter().map(|t| t.0).collect();
    if let Some(g) = &p.g2 {
        return g2_slope(p, g, s, &totv, i, j, x);
    }
    if let Some(e) = &p.ecl {
        return eclp_slope(p, e, s, &totv, i, j, x);
    }
    let (mut f, sfi, sfj) = (fl(p.fee) / 1e18, fl(p.sf[i]), fl(p.sf[j]));
    let mut a = fl(scaled_in(p, x, i)?);
    let bi = fl(mul_down(totv[i], p.sf[i])?);
    let bo = fl(mul_down(totv[j], p.sf[j])?);
    let g = if !p.stable {
        let (wi, wo) = match p.mp {
            Some((ps, ts)) => {
                let (fee, wi, wo) = mp_now(s, pool, i, j, ps, ts)?;
                (f, a) = (fl(fee) / 1e18, fl(mul_down(mul_down(x, p.sf[i])?, complement(fee))?));
                (wi, wo)
            }
            None if p.lbp.is_some() => lbp_w(s, pool, p.lbp?, i, j)?,
            None => (p.w[i], p.w[j]),
        };
        let r = fl(wi) / fl(wo);
        let z = bi / (bi + a);
        bo * r * z.powf(r) / (bi + a)
    } else {
        let bal: Vec<U256> = scaled(p, &totv)?.into_iter().enumerate().filter(|(k, _)| Some(*k) != p.bpt).map(|(_, v)| v).collect();
        let (ii, jj) = (skip(p, i), skip(p, j));
        let amp = amp_now(p, s.timestamp());
        let d = invariant(amp, &bal, p.inv_up)?;
        let mut post = bal.clone();
        post[ii] = post[ii].checked_add(scaled_in(p, x, i)?)?;
        post[jj] = token_balance(amp, &post, d, jj)?;
        let (n, df) = (bal.len() as f64, fl(d));
        let v: Vec<f64> = post.iter().map(|t| fl(*t)).collect();
        let dp = v.iter().fold(df, |dp, t| dp * df / (t * n));
        let ann = fl(amp) * n / fl(AMP_PRECISION);
        (ann + dp / v[ii]) / (ann + dp / v[jj])
    };
    Some(g * (1.0 - f) * sfi / sfj)
}

/// E-CLP: with X = x - a, Y = y - b (the balances less the virtual offsets) the curve is (c X - s Y)^2 / l^2 + (s X + c Y)^2 = r^2, i.e.
/// ax X^2 + ay Y^2 + 2 g X Y = r^2 with ax = c^2 / l^2 + s^2, ay = s^2 / l^2 + c^2, g = c s (1 - 1 / l^2). Hence -dY/dX = (ax X + g Y) /
/// (ay Y + g X) at the swap's end point; token 1 per token 0 when swapping 0 -> 1, its inverse the other way; then the fee and the scaling.
fn eclp_slope(p: &Params, e: &Ecl, s: &dyn State, tot: &[U256], i: usize, j: usize, x: U256) -> Option<f64> {
    let sf = eclp_sf(p, e, s)?;
    let (_, r, bin, bout) = eclp_pt(e, [tot[0], tot[1]], x, i == 0, sf, p.fee)?;
    let f = |v: I256| if v.is_negative() { -fl(v.unsigned_abs()) } else { fl(v.into_raw()) };
    let (c, sn, lam) = (f(e.c) / 1e18, f(e.s) / 1e18, f(e.lam) / 1e18);
    let (ax, ay, g) = (c * c / (lam * lam) + sn * sn, sn * sn / (lam * lam) + c * c, c * sn * (1.0 - 1.0 / (lam * lam)));
    let (xs, ys) = if i == 0 { (bin, bout) } else { (bout, bin) };
    let (bx, by) = (f(xs) - f(vo0(e, r)?), f(ys) - f(vo1(e, r)?));
    let rho = (ax * bx + g * by) / (ay * by + g * bx);
    Some(if i == 0 { rho } else { 1.0 / rho } * (1.0 - fl(p.fee) / 1e18) * fl(sf[i]) / fl(sf[j]))
}

// Gyro E-CLP: GyroECLPMath.sol, SignedFixedPoint.sol, GyroFixedPoint.sol, GyroPoolMath._sqrt (solc 0.7.6, Sourcify).
// Solidity int256 + - * / are unchecked (wrapping); its .add/.sub/.toInt256/.toUint256 and checked fixed point calls are None on revert.
type V = (I256, I256);
const I0: I256 = I256::ZERO;
const I1: I256 = I256::from_raw(U256::from_limbs([1, 0, 0, 0]));
const S1: I256 = I256::from_raw(U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]));
const SXP: I256 = I256::from_raw(U256::from_limbs([0x98a224000000000, 0x4b3b4ca85a86c47a, 0, 0]));
const S19: I256 = I256::from_raw(U256::from_limbs([10_000_000_000_000_000_000, 0, 0, 0]));
const S34: I256 = I256::from_raw(U256::from_limbs([0x378d8e6400000000, 0x1ed09bead87c0, 0, 0]));
const S36: I256 = I256::from_raw(U256::from_limbs([0xb34b9f1000000000, 0xc097ce7bc90715, 0, 0]));
const S9: I256 = I256::from_raw(U256::from_limbs([1_000_000_000, 0, 0, 0]));
const I2: I256 = I256::from_raw(U256::from_limbs([2, 0, 0, 0]));
const I3: I256 = I256::from_raw(U256::from_limbs([3, 0, 0, 0]));
const I7: I256 = I256::from_raw(U256::from_limbs([7, 0, 0, 0]));
const I9: I256 = I256::from_raw(U256::from_limbs([9, 0, 0, 0]));
const I20: I256 = I256::from_raw(U256::from_limbs([20, 0, 0, 0]));
const I40: I256 = I256::from_raw(U256::from_limbs([40, 0, 0, 0]));
const S37X3: I256 = I256::from_raw(U256::from_limbs([0x2dca3e000000000, 0x1691ca32818ed48b, 0, 0]));

#[derive(Clone, Debug)]
pub struct Ecl {
    c: I256,
    s: I256,
    lam: I256,
    ta: V,
    tb: V,
    u: I256,
    v: I256,
    w: I256,
    z: I256,
    dsq: I256,
    rp: [Address; 2],
}

fn si(u: U256) -> Option<I256> {
    (!u.bit(255)).then(|| I256::from_raw(u))
}

fn ui(i: I256) -> Option<U256> {
    (i >= I0).then(|| i.into_raw())
}

// SignedFixedPoint (the "Mag" / "Xp" helpers used by the swap path)
fn mdm(a: I256, b: I256) -> I256 {
    a.wrapping_mul(b).wrapping_div(S1)
}

fn mum(a: I256, b: I256) -> I256 {
    let p = a.wrapping_mul(b);
    if p > I0 {
        p.wrapping_sub(I1).wrapping_div(S1).wrapping_add(I1)
    } else if p < I0 {
        p.wrapping_add(I1).wrapping_div(S1).wrapping_sub(I1)
    } else {
        I0
    }
}

fn ddm(a: I256, b: I256) -> Option<I256> {
    (b != I0).then(|| a.wrapping_mul(S1).wrapping_div(b))
}

fn dum(a: I256, b: I256) -> Option<I256> {
    if b == I0 {
        return None;
    }
    if a == I0 {
        return Some(I0);
    }
    let (a, b) = if b < I0 { (a.wrapping_neg(), b.wrapping_neg()) } else { (a, b) };
    let ai = a.wrapping_mul(S1);
    Some(if a > I0 { ai.wrapping_sub(I1).wrapping_div(b).wrapping_add(I1) } else { ai.wrapping_add(I1).wrapping_div(b).wrapping_sub(I1) })
}

fn mxu(a: I256, b: I256) -> I256 {
    a.wrapping_mul(b).wrapping_div(SXP)
}

fn dxu(a: I256, b: I256) -> Option<I256> {
    (b != I0).then(|| a.wrapping_mul(SXP).wrapping_div(b))
}

fn mdnp(a: I256, b: I256) -> I256 {
    let (b1, b2) = (b.wrapping_div(S19), b.wrapping_rem(S19));
    let (p1, p2) = (a.wrapping_mul(b1), a.wrapping_mul(b2));
    if p1 >= I0 && p2 >= I0 {
        p1.wrapping_add(p2.wrapping_div(S19)).wrapping_div(S19)
    } else {
        p1.wrapping_add(p2.wrapping_div(S19)).wrapping_add(I1).wrapping_div(S19).wrapping_sub(I1)
    }
}

fn munp(a: I256, b: I256) -> I256 {
    let (b1, b2) = (b.wrapping_div(S19), b.wrapping_rem(S19));
    let (p1, p2) = (a.wrapping_mul(b1), a.wrapping_mul(b2));
    if p1 <= I0 && p2 <= I0 {
        p1.wrapping_add(p2.wrapping_div(S19)).wrapping_div(S19)
    } else {
        p1.wrapping_add(p2.wrapping_div(S19)).wrapping_sub(I1).wrapping_div(S19).wrapping_add(I1)
    }
}

// GyroECLPMath.virtualOffset0 / virtualOffset1 / maxBalances0 / maxBalances1
fn vo0(e: &Ecl, r: V) -> Option<I256> {
    let tx = dxu(e.tb.0, e.dsq)?;
    let a = if e.tb.0 > I0 { munp(mum(mum(r.0, e.lam), e.c), tx) } else { munp(mdm(mdm(r.1, e.lam), e.c), tx) };
    Some(a.wrapping_add(munp(mum(r.0, e.s), dxu(e.tb.1, e.dsq)?)))
}

fn vo1(e: &Ecl, r: V) -> Option<I256> {
    let tx = dxu(e.ta.0, e.dsq)?;
    let b = if e.ta.0 < I0 {
        munp(mum(mum(r.0, e.lam), e.s), tx.wrapping_neg())
    } else {
        munp(mdm(mdm(r.1.wrapping_neg(), e.lam), e.s), tx)
    };
    Some(b.wrapping_add(munp(mum(r.0, e.c), dxu(e.ta.1, e.dsq)?)))
}

fn max0(e: &Ecl, r: V) -> Option<I256> {
    let t1 = dxu(e.tb.0.wrapping_sub(e.ta.0), e.dsq)?;
    let t2 = dxu(e.tb.1.wrapping_sub(e.ta.1), e.dsq)?;
    let xp = mdnp(mdm(mdm(r.1, e.lam), e.c), t1);
    let inner = if t2 > I0 { mdm(r.1, e.s) } else { mum(r.0, e.s) };
    Some(xp.wrapping_add(mdnp(inner, t2)))
}

fn max1(e: &Ecl, r: V) -> Option<I256> {
    let t1 = dxu(e.tb.0.wrapping_sub(e.ta.0), e.dsq)?;
    let t2 = dxu(e.ta.1.wrapping_sub(e.tb.1), e.dsq)?;
    let yp = mdnp(mdm(mdm(r.1, e.lam), e.s), t1);
    let inner = if t2 > I0 { mdm(r.1, e.c) } else { mum(r.0, e.c) };
    Some(yp.wrapping_add(mdnp(inner, t2)))
}

// GyroECLPMath.checkAssetBounds
fn bounds(e: &Ecl, r: V, nb: I256, ix: usize) -> Option<()> {
    let lim = if ix == 0 { max0(e, r)? } else { max1(e, r)? };
    (nb <= S34 && nb <= lim).then_some(())
}

// GyroECLPMath.solveQuadraticSwap
fn solve(lam: I256, x: I256, s: I256, c: I256, r: V, ab: V, tb: V, dsq: I256) -> Option<I256> {
    let lbx = SXP.wrapping_sub(ddm(ddm(SXP, lam)?, lam)?);
    let lby = SXP.wrapping_sub(dum(dum(SXP, lam)?, lam)?);
    let xp = x.wrapping_sub(ab.0);
    let qb = if xp > I0 {
        munp(mdm(mdm(xp.wrapping_neg(), s), c), dxu(lby, dsq)?)
    } else {
        munp(mum(mum(xp.wrapping_neg(), s), c), dxu(lbx, dsq)?.wrapping_add(I1))
    };
    let sx = dxu(mdm(mdm(lby, s), s), dsq)?;
    let sy = dxu(mum(mum(lbx, s), s), dsq.wrapping_add(I1))?.wrapping_add(I1);
    let (stx, sty) = (SXP.wrapping_sub(sx), SXP.wrapping_sub(sy));
    let mut qc = xpxp(x, r, lam, s, c, tb, dsq)?.wrapping_neg();
    qc = qc.wrapping_add(mdnp(mdm(r.1, r.1), sty));
    if qc > I0 {
        qc = si(gsqrt(ui(qc)?)?)?;
    } else {
        qc = I0;
    }
    let d = qb.wrapping_sub(qc);
    let qa = if d > I0 { munp(d, dxu(SXP, sty)?.wrapping_add(I1)) } else { munp(d, dxu(SXP, stx)?) };
    Some(qa.wrapping_add(ab.1))
}

// GyroECLPMath.calcXpXpDivLambdaLambda
fn xpxp(x: I256, r: V, lam: I256, s: I256, c: I256, tb: V, dsq: I256) -> Option<I256> {
    let sqx = mxu(dsq, dsq);
    let sqy = mum(r.0, r.0);
    let tx = dxu(mxu(tb.0, tb.1), sqx)?;
    let mut qa = if tx > I0 {
        munp(mum(mum(sqy, s.wrapping_mul(I2)), c), tx.wrapping_add(I7))
    } else {
        munp(mdm(mdm(mdm(r.1, r.1), s.wrapping_mul(I2)), c), tx)
    };
    let qb1 = if tb.0 < I0 {
        munp(mum(mum(r.0, x), c.wrapping_mul(I2)), dxu(tb.0, dsq)?.wrapping_neg().wrapping_add(I3))
    } else {
        munp(mdm(mdm(r.1.wrapping_neg(), x), c.wrapping_mul(I2)), dxu(tb.0, dsq)?)
    };
    qa = qa.wrapping_add(qb1);
    let tyy = dxu(mxu(tb.1, tb.1), sqx)?.wrapping_add(I7);
    let qbb = munp(mum(mum(sqy, s), s), tyy);
    let qc = munp(mdm(mdm(r.1.wrapping_neg(), x), s.wrapping_mul(I2)), dxu(tb.1, dsq)?);
    let mut qb = qbb.wrapping_add(qc).wrapping_add(mum(x, x));
    qb = if qb > I0 { dum(qb, lam)? } else { ddm(qb, lam)? };
    let mut qa2 = qa.wrapping_add(qb);
    qa2 = if qa2 > I0 { dum(qa2, lam)? } else { ddm(qa2, lam)? };
    let tx2 = dxu(mxu(tb.0, tb.0), sqx)?.wrapping_add(I7);
    let val = mum(mum(sqy, c), c);
    Some(munp(val, tx2).wrapping_add(qa2))
}

// GyroECLPMath.calcAtAChi
fn at_a_chi(x: I256, y: I256, e: &Ecl) -> Option<I256> {
    let dsq2 = mxu(e.dsq, e.dsq);
    let tx = dxu(ddm(ddm(e.w, e.lam)?.wrapping_add(e.z), e.lam)?, dsq2)?;
    let mut val = mdnp(mdm(x, e.c).wrapping_sub(mdm(y, e.s)), tx);
    let tn = mdm(mdm(x, e.lam), e.s).wrapping_add(mdm(mdm(y, e.lam), e.c));
    val = val.wrapping_add(mdnp(tn, dxu(e.u, dsq2)?));
    let tn2 = mdm(x, e.s).wrapping_add(mdm(y, e.c));
    Some(val.wrapping_add(mdnp(tn2, dxu(e.v, dsq2)?)))
}

// GyroECLPMath.calcAChiAChiInXp
fn achi2(e: &Ecl) -> Option<I256> {
    let dsq3 = mxu(mxu(e.dsq, e.dsq), e.dsq);
    let mut val = mum(e.lam, dxu(mxu(e.u.wrapping_mul(I2), e.v), dsq3)?);
    let uu = e.u.wrapping_add(I1);
    val = val.wrapping_add(mum(mum(dxu(mxu(uu, uu), dsq3)?, e.lam), e.lam));
    val = val.wrapping_add(dxu(mxu(e.v, e.v), dsq3)?);
    let tx = dum(e.w, e.lam)?.wrapping_add(e.z);
    Some(val.wrapping_add(dxu(mxu(tx, tx), dsq3)?))
}

// GyroECLPMath.calcMinAtxAChiySqPlusAtxSq
fn min_atx(x: I256, y: I256, e: &Ecl) -> Option<I256> {
    let mut tn = mum(mum(mum(x, x), e.c), e.c).wrapping_add(mum(mum(mum(y, y), e.s), e.s));
    tn = tn.wrapping_sub(mdm(mdm(mdm(x, y), e.c.wrapping_mul(I2)), e.s));
    let t1 = mxu(e.u, e.u).wrapping_add(ddm(mxu(e.u.wrapping_mul(I2), e.v), e.lam)?).wrapping_add(ddm(ddm(mxu(e.v, e.v), e.lam)?, e.lam)?);
    let tx = dxu(t1, mxu(mxu(mxu(e.dsq, e.dsq), e.dsq), e.dsq))?;
    let val = mdnp(tn.wrapping_neg(), tx);
    let t2 = ddm(ddm(tn.wrapping_sub(I9), e.lam)?, e.lam)?;
    Some(val.wrapping_add(mdnp(t2, dxu(SXP, e.dsq)?)))
}

// GyroECLPMath.calc2AtxAtyAChixAChiy
fn two_atx(x: I256, y: I256, e: &Ecl) -> Option<I256> {
    let mut tn = mdm(mdm(mdm(x, x).wrapping_sub(mum(y, y)), e.c.wrapping_mul(I2)), e.s);
    let xy = mdm(y, x.wrapping_mul(I2));
    tn = tn.wrapping_add(mdm(mdm(xy, e.c), e.c)).wrapping_sub(mdm(mdm(xy, e.s), e.s));
    let mut tx = mxu(e.z, e.u).wrapping_add(ddm(ddm(mxu(e.w, e.v), e.lam)?, e.lam)?);
    tx = tx.wrapping_add(ddm(mxu(e.w, e.u).wrapping_add(mxu(e.z, e.v)), e.lam)?);
    tx = dxu(tx, mxu(mxu(mxu(e.dsq, e.dsq), e.dsq), e.dsq))?;
    Some(mdnp(tn, tx))
}

// GyroECLPMath.calcMinAtyAChixSqPlusAtySq
fn min_aty(x: I256, y: I256, e: &Ecl) -> Option<I256> {
    let mut tn = mum(mum(mum(x, x), e.s), e.s).wrapping_add(mum(mum(mum(y, y), e.c), e.c));
    tn = tn.wrapping_add(mum(mum(mum(x, y), e.s.wrapping_mul(I2)), e.c));
    let mut tx = mxu(e.z, e.z).wrapping_add(ddm(ddm(mxu(e.w, e.w), e.lam)?, e.lam)?);
    tx = tx.wrapping_add(ddm(mxu(e.z.wrapping_mul(I2), e.w), e.lam)?);
    tx = dxu(tx, mxu(mxu(mxu(e.dsq, e.dsq), e.dsq), e.dsq))?;
    let val = mdnp(tn.wrapping_neg(), tx);
    Some(val.wrapping_add(mdnp(tn.wrapping_sub(I9), dxu(SXP, e.dsq)?)))
}

// GyroECLPMath.calcInvariantSqrt
fn inv_sqrt(x: I256, y: I256, e: &Ecl) -> Option<(I256, I256)> {
    let val = min_atx(x, y, e)?.wrapping_add(two_atx(x, y, e)?).wrapping_add(min_aty(x, y, e)?);
    let err = mum(x, x).wrapping_add(mum(y, y)).wrapping_div(SXP);
    let val = if val > I0 { si(gsqrt(ui(val)?)?)? } else { I0 };
    Some((val, err))
}

// GyroECLPMath.calculateInvariantWithError: (invariant, err)
fn inv_err(e: &Ecl, b: [U256; 2]) -> Option<(I256, I256)> {
    let (x, y) = (si(b[0])?, si(b[1])?);
    if !(x.checked_add(y)? <= S34) {
        return None;
    }
    let at = at_a_chi(x, y, e)?;
    let (sq, mut err) = inv_sqrt(x, y, e)?;
    if sq > I0 {
        err = dum(err.wrapping_add(I1), sq.wrapping_mul(I2))?;
    } else {
        err = if err > I0 { si(gsqrt(ui(err)?)?)? } else { S9 };
    }
    err = mum(e.lam, x.wrapping_add(y)).wrapping_div(SXP).wrapping_add(err).wrapping_add(I1).wrapping_mul(I20);
    let md = dxu(SXP, achi2(e)?.wrapping_sub(SXP))?;
    let inv = mdnp(at.wrapping_add(sq).wrapping_sub(err), md);
    err = munp(err, md);
    let k = munp(inv, md).wrapping_mul(e.lam.wrapping_mul(e.lam).wrapping_div(S36)).wrapping_mul(I40).wrapping_div(SXP);
    err = err.wrapping_add(k).wrapping_add(I1);
    if !(inv.checked_add(err)? <= S37X3) {
        return None;
    }
    Some((inv, err))
}

// GyroECLPMath.solve-related: virtualOffset1 for calcXGivenY uses the same helpers with arguments swapped
fn y_given_x(e: &Ecl, x: I256, r: V) -> Option<I256> {
    let ab = (vo0(e, r)?, vo1(e, r)?);
    solve(e.lam, x, e.s, e.c, r, ab, e.tb, e.dsq)
}

fn x_given_y(e: &Ecl, y: I256, r: V) -> Option<I256> {
    let ba = (vo1(e, r)?, vo0(e, r)?);
    solve(e.lam, y, e.c, e.s, r, ba, (e.ta.0.wrapping_neg(), e.ta.1), e.dsq)
}

// GyroPoolMath._sqrt(x, 5) and _makeInitialGuess / _intLog2Halved
fn log2h(mut x: U256) -> usize {
    let mut n = 0;
    for (sh, add) in [(128usize, 64usize), (64, 32), (32, 16), (16, 8), (8, 4), (4, 2), (2, 1)] {
        if x >= U256::from(1u8) << sh {
            x >>= sh;
            n += add;
        }
    }
    n
}

fn guess(x: U256) -> U256 {
    if x >= ONE {
        return (U256::from(1u8) << log2h(x / ONE)).wrapping_mul(ONE);
    }
    const G: [(u64, u64); 17] = [
        (10, 3_162_277_660),
        (100, 10_000_000_000),
        (1_000, 31_622_776_601),
        (10_000, 100_000_000_000),
        (100_000, 316_227_766_016),
        (1_000_000, 1_000_000_000_000),
        (10_000_000, 3_162_277_660_168),
        (100_000_000, 10_000_000_000_000),
        (1_000_000_000, 31_622_776_601_683),
        (10_000_000_000, 100_000_000_000_000),
        (100_000_000_000, 316_227_766_016_837),
        (1_000_000_000_000, 1_000_000_000_000_000),
        (10_000_000_000_000, 3_162_277_660_168_379),
        (100_000_000_000_000, 10_000_000_000_000_000),
        (1_000_000_000_000_000, 31_622_776_601_683_793),
        (10_000_000_000_000_000, 100_000_000_000_000_000),
        (100_000_000_000_000_000, 316_227_766_016_837_933),
    ];
    G.iter().find(|(t, _)| x <= U256::from(*t)).map_or(x, |(_, v)| U256::from(*v))
}

fn gsqrt(x: U256) -> Option<U256> {
    if x.is_zero() {
        return Some(U256::ZERO);
    }
    let mut g = guess(x);
    for _ in 0..7 {
        g = g.wrapping_add(x.wrapping_mul(ONE).checked_div(g)?) / u(2);
    }
    let gs = mul_down(g, g)?;
    let t = mul_up(g, u(5))?;
    if gs > x.checked_add(t)? || gs < x.checked_sub(t)? {
        return None;
    }
    Some(g)
}

// Solidity (checked) GyroFixedPoint.add / .sub are `checked_add` / `checked_sub`; GyroFixedPoint.mulDown/mulUp/divDown are the
// existing mul_down / mul_up / div_down (same semantics). Amount math of GyroECLPPool.onSwap for GIVEN_IN:
fn eclp_out(e: &Ecl, tot: [U256; 2], x: U256, tin0: bool, sf: [U256; 2], fee: U256) -> Option<U256> {
    let io = if tin0 { 1 } else { 0 };
    let (bal, _, _, bout) = eclp_pt(e, tot, x, tin0, sf, fee)?;
    let out = bal[io].checked_sub(ui(bout)?)?;
    div_down(out, sf[io])
}

/// Scaling factors of an E-CLP pool: the base scaling times the rate providers' rates (GyroECLPPool._scalingFactor).
fn eclp_sf(p: &Params, e: &Ecl, s: &dyn State) -> Option<[U256; 2]> {
    let mut sf = [p.sf[0], p.sf[1]];
    for k in 0..2 {
        if e.rp[k] != Address::ZERO {
            sf[k] = mul_down(sf[k], word(&s.call(e.rp[k], &sel("getRate()"))?, 0))?;
        }
    }
    Some(sf)
}

/// The swap's end point: scaled balances, the invariant bounds r, and the scaled balances of the token in and out.
fn eclp_pt(e: &Ecl, tot: [U256; 2], x: U256, tin0: bool, sf: [U256; 2], fee: U256) -> Option<([U256; 2], V, I256, I256)> {
    let ii = if tin0 { 0 } else { 1 };
    let bal = [mul_down(tot[0], sf[0])?, mul_down(tot[1], sf[1])?];
    let (cur, err) = inv_err(e, bal)?;
    let r: V = (cur.wrapping_add(err.wrapping_mul(I2)), cur);
    let amt = mul_down(x.checked_sub(mul_up(x, fee)?)?, sf[ii])?;
    let bin = bal[ii].checked_add(amt)?;
    let bin = si(bin)?;
    bounds(e, r, bin, ii)?;
    let bout = if tin0 { y_given_x(e, bin, r)? } else { x_given_y(e, bin, r)? };
    Some((bal, r, bin, bout))
}

// ManagedPool (v2) slots, verified against the pool's own getters: poolState (packed) and token-state mapping base.
const MP_PS: u64 = 9;
const MP_TS: u64 = 11;

// GradualValueChange.calculateValueChangeProgress and interpolateValue (solidity-utils, Sourcify).
fn gv_progress(now: u64, a: u64, b: u64) -> U256 {
    if now >= b {
        ONE
    } else if now <= a {
        U256::ZERO
    } else {
        u(now - a) * ONE / u(b - a)
    }
}

fn gv_interp(sv: U256, ev: U256, pct: U256) -> Option<U256> {
    if pct >= ONE || sv == ev {
        Some(ev)
    } else if pct.is_zero() {
        Some(sv)
    } else if sv > ev {
        Some(sv - mul_down(pct, sv - ev)?)
    } else {
        Some(sv + mul_down(pct, ev - sv)?)
    }
}

// ManagedPool._onSwapMinimal -> _onTokenSwap (GIVEN_IN); circuit breakers are unset (checked in params).
fn managed_out(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256, ps: u64, ts: u64, tot: &[U256], cash_j: U256) -> Option<U256> {
    let (fee, wi, wo) = mp_now(s, pool, i, j, ps, ts)?;
    let bi = mul_down(tot[i], p.sf[i])?;
    let bo = mul_down(tot[j], p.sf[j])?;
    let amt = mul_down(mul_down(x, p.sf[i])?, complement(fee))?;
    let out = div_down(weighted_out(bi, wi, bo, wo, amt, p.shortcuts)?, p.sf[j])?;
    (out <= cash_j).then_some(out)
}

/// ManagedPool swap parameters now: the swap fee and the weights of tokens i and j (None while swaps are disabled).
fn mp_now(s: &dyn State, pool: &Pool, i: usize, j: usize, ps: u64, ts: u64) -> Option<(U256, U256, U256)> {
    let st = s.slot(pool.address, B256::from(u(ps)));
    let bits = |o: usize, w: usize| (st >> o) & ((U256::from(1u8) << w) - u(1));
    if bits(252, 1).is_zero() {
        return None;
    }
    let now = s.timestamp();
    let t = |o: usize| bits(o, 32).saturating_to::<u64>();
    let pw = gv_progress(now, t(0), t(32));
    let fee = gv_interp(bits(128, 62), bits(190, 62), gv_progress(now, t(64), t(96)))?;
    let weight = |k: usize| -> Option<U256> {
        let v = s.slot(pool.address, B256::from(h(pool.tokens[k].into_word().0, u(ts))));
        gv_interp(v & u(u64::MAX), (v >> 64usize) & u(u64::MAX), pw)
    };
    Some((fee, weight(i)?, weight(j)?))
}

/// Learned once per pool: the pool (params_in), where the Vault keeps the balance maps (clone Vaults), and the Vault's pause flag.
pub fn params(s: &dyn State, pl: &Pool) -> Option<Params> {
    let mut q = params_in(s, pl)?;
    // The Vault's own getPoolTokens decides which slot shift holds the balance maps (compared with the maps for each shift).
    let d = s.call(pl.hub, &[sel("getPoolTokens(bytes32)"), pl.id.0.to_vec()].concat())?;
    let bal: Vec<U256> = {
        let o = word(&d, 1).saturating_to::<usize>() / 32;
        (0..word(&d, o).saturating_to::<usize>()).map(|k| word(&d, o + 1 + k)).collect()
    };
    q.vs = (0..4u64).find(|vs| totals(s, pl, q.spec, *vs).is_some_and(|t| t.len() == bal.len() && t.iter().zip(&bal).all(|(a, b)| a.0 == *b)))?;
    // Vault TemporarilyPausable: _paused is bit 0 of the word that also holds the authorizer address (bits 8-167).
    if let Some(ps) = s.call(pl.hub, &sel("getPausedState()")) {
        let slot = (2..8u64).find(|k| {
            let v = s.slot(pl.hub, B256::from(u(*k)));
            !(v >> 8usize).is_zero() && (v >> 168usize).is_zero()
        });
        q.vp = slot.map(|k| (k, word(&ps, 2).saturating_to::<u64>()));
    }
    Some(q)
}

/// Whether every exact-input swap reverts for a reason independent of the input. Reads: the Vault _paused bit (slot found in params, bit 0)
/// with the clock against the Vault buffer end; the pool _paused bit (slot 7 of BasePool-derived pools) with the clock against the pool
/// buffer end; the swaps-enabled bit (managed pool _poolState bit 252, LBP _poolState bit 0). Nothing else is claimed.
pub fn halted(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    let ts = s.timestamp();
    if let Some((k, end)) = p.vp {
        if ts <= end && s.slot(pool.hub, B256::from(u(k))).bit(0) {
            return true;
        }
    }
    if p.paused && ts <= p.buffer_end && s.slot(pool.address, B256::from(u(7))).bit(0) {
        return true;
    }
    p.sw.is_some_and(|(k, b)| !s.slot(pool.address, B256::from(u(k))).bit(b))
}

// LBP weights now: 31-bit start and 16-bit end weights (WeightCompression), linear in the clock; None while swaps are disabled.
fn lbp_w(s: &dyn State, pool: &Pool, ps: u64, i: usize, j: usize) -> Option<(U256, U256)> {
    let st = s.slot(pool.address, B256::from(u(ps)));
    if !st.bit(0) {
        return None;
    }
    let f = |o: usize, w: usize| (st >> o) & ((U256::from(1u8) << w) - u(1));
    let pct = gv_progress(s.timestamp(), f(192, 32).saturating_to(), f(224, 32).saturating_to());
    let w = |k: usize| -> Option<U256> {
        let a = div_up(mul_up(f(4 + 31 * k, 31), ONE)?, (U256::from(1u8) << 31) - u(1))?;
        let b = div_up(mul_up(f(128 + 16 * k, 16), ONE)?, u(65535))?;
        gv_interp(a, b, pct)
    };
    Some((w(i)?, w(j)?))
}

// Gyro 2-CLP (Gyro2CLPMath) with GyroPoolMath._sqrt; scaling = decimals x rate provider rate.
fn g2_sf(p: &Params, g: &G2, s: &dyn State) -> Option<[U256; 2]> {
    let mut sf = [p.sf[0], p.sf[1]];
    for k in 0..2 {
        if g.rp[k] != Address::ZERO {
            sf[k] = mul_down(sf[k], word(&s.call(g.rp[k], &sel("getRate()"))?, 0))?;
        }
    }
    Some(sf)
}

fn g2_inv(b: [U256; 2], al: U256, be: U256) -> Option<U256> {
    let a = ONE.checked_sub(div_down(al, be)?)?;
    let mb = div_down(b[1], be)?.checked_add(mul_down(b[0], al)?)?;
    let mc = mul_down(b[0], b[1])?;
    let b1 = mul_down(mul_down(mul_down(b[0], b[0])?, al)?, al)?;
    let b2 = div_down(mul_down(mul_down(mul_down(b[0], b[1])?, TWO)?, al)?, be)?;
    let b3 = div_down(mul_down(b[1], b[1])?, mul_up(be, be)?)?;
    let rad = b1.checked_add(b2)?.checked_add(b3)?.checked_add(mul_down(mul_down(mc, FOUR)?, a)?)?;
    div_down(mb.checked_add(gsqrt(rad)?)?, mul_up(a, TWO)?)
}

// (balance in, balance out, virtual offset in, virtual offset out, scaling factors) for a swap i -> 1 - i, all scaled.
fn g2_pt(p: &Params, g: &G2, s: &dyn State, tot: [U256; 2], i: usize) -> Option<(U256, U256, U256, U256, [U256; 2])> {
    let sf = g2_sf(p, g, s)?;
    let (bi, bo) = (mul_down(tot[i], sf[i])?, mul_down(tot[1 - i], sf[1 - i])?);
    let b = if i == 0 { [bi, bo] } else { [bo, bi] };
    let inv = g2_inv(b, g.alpha, g.beta)?;
    let (v0, v1) = (div_down(inv, g.beta)?, mul_down(inv, g.alpha)?);
    let (vi, vo) = if i == 0 { (v0, v1) } else { (v1, v0) };
    Some((bi, bo, vi, vo, sf))
}

fn g2_out(p: &Params, g: &G2, s: &dyn State, tot: [U256; 2], i: usize, x: U256) -> Option<U256> {
    let (bi, bo, vi, vo, sf) = g2_pt(p, g, s, tot, i)?;
    let amt = mul_down(x.checked_sub(mul_up(x, p.fee)?)?, sf[i])?;
    let over = bi.checked_add(mul_up(vi, ONE + u(2))?)?;
    let under = bo.checked_add(mul_down(vo, ONE - u(1))?)?;
    let ao = div_down(mul_down(under, amt)?, over.checked_add(amt)?)?;
    if ao > bo {
        return None;
    }
    div_down(ao, sf[1 - i])
}

/// Gyro 2-CLP: out = V_out a / (V_in + a) with V = balance + virtual offset, a the scaled net input: concave, d out / d a = V_out V_in / (V_in + a)^2.
fn g2_slope(p: &Params, g: &G2, s: &dyn State, tot: &[U256], i: usize, j: usize, x: U256) -> Option<f64> {
    let (bi, bo, vi, vo, sf) = g2_pt(p, g, s, [tot[0], tot[1]], i)?;
    let a = fl(mul_down(x.checked_sub(mul_up(x, p.fee)?)?, sf[i])?);
    let (vin, vout) = (fl(bi) + fl(vi), fl(bo) + fl(vo));
    Some(vout * vin / ((vin + a) * (vin + a)) * (1.0 - fl(p.fee) / 1e18) * fl(sf[i]) / fl(sf[j]))
}

#[cfg(test)]
mod curve_tests {
    use super::*;

    #[test]
    fn weighted_curve_bounds_every_output() {
        // weights from 2/98 to 98/2, fees, 6- and 18-decimal scaling, balances over 12 decades, sizes to the 30% limit, with and
        // without the power shortcuts: the integer output stays under the bound
        let e = |v: f64| U256::from(v as u128);
        let mut n = 0u32;
        for (a, b) in [(0.02, 0.98), (0.2, 0.8), (0.5, 0.5), (0.8, 0.2), (0.98, 0.02), (1.0 / 3.0, 2.0 / 3.0)] {
            for fee in [1e14, 3e15, 1e16] {
                for (sfi, sfo) in [(1e18, 1e18), (1e30, 1e18), (1e18, 1e30)] {
                    for (bi, bo) in [(1e18, 1e18), (3e24, 2e21), (5e12, 7e24)] {
                        for sc in [false, true] {
                            let (wi, wo) = (e(a * 1e18), e(b * 1e18));
                            let (r, bb) = weighted_curve(e(bi), e(bo), wi, wo, e(fee)).unwrap();
                            for t in 0..200 {
                                let x = 1.4f64.powi(t);
                                if x > 0.31 * bi {
                                    break;
                                }
                                let amt = mul_down(e(x) - mul_up(e(x), e(fee)).unwrap(), e(sfi)).unwrap();
                                let Some(o) = weighted_out(mul_down(e(bi), e(sfi)).unwrap(), wi, mul_down(e(bo), e(sfo)).unwrap(), wo, amt, sc) else { continue };
                                let y = fl(div_down(o, e(sfo)).unwrap());
                                let h = 1.0 + r * x / (1.0 + bb * x);
                                assert!(y <= h * (1.0 + 1e-9), "w {a}/{b} fee {fee} sf {sfi}/{sfo} bal {bi}/{bo} x {x}: {y} above {h}");
                                n += 1;
                            }
                        }
                    }
                }
            }
        }
        println!("{n} outputs under the bound");
    }

    #[test]
    fn stable_curve_bounds_every_output() {
        // 2-5 tokens, A 1 to 5000, both invariant roundings, fees, 6/18-decimal scaling, balances even to 1000x apart, sizes from
        // 1 unit to far past the reserves: the integer output stays under the bound
        let e = |v: f64| U256::from(v as u128);
        let (mut n_out, mut tight) = (0u32, 0f64);
        for n in 2..=5usize {
            for a in [1u64, 10, 200, 5000] {
                for inv_up in [false, true] {
                    for fee in [0.0, 1e14, 1e16] {
                        for skew in [1.0f64, 3.0, 1000.0, 1e-3] {
                            for size in [1e3f64, 1e9] {
                                let sf: Vec<f64> = (0..n).map(|k| if k == 1 { 1e30 } else { 1e18 }).collect();
                                let raw: Vec<f64> = (0..n).map(|k| size * if k == 1 { skew * 1e6 } else { (1.0 + 0.1 * k as f64) * 1e18 }).collect();
                                let bu: Vec<U256> = (0..n).map(|k| mul_down(e(raw[k]), e(sf[k])).unwrap()).collect();
                                let amp = U256::from(a * 1000);
                                let Some(d) = invariant(amp, &bu, inv_up) else { continue };
                                for (i, j) in [(0, 1), (1, 0), (n - 1, 0)] {
                                    let Some((c, r, b)) = stable_cfb(&bu, amp, inv_up, i, j, e(fee), e(sf[i]), e(sf[j])) else {
                                        assert!(skew != 1.0, "no bound for an even pool");
                                        continue;
                                    };
                                    for t in 0..400 {
                                        let x = 1.25f64.powi(t);
                                        if x > 1e38 {
                                            break;
                                        }
                                        let amt = mul_down(e(x) - mul_up(e(x), e(fee)).unwrap(), e(sf[i])).unwrap();
                                        let Some(o) = stable_out(amp, &bu, i, j, amt, d) else { continue };
                                        let y = fl(div_down(o, e(sf[j])).unwrap());
                                        let hb = c + r * x / (1.0 + b * x);
                                        assert!(y <= hb, "n {n} A {a} up {inv_up} fee {fee} skew {skew} size {size} {i}->{j}: {y} above {hb} at {x}");
                                        if y > 1e6 && hb < 0.5 * raw[j] {
                                            tight = tight.max(y / hb);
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

    struct Mk(std::collections::HashMap<(Address, B256), U256>);
    impl State for Mk {
        fn slot(&self, a: Address, k: B256) -> U256 { self.0.get(&(a, k)).copied().unwrap_or_default() }
        fn balance(&self, _: Address) -> U256 { U256::ZERO }
        fn call(&self, _: Address, _: &[u8]) -> Option<Vec<u8>> { None }
        fn number(&self) -> u64 { 0 }
        fn l1_number(&self) -> u64 { 0 }
        fn timestamp(&self) -> u64 { 0 }
    }

    /// quote == want, and fup(want) <= min(c + r x / (1 + b x), cap) with outward rounding
    fn covers(p: &Params, s: &Mk, pool: &Pool, x: U256, want: U256) {
        assert_eq!(quote(p, s, pool, 0, 1, x).unwrap(), want);
        let (c, r, b, cap) = curve(p, s, pool, 0, 1).unwrap();
        let h = up(c + up(up(r * fup(x)) / dn(1.0 + dn(b * fdn(x))))).min(cap);
        assert!(fup(want) <= h, "output {want} above bound {h}");
    }

    #[test]
    fn audit_r1_weighted_cap_rounds_up() {
        // two-token pool, weights 1/2, fee 1e12; output cash K = 2^53 + 1 (rest managed): output K, nearest-rounded cap 2^53
        let (e, k) = (ONE, (U256::from(1u8) << 53usize) + u(1));
        let (pa, v, ta, tb) = (Address::repeat_byte(1), Address::repeat_byte(9), Address::repeat_byte(2), Address::repeat_byte(3));
        let id = B256::repeat_byte(7);
        let sb = h(keccak256([ta.as_slice(), tb.as_slice()].concat()).0, h(id.0, u(9)) + u(2));
        let mut m = std::collections::HashMap::new();
        m.insert((v, B256::from(sb)), e | (k << 112usize));
        m.insert((v, B256::from(sb + u(1))), (e - k) << 112usize);
        let p = Params { spec: 2, w: vec![e / u(2); 2], fee: u(1_000_000_000_000), shortcuts: true, sf: vec![e, e], ..Default::default() };
        covers(&p, &Mk(m), &Pool { address: pa, hub: v, id, tokens: vec![ta, tb] }, u(9089075374892270), k);
    }

    #[test]
    fn audit_r1_stable_cap_rounds_up() {
        // two-token stable pool, both balances N = 2^56 + 7, A 100, fee 1e12, input 1e30: output N - 2, nearest-rounded cap 2^56
        let (e, n) = (ONE, (U256::from(1u8) << 56usize) + u(7));
        let (pa, v) = (Address::repeat_byte(1), Address::repeat_byte(9));
        let id = B256::repeat_byte(7);
        let mut m = std::collections::HashMap::new();
        for k in 0..2u64 {
            m.insert((v, B256::from(h(u(k).to_be_bytes(), h(id.0, u(1)) + u(1)) + u(1))), n);
        }
        let p = Params { stable: true, spec: 0, fee: u(1_000_000_000_000), amp: (u(100_000), u(100_000), 0, 0), shortcuts: true, sf: vec![e, e], ..Default::default() };
        covers(&p, &Mk(m), &Pool { address: pa, hub: v, id, tokens: vec![Address::repeat_byte(2), Address::repeat_byte(3)] }, u(10).pow(u(30)), n - u(2));
    }

    #[test]
    fn weighted_b_never_above_the_transcendental_value() {
        // b_z = w / (1 - 1.3^-w) - 10/3 for w < 1 (ri = 1e18, fee 0, so b * 1e18 = b_z): the tangent bound stays below, and close
        let mut worst = 0f64;
        for t in 1..1000u64 {
            let w = t as f64 / 1000.0;
            let (_, b) = weighted_curve(ONE, ONE, U256::from((w * 1e18) as u128), ONE, u(0)).unwrap();
            let exact = w / -(-w * 0.3f64.ln_1p()).exp_m1() - 1.0 / 0.3;
            assert!(b * 1e18 <= exact * (1.0 + 1e-12), "w {w}: {} above {exact}", b * 1e18);
            worst = worst.max(1.0 - b * 1e18 / exact);
        }
        println!("weighted b within {worst} of the exact value");
    }
}
