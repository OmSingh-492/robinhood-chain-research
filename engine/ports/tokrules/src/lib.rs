//! Exact transfer rules of tokens whose transfer differs from a plain ERC-20 move, from their verified source:
//! PACK (solmate ERC-20 + a timed max wallet), TorchToken (OZ ERC-20 + a buy tax on transfers out of a pool) and
//! UniwallToken (own ERC-20 + a launch wallet limit + a holder-rewards checkpoint). `received` assumes `from` holds
//! `amount` (the executor only sends what it holds; the engine's mirror shows it holding nothing).
use alloy_primitives::{Address, B256, U256, keccak256};

pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256;
    fn balance(&self, a: Address) -> U256;
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>;
    fn number(&self) -> u64;
    fn l1_number(&self) -> u64;
    fn timestamp(&self) -> u64;
}

#[derive(Clone, Debug, PartialEq)]
pub enum Params {
    /// start, tier 1 cap and end, tier 2 cap and end (seconds after start)
    Pack { start: u64, cap1: U256, end1: u64, cap2: U256, end2: u64 },
    /// PoolManager, factory, fee router, tax bps after the snipe window, snipe seconds, launch time
    Torch { pm: Address, factory: Address, router: Address, bps: u64, snipe: u64, launched: u64 },
    /// burn hook, PoolManager, public start, launch wallet limit
    Uniwall { hook: Address, pm: Address, start: u64, cap: U256 },
}

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig)[..4].try_into().unwrap()
}

fn word(s: &dyn State, t: Address, sig: &str, arg: Option<Address>) -> Option<U256> {
    let mut d = sel(sig).to_vec();
    if let Some(a) = arg {
        d.extend_from_slice(B256::left_padding_from(a.as_slice()).as_slice());
    }
    let r = s.call(t, &d)?;
    (r.len() == 32).then(|| U256::from_be_slice(&r))
}

fn addr(s: &dyn State, t: Address, sig: &str) -> Option<Address> {
    let w = word(s, t, sig, None)?;
    (w >> 160usize).is_zero().then(|| Address::from_word(w.into()))
}

fn small(w: U256) -> Option<u64> {
    w.try_into().ok()
}

/// Storage key of mapping slot `m` at address `k`.
fn key(k: Address, m: u64) -> B256 {
    keccak256([B256::left_padding_from(k.as_slice()).0, U256::from(m).to_be_bytes::<32>()].concat())
}

/// balanceOf(holder) answered by the token equals the word of mapping slot `m` (the source's layout).
fn layout(s: &dyn State, t: Address, holder: Address, m: u64) -> Option<()> {
    (word(s, t, "balanceOf(address)", Some(holder))? == s.slot(t, key(holder, m))).then_some(())
}

pub fn params(s: &dyn State, token: Address) -> Option<Params> {
    if word(s, token, "isTorchTaxToken()", None) == Some(U256::ONE) {
        let pm = addr(s, token, "POOL_MANAGER()")?;
        layout(s, token, pm, 0)?;
        let bps = small(word(s, token, "BUY_TAX_BPS()", None)?)?;
        let snipe = small(word(s, token, "SNIPE_DURATION()", None)?)?;
        let launched = small(word(s, token, "LAUNCHED_AT()", None)?)?;
        (word(s, token, "BPS()", None)? == U256::from(10_000u64) && word(s, token, "SNIPE_START_BPS()", None)? == U256::from(8_000u64)).then_some(())?;
        return Some(Params::Torch { pm, factory: addr(s, token, "FACTORY()")?, router: addr(s, token, "FEE_ROUTER()")?, bps, snipe, launched });
    }
    if let (Some(start), Some(supply)) = (word(s, token, "start()", None), word(s, token, "INITIAL_SUPPLY()", None)) {
        let start = small(start)?;
        let (b1, d1) = (word(s, token, "TIER1_BPS()", None)?, small(word(s, token, "TIER1_DURATION()", None)?)?);
        let (b2, d2) = (word(s, token, "TIER2_BPS()", None)?, small(word(s, token, "TIER2_DURATION()", None)?)?);
        (small(word(s, token, "uncappedAt()", None)?)? == start.checked_add(d1 + d2)?).then_some(())?;
        let l = addr(s, token, "launcher()")?;
        layout(s, token, l, 3)?;
        (word(s, token, "isExempt(address)", Some(l))? == U256::ONE && s.slot(token, key(l, 6)) == U256::ONE).then_some(())?;
        return Some(Params::Pack { start, cap1: supply.checked_mul(b1)? / U256::from(10_000u64), end1: d1, cap2: supply.checked_mul(b2)? / U256::from(10_000u64), end2: d1 + d2 });
    }
    let hook = addr(s, token, "burnHook()")?;
    let rewards = addr(s, token, "holderRewards()")?;
    (addr(s, rewards, "token()")? == token && word(s, token, "ROUND_SECONDS()", None)? == U256::from(284u64)).then_some(())?;
    let cfg = s.slot(token, B256::from(U256::from(2u8)));
    let pm = Address::from_word(B256::from(cfg >> 64usize));
    layout(s, token, pm, 6)?;
    let cap = word(s, token, "GENESIS()", None)?.checked_mul(U256::from(190u64))? / U256::from(10_000u64);
    Some(Params::Uniwall { hook, pm, start: small(cfg & U256::from(u64::MAX))?, cap })
}

pub fn received(p: &Params, s: &dyn State, token: Address, _origin: Address, from: Address, to: Address, amount: U256) -> Option<U256> {
    if from == Address::ZERO || to == Address::ZERO {
        return None;
    }
    let ts = s.timestamp();
    match *p {
        Params::Pack { start, cap1, end1, cap2, end2 } => {
            if amount.is_zero() || to == from || s.slot(token, key(to, 6)) != U256::ZERO {
                return Some(if to == from { U256::ZERO } else { amount });
            }
            let e = ts.checked_sub(start)?;
            let cap = if e < end1 { cap1 } else if e < end2 { cap2 } else { return Some(amount) };
            (s.slot(token, key(to, 3)).checked_add(amount)? <= cap).then_some(amount)
        }
        Params::Torch { pm, factory, router, bps, snipe, launched } => {
            if to == factory || amount.is_zero() || !torch_pool(s, token, pm, from)? {
                return Some(if to == from { U256::ZERO } else { amount });
            }
            let e = ts.checked_sub(launched)?;
            let r = if e >= snipe { bps } else { 8_000 - (8_000 - bps) * e / snipe };
            let tax = amount * U256::from(r) / U256::from(10_000u64);
            if tax.is_zero() || to == router {
                Some(if to == from { U256::ZERO } else { amount })
            } else {
                (to != from).then(|| amount - tax)
            }
        }
        Params::Uniwall { hook, pm, start, cap } => {
            if to == from || amount.is_zero() {
                return Some(if to == from { U256::ZERO } else { amount });
            }
            let live = ts >= start && ts - start < 852;
            if to != hook && to != pm && live && s.slot(token, key(to, 6)).checked_add(amount)? > cap {
                return None;
            }
            Some(amount)
        }
    }
}

/// TorchToken._isPool: the PoolManager, a cached status (1 pool, 2 not), else the token0()/token1() probe (an account
/// without code answers nothing: not a pool).
fn torch_pool(s: &dyn State, token: Address, pm: Address, a: Address) -> Option<bool> {
    if a == pm {
        return Some(true);
    }
    match small(s.slot(token, key(a, 9)))? {
        1 => Some(true),
        2 => Some(false),
        0 => Some(["token0()", "token1()"].iter().any(|f| s.call(a, &sel(f)).is_some_and(|r| r.len() == 32 && r[..] == B256::left_padding_from(token.as_slice())[..]))),
        _ => None,
    }
}
