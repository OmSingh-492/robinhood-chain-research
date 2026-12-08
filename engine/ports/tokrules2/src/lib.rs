//! What a transfer of a token with transfer rules delivers, from verified source: Tibbir (buy fee on transfers out of
//! address-based pools), plain OpenZeppelin 5 ERC20+Permit (LOX), STANDARD (venue gate), ARROW (registered-pair tax with
//! swap-back), Eliteness taxed ERC20 (fBOMB). Each is recognized by its getters, its storage layout checked against them.
use alloy_primitives::{Address, B256, U256, keccak256};

pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256;
    fn balance(&self, a: Address) -> U256;
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>;
    fn number(&self) -> u64;
    fn l1_number(&self) -> u64;
    fn timestamp(&self) -> u64;
}

#[derive(Clone, Debug)]
pub enum Params {
    Tibbir { pm: Address },
    /// OpenZeppelin 5 ERC20 (+Burnable, Permit) with no owner and no rule getters: moves exactly the amount.
    Plain,
    Standard { pm: Address, registry: Address, bank: Address },
    Arrow { ew: u64 },
    Eliteness,
}

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig)[..4].try_into().unwrap()
}

fn word(s: &dyn State, to: Address, data: &[u8]) -> Option<U256> {
    s.call(to, data).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]))
}

fn view(s: &dyn State, to: Address, sig: &str) -> Option<U256> {
    word(s, to, &sel(sig))
}

fn aw(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn addr(v: U256) -> Address {
    Address::from_slice(&v.to_be_bytes::<32>()[12..])
}

fn sl(s: &dyn State, t: Address, k: u64) -> U256 {
    s.slot(t, B256::from(U256::from(k)))
}

/// Word of `mapping(address => ..)` at `base`.
fn map(s: &dyn State, t: Address, a: Address, base: u64) -> U256 {
    s.slot(t, keccak256([aw(a).to_be_bytes::<32>(), U256::from(base).to_be_bytes::<32>()].concat()))
}

fn bits(v: U256, at: usize, n: usize) -> U256 {
    (v >> at) & ((U256::ONE << n) - U256::ONE)
}

pub fn params(s: &dyn State, token: Address) -> Option<Params> {
    let v = |sig: &str| view(s, token, sig);
    if let (Some(pm), Some(_), Some(buy), Some(sell), Some(rcpt), Some(on), Some(hook), Some(fpe)) = (
        v("poolManager()"),
        v("takeAllowance()"),
        v("buyFeeBasisPoints()"),
        v("sellFeeBasisPoints()"),
        v("feeRecipient()"),
        v("transfersEnabled()"),
        v("hook()"),
        v("foreignPoolFeeEnabled()"),
    ) {
        let w6 = sl(s, token, 6);
        return (bits(w6, 160, 16) == buy && bits(w6, 176, 16) == sell && bits(sl(s, token, 7), 0, 160) == rcpt && sl(s, token, 9) == on && sl(s, token, 11) == hook && sl(s, token, 13) == fpe)
            .then(|| Params::Tibbir { pm: addr(pm) });
    }
    if let (Some(pm), Some(registry), Some(bank), Some(_), Some(burned), Some(retired), Some(gate), Some(cap)) = (
        v("poolManager()"),
        v("registry()"),
        v("centralBank()"),
        word(s, token, &[sel("poolManagerTransferBudget(bool)").as_slice(), &[0; 32]].concat()),
        v("burnedForever()"),
        v("ledgerRetired()"),
        v("poolManagerGateEnabled()"),
        v("launchHoldingCapEnabled()"),
    ) {
        let w8 = sl(s, token, 8);
        return (sl(s, token, 5) == burned && sl(s, token, 6) == retired && bits(w8, 0, 8) == gate && bits(w8, 8, 8) == cap)
            .then(|| Params::Standard { pm: addr(pm), registry: addr(registry), bank: addr(bank) });
    }
    if let (Some(ew), Some(_), Some(pair), Some(wallet), Some(buy), Some(sell), Some(on), Some(swap), Some(th), Some(max), Some(bps), Some(open)) = (
        v("EW()"),
        v("MAX_SWAP_POOL_BPS()"),
        v("pair()"),
        v("taxWallet()"),
        v("buyTaxBps()"),
        v("sellTaxBps()"),
        v("tradingEnabled()"),
        v("swapEnabled()"),
        v("swapThreshold()"),
        v("maxSwap()"),
        v("swapPoolBps()"),
        v("tradingOpenAt()"),
    ) {
        let w14 = sl(s, token, 14);
        let ok = [(10, pair), (11, wallet), (12, buy), (13, sell), (15, th), (16, max), (17, bps), (22, open)].iter().all(|&(k, x)| sl(s, token, k) == x);
        return (ok && bits(w14, 0, 8) == on && bits(w14, 8, 8) == swap && ew <= U256::from(u32::MAX)).then(|| Params::Arrow { ew: ew.to() });
    }
    if let (Some(cfg), Some(owner)) = (s.call(token, &sel("taxConfig()")).filter(|r| r.len() >= 64), v("owner()")) {
        let w8 = sl(s, token, 8);
        let (taker, rate) = (U256::from_be_slice(&cfg[..32]), U256::from_be_slice(&cfg[32..64]));
        let probe = [sel("taxExemptions(address,uint256)").as_slice(), &[0; 64]].concat();
        return (word(s, token, &probe).is_some() && bits(w8, 0, 160) == taker && bits(w8, 160, 64) == rate && sl(s, token, 6) == owner).then_some(Params::Eliteness);
    }
    let d = s.call(token, &sel("eip712Domain()"))?;
    let named = d.len() >= 32 * 9 && U256::from_be_slice(&d[128..160]) == aw(token) && view(s, token, "DOMAIN_SEPARATOR()").is_some();
    let erc20 = v("totalSupply()").is_some_and(|t| t == sl(s, token, 2)) && v("owner()").is_none();
    (named && erc20 && word(s, token, &[sel("nonces(address)").as_slice(), &[0; 32]].concat()).is_some()).then_some(Params::Plain)
}

/// Whether `a` answers token0() or token1() with `token` (Tibbir's pool probe; gas cap 10,000 not modelled).
fn reports(s: &dyn State, a: Address, token: Address) -> bool {
    ["token0()", "token1()"].iter().any(|g| view(s, a, g) == Some(aw(token)))
}

pub fn received(p: &Params, s: &dyn State, token: Address, _origin: Address, from: Address, to: Address, amount: U256) -> Option<U256> {
    if from == to || from.is_zero() || to.is_zero() {
        return None;
    }
    match *p {
        Params::Tibbir { pm } => {
            // slot 6: buy and sell rates (bits 160, 176); 7: fee recipient; 9: transfersEnabled; 10: transferAllowed;
            // 11: hook; 12: poolFeeExempt; 13: foreignPoolFeeEnabled
            let w6 = sl(s, token, 6);
            if bits(sl(s, token, 9), 0, 8).is_zero() && bits(map(s, token, from, 10), 0, 8).is_zero() {
                return None;
            }
            // transfers with the PoolManager spend transient allowances only its hook can set
            if (to == pm || from == pm) && !sl(s, token, 11).is_zero() {
                return None;
            }
            let rate = if to == pm {
                bits(w6, 176, 16)
            } else if from == pm || (!bits(sl(s, token, 13), 0, 8).is_zero() && bits(map(s, token, from, 12), 0, 8).is_zero() && reports(s, from, token)) {
                bits(w6, 160, 16)
            } else {
                U256::ZERO
            };
            let fee = amount.checked_mul(rate)? / U256::from(10_000u32);
            Some(if to == addr(bits(sl(s, token, 7), 0, 160)) { amount } else { amount - fee })
        }
        Params::Plain => Some(amount),
        Params::Standard { pm, registry, bank } => {
            // slot 7: blockedVenue; 8: poolManagerGateEnabled (byte 0), launchHoldingCapEnabled (byte 1)
            let w8 = sl(s, token, 8);
            if !bits(map(s, token, to, 7), 0, 8).is_zero() {
                return None;
            }
            if from == pm && !bits(w8, 8, 8).is_zero() && map(s, token, to, 0).checked_add(amount)? > U256::from(1_200_000u64) * U256::from(10u64).pow(U256::from(18)) {
                let get = |k: &str| {
                    let mut d = sel("get(bytes32)").to_vec();
                    d.extend(k.as_bytes());
                    d.resize(36, 0);
                    word(s, registry, &d).map(addr)
                };
                let hook = get("TAX_HOOK")?;
                let exempt = to == bank || ["TAX_HOOK", "POL_MANAGER", "CONTRACTION_VAULT", "EXPANSION_VAULT"].iter().any(|k| get(k) == Some(to));
                if !exempt && !hook.is_zero() && !view(s, hook, "launchScheduleActive()")?.is_zero() {
                    return None;
                }
            }
            // with the gate on, a PoolManager transfer spends a transient budget only the canonical hook sets
            ((to != pm && from != pm) || bits(w8, 0, 8).is_zero()).then_some(amount)
        }
        Params::Arrow { ew } => {
            // 10 pair, 12 buy, 13 sell, 14 tradingEnabled | swapEnabled << 8, 15 swapThreshold, 16 maxSwap,
            // 17 swapPoolBps, 18 inSwap, 19 taxExempt, 20 isAMMPair, 21 bel, 22 tradingOpenAt; balances at 0
            let flag = |k: u64, a: Address| !bits(map(s, token, a, k), 0, 8).is_zero();
            if !bits(sl(s, token, 18), 0, 8).is_zero() || flag(19, from) || flag(19, to) {
                return Some(amount);
            }
            let w14 = sl(s, token, 14);
            if bits(w14, 0, 8).is_zero() {
                return None;
            }
            let (buy, sell) = (flag(20, from), flag(20, to));
            if buy && U256::from(s.timestamp()) < sl(s, token, 22) + U256::from(ew) && !flag(21, to) {
                return None;
            }
            if sell && !bits(w14, 8, 8).is_zero() && map(s, token, token, 0) >= sl(s, token, 15) {
                // _swapBack sells min(held, maxSwap, pool cap) through the router: more than balances move
                let pair = addr(sl(s, token, 10));
                let cap = if pair.is_zero() {
                    U256::ZERO
                } else {
                    let r = s.call(pair, &sel("getReserves()")).filter(|r| r.len() >= 64)?;
                    let r = U256::from_be_slice(&r[if view(s, pair, "token0()")? == aw(token) { 0..32 } else { 32..64 }]);
                    r * sl(s, token, 17) / U256::from(10_000u32)
                };
                if !map(s, token, token, 0).min(sl(s, token, 16)).min(cap).is_zero() {
                    return None;
                }
            }
            let rate = if buy { sl(s, token, 12) } else if sell { sl(s, token, 13) } else { U256::ZERO };
            let tax = amount.checked_mul(rate)? / U256::from(10_000u32);
            Some(if to == token { amount } else { amount - tax })
        }
        Params::Eliteness => {
            // 8: taxTaker (bits 0..160), taxPerETH (bits 160..224); 9: taxExemptions[a] = [from (byte 0), to (byte 1)]
            let dead: Address = "0x000000000000000000000000000000000000dEaD".parse().unwrap();
            if to == dead {
                return None;
            }
            if !bits(map(s, token, from, 9), 0, 8).is_zero() || !bits(map(s, token, to, 9), 8, 8).is_zero() {
                return Some(amount);
            }
            let w8 = sl(s, token, 8);
            let tax = amount.checked_mul(bits(w8, 160, 64))? / U256::from(10u64).pow(U256::from(18));
            Some(if to == addr(bits(w8, 0, 160)) { amount } else { amount - tax })
        }
    }
}
