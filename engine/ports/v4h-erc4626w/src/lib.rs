//! Hook 0x89fcd097... (unverified, behaviour read from call traces): an ERC-4626 vault share <-> its underlying at the vault's
//! own rate. beforeSwap takes t = min(x, PoolManager balance of the input) from the PoolManager (the rest of x is minted to
//! the hook as ERC-6909 claims), then vault.deposit(t, hook) or vault.redeem(t, hook, hook) gives o, the hook sends
//! floor(o * bps / 1e4) to its owner (bps = slot 0 bits 160..175) and settles the rest to the swapper.
//! The vault is arbitrary code, so its result is read with State::call (preview*, max*), and a pool is ported only when its
//! vault is of a family whose reverts those views predict exactly (`Kind`); every other vault gets no Params.
use alloy_primitives::{Address, B256, U256, address, keccak256, uint};

pub trait State {
    fn slot(&self, a: Address, k: B256) -> U256;
    fn balance(&self, a: Address) -> U256;
    fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>>;
    fn number(&self) -> u64;
    fn l1_number(&self) -> u64;
    fn timestamp(&self) -> u64;
}

pub struct Pool { pub address: Address, pub hub: Address, pub id: B256, pub tokens: Vec<Address> }

/// Vault families whose deposit/redeem revert exactly where these views say (validated on every pool of the hook):
/// Euler EVK (a zero-share or zero-asset result reverts), MetaMorpho, Aave static aToken v2, Yearn V3 vaults and tokenized
/// strategies, Dolomite ERC-4626 wrappers, Curve LlamaLend vaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Evk, MetaMorpho, AaveStata, YearnV3, Dolomite, LlamaLend }

/// `vi` = index of the vault share token in `tokens`.
pub struct Params { pub vi: usize, pub kind: Kind }

pub const HOOK: Address = address!("89fcd09773c7c46ea20887c5246033f8a0a1d088");
const PM: Address = address!("360e68faccca8ca495c1b759fd9eee466db9fb32");
const DEAD: Address = address!("000000000000000000000000000000000000dead");
const E4: U256 = uint!(10000_U256);

fn adr(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn sel(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
}

fn view(s: &dyn State, to: Address, sig: &str, args: &[U256]) -> Option<U256> {
    let d: Vec<u8> = sel(sig).into_iter().chain(args.iter().flat_map(|a| a.to_be_bytes::<32>())).collect();
    let r = s.call(to, &d)?;
    (r.len() == 32).then(|| U256::from_be_slice(&r))
}

fn points_to(s: &dyn State, v: Address, sig: &str, a: Address) -> bool {
    view(s, v, sig, &[]) == Some(adr(a))
}

fn kind(s: &dyn State, v: Address) -> Option<Kind> {
    let yearn3 = || {
        let r = s.call(v, &sel("apiVersion()"))?;
        let n = U256::from_be_slice(r.get(32..64)?).saturating_to::<usize>();
        Some(r.get(64..64 + n)?.starts_with(b"3."))
    };
    Some(if points_to(s, v, "EVC()", address!("6302ef0f34100cddfb5489fbcb6ee1aa95cd1066")) {
        Kind::Evk
    } else if points_to(s, v, "MORPHO()", address!("6c247b1f6182318877311737bac0844baa518f5e")) {
        Kind::MetaMorpho
    } else if points_to(s, v, "POOL()", address!("794a61358d6845594f94dc1db02a252b5b4814ad")) && view(s, v, "aToken()", &[]).is_some_and(|a| !a.is_zero()) {
        Kind::AaveStata
    } else if yearn3() == Some(true) {
        Kind::YearnV3
    } else if points_to(s, v, "DOLOMITE_MARGIN()", address!("6bd780e7fdf01d77e4d475c821f1e7ae05409072")) {
        Kind::Dolomite
    } else if points_to(s, v, "factory()", address!("caec110c784c9df37240a8ce096d352a75922dea")) {
        Kind::LlamaLend
    } else {
        return None;
    })
}

/// Hook storage `vault[poolId]` (mapping at slot 1) names the vault; it must be one of the pool's two currencies and of a
/// ported family.
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    if p.address != HOOK || p.hub != PM || p.tokens.len() != 2 {
        return None;
    }
    let k = keccak256([p.id.0, U256::from(1u8).to_be_bytes::<32>()].concat());
    let v = s.slot(HOOK, k);
    let vi = p.tokens.iter().position(|t| adr(*t) == v && !v.is_zero())?;
    Some(Params { vi, kind: kind(s, p.tokens[vi])? })
}

/// The hook's fee in basis points (slot 0 bits 160..175, owner-set).
fn bps(s: &dyn State) -> U256 {
    (s.slot(HOOK, B256::ZERO) >> 160) & U256::from(0xffffu32)
}

fn net(s: &dyn State, o: U256) -> U256 {
    o - o * bps(s) / E4
}

/// What the PoolManager holds of the input token: the most the hook can take, so the output is flat from there.
fn held(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<U256> {
    if i > 1 || j > 1 || i == j || pool.address != HOOK || pool.hub != PM || pool.tokens.len() != 2 || p.vi > 1 {
        return None;
    }
    view(s, pool.tokens[i], "balanceOf(address)", &[adr(PM)])
}

/// Whether the vault accepts a zero deposit / redeem (what a zero result or an empty PoolManager balance leads to): the
/// call itself, simulated from 0xdead.
fn zero_ok(s: &dyn State, v: Address, dep: bool) -> bool {
    if dep { view(s, v, "deposit(uint256,address)", &[U256::ZERO, adr(DEAD)]) } else { view(s, v, "redeem(uint256,address,address)", &[U256::ZERO, adr(DEAD), adr(DEAD)]) }.is_some()
}

/// Exact output for exact input x of tokens[i] -> tokens[j]; None where the swap reverts. Reads hook slot 0, and calls
/// balanceOf(PoolManager) of the input, then previewDeposit(t) and maxDeposit(hook) (deposit: reverts above it) or
/// previewRedeem(t) and maxWithdraw(PoolManager) (redeem: reverts when the assets exceed it); deposit(0)/redeem(0) when the
/// result is zero.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let b = held(p, s, pool, i, j)?;
    if x.is_zero() || x.bit(127) {
        return None;
    }
    let (v, dep, t) = (pool.tokens[p.vi], j == p.vi, x.min(b));
    if t.is_zero() {
        return zero_ok(s, v, dep).then_some(U256::ZERO);
    }
    let o = if dep { view(s, v, "previewDeposit(uint256)", &[t])? } else { view(s, v, "previewRedeem(uint256)", &[t])? };
    let ok = if dep { view(s, v, "maxDeposit(address)", &[adr(HOOK)])? >= t } else { view(s, v, "maxWithdraw(address)", &[adr(PM)])? >= o };
    if !ok {
        return None;
    }
    if o.is_zero() {
        return (p.kind != Kind::Evk && zero_ok(s, v, dep)).then_some(U256::ZERO);
    }
    Some(net(s, o))
}

/// Supremum of the marginal rate at inputs >= x. Up to the PoolManager balance B the output is
/// floor(o(t)) - floor(o * bps / 1e4) with o linear in t (a share-price conversion rounded down), so every later rate is at most
/// the conversion rate, bounded by (preview(B) + 1) / B, times (1 - bps/1e4); from B on the output is flat (0).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    let b = held(p, s, pool, i, j)?;
    if x >= b {
        return Some(0.0);
    }
    let o = view(s, pool.tokens[p.vi], if j == p.vi { "previewDeposit(uint256)" } else { "previewRedeem(uint256)" }, &[b])?;
    Some((fl(o) + 1.0) / fl(b) * (1.0 - fl(bps(s)) / 1e4))
}

/// Upper bound on what one swap pays of token j: the output is nondecreasing in t <= B, so it is at most the fee-net preview at
/// the largest takeable t (B cut by maxDeposit(hook)), or for a redeem the preview at B cut by maxWithdraw(PoolManager).
pub fn cap(p: &Params, s: &dyn State, pool: &Pool, j: usize) -> Option<U256> {
    let b = held(p, s, pool, 1 - j.min(1), j)?;
    let v = pool.tokens[p.vi];
    let o = if j == p.vi {
        let t = b.min(view(s, v, "maxDeposit(address)", &[adr(HOOK)])?);
        if t.is_zero() { U256::ZERO } else { view(s, v, "previewDeposit(uint256)", &[t])? }
    } else if b.is_zero() {
        U256::ZERO
    } else {
        view(s, v, "previewRedeem(uint256)", &[b])?.min(view(s, v, "maxWithdraw(address)", &[adr(PM)])?)
    };
    Some(net(s, o))
}

fn fl(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}
