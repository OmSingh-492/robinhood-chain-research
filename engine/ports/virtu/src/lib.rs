use alloy_primitives::{Address, B256, U256};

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

/// Pair tokens (token0 < token1 as stored by the pair; constants in the pair's bytecode).
pub struct Params { pub token0: Address, pub token1: Address }

const M112: U256 = U256::from_limbs([u64::MAX, 0x0000_ffff_ffff_ffff, 0, 0]);

fn key(n: u64) -> B256 { B256::from(U256::from(n)) }

fn addr(r: &[u8]) -> Option<Address> { Some(Address::from_word(B256::from_slice(r.get(..32)?))) }

/// Learned once per pair: token0() and token1().
pub fn params(s: &dyn State, p: &Pool) -> Option<Params> {
    let token0 = addr(&s.call(p.address, &[0x0d, 0xfe, 0x16, 0x81])?)?;
    let token1 = addr(&s.call(p.address, &[0xd2, 0x12, 0x20, 0xa7])?)?;
    Some(Params { token0, token1 })
}

/// (reserve in, reserve out, vFee) for the direction tokens[i] -> tokens[j].
/// Slot 4 packs reserve0 (bits 0..111), reserve1 (112..223), vFee (224..239), fee (240..255).
fn reserves(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<(U256, U256, U256)> {
    let (a, b) = (*pool.tokens.get(i)?, *pool.tokens.get(j)?);
    let w = s.slot(pool.address, key(4));
    let v = (w >> 224usize) & U256::from(0xffffu32);
    let (r0, r1) = (w & M112, (w >> 112usize) & M112);
    if a == p.token0 && b == p.token1 { Some((r0, r1, v)) } else if a == p.token1 && b == p.token0 { Some((r1, r0, v)) } else { None }
}

/// Exact-input quote. The pair pays exactly `amountOut` when `amountOut` is exact and requires
/// `balanceIn - reserveIn >= ceil-style amountIn(amountOut)` with
/// amountIn(y) = floor(rin * y * 1000 / ((rout - y) * vFee)) + 1. The largest feasible output for input x is
/// y = floor((x * vFee * rout - 1) / (rin * 1000 + x * vFee)); the real swap is called with amountOut = y.
/// None where the swap reverts (reentrancy lock held, closed flag set, no output, overflow). Time and block number are not read.
pub fn quote(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let (rin, rout, v) = reserves(p, s, pool, i, j)?;
    if s.slot(pool.address, key(3)) == U256::from(2u8) { return None; } // nonReentrant lock
    if !(s.slot(pool.address, key(11)) & U256::from(0xffu32)).is_zero() { return None; } // closed flag (revert "C")
    let xv = x.checked_mul(v)?;
    let n = xv.checked_mul(rout)?;
    let d = rin.checked_mul(U256::from(1000u32))?.checked_add(xv)?;
    let y = n.checked_sub(U256::from(1u8))? / d;
    (!y.is_zero()).then_some(y)
}

fn f(v: U256) -> f64 { v.as_limbs().iter().rev().fold(0.0, |acc, &l| acc * 18446744073709551616.0 + l as f64) }

/// d(out)/d(in) at x for the continuous curve out = x*v*R / (1000*r + x*v).
pub fn slope(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize, x: U256) -> Option<f64> {
    quote(p, s, pool, i, j, x)?;
    let (rin, rout, v) = reserves(p, s, pool, i, j)?;
    let (r, big_r, vf, xf) = (f(rin), f(rout), f(v), f(x));
    let den = 1000.0 * r + xf * vf;
    Some(1000.0 * r * vf * big_r / (den * den))
}
