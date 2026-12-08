use crate::graph::*;
use crate::quote::*;
use alloy_primitives::{Address, B256, U256, address, hex, keccak256};
use serde_json::json;
use std::collections::HashMap;

use std::sync::LazyLock;

static EXECUTOR: LazyLock<Option<Address>> =
    LazyLock::new(|| configured_address("EXECUTOR"));
static OWNER_ADDRESS: LazyLock<Option<Address>> =
    LazyLock::new(|| configured_address("EXECUTOR_OWNER"));

fn configured_address(name: &str) -> Option<Address> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<Address>().ok())
        .filter(|address| !address.is_zero())
}

pub fn configured_executor() -> Option<Address> {
    *EXECUTOR
}

pub fn configured_owner() -> Option<Address> {
    *OWNER_ADDRESS
}

/// Address used by the quote model. The fallback is a simulation identity.
pub fn executor() -> Address {
    configured_executor().unwrap_or_else(|| address!("e10bb3d42f39d1e063c04ff5b3fac977031104bc"))
}

pub fn owner() -> Address {
    configured_owner().unwrap_or_else(|| Address::new([0x22; 20]))
}
const WETH: Address = crate::graph::WETH;

/// Runtime code of contract/src/Executor.yul with the owner and DEAD (simulation identity) as its first 2 of 9 caller words.
pub fn runtime() -> String {
    format!("0x{}{:0>64}{:0>64}{}", include_str!("../contract/Executor.hex").trim(), hex::encode(owner()), hex::encode(DEAD), "0".repeat(448))
}

/// Where every WETH gain is sold for USDG, paid straight to the owner (SELL): V3 WETH/USDG pool, fee 0.01%, WETH token0.
pub const SALE: Address = address!("52e65B17fB6E5BA00Ed806f37Afcd2DaA50271Ca");
/// Native USD settlement token on Robinhood Chain (6 decimals).
pub const USDG: Address = address!("5fc5360d0400a0fd4f2af552add042d716f1d168");

#[derive(Clone, Copy, PartialEq)]
enum Pos {
    Me(Address),
    At(Address),
    Owed(Address),
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    V2,
    V3,
    V4,
    Elastic,
    Izi,
    Metric,
    Curve(u8),
    Lb,
    Dodo,
    Dodo1,
    Woofi,
    Mav,
    Virtu,
    Well,
    BalV2,
    Fluid,
    Psm3,
    Wombat,
    Grid,
    Shark,
    Dfx,
    Bal3,
    Ekubo,
    /// PCS Infinity CL or Bin: PCS op flags (2 Bin), and the pool manager's vault
    Pcs(u8, Address),
}

const ETHE: Address = address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");

impl Kind {
    /// Where a pre-transfer op needs its input (WooFi: its pool contract); None = pulled, or paid in a callback.
    fn at(self, pool: Address) -> Option<Address> {
        match self {
            Kind::V2 | Kind::Lb | Kind::Dodo | Kind::Mav | Kind::Virtu | Kind::Curve(4 | 5) | Kind::Woofi => Some(pool),
            _ => None,
        }
    }

    /// Callback ops: the pool pays out first and calls back for the input.
    fn cb(self) -> bool {
        matches!(self, Kind::V3 | Kind::Elastic | Kind::Izi | Kind::Metric | Kind::Grid | Kind::Shark)
    }

    /// The op names its output's recipient (Curve and DODO V1 pay msg.sender; V4 leaves it owed).
    fn names(self) -> bool {
        !matches!(self, Kind::Curve(_) | Kind::Dodo1 | Kind::V4 | Kind::Dfx)
    }
}

fn kind(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, p: u32) -> Option<Kind> {
    kind_of(m, &g.pools[p as usize], info.get(&p)?)
}

fn kind_of(m: &Mirror, pool: &Pool, f: &Info) -> Option<Kind> {
    Some(match pool.fam {
        Fam::V2 | Fam::Kyber => Kind::V2,
        Fam::V3 if f.shape == 0 => Kind::V3,
        Fam::V3 if f.shape == 1 => Kind::Elastic,
        Fam::V4 => Kind::V4,
        Fam::Izi => Kind::Izi,
        Fam::Metric => Kind::Metric,
        Fam::Curve => Kind::Curve(curve(m, pool.addr, f.shape)?),
        Fam::Saddle => Kind::Curve(6),
        Fam::Llamma => Kind::Curve(1),
        Fam::Lb => Kind::Lb,
        Fam::Dodo => Kind::Dodo,
        Fam::Dodo1 => Kind::Dodo1,
        Fam::Woofi => Kind::Woofi,
        Fam::Maverick => Kind::Mav,
        Fam::Virtu => Kind::Virtu,
        Fam::Well => Kind::Well,
        Fam::BalV2 => Kind::BalV2,
        Fam::Fluid => Kind::Fluid,
        Fam::Psm3 => Kind::Psm3,
        Fam::Wombat => Kind::Wombat,
        Fam::Grid => Kind::Grid,
        Fam::Shark => Kind::Shark,
        Fam::Dfx => Kind::Dfx,
        Fam::BalV3 => Kind::Bal3,
        Fam::Ekubo => Kind::Ekubo,
        // parameters = hook bitmap 16 bits + spacing: five bytes; a hooked pool's key carries its hook (flag 4)
        // (its vault is the manager's own `vault()`, learned with the pool: any deployment)
        Fam::PcsCl | Fam::PcsBin if pool.arg(2)[..27].iter().all(|b| *b == 0) && !f.aux.is_zero() => Kind::Pcs(if pool.fam == Fam::PcsBin { 2 } else { 0 } | if pool.arg(0).is_zero() { 0 } else { 4 }, f.aux),
        _ => return None,
    })
}

/// Curve calling convention from the selectors in the pool's code (through an EIP-1167 clone): exchange_received
/// (pre-transfer, no approval) where present, else exchange with the pool's index type (shape 1 = uint256).
fn curve(m: &Mirror, a: Address, shape: u8) -> Option<u8> {
    let mut code = m.code(a)?;
    if code.len() == 45 && code.starts_with(&hex!("363d3d373d3d3d363d73")) {
        code = m.code(Address::from_slice(&code[10..30]))?;
    }
    let has = |s: [u8; 4]| code.windows(4).any(|w| w == s);
    [(hex!("7e3db030"), 4, 2), (hex!("29b244bb"), 5, 2), (hex!("3df02124"), 0, 0), (hex!("5b41b908"), 1, 1), (hex!("394747c5"), 3, 1)]
        .into_iter()
        .find(|&(s, _, t)| (t == 2 || t == shape) && has(s))
        .map(|x| x.1)
}

fn eth(t: Address) -> bool {
    t.is_zero() || t == address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE")
}

pub fn erc(t: Address) -> Address {
    if eth(t) { WETH } else { t }
}

/// Native ETH under either spelling (0x0, 0xEeee..) as the zero address the PoolManager and our ops use.
fn nat(t: Address) -> Address {
    if eth(t) { Address::ZERO } else { t }
}

fn a20(v: &mut Vec<u8>, a: Address) {
    v.extend_from_slice(a.as_slice());
}

fn u128(v: &mut Vec<u8>, x: U256) -> Option<()> {
    v.extend_from_slice(&u128::try_from(x).ok()?.to_be_bytes());
    Some(())
}

fn op_pay(v: &mut Vec<u8>, t: Address, to: Address, x: U256) -> Option<()> {
    v.push(0x04);
    a20(v, t);
    a20(v, to);
    u128(v, x)
}

fn op_take(v: &mut Vec<u8>, c: Address, to: Address, x: U256) -> Option<()> {
    v.push(0x09);
    a20(v, c);
    a20(v, to);
    u128(v, x)
}

/// V4PAY: settle x of c from here; x 0 syncs c, x with bit 127 set settles what was paid since (`settle`)
fn op_v4pay(v: &mut Vec<u8>, c: Address, x: U256) -> Option<()> {
    v.push(0x0a);
    a20(v, c);
    u128(v, x)
}

fn op_amt(v: &mut Vec<u8>, op: u8, x: U256) -> Option<()> {
    v.push(op);
    u128(v, x)
}

fn op_rcheck(v: &mut Vec<u8>, min: U256) -> Option<()> {
    v.push(0x2e);
    u128(v, min)
}

/// Move `x` of the token at `pos` to `to` (zero = this contract) as ERC20 `t` (`t` zero = native ETH kept here).
fn deliver(v: &mut Vec<u8>, pos: Pos, t: Address, to: Address, x: U256) -> Option<()> {
    let t = nat(t);
    match pos {
        Pos::At(a) if a == to && !to.is_zero() => Some(()),
        Pos::Me(h) if nat(h) == t => if to.is_zero() { Some(()) } else { op_pay(v, t, to, x) },
        Pos::Me(h) if erc(h) == erc(t) => {
            op_amt(v, if eth(t) { 0x0f } else { 0x0e }, x)?;
            if to.is_zero() { Some(()) } else { op_pay(v, t, to, x) }
        }
        Pos::Owed(c) if nat(c) == t => op_take(v, t, to, x),
        Pos::Owed(c) if erc(c) == erc(t) => {
            op_take(v, nat(c), Address::ZERO, x)?;
            deliver(v, Pos::Me(c), t, to, x)
        }
        _ => None,
    }
}

/// Settle a V4 input debt of `x` in currency `c` from `pos` (at the PoolManager: what a hop paid it since its sync, a
/// surplus taken here).
fn settle(v: &mut Vec<u8>, pos: Pos, c: Address, x: U256) -> Option<()> {
    // (bit 127 of V4PAY's amount is its mode)
    if !(x >> 127usize).is_zero() {
        return None;
    }
    let c = nat(c);
    match pos {
        Pos::At(a) if a == PM => op_v4pay(v, c, x | U256::from(1u8) << 127usize),
        Pos::Owed(o) if nat(o) == c => Some(()),
        Pos::Owed(o) => {
            op_take(v, nat(o), Address::ZERO, x)?;
            settle(v, Pos::Me(o), c, x)
        }
        Pos::Me(h) if nat(h) == c => op_v4pay(v, c, x),
        Pos::Me(h) if erc(h) == erc(c) => {
            op_amt(v, if eth(c) { 0x0f } else { 0x0e }, x)?;
            op_v4pay(v, c, x)
        }
        _ => None,
    }
}

/// Callback swap op (05 V3 and Grid, 1e Elastic, 1f iZi, 20 Metric, 24 Shark) with its callback sub-program.
#[allow(clippy::too_many_arguments)]
fn cbop(m: &Mirror, v: &mut Vec<u8>, kd: Kind, pool: &Pool, i: u8, j: u8, to: Address, x: U256, cb: &[u8]) -> Option<()> {
    cbop_lend(m, v, kd, pool, i, j, to, x, cb, false)
}

#[allow(clippy::too_many_arguments)]
fn cbop_lend(m: &Mirror, v: &mut Vec<u8>, kd: Kind, pool: &Pool, i: u8, j: u8, to: Address, x: U256, cb: &[u8], lend: bool) -> Option<()> {
    let flat = if kd == Kind::V3 { crate::ports::flat_fee(pool) } else { None };
    v.push(match kd {
        Kind::V3 if flat.is_some() => 0x2b,
        Kind::V3 | Kind::Grid => 0x05,
        Kind::Elastic => 0x1e,
        Kind::Izi => 0x1f,
        Kind::Shark => 0x24,
        _ => 0x20,
    });
    a20(v, pool.addr);
    let lend_bit = if !lend { 0 } else if kd == Kind::Metric { 2 } else { 4 };
    v.push(if kd == Kind::Izi { (i == 0) as u8 } else { (i < j) as u8 | if kd == Kind::Grid { 2 } else { 0 } | lend_bit });
    a20(v, to);
    u128(v, x)?;
    if let Some(f) = flat {
        u128(v, f)?;
    }
    if kd == Kind::Shark {
        // the pool's own price bound: minPrice() selling token0, maxPrice() otherwise (a uint160)
        let l = view(m, pool.addr, cd(if i < j { "minPrice()" } else { "maxPrice()" }, &[]))?;
        if l.len() < 32 || l[..12].iter().any(|b| *b != 0) {
            return None;
        }
        v.extend_from_slice(&l[12..32]);
    }
    if kd == Kind::Izi {
        // the pool's own point bound: leftMostPt selling X, rightMostPt selling Y (slot 0, int24 each)
        let w = m.read(pool.addr, B256::ZERO) >> if i == 0 { 0usize } else { 24 };
        v.extend_from_slice(&w.to_be_bytes::<32>()[29..]);
    }
    v.extend_from_slice(&u16::try_from(cb.len()).ok()?.to_be_bytes());
    v.extend_from_slice(cb);
    Some(())
}

/// Pre-transfer and pull ops, input already where the op expects it; `y` = exact output.
#[allow(clippy::too_many_arguments)]
fn op(v: &mut Vec<u8>, kd: Kind, pool: &Pool, i: u8, j: u8, to: Address, x: U256, y: U256) -> Option<()> {
    let (tin, tout, zf) = (pool.tokens[i as usize], pool.tokens[j as usize], i < j);
    match kd {
        Kind::V2 => {
            v.push(if crate::ports::brownfi(pool) { 0x2a } else { 0x06 });
            a20(v, pool.addr);
            u128(v, if zf { U256::ZERO } else { y })?;
            u128(v, if zf { y } else { U256::ZERO })?;
            a20(v, to);
        }
        Kind::Curve(c) => {
            if eth(tin) || eth(tout) {
                return None;
            }
            v.push(0x11);
            a20(v, pool.addr);
            v.extend_from_slice(&[c, i, j]);
            a20(v, tin);
            u128(v, x)?;
        }
        Kind::Lb | Kind::Dodo => {
            v.push(if kd == Kind::Lb { 0x12 } else { 0x13 });
            a20(v, pool.addr);
            v.push((i == 0) as u8);
            a20(v, to);
        }
        Kind::Woofi | Kind::Psm3 => {
            v.push(if kd == Kind::Woofi { 0x14 } else { 0x1a });
            a20(v, pool.addr);
            a20(v, tin);
            a20(v, tout);
            u128(v, x)?;
            a20(v, to);
        }
        Kind::Mav => {
            let max = 322378 / crate::graph::wd(&pool.arg(0).0, 0).saturating_to::<i64>().max(1);
            v.push(0x15);
            a20(v, pool.addr);
            v.push((i == 0) as u8);
            u128(v, x)?;
            a20(v, to);
            v.extend_from_slice(&(if i == 0 { max } else { -max } as i32).to_be_bytes());
        }
        Kind::Virtu => {
            v.push(0x16);
            a20(v, pool.addr);
            u128(v, y)?;
            a20(v, tout);
            a20(v, to);
        }
        Kind::Well | Kind::Wombat => {
            v.push(if kd == Kind::Well { 0x17 } else { 0x1b });
            a20(v, pool.addr);
            a20(v, tin);
            a20(v, tout);
            u128(v, x)?;
            a20(v, to);
        }
        Kind::BalV2 => {
            v.push(0x18);
            a20(v, pool.hub);
            v.extend_from_slice(&pool.id.0);
            a20(v, erc(tin));
            a20(v, erc(tout));
            u128(v, x)?;
            a20(v, to);
        }
        Kind::Fluid => {
            v.push(0x19);
            a20(v, pool.addr);
            a20(v, if eth(tin) { ETHE } else { tin });
            v.push(zf as u8);
            u128(v, x)?;
            a20(v, to);
        }
        Kind::Dodo1 => {
            v.push(0x1c);
            a20(v, pool.addr);
            a20(v, tin);
            v.push((i == 0) as u8);
            u128(v, x)?;
            u128(v, y)?;
        }
        Kind::Dfx => {
            v.push(0x25);
            a20(v, pool.addr);
            a20(v, tin);
            a20(v, tout);
            u128(v, x)?;
        }
        Kind::Bal3 | Kind::Ekubo | Kind::Pcs(..) => {
            // one vault lock around one swap that also settles its input and sends its output to `to`; the vault is the
            // pool's own (a Balancer V3 pool's hub, Ekubo's core, a PCS manager's vault)
            let (lock, vault, mut b) = match kd {
                Kind::Bal3 => (2, pool.hub, vec![]),
                Kind::Ekubo => (3, pool.addr, vec![]),
                Kind::Pcs(_, vault) => (0, vault, vec![]),
                _ => return None,
            };
            match kd {
                Kind::Bal3 => {
                    b.push(0x27);
                    a20(&mut b, pool.addr);
                    a20(&mut b, tin);
                    a20(&mut b, tout);
                }
                Kind::Ekubo => {
                    b.push(0x28);
                    a20(&mut b, pool.tokens[0]);
                    a20(&mut b, pool.tokens[1]);
                    b.extend_from_slice(&pool.arg(0).0);
                    b.push(zf as u8);
                }
                Kind::Pcs(f, _) => {
                    b.push(0x29);
                    a20(&mut b, pool.addr);
                    a20(&mut b, pool.tokens[0]);
                    a20(&mut b, pool.tokens[1]);
                    b.extend_from_slice(&pool.arg(1).0[29..]);
                    b.extend_from_slice(&pool.arg(2).0[27..]);
                    b.push(f | zf as u8);
                }
                _ => {}
            }
            u128(&mut b, x)?;
            a20(&mut b, to);
            if matches!(kd, Kind::Pcs(f, _) if f & 4 != 0) {
                b.extend_from_slice(&pool.arg(0).0[12..]);
            }
            v.push(0x26);
            v.push(lock);
            a20(v, vault);
            v.extend_from_slice(&u16::try_from(b.len()).ok()?.to_be_bytes());
            v.extend_from_slice(&b);
        }
        _ => return None,
    }
    Some(())
}


/// The tokens gains rest in (WETH and the kept starts): the executor can hold stock of them between plans.
fn stock(t: Address) -> bool {
    t == WETH || crate::search::KEPT.contains(&t)
}

/// Where hop h pays its output for hop n to take it straight: n's pool where h names its recipient, pays the token n
/// takes (not native ETH), and n is a callback swap (h then runs inside n's callback: `hops`, `plan`) or takes
/// pre-transferred input (`put`); the PoolManager for a V4 hop (synced before, settled after: `hops`). None: this
/// contract.
fn direct(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, h: (u32, u8, u8), n: (u32, u8, u8)) -> Option<Address> {
    let (tout, np) = (g.pools[h.0 as usize].tokens[h.2 as usize], &g.pools[n.0 as usize]);
    // a pool under token transfer rules is priced as paid from, and paying, this contract (`ports::Ruled`)
    if crate::ports::is_ruled(&g.pools[h.0 as usize]) || crate::ports::is_ruled(np) {
        return None;
    }
    let kn = kind(m, g, info, n.0)?;
    (kind(m, g, info, h.0)?.names() && tout == np.tokens[n.1 as usize] && !eth(tout)).then_some(())?;
    match kn {
        _ if kn.cb() => Some(np.addr),
        Kind::V4 => Some(PM),
        _ => kn.at(np.addr),
    }
}

/// Ops for hops `from..` given where hop `from`'s input sits; returns where the last output sits. A callback swap paid
/// straight by the hop before (`direct`) runs that hop inside its callback, so the token never passes through this
/// contract. `end`: a lender the last hop pays straight where it can (its program runs inside the lender's callback).
/// `own` collects each token a hop is paid in from the executor's balance (`plan` checks the stock ones).
#[allow(clippy::too_many_arguments)]
fn hops(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], a: &[U256], from: usize, mut pos: Pos, end: Option<(u32, u8, u8)>, v: &mut Vec<u8>, own: &mut Vec<Address>) -> Option<Pos> {
    let mut k = from;
    while k < path.len() {
        // the run k..=e: each hop after k a callback swap the one before pays straight
        let mut e = k;
        while e + 1 < path.len() && kind(m, g, info, path[e + 1].0)?.cb() && direct(m, g, info, path[e], path[e + 1]).is_some() {
            e += 1;
        }
        if let Pos::Me(h) = pos {
            own.push(erc(h));
        }
        let tout = g.pools[path[e].0 as usize].tokens[path[e].2 as usize];
        let to = match path.get(e + 1).or(end.as_ref()) {
            Some(&n) => direct(m, g, info, path[e], n).unwrap_or(Address::ZERO),
            None => Address::ZERO,
        };
        // paid straight to the PoolManager: its balance synced first, and no take of that token between (the run's
        // input taken from it would make the settle underflow)
        let to = if to == PM && matches!(pos, Pos::Owed(c) if nat(c) == nat(tout)) { Address::ZERO } else { to };
        if to == PM {
            op_v4pay(v, tout, U256::ZERO)?;
        }
        // innermost first: hop k from `pos`, then each callback swap of the run around the one paying it
        let at = |q: usize| if q < e { g.pools[path[q + 1].0 as usize].addr } else { to };
        let mut w = vec![];
        pos = hop(m, g, info, path[k], a[k], a[k + 1], pos, at(k), &mut w)?;
        for q in k + 1..=e {
            let (p, i, j) = path[q];
            let mut o = vec![];
            cbop(m, &mut o, kind(m, g, info, p)?, &g.pools[p as usize], i, j, at(q), a[q], &w)?;
            (w, pos) = (o, if to.is_zero() { Pos::Me(tout) } else { Pos::At(to) });
        }
        v.extend(w);
        k = e + 1;
    }
    Some(pos)
}

/// One hop's ops: input `x` from `pos`, output `y` to `to` (zero = here); where it then sits.
#[allow(clippy::too_many_arguments)]
fn hop(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, (p, i, j): (u32, u8, u8), x: U256, y: U256, pos: Pos, to: Address, v: &mut Vec<u8>) -> Option<Pos> {
    let pool = &g.pools[p as usize];
    let (tin, tout) = (pool.tokens[i as usize], pool.tokens[j as usize]);
    let kd = kind(m, g, info, p)?;
    // under token transfer rules: we pay x, `xp` of it reaches the pool, whose swap is asked for its own output `yp`;
    // what reaches us of that is the hop's output. A taxed payment is made from here (the rule was learned so)
    let (xp, yp, ruled) = match crate::ports::ruled_amounts(m, pool, i as usize, j as usize, x) {
        Some(r) => {
            let (xp, yp) = r?;
            (xp, yp, true)
        }
        None => (x, y, false),
    };
    let pos = if xp != x && !matches!(pos, Pos::Me(_)) {
        deliver(v, pos, tin, Address::ZERO, x)?;
        Pos::Me(tin)
    } else {
        pos
    };
    if kd == Kind::V4 {
        // the input settled first: a hook's own sync cannot fall between our sync and the settle
        if xp != x {
            // (what arrives of x is settled; anything above xp comes back)
            op_v4pay(v, tin, U256::ZERO)?;
            op_pay(v, nat(tin), PM, x)?;
            op_v4pay(v, tin, xp | U256::from(1u8) << 127usize)?;
        } else {
            settle(v, pos, tin, x)?;
        }
        v4op(v, pool, i < j, xp)?;
        if ruled {
            // the pool's whole output taken here now: the next hop is paid what arrives of it
            op_take(v, nat(tout), Address::ZERO, yp)?;
            return Some(Pos::Me(tout));
        }
        return Some(Pos::Owed(tout));
    }
    if kd.cb() {
        let mut cb = vec![];
        deliver(&mut cb, pos, tin, pool.addr, x)?;
        cbop(m, v, kd, pool, i, j, to, xp, &cb)?;
    } else {
        deliver(v, pos, tin, kd.at(pool.addr).unwrap_or(Address::ZERO), x)?;
        op(v, kd, pool, i, j, to, xp, yp)?;
    }
    Some(if to.is_zero() { Pos::Me(tout) } else { Pos::At(to) })
}

/// V4SWAP: exact input `a` through a V4 pool (its key from the pool's args), zero-for-one when `zf`.
fn v4op(v: &mut Vec<u8>, pool: &Pool, zf: bool, a: U256) -> Option<()> {
    v.push(0x08);
    a20(v, pool.tokens[0]);
    a20(v, pool.tokens[1]);
    v.extend_from_slice(&pool.arg(0).0[29..]);
    v.extend_from_slice(&pool.arg(1).0[29..]);
    v.extend_from_slice(&pool.arg(2).0[12..]);
    v.push(zf as u8);
    u128(v, a)
}

/// Cheap-exit guards: for every pool in the path one view whose answer every swap through it moves (reserves, price
/// state, the oracle pricing it), as the first 8 bytes of the keccak of its return data on the mirror now. A change by
/// execution stops the transaction before it trades; a change to state a swap does not write (liquidity, ticks, a
/// pool's parameters) is left to the final CHECK. Clock-driven state (rates, fee decay, oracle EMAs) is covered by
/// planning amounts at the worst rollover context instead. `spoil` corrupts the first hash (tests the exit path).
pub fn guards(m: &Mirror, g: &Graph, path: &[(u32, u8, u8)], spoil: bool) -> Option<Vec<u8>> {
    // a view that answers nothing (some pools return empty data for selectors they lack) cannot guard anything
    let ask = |a: Address, d: &[u8]| -> Option<Vec<u8>> {
        let (ok, r, _) = exec(m, DEAD, a, d, &[]);
        (ok && r.len() >= 32).then_some(r)
    };
    let word = |a: Address, s: &str, args: &[[u8; 32]]| ask(a, &cd(s, args)).filter(|r| r.len() >= 32).map(|r| <[u8; 32]>::try_from(&r[..32]).unwrap());
    let addr = |a: Address, s: &str, args: &[[u8; 32]]| word(a, s, args).map(|w| Address::from_slice(&w[12..]));
    // per pool, alternative views: the first that answers is guarded
    let mut views: Vec<Vec<(Address, Vec<u8>)>> = vec![];
    for &(p, i, j) in path {
        let pool = &g.pools[p as usize];
        let (a, tio) = (pool.addr, [pool.tokens[i as usize], pool.tokens[j as usize]]);
        let at = |t: Address, s: &str, args: &[[u8; 32]]| vec![(t, cd(s, args))];
        views.push(match pool.fam {
            Fam::V2 | Fam::Well | Fam::Trident => at(a, "getReserves()", &[]),
            Fam::Kyber => at(a, "getTradeInfo()", &[]),
            Fam::V3 => ["slot0()", "globalState()", "getPoolState()"].map(|s| (a, cd(s, &[]))).to_vec(),
            // the pool's slot0 word in the PoolManager
            Fam::V4 => at(a, "extsload(bytes32)", &[keccak256([pool.id.0, B256::from(U256::from(6u8)).0].concat()).0]),
            Fam::Curve if ask(a, &cd("get_balances()", &[])).is_some() => at(a, "get_balances()", &[]),
            Fam::Curve => vec![(a, cd("balances(uint256)", &[n(j as u64)])), (a, cd("balances(int128)", &[n(j as u64)]))],
            Fam::Saddle => at(a, "getTokenBalance(uint8)", &[n(j as u64)]),
            Fam::Llamma => match word(a, "active_band()", &[]) {
                Some(b) => at(a, "bands_x(int256)", &[b]),
                None => continue,
            },
            Fam::Lb => ["getReserves()", "getReservesAndId()"].map(|s| (a, cd(s, &[]))).to_vec(),
            Fam::Dodo => ["getVaultReserve()", "getReserves()"].map(|s| (a, cd(s, &[]))).to_vec(),
            Fam::Dodo1 => at(a, "_BASE_BALANCE_()", &[]),
            // the oracle's raw price, coeff and spread of a base token (the pool posts its post-trade price there)
            Fam::Woofi => {
                let (o, q) = (addr(a, "wooracle()", &[]), addr(a, "quoteToken()", &[]));
                match (o, tio.into_iter().find(|&t| q != Some(t))) {
                    (Some(o), Some(t)) => at(o, "infos(address)", &[aw(t)]),
                    _ => continue,
                }
            }
            // the stored sUSDS rate words (ssr, chi, rho), relayed rarely
            Fam::Psm3 => match addr(a, "rateProvider()", &[]) {
                Some(r) => at(r, "getSUSDSData()", &[]),
                None => continue,
            },
            // slot0: bin index, position, fees
            Fam::Metric => at(a, "extsload(bytes32[])", &[n(0x20), n(1), [0u8; 32]]),
            Fam::Maverick => at(a, "getState()", &[]),
            Fam::Virtu => at(a, "getBalances()", &[]),
            Fam::BalV2 => at(pool.hub, "getPoolTokens(bytes32)", &[pool.id.0]),
            Fam::Fluid => at(a, "readFromStorage(bytes32)", &[n(0)]),
            Fam::Wombat => match addr(a, "addressOfAsset(address)", &[aw(tio[0])]) {
                Some(x) => at(x, "cash()", &[]),
                None => continue,
            },
            Fam::Izi => at(a, "state()", &[]),
            Fam::Grid => at(a, "slot0()", &[]),
            Fam::Shark => at(a, "globalState()", &[]),
            Fam::Dfx => at(a, "liquidity()", &[]),
            Fam::BalV3 => at(pool.hub, "getPoolTokenInfo(address)", &[aw(a)]),
            _ => continue,
        });
    }
    let mut v = vec![];
    let mut seen = std::collections::HashSet::new();
    for alts in views {
        let Some((t, d, r)) = alts.into_iter().find_map(|(t, d)| ask(t, &d).map(|r| (t, d, r))) else { continue };
        if !seen.insert((t, d.clone())) {
            continue;
        }
        let mut h = keccak256(&r).0;
        if spoil && v.is_empty() {
            h[7] ^= 1;
        }
        v.push(0x0d);
        a20(&mut v, t);
        v.extend_from_slice(&h[..8]);
        v.extend_from_slice(&u16::try_from(d.len()).ok()?.to_be_bytes());
        v.extend_from_slice(&d);
    }
    Some(v)
}

/// What a program built by `plan` guarantees: the token its last op counts (CHECK, SWEEP or SELL with its min) and the
/// least gain over SNAP (None for any other program).
pub fn checked_amount(prog: &[u8]) -> Option<(Address, u128)> {
    let n = prog.len();
    (n >= 37 && (matches!(prog[n - 37], 0x0c | 0x23) || (n >= 58 && prog[n - 58] == 0x2d)))
        .then(|| (Address::from_slice(&prog[n - 36..n - 16]), u128::from_be_bytes(prog[n - 16..].try_into().unwrap())))
}

pub fn checked(prog: &[u8]) -> Option<(Address, f64)> {
    checked_amount(prog).map(|(token, amount)| (token, amount as f64))
}

/// Hops from our own balance of the first one's input, after a cycle (its sale): in a V4 frame where one is a V4 pool
/// (what the PoolManager then owes is taken at the end), the output wrapped where it is native ETH. `a[k]`: hop k's exact
/// input, `a[k + 1]` its exact output.
fn leg(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], a: &[U256], v: &mut Vec<u8>, own: &mut Vec<Address>) -> Option<()> {
    let (from, y) = (erc(g.pools[path[0].0 as usize].tokens[path[0].1 as usize]), a[path.len()]);
    let fin = if path.iter().any(|h| kind(m, g, info, h.0) == Some(Kind::V4)) {
        let mut body = vec![];
        let fin = match hops(m, g, info, path, a, 0, Pos::Me(from), None, &mut body, own)? {
            Pos::Owed(c) => op_take(&mut body, nat(c), Address::ZERO, y).map(|_| Pos::Me(c))?,
            p => p,
        };
        v.push(0x07);
        v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
        v.extend_from_slice(&body);
        fin
    } else {
        hops(m, g, info, path, a, 0, Pos::Me(from), None, v, own)?
    };
    match fin {
        Pos::Me(h) if eth(h) => op_amt(v, 0x0e, y),
        Pos::Me(_) => Some(()),
        _ => None,
    }
}

/// A pool that can pay out first and take its input in its callback (a callback swap, a V2 flash), and its kind.
fn lender(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, p: u32) -> Option<Kind> {
    kind(m, g, info, p).filter(|k| k.cb() || *k == Kind::V2 && !crate::ports::no_flash(&g.pools[p as usize]))
}

/// Whether a cycle has a pool that lends its output for free (V2 flash, a callback swap: `lend`) and no hop needs the
/// PoolManager: its plan takes no V4 loan.
pub fn lends(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)]) -> bool {
    path.iter().any(|h| lender(m, g, info, h.0).is_some()) && path.iter().all(|h| kind(m, g, info, h.0) != Some(Kind::V4))
}

/// The cycle run inside hop l's pool, a lender (it pays out first and takes its input in its callback): the hops after
/// it to the cycle's end (the gain stays here; `wrap` wraps a native ETH output), `band` (early band check once the
/// whole output is here), then the hops from the start up to it, the last paying it straight where it can (`hops`, `end`).
#[allow(clippy::too_many_arguments)]
fn lend(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], a: &[U256], l: usize, wrap: &dyn Fn(&mut Vec<u8>, Pos) -> Option<Pos>, band: &[u8], v: &mut Vec<u8>, own: &mut Vec<Address>) -> Option<()> {
    let (pl, i, j) = path[l];
    let (pool, kl) = (&g.pools[pl as usize], kind(m, g, info, pl)?);
    let to = match path.get(l + 1) {
        Some(&nx) if kl != Kind::V2 && !kind(m, g, info, nx.0)?.cb() => direct(m, g, info, path[l], nx).unwrap_or(Address::ZERO),
        _ => Address::ZERO,
    };
    let mut cb = vec![];
    let pos = hops(m, g, info, path, a, l + 1, if to.is_zero() { Pos::Me(pool.tokens[j as usize]) } else { Pos::At(to) }, None, &mut cb, own)?;
    let pos = wrap(&mut cb, pos)?;
    cb.extend_from_slice(band);
    let pos = hops(m, g, info, &path[..l], &a[..=l], 0, pos, Some(path[l]), &mut cb, own)?;
    if let Pos::Me(h) = pos {
        own.push(erc(h));
    }
    deliver(&mut cb, pos, pool.tokens[i as usize], pool.addr, a[l])?;
    if kl == Kind::V2 {
        let zf = i < j;
        v.push(0x10);
        a20(v, pool.addr);
        u128(v, if zf { U256::ZERO } else { a[l + 1] })?;
        u128(v, if zf { a[l + 1] } else { U256::ZERO })?;
        v.extend_from_slice(&u16::try_from(cb.len()).ok()?.to_be_bytes());
        v.extend_from_slice(&cb);
        Some(())
    } else {
        cbop(m, v, kl, pool, i, j, to, a[l], &cb)
    }
}

/// Whether a pool kind supports live dynamic forward-chaining (amount 0 reads tload(3) and writes its live output to tstore(3)).
fn dyn_capable(kd: Kind) -> bool {
    matches!(kd, Kind::V3 | Kind::Grid | Kind::Metric | Kind::V4 | Kind::Woofi | Kind::Bal3 | Kind::Ekubo | Kind::Pcs(..))
}

/// Callback lender kinds whose callback passes (int256 d0, int256 d1, bytes) and supports outer lender flag -> tstore(3).
fn dyn_lender(kd: Kind) -> bool {
    matches!(kd, Kind::V3 | Kind::Grid | Kind::Metric)
}

/// Dynamic forward-chained cycle body for band mode: hop 0 takes exact `x` and every subsequent hop consumes the live
/// output of the previous hop via transient slot 3, ending with `RCHECK (x + min)` before repaying `x`. Returns None
/// to fall back cleanly to the static planner whenever a hop is non-dynamic or ruled.
#[allow(clippy::too_many_arguments)]
fn plan_dyn(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], x: U256, min: U256, c0: Address, start: Address) -> Option<Vec<u8>> {
    let n = path.len();
    if n < 2 || x.is_zero() || !(x >> 126usize).is_zero() {
        return None;
    }
    let x_plus_min = x.checked_add(min)?;
    u128::try_from(x_plus_min).ok()?;
    if path.iter().any(|h| crate::ports::is_ruled(&g.pools[h.0 as usize]) || !kind(m, g, info, h.0).is_some_and(dyn_capable)) {
        return None;
    }
    // no intermediate hop outputs `start`, so `x + min` check at cycle end is exact
    if path[..n - 1].iter().any(|h| erc(g.pools[h.0 as usize].tokens[h.2 as usize]) == start) {
        return None;
    }
    let has_v4 = path.iter().any(|h| kind(m, g, info, h.0) == Some(Kind::V4));
    let k0 = kind(m, g, info, path[0].0)?;

    // Helper: emit hops `from..n` forward (hop 0 uses fixed `x`, hops >0 use dynamic `0` = tload(3)).
    let emit_hops = |from: usize, mut pos: Pos, in_v4: bool, buf: &mut Vec<u8>| -> Option<Pos> {
        for k in from..n {
            let (p, i, j) = path[k];
            let pool = &g.pools[p as usize];
            let (tin, tout) = (pool.tokens[i as usize], pool.tokens[j as usize]);
            let kd = kind(m, g, info, p)?;
            let is_dyn = k > 0;
            let amt = if is_dyn { U256::ZERO } else { x };
            let to = match path.get(k + 1) {
                Some(&nx) => {
                    let np = &g.pools[nx.0 as usize];
                    let kn = kind(m, g, info, nx.0)?;
                    if kd.names() && tout == np.tokens[nx.1 as usize] && !eth(tout) {
                        if in_v4 && kn == Kind::V4 && !matches!(pos, Pos::Owed(c) if nat(c) == nat(tout)) {
                            PM
                        } else {
                            kn.at(np.addr).unwrap_or(Address::ZERO)
                        }
                    } else {
                        Address::ZERO
                    }
                }
                None => Address::ZERO,
            };
            if to == PM {
                op_v4pay(buf, nat(tout), U256::ZERO)?;
            }
            if kd == Kind::V4 {
                if !in_v4 {
                    return None;
                }
                match pos {
                    Pos::At(a) if a == PM => {
                        op_v4pay(buf, nat(tin), if is_dyn { U256::from(1u8) << 127usize } else { x | (U256::from(1u8) << 127usize) })?;
                    }
                    Pos::Owed(c) if nat(c) == nat(tin) => {}
                    Pos::Owed(c) if erc(c) == erc(tin) => {
                        op_take(buf, nat(c), Address::ZERO, amt)?;
                        op_amt(buf, if eth(tin) { 0x0f } else { 0x0e }, amt)?;
                        op_v4pay(buf, nat(tin), if is_dyn { U256::from(1u8) << 126usize } else { x })?;
                    }
                    Pos::Me(h) if nat(h) == nat(tin) => {
                        op_v4pay(buf, nat(tin), if is_dyn { U256::from(1u8) << 126usize } else { x })?;
                    }
                    Pos::Me(h) if erc(h) == erc(tin) => {
                        op_amt(buf, if eth(tin) { 0x0f } else { 0x0e }, amt)?;
                        op_v4pay(buf, nat(tin), if is_dyn { U256::from(1u8) << 126usize } else { x })?;
                    }
                    _ => return None,
                }
                v4op(buf, pool, i < j, amt)?;
                pos = Pos::Owed(tout);
            } else if kd.cb() {
                let mut cb = vec![];
                deliver(&mut cb, pos, tin, pool.addr, amt)?;
                cbop_lend(m, buf, kd, pool, i, j, to, amt, &cb, false)?;
                pos = if to.is_zero() { Pos::Me(tout) } else { Pos::At(to) };
            } else {
                deliver(buf, pos, tin, kd.at(pool.addr).unwrap_or(Address::ZERO), amt)?;
                op(buf, kd, pool, i, j, to, amt, U256::ZERO)?;
                pos = if to.is_zero() { Pos::Me(tout) } else { Pos::At(to) };
            }
        }
        Some(pos)
    };

    let mut v = vec![];
    if !has_v4 && dyn_lender(k0) && !eth(c0) {
        // Dynamic Mode 2: Hop 0 callback pool lends live output to hops 1..n inside its callback
        let (p0, i0, j0) = path[0];
        let pool0 = &g.pools[p0 as usize];
        let tout0 = pool0.tokens[j0 as usize];
        let p1 = &g.pools[path[1].0 as usize];
        let k1 = kind(m, g, info, path[1].0)?;
        let to0 = if tout0 == p1.tokens[path[1].1 as usize] && !eth(tout0) {
            k1.at(p1.addr).unwrap_or(Address::ZERO)
        } else {
            Address::ZERO
        };
        let pos0 = if to0.is_zero() { Pos::Me(tout0) } else { Pos::At(to0) };
        let mut cb = vec![];
        let fin = emit_hops(1, pos0, false, &mut cb)?;
        let Pos::Me(h) = fin else { return None };
        if erc(h) != start {
            return None;
        }
        op_rcheck(&mut cb, x_plus_min)?;
        if eth(h) {
            op_amt(&mut cb, 0x0e, U256::ZERO)?;
        }
        op_pay(&mut cb, start, pool0.addr, x)?;
        cbop_lend(m, &mut v, k0, pool0, i0, j0, to0, x, &cb, true)?;
        return Some(v);
    }

    // Dynamic Mode 1: Outer V4 PoolManager unlock funds hop 0 and settles dynamically at the end
    let mut body = vec![];
    let fin = emit_hops(0, Pos::Owed(c0), true, &mut body)?;
    op_rcheck(&mut body, x_plus_min)?;
    match fin {
        Pos::Owed(c) if nat(c) == nat(c0) => {
            op_take(&mut body, nat(c), Address::ZERO, x | (U256::from(1u8) << 127usize))?;
            if eth(c) {
                op_amt(&mut body, 0x0e, U256::ZERO)?;
            }
        }
        Pos::Owed(c) if erc(c) == erc(c0) => {
            op_take(&mut body, nat(c), Address::ZERO, U256::ZERO)?;
            if eth(c) {
                op_amt(&mut body, 0x0e, U256::ZERO)?;
                op_v4pay(&mut body, WETH, x)?;
            } else {
                op_amt(&mut body, 0x0f, x)?;
                op_v4pay(&mut body, Address::ZERO, x)?;
            }
        }
        Pos::Me(h) if erc(h) == start => {
            if eth(h) && eth(c0) {
                op_amt(&mut body, 0x0e, U256::ZERO)?;
                op_amt(&mut body, 0x0f, x)?;
                op_v4pay(&mut body, Address::ZERO, x)?;
            } else if nat(h) == nat(c0) {
                op_v4pay(&mut body, nat(c0), x)?;
            } else if !eth(h) && eth(c0) {
                op_amt(&mut body, 0x0f, x)?;
                op_v4pay(&mut body, Address::ZERO, x)?;
            } else {
                op_amt(&mut body, 0x0e, U256::ZERO)?;
                op_v4pay(&mut body, WETH, x)?;
            }
        }
        _ => return None,
    }
    v.push(0x07);
    v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
    v.extend_from_slice(&body);
    Some(v)
}

/// Executor program for an exact-input cycle: a[0] = input, a[k] = exact output of hop k. A cycle from another token
/// than WETH (and not in KEPT) sells `sold[0]` of its gain for WETH along `sale`; WETH gains are sold to USDG paid
/// straight to OWNER (`2d SELL`), USDG gains are swept straight to OWNER (`23 SWEEP`). Both hold zero balance between
/// programs (no SNAP). In band mode (`head.is_empty()`), exact-in cycles run dynamic forward-chaining (`plan_dyn`) so
/// intermediate pool moves still win and compound; static fallback keeps the early band CHECK.
#[allow(clippy::too_many_arguments)]
pub fn plan(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, path: &[(u32, u8, u8)], a: &[U256], min: U256, sale: &[(u32, u8, u8)], sold: &[U256], head: &[u8], pre: &[u8], sweep: bool) -> Option<Vec<u8>> {
    let n = path.len();
    let first = &g.pools[path[0].0 as usize];
    let c0 = first.tokens[path[0].1 as usize];
    let start = erc(c0);
    // a sale ends in WETH (native ETH wrapped) and uses no pool twice, nor one of the cycle (each hop is planned on its
    // pool's state before the program)
    let paid = match sale.last() {
        Some(&(p, _, j)) if erc(g.pools[p as usize].tokens[j as usize]) == WETH && sale.iter().enumerate().all(|(k, h)| path.iter().chain(&sale[..k]).all(|c| c.0 != h.0)) => WETH,
        Some(_) => return None,
        None => start,
    };
    let (x, y) = (a[0], a[n]);
    let (mut v, mut own) = (vec![], vec![]);
    let sell = paid == WETH;
    let no_snap = paid == WETH || paid == USDG;
    let do_sweep = sweep || paid == USDG;
    // Dynamic band path when unguarded, no post-cycle sale, and zero resting balance (WETH or USDG)
    if head.is_empty() && pre.is_empty() && sale.is_empty() && no_snap {
        if let Some(dv) = plan_dyn(m, g, info, path, x, min, c0, start) {
            v = dv;
        }
    }
    if v.is_empty() {
        // Static path (guarded mode, sale leg, or non-dynamic family like V2/Curve/ruled): early band CHECK when sound
        let mut band = vec![];
        if no_snap && start == paid && sale.is_empty() && path[..n - 1].iter().all(|h| erc(g.pools[h.0 as usize].tokens[h.2 as usize]) != start) {
            band.push(0x0c);
            a20(&mut band, start);
            u128(&mut band, x.checked_add(min)?)?;
        }
        let wrap = |v: &mut Vec<u8>, fin: Pos| -> Option<Pos> {
            match fin {
                Pos::Me(h) if eth(h) => op_amt(v, 0x0e, y).map(|_| Pos::Me(start)),
                p => Some(p),
            }
        };
        let mut best: Option<((usize, usize, bool), Vec<u8>, Vec<Address>)> = None;
        if lends(m, g, info, path) {
            for l in (0..n).rev() {
                let Some(kl) = lender(m, g, info, path[l].0) else { continue };
                let (mut b, mut o) = (vec![], vec![]);
                if lend(m, g, info, path, a, l, &wrap, &band, &mut b, &mut o).is_none() {
                    continue;
                }
                let key = (o.len(), o.iter().filter(|&&t| stock(t)).count(), kl == Kind::V2);
                if best.as_ref().is_none_or(|x| key < x.0) {
                    best = Some((key, b, o));
                }
            }
        }
        if let Some((_, b, o)) = best {
            (v, own) = (b, o);
        } else {
            let mut body = vec![];
            let fin = hops(m, g, info, path, a, 0, Pos::Owed(c0), None, &mut body, &mut own)?;
            match fin {
                Pos::Owed(c) if nat(c) == nat(c0) && y >= x => op_take(&mut body, nat(c), Address::ZERO, y - x)?,
                Pos::Owed(c) if nat(c) == nat(c0) => settle(&mut body, Pos::Me(start), c0, x - y)?,
                Pos::Owed(c) => {
                    op_take(&mut body, nat(c), Address::ZERO, y)?;
                    if c != start {
                        op_amt(&mut body, 0x0e, y)?;
                    }
                    body.extend_from_slice(&band);
                    settle(&mut body, Pos::Me(start), c0, x)?
                }
                _ => {
                    let fin = wrap(&mut body, fin)?;
                    body.extend_from_slice(&band);
                    settle(&mut body, fin, c0, x)?
                }
            }
            v.push(0x07);
            v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
            v.extend_from_slice(&body);
        }
        if !sale.is_empty() {
            leg(m, g, info, sale, sold, &mut v, &mut own)?;
        }
    }
    own.sort();
    own.dedup();
    own.retain(|&t| t != paid && stock(t) && t != WETH && t != USDG);
    // (m3.conf deadline=0: no DEADLINE op. The executor's window is the planned second and the next, fixed in its
    // code; in a jam the sequencer orders a send 1-2 s on and the transaction stops there, its cycle paying or not
    // (2026-11-23, block 121592244: $13 still paid at the end of the block before; one of its two pools was touched
    // ahead of our index, so not proven a win). The final CHECK / SELL keeps a late run from losing more than its gas)
    let mut p = vec![];
    if DEADLINE.load(std::sync::atomic::Ordering::Relaxed) {
        p.push(0x22);
        p.extend_from_slice(&m.ctx.ts.to_be_bytes());
        p.extend_from_slice(&m.ctx.l1.to_be_bytes());
    }
    p.extend_from_slice(head);
    for &t in std::iter::once(&paid).filter(|_| !no_snap).chain(&own) {
        p.push(0x0b);
        a20(&mut p, t);
    }
    p.extend_from_slice(pre);
    p.extend_from_slice(&v);
    for &t in &own {
        p.push(0x0c);
        a20(&mut p, t);
        u128(&mut p, U256::ZERO)?;
    }
    if sell {
        p.push(0x2d);
        a20(&mut p, SALE);
        p.push(1);
    } else {
        p.push(if do_sweep { 0x23 } else { 0x0c });
    }
    a20(&mut p, paid);
    u128(&mut p, min)?;
    // the ETH the transaction must carry: the flat fees of its hops on flat-fee V3 pools (op 2C, checked against callvalue)
    let fees = path.iter().filter_map(|h| crate::ports::flat_fee(&g.pools[h.0 as usize])).fold(U256::ZERO, |s, f| s + f);
    if !fees.is_zero() {
        let mut q = vec![0x2c];
        u128(&mut q, fees)?;
        q.extend_from_slice(&p);
        return Some(q);
    }
    Some(p)
}

pub const PM: Address = address!("8366a39cc670b4001a1121b8f6a443a643e40951");

/// The real swap's exact output: the family's op on x of input we hold (our balance slot set to x; tokens without
/// one borrow from the V4 PoolManager), the output revealed by REVEAL ("REVL" ++ amount ++ input left). None where
/// this does not apply (callers keep their reference): V4 (its reference already swaps for real), ops that name their
/// output (V2, DMM, Virtu, DODO V1 buy: the pool takes what we ask), no op for the family, or a borrow beyond the
/// PoolManager's balance. Some(None) where the swap reverts.
/// One hop's ops: the input x delivered from `from`, the family's swap paying this contract (`y`: the output, for ops
/// that name it).
#[allow(clippy::too_many_arguments)]
fn hop1(m: &Mirror, kd: Kind, p: &Pool, i: usize, j: usize, x: U256, y: U256, from: Pos) -> Option<Vec<u8>> {
    let (tin, mut body) = (*p.tokens.get(i)?, vec![]);
    if kd.cb() {
        let mut cb = vec![];
        deliver(&mut cb, from, tin, p.addr, x)?;
        cbop(m, &mut body, kd, p, i as u8, j as u8, Address::ZERO, x, &cb)?;
    } else {
        deliver(&mut body, from, tin, kd.at(p.addr).unwrap_or(Address::ZERO), x)?;
        op(&mut body, kd, p, i as u8, j as u8, Address::ZERO, x, y)?;
    }
    Some(body)
}

/// A real swap that stays done (a test of the guards: another trader moving the pool): x of tokens[i] from our own
/// balance, set to x by the returned state override. Not for V4 (it needs a lock frame).
pub fn swap_prog(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<(Vec<u8>, (Address, B256))> {
    let kd = kind_of(m, p, f)?;
    let tin = *p.tokens.get(i)?;
    let own = if eth(tin) { (executor(), BAL) } else { bal_slot(m, tin, executor())? };
    if kd == Kind::V4 {
        // one PoolManager lock: swap, pay the input from our balance, take the output
        let mut body = vec![];
        v4op(&mut body, p, i < j, x)?;
        settle(&mut body, Pos::Me(tin), tin, x)?;
        op_take(&mut body, nat(*p.tokens.get(j)?), Address::ZERO, quote(m, p, f, i, j, x)?)?;
        let mut v = vec![0x07];
        v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
        v.extend(body);
        return Some((v, own));
    }
    // ops that are told their output (the pool takes what we ask)
    let y = if matches!(kd, Kind::V2 | Kind::Virtu) || (kd == Kind::Dodo1 && i != 0) { quote(m, p, f, i, j, x)? } else { U256::ZERO };
    Some((hop1(m, kd, p, i, j, x, y, Pos::Me(tin))?, own))
}

/// A node simulation's fee fields at the mirror's fees (`Mirror::tx_fees`, as revm runs): the call's fee cap and tip,
/// the block's base fee (without it the node simulates at base fee 0).
fn node_fees(m: &Mirror) -> (String, String, String) {
    let (bf, gp) = m.tx_fees();
    (format!("{gp:#x}"), format!("{:#x}", gp.saturating_sub(bf)), format!("{bf:#x}"))
}

/// Programs run one after another in one simulated block on the node (later calls see earlier ones' effects):
/// (success, gasUsed) each. `fund`: storage slots (or the executor's ETH balance) set to a value before the block.
pub fn simulate_node_seq(m: &Mirror, progs: &[(Vec<u8>, U256)], fund: &[((Address, B256), U256)]) -> Vec<(bool, u64)> {
    let (cap, tip, base) = node_fees(m);
    let mut ov = json!({ executor().to_string(): { "code": runtime() }, DEAD.to_string(): { "balance": format!("{:#x}", U256::from(10u64).pow(U256::from(24u8))) } });
    for &((a, k), v) in fund {
        let e = &mut ov[a.to_string()];
        if k == BAL {
            e["balance"] = json!(format!("{v:#x}"));
        } else {
            e["stateDiff"][k.to_string()] = json!(B256::from(v));
        }
    }
    let calls: Vec<_> = progs.iter().map(|(p, v)| json!({ "from": DEAD, "to": executor(), "data": hex::encode_prefixed(p), "value": format!("{v:#x}"), "gas": format!("{GAS:#x}"), "maxFeePerGas": cap, "maxPriorityFeePerGas": tip })).collect();
    let bo = json!({ "time": format!("{:#x}", m.ctx.ts), "baseFeePerGas": base });
    let r = node_call(m.rpc, "eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": bo, "stateOverrides": ov, "calls": calls }], "validation": false }, hexn(m.h.n)]));
    let cs = r.ok().map(|v| v[0]["calls"].as_array().cloned().unwrap_or_default()).unwrap_or_default();
    cs.iter().map(|c| (c["status"].as_str() == Some("0x1"), c["gasUsed"].as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).unwrap_or(0))).collect()
}

/// What a program pays the owner (ERC20 Transfer logs to OWNER) when the node runs it as simulate_node does.
pub fn swept(m: &Mirror, prog: &[u8], value: U256) -> Option<U256> {
    let (cap, tip, base) = node_fees(m);
    let ov = json!({ executor().to_string(): { "code": runtime() }, DEAD.to_string(): { "balance": format!("{:#x}", value + U256::from(10u64).pow(U256::from(20u8))) } });
    let call = json!({ "from": DEAD, "to": executor(), "data": hex::encode_prefixed(prog), "value": format!("{value:#x}"), "gas": format!("{GAS:#x}"), "maxFeePerGas": cap, "maxPriorityFeePerGas": tip });
    let bo = json!({ "time": format!("{:#x}", m.ctx.ts), "baseFeePerGas": base });
    let r = node_call(m.rpc, "eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": bo, "stateOverrides": ov, "calls": [call] }], "validation": false }, hexn(m.h.n)])).ok()?;
    let (tr, to) = (keccak256("Transfer(address,address,uint256)").to_string(), B256::left_padding_from(owner().as_slice()).to_string());
    let logs = r[0]["calls"][0]["logs"].as_array()?.clone();
    Some(logs.iter().filter(|l| l["topics"][0].as_str() == Some(tr.as_str()) && l["topics"][2].as_str() == Some(to.as_str())).filter_map(|l| U256::from_str_radix(l["data"].as_str()?.trim_start_matches("0x"), 16).ok()).fold(U256::ZERO, |a, b| a + b))
}

/// Every token movement of a real swap of x through our executor on the node (eth_simulateV1, our input funded by a
/// state override): (token, from, to, amount), native ETH as token zero. None where the swap cannot run on our own
/// funds or the node fails. Who sends the output is the pool's payer.
pub fn flows(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<Vec<(Address, Address, Address, U256)>> {
    let kd = kind_of(m, p, f).filter(|k| !matches!(k, Kind::V4 | Kind::V2 | Kind::Virtu) && !(*k == Kind::Dodo1 && i != 0))?;
    let tin = *p.tokens.get(i)?;
    let own = if eth(tin) { (executor(), BAL) } else { bal_slot(m, tin, executor())? };
    let v = hop1(m, kd, p, i, j, x, U256::ZERO, Pos::Me(tin))?;
    let (cap, tip, base) = node_fees(m);
    let mut ov = json!({ executor().to_string(): { "code": crate::quote::helper(3) }, DEAD.to_string(): { "balance": format!("{:#x}", U256::from(10u64).pow(U256::from(20u8))) } });
    // our input: the balance slot (own.1) of the account that keeps it (own.0: the token, or ETH on the executor)
    if own.1 == BAL {
        ov[own.0.to_string()]["balance"] = json!(format!("{x:#x}"));
    } else {
        ov[own.0.to_string()]["stateDiff"][own.1.to_string()] = json!(B256::from(x));
    }
    let call = json!({ "from": DEAD, "to": executor(), "data": hex::encode_prefixed(&v), "gas": format!("{GAS:#x}"), "maxFeePerGas": cap, "maxPriorityFeePerGas": tip });
    let bo = json!({ "time": format!("{:#x}", m.ctx.ts), "baseFeePerGas": base });
    let r = node_call(m.rpc, "eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": bo, "stateOverrides": ov, "calls": [call] }], "validation": false, "traceTransfers": true }, hexn(m.h.n)])).ok()?;
    let c = &r[0]["calls"][0];
    if c["status"].as_str() != Some("0x1") {
        if std::env::var("FDEBUG").is_ok() {
            eprintln!("flows {} {i}->{j} x {x}: {}", p.addr, c.to_string().chars().take(600).collect::<String>());
        }
        return None;
    }
    let tr = keccak256("Transfer(address,address,uint256)").to_string();
    let word = |v: &serde_json::Value| v.as_str().and_then(|s| s.parse::<B256>().ok());
    Some(
        c["logs"]
            .as_array()?
            .iter()
            .filter(|l| l["topics"][0].as_str() == Some(tr.as_str()))
            .filter_map(|l| {
                let token = l["address"].as_str()?.parse::<Address>().ok()?;
                let token = if token == address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE") { Address::ZERO } else { token };
                Some((token, Address::from_word(word(&l["topics"][1])?), Address::from_word(word(&l["topics"][2])?), U256::from_str_radix(l["data"].as_str()?.trim_start_matches("0x"), 16).ok()?))
            })
            .collect(),
    )
}

pub fn reveal(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, x: U256) -> Option<Option<U256>> {
    // the reference for every model is our own execution. Ops that name their output (V2, Virtu: the pool pays what it is
    // asked if its invariant holds) are asked for the family's quote: the swap through our executor pays it, or reverts
    // where our execution differs (a pair refusing our executor as caller, a token paying less than its reserve or taking
    // a fee). V4 keeps its reference (a real swap in a PoolManager lock)
    let kd = kind_of(m, p, f).filter(|k| !matches!(k, Kind::V4) && !(*k == Kind::Dodo1 && i != 0))?;
    let named = matches!(kd, Kind::V2 | Kind::Virtu);
    let y = if named { crate::quote::quote1(m, p, f, i, j, x)? } else { U256::ZERO };
    let (tin, tout) = (*p.tokens.get(i)?, *p.tokens.get(j)?);
    // the input: our own balance set to x (a state override), else borrowed from the PoolManager
    let own = if eth(tin) { Some((executor(), BAL)) } else { bal_slot(m, tin, executor()) };
    if own.is_none() && x > wd(&view(m, tin, cd("balanceOf(address)", &[aw(PM)]))?, 0) {
        return None;
    }
    let from = if own.is_some() { Pos::Me(tin) } else { Pos::Owed(tin) };
    let t = if eth(tout) { Address::ZERO } else { tout };
    let mut body = hop1(m, kd, p, i, j, x, y, from)?;
    body.push(0x21);
    a20(&mut body, t);
    a20(&mut body, if eth(tin) { Address::ZERO } else { tin });
    let mut v = vec![0x0b];
    a20(&mut v, t);
    if own.is_none() {
        v.push(0x07);
        v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
    }
    v.extend_from_slice(&body);
    let (ok, out, gas) = crate::quote::cached_reveal(m, v, own, x, |program| {
        if let Some(k) = own { m.sov.borrow_mut().insert(k, B256::from(x)); }
        let outcome = exec_v(m, DEAD, executor(), program, U256::ZERO, &[(executor(), 3)]);
        if let Some(k) = own { m.sov.borrow_mut().remove(&k); }
        outcome
    });
    m.src.set(if m.oog.get() { 5 } else if own.is_some() { 1 } else { 2 });
    // triage (RDEBUG=<x>): the real swap's raw outcome for one input size
    if std::env::var("RDEBUG").is_ok_and(|v| v == x.to_string()) {
        eprintln!("reveal {} node={} {i}->{j} x {x} funds {} ok {ok} gas {gas} out {}", p.addr, m.node, if own.is_some() { "own" } else { "borrowed" }, hex::encode(&out));
    }
    // input left with us = a partial fill (the swap is not the one planned)
    let result = (out.len() == 68 && out[..4] == hex!("5245564c") && out[36..68].iter().all(|&b| b == 0))
        .then(|| U256::from_be_slice(&out[4..36]));
    if m.rejected_hops.is_some() {
        // The executor deliberately reverts with REVL on success. Zero gas can denote a failed EVM invocation.
        m.measured_revert.set(result.is_none() && !ok && gas > 0 && !m.oog.get());
    }
    Some(result)
}

/// Whether output y (None: the swap reverts) for input x on a hop is exactly what our own execution gets, for any family:
/// the production program for the hop (built by `hops`, as every plan is) reaches y and not y + 1, or for None does not
/// reach 1. None where it cannot be tested: no program for the hop, or the PoolManager (it lends the input) holds less.
pub fn exact_for_us(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, hop: (u32, u8, u8), x: U256, y: Option<U256>) -> Option<bool> {
    // no output and a revert are the same to us: nothing trades
    let y = y.filter(|y| !y.is_zero());
    let p = g.pools.get(hop.0 as usize)?;
    let (tin, tout) = (*p.tokens.get(hop.1 as usize)?, *p.tokens.get(hop.2 as usize)?);
    if kind(m, g, info, hop.0)? == Kind::V4 && !crate::ports::is_ruled(p) {
        // an op whose output stays owed in the PoolManager: pay the input from our balance (a state override) and take
        // exactly y; the lock settles (no revert) exactly when our execution pays y. For y None (the model says the swap
        // reverts), nothing taken: a swap that executes leaves its output owed (CurrencyNotSettled)
        let (own, credit) = if eth(tin) { ((executor(), BAL), B256::from(x)) } else {
            crate::quote::funded_token_word(m, tin, executor(), x)?
        };
        let mut body = vec![];
        v4op(&mut body, p, hop.1 < hop.2, x)?;
        settle(&mut body, Pos::Me(tin), tin, x)?;
        if let Some(y) = y.filter(|y| !y.is_zero()) {
            op_take(&mut body, nat(tout), Address::ZERO, y)?;
        }
        // (and all of y must reach us, BAL and CHECK around the lock: a token that taxes the PoolManager's payment
        // settles the lock just the same, and the next hop is then paid short. TORCH's 2% buy tax passed as native so,
        // and every cycle buying it failed as a whole with nothing to blame, 11-17)
        let (tt, mut v) = (if eth(tout) { Address::ZERO } else { tout }, vec![]);
        if y.is_some() {
            v.push(0x0b);
            a20(&mut v, tt);
        }
        v.push(0x07);
        v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
        v.extend(body);
        if let Some(y) = y {
            v.push(0x0c);
            a20(&mut v, tt);
            u128(&mut v, y)?;
        }
        let previous = m.sov.borrow_mut().insert(own, credit);
        let (ok, _, out) = simulate(m, &v, U256::ZERO);
        if let Some(value) = previous {
            m.sov.borrow_mut().insert(own, value);
        } else {
            m.sov.borrow_mut().remove(&own);
        }
        // (a swap that stops at its price limit with input left also ends unsettled: it trades nothing for us, as the
        // model's None says; the PoolManager's own answer tells the two apart)
        return Some(if y.is_some() { ok } else { !(out.len() >= 4 && out[..4] == hex!("5212cba1")) || info.get(&hop.0).is_some_and(|f| crate::quote::quote1(m, p, f, hop.1 as usize, hop.2 as usize, x).is_none()) });
    }
    Some(match y {
        Some(y) => reaches(m, g, info, hop, x, y)? && !reaches(m, g, info, hop, x, y + U256::from(1u8))?,
        None => !reaches(m, g, info, hop, x, U256::from(1u8))?,
    })
}

/// Whether the production program for one hop, paid x, leaves us at least `min` of its output. The input is borrowed
/// from the PoolManager where it holds enough, else our own balance set to x (a state override; a V4 hop, which runs
/// inside the PoolManager's lock: always ours): either way the hop runs as every plan runs it. None: untestable.
pub fn reaches(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, hop: (u32, u8, u8), x: U256, min: U256) -> Option<bool> {
    let p = g.pools.get(hop.0 as usize)?;
    let (tin, tout) = (*p.tokens.get(hop.1 as usize)?, *p.tokens.get(hop.2 as usize)?);
    let (t, v4) = (erc(tin), kind(m, g, info, hop.0)? == Kind::V4);
    if x.is_zero() {
        return None;
    }
    let lend = if v4 {
        U256::ZERO
    } else if t == tin {
        view(m, t, cd("balanceOf(address)", &[aw(PM)])).map_or(U256::ZERO, |r| wd(&r, 0))
    } else {
        m.balance(PM)
    };
    let own = (x > lend).then(|| if eth(tin) { Some((executor(), BAL)) } else { bal_slot(m, tin, executor()) }).flatten();
    if x > lend && own.is_none() {
        return None;
    }
    let Some(k) = own else {
        let (_, _, out) = simulate(m, &valued(g, hop, probe(m, g, info, hop, x, min)?), U256::ZERO);
        return Some(out.len() >= 4 && out[..4] == hex!("5212cba1"));
    };
    let tt = if eth(tout) { Address::ZERO } else { tout };
    let mut body = vec![];
    hops(m, g, info, &[hop], &[x, min], 0, Pos::Me(tin), None, &mut body, &mut vec![])?;
    let mut v = vec![0x0b];
    a20(&mut v, tt);
    if v4 {
        v.push(0x07);
        v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
    }
    v.extend_from_slice(&body);
    v.push(0x0c);
    a20(&mut v, tt);
    u128(&mut v, min)?;
    m.sov.borrow_mut().insert(k, B256::from(x));
    let (ok, _, out) = simulate(m, &valued(g, hop, v), U256::ZERO);
    m.sov.borrow_mut().remove(&k);
    // triage (RDBG): what stopped the hop's own program
    if !ok && (std::env::var("RDBG").is_ok() || std::env::var("RDBG_ADDR").is_ok_and(|a| a.eq_ignore_ascii_case(&p.addr.to_string()))) {
        eprintln!("reaches {} {}->{} x {x} min {min}: {}", p.addr, hop.1, hop.2, hex::encode(&out[..out.len().min(100)]));
    }
    Some(ok)
}

/// Which plain transfers of token t our execution needs that it refuses, on complete state: bit 1, one unit from `holder`
/// (a pool's payer) to our executor (the payer cannot pay us t); bit 2, from our executor (its balance set by a state
/// override) to `holder` (we cannot pay the payer t). 0: none refused, or untestable (no balance, state missing).
pub fn token_refuses(m: &Mirror, t: Address, holder: Address) -> u8 {
    if eth(t) {
        return 0;
    }
    let one = U256::from(1u8);
    // a refusal counts only on complete state: a call that read any slot or code the mirror lacks proves nothing
    let missed = || m.missed.borrow().len() + m.missed_code.borrow().len();
    let refused = |from: Address, to: Address| {
        let n0 = missed();
        let (ok, r, _) = exec(m, from, t, &cd("transfer(address,uint256)", &[aw(to), w(one)]), &[]);
        let ok = ok && (r.is_empty() || wd(&r, 0) == one);
        !ok && missed() == n0
    };
    let n0 = missed();
    let held = view(m, t, cd("balanceOf(address)", &[aw(holder)])).is_some_and(|r| r.len() >= 32 && !wd(&r, 0).is_zero()) && missed() == n0;
    let mut bits = (held && refused(holder, executor())) as u8;
    if let Some(k) = bal_slot(m, t, executor()) {
        m.sov.borrow_mut().insert(k, B256::from(U256::from(1_000_000u32)));
        bits |= (refused(executor(), holder) as u8) << 1;
        m.sov.borrow_mut().remove(&k);
    }
    bits
}

/// Test program for one hop: borrow the input inside a V4 unlock, swap, require at least `min` out, never repay.
/// It always reverts: with the PoolManager's CurrencyNotSettled (0x5212cba1) when the output reached `min`, with
/// LOSS when it did not.
/// A one-hop program with the hop's flat fee (a flat-fee V3 pool) as its value prefix (op 2C), as `plan` makes it.
fn valued(g: &Graph, hop: (u32, u8, u8), v: Vec<u8>) -> Vec<u8> {
    match crate::ports::flat_fee(&g.pools[hop.0 as usize]).and_then(|f| u128::try_from(f).ok()) {
        Some(f) => [&[0x2c][..], &f.to_be_bytes(), &v].concat(),
        None => v,
    }
}

pub fn probe(m: &Mirror, g: &Graph, info: &HashMap<u32, Info>, hop: (u32, u8, u8), x: U256, min: U256) -> Option<Vec<u8>> {
    let tout = g.pools[hop.0 as usize].tokens[hop.2 as usize];
    let t = if eth(tout) { Address::ZERO } else { tout };
    let mut body = vec![];
    hops(m, g, info, &[hop], &[x, min], 0, Pos::Owed(g.pools[hop.0 as usize].tokens[hop.1 as usize]), None, &mut body, &mut vec![])?;
    body.push(0x0c);
    a20(&mut body, t);
    u128(&mut body, min)?;
    let mut v = vec![0x0b];
    a20(&mut v, t);
    v.push(0x07);
    v.extend_from_slice(&u16::try_from(body.len()).ok()?.to_be_bytes());
    v.extend_from_slice(&body);
    Some(v)
}

/// Compressed size ArbOS charges L1 for: brotli quality 1, window 22, one FINISH call over the whole input as Nitro does
/// (BrotliCompress feeds 4096-byte chunks and is wrong above 4096 bytes).
/// The most of this block's base fee M3 signs for (max fee = FEE_CAP x base + tip): a transaction whose block's base fee
/// is higher is refused (no cost). ArbOS 61's six constraints raise it at most x1.082 per full 32M-gas block. 2 since
/// 2026-11-23: at 1.1 the sequencer refused 30 of 245 live sends (they land 2 to 6 blocks on, in bursts, and the base
/// fee had moved past the cap); the gas of a plan is cents against its $1 bar.
pub const FEE_CAP: f64 = 2.0;
/// The most of the planning block's base fee a transaction is SIGNED for. Only the block's own base fee is ever paid
/// (no tip), so the headroom is free; under it the sequencer drops the transaction when it comes to its turn: in a jam
/// it waits 1-5 s in the queue while the base fee climbs (2026-11-23 13:55 UTC: x2.6, one send dropped after 5.08 s at
/// a cap of 2). Plans are still costed at FEE_CAP.
pub const FEE_SIGN: f64 = 5.0;

/// Whether `plan` opens a program with the DEADLINE op (m3.conf deadline, 1 unless set).
pub static DEADLINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// An upper bound of a transaction's L1 data cost (wei) at price per unit `l1u` (Nitro l1pricing: 16 units per byte of the
/// signed transaction compressed by brotli level 1, ArbOS 61's): its bytes (`l1_bytes_hi`) at twice the price (a batch
/// report can move it between blocks).
pub fn l1_cost_hi(prog: &[u8], l1u: f64) -> f64 {
    2.0 * l1u * 16.0 * l1_bytes_hi(prog)
}

/// The most compressed bytes a transaction of `prog` is charged for: its fields at their longest, 32 bytes of compression
/// slack.
pub fn l1_bytes_hi(prog: &[u8]) -> f64 {
    (l1_len(&tx_bytes(prog, u64::MAX, u64::MAX, u64::MAX, u64::MAX)) + 32) as f64
}

pub fn l1_len(tx: &[u8]) -> usize {
    use brotli::enc::{BrotliEncoderParams, StandardAlloc, encode::{BrotliEncoderOperation::BROTLI_OPERATION_FINISH, BrotliEncoderStateStruct}};
    let mut s = BrotliEncoderStateStruct::new(StandardAlloc::default());
    s.params = BrotliEncoderParams { quality: 1, lgwin: 22, ..Default::default() };
    let mut out = vec![0u8; 2 * tx.len() + 4096];
    let (mut ai, mut io, mut ao, mut oo) = (tx.len(), 0, out.len(), 0);
    s.compress_stream(BROTLI_OPERATION_FINISH, &mut ai, tx, &mut io, &mut ao, &mut out, &mut oo, &mut Some(0), &mut |_, _, _, _| ());
    oo
}

pub(crate) fn be(x: u64) -> Vec<u8> {
    x.to_be_bytes().into_iter().skip_while(|&b| b == 0).collect()
}

pub(crate) fn rlp_of(b: &[u8]) -> Vec<u8> {
    let mut v = vec![];
    rlp(&mut v, b);
    v
}

pub(crate) fn rlp(v: &mut Vec<u8>, b: &[u8]) {
    match b.len() {
        1 if b[0] < 0x80 => v.push(b[0]),
        l if l < 56 => v.push(0x80 + l as u8),
        l => {
            v.push(0xb7 + be(l as u64).len() as u8);
            v.extend(be(l as u64));
        }
    }
    if !(b.len() == 1 && b[0] < 0x80) {
        v.extend_from_slice(b);
    }
}

/// EIP-1559 transaction bytes as ArbOS compresses them (tx.MarshalBinary); signature bytes are incompressible
/// stand-ins until the transaction is signed.
pub fn tx_bytes(prog: &[u8], nonce: u64, tip: u64, max_fee: u64, gas: u64) -> Vec<u8> {
    let mut p = vec![];
    for x in [CHAIN, nonce, tip, max_fee, gas] {
        rlp(&mut p, &be(x));
    }
    rlp(&mut p, executor().as_slice());
    rlp(&mut p, &[]);
    rlp(&mut p, prog);
    p.push(0xc0);
    rlp(&mut p, &[1]);
    let r = keccak256(prog);
    rlp(&mut p, &r.0);
    rlp(&mut p, &keccak256(r.0).0);
    let mut t = vec![0x02];
    if p.len() < 56 {
        t.push(0xc0 + p.len() as u8);
    } else {
        t.push(0xf7 + be(p.len() as u64).len() as u8);
        t.extend(be(p.len() as u64));
    }
    t.extend(p);
    t
}

/// Run a program in revm on the mirror: (success, gas used incl. intrinsic, revert data).
/// The ETH a program must be sent with (op 2C at its start: its flat fees), wei.
pub fn value_of(prog: &[u8]) -> U256 {
    match prog {
        [0x2c, v @ ..] if v.len() >= 16 => U256::from(u128::from_be_bytes(v[..16].try_into().unwrap())),
        _ => U256::ZERO,
    }
}

pub fn simulate(m: &Mirror, prog: &[u8], value: U256) -> (bool, u64, Vec<u8>) {
    let (ok, out, gas) = exec_v(m, DEAD, executor(), prog, value.max(value_of(prog)), &[(executor(), 3)]);
    (ok, gas, out)
}

/// Same program on the node with eth_simulateV1: state of block m.h.n, block context m.ctx (the simulated block is
/// always numbered h.n + 1): (success, gasUsed, return or revert data).
pub fn simulate_node(m: &Mirror, prog: &[u8], value: U256) -> (bool, u64, String) {
    let (cap, tip, base) = node_fees(m);
    let ov = json!({ executor().to_string(): { "code": runtime() }, DEAD.to_string(): { "balance": format!("{:#x}", value + U256::from(10u64).pow(U256::from(20u8))) } });
    let call = json!({ "from": DEAD, "to": executor(), "data": hex::encode_prefixed(prog), "value": format!("{value:#x}"), "gas": format!("{GAS:#x}"), "maxFeePerGas": cap, "maxPriorityFeePerGas": tip });
    let bo = json!({ "time": format!("{:#x}", m.ctx.ts), "baseFeePerGas": base });
    let r = node_call(m.rpc, "eth_simulateV1", json!([{ "blockStateCalls": [{ "blockOverrides": bo, "stateOverrides": ov, "calls": [call] }], "validation": false }, hexn(m.h.n)]));
    match r {
        Ok(v) => {
            let c = &v[0]["calls"][0];
            let gas = c["gasUsed"].as_str().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
            let ok = c["status"].as_str() == Some("0x1");
            (ok, gas, if ok { &c["returnData"] } else { &c["error"]["data"] }.as_str().unwrap_or("").to_string())
        }
        Err(e) => (false, 0, e.chars().take(300).collect()),
    }
}
