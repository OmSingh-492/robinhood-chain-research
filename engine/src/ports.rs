//! Bit-exact native models of DEX families (crates under ports/), used for a pool only after they match revm on it.
use crate::graph::{Fam, FxMap, FxSet, Pool};
use crate::quote::{Info, Mirror, dec_of, quote, view};
use alloy_primitives::{Address, B256, U256};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

thread_local! {
    /// Set while a port runs: a panic inside a port means "no quote" for that pool, anywhere else it aborts.
    pub static IN_PORT: Cell<bool> = const { Cell::new(false) };
    /// State reads a port call may still make: a loop that never ends on unknown state (read as zero) stops there and the
    /// call is unknown (the Dromos oracle search did, at 2-3 GB a second of recorded misses: runs 152-158)
    static READS: Cell<u32> = const { Cell::new(0) };
}

/// The read budget of one port call: a thousand times what the largest walk takes.
const PORT_READS: u32 = 1_000_000;

fn read_one() {
    READS.with(|r| match r.get() {
        0 => panic!("a port call read more than {PORT_READS} slots"),
        n => r.set(n - 1),
    });
}

/// M2's first pass (search.rs `pass1`) as a port call: its read budget set, a panic caught and counted (`PANICS`), the
/// engine not stopped; None then.
pub fn shielded<T>(what: &str, f: impl FnOnce() -> Option<T>) -> Option<T> {
    let was = IN_PORT.with(|x| x.replace(true));
    READS.with(|r| r.set(PORT_READS));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    IN_PORT.with(|x| x.set(was));
    r.unwrap_or_else(|_| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        eprintln!("pass1 panic: {what}");
        None
    })
}

/// Panics caught inside ports since start (each is a port bug to fix).
pub static PANICS: AtomicU64 = AtomicU64::new(0);

fn guarded<T>(p: &Pool, f: impl FnOnce() -> Option<T>) -> Option<T> {
    // (a call inside a shielded one leaves it shielded: `shielded`)
    let was = IN_PORT.with(|x| x.replace(true));
    READS.with(|r| r.set(PORT_READS));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    IN_PORT.with(|x| x.set(was));
    r.unwrap_or_else(|_| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        eprintln!("port panic: {:?} {} {}", p.fam, p.addr, p.id);
        None
    })
}

struct S<'a, 'b>(&'a Mirror<'b>);

macro_rules! state {
    (v4_executor) => {
        state!();
        fn executor(&self) -> Address { crate::exec::executor() }
    };
    (v4h_ravenhood) => { state!(v4_executor); };
    (v4h_coinbarrel) => { state!(v4_executor); };
    (v4h_irl) => { state!(v4_executor); };
    (v4h_pangea) => { state!(v4_executor); };
    (shark) => {
        state!();
        fn token_balance(&self, token: Address, account: Address) -> Option<U256> { crate::quote::token_balance_fast(self.0, token, account) }
    };
    (balancer_v3) => {
        state!();
        fn code(&self, address: Address) -> Option<Vec<u8>> { self.0.code(address) }
        fn code_hash(&self, address: Address) -> Option<B256> { self.0.code_hash(address) }
    };
    (brownfi) => {
        state!();
        fn oracle_call(&self, from: Address, to: Address, data: &[u8]) -> Option<Vec<u8>> {
            let (ok, answer, _) = crate::quote::exec(self.0, from, to, data, &[]);
            ok.then_some(answer)
        }
    };
    (pcsinf) => {
        state!();
        fn gap(&self, a: Address, base: U256, k: i64, up: bool) -> i64 { self.0.gap(a, base, k, up) }
    };
    ($other:ident) => { state!(); };
    () => {
        fn slot(&self, a: Address, k: B256) -> U256 { read_one(); self.0.read(a, k) }
        fn balance(&self, a: Address) -> U256 { read_one(); self.0.balance(a) }
        fn call(&self, to: Address, data: &[u8]) -> Option<Vec<u8>> { view(self.0, to, data.to_vec()) }
        fn number(&self) -> u64 { crate::quote::l2_number_read(); self.0.ctx.n }
        fn l1_number(&self) -> u64 { crate::quote::number_read(); self.0.ctx.l1 }
        fn timestamp(&self) -> u64 { crate::quote::clock_read(); self.0.ctx.ts }
    };
}

/// Ports, then the tick-bitmap walkers, whose words of a span M1 read whole are answered without a read (Mirror::word),
/// then those of them that pass over the words known empty in one step (Mirror::gap).
macro_rules! ports {
    ($($v:ident => $c:ident),* ; $($w:ident => $d:ident),* ; $($x:ident => $e:ident),* ; $($y:ident => $f:ident),* ; $($z:ident => $h:ident),* ; $($t:ident => $k:ident),*) => {
        pub enum Port { $($v($c::Params),)* $($w($d::Params),)* $($x($e::Params),)* $($y($f::Params),)* $($z($h::Params),)* $($t($k::Params),)* Plain(u64, u64, u8), Native(Info), Ruled(Arc<Port>, [Option<Rule>; 2]), Via(Arc<Port>, Arc<Pool>, u32), Zia, Statics(Address), Nftx, Equator([U256; 3], [i32; 2]), DynFee, LaunchFee, MetricHook(Arc<Port>, Arc<Pool>, [u32; 2], [Address; 2]), Sim(Arc<Port>), Rebate, Fobo, Sentry([u32; 4], [Address; 2]), Factory }
        $(impl $c::State for S<'_, '_> { state!($c); })*
        // (CL forks that read their bitmap words themselves but keep a size-independent fee per state: clpools, whose
        // walks were 3-4x slower on the engine's `word`/`gap`, 11-19)
        // (TideFi: its ladder setup once per mirror, pool, direction and clock, 11-19)
        $(impl $k::State for S<'_, '_> {
            state!();
            fn memo(&self, key: $k::MemoKey, f: &dyn Fn() -> Option<$k::Setup>) -> Option<$k::Setup> { crate::quote::memo_tf(self.0, key, f) }
        })*
        // (CL forks with size-independent fee memo + engine bitmap word/gap fast path after fixing `Mirror::span_at` negative-run rescan)
        $(impl $h::State for S<'_, '_> {
            state!();
            fn word(&self, a: Address, base: U256, k: i64) -> U256 { read_one(); self.0.word(a, base, k) }
            fn gap(&self, a: Address, base: U256, k: i64, up: bool) -> i64 { self.0.gap(a, base, k, up) }
            fn fee_memo(&self, pool: Address, f: &dyn Fn() -> Option<u32>) -> Option<u32> { crate::quote::memo_u32(self.0, (pool, stringify!($h)), f) }
            fn token_balance(&self, token: Address, who: Address) -> Option<U256> { crate::quote::token_balance_fast(self.0, token, who) }
        })*
        $(impl $d::State for S<'_, '_> {
            state!();
            fn word(&self, a: Address, base: U256, k: i64) -> U256 { read_one(); self.0.word(a, base, k) }
        })*
        $(impl $e::State for S<'_, '_> {
            state!();
            fn word(&self, a: Address, base: U256, k: i64) -> U256 { read_one(); self.0.word(a, base, k) }
            fn gap(&self, a: Address, base: U256, k: i64, up: bool) -> i64 { self.0.gap(a, base, k, up) }
            fn pool_fee(&self, a: Address) -> Option<u32> { pfee(self.0, a) }
            // (a fork's dynamic fee, the same at every size: once per pool, state and crate, its reads replayed)
            fn fee_memo(&self, pool: Address, f: &dyn Fn() -> Option<u32>) -> Option<u32> { crate::quote::memo_u32(self.0, (pool, stringify!($e)), f) }
            fn token_balance(&self, token: Address, who: Address) -> Option<U256> { crate::quote::token_balance_fast(self.0, token, who) }
        })*
        // (ports that call a contract as another one does: an extension as its pool, a source as its provider)
        $(impl $f::State for S<'_, '_> {
            state!();
            // (a provider's code, by which its model is recognised: Metric's TWAP and stock sources)
            fn code(&self, a: Address) -> Option<Vec<u8>> { self.0.code(a) }
            fn call_from(&self, from: Address, to: Address, data: &[u8]) -> Option<Option<Vec<u8>>> {
                // (a call with nothing to run, an account without code: it succeeds and returns nothing, as on the EVM;
                // ports ask it to learn whether the State can call at all, Metric 36k times a minute)
                if data.is_empty() && (to.is_zero() || self.0.code(to).is_some_and(|c| c.is_empty())) {
                    return Some(Some(vec![]));
                }
                let (ok, r, _) = crate::quote::exec(self.0, from, to, data, &[]);
                Some(ok.then_some(r))
            }
            fn value_only(&self) -> bool { self.0.value_only() }
            fn pre_memo(&self, pool: Address, f: &dyn Fn() -> Option<$f::Pre>) -> Option<$f::Pre> { crate::quote::memo_metric(self.0, pool, f) }
        })*
    };
}

ports!(V2 => v2, V2t => v2tax_ae92bfb3, CurveS => curve_stable, CurveC => curve_crypto, Lb => lb, Bal => balancer_v2, Woofi => woofi, Mav => maverick, Dodo => dodo, Llamma => llamma, Izi => izi, Psm3 => psm3, Shark => shark, Well => well, Kyber => kyber, Fluid => fluid, Trident => trident, Wombat => wombat, Ekubo => ekubo, Pcs => pcsinf, Virtu => virtu, Bal3 => balancer_v3, Dfx => dfx, Eu => v4h_eulerswap, E46 => v4h_erc4626w, Ds => deltaswap, V2o => v2odd, Bfi => brownfi, V2p => v2pairs2, Routed => v4h_2dbe141b; Algebra => algebra, Inc => v4h_incomemarket, Rv => v4h_ravenhood, Cb => v4h_coinbarrel, Bh => v4h_binhook, Sk => v4h_stonk, Irl => v4h_irl, Zc => v4h_ziacreator, Qs => v4h_qsimple, Pg => v4h_pangea, H5a => v4h_5afd41ec, H896 => v4h_896ef4e0, H41b => v4h_41bf1023, H8aa => v4h_8aaee3e7, Vfl => v3flat, V4h => v4hooks, Grid => grid, Fl => v4h_flaunch, Cl => v4h_clanker, Om => v4h_omnihook, Sf => v4h_satsfun, Wr => v4h_wraith, Ms => v4h_multistock, Eq => v4h_equo, Mn => v4h_mynew, Hp => v4h_heptad, Ar => v4h_arby, Tk => v4h_take, Ps => v4h_pons, Dp => v4h_doppler; V3f => v3forks; Metric => metric; Clp => clpools; Tf => v4h_73036032);

macro_rules! pool {
    ($c:ident, $p:expr) => {
        $c::Pool { address: $p.addr, hub: $p.hub, id: $p.id, tokens: $p.tokens.clone() }
    };
}

/// A hooked V4 pool for a hook's crate: keyed by its hook address, with the PoolManager as hub.
macro_rules! hpool {
    ($c:ident, $p:expr) => {
        $c::Pool { address: Address::from_word($p.arg(2)), hub: $p.addr, id: $p.id, tokens: $p.tokens.clone() }
    };
}

const PEAK_ROUTED_V4: B256 = alloy_primitives::b256!("83f52d633edfd3aa2b5325630f1375a53fd0dcea9e3ae31d2b069abb2859a86a");

/// The facade runs a separate hookless pool, then the breaker and oracle. All five runtimes must match.
fn routed_v4_code(m: &Mirror) -> bool {
    use alloy_primitives::{address, b256};
    const CODES: [(Address, B256); 5] = [
        (address!("8366a39cc670b4001a1121b8f6a443a643e40951"), b256!("bd3881180b547f5fe817545743cfb4343e96b1bc6640dcd70c106b0066e95626")),
        (address!("2dbe141bc56a66d0ff4d9e5654708d44042f20cc"), b256!("9f0cce72e8dd8d8d5a394b823a5ed1e7c8a2f7385c7ad95aaf6e53389fb2d839")),
        (address!("a67aa9fe6d665f71153303b938b33d010bd1133d"), b256!("c0b1a3a00fc1cbccf2fff67267fed40ee4af84e98e56d4a23045b08514cdce7c")),
        (address!("018a7c7c2214b79f4dbc10f90143b7410acc3f69"), b256!("7c5832011b4a58258370f10f7e264d43cedaaeb5d41a98d78c1f5cd7735d809c")),
        (address!("66125f98dabbdc727432ebb0b3b986a85769093a"), b256!("d0204b7c7052a63bfa0271d0fd752a7fdde5ea48c603f4e4d37ff38afc66a4da")),
    ];
    CODES.iter().all(|&(a, h)| m.code_hash(a) == Some(h))
}

fn swap(m: &Mirror, p: &Pool, pt: &Port, i: usize, j: usize, x: U256) -> Option<U256> {
    let s = S(m);
    match pt {
        Port::Algebra(q) => algebra::quote(q, &s, &pool!(algebra, p), i, j, x, afee(m, p, q)),
        Port::V2(q) => v2::quote(q, &s, &pool!(v2, p), i, j, x),
        Port::CurveS(q) => curve_stable::quote(q, &s, &pool!(curve_stable, p), i, j, x),
        Port::CurveC(q) => curve_crypto::quote(q, &s, &pool!(curve_crypto, p), i, j, x),
        Port::Lb(q) => lb::quote(q, &s, &pool!(lb, p), i, j, x),
        Port::Bal(q) => balancer_v2::quote(q, &s, &pool!(balancer_v2, p), i, j, x),
        Port::Woofi(q) => woofi::quote(q, &s, &pool!(woofi, p), i, j, x),
        Port::Mav(q) => maverick::quote(q, &s, &pool!(maverick, p), i, j, x),
        Port::Dodo(q) => dodo::quote(q, &s, &pool!(dodo, p), i, j, x),
        Port::Llamma(q) => llamma::quote(q, &s, &pool!(llamma, p), i, j, x),
        Port::Izi(q) => izi::quote(q, &s, &pool!(izi, p), i, j, x),
        Port::Metric(q) => mquote(m, p, q, i, j, x),
        Port::Shark(q) => shark::quote(q, &s, &pool!(shark, p), i, j, x),
        Port::Psm3(q) => psm3::quote(q, &s, &pool!(psm3, p), i, j, x),
        Port::Well(q) => well::quote(q, &s, &pool!(well, p), i, j, x),
        Port::Kyber(q) => kyber::quote(q, &s, &pool!(kyber, p), i, j, x),
        Port::V4h(q) => v4hooks::quote(q, &s, &v4pool(p), i, j, x),
        Port::Fl(q) => v4h_flaunch::quote(q, &s, &hpool!(v4h_flaunch, p), i, j, x),
        Port::Cl(q) => v4h_clanker::quote(q, &s, &hpool!(v4h_clanker, p), i, j, x),
        Port::Eu(q) => v4h_eulerswap::quote(q, &s, &hpool!(v4h_eulerswap, p), i, j, x),
        Port::Om(q) => v4h_omnihook::quote(q, &s, &hpool!(v4h_omnihook, p), i, j, x),
        Port::Sf(q) => v4h_satsfun::quote(q, &s, &hpool!(v4h_satsfun, p), i, j, x),
        Port::Wr(q) => v4h_wraith::quote(q, &s, &hpool!(v4h_wraith, p), i, j, x),
        Port::Ms(q) => v4h_multistock::quote(q, &s, &hpool!(v4h_multistock, p), i, j, x),
        Port::Eq(q) => v4h_equo::quote(q, &s, &hpool!(v4h_equo, p), i, j, x),
        Port::Mn(q) => v4h_mynew::quote(q, &s, &hpool!(v4h_mynew, p), i, j, x),
        Port::Hp(q) => v4h_heptad::quote(q, &s, &hpool!(v4h_heptad, p), i, j, x),
        Port::Ar(q) => v4h_arby::quote(q, &s, &hpool!(v4h_arby, p), i, j, x),
        Port::E46(q) => v4h_erc4626w::quote(q, &s, &hpool!(v4h_erc4626w, p), i, j, x),
        Port::Tk(q) if v4h_take::asks(q) => v4h_take::quote_at(q, &s, &hpool!(v4h_take, p), i, j, x, if v4h_take::each(q, i) { hfee_at(m, p, q, i, x) } else { hfee(m, p, q) }),
        Port::Tk(q) => v4h_take::quote(q, &s, &hpool!(v4h_take, p), i, j, x),
        Port::Ps(q) => v4h_pons::quote(q, &s, &hpool!(v4h_pons, p), i, j, x),
        Port::Tf(q) => v4h_73036032::quote(q, &s, &hpool!(v4h_73036032, p), i, j, x),
        Port::Inc(q) => v4h_incomemarket::quote(q, &s, &hpool!(v4h_incomemarket, p), i, j, x),
        Port::Rv(q) => v4h_ravenhood::quote(q, &s, &hpool!(v4h_ravenhood, p), i, j, x),
        Port::Cb(q) => v4h_coinbarrel::quote(q, &s, &hpool!(v4h_coinbarrel, p), i, j, x),
        Port::Bh(q) => v4h_binhook::quote(q, &s, &hpool!(v4h_binhook, p), i, j, x),
        Port::Sk(q) => v4h_stonk::quote(q, &s, &hpool!(v4h_stonk, p), i, j, x),
        Port::Irl(q) => v4h_irl::quote(q, &s, &hpool!(v4h_irl, p), i, j, x),
        Port::Zc(q) => v4h_ziacreator::quote(q, &s, &hpool!(v4h_ziacreator, p), i, j, x),
        Port::Pg(q) => v4h_pangea::quote(q, &s, &hpool!(v4h_pangea, p), i, j, x),
        Port::H5a(q) => v4h_5afd41ec::quote(q, &s, &hpool!(v4h_5afd41ec, p), i, j, x),
        Port::H896(q) => v4h_896ef4e0::quote(q, &s, &hpool!(v4h_896ef4e0, p), i, j, x),
        Port::Routed(q) => {
            if !routed_v4_code(m) { return None; }
            v4h_2dbe141b::quote(q, &s, &hpool!(v4h_2dbe141b, p), i, j, x).filter(|y| !y.is_zero())
        }
        Port::H41b(q) => v4h_41bf1023::quote(q, &s, &hpool!(v4h_41bf1023, p), i, j, x),
        Port::H8aa(q) => v4h_8aaee3e7::quote(q, &s, &hpool!(v4h_8aaee3e7, p), i, j, x),
        Port::Qs(q) => v4h_qsimple::quote(q, &s, &hpool!(v4h_qsimple, p), i, j, x),
        Port::V2o(q) => v2odd::quote(q, &s, &pool!(v2odd, p), i, j, x),
        Port::V2t(q) => v2tax_ae92bfb3::quote(q, &s, &pool!(v2tax_ae92bfb3, p), i, j, x),
        Port::V2p(q) => v2pairs2::quote(q, &s, &pool!(v2pairs2, p), i, j, x),
        Port::Bfi(q) => brownfi::quote(q, &s, &pool!(brownfi, p), i, j, x),
        Port::Clp(q) => clpools::quote(q, &s, &pool!(clpools, p), i, j, x),
        Port::Vfl(q) => v3flat::quote(q, &s, &pool!(v3flat, p), i, j, x),
        Port::Ds(q) => deltaswap::quote(q, &s, &pool!(deltaswap, p), i, j, x),
        Port::Dp(q) => v4h_doppler::quote(q, &s, &hpool!(v4h_doppler, p), i, j, x),
        Port::Grid(q) => grid::quote(q, &s, &pool!(grid, p), i, j, x),
        Port::V3f(q) => v3forks::quote(q, &s, &pool!(v3forks, p), i, j, x),
        Port::Fluid(q) => fluid::quote(q, &s, &pool!(fluid, p), i, j, x),
        Port::Trident(q) => trident::quote(q, &s, &pool!(trident, p), i, j, x),
        Port::Wombat(q) => wombat::quote(q, &s, &pool!(wombat, p), i, j, x),
        Port::Ekubo(q) => ekubo::quote(q, &s, &pool!(ekubo, p), i, j, x),
        Port::Pcs(q) if pcsinf::asks(q) => pcsinf::quote_at(q, &s, &pool!(pcsinf, p), i, j, x, pcsfee(m, p)),
        Port::Pcs(q) => pcsinf::quote(q, &s, &pool!(pcsinf, p), i, j, x),
        Port::Virtu(q) => virtu::quote(q, &s, &pool!(virtu, p), i, j, x),
        Port::Bal3(q) => balancer_v3::quote(q, &s, &pool!(balancer_v3, p), i, j, x),
        Port::Dfx(q) => dfx::quote(q, &s, &pool!(dfx, p), i, j, x),
        Port::Plain(a, b, l) => plain(m, p, *a, *b, *l, i < j, x),
        Port::Native(f) => crate::quote::cl_quote(m, p, f, i < j, x),
        Port::Ruled(inner, rules) => {
            let [a, b, c] = rules.get(i).copied().flatten()?;
            let n = swap(m, p, inner, i, j, capped(x, c, false)?.and_then(|x| keep(x, a))?)?;
            keep(capped(n, c, true)??, b)
        }
        Port::Via(inner, e, mult) => via_fee(m, p, i == 0, swap(m, e, inner, i, j, x)?, *mult),
        Port::Zia => zia(m, p, i == 0, x),
        Port::Statics(d) => statics(m, p, *d, i == 0, x),
        Port::Nftx => nftx(m, p, i == 0, x),
        Port::Equator(c, t) => equator(m, p, c, t, i == 0, x),
        Port::DynFee => dynfee(m, p, i == 0, x),
        Port::LaunchFee => launchfee(m, p, i == 0, x),
        Port::MetricHook(inner, mp, f, a) => metric_hook(m, p, inner, mp, f, a, i, j, x),
        Port::Rebate => rebate(m, p, i == 0, x),
        Port::Fobo => fobo(m, p, i == 0, x),
        Port::Sentry(c, a) => sentry(m, p, c, a, i == 0, x),
        Port::Factory => factory_fee(m, p, i == 0, x),
        // (the pool's own model on what reached it, and what of its payment reaches us: each token's own transfer)
        Port::Sim(inner) => {
            let xp = got(m, p.tokens[i], crate::exec::executor(), p.addr, x).filter(|v| !v.is_zero())?;
            got(m, p.tokens[j], p.addr, crate::exec::executor(), swap(m, p, inner, i, j, xp)?).filter(|v| !v.is_zero())
        }
    }
}

impl tokrules::State for S<'_, '_> { state!(); }
impl tokrules2::State for S<'_, '_> { state!(); }

/// A token whose transfer rule is ported (ports/tokrules, tokrules2: from verified source, exact by their fixtures),
/// recognised once per token by its own getters; None: no ported rule.
enum Tok {
    A(tokrules::Params),
    B(tokrules2::Params),
}
static TOKS: std::sync::LazyLock<std::sync::RwLock<FxMap<Address, Option<Arc<Tok>>>>> = std::sync::LazyLock::new(Default::default);

/// What `to` receives of `x` that `from` sends it of token t (`Port::Sim`): the token's ported rule where it has one
/// (microseconds, and it sees the real payer: a token that asks the payer whether it is a pool answers wrongly to
/// the simulation's stand-in), else its transfer run on revm. Either way the pool keeps the model only if our own
/// execution confirms it at every test size (`learn`).
fn got(m: &Mirror, t: Address, from: Address, to: Address, x: U256) -> Option<U256> {
    // (ether and WETH9 move exactly what is sent)
    if t.is_zero() || t == crate::graph::WETH {
        return Some(x);
    }
    let known = TOKS.read().unwrap().get(&t).cloned();
    let tok = known.unwrap_or_else(|| {
        let s = S(m);
        let v = tokrules::params(&s, t).map(Tok::A).or_else(|| tokrules2::params(&s, t).map(Tok::B)).map(Arc::new);
        // (a miss of state while asking is no answer: asked again next time)
        if !m.miss.get() {
            TOKS.write().unwrap().insert(t, v.clone());
        }
        v
    });
    match tok.as_deref() {
        Some(Tok::A(q)) => tokrules::received(q, &S(m), t, crate::exec::owner(), from, to, x),
        Some(Tok::B(q)) => tokrules2::received(q, &S(m), t, crate::exec::owner(), from, to, x),
        None => crate::quote::received(m, t, from, to, x),
    }
}

/// RebateHook (verified source), exact input only. A buy (currency0, the quote, in) pays ceil platform and payout bps
/// of the input, a snipe tax (`snipeTaxBps`, a view of the time left; none for an exempt origin) and the 30 bps pool fee
/// on the rest, and receives a rebate of floor(out rebateBps / 1e4) up to the pool's `reserve`; a sell pays ceil rebateBps
/// and the pool fee of its input and ceil platform and payout bps of its output. The pool's own math at its stored fee
/// between. `pools(id)`: creator, rebateBps, payoutBps, platformBps, isNative, payoutToHolders, initialized, ...
fn rebate_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let has = |d: Vec<u8>| view(m, hook, d).is_some();
    (hook_flags(p) == 0x24ce && has([&crate::graph::sel("snipeTaxBps(bytes32)")[..], &p.id.0].concat()) && has(crate::graph::sel("launchpad()").to_vec())).then_some(Port::Rebate)
}

fn rebate(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let w = |sig: &str, args: &[B256]| view(m, hook, [&crate::graph::sel(sig)[..], &args.concat()].concat());
    let c = w("pools(bytes32)", &[p.id])?;
    let word = |k: usize| U256::from_be_slice(&c[32 * k..32 * k + 32]);
    if c.len() < 32 * 9 || word(6).is_zero() {
        return None;
    }
    let (rb, yb, pb) = (word(1), word(2), word(3));
    let e4 = U256::from(10_000u32);
    let ceil = |v: U256, b: U256| -> Option<U256> { Some(if b.is_zero() { U256::ZERO } else { v.checked_mul(b)?.div_ceil(e4) }) };
    let lp = ((crate::quote::v4_slot0(m, p) >> 208usize) & U256::from(0xff_ffffu32)).to::<u32>();
    let pool_fee = |v: U256, taken: U256| if v > taken { ceil(v - taken, U256::from(30u8)) } else { Some(U256::ZERO) };
    if zf {
        let platform = ceil(x, pb)?;
        let payout = ceil(x, yb)?.min(x.checked_sub(platform)?);
        let mut taken = platform + payout;
        // (the snipe tax only while `snipeUntil` (the record's word 8) is ahead of this second: after it, none at any later
        // second either, so the hook's view, which reads the clock, is not asked)
        let until = word(8);
        let sb = if until.is_zero() || until <= U256::from(m.ctx.ts) { U256::ZERO } else { U256::from_be_slice(&w("snipeTaxBps(bytes32)", &[p.id])?[..32]) };
        if !sb.is_zero() && U256::from_be_slice(&w("snipeExempt(bytes32,address)", &[p.id, B256::from(U256::from_be_slice(crate::exec::owner().as_slice()))])?[..32]).is_zero() {
            let max = e4.checked_sub(pb + yb + U256::from(100u8))?;
            taken += ceil(x, sb.min(max))?.min(x - taken);
        }
        let cut = taken + pool_fee(x, taken)?;
        let out = crate::quote::v4_at_fee(m, p, zf, x.checked_sub(cut)?, lp)?;
        let reserve = U256::from_be_slice(&w("reserve(bytes32)", &[p.id])?[..32]);
        Some(out + (out.checked_mul(rb)? / e4).min(reserve))
    } else {
        let tax = ceil(x, rb)?;
        let out = crate::quote::v4_at_fee(m, p, zf, x.checked_sub(tax + pool_fee(x, tax)?)?, lp)?;
        let platform = ceil(out, pb)?;
        let payout = ceil(out, yb)?.min(out.checked_sub(platform)?);
        out.checked_sub(platform + payout)
    }
    .filter(|y| !y.is_zero())
}

/// FoboHook (verified source), exact input. A buy (currency0 in) pays ceil(x r / 1e6) of its input, a sell ceil(v r /
/// 1e6) of its output, r = 2.5% from the launch's 60th second (90% at second 0, linear); the pool's own math at its
/// stored fee between, on the pool as the block's first swap leaves it: that swap first runs the hook's floor raise
/// (`_refreshRef`, `_raise`: it may rebuild the pool's liquidity), the very code `poke(key)` runs.
fn fobo_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let has = |sig: &str, a: &[u8]| view(m, hook, [&crate::graph::sel(sig)[..], a].concat()).is_some();
    (hook_flags(p) == 0x28ec && has("isArbitrum()", &[]) && has("startOfBlockTick(bytes32)", &p.id.0)).then_some(Port::Fobo)
}

/// The PoolManager words `poke(key)` writes on revm in this context (none: no raise), once per pool and context; None
/// where that is unknown (a read failed, the node runs the call) or the raise needs 700k gas or more: a swap gives it
/// 700k (`RAISE_GAS`), and where it runs out the swap goes on without it.
fn fobo_raise(m: &Mirror, p: &Pool) -> Option<Vec<(B256, B256)>> {
    let k = (p.id, m.ctx.n, m.ctx.ts);
    if let Some(r) = m.raised.borrow().get(&k) {
        return r.clone();
    }
    let a = |x: Address| B256::from(U256::from_be_slice(x.as_slice())).0;
    let d = [&crate::graph::sel("poke((address,address,uint24,int24,address))")[..], &[a(p.tokens[0]), a(p.tokens[1]), p.arg(0).0, p.arg(1).0, p.arg(2).0].concat()].concat();
    let fails = m.fails.get();
    let ((ok, _, gas), w) = crate::quote::written(|| crate::quote::exec_v(m, crate::graph::DEAD, Address::from_word(p.arg(2)), &d, U256::ZERO, &[]));
    let r = (!m.node && ok && gas < 700_000 && m.fails.get() == fails).then(|| w.into_iter().filter(|x| x.0 == p.addr).map(|x| (x.1, x.2)).collect());
    m.raised.borrow_mut().insert(k, r.clone());
    r
}

fn fobo(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let raise = fobo_raise(m, p)?;
    let was: Vec<_> = raise.iter().map(|&(k, v)| (k, m.sov.borrow_mut().insert((p.addr, k), v))).collect();
    let y = (|| {
        let c = view(m, Address::from_word(p.arg(2)), [&crate::graph::sel("pools(bytes32)")[..], &p.id.0].concat()).filter(|r| r.len() >= 96)?;
        let elapsed = m.ctx.ts.saturating_sub(U256::from_be_slice(&c[64..96]).saturating_to::<u64>());
        let r = if elapsed >= 60 {
            25_000u64
        } else {
            crate::quote::clock_read();
            900_000 - 875_000 * elapsed / 60
        };
        let (e6, r) = (U256::from(1_000_000u32), U256::from(r));
        let lp = ((crate::quote::v4_slot0(m, p) >> 208usize) & U256::from(0xff_ffffu32)).to::<u32>();
        if zf {
            crate::quote::v4_at_fee(m, p, zf, x.checked_sub(x.checked_mul(r)?.div_ceil(e6))?, lp)
        } else {
            let v = crate::quote::v4_at_fee(m, p, zf, x, lp)?;
            v.checked_sub(v.checked_mul(r)?.div_ceil(e6))
        }
    })();
    let mut sov = m.sov.borrow_mut();
    for (k, v) in was {
        match v {
            Some(v) => sov.insert((p.addr, k), v),
            None => sov.remove(&(p.addr, k)),
        };
    }
    y.filter(|y| !y.is_zero())
}

/// SentryFeeHook (verified source), exact input. LP fee 0 (an override); the hook skims floor(v r w / 1e10) of the WETH
/// leg (w = its reflection and LP shares, bps) and of the token leg (w = its treasury share), each where it is specified
/// (before the swap) or paid out (after); r = `currentFee(id)` (pips, decaying with time; the end fee for a launch-listed
/// origin on the base side). A sell by a migration-locked origin pays floor(out earlyExitFee / 1e6) of its WETH instead.
/// c = [WETH-leg bps, token-leg bps, early-exit pips, end fee], a = [WETH, the token holding the migration lock].
fn sentry_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let w = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
    if hook_flags(p) != 0x30cc {
        return None;
    }
    let a = |v: U256| Address::from_word(B256::from(v));
    let (weth, token) = (a(w("weth()")?), a(w("sentry()")?));
    let c = [w("reflectionShareBps()")? + w("lpShareBps()")?, w("treasuryShareBps()")?, w("earlyExitFee()")?, w("endFee()")?].map(|v| v.saturating_to::<u32>());
    (p.tokens.contains(&weth) && w("halfLife()").is_some()).then_some(Port::Sentry(c, [weth, token]))
}

fn sentry(m: &Mirror, p: &Pool, c: &[u32; 4], a: &[Address; 2], zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let id = p.id.0;
    let own = B256::from(U256::from_be_slice(crate::exec::owner().as_slice())).0;
    let w = |to: Address, sig: &str, args: &[[u8; 32]]| view(m, to, [&crate::graph::sel(sig)[..], &args.concat()].concat()).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
    let mut fee = w(hook, "currentFee(bytes32)", &[id])?.saturating_to::<u32>();
    if fee != c[3] {
        crate::quote::clock_read();
        if !w(hook, "launchWhitelist(bytes32,address)", &[id, own])?.is_zero() && (w(hook, "baseIsCurrency0(bytes32)", &[id])?.is_zero() != zf) {
            fee = c[3];
        }
    }
    let weth_in = p.tokens[if zf { 0 } else { 1 }] == a[0];
    let skim = |v: U256, bps: u32| -> Option<U256> { Some(v.checked_mul(U256::from(fee))?.checked_mul(U256::from(bps))? / U256::from(10_000_000_000u64)) };
    let locked = !weth_in && c[2] > 0 && !w(a[1], "migrationLocked(address)", &[own]).unwrap_or_default().is_zero() && {
        crate::quote::clock_read();
        w(a[1], "unlockTime()", &[]).is_some_and(|t| U256::from(m.ctx.ts) < t)
    };
    let (pre, post) = if weth_in { (c[0], c[1]) } else { (c[1], c[0]) };
    let s = if locked { x } else { x.checked_sub(skim(x, pre)?)? };
    let y = crate::quote::v4_at_fee(m, p, zf, s, 0)?;
    let cut = if locked { y.checked_mul(U256::from(c[2]))? / U256::from(1_000_000u32) } else { skim(y, post)? };
    y.checked_sub(cut).filter(|y| !y.is_zero())
}

/// FactoryHook (verified source, two deployments), exact input. Its beforeSwap runs a fee chain (a volatility that
/// decays over 600 s, the pool's fee calculators given the swap's own params, caps, floors), and `previewFee(id, params)`
/// is that same chain as a view: (total, LP, protocol) rates. The protocol share floor(x rate / 1e6) is taken from the
/// input, the rest swaps at the LP override beforeSwap returns, lp 1e6 / (1e6 - rate); no delta after. None where the
/// coin is not LP'd yet (the swap reverts).
fn factory_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    (hook_flags(p) == 0x30cc && view(m, hook, [&crate::graph::sel("getVolatility(bytes32)")[..], &p.id.0].concat()).is_some() && factory_rates(m, p, true, U256::from(1u8)).is_some()).then_some(Port::Factory)
}

fn factory_rates(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<[U256; 3]> {
    let lim = if zf { U256::from(4295128740u64) } else { U256::from_str_radix("1461446703485210103287273052203988822378723970341", 10).ok()? };
    let d = [&crate::graph::sel("previewFee(bytes32,(bool,int256,uint160))")[..], &p.id.0, &B256::from(U256::from(zf as u8)).0, &B256::from(U256::ZERO.wrapping_sub(x)).0, &B256::from(lim).0].concat();
    let r = view(m, Address::from_word(p.arg(2)), d).filter(|r| r.len() >= 96)?;
    Some([0, 1, 2].map(|k| U256::from_be_slice(&r[32 * k..32 * k + 32])))
}

fn factory_fee(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    // (the coin: `poolCoin(id)`, else the first field of `getPoolState(id)` (a struct with arrays: after its offset word))
    let coin = view(m, hook, [&crate::graph::sel("poolCoin(bytes32)")[..], &p.id.0].concat())
        .filter(|r| r.len() >= 32)
        .map(|r| Address::from_slice(&r[12..32]))
        .or_else(|| view(m, hook, [&crate::graph::sel("getPoolState(bytes32)")[..], &p.id.0].concat()).filter(|r| r.len() >= 64).map(|r| Address::from_slice(&r[44..64])))?;
    if view(m, coin, crate::graph::sel("isLPd()").to_vec()).filter(|r| r.len() >= 32).is_none_or(|r| r[31] == 0) {
        return None;
    }
    let [_, lp, rate] = factory_rates(m, p, zf, x)?;
    let e6 = U256::from(1_000_000u32);
    let take = x.checked_mul(rate)? / e6;
    let fee = (lp.checked_mul(e6)? / e6.checked_sub(rate).filter(|d| !d.is_zero())?).saturating_to::<u32>() & 0xff_ffff;
    crate::quote::v4_at_fee(m, p, zf, x - take, fee).filter(|y| !y.is_zero())
}

/// MetricUniversalHook (verified source): the V4 pool's swap is its linked Metric pool's exact-input swap (the hook
/// as sender, the PoolManager as recipient; `flipped`: Metric's token0 is currency1), less floor(out feePips / 1e6) for the
/// author and the protocol fee's share (the V4 pool's protocol fee times the multiplier, rounded up, where the fee
/// controller names a token jar). The link must be enabled and the Metric pool's admin the trusted one.
fn metric_hook_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let w = |d: Vec<u8>| view(m, hook, d);
    let word = |sig: &str| w(crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    let addr = |sig: &str| w(crate::graph::sel(sig).to_vec()).map(|r| Address::from_slice(&r[12..32]));
    if hook_flags(p) != 0x2888 || p.tokens.len() != 2 {
        return None;
    }
    let l = w([&crate::graph::sel("linkedPool(bytes32)")[..], &p.id.0].concat()).filter(|r| r.len() >= 96)?;
    let (pool, flipped) = (Address::from_slice(&l[12..32]), l[63] != 0);
    let tokens = if flipped { vec![p.tokens[1], p.tokens[0]] } else { p.tokens.clone() };
    let mp = Pool { fam: Fam::Metric, addr: pool, hub: Address::ZERO, id: B256::ZERO, tokens, args: vec![], born: 0 };
    let mut q = metric::params(&S(m), &pool!(metric, mp))?;
    q.sender = hook;
    Some(Port::MetricHook(Arc::new(Port::Metric(q)), Arc::new(mp), [word("feePips()")?.saturating_to(), word("protocolFeeMultiplier()")?.saturating_to()], [addr("metricFactory()")?, addr("metricAdmin()")?]))
}

#[allow(clippy::too_many_arguments)]
fn metric_hook(m: &Mirror, p: &Pool, inner: &Port, mp: &Pool, f: &[u32; 2], a: &[Address; 2], i: usize, j: usize, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let l = view(m, hook, [&crate::graph::sel("linkedPool(bytes32)")[..], &p.id.0].concat()).filter(|r| r.len() >= 96)?;
    let at = |c: Address, sig: &str| view(m, c, [&crate::graph::sel(sig)[..], B256::from(U256::from_be_slice(mp.addr.as_slice())).as_slice()].concat()).map(|r| Address::from_slice(&r[12..32]));
    if Address::from_slice(&l[12..32]) != mp.addr || l[95] != 0 || !at(a[0], "pendingPoolAdmin(address)")?.is_zero() || at(a[0], "poolAdmin(address)")? != a[1] {
        return None;
    }
    let flipped = l[63] != 0;
    let (mi, mj) = if flipped { (1 - i, 1 - j) } else { (i, j) };
    let g = swap(m, mp, inner, mi, mj, x)?;
    let e6 = U256::from(1_000_000u32);
    let out = g.checked_sub(g.checked_mul(U256::from(f[0]))? / e6)?;
    let pf = (crate::quote::v4_slot0(m, p) >> 184usize).as_limbs()[0] as u32 & 0xffffff;
    let pr = if i == 0 { pf & 0xfff } else { pf >> 12 } * f[1];
    let jar = || {
        let ctrl = view(m, p.addr, crate::graph::sel("protocolFeeController()").to_vec()).map(|r| Address::from_slice(&r[12..32]))?;
        view(m, ctrl, crate::graph::sel("TOKEN_JAR()").to_vec()).map(|r| Address::from_slice(&r[12..32])).filter(|j| !j.is_zero())
    };
    let out = if pr == 0 || jar().is_none() { out } else { out.checked_sub((out.checked_mul(U256::from(pr))? + e6 - U256::from(1u8)) / e6)? };
    Some(out).filter(|y| !y.is_zero())
}

/// LaunchFeeHook (verified source): afterSwap keeps floor(y HOOK_FEE_BPS / 1e4) + floor(y creatorFeeBps / 1e4) of the
/// output where the pool is registered (`_pools[id]` at keccak(id . 4): launchId, launch token, quote token,
/// creatorFeeBps); the pool's own math at its stored fee before. Known by HOOK_FEE_BPS 100 and its PoolManager.
fn launchfee_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let w = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    (hook_flags(p) == 0x2044 && w("HOOK_FEE_BPS()")? == U256::from(100u8) && w("POOL_MANAGER()")? == U256::from_be_slice(p.addr.as_slice())).then_some(Port::LaunchFee)
}

fn launchfee(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let base = U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(4u8)).0].concat()).0);
    let lp = ((crate::quote::v4_slot0(m, p) >> 208usize) & U256::from(0xff_ffffu32)).to::<u32>();
    let y = crate::quote::v4_at_fee(m, p, zf, x, lp)?;
    if m.read(hook, B256::from(base)).is_zero() {
        return Some(y).filter(|y| !y.is_zero());
    }
    let (e4, cb) = (U256::from(10_000u32), m.read(hook, B256::from(base + U256::from(3u8))));
    y.checked_sub(y.checked_mul(U256::from(100u8))? / e4 + y.checked_mul(cb)? / e4).filter(|y| !y.is_zero())
}

/// DynamicFee hook (verified source): `poolFeeConfig[id]` at keccak(id . 3) packs hookFee, maxFee, minFee, defaultFee,
/// defaultCurrentFeeTTL, currentFee (24 bits each) and currentFeeExpiredAt (40); beforeSwap overrides the LP fee with
/// currentFee until it expires (by the block's time), else defaultFee (0: reverts); afterSwap keeps floor(y hookFee /
/// 1e6) of the output. Known by its constants FEE_DENOMINATOR 1e6, MIN_FEE_TTL 60 and its permissions.
fn dynfee_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let w = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    (hook_flags(p) == 0x00c4 && w("FEE_DENOMINATOR()")? == U256::from(1_000_000u32) && w("MIN_FEE_TTL()")? == U256::from(60u8) && !w("treasury()")?.is_zero()).then_some(Port::DynFee)
}

fn dynfee(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let c = m.read(hook, B256::from(U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(3u8)).0].concat()).0)));
    let f = |sh: usize, bits: usize| ((c >> sh) & ((U256::from(1u8) << bits) - U256::from(1u8))).to::<u64>();
    let (hook_fee, default, current, until) = (f(0, 24), f(72, 24), f(120, 24), f(144, 40));
    crate::quote::clock_read();
    let lp = if current > 0 && m.ctx.ts <= until { current } else { default };
    if lp == 0 || lp > 1_000_000 {
        return None;
    }
    let y = crate::quote::v4_at_fee(m, p, zf, x, lp as u32)?;
    y.checked_sub(y.checked_mul(U256::from(hook_fee))? / U256::from(1_000_000u32)).filter(|y| !y.is_zero())
}

/// EquatorHook (verified source): beforeSwap adds the hook's reserves as liquidity over [TICK_LOWER, TICK_UPPER]
/// (`getLiquidityForAmounts` at the current price, capped at MAX_LIQUIDITY less its resting liquidity) and afterSwap
/// removes it: the PoolManager's own math with that position. `_pools` at slot 4: reserves in the entry's word 0,
/// resting liquidity in word 3. The range and cap are the hook's own getters.
fn equator_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let w = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    let t = |v: U256| v.as_limbs()[0] as i64 as i32;
    (hook_flags(p) == 0x2ac0).then_some(())?;
    Some(Port::Equator([w("SQRT_PRICE_LOWER()")?, w("SQRT_PRICE_UPPER()")?, w("MAX_LIQUIDITY()")?], [t(w("TICK_LOWER()")?), t(w("TICK_UPPER()")?)]))
}

fn equator(m: &Mirror, p: &Pool, c: &[U256; 3], t: &[i32; 2], zf: bool, x: U256) -> Option<U256> {
    crate::quote::v4_jit(m, p, zf, x, equator_l(m, p, c)?, t[0], t[1]).filter(|y| !y.is_zero())
}

/// The liquidity a port adds for the swap at this state, the same for every input (Equator's position): None for a pool
/// whose port adds none, or where it cannot be read.
pub fn jit_liquidity(m: &Mirror, p: &Pool) -> Option<f64> {
    match &*port(p)? {
        Port::Equator(c, _) => equator_l(m, p, c).map(|l| crate::search::fup(l)),
        _ => None,
    }
}

/// Equator's position for the swap: the hook's reserves as liquidity over its range at the current price, capped.
fn equator_l(m: &Mirror, p: &Pool, c: &[U256; 3]) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let base = U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(4u8)).0].concat()).0);
    let (w0, w3) = (m.read(hook, B256::from(base)), m.read(hook, B256::from(base + U256::from(3u8))));
    let m128 = (U256::from(1u8) << 128usize) - U256::from(1u8);
    let (r0, r1, rest) = (w0 & m128, w0 >> 128usize, w3 & m128);
    let sp = crate::quote::v4_slot0(m, p) & ((U256::from(1u8) << 160usize) - U256::from(1u8));
    let (sa, sb, cap) = (c[0], c[1], c[2].saturating_sub(rest));
    let q96 = U256::from(1u8) << 96usize;
    // (mulDivCapped: the cap where a b >= cap d, else floor(a b / d))
    let capped = |a: U256, b: U256, d: U256| -> Option<U256> {
        if d.is_zero() { return None }
        let (ab, cd) = (a.widening_mul::<256, 4, 512, 8>(b), cap.widening_mul::<256, 4, 512, 8>(d));
        Some(if ab >= cd { cap } else { (ab / alloy_primitives::ruint::Uint::<512, 8>::from(d)).to::<U256>() })
    };
    let l0 = |a: U256, b: U256| capped(r0, (a.widening_mul::<256, 4, 512, 8>(b) / alloy_primitives::ruint::Uint::<512, 8>::from(q96)).to::<U256>(), b.checked_sub(a)?);
    let l1 = |a: U256, b: U256| capped(r1, q96, b.checked_sub(a)?);
    Some(if sp <= sa { l0(sa, sb)? } else if sp >= sb { l1(sa, sb)? } else { l0(sp, sb)?.min(l1(sa, sp)?) })
}

/// NFTXV4Hook (verified source): the LP fee its beforeSwap overrides with is `getFee(poolId, tx.origin)` (a view: the
/// pool's or default fee, an origin's override, the notifier's update), for our sender; afterSwap keeps floor(y ammFee
/// / 1e6) of the output where `ammBeneficiary` is set.
fn nftx_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let has = |d: Vec<u8>| view(m, hook, d).is_some();
    (has(nftx_fee_call(p)) && has(crate::graph::sel("ammFee()").to_vec()) && has(crate::graph::sel("ammBeneficiary()").to_vec())).then_some(Port::Nftx)
}

fn nftx_fee_call(p: &Pool) -> Vec<u8> {
    [&crate::graph::sel("getFee(bytes32,address)")[..], &p.id.0, B256::from(U256::from_be_slice(crate::exec::owner().as_slice())).as_slice()].concat()
}

fn nftx(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let w = |d: Vec<u8>| view(m, hook, d).map(|r| U256::from_be_slice(&r[..32]));
    let lp = w(nftx_fee_call(p))?.saturating_to::<u32>();
    if lp > 1_000_000 {
        return None;
    }
    let y = crate::quote::v4_at_fee(m, p, zf, x, lp)?;
    let (fee, ben) = (w(crate::graph::sel("ammFee()").to_vec())?, w(crate::graph::sel("ammBeneficiary()").to_vec())?);
    if fee.is_zero() || ben.is_zero() { Some(y) } else { y.checked_sub(y.checked_mul(fee)? / U256::from(1_000_000u32)) }.filter(|y| !y.is_zero())
}

/// StaticsSwapFeeHook (verified source), an exact input: registered (`registrations` slot 3, the entry's third word bit
/// 160), not decommissioned (slot 9), swaps not quarantined by its diamond; fee pips from `poolRates` (slot 4, where
/// overridden) else the defaults (slot 0): ceil(x in / 1e6) taken before the swap, ceil(y out / 1e6) of its output after
/// it, the PoolManager's own math at the key's static fee between.
fn statics_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let a = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).map(|r| Address::from_slice(&r[12..32]));
    (hook_flags(p) == 0x10ec && a("weth()")? == crate::graph::WETH).then_some(Port::Statics(a("staticsDiamond()")?)).filter(|q| !matches!(q, Port::Statics(d) if d.is_zero()))
}

fn statics(m: &Mirror, p: &Pool, diamond: Address, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let at = |slot: u64, add: u64| B256::from(U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(slot)).0].concat()).0) + U256::from(add));
    let blocked = view(m, diamond, [&crate::graph::sel("protocolPoolSwapsBlocked(bytes32)")[..], &p.id.0].concat())?;
    if ((m.read(hook, at(3, 2)) >> 160usize) & U256::from(0xffu8)).is_zero() || !(m.read(hook, at(9, 0)) & U256::from(0xffu8)).is_zero() || !U256::from_be_slice(&blocked[..32]).is_zero() {
        return None;
    }
    let r = m.read(hook, at(4, 0));
    let r = if ((r >> 32usize) & U256::from(0xffu8)).is_zero() { m.read(hook, B256::ZERO) } else { r };
    let (fi, fo) = (r & U256::from(0xffffu32), (r >> 16usize) & U256::from(0xffffu32));
    let e6 = U256::from(1_000_000u32);
    let lp = ((crate::quote::v4_slot0(m, p) >> 208usize) & U256::from(0xff_ffffu32)).to::<u32>();
    let y = crate::quote::v4_at_fee(m, p, zf, x.checked_sub(x.checked_mul(fi)?.div_ceil(e6))?, lp)?;
    y.checked_sub(y.checked_mul(fo)?.div_ceil(e6)).filter(|y| !y.is_zero())
}

/// ZiaFeeHook (verified source): `poolConfigs[id]` at keccak(id . 0) packs lpFee (24 bits), hookFeeBps (16) and
/// initialized; beforeSwap takes floor(x bps / 1e4) of an exact input as claims and overrides the LP fee with lpFee: the
/// PoolManager's own math at that fee on the rest. Known by its constants (any deployment): MAX_HOOK_FEE_BPS 25,
/// DEFAULT_LP_FEE 2500, on a dynamic-fee key with the hook's three permissions.
fn zia_of(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let c = |sig: &str| view(m, hook, crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    (hook_flags(p) == 0x2088 && U256::from_be_bytes(p.arg(0).0) == U256::from(0x800000u32) && c("MAX_HOOK_FEE_BPS()")? == U256::from(25u8) && c("DEFAULT_LP_FEE()")? == U256::from(2500u32)).then_some(Port::Zia)
}

fn zia(m: &Mirror, p: &Pool, zf: bool, x: U256) -> Option<U256> {
    let hook = Address::from_word(p.arg(2));
    let w = m.read(hook, B256::from(U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, [0u8; 32]].concat()).0)));
    let (lp, bps) = ((w & U256::from(0xff_ffffu32)).to::<u32>(), (w >> 24usize) & U256::from(0xffffu32));
    if ((w >> 40usize) & U256::from(0xffu32)).is_zero() || lp > 1_000_000 {
        return None;
    }
    crate::quote::v4_at_fee(m, p, zf, x.checked_sub(x.checked_mul(bps)? / U256::from(10_000u32))?, lp).filter(|y| !y.is_zero())
}

/// An aggregator hook (Uniswap's aggregator-hooks: SlipstreamAggregator, UniswapV3Aggregator): the V4 pool's swap is its
/// external pool's exact-input swap, paid to the PoolManager, less the protocol fee's share (`via_fee`); the external
/// pool's own model (its port, else the native V3 math at its fee and spacing), the external pool as the hook names it.
fn agg(m: &Mirror, p: &Pool) -> Option<Port> {
    let hook = Address::from_word(p.arg(2));
    let r = view(m, hook, [&crate::graph::sel("poolIdToExternalPool(bytes32)")[..], &p.id.0].concat())?;
    let ext = Address::from_slice(&r[12..32]);
    // (a V3-type pool of the same two tokens in the same order: the hook checked both at initialization; not necessarily
    // one the graph mirrors, its words are read as any model's)
    let ep = Pool { fam: Fam::V3, addr: ext, hub: Address::ZERO, id: B256::ZERO, tokens: p.tokens.clone(), args: vec![], born: 0 };
    let word = |a: Address, sig: &str| view(m, a, crate::graph::sel(sig).to_vec()).map(|r| U256::from_be_slice(&r[..32]));
    let mult = word(hook, "protocolFeeMultiplier()").map_or(0, |v| v.saturating_to::<u32>());
    let inner = model(m, &ep, &Info::default()).or_else(|| native_of(&ep, &Info { shape: 0, fee: (word(ext, "fee()")?.saturating_to(), word(ext, "tickSpacing()")?.saturating_to()), ..Info::default() }))?;
    Some(Port::Via(Arc::new(inner), Arc::new(ep), mult))
}

/// The aggregator hook's protocol fee share of an exact-input output y (`ProtocolFees`): the V4 pool's protocol fee for
/// the direction times the hook's multiplier, rounded up, taken where the hook has a token jar (its own, else the one the
/// PoolManager's fee controller names, as `pollTokenJar` finds it).
fn via_fee(m: &Mirror, p: &Pool, zf: bool, y: U256, mult: u32) -> Option<U256> {
    let pf = (crate::quote::v4_slot0(m, p) >> 184usize).as_limbs()[0] as u32 & 0xffffff;
    let pr = if zf { pf & 0xfff } else { pf >> 12 } * mult;
    if pr == 0 {
        return Some(y);
    }
    let addr = |a: Address, sig: &str| view(m, a, crate::graph::sel(sig).to_vec()).map(|r| Address::from_slice(&r[12..32])).unwrap_or_default();
    let mut jar = Address::from_word(B256::from(m.read(Address::from_word(p.arg(2)), B256::ZERO)));
    if jar.is_zero() {
        jar = addr(addr(p.addr, "protocolFeeController()"), "TOKEN_JAR()");
    }
    if jar.is_zero() {
        return Some(y);
    }
    y.checked_sub((y.checked_mul(U256::from(pr))? + U256::from(999_999u32)) / U256::from(1_000_000u32))
}

/// A pool's tokens' transfer rules as our execution meets them, for one direction: the millionths of our payment that do
/// not reach the pool, and of the pool's payment that do not reach us (each floor(amount * n / 1e6): a transfer tax), and
/// the most a transfer may move (a token's max transaction or wallet: 0 none; `cap_of`).
pub type Rule = [u32; 3];

fn keep(v: U256, n: u32) -> Option<U256> {
    // (flag 0x800000: the share is rounded up, as a token taking ceil(amount * rate) does)
    let t = v.checked_mul(U256::from(n & 0x7f_ffff))?;
    v.checked_sub(if n & 0x80_0000 != 0 { t.div_ceil(U256::from(1_000_000u32)) } else { t / U256::from(1_000_000u32) })
}

/// A cap as kept: bit 31 the side (1: the pool's payment, 0: ours), then 7 bits of exponent and 24 of mantissa, rounded
/// down (a size just under the true cap may be refused, never one over it allowed).
fn cap_of(v: U256, out: bool) -> u32 {
    let e = v.bit_len().saturating_sub(24);
    if e > 127 { 0 } else { (out as u32) << 31 | (e as u32) << 24 | (v >> e).to::<u32>() }
}

/// `v` on the cap's side (`out`: the pool's payment) where it is within it: Some(None) over it (the transfer reverts),
/// Some(Some(v)) else; the other side passes.
fn capped(v: U256, c: u32, out: bool) -> Option<Option<U256>> {
    let max = U256::from(c & 0xff_ffff) << ((c >> 24) & 0x7f) as usize;
    Some((c == 0 || (c >> 31 == 1) != out || v <= max).then_some(v))
}

/// The rules as a pool's `Info::aux` (unused by the families rules apply to: V2, V3, V4), so that a restored pool's
/// port is the one validated: 0xa5, then per direction a flag and the two shares (3 bytes each), then which direction
/// has a cap (1 or 2; one at most) and that cap (4 bytes).
fn pack(r: &[Option<Rule>; 2]) -> Address {
    let mut b = [0u8; 20];
    b[0] = 0xa5;
    for (k, d) in r.iter().enumerate() {
        if let Some([i, o, c]) = d {
            b[1 + 7 * k] = 1;
            b[2 + 7 * k..5 + 7 * k].copy_from_slice(&i.to_be_bytes()[1..]);
            b[5 + 7 * k..8 + 7 * k].copy_from_slice(&o.to_be_bytes()[1..]);
            if *c != 0 {
                b[15] = 1 + k as u8;
                b[16..20].copy_from_slice(&c.to_be_bytes());
            }
        }
    }
    Address::from(b)
}

/// A pool whose tokens' transfers are simulated (`Port::Sim`): its `aux` is 0xa6 then zeros.
fn sim_aux() -> Address {
    let mut b = [0u8; 20];
    b[0] = 0xa6;
    Address::from(b)
}

fn unpack(p: &Pool, a: Address) -> Option<[Option<Rule>; 2]> {
    let (b, n) = (a.0, |s: &[u8]| u32::from_be_bytes([0, s[0], s[1], s[2]]));
    let cap = |k: usize| if b[15] as usize == 1 + k { u32::from_be_bytes([b[16], b[17], b[18], b[19]]) } else { 0 };
    (matches!(p.fam, Fam::V2 | Fam::V3 | Fam::V4) && b[0] == 0xa5).then(|| [0, 1].map(|k| (b[1 + 7 * k] == 1).then(|| [n(&b[2 + 7 * k..5 + 7 * k]), n(&b[5 + 7 * k..8 + 7 * k]), cap(k)])))
}

/// For a pool under token transfer rules: what reaches the pool of our payment x and what the pool itself pays for it,
/// the amounts its swap is called with (`exec::hop`). None: no such pool; Some(None): nothing trades.
pub fn ruled_amounts(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<Option<(U256, U256)>> {
    let pt = port(p)?;
    if let Port::Sim(inner) = &*pt {
        return Some(run(m, p, || {
            let xp = got(m, p.tokens[i], crate::exec::executor(), p.addr, x)?;
            Some((xp, swap(m, p, inner, i, j, xp)?))
        }));
    }
    // (a pair that takes its fees off its own payment is asked for the gross amount: ports/v2pairs2 `ask`)
    if let Port::V2p(q) = &*pt {
        return Some(run(m, p, || Some((x, v2pairs2::ask(q, &S(m), &pool!(v2pairs2, p), i, j, x)?))));
    }
    let Port::Ruled(inner, rules) = &*pt else { return None };
    Some(run(m, p, || {
        let [a, _, c] = rules.get(i).copied().flatten()?;
        let xp = keep(capped(x, c, false)??, a)?;
        let yp = swap(m, p, inner, i, j, xp)?;
        Some((xp, capped(yp, c, true)??))
    }))
}

/// The V2-family pools our `v2` port does not price exactly (ports/v2odd: Giga ClassicPool, Pair 0.8.19 clones, Graduation
/// LP; never a DyorPumpToken, which only its router may trade, to tx.origin) and BrownFi's Pyth-priced pairs.
fn v2_odd(m: &Mirror, p: &Pool) -> Option<Port> {
    let s = S(m);
    // (Solidly-style pools of factory 0xfa5429ae's code: a clock read in their bookkeeping made every revm quote a clock
    // reader, bounded again each second; ports/v2tax-ae92bfb3, 11-19)
    v2tax_ae92bfb3::params(&s, &pool!(v2tax_ae92bfb3, p)).map(Port::V2t).or_else(|| brownfi::params(&s, &pool!(brownfi, p)).map(Port::Bfi)).or_else(|| v2odd::params(&s, &pool!(v2odd, p)).filter(v2odd::tradeable).map(Port::V2o)).or_else(|| v2pairs2::params(&s, &pool!(v2pairs2, p)).map(Port::V2p))
}

/// A flat-fee V3 pool's ETH fee per swap (wei): its swap must be sent exactly that much (op 2B), a cost of the hop.
pub fn flat_fee(p: &Pool) -> Option<U256> {
    port(p).and_then(|pt| match &*pt {
        Port::Vfl(q) => Some(v3flat::flat_fee(q)),
        _ => None,
    })
}

/// A BrownFi pair: swapped by the 3-argument `swap(out0, out1, to)` after the input is paid (op 2A).
pub fn brownfi(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::Bfi(_)))
}

/// A V2-family pool that cannot lend its output in a flash callback (BrownFi has none; the odd pairs refuse or redirect it).
pub fn no_flash(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::Bfi(_) | Port::V2o(_) | Port::V2p(_) | Port::V2t(_)))
}

/// A pool whose port only keeps shares of what the pool's own math takes and pays (a hook's learned forms, Pons, token
/// transfer rules): it never pays more than its ranges hold, so the engine's own cap of the pool stands (`Search::caps`).
pub fn shares_only(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::Tk(_) | Port::Ps(_) | Port::Ruled(..) | Port::Sim(_)) || kept_shares(&pt))
}

/// Hook forms that take fixed shares (or an LP fee) of the pool's own math at this state and pay nothing of their own
/// (not Rebate: it adds from its reserve; not Fobo: its raise rebuilds the ranges first; not Equator: it adds liquidity).
fn kept_shares(pt: &Port) -> bool {
    // (and four hooks ported from source, 11-17: Ravenhood, Coinbarrel, Stonk and IRL run the manager's own swap on the
    // input less a floored or ceiled share and keep a share of its output: no liquidity or payment of their own)
    // (and the generic hook kinds that leave the manager's swap as it is or keep a share of its output: no hook, a gate,
    // an output fee, a fee override, the oracle hook where it quotes at all; not the 1:1 WETH wrapper, which swaps nothing)
    matches!(pt, Port::Zia | Port::Statics(_) | Port::Nftx | Port::DynFee | Port::LaunchFee | Port::Sentry(..) | Port::Rv(_) | Port::Cb(_) | Port::Sk(_) | Port::Irl(_) | Port::Zc(_) | Port::Pg(_) | Port::H896(_))
        // (0x8aaee3e7 sets the LP fee from the swap's own size and a volatility word: never under its fee at no input,
        // so the fee-free curve at the spot rate bounds every size; its report, 11-19)
        || matches!(pt, Port::H8aa(_))
        || matches!(pt, Port::V4h(q) if matches!(q.kind, v4hooks::Kind::Plain | v4hooks::Kind::Gate(_) | v4hooks::Kind::Fee(_) | v4hooks::Kind::Bvcc(_) | v4hooks::Kind::Stable | v4hooks::Kind::Oracle))
}

/// The pool a port routes every swap to (an aggregator hook's external pool, MetricUniversalHook's Metric pool): where
/// that pool is ours too, every cycle through this one is the same cycle through it with a fee more (dominated).
pub fn routes_to(p: &Pool) -> Option<Address> {
    port(p).and_then(|pt| match &*pt {
        Port::Via(_, e, _) => Some(e.addr),
        Port::MetricHook(_, mp, ..) => Some(mp.addr),
        _ => None,
    })
}

/// A port that adds liquidity of its own inside the swap (Equator's just-in-time position): its ranges cap nothing.
pub fn adds_liquidity(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::Equator(..)))
}

/// A pool whose port keeps shares of the engine's own concentrated-liquidity math and nothing else (a V4 hook's learned
/// forms, Pons, transfer rules on a native V3 or V4 pool): that math's fee-free curve bounds it (`Search::bound_in`).
pub fn cl_shares(p: &Pool) -> bool {
    port(p).is_some_and(|pt| match &*pt {
        Port::Tk(_) | Port::Ps(_) => true,
        pt if kept_shares(pt) => true,
        Port::Ruled(inner, _) => matches!(&**inner, Port::Native(_)),
        _ => false,
    })
}

/// A pool priced under token transfer rules: its hops are paid from and to our executor (`exec::direct`).
pub fn is_ruled(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::Ruled(..) | Port::Sim(_)))
}

/// Algebra's dynamic fee once per pool per mirror (block); not kept if computing it touched unmirrored state.
fn afee(m: &Mirror, p: &Pool, q: &algebra::Params) -> Option<[u32; 2]> {
    if let Some(&f) = m.fees.borrow().get(&p.addr) {
        return f;
    }
    let f = algebra::fee(q, &S(m), &pool!(algebra, p));
    if !m.miss.get() {
        m.fees.borrow_mut().insert(p.addr, f);
    }
    f
}

/// A pool's `fee()` (a Slipstream pool: what its factory's fee module gives a swap at this state and second) once per
/// pool and mirror, as Algebra's; not kept if asking it touched unmirrored state.
fn pfee(m: &Mirror, a: Address) -> Option<u32> {
    if let Some(&f) = m.fees.borrow().get(&a) {
        return f.map(|f| f[0]);
    }
    let was = m.miss.replace(false);
    let f = view(m, a, crate::graph::sel("fee()").to_vec()).filter(|r| r.len() == 32 && r[..28].iter().all(|b| *b == 0)).map(|r| u32::from_be_bytes([r[28], r[29], r[30], r[31]]));
    if !m.miss.get() {
        m.fees.borrow_mut().insert(a, f.map(|f| [f, f]));
    }
    m.miss.set(was || m.miss.get());
    f
}

/// The LP fee a hook answers for a swap of its pool now, each way (`v4h_take::before_swap` called as the PoolManager
/// calls it, for our executor as the swapper): once per pool and mirror, as Algebra's fee; None for a direction with
/// no override now. Not kept where asking touched unmirrored state.
fn hfee(m: &Mirror, p: &Pool, q: &v4h_take::Params) -> [Option<u32>; 2] {
    // (the mirror's fee table is by address: a V4 pool by the first 20 bytes of its id; u32::MAX: no override)
    let (k, hp) = (Address::from_slice(&p.id.0[..20]), hpool!(v4h_take, p));
    let got = |f: [u32; 2]| f.map(|x| (x != u32::MAX).then_some(x));
    if let Some(&Some(f)) = m.fees.borrow().get(&k) {
        return got(f);
    }
    let was = m.miss.replace(false);
    let f = [true, false].map(|zf| {
        let (ok, r, _) = crate::quote::exec(m, p.addr, hp.address, &v4h_take::before_swap(q, &hp, crate::exec::executor(), zf, U256::from(1_000_000u32)), &[]);
        Some(r).filter(|_| ok).and_then(|r| v4h_take::override_of(&r)).unwrap_or(u32::MAX)
    });
    if !m.miss.get() {
        m.fees.borrow_mut().insert(k, Some(f));
    }
    m.miss.set(was || m.miss.get());
    got(f)
}

/// A PCS hook's LP fee for a swap of its dynamic-fee pool now, each way (`pcsinf::asks`): beforeSwap(sender, key, params,
/// hookData) called from the pool's manager, as the manager calls it, for our executor: Some(fee) an override, Some(None)
/// none (the stored fee), None the hook reverts. Once per pool and mirror, as `hfee`.
fn pcsfee(m: &Mirror, p: &Pool) -> [Option<Option<u32>>; 2] {
    // (in the mirror's fee table by the first 20 bytes of the id: u32::MAX no override, u32::MAX - 1 a revert)
    let k = Address::from_slice(&p.id.0[..20]);
    let got = |f: [u32; 2]| f.map(|x| if x == u32::MAX { Some(None) } else if x == u32::MAX - 1 { None } else { Some(Some(x)) });
    if let Some(&Some(f)) = m.fees.borrow().get(&k) {
        return got(f);
    }
    let (was, hook) = (m.miss.replace(false), Address::from_word(p.arg(0)));
    let w = |v: U256| B256::from(v);
    let a = |x: Address| w(U256::from_be_slice(x.as_slice()));
    let f = [true, false].map(|zf| {
        let limit = if zf { U256::from(4295128740u64) } else { U256::from_str_radix("1461446703485210103287273052203988822378723970341", 10).unwrap() };
        let mut d = crate::graph::sel("beforeSwap(address,(address,address,address,address,uint24,bytes32),(bool,int256,uint160),bytes)").to_vec();
        for x in [a(crate::exec::executor()), a(p.tokens[0]), a(p.tokens[1]), a(hook), a(p.addr), p.arg(1), p.arg(2), w(U256::from(zf as u8)), w(U256::ZERO.wrapping_sub(U256::from(1_000_000u32))), w(limit), w(U256::from(0x160u32)), B256::ZERO] {
            d.extend_from_slice(&x.0);
        }
        let (ok, r, _) = crate::quote::exec(m, p.addr, hook, &d, &[]);
        if ok { v4h_take::override_of(&r).unwrap_or(u32::MAX) } else { u32::MAX - 1 }
    });
    if !m.miss.get() {
        m.fees.borrow_mut().insert(k, Some(f));
    }
    m.miss.set(was || m.miss.get());
    got(f)
}

/// `hfee` for a hook whose fee depends on the amount (`v4h_take::each`): its answer for a swap of exactly x (the least unit
/// for the spot rate) in direction i; memoized per state and amount by `quote::exec`.
fn hfee_at(m: &Mirror, p: &Pool, q: &v4h_take::Params, i: usize, x: U256) -> [Option<u32>; 2] {
    let hp = hpool!(v4h_take, p);
    let (ok, r, _) = crate::quote::exec(m, p.addr, hp.address, &v4h_take::before_swap(q, &hp, crate::exec::executor(), i == 0, x.max(U256::from(1u8))), &[]);
    let mut f = [None; 2];
    f[i] = Some(r).filter(|_| ok).and_then(|r| v4h_take::override_of(&r));
    f
}

/// Uniswap V2-layout pair: reserves packed 112 + 112 + 32 bits in slot 8 + l (learned: forks add variables before them),
/// learned fee a/b on the input.
fn plain(m: &Mirror, p: &Pool, a: u64, b: u64, l: u8, zf: bool, x: U256) -> Option<U256> {
    let (ri, ro) = reserves(m, p, l, zf);
    let xin = x.checked_mul(U256::from(a))?;
    // a pair reverts on a zero output (INSUFFICIENT_OUTPUT_AMOUNT) and on one at or above its reserve (INSUFFICIENT_LIQUIDITY)
    xin.checked_mul(ro)?.checked_div(ri.checked_mul(U256::from(b))?.checked_add(xin)?).filter(|&y| !y.is_zero() && y < ro)
}

/// v4hooks keys a pool by its hook address, with the PoolManager as hub.
fn v4pool(p: &Pool) -> v4hooks::Pool {
    v4hooks::Pool { address: Address::from_word(p.arg(2)), hub: p.addr, id: p.id, tokens: p.tokens.clone() }
}

fn reserves(m: &Mirror, p: &Pool, l: u8, zf: bool) -> (U256, U256) {
    let w = m.read(p.addr, B256::from(U256::from(8u8.wrapping_add(l))));
    let mask = (U256::from(1u8) << 112usize) - U256::from(1u8);
    let (r0, r1) = (w & mask, (w >> 112usize) & mask);
    if zf { (r0, r1) } else { (r1, r0) }
}

/// A V4 pool's hook permission flags (the low 14 bits of the hook address). Ports written for one hook template that do
/// not check the hook themselves are tried only on hooks with exactly that template's flags (OmniHook 0x00cc, MyNewHook
/// 0x1080): otherwise they claim every pool and the right port is never asked (hook 0x89fc..d088, 2026-11-06).
fn hook_flags(p: &Pool) -> u16 {
    let h = Address::from_word(p.arg(2));
    u16::from_be_bytes([h.0[18], h.0[19]]) & 0x3fff
}

/// A pool's port as registered: its own model (`model`; else the engine's native math where the pool is of that kind),
/// under its tokens' transfer rules where the pool was learned with some (`Info::aux`). Native math alone is no port.
fn params(m: &Mirror, p: &Pool, f: &Info) -> Option<Port> {
    let inner = model(m, p, f).or_else(|| native_of(p, f))?;
    // Legacy serialized metadata can name a different model. Relearn this deployment from funded calls on restore.
    if matches!(inner, Port::Routed(_)) { return None; }
    if f.aux.0[0] == 0xa6 && matches!(p.fam, Fam::V2 | Fam::V3 | Fam::V4) {
        return Some(Port::Sim(Arc::new(inner)));
    }
    match unpack(p, f.aux) {
        Some(rules) => Some(Port::Ruled(Arc::new(inner), rules)),
        None => Some(inner).filter(|x| !matches!(x, Port::Native(_))),
    }
}

/// The engine's native math as a model to put transfer rules on: a V3 pool whose fee and layout were read, a V4 pool
/// whose hook cannot change a swap (`quote::learn1`'s conditions; such a pool is here only where that math alone is not
/// what our execution gets).
fn native_of(p: &Pool, f: &Info) -> Option<Port> {
    match p.fam {
        Fam::V3 if f.shape == 0 && f.fee.1 > 0 => Some(Port::Native(Info { native: true, port: false, ..*f })),
        Fam::V4 if p.args.len() > 2 => {
            let (fee, hook) = (crate::graph::wd(&p.arg(0).0, 0), U256::from_be_bytes(p.arg(2).0));
            (fee < U256::from(0x800000u32) && !hook.bit(7) && !hook.bit(3) && !hook.bit(2)).then(|| Port::Native(Info { native: true, port: false, ..*f }))
        }
        _ => None,
    }
}

fn model(m: &Mirror, p: &Pool, f: &Info) -> Option<Port> {
    let s = S(m);
    match p.fam {
        // a DeltaSwap pair first (its reserves are not the packed V2 layout), else the plain pair or the V2 port
        Fam::V2 if f.shape == 1 || f.shape == 2 => v2_odd(m, p).or_else(|| deltaswap::params(&s, &pool!(deltaswap, p)).map(Port::Ds)).or_else(|| if f.shape == 2 { Some(Port::Plain(f.fee.0, f.fee.1, f.lay)) } else { v2::params(&s, &pool!(v2, p)).map(Port::V2) }),
        Fam::V2 => v2_odd(m, p),
        // Camelot/Algebra pools; Integral 1.0, Ramses, Kyber Elastic and V1.9 clones go to v3forks (it also models the
        // reserve and fee settlement Integral 1.0 runs after the callback)
        Fam::V3 if !f.native => v3flat::params(&s, &pool!(v3flat, p))
            .map(Port::Vfl)
            .or_else(|| clpools::params(&s, &pool!(clpools, p))
            .filter(|q| matches!(clpools::kind_name(q).as_str(), "Pcs" | "Dromos" | "Phera"))
            .map(Port::Clp))
            .or_else(|| algebra::params(&s, &pool!(algebra, p), &|a| m.code(a)).filter(|q| !q.i10()).map(Port::Algebra))
            .or_else(|| v3forks::params(&s, &pool!(v3forks, p)).map(Port::V3f))
            .or_else(|| clpools::params(&s, &pool!(clpools, p)).map(Port::Clp)),
        Fam::Curve | Fam::Saddle => curve_stable::params(&s, &pool!(curve_stable, p)).map(Port::CurveS).or_else(|| curve_crypto::params(&s, &pool!(curve_crypto, p)).map(Port::CurveC)),
        Fam::Lb => lb::params(&s, &pool!(lb, p)).map(Port::Lb),
        Fam::BalV2 => balancer_v2::params(&s, &pool!(balancer_v2, p)).map(Port::Bal),
        Fam::Woofi => woofi::params(&s, &pool!(woofi, p)).map(Port::Woofi),
        Fam::Maverick => maverick::params(&s, &pool!(maverick, p)).map(Port::Mav),
        Fam::Dodo | Fam::Dodo1 => dodo::params(&s, &pool!(dodo, p)).map(Port::Dodo),
        Fam::Llamma => llamma::params(&s, &pool!(llamma, p)).map(Port::Llamma),
        Fam::Izi => izi::params(&s, &pool!(izi, p)).map(Port::Izi),
        Fam::Metric => metric::params(&s, &pool!(metric, p)).map(|mut q| {
            q.sender = crate::exec::executor();
            Port::Metric(q)
        }),
        Fam::Shark => {
            let (implementation, version, hash) = shark::clone_implementation(&m.code(p.addr)?)?;
            if m.code_hash(implementation)? != hash
                || !shark::libraries_match(version, &m.code(implementation)?, |a| m.code_hash(a))? { return None; }
            shark::params(&s, &pool!(shark, p)).filter(|q| q.ver == version).map(Port::Shark)
        }
        Fam::Psm3 => psm3::params(&s, &pool!(psm3, p)).map(Port::Psm3),
        Fam::Well => well::params(&s, &pool!(well, p)).map(Port::Well),
        Fam::Kyber => kyber::params(&s, &pool!(kyber, p)).map(Port::Kyber),
        Fam::Fluid => fluid::params(&s, &pool!(fluid, p)).map(Port::Fluid),
        Fam::Trident => trident::params(&s, &pool!(trident, p)).map(Port::Trident),
        Fam::Wombat => wombat::params(&s, &pool!(wombat, p)).map(Port::Wombat),
        Fam::Ekubo => p.args.first().and_then(|c| ekubo::params_cfg(&pool!(ekubo, p), *c)).map(Port::Ekubo),
        Fam::PcsCl | Fam::PcsBin => pcsinf::params(&s, &pool!(pcsinf, p)).map(Port::Pcs),
        Fam::Virtu => virtu::params(&s, &pool!(virtu, p)).map(Port::Virtu),
        Fam::BalV3 => balancer_v3::params(&s, &pool!(balancer_v3, p)).map(Port::Bal3),
        Fam::Dfx => dfx::params(&s, &pool!(dfx, p)).map(Port::Dfx),
        Fam::V4 if p.id == PEAK_ROUTED_V4 => {
            if !routed_v4_code(m) { return None; }
            v4h_2dbe141b::peak_params(&s, &hpool!(v4h_2dbe141b, p)).map(Port::Routed)
        }
        // hooked V4 pools that native math does not price; the hook may look at the swapper (our executor)
        Fam::V4 if !f.native && p.args.len() > 2 && !p.arg(2).is_zero() => {
            let (fee, ts) = (U256::from_be_bytes(p.arg(0).0).saturating_to::<u32>(), crate::graph::wd(&p.arg(1).0, 0).saturating_to::<i32>());
            // Pons first: its params accepts only the PonsV2MemeHook address
            v4h_pons::params(&s, &hpool!(v4h_pons, p))
                .map(Port::Ps)
                .or_else(|| v4h_73036032::params(&s, &hpool!(v4h_73036032, p)).map(Port::Tf))
                .or_else(|| v4h_incomemarket::params(&s, &hpool!(v4h_incomemarket, p)).map(Port::Inc))
                .or_else(|| v4h_ravenhood::params(&s, &hpool!(v4h_ravenhood, p)).map(Port::Rv))
                .or_else(|| v4h_coinbarrel::params(&s, &hpool!(v4h_coinbarrel, p)).map(Port::Cb))
                .or_else(|| v4h_binhook::params(&s, &hpool!(v4h_binhook, p)).map(Port::Bh))
                .or_else(|| v4h_stonk::params(&s, &hpool!(v4h_stonk, p)).map(Port::Sk))
                .or_else(|| v4h_irl::params(&s, &hpool!(v4h_irl, p)).map(Port::Irl))
                .or_else(|| v4h_ziacreator::params(&s, &hpool!(v4h_ziacreator, p)).map(Port::Zc))
                .or_else(|| v4h_qsimple::params(&s, &hpool!(v4h_qsimple, p)).map(Port::Qs))
                .or_else(|| v4h_pangea::params(&s, &hpool!(v4h_pangea, p)).map(Port::Pg))
                .or_else(|| v4h_5afd41ec::params(&s, &hpool!(v4h_5afd41ec, p)).map(Port::H5a))
                .or_else(|| v4h_896ef4e0::params(&s, &hpool!(v4h_896ef4e0, p)).map(Port::H896))
                .or_else(|| v4h_41bf1023::params(&s, &hpool!(v4h_41bf1023, p)).map(Port::H41b))
                .or_else(|| v4h_8aaee3e7::params(&s, &hpool!(v4h_8aaee3e7, p)).map(Port::H8aa))
                .or_else(|| {
                    v4h_flaunch::params(&s, &hpool!(v4h_flaunch, p)).map(|mut q| {
                        q.sender = crate::exec::executor();
                        Port::Fl(q)
                    })
                })
                .or_else(|| v4h_clanker::params(&s, &hpool!(v4h_clanker, p)).map(Port::Cl))
                .or_else(|| v4h_eulerswap::params(&s, &hpool!(v4h_eulerswap, p)).map(Port::Eu))
                .or_else(|| (hook_flags(p) == 0x00cc).then(|| v4h_omnihook::params(&s, &hpool!(v4h_omnihook, p))).flatten().map(Port::Om))
                .or_else(|| v4h_satsfun::params(&s, &hpool!(v4h_satsfun, p)).map(Port::Sf))
                .or_else(|| v4h_wraith::params(&s, &hpool!(v4h_wraith, p)).map(Port::Wr))
                .or_else(|| v4h_multistock::params(&s, &hpool!(v4h_multistock, p)).map(Port::Ms))
                .or_else(|| v4h_equo::params(&s, &hpool!(v4h_equo, p)).map(Port::Eq))
                .or_else(|| (hook_flags(p) == 0x1080).then(|| v4h_mynew::params(&s, &hpool!(v4h_mynew, p))).flatten().map(Port::Mn))
                .or_else(|| v4h_heptad::params(&s, &hpool!(v4h_heptad, p)).map(Port::Hp))
                .or_else(|| v4h_arby::params(&s, &hpool!(v4h_arby, p)).map(Port::Ar))
                .or_else(|| v4h_erc4626w::params(&s, &hpool!(v4h_erc4626w, p)).map(Port::E46))
                .or_else(|| v4h_doppler::params(&s, &hpool!(v4h_doppler, p)).map(Port::Dp))
                .or_else(|| agg(m, p))
                .or_else(|| zia_of(m, p))
                .or_else(|| statics_of(m, p))
                .or_else(|| nftx_of(m, p))
                .or_else(|| equator_of(m, p))
                .or_else(|| dynfee_of(m, p))
                .or_else(|| launchfee_of(m, p))
                .or_else(|| metric_hook_of(m, p))
                .or_else(|| rebate_of(m, p))
                .or_else(|| fobo_of(m, p))
                .or_else(|| sentry_of(m, p))
                .or_else(|| factory_of(m, p))
                .or_else(|| {
                    v4hooks::params_key(&s, &v4pool(p), fee, ts).map(|mut q| {
                        q.sender = crate::exec::executor();
                        Port::V4h(q)
                    })
                })
                // last, any other hook: what it adds to the PoolManager's own math is LEARNED from what the real swap pays
                // (revm), per direction, at sizes from a millionth of a token to a hundred: the stored LP fee, another LP
                // fee, a share of the input or of the output kept (`v4h_take::learned`); no hook is named or tabled
                .or_else(|| {
                    let fr = Info { native: false, port: false, ..*f };
                    let ours = |i: usize, j: usize, x: U256| quote(m, p, &fr, i, j, x);
                    let sz = |t: Address| -> Vec<U256> {
                        let d = dec_of(m, t);
                        (d.saturating_sub(6)..=d + 2).map(|e| U256::from(10u8).pow(U256::from(e))).collect()
                    };
                    let (s0, s1) = (sz(p.tokens[0]), sz(p.tokens[1]));
                    v4h_take::learned(&s, &hpool!(v4h_take, p), (fee, ts), &ours, [&s0, &s1]).map(Port::Tk)
                })
        }
        Fam::Grid => grid::params(&s, &pool!(grid, p)).map(Port::Grid),
        _ => None,
    }
}

/// Port registrations so far: what audited() says for a pool changes only when this does (Search::reprove follows it).
pub static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Ports, bad directions and the last registration sequence for each pool.
type Reg = (
    FxMap<(Address, B256), Arc<Port>>,
    FxSet<(Address, B256, u8, u8)>,
    FxMap<(Address, B256), u64>,
);

fn reg() -> &'static RwLock<Reg> {
    static R: OnceLock<RwLock<Reg>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// `GEN` as the tables stand (read under their lock: no change of them is under way).
pub fn version() -> u64 {
    let _r = reg().read();
    GEN.load(std::sync::atomic::Ordering::Acquire)
}

pub fn pool_version(pool: &Pool) -> Option<u64> {
    let registry = reg().read().ok()?;
    Some(registry.2.get(&(pool.addr, pool.id)).copied().unwrap_or(0))
}

/// A port call with the same miss semantics as a revm quote (None if it touched unmirrored state).
fn run<T>(m: &Mirror, p: &Pool, f: impl FnOnce() -> Option<T>) -> Option<T> {
    m.miss.set(false);
    let y = guarded(p, f);
    y.filter(|_| !m.miss.get())
}

/// The first pass's form of a pool (profitability.rs SwapSegments with proven bounds, native::segments): Some in both
/// directions puts the pool in the first pass. Only forms whose answer moves with nothing but the pool's own words and
/// what its port learned once (`state_only`), so that segments made when the pool last changed stay right until it
/// changes again (the first pass keeps them that long): native V3/V4; native math under token shares (`Ruled`); a hook's
/// learned shares at the stored LP fee (`Tk` without a fee the hook sets); Pancake and Ramses CL pools (`Clp`); packed
/// V2 pairs (`Plain`); and Liquidity Book pairs whose fee has settled (no swap within the decay period). A form whose
/// making reads the clock is left out too, and each port form is checked against its port's own quote before it is
/// given (`Segments::validated`). `segments_with(.., true)` gives the rest as well (fees a hook answers, Slipstream's
/// fee module, an LB fee still decaying): right on this block only, to be made again on every block. The share forms
/// of hooks (ported here and in their crates: each crate's `shares`) are made either way; the gate passes them once lifted.
#[allow(dead_code)] // (the first pass will call it)
pub fn segments(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize) -> Option<crate::native::segments::Segments> {
    segments_with(m, p, f, i, j, false)
}

/// The gate of `segments` (true): only forms that read nothing outside their pool's own words (`state_only`). Lifted
/// (false) once the first pass makes a pool's segments again whenever any word their making read has changed: every
/// form's reads go through the mirror it is given, so that read set is complete. Forms whose making reads the clock
/// stay out either way (`segments_with`).
pub static OWN_WORDS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub fn segments_with(m: &Mirror, p: &Pool, f: &Info, i: usize, j: usize, each_block: bool) -> Option<crate::native::segments::Segments> {
    // (as every port call: its read budget set and its panics caught, the native walk's too; a port's reads outside
    // one panic at once)
    if f.native {
        return guarded(p, || crate::quote::cl_segments(m, p, f, i < j, None));
    }
    let pt = port(p)?;
    if !each_block && OWN_WORDS.load(Ordering::Relaxed) && !state_only(m, p, &pt, i) {
        return None;
    }
    let (z, clock) = crate::quote::clocked(|| run(m, p, || form(m, p, f, &pt, i, j)));
    // (a read of the clock makes them right on this second only; an LB pair whose fee has settled reads it, and its
    // fee no longer moves with it)
    z.filter(|_| each_block || clock == 0 || settled(m, p, &pt))
}

/// An LB pair whose fee no longer moves with the clock (`lb::segments::settled`).
fn settled(m: &Mirror, p: &Pool, pt: &Port) -> bool {
    matches!(pt, Port::Lb(q) if guarded(p, || Some(lb::segments::settled(q, &S(m), &pool!(lb, p)))) == Some(true))
}

/// Whether a port's form reads nothing but its pool's own words and what the port learned once (`segments`).
fn state_only(m: &Mirror, p: &Pool, pt: &Port, i: usize) -> bool {
    match pt {
        // (slot0, liquidity, bitmap and ticks of the pool; the flat fee learned once)
        Port::Vfl(_) => true,
        Port::Ruled(inner, _) => matches!(&**inner, Port::Native(_) | Port::Plain(..)),
        Port::Tk(q) => q.dir.get(i).copied().flatten().is_some_and(|d| d.lp.is_none()),
        // (the pool's own layout and fee word, and the output token's balance, which only its pool's own transfers lower)
        Port::V3f(q) => matches!(v3forks::kind_name(q).split(' ').next(), Some("Ramses" | "Solidly" | "RamsesV2" | "Uni")),
        Port::Clp(q) => matches!(clpools::kind_name(q).as_str(), "Pcs" | "Rams"),
        // (the manager's pause flag and the pool's state in it; not where a hook answers the LP fee)
        Port::Pcs(q) => !pcsinf::asks(q),
        Port::Plain(..) => true,
        // (Giga Classic and Graduation LP pairs: their reserve and fee words; not a Pair 0.8.19, whose fee is its factory's)
        Port::V2o(q) => v2odd::own_words(q),
        // (the Core's words of the pool: its state, bitmaps and ticks)
        Port::Ekubo(_) => true,
        Port::Lb(_) => settled(m, p, pt),
        // (hooks whose cut is fixed at registration or in the port: their quotes read the PoolManager's words alone)
        Port::Ps(_) | Port::Inc(_) | Port::Pg(_) => true,
        Port::V4h(q) => matches!(q.kind, v4hooks::Kind::Plain),
        _ => false,
    }
}

/// A port's form, checked against its own quote (`Segments::validated`). A Liquidity Book pair's is kept (`LB_FORMS`).
fn form(m: &Mirror, p: &Pool, f: &Info, pt: &Port, i: usize, j: usize) -> Option<crate::native::segments::Segments> {
    let make = || segments_of(m, p, f, pt, i, j)?.validated(|x| swap(m, p, pt, i, j, x));
    let Port::Lb(q) = pt else { return make() };
    // (on the replica's words alone: none put on this mirror by an override or a fetch)
    let key = lb::segments::fee_key(q, &S(m), &pool!(lb, p)).filter(|_| m.sov.borrow().is_empty() && m.got.borrow().is_empty() && !m.miss.get());
    let Some(key) = key.map(|k| (m.graph().contract_gen(p.addr), k)) else { return make() };
    if let Some((z, rd)) = LB_FORMS.read().ok().and_then(|c| c.get(&(p.addr, i)).filter(|e| e.0 == key).map(|e| (e.1.clone(), e.2.clone()))) {
        // (the words its making read, for the caller's log: a later write to one marks the pool changed)
        if let Some(l) = m.log.borrow_mut().as_mut() {
            l.extend(rd.iter().copied());
        }
        return z;
    }
    let f0 = m.fails.get();
    let (z, mut rd) = crate::quote::logged(m, make);
    if !m.miss.get() && m.fails.get() == f0 && let Ok(mut c) = LB_FORMS.write() {
        (rd.sort_unstable(), rd.dedup());
        if c.len() >= 4096 {
            c.clear();
        }
        c.insert((p.addr, i), (key, z.clone(), rd));
    }
    z
}

/// `form`'s answers for Liquidity Book pairs, by pair and input token, with what they were made of: the pair's words as
/// the replica holds them (`Graph::contract_gen`: every write that moves one counts) and all the pair's quotes take of
/// the clock (`lb::segments::fee_key`); and the words the making read. A pair whose fee still decays is asked every block
/// (`segments_with(.., true)`, pass 1's clock pools: 0.2-0.5k bins, 10+ ms a build, 2026-11-25) though its answer moves
/// only when one of its words does or at most twice after its last swap: while neither, the answer kept is the answer.
#[allow(clippy::type_complexity)]
static LB_FORMS: std::sync::LazyLock<RwLock<FxMap<(Address, usize), (((u64, u64), U256), Option<crate::native::segments::Segments>, Vec<(Address, B256, B256)>)>>> = std::sync::LazyLock::new(Default::default);

/// A share form: the walk at LP fee `lp` (None: stored) between the input parts and the output parts (each num / den,
/// rounded on its own), cut where the port's own quote stops filling (`fills`).
fn hooked(m: &Mirror, p: &Pool, f: &Info, zf: bool, (lp, tin, tout): (Option<u32>, Vec<(u64, u64)>, Vec<(u64, u64)>), jit: Option<(i128, i32, i32)>, fills: impl Fn(U256) -> bool) -> Option<crate::native::segments::Segments> {
    let part = |v: &[(u64, u64)]| v.iter().map(|&(n, d)| if d == 0 { 0.0 } else { n as f64 / d as f64 }).sum::<f64>();
    crate::quote::cl_segments_jit(m, p, f, zf, lp, jit)?.kept_n(part(&tin), part(&tout), tin.len(), tout.len())?.trim(fills)
}

fn segments_of(m: &Mirror, p: &Pool, f: &Info, pt: &Port, i: usize, j: usize) -> Option<crate::native::segments::Segments> {
    let zf = i < j;
    let fills = |x: U256| swap(m, p, pt, i, j, x).is_some();
    let max112 = (U256::from(1u8) << 112usize) - U256::from(1u8);
    let hook = Address::from_word(p.arg(2));
    let lp = || ((crate::quote::v4_slot0(m, p) >> 208usize) & U256::from(0xff_ffffu32)).to::<u32>();
    let mapped = |slot: u8| U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(slot)).0].concat()).0);
    let num = |v: U256| v.saturating_to::<u64>();
    match pt {
        // (V3's walk at fee 0 in the clone's layout, ports/v3flat/tests/segments.rs; the ETH every swap carries is no rate
        // but a fixed cost of the hop, `flat_fee`: a cycle's cost must add it)
        Port::Vfl(q) => {
            let v = v3flat::native_view(q, &S(m), &pool!(v3flat, p))?;
            crate::quote::cl_layout(m, p, v.s0, v.liq, v.ticks, v.bm, 0, v.ts, |c| crate::native::segments::segments(c, zf, 10_000))?.trim(fills)
        }
        Port::Ruled(inner, rules) => {
            let [a, b, c] = rules.get(i).copied().flatten()?;
            let sh = (None, vec![((a & 0x7f_ffff) as u64, 1_000_000)], vec![((b & 0x7f_ffff) as u64, 1_000_000)]);
            let z = match &**inner {
                Port::Native(fi) => hooked(m, p, fi, zf, sh, None, fills)?,
                // (the pair's own form under the token's shares)
                other => segments_of(m, p, f, other, i, j)?.kept_n(sh.1[0].0 as f64 / 1e6, sh.2[0].0 as f64 / 1e6, 1, 1)?.trim(fills)?,
            };
            match c {
                0 => Some(z),
                // (a cap on our payment cuts the input; one on the pool's payment is left to the second pass)
                c if c >> 31 == 0 => z.upto(crate::search::fl(U256::from(c & 0xff_ffff) << ((c >> 24) & 0x7f) as usize)),
                _ => None,
            }
        }
        // (PancakeSwap Infinity, ports/pcsinf/tests/segments.rs: a CL pool's V4 math in the manager's pool state at the fee
        // `swap` charges (a hook's LP fee asked once per state: right on this block only, so read as the clock), its int128
        // deltas keeping input and output under 2^127; a bin pool's bins, an affine piece each, `pcsinf::bin_pieces`)
        Port::Pcs(q) => {
            let (pl, now) = (pool!(pcsinf, p), pcsinf::asks(q).then(|| (crate::quote::clock_read(), pcsfee(m, p)).1));
            let Some(v) = pcsinf::native_view(q, &S(m), &pl, zf, now) else {
                let (ps, complete) = pcsinf::bin_pieces(q, &S(m), &pl, zf)?;
                let ps: Vec<_> = ps.into_iter().map(|(input, output, [width, r, c, dy, bound])| crate::native::segments::Piece { input, output, width, p: r, q: c, dy, bound }).collect();
                return crate::native::segments::assemble(&ps, complete, true)?.trim(fills);
            };
            let lim = crate::search::fdn((U256::from(1u8) << 127usize) - U256::from(1u8));
            let z = crate::quote::cl_layout(m, p, v.s0, v.liq, v.ticks, v.bm, v.fee, v.ts, |c| crate::native::segments::segments(c, zf, 10_000))?;
            if z.cap > lim { z.upto(lim)? } else { z }.upto_out(lim)?.trim_drained(fills)
        }
        Port::Tk(q) if !v4h_take::each(q, i) => {
            let d = q.dir[i]?;
            let lp = if d.lp.is_some() { Some(hfee(m, p, q)[i]?) } else { None };
            hooked(m, p, f, zf, (lp, vec![d.tin], vec![d.tout]), None, fills)
        }
        // (Algebra V1.9 / V1.0: V3's walk on its tick table; Integral: its linked tick list, `algebra::integral_ranges`; at the
        // adaptive fee of this second, the DataStorageOperator's or the plugin's: right on this block only, read as the
        // clock (its memo may have answered without a read))
        Port::Algebra(q) => {
            crate::quote::clock_read();
            let (pl, fee) = (pool!(algebra, p), afee(m, p, q)?);
            let Some(v) = algebra::native_view(q, &S(m), &pl, i, j, fee) else {
                let (rs, complete, rest, fee) = algebra::integral_ranges(q, &S(m), &pl, i, j, fee)?;
                let rs: Vec<_> = rs.iter().map(|r| crate::native::segments::Range { from: r[0], to: r[1], liq: r[2], input: r[3], output: r[4] }).collect();
                return crate::native::segments::from_ranges(&rs, zf, fee, complete, rest.is_zero())?.trim(fills);
            };
            crate::quote::cl_layout(m, p, v.s0, v.liq, v.ticks, v.bm, v.fee, v.ts, |c| crate::native::segments::segments(c, zf, 10_000))?.trim(fills)
        }
        // (V3 forks, ports/v3forks/tests/segments.rs: V3's walk in each Uniswap-shaped layout and V1.9's, the output capped at
        // what the pool holds; Integral 1.0 along its tick list to its first limit order, every anchor asked of the port (its
        // reserve settlement's refusals not shown to be a prefix of the inputs); fees a module or hook answers (Velo, Slip) and
        // the adaptive ones (V19, Alg) right on this block only)
        Port::V3f(q) => {
            let pl = pool!(v3forks, p);
            if matches!(v3forks::kind_name(q).as_str(), "Velo" | "Slip") {
                crate::quote::clock_read();
            }
            let Some(v) = v3forks::native_view(q, &S(m), &pl, zf) else {
                let (rs, complete, rest, fee, held) = v3forks::alg_ranges(q, &S(m), &pl, zf)?;
                let rs: Vec<_> = rs.iter().map(|r| crate::native::segments::Range { from: r[0], to: r[1], liq: r[2], input: r[3], output: r[4] }).collect();
                return crate::native::segments::from_ranges(&rs, zf, fee, complete, rest.is_zero())?.upto_out(crate::search::fdn(held))?.trim(fills)?.checked(fills);
            };
            let z = crate::quote::cl_layout(m, p, v.s0, v.liq, v.ticks, v.bm, v.fee, v.ts, |c| crate::native::segments::segments(c, zf, 10_000))?;
            z.upto_out(crate::search::fdn(v.held))?.trim(fills)
        }
        // (V3 math in its own layout; the output capped at what the pool holds of the output token, as its transfer is)
        Port::Clp(q) => {
            let v = clpools::native_view(q, &S(m), &pool!(clpools, p), zf)?;
            let z = crate::quote::cl_layout(m, p, v.s0, v.liq, v.ticks, v.bm, v.fee, v.ts, |c| crate::native::segments::segments(c, zf, 10_000))?;
            // (and only as far as the port's own quote fills: a crossing its pool's bookkeeping refuses ends them; every
            // crossing below the cap is then asked of the port too, its refusals not shown to be a prefix of the inputs)
            z.upto_out(crate::search::fdn(v.held))?.trim(fills)?.checked(fills)
        }
        // (Ekubo, concentrated or stableswap: a piece per step of its own walk in the Core's price format, `ekubo::swap_pieces`)
        Port::Ekubo(q) => {
            let (ps, complete, closed) = ekubo::swap_pieces(q, &S(m), &pool!(ekubo, p), i, j)?;
            let ps: Vec<_> = ps.into_iter().map(|(input, output, [width, r, c, dy, bound])| crate::native::segments::Piece { input, output, width, p: r, q: c, dy, bound }).collect();
            crate::native::segments::assemble(&ps, complete, closed)?.trim(fills)
        }
        // (a packed UniswapV2-layout pair at the fee its quote reads: one segment to UniswapV2's uint112 reserve cap)
        Port::Plain(a, b, l) => {
            let (ri, ro) = reserves(m, p, *l, zf);
            crate::native::segments::constant_product(ri, ro, *a, *b, max112)?.trim(fills)
        }
        // the hooks ported from source (each crate's `shares`: what its `quote` keeps)
        Port::Ps(q) => hooked(m, p, f, zf, v4h_pons::shares(q, &S(m), &hpool!(v4h_pons, p), i)?, None, fills),
        Port::Zc(q) => hooked(m, p, f, zf, v4h_ziacreator::shares(q, &S(m), &hpool!(v4h_ziacreator, p), i)?, None, fills),
        Port::Pg(q) => hooked(m, p, f, zf, v4h_pangea::shares(q, &S(m), &hpool!(v4h_pangea, p), i)?, None, fills),
        Port::Inc(q) => hooked(m, p, f, zf, v4h_incomemarket::shares(q, &S(m), &hpool!(v4h_incomemarket, p), i)?, None, fills),
        Port::Rv(q) => hooked(m, p, f, zf, v4h_ravenhood::shares(q, &S(m), &hpool!(v4h_ravenhood, p), i)?, None, fills),
        Port::Cb(q) => hooked(m, p, f, zf, v4h_coinbarrel::shares(q, &S(m), &hpool!(v4h_coinbarrel, p), i)?, None, fills),
        Port::Sk(q) => hooked(m, p, f, zf, v4h_stonk::shares(q, &S(m), &hpool!(v4h_stonk, p), i)?, None, fills),
        Port::Irl(q) => hooked(m, p, f, zf, v4h_irl::shares(q, &S(m), &hpool!(v4h_irl, p), i)?, None, fills),
        Port::H896(q) => hooked(m, p, f, zf, v4h_896ef4e0::shares(q, &S(m), &hpool!(v4h_896ef4e0, p), i)?, None, fills),
        Port::V4h(q) => match v4hooks::wrap_cap(q, &S(m), &v4pool(p), i) {
            // (a WETH hook wraps 1:1: one segment of rate 1 to what the PoolManager holds of the output)
            Some(cap) => crate::native::segments::affine(1.0, cap)?.trim(fills),
            None => hooked(m, p, f, zf, v4hooks::shares(q, &S(m), &v4pool(p), i)?, None, fills),
        },
        // the hooks ported here (each as its function above reads it)
        Port::Zia => {
            let w = m.read(hook, B256::from(mapped(0)));
            let (l, bps) = ((w & U256::from(0xff_ffffu32)).to::<u32>(), num((w >> 24usize) & U256::from(0xffffu32)));
            (!((w >> 40usize) & U256::from(0xffu32)).is_zero() && l <= 1_000_000).then_some(())?;
            hooked(m, p, f, zf, (Some(l), vec![(bps, 10_000)], vec![]), None, fills)
        }
        Port::DynFee => {
            let c = m.read(hook, B256::from(mapped(3)));
            let g = |sh: usize, bits: usize| ((c >> sh) & ((U256::from(1u8) << bits) - U256::from(1u8))).to::<u64>();
            crate::quote::clock_read();
            let l = if g(120, 24) > 0 && m.ctx.ts <= g(144, 40) { g(120, 24) } else { g(72, 24) };
            (l != 0 && l <= 1_000_000).then_some(())?;
            hooked(m, p, f, zf, (Some(l as u32), vec![], vec![(g(0, 24), 1_000_000)]), None, fills)
        }
        Port::LaunchFee => {
            let base = mapped(4);
            let out = if m.read(hook, B256::from(base)).is_zero() { vec![] } else { vec![(100, 10_000), (num(m.read(hook, B256::from(base + U256::from(3u8)))), 10_000)] };
            hooked(m, p, f, zf, (Some(lp()), vec![], out), None, fills)
        }
        Port::Nftx => {
            let at = |d: Vec<u8>| view(m, hook, d).map(|r| U256::from_be_slice(&r[..32]));
            let l = at(nftx_fee_call(p))?.saturating_to::<u32>();
            let (fee, ben) = (at(crate::graph::sel("ammFee()").to_vec())?, at(crate::graph::sel("ammBeneficiary()").to_vec())?);
            (l <= 1_000_000).then_some(())?;
            hooked(m, p, f, zf, (Some(l), vec![], if fee.is_zero() || ben.is_zero() { vec![] } else { vec![(num(fee), 1_000_000)] }), None, fills)
        }
        Port::Statics(d) => {
            let at = |slot: u64, add: u64| B256::from(U256::from_be_bytes(alloy_primitives::keccak256([p.id.0, B256::from(U256::from(slot)).0].concat()).0) + U256::from(add));
            let blocked = view(m, *d, [&crate::graph::sel("protocolPoolSwapsBlocked(bytes32)")[..], &p.id.0].concat())?;
            if ((m.read(hook, at(3, 2)) >> 160usize) & U256::from(0xffu8)).is_zero() || !(m.read(hook, at(9, 0)) & U256::from(0xffu8)).is_zero() || !U256::from_be_slice(&blocked[..32]).is_zero() {
                return None;
            }
            let r = m.read(hook, at(4, 0));
            let r = if ((r >> 32usize) & U256::from(0xffu8)).is_zero() { m.read(hook, B256::ZERO) } else { r };
            hooked(m, p, f, zf, (Some(lp()), vec![(num(r & U256::from(0xffffu32)), 1_000_000)], vec![(num((r >> 16usize) & U256::from(0xffffu32)), 1_000_000)]), None, fills)
        }
        Port::Sentry(c, a) => {
            let own = B256::from(U256::from_be_slice(crate::exec::owner().as_slice())).0;
            let w = |to: Address, sig: &str, args: &[[u8; 32]]| view(m, to, [&crate::graph::sel(sig)[..], &args.concat()].concat()).filter(|r| r.len() >= 32).map(|r| U256::from_be_slice(&r[..32]));
            let mut fee = w(hook, "currentFee(bytes32)", &[p.id.0])?.saturating_to::<u32>();
            if fee != c[3] {
                crate::quote::clock_read();
                if !w(hook, "launchWhitelist(bytes32,address)", &[p.id.0, own])?.is_zero() && (w(hook, "baseIsCurrency0(bytes32)", &[p.id.0])?.is_zero() != zf) {
                    fee = c[3];
                }
            }
            let weth_in = p.tokens[if zf { 0 } else { 1 }] == a[0];
            let locked = !weth_in && c[2] > 0 && !w(a[1], "migrationLocked(address)", &[own]).unwrap_or_default().is_zero() && {
                crate::quote::clock_read();
                w(a[1], "unlockTime()", &[]).is_some_and(|t| U256::from(m.ctx.ts) < t)
            };
            let (pre, post) = if weth_in { (c[0], c[1]) } else { (c[1], c[0]) };
            let sh = if locked { (Some(0), vec![], vec![(c[2] as u64, 1_000_000)]) } else { (Some(0), vec![(fee as u64 * pre as u64, 10_000_000_000)], vec![(fee as u64 * post as u64, 10_000_000_000)]) };
            hooked(m, p, f, zf, sh, None, fills)
        }
        Port::Equator(c, t) => hooked(m, p, f, zf, (None, vec![], vec![]), Some((equator_l(m, p, c)?.saturating_to::<i128>(), t[0], t[1])), fills),
        // (RebateHook, as `rebate` reads it: a buy pays ceil parts of its input and the pool fee on the rest, its output
        // gaining min(floor(out rebateBps / 1e4), the reserve); a sell pays the rebate share and the pool fee of its input
        // and ceil parts of its output. A snipe tax is a fee moving with the clock: read so, the form is per block)
        Port::Rebate => {
            let w = |sig: &str, args: &[B256]| view(m, hook, [&crate::graph::sel(sig)[..], &args.concat()].concat()).filter(|r| r.len() >= 32);
            let c = w("pools(bytes32)", &[p.id])?;
            let word = |k: usize| U256::from_be_slice(&c[32 * k..32 * k + 32]);
            if c.len() < 32 * 9 || word(6).is_zero() {
                return None;
            }
            let (rb, yb, pb) = (num(word(1)), num(word(2)), num(word(3)));
            if zf {
                let until = word(8);
                let sb = if until.is_zero() || until <= U256::from(m.ctx.ts) {
                    0
                } else {
                    crate::quote::clock_read();
                    let sb = num(U256::from_be_slice(&w("snipeTaxBps(bytes32)", &[p.id])?[..32]));
                    let own = B256::from(U256::from_be_slice(crate::exec::owner().as_slice()));
                    if num(U256::from_be_slice(&w("snipeExempt(bytes32,address)", &[p.id, own])?[..32])) != 0 { 0 } else { sb.min(10_000u64.checked_sub(pb + yb + 100)?) }
                };
                let rest = 10_000u64.checked_sub(pb + yb + sb)?;
                let reserve = U256::from_be_slice(&w("reserve(bytes32)", &[p.id])?[..32]);
                // (the parts: platform, payout, snipe tax, the pool fee on what they leave; one unit more as the pool
                // fee's base is itself rounded: the empty part)
                let tin = vec![(pb, 10_000), (yb, 10_000), (sb, 10_000), (30 * rest, 100_000_000), (0, 0)];
                hooked(m, p, f, zf, (Some(lp()), tin, vec![]), None, |_| true)?.rebated(rb as f64 / 1e4, crate::search::fdn(reserve))?.trim(fills)
            } else {
                let tin = vec![(rb, 10_000), (30 * 10_000u64.checked_sub(rb)?, 100_000_000), (0, 0)];
                hooked(m, p, f, zf, (Some(lp()), tin, vec![(pb, 10_000), (yb, 10_000)]), None, fills)
            }
        }
        // (an aggregator hook: its external pool's own form, less the protocol fee's share of the output, as `via_fee`)
        Port::Via(inner, e, mult) => {
            let pf = (crate::quote::v4_slot0(m, p) >> 184usize).as_limbs()[0] as u32 & 0xffffff;
            let pr = if zf { pf & 0xfff } else { pf >> 12 } * mult;
            let jar = || {
                let addr = |a: Address, sig: &str| view(m, a, crate::graph::sel(sig).to_vec()).map(|r| Address::from_slice(&r[12..32])).unwrap_or_default();
                let mut jar = Address::from_word(B256::from(m.read(hook, B256::ZERO)));
                if jar.is_zero() {
                    jar = addr(addr(p.addr, "protocolFeeController()"), "TOKEN_JAR()");
                }
                !jar.is_zero()
            };
            let z = match &**inner {
                Port::Native(fi) => crate::quote::cl_segments_jit(m, e, fi, zf, None, None)?,
                other => segments_of(m, e, &Info::default(), other, i, j)?,
            };
            z.kept_n(0.0, if pr == 0 || !jar() { 0.0 } else { pr as f64 / 1e6 }, 0, 1)?.trim(fills)
        }
        // (the v2 port's volatile pairs, `v2::form`: the Uniswap form, or a fee-free curve behind floored parts of the input)
        Port::V2(q) => {
            let (ri, ro, a, b, tin) = v2::form(q, &S(m), &pool!(v2, p), i, j)?;
            let part = tin.iter().map(|&(n, d)| n as f64 / d as f64).sum::<f64>();
            crate::native::segments::constant_product(ri, ro, a, b, max112)?.kept_n(part, 0.0, tin.len(), 0)?.trim(fills)
        }
        // (v2odd's pools a contract trades, `v2odd::form`: Giga Classic, Pair 0.8.19, Graduation LP; to the input reserve
        // their checks let through, the rest of their refusals left to the port)
        Port::V2o(q) => {
            let (ri, ro, a, b, tin, max) = v2odd::form(q, &S(m), &pool!(v2odd, p), i, j)?;
            let part = tin.iter().map(|&(n, d)| n as f64 / d as f64).sum::<f64>();
            crate::native::segments::constant_product(ri, ro, a, b, max)?.kept_n(part, 0.0, tin.len(), 0)?.trim(fills)
        }
        // (ReisaPair, `v2pairs2::form`: the fee-free x*y curve between the quote leg's tax and fee, to the gross output
        // its fee notes take; its other caps left to the port; a VolatilePool has none: its fee is a view of the amounts)
        Port::V2p(q) => {
            let (ri, ro, tin, tout, room) = v2pairs2::form(q, &S(m), &pool!(v2pairs2, p), i, j)?;
            let part = |v: &[(u64, u64)]| v.iter().map(|&(n, d)| n as f64 / d as f64).sum::<f64>();
            let z = crate::native::segments::constant_product(ri, ro, 1, 1, max112)?.kept_n(part(&tin), part(&tout), tin.len(), tout.len())?;
            match room {
                Some(c) => z.upto_out(crate::search::fdn(c))?,
                None => z,
            }
            .trim(fills)
        }
        // (Solidly-style volatile pools of factory 0xfa5429ae with their tokens' rules, `v2tax::form`: to a packed
        // token's room, the rules' refusals left to the port)
        Port::V2t(q) => {
            let (ri, ro, tin, room) = v2tax_ae92bfb3::form(q, &S(m), &pool!(v2tax_ae92bfb3, p), i, j)?;
            let part = tin.iter().map(|&(n, d)| n as f64 / d as f64).sum::<f64>();
            let z = crate::native::segments::constant_product(ri, ro, 1, 1, max112)?.kept_n(part, 0.0, tin.len(), 0)?;
            match room {
                Some(r) => z.upto_out(crate::search::fdn(r))?,
                None => z,
            }
            .trim(fills)
        }
        // (Balancer V3 equal-weight and virtual-balance pools: one constant-product segment, `balancer_v3::form`, to
        // a virtual pool's live balance; the Vault's other refusals left to the port)
        Port::Bal3(q) => {
            let fm = balancer_v3::form::form(q, &S(m), &pool!(balancer_v3, p), i, j)?;
            let seg = crate::native::segments::SwapSegment { input_start: 0.0, input_end: fm.cap, output_start: 0.0, p: fm.p, q: fm.q };
            let int = |x: f64| if x < 3.4e38 { U256::from(x as u128) } else { U256::MAX };
            let z = crate::native::segments::Segments::assembled(vec![seg], vec![(int(fm.cap), int(fm.p * fm.cap / (1.0 + fm.q * fm.cap)))], false, vec![[0.0, fm.p, fm.bound, 1.0]])?;
            match fm.out_cap {
                Some(c) => z.upto_out(c)?,
                None => z,
            }
            .trim(fills)
        }
        // (a hook that swaps the whole input on a hookless pool of its pair, `v4h_2dbe141b::route_pool`: that pool's own
        // V4 form, cut where the hook's quote stops filling: the route pool's depth, a circuit breaker's tick limit; the
        // breakers read the clock: per block)
        Port::Routed(q) => {
            let (id, ts) = v4h_2dbe141b::route_pool(q, &S(m), &hpool!(v4h_2dbe141b, p), i, j)?;
            let e = Pool { fam: Fam::V4, addr: p.addr, hub: p.hub, id, tokens: p.tokens.clone(), args: vec![B256::ZERO, B256::from(U256::from(ts as u32)), B256::ZERO], born: p.born };
            crate::quote::cl_segments_jit(m, &e, &Info::default(), zf, None, None)?.trim(fills)
        }
        // (TideFi's ladder through its aggregator hook: an affine segment per trade step, `v4h_73036032::segments`; its
        // prices expire against the clock: per block)
        Port::Tf(q) => {
            let (segs, ends, complete, at) = v4h_73036032::segments(q, &S(m), &hpool!(v4h_73036032, p), i, j)?;
            let segs = segs.iter().map(|s| crate::native::segments::SwapSegment { input_start: s[0], input_end: s[1], output_start: s[2], p: s[3], q: s[4] }).collect();
            crate::native::segments::Segments::assembled(segs, ends, complete, at)?.trim(fills)
        }
        // (BinHookV2: an affine segment per bin at that bin's fee, ports/v4h-binhook/src/segments.rs, the protocol fee's
        // share of the output; its fee's volatility reads the clock: per block)
        Port::Bh(q) => {
            let (segs, ends, complete, at, pr) = v4h_binhook::segments::segments(q, &S(m), &hpool!(v4h_binhook, p), i, j)?;
            let segs = segs.iter().map(|s| crate::native::segments::SwapSegment { input_start: s[0], input_end: s[1], output_start: s[2], p: s[3], q: s[4] }).collect();
            crate::native::segments::Segments::assembled(segs, ends, complete, at)?.kept_n(0.0, pr as f64 / 1e6, 0, 1)?.trim(fills)
        }
        // (Liquidity Book v2.1 / v2.2: an affine segment per bin, ports/lb/src/segments.rs, in the engine's layout)
        Port::Lb(q) => {
            let z = lb::segments::segments(q, &S(m), &pool!(lb, p), i, j)?;
            let segs = z.segs.iter().map(|s| crate::native::segments::SwapSegment { input_start: s.input_start, input_end: s.input_end, output_start: s.output_start, p: s.p, q: s.q }).collect();
            crate::native::segments::Segments::assembled(segs, z.ends.clone(), z.complete, z.at().to_vec())?.trim(fills)
        }
        // (Metric: the closed reading's segments, mode 1 only; behind the gates of `segments_with`: outside words and the clock)
        Port::Metric(q) => metric_segments(m, p, q, i, j),
        _ => None,
    }
}

// (`segments`' port forms against their ports' quotes)
#[cfg(test)]
#[path = "ports_forms.rs"]
mod forms_tests;

/// Whether a ported pool's output is provably concave in its input (M2-PROOF.md, A2's table): its fee is fixed or rises
/// within a swap. Not shown to be: Curve NG (off-peg fee) and crypto (mid/out fee), Metric, Well, V4 hooks, Fluid, Wombat,
/// Virtu, Grid; and not concave in some states: Algebra and V3 forks (a limit order pays half the fee; Elastic's steps
/// restart above the last rate), LB (the fee falls toward its reference bin), Llamma (its fee is recomputed per band).
/// Every port is classed by name: a new one is not concave until shown to be (a default arm had classed Grid and ten
/// hook ports concave, review 2026-11-10).
pub fn concave(p: &Pool) -> bool {
    port(p).is_some_and(|pt| concave_of(&pt))
}

fn concave_of(pt: &Port) -> bool {
    match pt {
        Port::Bfi(q) => !q.external_spot,
        Port::CurveS(q) => q.family() != "ng",
        Port::Cl(q) => !q.dynamic(),
        Port::Plain(..) | Port::V2(_) | Port::Bal(_) | Port::Woofi(_) | Port::Mav(_) | Port::Dodo(_) | Port::Izi(_) | Port::Psm3(_) | Port::Kyber(_) | Port::Trident(_) | Port::Ekubo(_) | Port::Pcs(_) | Port::Ps(_) | Port::V2o(_) | Port::Inc(_) | Port::Vfl(_) => true,
        // (concave by their ports' reports: CL pools charging one fee a swap; TideFi's tiers whose bids only fall and asks
        // only rise, up to per-chunk rounding: line bounds instead left every cycle through them unpruned, 478k search
        // steps a minute through one pool, 11-17)
        Port::Clp(_) | Port::Tf(_) => true,
        // (by their ports' reports: the manager's or the pair's concave math between floored shares of input and output)
        Port::Rv(_) | Port::V2p(_) | Port::V2t(_) | Port::Cb(_) | Port::Sk(_) | Port::Irl(_) | Port::Zc(_) | Port::Pg(_) | Port::H896(_) => true,
        // (BinHookV2: near its reference bin the fee can fall while the price worsens, its report's set c)
        // (QSimpleLaunch: past its sandwich reference the charge falls a basis point at a time and the output jumps up)
        // (0x5afd41ec: its fee rises with the swap's own volume and tick move: a bound, not a proven concave curve)
        // (0x41bf1023: past its budget clamp the marginal rate can rise: its report)
        // (0x8aaee3e7: where its fee reaches its cap the marginal rate jumps up: its report)
        Port::Bh(_) | Port::Qs(_) | Port::H5a(_) | Port::H41b(_) | Port::H8aa(_) | Port::Routed(_) => false,
        // a hook's learned forms: the PoolManager's swap at one LP fee (concave, as the native V4 pool) between a share
        // of the input and a share of the output kept (both linear): concave (as Pons, a share of the output)
        Port::Tk(_) => true,
        Port::CurveC(_) | Port::Metric(_) | Port::Well(_) | Port::V4h(_) | Port::Fluid(_) | Port::Wombat(_) | Port::Virtu(_) | Port::Grid(_) => false,
        Port::Algebra(_) | Port::V3f(_) | Port::Lb(_) | Port::Llamma(_) | Port::Fl(_) | Port::Dfx(_) | Port::Shark(_) | Port::Bal3(_) | Port::E46(_) | Port::Ds(_) | Port::Dp(_) => false,
        Port::Eu(_) | Port::Om(_) | Port::Sf(_) | Port::Wr(_) | Port::Ms(_) | Port::Eq(_) | Port::Mn(_) | Port::Hp(_) | Port::Ar(_) => false,
        // native concentrated liquidity; a model between two kept shares (both linear) is as concave as it is
        Port::Native(_) => true,
        Port::Ruled(inner, _) | Port::Via(inner, ..) => concave_of(inner),
        // (the manager's own concave math on a fixed share of the input; Rebate adds min(a share of it, a reserve), Fobo
        // runs it on the state its per-block raise leaves)
        Port::Zia | Port::Statics(_) | Port::Nftx | Port::Equator(..) | Port::DynFee | Port::LaunchFee | Port::Rebate | Port::Fobo | Port::Sentry(..) => true,
        Port::MetricHook(..) | Port::Sim(_) | Port::Factory => false,
    }
}

/// Whether pass 1 may cut a port pool's walk short (`search::P1_WALK`) though `concave` says no: a V4 hook that cannot
/// change a swap's amounts (`v4hooks::Kind::Plain`), whose form is the PoolManager's own V4 walk at the stored LP fee, as
/// concave as a native V4 pool's (pass 1's deepening finds the same optimum: pass1.rs). Its other proofs read `concave`.
pub fn cut_walk(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::V4h(q) if matches!(q.kind, v4hooks::Kind::Plain)))
}

/// Whether a port's `slope` at input 0 is the supremum of its marginal over every input (M2-PROOF.md E10): a concave port's
/// spot, or Metric's best price over the current position and every later bin.
pub fn spot(p: &Pool) -> bool {
    // (0x8aaee3e7: its fee only rises with the input, so the rate at no input is the largest: its report, 595 checks)
    concave(p) || port(p).is_some_and(|pt| matches!(&*pt, Port::Metric(_) | Port::H8aa(_)))
}

/// Whether a port's `slope` is audited to bound every later marginal rate (the supremum beyond its input): then the tangent
/// after the smallest input bounds every output (E9), concave or not.
pub fn sup_slope(p: &Pool) -> bool {
    port(p).is_some_and(|pt| match &*pt {
        Port::Bal3(q) => balancer_v3::supports_slope(q),
        Port::Algebra(_) | Port::V3f(_) | Port::Izi(_) | Port::Kyber(_) | Port::Pcs(_) | Port::Ekubo(_) | Port::Mav(_) | Port::Lb(_) | Port::V4h(_) | Port::Plain(..) | Port::CurveS(_) | Port::CurveC(_) | Port::Metric(_) | Port::Dp(_) => true,
        _ => false,
    })
}

/// Whether a ported pool is a two-constant pool (out = a x / (1 + b x) on each liquidity range): constant-product pairs,
/// concentrated-liquidity forks, two-token 50/50 weighted pools.
pub fn two_constant(p: &Pool) -> bool {
    port(p).is_some_and(|pt| match &*pt {
        Port::Plain(..) | Port::Algebra(_) | Port::V3f(_) => true,
        Port::V2(q) => !q.stable(),
        Port::Bal(q) => q.two_constant(),
        _ => false,
    })
}

thread_local! {
    /// A port on trial for one pool on this thread (`rules`: the program builder reads the trial as it would the
    /// registered one), never seen by another thread.
    static TRIAL: std::cell::RefCell<Option<((Address, B256), Arc<Port>)>> = const { std::cell::RefCell::new(None) };
    static ON_TRIAL: Cell<bool> = const { Cell::new(false) };
    /// Per-thread port cache keyed by `(addr, id)` and invalidated whenever `GEN` advances (avoids global `RwLock`
    /// atomic reader-count cache-line bouncing across worker threads on every hop quote).
    #[allow(clippy::type_complexity)]
    static PORT_CACHE: std::cell::RefCell<(u64, HashMap<(Address, B256), Option<Arc<Port>>>)> = std::cell::RefCell::new((u64::MAX, HashMap::new()));
}

fn port(p: &Pool) -> Option<Arc<Port>> {
    if ON_TRIAL.with(|t| t.get())
        && let Some(pt) = TRIAL.with(|t| t.borrow().as_ref().filter(|t| t.0 == (p.addr, p.id)).map(|t| t.1.clone()))
    {
        return Some(pt);
    }
    let key = (p.addr, p.id);
    let g = GEN.load(std::sync::atomic::Ordering::Acquire);
    if let Some(hit) = PORT_CACHE.with(|c| {
        let c = c.borrow();
        (c.0 == g).then(|| c.1.get(&key).cloned()).flatten()
    }) {
        return hit;
    }
    let (g2, v) = {
        let r = reg().read().ok()?;
        let g2 = GEN.load(std::sync::atomic::Ordering::Acquire);
        (g2, r.0.get(&key).cloned())
    };
    PORT_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != g2 || c.1.len() >= 16_384 {
            c.1.clear();
            c.0 = g2;
        }
        c.1.insert(key, v.clone());
    });
    v
}

/// `f` with `pt` standing for pool p's port on this thread.
fn on_trial<T>(p: &Pool, pt: Arc<Port>, f: impl FnOnce() -> T) -> T {
    TRIAL.with(|t| *t.borrow_mut() = Some(((p.addr, p.id), pt)));
    ON_TRIAL.with(|t| t.set(true));
    let y = f();
    ON_TRIAL.with(|t| t.set(false));
    TRIAL.with(|t| *t.borrow_mut() = None);
    y
}

/// Quote with one read of the slot-only Vault state per worker mirror and context.
fn quote_with_snapshot(m: &Mirror, p: &Pool, pt: &Arc<Port>, i: usize, j: usize, x: U256) -> Option<U256> {
    if let Port::Bal3(q) = &**pt
        && balancer_v3::slot_only(q) && m.memo.borrow().is_some()
    {
        let state = crate::quote::bal3_snapshot(m, p.addr, pt, || balancer_v3::snapshot(q, &S(m), p.addr))?;
        return balancer_v3::quote_at(q, &state, i, j, x);
    }
    swap(m, p, pt, i, j, x)
}

/// Whether the port's own model prices this input: no simulation where it does not (`quote` falls back to one for a
/// Balancer V3 size its model leaves open, `port_answer`).
pub fn model_prices(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> bool {
    port(p).is_some_and(|pt| !matches!(&*pt, Port::V3f(q) if v3forks::slip_parts(q).is_some()) && run(m, p, || quote_with_snapshot(m, p, &pt, i, j, x)).is_some())
}

/// Registered port quote for this pool; None if the pool has no validated port.
pub fn quote_port(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<Option<U256>> {
    let pt = port(p)?;
    // Dromos is quoted by revm (its deployed code): the port misses discount and transient fee state
    if matches!(&*pt, Port::V3f(q) if v3forks::slip_parts(q).is_some()) {
        return None;
    }
    port_answer(m, p, &pt, i, j, x, run(m, p, || quote_with_snapshot(m, p, &pt, i, j, x)))
}

// A recognized weighted pool rejects some inputs in the Vault or onSwap before
// settlement. An unpriced size outside those checks still reaches the real executor.
fn port_answer<T>(m: &Mirror, p: &Pool, pt: &Arc<Port>, i: usize, j: usize, x: U256, model: Option<T>) -> Option<Option<T>> {
    // No model for the current call can still mean a fill on the outer pool or a different module.
    if matches!(&**pt, Port::Routed(_)) { return model.map(Some); }
    if p.fam == Fam::Shark && model.is_none() { return None; }
    if p.fam != Fam::BalV3 || model.is_some() { return Some(model); }
    let Port::Bal3(q) = &**pt else { return None };
    if m.solver.is_none() || !balancer_v3::slot_only(q) || m.miss.get() || m.past() { return None; }
    let rejected = run(m, p, || {
        let k = crate::quote::bal3_snapshot(m, p.addr, pt, || balancer_v3::snapshot(q, &S(m), p.addr))?;
        Some(balancer_v3::impossible_weighted_input(q, &k, i, j, x))
    });
    (rejected == Some(true)).then_some(None)
}

/// A registered port's exact marginal rate just after swapping x (each crate's `slope`); None if the pool has no port.
pub fn slope_port(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<Option<f64>> {
    let pt = port(p)?;
    if matches!(&*pt, Port::V3f(q) if v3forks::slip_parts(q).is_some()) {
        return None;
    }
    Some(run(m, p, || slope_of(m, p, &pt, i, j, x)))
}

fn slope_of(m: &Mirror, p: &Pool, pt: &Port, i: usize, j: usize, x: U256) -> Option<f64> {
    let s = S(m);
    match pt {
        Port::Algebra(q) => algebra::slope(q, &s, &pool!(algebra, p), i, j, x, afee(m, p, q)),
        Port::V2(q) => v2::slope(q, &s, &pool!(v2, p), i, j, x),
        Port::CurveS(q) => curve_stable::slope(q, &s, &pool!(curve_stable, p), i, j, x),
        Port::CurveC(q) => curve_crypto::slope(q, &s, &pool!(curve_crypto, p), i, j, x),
        Port::Lb(q) => lb::slope(q, &s, &pool!(lb, p), i, j, x),
        Port::Bal(q) => balancer_v2::slope(q, &s, &pool!(balancer_v2, p), i, j, x),
        Port::Woofi(q) => woofi::slope(q, &s, &pool!(woofi, p), i, j, x),
        Port::Mav(q) => maverick::slope(q, &s, &pool!(maverick, p), i, j, x),
        Port::Dodo(q) => dodo::slope(q, &s, &pool!(dodo, p), i, j, x),
        Port::Llamma(q) => llamma::slope(q, &s, &pool!(llamma, p), i, j, x),
        Port::Izi(q) => izi::slope(q, &s, &pool!(izi, p), i, j, x),
        Port::Metric(q) => mwith(m, p, q, |s| metric::slope(q, s, &pool!(metric, p), i, j, x)),
        Port::Shark(q) => shark::slope(q, &s, &pool!(shark, p), i, j, x),
        Port::Psm3(q) => psm3::slope(q, &s, &pool!(psm3, p), i, j, x),
        Port::Well(q) => well::slope(q, &s, &pool!(well, p), i, j, x),
        Port::Kyber(q) => kyber::slope(q, &s, &pool!(kyber, p), i, j, x),
        Port::V4h(q) => v4hooks::slope(q, &s, &v4pool(p), i, j, x),
        Port::Fl(q) => v4h_flaunch::slope(q, &s, &hpool!(v4h_flaunch, p), i, j, x),
        Port::Cl(q) => v4h_clanker::slope(q, &s, &hpool!(v4h_clanker, p), i, j, x),
        Port::Eu(q) => v4h_eulerswap::slope(q, &s, &hpool!(v4h_eulerswap, p), i, j, x),
        Port::Om(q) => v4h_omnihook::slope(q, &s, &hpool!(v4h_omnihook, p), i, j, x),
        Port::Sf(q) => v4h_satsfun::slope(q, &s, &hpool!(v4h_satsfun, p), i, j, x),
        Port::Wr(q) => v4h_wraith::slope(q, &s, &hpool!(v4h_wraith, p), i, j, x),
        Port::Ms(q) => v4h_multistock::slope(q, &s, &hpool!(v4h_multistock, p), i, j, x),
        Port::Eq(q) => v4h_equo::slope(q, &s, &hpool!(v4h_equo, p), i, j, x),
        Port::Mn(q) => v4h_mynew::slope(q, &s, &hpool!(v4h_mynew, p), i, j, x),
        Port::Hp(q) => v4h_heptad::slope(q, &s, &hpool!(v4h_heptad, p), i, j, x),
        Port::Ar(q) => v4h_arby::slope(q, &s, &hpool!(v4h_arby, p), i, j, x),
        Port::E46(q) => v4h_erc4626w::slope(q, &s, &hpool!(v4h_erc4626w, p), i, j, x),
        Port::Tk(q) if v4h_take::asks(q) => v4h_take::slope_at(q, &s, &hpool!(v4h_take, p), i, j, x, if v4h_take::each(q, i) { hfee_at(m, p, q, i, x) } else { hfee(m, p, q) }),
        Port::Tk(q) => v4h_take::slope(q, &s, &hpool!(v4h_take, p), i, j, x),
        Port::Ps(q) => v4h_pons::slope(q, &s, &hpool!(v4h_pons, p), i, j, x),
        Port::Tf(q) => v4h_73036032::slope(q, &s, &hpool!(v4h_73036032, p), i, j, x),
        Port::Inc(q) => v4h_incomemarket::slope(q, &s, &hpool!(v4h_incomemarket, p), i, j, x),
        Port::Rv(q) => v4h_ravenhood::slope(q, &s, &hpool!(v4h_ravenhood, p), i, j, x),
        Port::Cb(q) => v4h_coinbarrel::slope(q, &s, &hpool!(v4h_coinbarrel, p), i, j, x),
        Port::Bh(q) => v4h_binhook::slope(q, &s, &hpool!(v4h_binhook, p), i, j, x),
        Port::Sk(q) => v4h_stonk::slope(q, &s, &hpool!(v4h_stonk, p), i, j, x),
        Port::Irl(q) => v4h_irl::slope(q, &s, &hpool!(v4h_irl, p), i, j, x),
        Port::Zc(q) => v4h_ziacreator::slope(q, &s, &hpool!(v4h_ziacreator, p), i, j, x),
        Port::Pg(q) => v4h_pangea::slope(q, &s, &hpool!(v4h_pangea, p), i, j, x),
        Port::H5a(q) => v4h_5afd41ec::slope(q, &s, &hpool!(v4h_5afd41ec, p), i, j, x),
        Port::H896(q) => v4h_896ef4e0::slope(q, &s, &hpool!(v4h_896ef4e0, p), i, j, x),
        Port::Routed(_) => None,
        Port::H41b(q) => v4h_41bf1023::slope(q, &s, &hpool!(v4h_41bf1023, p), i, j, x),
        Port::H8aa(q) => v4h_8aaee3e7::slope(q, &s, &hpool!(v4h_8aaee3e7, p), i, j, x),
        Port::Qs(q) => v4h_qsimple::slope(q, &s, &hpool!(v4h_qsimple, p), i, j, x),
        Port::V2o(q) => v2odd::slope(q, &s, &pool!(v2odd, p), i, j, x),
        Port::V2t(q) => v2tax_ae92bfb3::slope(q, &s, &pool!(v2tax_ae92bfb3, p), i, j, x),
        Port::V2p(q) => v2pairs2::slope(q, &s, &pool!(v2pairs2, p), i, j, x),
        Port::Bfi(q) => brownfi::slope(q, &s, &pool!(brownfi, p), i, j, x),
        Port::Clp(q) => clpools::slope(q, &s, &pool!(clpools, p), i, j, x),
        Port::Vfl(q) => v3flat::slope(q, &s, &pool!(v3flat, p), i, j, x),
        Port::Ds(q) => deltaswap::slope(q, &s, &pool!(deltaswap, p), i, j, x),
        Port::Dp(q) => v4h_doppler::slope(q, &s, &hpool!(v4h_doppler, p), i, j, x),
        Port::Grid(q) => grid::slope(q, &s, &pool!(grid, p), i, j, x),
        Port::V3f(q) => v3forks::slope(q, &s, &pool!(v3forks, p), i, j, x),
        Port::Fluid(q) => fluid::slope(q, &s, &pool!(fluid, p), i, j, x),
        Port::Trident(q) => trident::slope(q, &s, &pool!(trident, p), i, j, x),
        Port::Wombat(q) => wombat::slope(q, &s, &pool!(wombat, p), i, j, x),
        Port::Ekubo(q) => ekubo::slope(q, &s, &pool!(ekubo, p), i, j, x),
        Port::Pcs(q) if pcsinf::asks(q) => pcsinf::slope_at(q, &s, &pool!(pcsinf, p), i, j, x, pcsfee(m, p)),
        Port::Pcs(q) => pcsinf::slope(q, &s, &pool!(pcsinf, p), i, j, x),
        Port::Virtu(q) => virtu::slope(q, &s, &pool!(virtu, p), i, j, x),
        Port::Bal3(q) => balancer_v3::slope(q, &s, &pool!(balancer_v3, p), i, j, x),
        Port::Dfx(q) => dfx::slope(q, &s, &pool!(dfx, p), i, j, x),
        Port::Plain(a, b, l) => {
            // out = a x ro / (b ri + a x): d out / dx = a b ri ro / (b ri + a x)^2
            let (ri, ro) = reserves(m, p, *l, i < j);
            let (a, b, d) = (*a as f64, *b as f64, crate::search::fl(ri) * *b as f64 + crate::search::fl(x) * *a as f64);
            Some(a * b * crate::search::fl(ri) * crate::search::fl(ro) / (d * d))
        }
        Port::Native(f) => crate::quote::cl_local(m, p, f, i < j, x).map(|r| r.1),
        // the model's rate where the kept input lands, times both kept shares
        Port::Ruled(inner, rules) => {
            let [a, b, _] = rules.get(i).copied().flatten()?;
            Some(slope_of(m, p, inner, i, j, keep(x, a)?)? * (1.0 - (a & 0x7f_ffff) as f64 / 1e6) * (1.0 - (b & 0x7f_ffff) as f64 / 1e6))
        }
        // (the external pool's: a protocol fee share only lowers it)
        Port::Via(inner, e, _) => slope_of(m, e, inner, i, j, x),
        Port::Sim(_) => None,
        Port::Zia | Port::Statics(_) | Port::Nftx | Port::Equator(..) | Port::DynFee | Port::LaunchFee | Port::MetricHook(..) | Port::Rebate | Port::Fobo | Port::Sentry(..) | Port::Factory => None,
    }
}

/// Registered port quote with slope and curvature where exact (plain V2 pairs, Algebra; the slope alone for CL forks; NaN
/// for the rest, see quote::quote_d).
/// None if the pool has no validated port.
pub fn quote_d(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<Option<(U256, f64, f64)>> {
    let pt = port(p)?;
    port_answer(m, p, &pt, i, j, x, run(m, p, || {
        if let Port::Algebra(q) = &*pt {
            return algebra::local(q, &S(m), &pool!(algebra, p), i, j, x, afee(m, p, q));
        }
        if let Port::Clp(q) = &*pt {
            return clpools::local(q, &S(m), &pool!(clpools, p), i, j, x);
        }
        if let Port::Ekubo(q) = &*pt {
            return ekubo::local(q, &S(m), &pool!(ekubo, p), i, j, x);
        }
        if let Port::Tf(q) = &*pt {
            return v4h_73036032::local(q, &S(m), &hpool!(v4h_73036032, p), i, j, x);
        }
        if let Port::Metric(q) = &*pt {
            return mwith(m, p, q, |s| metric::local(q, s, &pool!(metric, p), i, j, x));
        }
        let y = quote_with_snapshot(m, p, &pt, i, j, x)?;
        // a CL fork's slope from its own walk: the solver needs no difference of quotes for it (two more swaps a step,
        // on revm for Dromos: a millisecond each)
        if let Port::V3f(q) = &*pt {
            return Some((y, v3forks::slope(q, &S(m), &pool!(v3forks, p), i, j, x).unwrap_or(f64::NAN), f64::NAN));
        }
        // (a model under transfer rules: its own slope between the kept shares)
        if let Port::Ruled(..) = &*pt {
            return Some((y, slope_of(m, p, &pt, i, j, x).unwrap_or(f64::NAN), f64::NAN));
        }
        let Port::Plain(a, b, l) = *pt else { return Some((y, f64::NAN, f64::NAN)) };
        let (ri, ro) = reserves(m, p, l, i < j);
        let (fx, a) = (crate::search::fl(x), a as f64);
        let d = crate::search::fl(ri) * b as f64 + fx * a;
        Some((y, a * crate::search::fl(ro) * (d - fx * a) / (d * d), a / d))
    }))
}

/// A port's proven cap on what any swap can pay of token j in this state (hooks that pay from more than the pool's ranges
/// name every source); None: no such cap known.
pub fn cap(m: &Mirror, p: &Pool, j: usize) -> Option<f64> {
    let pt = port(p)?;
    let s = S(m);
    run(m, p, || match &*pt {
        Port::Fl(q) => v4h_flaunch::cap(q, &s, &hpool!(v4h_flaunch, p), j),
        Port::Cl(q) => v4h_clanker::cap(q, &s, &hpool!(v4h_clanker, p), j),
        Port::Eu(q) => v4h_eulerswap::cap(q, &s, &hpool!(v4h_eulerswap, p), j),
        Port::Om(q) => v4h_omnihook::cap(q, &s, &hpool!(v4h_omnihook, p), j),
        Port::Sf(q) => v4h_satsfun::cap(q, &s, &hpool!(v4h_satsfun, p), j),
        Port::Wr(q) => v4h_wraith::cap(q, &s, &hpool!(v4h_wraith, p), j),
        Port::Ms(q) => v4h_multistock::cap(q, &s, &hpool!(v4h_multistock, p), j),
        Port::Eq(q) => v4h_equo::cap(q, &s, &hpool!(v4h_equo, p), j),
        Port::Mn(q) => v4h_mynew::cap(q, &s, &hpool!(v4h_mynew, p), j),
        Port::Hp(q) => v4h_heptad::cap(q, &s, &hpool!(v4h_heptad, p), j),
        Port::Ar(q) => v4h_arby::cap(q, &s, &hpool!(v4h_arby, p), j),
        Port::E46(q) => v4h_erc4626w::cap(q, &s, &hpool!(v4h_erc4626w, p), j),
        // (a hook that only keeps shares: the pool's own ranges cap it, the engine's cap of any V4 pool, kept and made
        // off the hot path; made here it walked the whole tick map at every bound, 46 s a minute of three cores)
        Port::Tk(_) | Port::Ps(_) => None,
        Port::Tf(q) => v4h_73036032::cap(q, &s, &hpool!(v4h_73036032, p), j),
        Port::Dp(q) => v4h_doppler::cap(q, &s, &hpool!(v4h_doppler, p), j),
        _ => None,
    })
    .map(crate::search::fl)
}

/// True when the port proves every exact-input swap `i -> j` reverts in this state/context (e.g. TideFi oracle
/// price expiry at `ts + 1`, zero spread, or zero output balance), so output is provably 0 without missing state.
pub fn reverts_all(m: &Mirror, p: &Pool, i: usize, j: usize) -> bool {
    let Some(pt) = port(p) else { return false };
    let s = S(m);
    run(m, p, || match &*pt {
        Port::Tf(q) => Some(v4h_73036032::reverts_all(q, &s, &hpool!(v4h_73036032, p), i, j)),
        _ => Some(false),
    })
    .unwrap_or(false)
}

/// A port's proven line c + r x above its output for every input (Flaunch: its kink is not concave); None: none given.
pub fn line(m: &Mirror, p: &Pool, i: usize, j: usize) -> Option<(f64, f64)> {
    let pt = port(p)?;
    let s = S(m);
    run(m, p, || match &*pt {
        Port::Fl(q) => v4h_flaunch::bound(q, &s, &hpool!(v4h_flaunch, p), i, j),
        _ => None,
    })
}

/// A port's state-derived upper bound out(x) <= min(c + r x / (1 + b x), cap) over every input, as [c, r, b, cap] (M2 bounds v1).
pub fn curve(m: &Mirror, p: &Pool, i: usize, j: usize) -> Option<[f64; 4]> {
    let pt = port(p)?;
    run(m, p, || curve_of(m, p, &pt, i, j))
}

fn curve_of(m: &Mirror, p: &Pool, pt: &Port, i: usize, j: usize) -> Option<[f64; 4]> {
    let s = S(m);
    match pt {
        Port::Dodo(q) => dodo::curve(q, &s, &pool!(dodo, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::V2(q) => v2::curve(q, &s, &pool!(v2, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::V2t(q) => v2tax_ae92bfb3::curve(q, &s, &pool!(v2tax_ae92bfb3, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Bal(q) => balancer_v2::curve(q, &s, &pool!(balancer_v2, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::CurveS(q) => curve_stable::curve(q, &s, &pool!(curve_stable, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Lb(q) => lb::curve(q, &s, &pool!(lb, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Algebra(q) => algebra::curve(q, &s, &pool!(algebra, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::V3f(q) => v3forks::curve(q, &s, &pool!(v3forks, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        // (clpools: v3forks' construction on its five kinds; Dromos uses its context-bound fee floor guarded by `frame_ok`)
        Port::Clp(q) => clpools::curve_at(q, &s, &pool!(clpools, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        // (v3flat: the same construction at fee floor 0; the flat ETH fee is a cost of the hop, not a rate)
        Port::Vfl(q) => v3flat::curve(q, &s, &pool!(v3flat, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        // (TideFi: its complete tier walk: the best tier's rate and the tiers' summed capacity, no curvature)
        Port::Tf(q) => v4h_73036032::curve(q, &s, &hpool!(v4h_73036032, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        // (Pancake Infinity: the CL construction at the fee floor a hook's override cannot go under; bins by their complete walk)
        Port::Pcs(q) => pcsinf::curve(q, &s, &pool!(pcsinf, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Woofi(q) => woofi::curve(q, &s, &pool!(woofi, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Trident(q) => trident::curve(q, &s, &pool!(trident, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Ds(q) => deltaswap::curve(q, &s, &pool!(deltaswap, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Metric(q) => mwith(m, p, q, |s| metric::curve(q, s, &pool!(metric, p), i, j)).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Mav(q) => maverick::curve(q, &s, &pool!(maverick, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Ekubo(q) => ekubo::curve(q, &s, &pool!(ekubo, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Fluid(q) => fluid::curve(q, &s, &pool!(fluid, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Well(q) => well::curve(q, &s, &pool!(well, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        Port::Bal3(q) => balancer_v3::curve(q, &s, &pool!(balancer_v3, p), i, j).map(|(c, r, b, k)| [c, r, b, k]),
        // the model's curve between the kept shares: (1 - o)(c + r (1 - n) x / (1 + b (1 - n) x)), cap (1 - o) k
        Port::Ruled(inner, rules) => {
            let [a, b, _] = rules.get(i).copied().flatten()?;
            let (ki, ko) = (1.0 - (a & 0x7f_ffff) as f64 / 1e6, 1.0 - (b & 0x7f_ffff) as f64 / 1e6);
            curve_of(m, p, inner, i, j).map(|[c, r, q, k]| [c * ko, r * ki * ko, q * ki, k * ko])
        }
        Port::Via(inner, e, _) => curve_of(m, e, inner, i, j),
        _ => None,
    }
}

/// A port's output pieces beside its curve (M2-PROOF.md E12: the constant and each piece (r, q, k)), where its curve has
/// more than one part: DODO V2 restoring its target, a CL fork's, an Algebra pool's or Ekubo's liquidity ranges, LB's and
/// Metric's bins, Fluid's legs, Maverick's ticks.
pub fn pieces(m: &Mirror, p: &Pool, i: usize, j: usize) -> Option<(f64, Vec<[f64; 3]>)> {
    let pt = port(p)?;
    let s = S(m);
    run(m, p, || match &*pt {
        Port::Dodo(q) => dodo::pieces(q, &s, &pool!(dodo, p), i, j),
        // the CL forks' and Algebra's liquid ranges (the audited curve's own path), six of them each by itself as a
        // native pool's, the rest in groups
        Port::V3f(q) => v3forks::pieces(q, &s, &pool!(v3forks, p), i, j, 6).map(|v| (0.0, v)),
        Port::Clp(q) => clpools::pieces_at(q, &s, &pool!(clpools, p), i, j, 6).map(|v| (0.0, v)),
        Port::Vfl(q) => v3flat::pieces(q, &s, &pool!(v3flat, p), i, j, 6).map(|v| (0.0, v)),
        Port::Tf(q) => v4h_73036032::shape(q, &s, &hpool!(v4h_73036032, p), i, j, 6).and_then(|(c, v)| v.map(|v| (c.0, v))),
        Port::Pcs(q) => pcsinf::pieces(q, &s, &pool!(pcsinf, p), i, j, 6).map(|v| (0.0, v)),
        Port::Algebra(q) => algebra::pieces(q, &s, &pool!(algebra, p), i, j, 6).map(|v| (0.0, v)),
        // LB's bins: the hull of its complete base-fee walk, segment by segment
        Port::Lb(q) => lb::pieces(q, &s, &pool!(lb, p), i, j, 6),
        // Metric's bins as its curve walks them
        Port::Metric(q) => mwith(m, p, q, |s| metric::pieces(q, s, &pool!(metric, p), i, j, 6)).map(|v| (0.0, v)),
        // Ekubo's liquid ranges, as a native pool's; Fluid's two legs, each by itself
        Port::Ekubo(q) => ekubo::pieces(q, &s, &pool!(ekubo, p), i, j, 6).map(|v| (0.0, v)),
        Port::Fluid(q) => fluid::pieces(q, &s, &pool!(fluid, p), i, j),
        // Maverick's ticks on the swap's way, six of them each by itself
        Port::Mav(q) => maverick::pieces(q, &s, &pool!(maverick, p), i, j, 6),
        _ => None,
    })
}

/// `curve` with `pieces` where one walk makes both (Algebra and the CL forks: the walk is most of an edge's bound):
/// Some(pieces) beside the curve; None where the port makes its pieces apart.
#[allow(clippy::type_complexity)]
pub fn shape(m: &Mirror, p: &Pool, i: usize, j: usize) -> Option<([f64; 4], Option<Option<(f64, Vec<[f64; 3]>)>>)> {
    let pt = port(p)?;
    let s = S(m);
    let both = |v: ((f64, f64, f64, f64), Option<Vec<[f64; 3]>>)| ([v.0.0, v.0.1, v.0.2, v.0.3], Some(v.1.map(|p| (v.0.0, p))));
    match &*pt {
        Port::Algebra(q) => run(m, p, || algebra::shape(q, &s, &pool!(algebra, p), i, j, 6)).map(both),
        Port::V3f(q) => run(m, p, || v3forks::shape(q, &s, &pool!(v3forks, p), i, j, 6)).map(both),
        Port::Clp(q) => run(m, p, || clpools::shape_at(q, &s, &pool!(clpools, p), i, j, 6)).map(both),
        Port::Vfl(q) => run(m, p, || v3flat::shape(q, &s, &pool!(v3flat, p), i, j, 6)).map(both),
        Port::Tf(q) => run(m, p, || v4h_73036032::shape(q, &s, &hpool!(v4h_73036032, p), i, j, 6)).map(both),
        Port::Pcs(q) => run(m, p, || pcsinf::shape(q, &s, &pool!(pcsinf, p), i, j, 6)).map(both),
        Port::Metric(q) => run(m, p, || {
            let mp = pool!(metric, p);
            mwith(m, p, q, |s| {
                let at = metric::At::new(q, s, &mp)?;
                let (c, ps) = at.bounds(i, j, 6);
                Some((c?, ps))
            })
        })
        .map(both),
        _ => curve(m, p, i, j).map(|c| (c, None)),
    }
}

/// A port's global supporting line a + d z (z >= 0) of its output, chosen at input x, where proven: LB's
/// upper hull of the complete base-fee walk.
pub fn support(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<(f64, f64)> {
    let pt = port(p)?;
    let s = S(m);
    // (a Dromos frame is not read again: certificates take only proven edges, proven where the frame held when bounded, and
    // its words are watched, so a write to one bounds the pool again first; review 2026-11-08)
    run(m, p, || match &*pt {
        Port::Lb(q) => lb::line(q, &s, &pool!(lb, p), i, j, crate::search::fl(x)),
        // the reference curve's tangent at the swap's end (as in the native CL model)
        Port::V3f(q) => v3forks::line(q, &s, &pool!(v3forks, p), i, j, x),
        _ => None,
    })
}

/// A port's own model of the swap where its quotes are revm's (Dromos: the fee as the port computes it), to check that
/// model against those quotes (`Search::bound_in`).
pub fn model_quote(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<U256> {
    let pt = port(p)?;
    run(m, p, || swap(m, p, &pt, i, j, x))
}

/// Whether a real output y for input x shows the pool charging at least its curve's fee floor (`v3forks::floor_shown`:
/// Dromos, E13). Any other port: true.
pub fn floor_shown(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256, y: U256) -> Option<bool> {
    let pt = port(p)?;
    let Port::V3f(q) = &*pt else { return Some(true) };
    run(m, p, || v3forks::floor_shown(q, &S(m), &pool!(v3forks, p), i, j, x, y))
}

/// The port's crate and kind, for tests and logs.
pub fn kind_of(p: &Pool) -> String {
    port(p).map_or("none".into(), |pt| match &*pt {
        Port::V3f(q) => format!("v3forks {}", v3forks::kind_name(q)),
        Port::Algebra(q) => format!("algebra {}", algebra::kind_name(q)),
        Port::Ds(_) => "deltaswap".into(),
        Port::Ps(_) => "pons".into(),
        Port::Clp(q) => format!("clpools {}", clpools::kind_name(q)),
        Port::V2o(_) => "v2odd".into(),
        Port::V2t(_) => "solidly factory-fee pool".into(),
        Port::V2p(_) => "v2pairs2".into(),
        Port::Rv(_) => "ravenhood hook".into(),
        Port::Cb(_) => "coinbarrel hook".into(),
        Port::Bh(_) => "bin hook v2".into(),
        Port::Sk(_) => "stonk hook v3".into(),
        Port::Irl(_) => "irl hook".into(),
        Port::Zc(_) => "zia creator fee hook".into(),
        Port::Pg(_) => "pangea fee hook".into(),
        Port::H5a(_) => "volume fee hook 5afd41ec".into(),
        Port::H896(_) => "gas-window fee hook 896ef4e0".into(),
        Port::Routed(_) => "routed hook 2dbe141b".into(),
        Port::H41b(_) => "launch fee hook 41bf1023".into(),
        Port::H8aa(_) => "volatility fee hook 8aaee3e7".into(),
        Port::Qs(_) => "qsimple launch hook".into(),
        Port::Vfl(_) => "v3flat".into(),
        Port::Bfi(_) => "brownfi".into(),
        Port::Tf(_) => "tidefi hook".into(),
        Port::Inc(_) => "income market hook".into(),
        Port::V4h(q) => format!("v4hooks {:?}", q.kind),
        Port::Tk(q) => format!("hook forms {:?}", q.dir),
        Port::Ruled(inner, rules) => format!("transfer rules {rules:?} on {}", if matches!(&**inner, Port::Native(_)) { "native" } else { "its port" }),
        Port::Via(_, e, mult) => format!("aggregator hook via {} (protocol fee multiplier {mult})", e.addr),
        Port::Zia => "zia fee hook".into(),
        Port::Statics(_) => "statics swap fee hook".into(),
        Port::Nftx => "nftx v4 hook".into(),
        Port::Equator(..) => "equator jit hook".into(),
        Port::DynFee => "dynamic fee hook".into(),
        Port::LaunchFee => "launch fee hook".into(),
        Port::MetricHook(_, mp, ..) => format!("metric universal hook via {}", mp.addr),
        Port::Sim(inner) => format!("token transfers simulated on {}", if matches!(&**inner, Port::Native(_)) { "native" } else { "its port" }),
        Port::Rebate => "rebate hook".into(),
        Port::Fobo => "fobo floor hook".into(),
        Port::Sentry(..) => "sentry fee hook".into(),
        Port::Factory => "factory fee-chain hook".into(),
        _ => "other".into(),
    })
}

/// The Dromos/Slipstream curve uses these guards. The pool must be a
/// standard EIP-1167 clone of the pinned CLPool under the pinned CLFactory, the hook that factory gives it now
/// (`getPoolSwapHook`, as the pool asks on every swap) the pinned ArbDynamicSwapFeeHook, the factory's pool tape (slot 13)
/// call-free, and a gauge either absent or a clone of the pinned ArbCLGauge whose factory's tape (slot 4) is call-free (the
/// gauge settles through LeafVoter storage alone, its library 0xC7E2 Sourcify-verified: storage writes and one view,
/// emissionCap). Then nothing a swap calls besides the core writes a pool or moves a balance. And the fee is the hook's
/// whole for us (E13): the factory's discount registry (slot 12) is none, or the pinned DiscountRegistry holding no
/// discount (`discounts`, slot 2: the per-pool flag and the chain-wide discount, the word's low 4 bytes; `getDiscount`
/// asks for the pool's caller, then tx.origin) for any address our transactions carry (`send::carried`). Every word read
/// here is watched by the pool (`Step::watch`): a write to one bounds it again. Any other port: true.
pub fn frame_ok(m: &Mirror, p: &Pool) -> bool {
    let Some(pt) = port(p) else { return true };
    if let Port::Algebra(q) = &*pt {
        return !algebra::integral(q) || integral_frame(m, p);
    }
    if let Port::Well(_) = &*pt {
        return well_frame(m, p);
    }
    let factory = match &*pt {
        Port::V3f(q) => match v3forks::slip_parts(q) {
            Some((f, _)) => f,
            None => return true,
        },
        Port::Clp(q) => match clpools::dromos_parts(q) {
            Some((f, _)) => f,
            None => return true,
        },
        _ => return true,
    };
    let clone = |code: &[u8], imp: Address| code.len() == 45 && code[..10] == alloy_primitives::hex!("363d3d373d3d3d363d73") && code[10..30] == imp[..] && code[30..] == alloy_primitives::hex!("5af43d82803e903d91602b57fd5bf3");
    let hash = |a: Address, h: [u8; 32]| m.code_hash(a).is_some_and(|c| c.0 == h);
    let low = |a: Address, s: u8| Address::from_word(m.read(a, B256::from(U256::from(s))).into());
    let free = |a: Address| crate::quote::free_code(m, a);
    const POOL: Address = alloy_primitives::address!("1642634c8cb1c9f1b84c9a1a08534f8c3f4e89f8");
    const HOOK: Address = alloy_primitives::address!("c0ed888afe87ed1acf01d9f19bb850159e3ce434");
    const GAUGE: Address = alloy_primitives::address!("89e91a960154b1ed6c093039a8f0725ab67d14e0");
    const GAUGE_FACTORY: Address = alloy_primitives::address!("f437f62053acb121665b8fdbfea8f214fb8e589d");
    const FACTORY: Address = alloy_primitives::address!("88a60ee77392577c355c0acb2a8d476d5a4ec03a");
    const REGISTRY: Address = alloy_primitives::address!("aa48aaef655fb7cd7acc04717f66022a4771a345");
    let whole = || {
        let r = low(FACTORY, 12);
        let held = |a: Address| m.read(REGISTRY, alloy_primitives::keccak256([crate::graph::aw(a), U256::from(2u8).to_be_bytes()].concat())) & U256::from(u32::MAX);
        r.is_zero() || r == REGISTRY && hash(REGISTRY, alloy_primitives::hex!("0b972ebfbde67027f54fe4cef10c5c1ec2a2ada1b1f1c532a5b73fd6f0f3b1cf")) && crate::send::carried().into_iter().all(|a| held(a).is_zero())
    };
    let hook_now = || view(m, FACTORY, crate::graph::cd("getPoolSwapHook(address)", &[crate::graph::aw(p.addr)])).filter(|r| r.len() >= 32).map(|r| Address::from_slice(&r[12..32]));
    m.miss.set(false);
    let ok = factory == FACTORY
        && m.code(p.addr).is_some_and(|c| clone(&c, POOL))
        && hash(POOL, alloy_primitives::hex!("041172c7cbffc45627f9dd52727a0124cd6eeb2b5830ab392df54f71a6948693"))
        && hook_now() == Some(HOOK)
        && hash(HOOK, alloy_primitives::hex!("bc9d92d8836ab8e1216cec5321922fe861b31bc2aa4906bc934500aa0d2dad47"))
        && free(low(FACTORY, 13))
        && whole()
        && view(m, p.addr, crate::graph::cd("gauge()", &[])).filter(|r| r.len() >= 32).is_some_and(|r| {
            let g = Address::from_slice(&r[12..32]);
            g.is_zero() || m.code(g).is_some_and(|c| clone(&c, GAUGE)) && hash(GAUGE, alloy_primitives::hex!("85cd40211cddf750dc9bb845203b523092d062179ea36b04bc1a74a2dcf1bad9")) && free(low(GAUGE_FACTORY, 4))
        });
    ok && !m.miss.get()
}

/// The frame of a Basin well's curve, read where it is made (and watched): the well a standard ERC-1967 proxy (pinned
/// code), initialized at version 2 (at version 1 anyone may call `init`, a token hook inside our swap included), whose
/// implementation is a clone-with-immutable-args of the pinned WellUpgradeable (Sourcify exact match 0xba51..e50b),
/// byte for byte but its argument length and arguments, and every pump among those arguments call-free (a pump runs
/// between the read of the reserves and that of the LP supply: one that can call could move another pool of our cycle,
/// or the supply). Then its swap is the verified one: the stored reserves, its pumps in try/catch, the LP supply, the
/// well function's calcReserve, no fee. An upgrade moves the slot read here.
fn well_frame(m: &Mirror, p: &Pool) -> bool {
    use alloy_primitives::{address, b256, hex};
    const MASTER: Address = address!("ba510995783111be5301d93ccfd5de4e3b28e50b");
    const HEAD: [u8; 54] = hex!("36602c57343d527f9e4ac34f21c619cefc926c8bd93b54bf5a39c7ab2127a895af1cc0691d7e3dff593da1005b363d3d373d3d3d3d61");
    // the clone's arguments (Well.sol): aquifer 20, tokens count 32, well function 20, its data length 32, pumps count 32,
    // the tokens (32 each), the well function's data, then each pump: address 20, data length 32, data
    let pumps = |c: &[u8]| -> Option<bool> {
        let (a, n) = (c.get(98..c.len().checked_sub(2)?)?, |i: usize| -> Option<usize> { usize::try_from(U256::from_be_slice(c.get(98 + i..130 + i)?)).ok() });
        let mut at = 136usize.checked_add(n(20)?.checked_mul(32)?)?.checked_add(n(72)?)?;
        for _ in 0..n(104)? {
            if !crate::quote::free_code(m, Address::from_slice(a.get(at..at + 20)?)) {
                return Some(false);
            }
            at = at.checked_add(52)?.checked_add(n(at + 20)?)?;
        }
        Some(true)
    };
    m.miss.set(false);
    let imp = Address::from_word(m.read(p.addr, b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")).into());
    let ok = m.code_hash(p.addr).is_some_and(|h| h.0 == hex!("420d4ca41d91c5f70304c1ff56f73d96c2c30247dcfc6cdf4a031bb6e4574c51"))
        && m.read(p.addr, B256::ZERO) == U256::from(2u8)
        && m.code_hash(MASTER).is_some_and(|h| h.0 == hex!("f5befb8c5aa0b10dd4ca3698eec565f306c3bf531dbed79cd308e9979f6e3e05"))
        && m.code(imp).is_some_and(|c| c.len() > 98 && c[..54] == HEAD && c[56..65] == hex!("806062363936013d73") && c[65..85] == MASTER[..] && c[85..98] == hex!("5af43d3d93803e606057fd5bf3") && pumps(&c) == Some(true));
    ok && !m.miss.get()
}

/// The frame of an Algebra Integral (Camelot) pool's curve, read where it is made (and watched): the pool CREATE2-derived
/// from a pinned deployer and init code (so its code is the Sourcify-verified AlgebraPool), its plugin the one that
/// factory's pinned plugin factory made for it (a verified CamelotBasePlugin: in a swap it writes its own storage and its
/// pool's fee or plugin config, reads the pool by views and calls its security registry), that registry absent or
/// call-free (the live SecurityRegistry 0xbceb..0e5f reads storage only). Then a swap moves no other pool and pays
/// nothing besides its own output (review 2026-11-07).
fn integral_frame(m: &Mirror, p: &Pool) -> bool {
    use alloy_primitives::{address, hex, keccak256};
    // (deployer, pool init code hash, plugin factory) of the Integral factories 0xbefc..2f37 and 0x6b69..5bb8
    const SETS: [(Address, [u8; 32], Address); 2] = [
        (address!("799d2b523b515f466cc0f53512c64e91b75d23ba"), hex!("a18736c3ee97fe3c96c9428c0cc2a9116facec18e84f95f9da30543f8238a782"), address!("47408d2ae80ed8d98da1af2cf9a6ba94521811a0")),
        (address!("34f74f5217d57223b51e51245769a89874c69bd2"), hex!("b3fc09be5eb433d99b1ec89fd8435aaf5ffea75c1879e19028aa2414a14b3c85"), address!("222f135d84bb4852d2cbbdd6fcabafd043687a71")),
    ];
    let [a, b] = p.tokens[..] else { return false };
    let salt = keccak256([crate::graph::aw(a.min(b)), crate::graph::aw(a.max(b))].concat());
    let at = |d: Address, h: &[u8; 32]| Address::from_slice(&keccak256([&[0xffu8][..], d.as_slice(), salt.as_slice(), h].concat())[12..]);
    let Some(&(_, _, pf)) = SETS.iter().find(|s| at(s.0, &s.1) == p.addr) else { return false };
    let addr = |r: Option<Vec<u8>>| r.filter(|r| r.len() >= 32).map(|r| Address::from_slice(&r[12..32]));
    m.miss.set(false);
    let plugin = addr(view(m, p.addr, crate::graph::cd("plugin()", &[])));
    let by = addr(view(m, pf, crate::graph::cd("pluginByPool(address)", &[crate::graph::aw(p.addr)])));
    let reg = plugin.and_then(|x| addr(view(m, x, crate::graph::cd("getSecurityRegistry()", &[]))));
    let ok = plugin.is_some_and(|x| !x.is_zero() && Some(x) == by) && reg.is_some_and(|r| r.is_zero() || crate::quote::free_code(m, r));
    ok && !m.miss.get()
}

/// A port whose quotes are revm's (`quote_port` declines it: Dromos/Slipstream), so exact.
pub fn revm_quoted(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::V3f(q) if v3forks::slip_parts(q).is_some()))
}

/// Whether `support` has a proven provider for this port.
pub fn supported(p: &Pool) -> bool {
    port(p).is_some_and(|pt| match &*pt {
        Port::Lb(_) => true,
        Port::V3f(q) => FORK_LINES.load(std::sync::atomic::Ordering::Relaxed) && v3forks::has_line(q),
        _ => false,
    })
}

/// The CL forks' supporting lines (`v3forks::line`) in certificates: m2.conf fork_lines=1 (off until reviewed).
pub static FORK_LINES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Identify ports whose curve can bound the search under its model's guards.
pub fn audited(p: &Pool) -> bool {
    port(p).is_some_and(|pt| match &*pt {
        Port::Lb(_) | Port::V2(_) | Port::Dodo(_) | Port::Bal(_) | Port::CurveS(_) => true,
        // the fee-free constant product of the reserves (with the input surplus); the WOOFi and
        // Trident constant-product and stable curves, plus the Fluid DEX T1 curve.
        Port::Ds(_) | Port::Woofi(_) | Port::Trident(_) | Port::Fluid(_) => true,
        // the complete directional bin profile (out <= min(sum V, R t / (1 + (R/D) t)))
        Port::Metric(_) => true,
        // a Basin Constant Product 2 well: the closed form of its swap (E14), under its frame
        Port::Well(_) => true,
        // Maverick V2: the walk's best marginal over every input (concave bin formula, monotone ticks; review 2026-11-07)
        Port::Mav(_) => true,
        // Ekubo (no swap extension): the best marginal at the first liquid price (concentrated liquidity; review 2026-11-07)
        Port::Ekubo(_) => true,
        // the fork CL curve for Uni/Pancake (no LM pool), Ramses, RamsesV2, Solidly; Algebra V1.9, V1.0, I10
        Port::V3f(q) => v3forks::curve_audited(q),
        Port::Algebra(q) => algebra::curve_audited(q),
        _ => false,
    })
}

/// Registers the port of a pool validated before (a restored snapshot: validated ports live in memory only), from its
/// parameters now; the builder's audit keeps comparing it with revm.
pub fn register(m: &Mirror, p: &Pool, f: &Info) -> bool {
    let Some(pt) = guarded(p, || params(m, p, f)) else { return false };
    put(p, pt, None)
}

/// Pool p's port from now, with its bad directions where learned (`bad`). `GEN` moves under the tables' lock, before
/// they change: whoever reads them after reading `GEN`, and finds `GEN` the same later, read the same tables throughout
/// (`Search::foresee`).
fn put(p: &Pool, pt: Port, bad: Option<Vec<(u8, u8)>>) -> bool {
    put_arc(p, Arc::new(pt), bad)
}

fn put_arc(p: &Pool, pt: Arc<Port>, bad: Option<Vec<(u8, u8)>>) -> bool {
    reg()
        .write()
        .map(|mut r| {
            if let Some(bad) = bad {
                r.1.retain(|k| (k.0, k.1) != (p.addr, p.id));
                r.1.extend(bad.into_iter().map(|(i, j)| (p.addr, p.id, i, j)));
            }
            r.0.insert((p.addr, p.id), pt);
            let version = GEN.fetch_add(1, std::sync::atomic::Ordering::Release) + 1;
            r.2.insert((p.addr, p.id), version);
        })
        .is_ok()
}

/// Learn the pool's port and register it only if it equals revm at every comparable size in both directions.
/// Ports not kept by `learn`, by reason: no parameters, both directions not exact for us, nothing executes (reset by the
/// reader)
pub static LEARN_NO: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// The port kept: Some(the `Info::aux` to store with it: the pool's own, or its transfer rules packed).
/// Whether `learn` tells why (stderr): env RDBG for every pool, RDBG_ADDR for one pool (its address, any case), as the
/// live engine runs.
fn rdbg(p: &Pool) -> bool {
    std::env::var("RDBG").is_ok() || std::env::var("RDBG_ADDR").is_ok_and(|a| !a.is_empty() && a.eq_ignore_ascii_case(&p.addr.to_string()))
}

pub fn learn(m: &Mirror, p: &Pool, f: &Info) -> Option<Address> {
    let _at = crate::quote::at(p);
    if p.tokens.len() < 2 {
        return None;
    }
    // the pool's own model (rules, if any, are learned again below: never taken from a restored `aux`)
    let Some(pt) = guarded(p, || model(m, p, f).or_else(|| native_of(p, f))) else {
        if rdbg(p) {
            eprintln!("learn {:?} {} {}: no model (shape {} fee {:?} ok {})", p.fam, p.addr, p.id, f.shape, f.fee, f.ok);
        }
        LEARN_NO[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return None;
    };
    let pt = Arc::new(pt);
    let fr = Info { native: false, port: false, ..*f };
    // the first two tokens that are not the pool's own share token (a Balancer BPT: swapping it is a join or exit, which a
    // port need not model)
    let own: Vec<usize> = (0..p.tokens.len()).filter(|&k| p.tokens[k] != p.addr).take(2).collect();
    let [a, b] = own[..] else { return None };
    // per direction (edges are directional): a direction whose port is not what our own execution gets is recorded as
    // bad (its edge carries nothing); the port is kept while the other direction is exact
    // (our own execution judges: a hub's pool by its id, any other the graph mirrors by its address, as `rules` does)
    let g = m.graph();
    let q = g.ids.get(&(p.addr, p.id)).or_else(|| g.home.get(&p.addr)).copied().filter(|&q| g.pools.get(q as usize).is_some_and(|x| x.addr == p.addr && x.id == p.id));
    // (under the trial: the program builder reads the model on test as it would the registered one, e.g. BrownFi's op)
    let (seen, bad) = on_trial(p, pt.clone(), || exact_dirs(m, p, f, &fr, &pt, [a, b], q));
    // Never disable a facade direction on a failed model or untestable funding. Keep the raw pool instead.
    if matches!(&*pt, Port::Routed(_)) && (!bad.is_empty() || seen != 6) {
        LEARN_NO[1].fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let plain = !matches!(&*pt, Port::Native(_));
    if rdbg(p) {
        eprintln!("learn {:?} {} {}: model {}, paid at {seen} sizes, not exact {bad:?}, shape {} fee {:?}", p.fam, p.addr, p.id, if plain { "port" } else { "native" }, f.shape, f.fee);
    }
    // a direction our execution gets something else in: the tokens' transfer rules (a tax on the way in or out, a
    // transfer refused), where shares of the amounts make the pool's own model exact again
    if !bad.is_empty()
        && let Some(rules) = rules(m, p, f, &fr, &pt, &bad)
    {
        // (a direction our execution cannot take is a bad one: its edge carries nothing)
        let dead = [(0u8, 1u8), (1, 0)].into_iter().filter(|d| rules[d.0 as usize].is_none()).collect();
        put_arc(p, Arc::new(Port::Ruled(pt, rules)), Some(dead));
        return Some(pack(&rules));
    }
    // a tax no share or cap reproduces: each token's own transfer simulated around the pool's model, kept where it is
    // exact for our execution both ways
    if !bad.is_empty()
        && matches!(p.fam, Fam::V2 | Fam::V3 | Fam::V4)
        && let Some(q) = { let g = m.graph(); g.ids.get(&(p.addr, p.id)).or_else(|| g.home.get(&p.addr)).copied() }
    {
        let sim = Arc::new(Port::Sim(pt.clone()));
        let (seen, still) = on_trial(p, sim.clone(), || exact_dirs(m, p, f, &fr, &sim, [a, b], Some(q)));
        if rdbg(p) {
            eprintln!("learn {:?} {} {}: transfers simulated, paid at {seen} sizes, not exact {still:?}", p.fam, p.addr, p.id);
        }
        if still.is_empty() && seen > 0 {
            put_arc(p, sim, Some(vec![]));
            return Some(sim_aux());
        }
    }
    if bad.len() == 2 || !plain {
        LEARN_NO[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return None;
    }
    // a hook that never executes for our executor is proven by its interface (v4hooks Kind::Never): no quote to compare
    if seen == 0 && !matches!(&*pt, Port::V4h(q) if q.kind == v4hooks::Kind::Never) {
        // nothing executes: the pool stays on revm (a one-unit revert cannot establish a halt)
        LEARN_NO[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return None;
    }
    put_arc(p, pt, Some(bad)).then_some(f.aux)
}

/// The sizes a model is compared at, per direction: a hundred-thousandth, a hundredth and one token of the input.
fn sizes(m: &Mirror, t: Address) -> [U256; 3] {
    let d = dec_of(m, t);
    [d.saturating_sub(5), d.saturating_sub(2), d].map(|e| U256::from(10u8).pow(U256::from(e)))
}

/// A model against our own execution at three sizes each way (any family; untestable: the revm reference): how many
/// sizes paid, and the directions (i, j) that are not exact.
fn exact_dirs(m: &Mirror, p: &Pool, f: &Info, fr: &Info, pt: &Port, [a, b]: [usize; 2], q: Option<u32>) -> (usize, Vec<(u8, u8)>) {
    let (mut seen, mut bad) = (0, vec![]);
    for (i, j) in [(a, b), (b, a)] {
        let mut ok_dir = true;
        for x in sizes(m, p.tokens[i]) {
            let y = run(m, p, || swap(m, p, pt, i, j, x));
            if rdbg(p) {
                let ours = q.and_then(|q| crate::exec::exact_for_us(m, m.graph(), &HashMap::from([(q, *f)]), (q, i as u8, j as u8), x, y));
                eprintln!("learn {} {i}->{j} x {x}: port {y:?} ours {ours:?} revm {:?} (pool index {q:?})", p.addr, quote(m, p, fr, i, j, x));
            }
            // the port must be what our own execution gets (any family); untestable: the revm reference
            if let Some(q) = q
                && let Some(ok) = crate::exec::exact_for_us(m, m.graph(), &HashMap::from([(q, *f)]), (q, i as u8, j as u8), x, y)
            {
                if !ok {
                    ok_dir = false;
                    break;
                }
                seen += y.is_some_and(|v| !v.is_zero()) as usize;
                continue;
            }
            if matches!(pt, Port::Routed(_)) {
                ok_dir = false;
                break;
            }
            // no output and a revert are the same to us: nothing trades; the real swap reverting where the port quotes,
            // or the other way round, or different outputs: not exact
            match (quote(m, p, fr, i, j, x).filter(|v| !v.is_zero()), y.filter(|v| !v.is_zero())) {
                (Some(a), Some(b)) if a == b => seen += 1,
                (None, None) => {}
                _ => {
                    ok_dir = false;
                    break;
                }
            }
        }
        if !ok_dir {
            bad.push((i as u8, j as u8));
        }
    }
    (seen, bad)
}

/// Transfer rules under which `inner` (the pool's own model) is exactly what our execution gets, both ways, for a two-token
/// V2, V3 or V4 pool whose `bad` directions it alone is not: per bad direction a share of the pool's payment that does
/// not reach us (fitted to what the real swap leaves us at three sizes: ours = model - floor(model n / 1e6)), else a
/// share of our payment that does not reach the pool (the least n on the same grid under which the hop's own program
/// goes through at the largest size: the pool is asked for its model's output on the kept input, and reverts when
/// less arrived), else nothing where the program fails whatever the share (our execution cannot take that direction: it
/// carries nothing). Kept only if the ruled model then passes the same test as any port, at every size, both ways, and
/// something executes.
fn rules(m: &Mirror, p: &Pool, f: &Info, fr: &Info, inner: &Arc<Port>, bad: &[(u8, u8)]) -> Option<[Option<Rule>; 2]> {
    if !matches!(p.fam, Fam::V2 | Fam::V3 | Fam::V4) || p.tokens.len() != 2 {
        return None;
    }
    // the pool in the graph (a hub's pool by its id, any other by its address): the hop's own program is the judge here
    let g = m.graph();
    let q = g.ids.get(&(p.addr, p.id)).or_else(|| g.home.get(&p.addr)).copied().filter(|&q| g.pools.get(q as usize).is_some_and(|x| x.addr == p.addr && x.id == p.id))?;
    let info = HashMap::from([(q, *f)]);
    let mut rules = [Some([0u32, 0, 0]); 2];
    let dbg = std::env::var("RDBG").is_ok();
    let trial = |r: [Option<Rule>; 2]| Arc::new(Port::Ruled(inner.clone(), r));
    let e6 = U256::from(1_000_000u32);
    let mut caps = [None::<U256>; 2];
    for &(i, j) in bad {
        let (i, j) = (i as usize, j as usize);
        let xs = sizes(m, p.tokens[i]);
        // (input, the model's output, what our execution is left with)
        let v: Vec<(U256, U256, Option<U256>)> = xs.iter().filter_map(|&x| run(m, p, || swap(m, p, inner, i, j, x)).filter(|n| !n.is_zero()).map(|n| (x, n, quote(m, p, fr, i, j, x).filter(|y| !y.is_zero())))).collect();
        if dbg {
            eprintln!("rules {} {i}->{j}: samples (x, model, ours) {v:?}", p.addr);
        }
        // a cap: the larger sizes refused where smaller ones go through; the shares are fitted below it, and the cap is
        // the most our execution moves (bisection on our own swap), on the transfer that limits it (`cap_side` below)
        let through_at = |x: U256| quote(m, p, fr, i, j, x).is_some_and(|y| !y.is_zero());
        let lim = v.iter().position(|s| s.2.is_none()).filter(|&k| k > 0 && v[k..].iter().all(|s| s.2.is_none()));
        let v: Vec<_> = match lim {
            Some(k) => {
                let (mut a, mut b) = (v[k - 1].0, v[k].0);
                while b - a > U256::from(1u8) {
                    let mid = (a + b) >> 1usize;
                    if through_at(mid) { a = mid } else { b = mid }
                }
                // (more sizes under the cap, for the shares)
                let mut w: Vec<_> = v[..k].to_vec();
                for d in [2u8, 10, 100] {
                    let x = a / U256::from(d);
                    if let (false, Some(n)) = (w.iter().any(|s| s.0 == x), run(m, p, || swap(m, p, inner, i, j, x)).filter(|n| !n.is_zero())) {
                        w.push((x, n, quote(m, p, fr, i, j, x).filter(|y| !y.is_zero())));
                    }
                }
                w.sort();
                caps[i] = Some(a);
                w
            }
            None => v,
        };
        // a share of the output: n with floor(model n / 1e6) = model - ours on every sample
        let (mut lo, mut hi) = (U256::ZERO, e6 - U256::from(1u8));
        for &(_, n, y) in &v {
            let t = match y.and_then(|y| n.checked_sub(y)) {
                Some(t) => t,
                None => {
                    (lo, hi) = (e6, U256::ZERO);
                    break;
                }
            };
            lo = lo.max((t * e6).div_ceil(n));
            hi = hi.min(((t + U256::from(1u8)) * e6).div_ceil(n).saturating_sub(U256::from(1u8)));
        }
        if dbg {
            eprintln!("  output share in [{lo}, {hi}]");
        }
        if !v.is_empty() && lo <= hi && !lo.is_zero() {
            rules[i] = Some([0, lo.to::<u32>(), 0]);
            continue;
        }
        // (rounded up: ceil(model n / 1e6) = model - ours, n in ((t - 1) 1e6 / model, t 1e6 / model])
        let (mut lo, mut hi) = (U256::from(1u8), e6 - U256::from(1u8));
        for &(_, n, y) in &v {
            match y.and_then(|y| n.checked_sub(y)).filter(|t| !t.is_zero()) {
                Some(t) => (lo, hi) = (lo.max((t - U256::from(1u8)) * e6 / n + U256::from(1u8)), hi.min(t * e6 / n)),
                None => (lo, hi) = (e6, U256::ZERO),
            }
        }
        if !v.is_empty() && lo <= hi {
            rules[i] = Some([0, lo.to::<u32>() | 0x80_0000, 0]);
            continue;
        }
        // a share of the input (no rule can keep native ETH back): the least n whose program goes through, at the largest
        // size where some share lets it (a size over a transfer cap goes through under none: the cap is found below it)
        if v.is_empty() || p.tokens[i].is_zero() {
            rules[i] = None;
            continue;
        }
        let base = rules;
        let through = |x: U256, n: u32| {
            let r = { let mut r = base; r[i] = Some([n, 0, 0]); r };
            on_trial(p, trial(r), || {
                let y = run(m, p, || swap(m, p, inner, i, j, keep(x, n)?)).filter(|y| !y.is_zero())?;
                crate::exec::reaches(m, m.graph(), &info, (q, i as u8, j as u8), x, y)
            })
        };
        // (it goes through under every larger share while the model still pays something: half, then less and less kept)
        let Some((k, mut b)) = (0..v.len()).rev().find_map(|k| [500_000u32, 900_000, 990_000, 999_000].into_iter().find(|&n| through(v[k].0, n) == Some(true)).map(|n| (k, n))) else {
            if dbg {
                eprintln!("  input share: nothing goes through at any size");
            }
            rules[i] = None;
            continue;
        };
        let x = v[k].0;
        let mut a = 0u32;
        while a < b {
            let n = a + (b - a) / 2;
            if through(x, n) == Some(true) { b = n } else { a = n + 1 }
        }
        rules[i] = (through(x, a) == Some(true)).then_some([a, 0, 0]);
        // (the larger sizes refused under that share: a cap on our payment, between)
        if rules[i].is_some() && k + 1 < v.len() && caps[i].is_none() {
            let (mut lo, mut hi) = (x, v[k + 1].0);
            while hi - lo > U256::from(1u8) {
                let mid = (lo + hi) >> 1usize;
                if through(mid, a) == Some(true) { lo = mid } else { hi = mid }
            }
            caps[i] = Some(lo);
        }
        if dbg {
            eprintln!("  input share {:?} at {x}, cap {:?}", rules[i], caps[i]);
        }
    }
    // the caps found: on the pool's payment where that token is the taxed one (an out share) or ours is WETH / native
    // (a max transaction or wallet of the token bought), else on our payment; one direction at most
    if caps.iter().flatten().count() > 1 {
        return None;
    }
    for i in 0..2 {
        let (Some(x), Some(r)) = (caps[i], rules[i].as_mut()) else { continue };
        let out = r[1] > 0 || r[0] == 0 && (p.tokens[i].is_zero() || p.tokens[i] == crate::graph::WETH);
        let v = if out { run(m, p, || swap(m, p, inner, i, 1 - i, keep(x, r[0])?)) } else { Some(x) };
        r[2] = cap_of(v?, out);
    }
    // the ruled model, as any port: exact for our execution at every size, each way
    let pt = trial(rules);
    let (seen, bad) = on_trial(p, pt.clone(), || exact_dirs(m, p, f, fr, &pt, [0, 1], Some(q)));
    if dbg {
        eprintln!("rules {} {rules:?}: paid at {seen} sizes, not exact {bad:?}", p.addr);
    }
    // (a direction that carries nothing is exact where nothing executes: `exact_dirs` asks that of a None)
    (bad.is_empty() && seen > 0 && rules != [Some([0, 0, 0]); 2]).then_some(rules)
}

/// Whether direction i -> j of this ported pool was found not exact for our execution at learning.
pub fn bad_dir(p: &Pool, i: u8, j: u8) -> bool {
    reg().read().is_ok_and(|r| r.1.contains(&(p.addr, p.id, i, j)))
}

/// Whether a pool can never be swapped by our executor (a gated hook): it carries nothing.
pub fn never(p: &Pool) -> bool {
    port(p).is_some_and(|pt| matches!(&*pt, Port::V4h(q) if q.kind == v4hooks::Kind::Never))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_port_cache_invalidates_and_scales_across_threads() {
        let addr = Address::repeat_byte(0x7e);
        let p = Pool { fam: Fam::V2, addr, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 };
        assert!(port(&p).is_none());
        assert!(put(&p, Port::Plain(997, 1000, 0), None));
        let before = pool_version(&p);
        let other = Pool { id: B256::repeat_byte(0x7e), ..p.clone() };
        assert!(put(&other, Port::Plain(997, 1000, 0), None));
        assert_eq!(pool_version(&p), before);
        let got = port(&p).expect("cached after put");
        assert!(matches!(&*got, Port::Plain(997, 1000, 0)));
        // Update under same key -> GEN increments -> TLS cache invalidates immediately
        assert!(put(&p, Port::Plain(995, 1000, 1), None));
        assert_ne!(pool_version(&p), before);
        let got2 = port(&p).expect("invalidated after second put");
        assert!(matches!(&*got2, Port::Plain(995, 1000, 1)));

        // 4-thread parallel lookup benchmark: global RwLock vs generation-checked TLS cache
        let n = 400_000usize;
        let t_lock = std::time::Instant::now();
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| {
                    let mut sum = 0u64;
                    for _ in 0..n {
                        if let Some(pt) = reg().read().ok().and_then(|r| r.0.get(&(p.addr, p.id)).cloned()) {
                            if let Port::Plain(a, _, _) = *pt {
                                sum = sum.wrapping_add(a);
                            }
                        }
                    }
                    std::hint::black_box(sum);
                });
            }
        });
        let lock_ns = t_lock.elapsed().as_nanos() as f64 / (4 * n) as f64;

        let t_tls = std::time::Instant::now();
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| {
                    let mut sum = 0u64;
                    for _ in 0..n {
                        if let Some(pt) = port(&p) {
                            if let Port::Plain(a, _, _) = *pt {
                                sum = sum.wrapping_add(a);
                            }
                        }
                    }
                    std::hint::black_box(sum);
                });
            }
        });
        let tls_ns = t_tls.elapsed().as_nanos() as f64 / (4 * n) as f64;
        eprintln!("4-thread ports::port lookup: global RwLock {lock_ns:.1} ns/op vs TLS cache {tls_ns:.1} ns/op ({:.2}x)", lock_ns / tls_ns);
    }
}

fn no_rpc() -> &'static crate::graph::Rpc {
    static NO_RPC: std::sync::OnceLock<crate::graph::Rpc> = std::sync::OnceLock::new();
    NO_RPC.get_or_init(|| crate::graph::Rpc::new("http://localhost:0"))
}

/// Strictly read-only Dromos fee key at `ctx` (and `ctx.ts + 1` when `roll` is set), plus `frame_ok`.
/// Returns `None` if not a Dromos port, if any read misses in `g.slots`/`code`, or if `frame_ok`/`dromos_fee` fails.
pub fn dromos_fee_key(
    g: &crate::graph::Graph,
    code: &std::collections::HashMap<Address, crate::quote::Code>,
    p: &Pool,
    ctx: crate::Hdr,
    roll: bool,
) -> Option<(Address, [Option<u32>; 2])> {
    let pt = port(p)?;
    let Port::Clp(q) = &*pt else { return None };
    let (_factory, hook) = clpools::dromos_parts(q)?;
    let eval_one = |c: crate::Hdr| -> Option<u32> {
        let mut m = Mirror::new(g, no_rpc(), c, code);
        m.defer = true;
        m.left.set(0);
        m.ctx = c;
        let fee = guarded(p, || clpools::dromos_fee_at(q, &S(&m), p.addr))?;
        (!m.miss.get()).then_some(fee)
    };
    let f0 = eval_one(ctx)?;
    let f1 = if roll { Some(eval_one(crate::Hdr { ts: ctx.ts + 1, ..ctx })?) } else { None };
    Some((hook, [Some(f0), f1]))
}

/// m2.conf `metric_closed`: 0 today's path for Metric pools (nothing learned, nothing wrapped, no Metric segments); 1 the closed
/// reading (metric::closed: storage words and the clock only) at every Metric call, falling back to the calling path where it
/// declines, and the Metric arm of `segments`; 2 both readings of each quote, compared and counted (`metric_minute`), the calling
/// path's answer used, no Metric segments.
pub static METRIC_CLOSED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// (mode 2: quotes compared, differing; mode 1: closed quotes answered, declined to the calling path; readings learned, refused)
static MC: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// The pool's closed reading, learned at its first use under modes 1 and 2 and kept per pool, price provider and its code (a refused one
/// asked again after 300 s of chain time: a stale feed, say); learned with a read budget of its own, the caller's restored after.
fn mclosed(m: &Mirror, p: &Pool, q: &metric::Params) -> Option<Arc<metric::closed::Closed>> {
    static CACHE: std::sync::LazyLock<RwLock<FxMap<(Address, Address, B256), (Option<Arc<metric::closed::Closed>>, u64)>>> = std::sync::LazyLock::new(Default::default);
    if METRIC_CLOSED.load(Ordering::Relaxed) == 0 {
        return None;
    }
    // (keyed by the provider's code hash too: a new implementation behind the same address is learned again)
    let (k, now) = ((p.addr, q.provider(), m.code_hash(q.provider())?), m.ctx.ts);
    if let Some((c, t)) = CACHE.read().ok()?.get(&k) {
        if c.is_some() || now < t + 300 {
            return c.clone();
        }
    }
    let saved = READS.with(|r| r.replace(PORT_READS));
    let c = metric::closed::learn(q, &S(m), &pool!(metric, p)).map(Arc::new);
    READS.with(|r| r.set(saved));
    MC[if c.is_some() { 4 } else { 5 }].fetch_add(1, Ordering::Relaxed);
    CACHE.write().ok()?.insert(k, (c.clone(), now));
    c
}

/// A Metric call `f` on the State its mode reads: the closed reading in mode 1 (the calling path where it declines).
fn mwith<R>(m: &Mirror, p: &Pool, q: &metric::Params, f: impl Fn(&dyn metric::State) -> R) -> R {
    let s = S(m);
    match METRIC_CLOSED.load(Ordering::Relaxed) {
        1 => metric::closed::with_c(mclosed(m, p, q).as_deref(), &s, f),
        _ => f(&s),
    }
}

/// A Metric quote by mode: mode 2 runs both readings and counts where they differ, answering the calling path's.
fn mquote(m: &Mirror, p: &Pool, q: &metric::Params, i: usize, j: usize, x: U256) -> Option<U256> {
    let (s, mp) = (S(m), pool!(metric, p));
    match METRIC_CLOSED.load(Ordering::Relaxed) {
        1 => match mclosed(m, p, q).and_then(|c| metric::closed::quote_c(&c, q, &s, &mp, i, j, x)) {
            Some(r) => {
                MC[2].fetch_add(1, Ordering::Relaxed);
                r
            }
            None => {
                MC[3].fetch_add(1, Ordering::Relaxed);
                metric::quote(q, &s, &mp, i, j, x)
            }
        },
        2 => {
            let real = metric::quote(q, &s, &mp, i, j, x);
            if let Some(r) = mclosed(m, p, q).and_then(|c| metric::closed::quote_c(&c, q, &s, &mp, i, j, x)) {
                MC[0].fetch_add(1, Ordering::Relaxed);
                if r != real {
                    MC[1].fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut e) = MC_EX.lock() && e.is_none() {
                        *e = Some(format!("{} {} {i}->{j} x {x} block {} ts {}: calling {real:?} closed {r:?}", p.addr, p.id, m.ctx.n, m.ctx.ts));
                    }
                }
            }
            real
        }
        _ => metric::quote(q, &s, &mp, i, j, x),
    }
}

/// Mode 2's first differing quote of the minute (pool, direction, input, context, both answers), for `metric_minute`.
static MC_EX: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// main.rs's minute read of m2.conf `metric_closed`: sets the mode and prints the minute's counts (then zeroes them).
pub fn metric_minute(mode: Option<f64>) {
    METRIC_CLOSED.store(mode.map_or(0, |v| v as u8), Ordering::Relaxed);
    let c: Vec<u64> = MC.iter().map(|a| a.swap(0, Ordering::Relaxed)).collect();
    if c.iter().any(|v| *v > 0) {
        eprintln!("metric_closed {}: compared {} differing {} | closed {} declined {} | learned {} refused {}", METRIC_CLOSED.load(Ordering::Relaxed), c[0], c[1], c[2], c[3], c[4], c[5]);
    }
    if let Some(e) = MC_EX.lock().ok().and_then(|mut e| e.take()) {
        eprintln!("metric_closed differs: {e}");
    }
}

/// The Metric arm of `segments` (mode 1): the closed reading's segments with their integer ends and per-segment bounds.
fn metric_segments(m: &Mirror, p: &Pool, q: &metric::Params, i: usize, j: usize) -> Option<crate::native::segments::Segments> {
    if METRIC_CLOSED.load(Ordering::Relaxed) != 1 {
        return None;
    }
    let c = mclosed(m, p, q)?;
    let full = metric::closed::segments_full(&c, q, &S(m), &pool!(metric, p), i, j)?;
    let segs = full.segs.iter().map(|g| crate::native::segments::SwapSegment { input_start: g.input_start, input_end: g.input_end, output_start: g.output_start, p: g.p, q: g.q }).collect();
    // (per segment: its start, its rate, its bound both ways, no dust)
    let at = full.segs.iter().zip(&full.bound).map(|(g, b)| [g.input_start, g.p, *b, *b]).collect();
    crate::native::segments::Segments::assembled(segs, full.ends, full.complete, at)
}

/// For the first pass's verify: whether the exact Metric quote refuses input x by rule (`metric::closed::refusal`: "hole" a few
/// units past a bin's end, "dust" below the least input that pays a unit, "cap" past the cap), so that such a refusal counts as
/// the pool's; None where no rule explains a refusal (a disagreement) or the pool has no closed reading.
pub fn metric_refusal(m: &Mirror, p: &Pool, i: usize, j: usize, x: U256) -> Option<&'static str> {
    let pt = port(p)?;
    let Port::Metric(q) = &*pt else { return None };
    let c = mclosed(m, p, q)?;
    guarded(p, || metric::closed::refusal(&c, q, &S(m), &pool!(metric, p), i, j, x))
}
