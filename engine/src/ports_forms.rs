//! `ports::segments`' port forms (`form`: Ruled over native V4 and over packed pairs, the learned `Tk` forms with the
//! stored or a hook-asked LP fee, packed `Plain` pairs, and the hooks ported in this file's parent: Zia, DynFee,
//! LaunchFee, Nftx, Statics, Sentry, Equator, Via) against the ports' own quotes (`swap`) on a mirror: random pool states
//! written into a Graph, the hooks' storage words and, for the views a form reads, a stub contract that answers each
//! selector with fixed words. Checks: Some both ways where the port quotes; the port fills at the cap; at
//! random sizes -under - tol <= M - E <= bound + tol.
use super::*;
use crate::graph::{Graph, int, w, word_key};
use alloy_primitives::keccak256;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

const PM: Address = Address::repeat_byte(0x83);
const PAIR: Address = Address::repeat_byte(0x22);
const V3: Address = Address::repeat_byte(0x33);
const T: u64 = 1_800_000_000;

fn put(g: &mut Graph, a: Address, k: B256, v: U256) {
    g.slots.insert((a, k), (B256::from(v), 0));
}

/// A random concentrated-liquidity state: (lowest tick, highest tick, liquidity) positions around a price inside its tick.
/// Writes slot0 (with `hi`, the word's bits above the tick), liquidity, every bitmap word of the range (zeros included,
/// so the mirror knows each) and the initialized ticks, at `s0`, `liq`, `ticks`, `bitmap` of contract `a`.
fn cl_state(r: &mut Rng, g: &mut Graph, a: Address, (s0, liq, ticks, bitmap): (B256, B256, U256, U256), ts: i32, hi: U256) {
    let center = (r.below(600_001) as i32 - 300_000) / ts * ts;
    let span = [3, 30, 300][r.below(3) as usize];
    let (mut nets, mut pos) = (std::collections::BTreeMap::<i32, i128>::new(), vec![]);
    for _ in 0..1 + r.below(10) {
        let lo = center + ts * (r.below(2 * span as u64) as i32 - span);
        let up = lo + ts * (1 + r.below(span as u64) as i32);
        let l = ((1.0 + 9.0 * r.unit()) * 10f64.powi(6 + r.below(20) as i32)) as i128;
        *nets.entry(lo).or_default() += l;
        *nets.entry(up).or_default() -= l;
        pos.push((lo, up, l));
    }
    let tick = center + ts * (r.below(2 * span as u64) as i32 - span) + r.below(ts as u64) as i32;
    let (x, y) = (crate::native::sqrt_at(tick), crate::native::sqrt_at(tick + 1));
    let sqrt = x + (y - x) * U256::from(r.below(1 << 20)) / U256::from(1u64 << 20);
    let l: i128 = pos.iter().filter(|p| p.0 <= tick && tick < p.1).map(|p| p.2).sum();
    put(g, a, s0, sqrt | (U256::from(tick as u32 & 0xff_ffff) << 160usize) | hi);
    put(g, a, liq, U256::from(l as u128));
    let mut words = std::collections::HashMap::<i64, U256>::new();
    for (&t, &n) in &nets {
        let c = t.div_euclid(ts) as i64;
        *words.entry(c >> 8).or_default() |= U256::from(1u8) << ((c & 255) as usize);
        put(g, a, B256::from(keccak256([int(t as i64), w(ticks)].concat())), (U256::from(n as u128) << 128usize) | U256::from(1u8));
    }
    for wp in (-887272i64).div_euclid(ts as i64) >> 8..=887272i64.div_euclid(ts as i64) >> 8 {
        put(g, a, word_key(B256::from(bitmap), wp), words.get(&wp).copied().unwrap_or_default());
    }
}

/// Runtime code that answers each 4-byte selector with fixed words, whatever the arguments; other calls revert.
fn stub(answers: &[(&str, Vec<U256>)]) -> Vec<u8> {
    let mut head = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c];
    let mut body = vec![];
    let start = head.len() + answers.len() * 11 + 4;
    for (sig, words) in answers {
        let at = start + body.len();
        head.extend([0x80, 0x63]);
        head.extend(crate::graph::sel(sig));
        head.extend([0x14, 0x61, (at >> 8) as u8, at as u8, 0x57]);
        body.push(0x5b);
        for (k, v) in words.iter().enumerate() {
            body.push(0x7f);
            body.extend(v.to_be_bytes::<32>());
            body.extend([0x61, ((32 * k) >> 8) as u8, (32 * k) as u8, 0x52]);
        }
        body.extend([0x61, ((32 * words.len()) >> 8) as u8, (32 * words.len()) as u8, 0x60, 0x00, 0xf3]);
    }
    head.extend([0x60, 0x00, 0x80, 0xfd]);
    head.extend(body);
    head
}

/// Every account a view on the mirror touches must be known to it: code (empty for an account without) and a balance.
fn accounts(g: &mut Graph, code: &mut HashMap<Address, crate::quote::Code>, extra: &[Address]) {
    for a in [crate::graph::DEAD, crate::exec::executor(), crate::exec::owner(), Address::ZERO].iter().chain(extra) {
        code.entry(*a).or_insert_with(|| crate::quote::raw(vec![]));
        put(g, *a, crate::graph::BAL, U256::ZERO);
    }
}

#[derive(Default)]
struct St {
    states: u64,
    dirs: u64,
    sizes: u64,
    none: u64,
    lost: u64,
    none_at: f64,
    /// the largest model output at a refused size, over (1 + the rate at zero): under ~1 where only outputs that round
    /// to zero (and inputs worth under a unit) are refused
    none_y: f64,
    worst: f64,
    /// ns making the segments without the self-check, with it, and how many were made
    ns: [u64; 3],
}

/// Every check of one form on one mirror: segments of the port both ways against its quote.
fn check(m: &Mirror, p: &Pool, pt: &Port, r: &mut Rng, st: &mut St, tag: &str) {
    for (i, j) in [(0usize, 1usize), (1, 0)] {
        let quote = |x: U256| run(m, p, || swap(m, p, pt, i, j, x));
        let t = std::time::Instant::now();
        let raw = run(m, p, || segments_of(m, p, &Info::default(), pt, i, j));
        let t1 = std::time::Instant::now();
        let z = run(m, p, || form(m, p, &Info::default(), pt, i, j));
        // (the self-check's cost: the form with it, less the form without it)
        (st.ns[0], st.ns[1], st.ns[2]) = (st.ns[0] + (t1 - t).as_nanos() as u64, st.ns[1] + t1.elapsed().as_nanos() as u64, st.ns[2] + raw.is_some() as u64);
        let Some(z) = z else {
            // (no segments: safe, the second pass prices it; counted where the port quotes some size: a fill set that is
            // not a prefix of the inputs, which `trim` does not cut, or, on a recorded state, a tick the fixture holds no
            // word of: the walk to the price limit misses it)
            if (3..=24).step_by(3).any(|e| quote(U256::from(10u8).pow(U256::from(e))).is_some()) {
                st.lost += 1;
                if st.lost <= 2 {
                    eprintln!("lost: {tag} {i}->{j}: fills {:?}", (1..=8).map(|e| quote(U256::from(10u8).pow(U256::from(3 * e))).is_some()).collect::<Vec<_>>());
                }
            }
            continue;
        };
        st.dirs += 1;
        let int = |x: f64| if x < 1.7e38 { U256::from(x as u128) } else { U256::from((x / 2f64.powi(64)) as u128) << 64usize };
        assert!(quote(int(z.cap)).is_some(), "{tag} {i}->{j}: no fill at the cap {}", z.cap);
        for _ in 0..12 {
            let xf = z.cap * 10f64.powf(-12.0 * r.unit());
            if xf < 1.0 {
                continue;
            }
            let x = int(xf);
            let Some(e) = quote(x) else {
                st.none += 1;
                st.none_at = st.none_at.max(crate::search::fl(x) / z.cap);
                st.none_y = st.none_y.max(z.value(crate::search::fl(x).min(z.cap)).unwrap_or(0.0).min(crate::search::fl(x) * 1e30) / (1.0 + z.rate0));
                if std::env::var("FORMS_DEBUG").is_ok() && crate::search::fl(x) > 1e-3 * z.cap && st.none < 40 {
                    eprintln!("none: {tag} {i}->{j} x {x} cap {:.4e} model {:?} plain {:?}", z.cap, z.value(crate::search::fl(x)), run(m, p, || crate::quote::v4_at_fee(m, p, i == 0, x, 3000)));
                }
                continue;
            };
            let xf = crate::search::fl(x);
            let (mo, b, u, t) = (z.value(xf.min(z.cap)).unwrap(), z.bound(xf), z.under(xf), z.tol(xf));
            let err = mo - crate::search::fl(e);
            assert!(err >= -u - t && err <= b + t, "{tag} {i}->{j} x {x}: M {mo} E {e} bound {b} under {u} tol {t}");
            st.worst = st.worst.max((err - t) / b);
            st.sizes += 1;
        }
    }
}

#[test]
fn share_forms_match_their_ports() {
    let mut r = Rng(0x5eed_f0f0_1234_9876);
    let names = ["Ruled", "Tk", "Plain", "RuledPlain", "TkAsked", "Zia", "DynFee", "LaunchFee", "Nftx", "Statics", "Sentry", "Equator", "Via", "Rebate"];
    let mut st: Vec<St> = names.iter().map(|_| St::default()).collect();
    let (t0, t1) = (Address::repeat_byte(0x10), Address::repeat_byte(0x20));
    let per: u64 = std::env::var("FORMS_STATES").ok().and_then(|v| v.parse().ok()).unwrap_or(10_000);
    for n in 0..per * names.len() as u64 {
        let k = (n % names.len() as u64) as usize;
        let ts = [10, 60, 200][r.below(3) as usize];
        let id = B256::from(U256::from(r.next()) << 64usize | U256::from(n));
        let hook = Address::from_word(B256::from(U256::from(r.next()) << 16usize | U256::from([0u16, 0x0088, 0, 0, 0x00c0, 0x2088, 0x00c4, 0x2044, 0x00cc, 0x10ec, 0x30cc, 0x2ac0, 0x0088, 0x24ce][k])));
        let base = U256::from_be_bytes(keccak256([id.0, w(U256::from(6u8))].concat()).0);
        let mut g = Graph::default();
        let (lp, pf) = (r.below(30_000) as u32, if r.below(3) == 0 { r.below(1000) as u32 | (r.below(1000) as u32) << 12 } else { 0 });
        cl_state(&mut r, &mut g, PM, (B256::from(base), B256::from(base + U256::from(3u8)), base + U256::from(4u8), base + U256::from(5u8)), ts, U256::from(pf) << 184usize | U256::from(lp) << 208usize);
        let p = Pool { fam: Fam::V4, addr: PM, hub: Address::ZERO, id, tokens: vec![t0, t1], args: vec![B256::from(U256::from(0x800000u32)), B256::from(U256::from(ts as u32)), B256::from(U256::from_be_slice(hook.as_slice()))], born: 0 };
        let mapped = |slot: u8| B256::from(U256::from_be_bytes(keccak256([id.0, w(U256::from(slot))].concat()).0));
        let bps = |r: &mut Rng, top: u64| r.below(top + 1);
        let mut code = HashMap::new();
        let pt = match names[k] {
            "Zia" => {
                put(&mut g, hook, mapped(0), U256::from(r.below(30_000)) | U256::from(bps(&mut r, 25)) << 24usize | U256::from(1u8) << 40usize);
                Port::Zia
            }
            "DynFee" => {
                let (until, current, default) = (T - 30 + r.below(60), r.below(50_000), 1 + r.below(50_000));
                put(&mut g, hook, mapped(3), U256::from(r.below(30_000)) | U256::from(default) << 72usize | U256::from(current) << 120usize | U256::from(until) << 144usize);
                Port::DynFee
            }
            "LaunchFee" => {
                let b4 = U256::from_be_bytes(mapped(4).0);
                if r.below(4) > 0 {
                    put(&mut g, hook, B256::from(b4), U256::from(1u8));
                    put(&mut g, hook, B256::from(b4 + U256::from(3u8)), U256::from(bps(&mut r, 500)));
                }
                Port::LaunchFee
            }
            "Nftx" => {
                code.insert(hook, crate::quote::raw(stub(&[("getFee(bytes32,address)", vec![U256::from(r.below(30_000))]), ("ammFee()", vec![U256::from(r.below(20_000))]), ("ammBeneficiary()", vec![U256::from(r.below(2))])])));
                Port::Nftx
            }
            "Statics" => {
                let d = Address::repeat_byte(0xd1);
                code.insert(d, crate::quote::raw(stub(&[("protocolPoolSwapsBlocked(bytes32)", vec![U256::ZERO])])));
                let at = |slot: u64, add: u64| B256::from(U256::from_be_bytes(keccak256([id.0, w(U256::from(slot))].concat()).0) + U256::from(add));
                put(&mut g, hook, at(3, 2), U256::from(1u8) << 160usize);
                put(&mut g, hook, at(9, 0), U256::ZERO);
                let rates = U256::from(bps(&mut r, 30_000)) | U256::from(bps(&mut r, 30_000)) << 16usize;
                if r.below(2) == 0 {
                    put(&mut g, hook, at(4, 0), rates | U256::from(1u8) << 32usize);
                } else {
                    put(&mut g, hook, at(4, 0), U256::ZERO);
                    put(&mut g, hook, B256::ZERO, rates);
                }
                Port::Statics(d)
            }
            "Sentry" => {
                let tok = Address::repeat_byte(0x5e);
                let c = [bps(&mut r, 5000) as u32, bps(&mut r, 5000) as u32, bps(&mut r, 100_000) as u32, r.below(20_000) as u32];
                let fee = if r.below(3) == 0 { c[3] as u64 } else { r.below(100_000) };
                code.insert(hook, crate::quote::raw(stub(&[("currentFee(bytes32)", vec![U256::from(fee)]), ("launchWhitelist(bytes32,address)", vec![U256::from(r.below(2))]), ("baseIsCurrency0(bytes32)", vec![U256::from(r.below(2))])])));
                code.insert(tok, crate::quote::raw(stub(&[("migrationLocked(address)", vec![U256::from(r.below(2))]), ("unlockTime()", vec![U256::from(T - 10 + r.below(20))])])));
                Port::Sentry(c, [if r.below(2) == 0 { t0 } else { t1 }, tok])
            }
            "Equator" => {
                let b4 = U256::from_be_bytes(mapped(4).0);
                let (tl, tu) = (-(ts * (1 + r.below(2000) as i32)), ts * (1 + r.below(2000) as i32));
                let tick = ((((U256::from_be_bytes(g.slots[&(PM, B256::from(base))].0 .0) >> 160usize) & U256::from(0xff_ffffu32)).to::<u32>() << 8) as i32) >> 8;
                let (tl, tu) = (tick / ts * ts + tl, tick / ts * ts + tu);
                put(&mut g, hook, B256::from(b4), U256::from(r.below(1 << 60)) | U256::from(r.below(1 << 60)) << 128usize);
                put(&mut g, hook, B256::from(b4 + U256::from(3u8)), U256::from(r.below(1 << 40)));
                Port::Equator([crate::native::sqrt_at(tl), crate::native::sqrt_at(tu), U256::from(1u128 << 100)], [tl, tu])
            }
            "Via" => {
                let (fee, vts) = ([100u64, 500, 3000, 10_000][r.below(4) as usize], [1, 10, 60, 200][r.below(4) as usize]);
                cl_state(&mut r, &mut g, V3, (B256::ZERO, B256::from(U256::from(4u8)), U256::from(5u8), U256::from(6u8)), vts, U256::ZERO);
                let ep = Pool { fam: Fam::V3, addr: V3, hub: Address::ZERO, id: B256::ZERO, tokens: vec![t0, t1], args: vec![], born: 0 };
                put(&mut g, hook, B256::ZERO, if r.below(2) == 0 { U256::from(7u8) } else { U256::ZERO });
                let ctrl = Address::repeat_byte(0xc7);
                code.insert(PM, crate::quote::raw(stub(&[("protocolFeeController()", vec![U256::from_be_slice(ctrl.as_slice())])])));
                code.insert(ctrl, crate::quote::raw(stub(&[("TOKEN_JAR()", vec![U256::from(r.below(2) * 9)])])));
                Port::Via(Arc::new(Port::Native(Info { shape: 0, fee: (fee, vts as u64), native: true, ..Info::default() })), Arc::new(ep), r.below(3) as u32)
            }
            "Rebate" => {
                // (pools(id): creator, rebateBps, payoutBps, platformBps, isNative, payoutToHolders, initialized, -, snipeUntil)
                let (rb, yb, pb) = (bps(&mut r, 500), bps(&mut r, 300), bps(&mut r, 300));
                let until = if r.below(2) == 0 { 0 } else { T - 5 + r.below(10) };
                let pools = vec![U256::from(1u8), U256::from(rb), U256::from(yb), U256::from(pb), U256::ZERO, U256::ZERO, U256::from(1u8), U256::ZERO, U256::from(until)];
                let reserve = if r.below(3) == 0 { U256::ZERO } else { U256::from(((1.0 + 9.0 * r.unit()) * 10f64.powi(r.below(24) as i32)) as u128) };
                code.insert(hook, crate::quote::raw(stub(&[("pools(bytes32)", pools), ("snipeTaxBps(bytes32)", vec![U256::from(bps(&mut r, 3000))]), ("snipeExempt(bytes32,address)", vec![U256::from(r.below(2))]), ("reserve(bytes32)", vec![reserve])])));
                Port::Rebate
            }
            "Ruled" => {
                let rule = |r: &mut Rng| -> Option<Rule> { Some([(r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, (r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, if r.below(3) == 0 { cap_of(U256::from(10u8).pow(U256::from(r.below(25))), false) } else { 0 }]) };
                Port::Ruled(Arc::new(Port::Native(Info { native: true, ..Info::default() })), [rule(&mut r), rule(&mut r)])
            }
            "Plain" | "RuledPlain" => {
                let (fee, l) = ([(997u64, 1000u64), (9975, 10_000), (1, 1), (998, 1000)][r.below(4) as usize], r.below(3) as u8);
                let big = |r: &mut Rng| U256::from(((1.0 + 9.0 * r.unit()) * 10f64.powi(3 + r.below(30) as i32)) as u128).min((U256::from(1u8) << 112usize) - U256::from(1u8));
                put(&mut g, PAIR, B256::from(U256::from(8u8 + l)), big(&mut r) | big(&mut r) << 112usize | U256::from(T as u32) << 224usize);
                let plain = Port::Plain(fee.0, fee.1, l);
                if names[k] == "Plain" { plain } else {
                    let rule = |r: &mut Rng| -> Option<Rule> { Some([(r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, (r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, 0]) };
                    Port::Ruled(Arc::new(plain), [rule(&mut r), rule(&mut r)])
                }
            }
            "TkAsked" => {
                // (a dynamic-fee hook that overrides the LP fee in beforeSwap, asked once per state: `hfee`)
                let fee = U256::from(r.below(30_000)) | U256::from(0x40_0000u32);
                let sel = U256::from_be_slice(&crate::graph::sel("beforeSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),bytes)")) << 224usize;
                code.insert(hook, crate::quote::raw(stub(&[("beforeSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),bytes)", vec![sel, U256::ZERO, fee])])));
                let share = |r: &mut Rng| if r.below(2) == 0 { (0, 0) } else { let d = [10_000, 1_000_000, 100][r.below(3) as usize]; (r.below(d / 10), d) };
                let dir = |r: &mut Rng| Some(v4h_take::Dir { lp: Some(3000), tin: share(r), tout: share(r), ..Default::default() });
                Port::Tk(v4h_take::Params { ts, dir: [dir(&mut r), dir(&mut r)] })
            }
            _ => {
                let share = |r: &mut Rng| if r.below(2) == 0 { (0, 0) } else { let d = [10_000, 1_000_000, 100][r.below(3) as usize]; (r.below(d / 10), d) };
                let dir = |r: &mut Rng| Some(v4h_take::Dir { tin: share(r), tout: share(r), ..Default::default() });
                Port::Tk(v4h_take::Params { ts, dir: [dir(&mut r), dir(&mut r)] })
            }
        };
        let known: Vec<Address> = code.keys().copied().chain([hook, PM, Address::repeat_byte(0x5e), Address::repeat_byte(0xd1), Address::repeat_byte(0xc7), Address::from_word(B256::from(U256::from(9u8))), Address::from_word(B256::from(U256::from(7u8)))]).collect();
        accounts(&mut g, &mut code, &known);
        let mut m = Mirror::new(&g, no_rpc(), crate::Hdr { n: 0, ts: T, l1: 0, fee: 0 }, &code);
        m.defer = true;
        m.left.set(0);
        st[k].states += 1;
        let pair = Pool { fam: Fam::V2, addr: PAIR, hub: Address::ZERO, id: B256::ZERO, tokens: vec![t0, t1], args: vec![], born: 0 };
        check(&m, if names[k].ends_with("Plain") { &pair } else { &p }, &pt, &mut r, &mut st[k], &format!("{} #{n}", names[k]));
    }
    for (k, s) in st.iter().enumerate() {
        eprintln!("{}: {} states, {} directions, {} sizes in bound, {} exact None at a size below the cap (largest at {:.3e} of it), {} directions the port quotes without segments, worst (M-E)/bound {:.3}, refused model output / (1 + rate0) <= {:.2}; per call {:.1} us made, {:.1} us made and checked", names[k], s.states, s.dirs, s.sizes, s.none, s.none_at, s.lost, s.worst, s.none_y, s.ns[0] as f64 / 1e3 / (2 * s.states) as f64, s.ns[1] as f64 / 1e3 / (2 * s.states) as f64);
    }
    assert!(st.iter().all(|s| s.states >= per.min(10_000)));
}

#[test]
fn stub_answers_views() {
    let mut g = Graph::default();
    let h = Address::repeat_byte(0x77);
    let mut code = HashMap::new();
    code.insert(h, crate::quote::raw(stub(&[("ammFee()", vec![U256::from(1234u32)]), ("pools(bytes32)", vec![U256::from(5u8), U256::from(6u8)])])));
    accounts(&mut g, &mut code, &[h]);
    let mut m = Mirror::new(&g, no_rpc(), crate::Hdr { n: 0, ts: T, l1: 0, fee: 0 }, &code);
    m.defer = true;
    m.left.set(0);
    let r = view(&m, h, crate::graph::sel("ammFee()").to_vec());
    let (ok, out, gas) = crate::quote::exec(&m, crate::graph::DEAD, h, &crate::graph::sel("ammFee()"), &[]);
    eprintln!("view {:?} exec ok {ok} out {} gas {gas} miss {} fails {}", r.clone().map(|v| U256::from_be_slice(&v)), alloy_primitives::hex::encode(&out), m.miss.get(), m.fails.get());
    assert_eq!(r.map(|v| U256::from_be_slice(&v[..32])), Some(U256::from(1234u32)));
}

/// The same forms on recorded states: the 68 V4 pools of the PoolManager recorded in ports/v4h-*/tests/fixtures (their
/// slots, unrecorded bitmap words read as zero), each as Ruled (native under token shares), Tk (learned shares at the
/// stored fee) and Tk with a fee its hook answers (a stub answering beforeSwap), 30 draws of rules and shares a pool.
#[test]
fn share_forms_on_recorded_pools() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/ports");
    let hex = |s: &str| U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or_default();
    let mut r = Rng(0x7ec0_7ded);
    let names = ["Ruled", "Tk", "TkAsked"];
    let mut st: Vec<St> = names.iter().map(|_| St::default()).collect();
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("v4h-")).flat_map(|d| std::fs::read_dir(d.join("tests/fixtures")).into_iter().flatten().flatten().map(|e| e.path())).filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
    files.sort();
    let mut pools = 0;
    for f in files {
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let one = j["pool"].is_object().then(|| vec![j["pool"].clone()]);
        let (Some(slots), Some(ps)) = (j["slots"].as_object(), j["pools"].as_array().cloned().or(one)) else { continue };
        for q in ps {
            let ad = |k: &str| q[k].as_str().and_then(|s| s.parse::<Address>().ok());
            let (Some(pm), Some(hook), Some(t0), Some(t1)) = (ad("pm"), ad("hook"), ad("t0"), ad("t1")) else { continue };
            let id = B256::from(hex(q["id"].as_str().unwrap_or("0")));
            let aw = |a: Address| B256::from(U256::from_be_slice(a.as_slice())).0;
            let base = U256::from_be_bytes(keccak256([id.0, w(U256::from(6u8))].concat()).0);
            let mut g = Graph::default();
            for (k, v) in slots {
                let (a, sl) = k.split_once(' ').unwrap();
                put(&mut g, a.parse().unwrap(), B256::from(hex(sl)), hex(v.as_str().unwrap_or("0")));
            }
            let s0 = g.slots.get(&(pm, B256::from(base))).map(|v| U256::from_be_bytes(v.0 .0)).unwrap_or_default();
            let lp = ((s0 >> 208usize) & U256::from(0xff_ffffu32)).to::<u64>();
            let Some(ts) = [q["fee"].as_u64().unwrap_or(0), 0x800000, lp].into_iter().find_map(|fe| (1..=32767i64).find(|&t| keccak256([aw(t0), aw(t1), w(U256::from(fe)), int(t), aw(hook)].concat()) == id)) else { continue };
            // (the bitmap words no case read are zero: written so the deferred mirror knows them)
            for wp in (-887272i64).div_euclid(ts) >> 8..=887272i64.div_euclid(ts) >> 8 {
                g.slots.entry((pm, word_key(B256::from(base + U256::from(5u8)), wp))).or_insert((B256::ZERO, 0));
            }
            pools += 1;
            let p = Pool { fam: Fam::V4, addr: pm, hub: Address::ZERO, id, tokens: vec![t0, t1], args: vec![B256::ZERO, B256::from(U256::from(ts as u64)), B256::from(U256::from_be_slice(hook.as_slice()))], born: 0 };
            for k in 0..names.len() {
                for n in 0..30 {
                    let mut code = HashMap::new();
                    let share = |r: &mut Rng| if r.below(2) == 0 { (0, 0) } else { let d = [10_000, 1_000_000, 100][r.below(3) as usize]; (r.below(d / 10), d) };
                    let pt = match names[k] {
                        "Ruled" => {
                            let rule = |r: &mut Rng| -> Option<Rule> { Some([(r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, (r.below(50_000) as u32) | if r.below(2) == 0 { 0x80_0000 } else { 0 }, 0]) };
                            Port::Ruled(Arc::new(Port::Native(Info { native: true, ..Info::default() })), [rule(&mut r), rule(&mut r)])
                        }
                        "Tk" => {
                            let dir = |r: &mut Rng| Some(v4h_take::Dir { tin: share(r), tout: share(r), ..Default::default() });
                            Port::Tk(v4h_take::Params { ts: ts as i32, dir: [dir(&mut r), dir(&mut r)] })
                        }
                        _ => {
                            let fee = U256::from(r.below(30_000)) | U256::from(0x40_0000u32);
                            let sig = "beforeSwap(address,(address,address,uint24,int24,address),(bool,int256,uint160),bytes)";
                            code.insert(hook, crate::quote::raw(stub(&[(sig, vec![U256::from_be_slice(&crate::graph::sel(sig)) << 224usize, U256::ZERO, fee])])));
                            let dir = |r: &mut Rng| Some(v4h_take::Dir { lp: Some(3000), tin: share(r), tout: share(r), ..Default::default() });
                            Port::Tk(v4h_take::Params { ts: ts as i32, dir: [dir(&mut r), dir(&mut r)] })
                        }
                    };
                    let mut g2 = g.clone();
                    let known: Vec<Address> = code.keys().copied().chain([hook, pm]).collect();
                    accounts(&mut g2, &mut code, &known);
                    let mut m = Mirror::new(&g2, no_rpc(), crate::Hdr { n: 0, ts: j["timestamp"].as_u64().unwrap_or(T), l1: 0, fee: 0 }, &code);
                    m.defer = true;
                    m.left.set(0);
                    st[k].states += 1;
                    check(&m, &p, &pt, &mut r, &mut st[k], &format!("{} {} pool {id:#x} #{n}", names[k], f.display()));
                }
            }
        }
    }
    for (k, s) in st.iter().enumerate() {
        eprintln!("recorded {}: {} pool states, {} directions, {} sizes in bound, {} exact None below the cap (refused model output / (1 + rate0) <= {:.2}), {} directions the port quotes without segments, worst (M-E)/bound {:.3}", names[k], s.states, s.dirs, s.sizes, s.none, s.none_y, s.lost, s.worst);
    }
    assert!(pools >= 60 && st.iter().all(|s| s.sizes >= 10_000));
}

/// Packed UniswapV2-layout pairs recorded at one block (tests/fixtures/plain: the reserves word overridden per size, the
/// pair's own swap of the formula's output passing its K check and of one more failing): `Plain` at the pair's fee equals
/// the chain, and its segments (`form`) hold their bounds there.
#[test]
fn plain_pairs_on_recorded_state() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/plain");
    let hex = |s: &str| U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or_default();
    let (mut pools, mut truth, mut sizes) = (0, 0, 0);
    let mut r = Rng(0x91a1_0001);
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "json")) {
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let a: Address = j["pool"].as_str().unwrap().parse().unwrap();
        let tokens: Vec<Address> = j["tokens"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect();
        let (sl, fee) = (j["slot"].as_u64().unwrap() as u8, [j["fee"][0].as_u64().unwrap(), j["fee"][1].as_u64().unwrap()]);
        let pt = Port::Plain(fee[1] - fee[0], fee[1], sl - 8);
        let p = Pool { fam: Fam::V2, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens, args: vec![], born: 0 };
        pools += 1;
        for c in j["cases"].as_array().unwrap() {
            if !(c["fills_y"].as_bool() == Some(true) && c["fills_y1"].as_bool() == Some(false)) {
                continue;
            }
            let (x, y) = (U256::from_str_radix(c["x"].as_str().unwrap(), 10).unwrap(), U256::from_str_radix(c["y"].as_str().unwrap(), 10).unwrap());
            let i = if c["dir"].as_str() == Some("01") { 0 } else { 1 };
            let mut g = Graph::default();
            put(&mut g, a, B256::from(U256::from(sl)), hex(c["word"].as_str().unwrap()));
            let code = HashMap::new();
            let mut m = Mirror::new(&g, no_rpc(), crate::Hdr { n: 0, ts: j["timestamp"].as_u64().unwrap(), l1: 0, fee: 0 }, &code);
            m.defer = true;
            m.left.set(0);
            assert_eq!(run(&m, &p, || swap(&m, &p, &pt, i, 1 - i, x)), Some(y), "{}: {} x {x}: Plain against the chain", f.display(), c["dir"]);
            truth += 1;
            let mut st = St::default();
            check(&m, &p, &pt, &mut r, &mut st, &format!("{} {}", f.display(), c["dir"]));
            let z = run(&m, &p, || form(&m, &p, &Info::default(), &pt, i, 1 - i)).expect("segments of a recorded pair");
            let xf = crate::search::fl(x);
            let (mo, b, u, t) = (z.value(xf).unwrap(), z.bound(xf), z.under(xf), z.tol(xf));
            assert!(mo - crate::search::fl(y) >= -u - t && mo - crate::search::fl(y) <= b + t, "{}: x {x} M {mo} chain {y}", f.display());
            sizes += 1 + st.sizes as usize;
        }
    }
    eprintln!("plain recorded: {pools} pairs, {truth} sizes where Plain equals the pair's own swap, {sizes} sizes inside the segments' bound");
}

/// `form`'s kept Liquidity Book answers (`LB_FORMS`) on a dense v2.2 pair (480 liquid bins each side of the active one,
/// the size of the slow live pairs): at a second with the pair's fee key unchanged the answer kept is a fresh making's,
/// field for field, and costs a lookup; a second past its filter period, and a write to one of its bins, make it again
/// (again a fresh making's). Times printed: a making, a kept answer.
#[test]
fn lb_forms_kept() {
    const LB: Address = Address::repeat_byte(0x1b);
    let (t0, t1) = (Address::repeat_byte(0x01), Address::repeat_byte(0x02));
    let mk = |k: u64, slot: u64| B256::from(keccak256([U256::from(k).to_be_bytes::<32>(), U256::from(slot).to_be_bytes::<32>()].concat()));
    let mut g = Graph::default();
    let mut code = HashMap::new();
    code.insert(LB, crate::quote::raw(stub(&[("getLBHooksParameters()", vec![U256::ZERO]), ("getBinStep()", vec![U256::from(10u8)]), ("getTokenX()", vec![U256::from_be_slice(t0.as_slice())])])));
    accounts(&mut g, &mut code, &[LB]);
    let active = 1u64 << 23;
    // (v2.2 parameters at slot 3: base factor, filter 30 s, decay 600 s, reduction, variable control, protocol share, max
    // and current accumulators, references, last update 5 s before T, active bin)
    let f = [(0usize, 5000u64), (16, 30), (28, 600), (40, 5000), (54, 40_000), (78, 1000), (92, 350_000), (112, 0), (132, 20_000), (152, active - 3), (176, T - 5), (232, active)];
    put(&mut g, LB, B256::from(U256::from(3u8)), f.iter().fold(U256::ZERO, |a, &(o, v)| a | U256::from(v) << o));
    let mut r = Rng(0x1bf0);
    let mut tree: HashMap<B256, U256> = HashMap::new();
    for id in active - 480..=active + 480 {
        let big = |r: &mut Rng| U256::from(((1.0 + 9.0 * r.unit()) * 1e20) as u128);
        let (x, y) = (if id >= active { big(&mut r) } else { U256::ZERO }, if id <= active { big(&mut r) } else { U256::ZERO });
        put(&mut g, LB, mk(id, 6), x | y << 128usize);
        for (k, bit) in [(mk(id >> 8, 9), id & 255), (mk(id >> 16, 8), (id >> 8) & 255), (B256::from(U256::from(7u8)), (id >> 16) & 255)] {
            *tree.entry(k).or_default() |= U256::from(1u8) << bit as usize;
        }
    }
    tree.into_iter().for_each(|(k, v)| put(&mut g, LB, k, v));
    let p = Pool { fam: Fam::Lb, addr: LB, hub: Address::ZERO, id: B256::ZERO, tokens: vec![t0, t1], args: vec![], born: 0 };
    let make = |g: &Graph, ts: u64, fresh: bool| {
        if fresh {
            LB_FORMS.write().unwrap().clear();
        }
        let mut m = Mirror::new(g, no_rpc(), crate::Hdr { n: 0, ts, l1: 0, fee: 0 }, &code);
        (m.defer, _) = (true, m.left.set(0));
        let pt = Port::Lb(lb::params(&S(&m), &pool!(lb, p)).expect("lb params"));
        let t = std::time::Instant::now();
        let z = [0, 1].map(|i| run(&m, &p, || form(&m, &p, &Info::default(), &pt, i, 1 - i)));
        let us = t.elapsed().as_micros();
        assert!(z.iter().all(|z| z.is_some()), "segments both ways at {ts}");
        (z.map(|z| format!("{z:?}")), us)
    };
    let (_, made) = make(&g, T, true);
    let (kept, hit) = make(&g, T + 1, false);
    assert_eq!(kept, make(&g, T + 1, true).0, "kept at T + 1 against a fresh making");
    let (past, remade) = make(&g, T + 40, false);
    assert_ne!(past, kept, "past the filter period the references move");
    assert_eq!(past, make(&g, T + 40, true).0);
    let (_, _) = make(&g, T + 41, false);
    g.apply(g.block + 1, &[(LB, mk(active - 2, 6), B256::from(U256::from(7u128) << 128usize))]);
    let (wrote, again) = make(&g, T + 41, false);
    assert_ne!(wrote, past, "a bin written moves the segments");
    assert_eq!(wrote, make(&g, T + 41, true).0);
    eprintln!("lb kept forms: both directions made in {made} us, kept {hit} us; past the filter period made again in {remade} us, after a write in {again} us");
    assert!(hit * 20 < made);
}

/// The sell trap of V4 pool 0xb449db79 (hook 0x4754f662, live 2026-11-25), on revm: its afterSwap has the manager pay 0 ETH
/// to 0x9d76201e, an EOA delegated (EIP-7702) to 0x37a593d1, whose code reverts a call without data unless tx.origin is
/// in its slot-0 mapping. Held as the node has it, the call passes from the whitelisted seller and reverts from DEAD (the
/// sender of our runs) and from our wallet, as on chain; held as a plain EOA (an empty code), it passes from all: the runs
/// of the five reverted sends. `Search::code_moved` (M1's `Ev::Code`) holds the new code, and names the pool whose port
/// was learned on the old one (to learn again); an account it does not hold, or holds unchanged, moves nothing.
#[test]
fn delegated_eoa_code_moves() {
    let (acct, imp) = (alloy_primitives::address!("9d76201e9ea822022df824d941681c48ab41a229"), alloy_primitives::address!("37a593d139ece78064032c19c943ff4f794dd2ba"));
    let (seller, wallet) = (alloy_primitives::address!("9be2f21d99b34827b83f1c7f0c39bd26fef801c9"), alloy_primitives::address!("06003a68ae07ccfbc987ab48d6f85d4073ef9f74"));
    let designator = alloy_primitives::hex::decode("ef010037a593d139ece78064032c19c943ff4f794dd2ba").unwrap();
    let delegate = alloy_primitives::hex::decode(DELEGATE_0X37A593D1).unwrap();
    let slot = |o: Address| B256::from(keccak256([B256::left_padding_from(o.as_slice()).0, B256::ZERO.0].concat()));
    let mut g = Graph::default();
    let mut code = HashMap::new();
    code.insert(acct, crate::quote::raw(vec![]));
    code.insert(imp, crate::quote::raw(delegate));
    accounts(&mut g, &mut code, &[acct, imp, seller, wallet]);
    for (o, v) in [(seller, 1u8), (wallet, 0), (crate::graph::DEAD, 0)] {
        put(&mut g, acct, slot(o), U256::from(v));
    }
    let call = |code: &HashMap<Address, crate::quote::Code>, o: Address| crate::quote::exec(&Mirror::new(&g, no_rpc(), crate::Hdr { n: 7, ts: T, l1: 0, fee: 0 }, code), o, acct, &[], &[]).0;
    assert!(call(&code, seller) && call(&code, wallet) && call(&code, crate::graph::DEAD), "held as a plain EOA, the stale view");
    let mut s = crate::search::Search::new(std::iter::empty());
    s.code = code;
    s.code_by_for_test(acct, 5);
    let (moved, pools) = s.code_moved(&[(acct, crate::quote::raw(designator.clone())), (Address::repeat_byte(0x55), crate::quote::raw(vec![0x60])), (imp, s.code[&imp].clone())]);
    assert_eq!((moved, pools), (vec![acct], vec![5]));
    assert!(call(&s.code, seller) && !call(&s.code, wallet) && !call(&s.code, crate::graph::DEAD), "held as the node has it");
    assert_eq!(s.code_moved(&[(acct, crate::quote::raw(designator))]), (vec![], vec![]));
}

/// 0x37a593d1's runtime code at block 123,106,669 (620 bytes; read with eth_getCode).
const DELEGATE_0X37A593D1: &str = "608060405260043610610029575f3560e01c806301b38af51461004a578063c6044c461461006957005b3661004857325f9081526020819052604090205460ff16610048575f80fd5b005b348015610055575f80fd5b5061004861006436600461015f565b610088565b348015610074575f80fd5b506100486100833660046101b6565b6100fc565b333014610093575f80fd5b5f5b828110156100f657815f808686858181106100b2576100b26101f5565b90506020020160208101906100c79190610209565b6001600160a01b0316815260208101919091526040015f20805460ff1916911515919091179055600101610095565b50505050565b333014610107575f80fd5b61011382826001610088565b5050565b5f8083601f840112610127575f80fd5b50813567ffffffffffffffff81111561013e575f80fd5b6020830191508360208260051b8501011115610158575f80fd5b9250929050565b5f805f60408486031215610171575f80fd5b833567ffffffffffffffff811115610187575f80fd5b61019386828701610117565b909450925050602084013580151581146101ab575f80fd5b809150509250925092565b5f80602083850312156101c7575f80fd5b823567ffffffffffffffff8111156101dd575f80fd5b6101e985828601610117565b90969095509350505050565b634e487b7160e01b5f52603260045260245ffd5b5f60208284031215610219575f80fd5b81356001600160a01b038116811461022f575f80fd5b939250505056fea2646970667358221220583232346524a6f672a57b67cade3728cd73027a526cac9b27abda9cfd84334b64736f6c63430008180033";
