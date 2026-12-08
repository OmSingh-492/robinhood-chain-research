//! A Liquidity Book pair's exact-input swap as SwapSegments (profitability.rs: output_start + p d / (1 + q d)). Bins are
//! constant-sum, so each bin with output on the way is one affine segment (q = 0): p = (1 - fee_k) price_k with the bin's
//! own total fee (base + variable at the volatility accumulator `acc21` gives that bin), its width the real gross input
//! that drains it (reserve / price / (1 - fee)). v2.1, v2.2 and F21 (v2.0: None, the second pass prices it).
//! Proven, and tested below on random pairs against `quote`:
//! - Anchors: the integer swap of `ends[k].0` (each bin's drain input `amounts21` charges, summed) pays exactly `ends[k].1`
//!   (whole bins pay their whole reserve: no output rounding).
//! - M >= E (up to `tol` and the dust bins left out) and M - E <= `bound(x)` = 1 + 2 p_j (3 j + 2) + dust: each crossed bin
//!   charges at most 1 / (1 - fee) + 1 <= 3 units more than its real gross input (drain input and its fee, both ceiled),
//!   the partial bin's fee ceil costs under one input unit (times the price, <= 2 p_j at fees <= 10%: a larger fee
//!   reverts) and its output floor one unit. Not concave across bins (the fee falls toward the reference bin): the
//!   optimizer's segment form does not need it.
//! - cap: where `complete`, the input that drains every bin on the way (a larger one is a partial fill: None); else the
//!   start of the first bin whose whole drain the pair refuses (a v2.2 liquidity cap, a fee above 10%), of the first
//!   past 2^128 - 1 total input, or after `MAX_BINS` bins: caps we impose (inputs beyond are not sent).
use super::*;

/// profitability.rs's segment, field for field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwapSegment {
    pub input_start: f64,
    pub input_end: f64,
    pub output_start: f64,
    pub p: f64,
    pub q: f64,
}

#[derive(Clone, Debug, Default)]
pub struct Segments {
    pub segs: Vec<SwapSegment>,
    /// exact (input, output) of the integer swap through the end of each segment
    pub ends: Vec<(U256, U256)>,
    pub complete: bool,
    pub cap: f64,
    pub rate0: f64,
    /// per bin: its integer start input, its rate, its bound, the output of the bins left out up to it
    at: Vec<[f64; 4]>,
}

/// As native::segments: a bin moving the input or output by under this share of the sums so far is left out.
const DUST: f64 = 1.0 / (1u64 << 46) as f64;

/// The pair's segments for tokens[i] -> tokens[j].
pub fn segments(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Segments> {
    if i > 1 || j > 1 || i == j || p.var == Var::V20 {
        return None;
    }
    let (sfy, a) = ((i == 0) == p.x0, pool.address);
    let lay = if p.var == Var::V22 { &LAY22 } else { &LAY21 };
    let mut pp = refs21(sl(s, a, lay[0]), s.timestamp())?;
    let mut id = fld(pp, 232, 24) as u32;
    let mut z = Segments { complete: true, ..Default::default() };
    let (mut xin, mut xout, mut k, mut dust) = (U256::ZERO, U256::ZERO, 0usize, 0.0);
    loop {
        let (rx, ry) = bin_xy(s.slot(a, mk(U256::from(id), lay[2])));
        let bro = if sfy { ry } else { rx };
        if !bro.is_zero() {
            pp = acc21(pp, id);
            // (the whole bin as the walk takes it; anything else is the end: that swap reverts)
            let whole = amounts21(rx, ry, pp, p.bin_step, sfy, id, U256::MAX, p.var == Var::V22).filter(|w| w.2);
            let Some((ain, aout, _)) = whole.filter(|w| xin + w.0 < U256::from(1u8) << 128usize && k < MAX_BINS) else {
                z.complete = false;
                break;
            };
            let (pr, fee) = (to_f64(price(id, p.bin_step)?) / 2f64.powi(128), to_f64(total21(pp, p.bin_step)?) / 1e18);
            let r = (1.0 - fee) * if sfy { pr } else { 1.0 / pr };
            z.at.push([to_f64(xin), r, 1.0 + 2.0 * r * (3.0 * k as f64 + 2.0) + dust, dust]);
            (xin, xout, k) = (xin + ain, xout + aout, k + 1);
            let (x0, y0) = z.segs.last().map_or((0.0, 0.0), |t| (t.input_end, t.output_start + t.p * (t.input_end - t.input_start)));
            let seg = SwapSegment { input_start: x0, input_end: x0 + to_f64(bro) / r, output_start: y0, p: r, q: 0.0 };
            if seg.input_end > x0 * (1.0 + DUST) && y0 + r * (seg.input_end - x0) > y0 * (1.0 + DUST) && r.is_finite() && r > 0.0 {
                z.segs.push(seg);
                z.ends.push((xin, xout));
            } else {
                dust += to_f64(bro);
                z.at[k - 1][3] = dust;
                if let Some(e) = z.ends.last_mut() {
                    *e = (xin, xout);
                }
            }
        }
        let next = if sfy { find_r21(s, a, lay, id) } else { find_l21(s, a, lay, id) };
        if next == 0 || next == 0xFF_FFFF {
            break;
        }
        id = next;
    }
    (z.rate0, z.cap) = (z.segs.first()?.p, z.segs.last()?.input_end);
    Some(z)
}

/// All `segments` and `quote` take of the clock: the pair's fee parameters after `refs21` at this second, with their time
/// field cleared (nothing after `refs21` reads it: each bin's fee is of the references, the accumulators and the static
/// parameters). At two seconds with the same key every quote and the segments of the same words are the same; it moves
/// at most twice after the pair's last swap (at its filter and decay periods). Reads the parameters word and the clock;
/// None for v2.0 and where `refs21` refuses (a clock before the last update).
pub fn fee_key(p: &Params, s: &dyn State, pool: &Pool) -> Option<U256> {
    if p.var == Var::V20 {
        return None;
    }
    let lay = if p.var == Var::V22 { &LAY22 } else { &LAY21 };
    Some(put(refs21(sl(s, pool.address, lay[0]), s.timestamp())?, 176, 40, 0))
}

/// Whether the pair's fee no longer moves with the clock: its last update is at least the decay period back (and so the
/// filter period too), so `refs21` has put the reference at the active bin and the volatility reference at 0, as it
/// will at every later second until a swap writes the pair (its own words: the engine makes its segments again then).
pub fn settled(p: &Params, s: &dyn State, pool: &Pool) -> bool {
    if p.var == Var::V20 {
        return false;
    }
    let lay = if p.var == Var::V22 { &LAY22 } else { &LAY21 };
    let w = sl(s, pool.address, lay[0]);
    s.timestamp().checked_sub(fld(w, 176, 40)).is_some_and(|dt| dt >= fld(w, 28, 12) && dt >= fld(w, 16, 12))
}

impl Segments {
    /// Per bin: its integer start input, rate, bound and the dust left out up to it (the engine's segments' layout).
    pub fn at(&self) -> &[[f64; 4]] {
        &self.at
    }

    /// The model's output at input x (None beyond `cap`).
    pub fn value(&self, x: f64) -> Option<f64> {
        let s = self.segs.get(self.segs.partition_point(|s| s.input_end < x))?;
        Some(s.output_start + s.p * (x - s.input_start).max(0.0))
    }

    fn near(&self, x: f64) -> std::ops::RangeInclusive<usize> {
        let j = self.at.partition_point(|a| a[0] <= x).saturating_sub(1);
        j.saturating_sub(1)..=(j + 1).min(self.at.len() - 1)
    }

    fn most(&self, x: f64, c: usize) -> f64 {
        self.near(x).map(|k| self.at[k][c]).fold(0.0, f64::max)
    }

    /// Proven M(x) - E(x) <= bound(x), in output units (module doc).
    pub fn bound(&self, x: f64) -> f64 {
        self.most(x, 2)
    }

    /// How far E may exceed M: the output of the dust bins left out so far.
    pub fn under(&self, x: f64) -> f64 {
        self.most(x, 3)
    }

    /// f64 rounding: 8 (k + 6) eps (M + p x).
    pub fn tol(&self, x: f64) -> f64 {
        8.0 * (*self.near(x).end() + 6) as f64 * f64::EPSILON * (self.value(x.min(self.cap)).unwrap_or(0.0) + self.most(x, 1) * x)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const PAIR: Address = Address::repeat_byte(0xb0);
    const T: u64 = 1_000_000;

    struct Mock(HashMap<(Address, B256), U256>);
    impl State for Mock {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.get(&(a, k)).copied().unwrap_or_default()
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
            T
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn unit(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// A v2.1 / v2.2 pair as the crate's own test `pair` lays it out: fee parameters (last updated 5 s ago), bins, tree.
    fn pair(r: &mut Rng, var: Var) -> (Mock, Params, Pool) {
        let lay = if var == Var::V22 { LAY22 } else { LAY21 };
        let bs = [1u16, 10, 25, 100][r.below(4) as usize];
        let active = (1u32 << 23) - 20_000 + r.below(40_000) as u32;
        let max = 100_000 + r.below(400_000);
        let f = [(0, 1000 + r.below(20_000)), (16, 30), (28, 600), (40, 5000), (54, if r.below(3) == 0 { 0 } else { r.below(300_000) }), (78, 1000), (92, max), (112, 0), (132, r.below(max / 2)), (152, active as u64 + r.below(41) - 20), (176, T - 5), (232, active as u64)];
        let mut m = HashMap::new();
        m.insert((PAIR, B256::from(U256::from(lay[0]))), f.iter().fold(U256::ZERO, |a, &(o, v)| a | U256::from(v) << o));
        let span = [3u32, 30, 300][r.below(3) as usize];
        for _ in 0..1 + r.below(40) {
            let id = active - span + r.below(2 * span as u64 + 1) as u32;
            let big = |r: &mut Rng| U256::from(((1.0 + 9.0 * r.unit()) * 10f64.powi(3 + r.below(24) as i32)) as u128);
            let (x, y) = (if id >= active { big(r) } else { U256::ZERO }, if id <= active { big(r) } else { U256::ZERO });
            m.insert((PAIR, mk(U256::from(id), lay[2])), x | y << 128usize);
            let (k2, k1) = ((id >> 8) as u64, (id >> 16) as u64);
            for (k, bit) in [(mk(U256::from(k2), lay[3] + 2), id & 255), (mk(U256::from(k1), lay[3] + 1), (id >> 8) & 255), (B256::from(U256::from(lay[3])), k1 as u32 & 255)] {
                *m.entry((PAIR, k)).or_default() |= U256::from(1u8) << bit as usize;
            }
        }
        (Mock(m), Params { var, bin_step: bs, x0: true }, Pool { address: PAIR, hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::repeat_byte(1), Address::repeat_byte(2)] })
    }

    /// The same words at another second.
    struct At<'a>(&'a Mock, u64);
    impl State for At<'_> {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.0.slot(a, k)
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
            self.1
        }
    }

    /// `fee_key`: on random pairs at random seconds around their filter and decay periods (30 s and 600 s after the last
    /// update, 5 s before T), wherever two seconds have the same key both directions' segments and quotes at 24 sizes
    /// are the same; and the key takes at most three values over the seconds after the update.
    #[test]
    fn fee_key_holds_the_clock() {
        let mut r = Rng(0xfee5);
        let (mut same, mut differ, mut sizes) = (0u64, 0u64, 0u64);
        for k in 0..10_000 {
            let (m, p, pool) = pair(&mut r, if k % 2 == 0 { Var::V22 } else { Var::V21 });
            let ts: Vec<u64> = (0..6).map(|_| T - 5 + [0, 1, 20, 24, 25, 26, 300, 594, 595, 596, 5000][r.below(11) as usize]).collect();
            let keys: Vec<Option<U256>> = ts.iter().map(|&t| fee_key(&p, &At(&m, t), &pool)).collect();
            let mut all: Vec<U256> = keys.iter().flatten().copied().collect();
            (all.sort(), all.dedup());
            assert!(all.len() <= 3, "pair {k}: {} keys over {ts:?}", all.len());
            for a in 0..ts.len() {
                for b in a + 1..ts.len() {
                    if keys[a].is_none() || keys[a] != keys[b] {
                        differ += 1;
                        continue;
                    }
                    same += 1;
                    let (sa, sb) = (At(&m, ts[a]), At(&m, ts[b]));
                    for i in 0..2 {
                        let (za, zb) = (segments(&p, &sa, &pool, i, 1 - i), segments(&p, &sb, &pool, i, 1 - i));
                        assert_eq!(za.as_ref().map(|z| (&z.segs, &z.ends, &z.at, z.complete, z.cap.to_bits())), zb.as_ref().map(|z| (&z.segs, &z.ends, &z.at, z.complete, z.cap.to_bits())), "pair {k} dir {i} at {} and {}", ts[a], ts[b]);
                        let cap = za.map_or(1e30, |z| z.cap);
                        for e in 0..24 {
                            let x = U256::from((cap * 10f64.powf(-(e as f64) / 3.0)).max(1.0) as u128);
                            assert_eq!(quote(&p, &sa, &pool, i, 1 - i, x), quote(&p, &sb, &pool, i, 1 - i, x), "pair {k} dir {i} x {x}");
                            sizes += 1;
                        }
                    }
                }
            }
        }
        eprintln!("lb fee_key: {same} pairs of seconds with one key (segments and {sizes} quotes the same), {differ} with two");
        assert!(same >= 10_000 && differ >= 10_000);
    }

    /// A recorded pair (tests/fixtures: every slot the port reads near the active bin, the views `params` asks, the
    /// block's time; unrecorded bins read as empty) as a state.
    struct Rec {
        slots: HashMap<(Address, B256), U256>,
        calls: HashMap<Vec<u8>, Option<Vec<u8>>>,
        ts: u64,
    }
    impl State for Rec {
        fn slot(&self, a: Address, k: B256) -> U256 {
            self.slots.get(&(a, k)).copied().unwrap_or_default()
        }
        fn balance(&self, _: Address) -> U256 {
            U256::ZERO
        }
        fn call(&self, _: Address, d: &[u8]) -> Option<Vec<u8>> {
            self.calls.get(d).cloned().flatten()
        }
        fn number(&self) -> u64 {
            0
        }
        fn l1_number(&self) -> u64 {
            0
        }
        fn timestamp(&self) -> u64 {
            self.ts
        }
    }

    /// The recorded pairs: the port's quote equals the pair's own getSwapOut at every recorded size it fills whole, and
    /// the segments hold their bounds there.
    #[test]
    fn recorded_pairs() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let hex = |s: &str| U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or_default();
        let bytes = |s: &str| alloy_primitives::hex::decode(s.trim_start_matches("0x")).unwrap();
        let (mut pairs, mut sizes, mut equal) = (0, 0, 0);
        for f in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "json")) {
            let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
            let Some(a) = j["pool"].as_str().and_then(|s| s.parse::<Address>().ok()) else { continue };
            if j["slots"].is_null() {
                continue;
            }
            let st = Rec {
                slots: j["slots"].as_object().unwrap().iter().map(|(k, v)| ((a, B256::from(hex(k))), hex(v.as_str().unwrap()))).collect(),
                calls: j["calls"].as_object().unwrap().iter().map(|(k, v)| (bytes(k), v.as_str().map(bytes))).collect(),
                ts: j["timestamp"].as_u64().unwrap(),
            };
            let tokens: Vec<Address> = j["tokens"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect();
            let pool = Pool { address: a, hub: Address::ZERO, id: B256::ZERO, tokens };
            let Some(p) = params(&st, &pool) else { panic!("{}: params", f.display()) };
            pairs += 1;
            for c in j["cases"].as_array().unwrap() {
                // (filled whole, with some output: a swap paying nothing reverts, as `quote` says)
                if c["in_left"].as_str() != Some("0") || c["out"].as_str() == Some("0") {
                    continue;
                }
                let (x, out) = (U256::from_str_radix(c["x"].as_str().unwrap(), 10).unwrap(), U256::from_str_radix(c["out"].as_str().unwrap(), 10).unwrap());
                // (swapForY: tokenX in; tokens[0] is tokenX where p.x0)
                let (i, j2) = if c["swap_for_y"].as_bool().unwrap() == p.x0 { (0, 1) } else { (1, 0) };
                let e = quote(&p, &st, &pool, i, j2, x);
                assert_eq!(e, Some(out), "{}: x {x} port {e:?} chain {out}", f.display());
                equal += 1;
                let Some(z) = segments(&p, &st, &pool, i, j2) else { continue };
                let xf = to_f64(x);
                if xf > z.cap {
                    continue;
                }
                let (m, b, u, t) = (z.value(xf).unwrap(), z.bound(xf), z.under(xf), z.tol(xf));
                let err = m - to_f64(out);
                assert!(err >= -u - t && err <= b + t, "{}: x {x} M {m} E {out} bound {b}", f.display());
                sizes += 1;
            }
        }
        eprintln!("lb recorded: {pairs} pairs, {equal} sizes where the port equals getSwapOut, {sizes} of them inside the segments' bound");
    }

    #[test]
    fn segments_match_quote() {
        let mut r = Rng(0x2545_f491_4f6c_dd1d);
        let (mut dirs, mut anchors, mut sizes, mut none, mut worst, mut at) = (0u64, 0u64, 0u64, 0u64, 0f64, String::new());
        for n in 0..10_000 {
            let (s, p, pool) = pair(&mut r, [Var::V21, Var::V22, Var::F21][n % 3]);
            for (i, j) in [(0, 1), (1, 0)] {
                let Some(z) = segments(&p, &s, &pool, i, j) else { continue };
                dirs += 1;
                // (profitability.rs's validity: contiguous from (0, 0), continuous, strictly increasing)
                let mut prev = (0.0, 0.0);
                for g in &z.segs {
                    let e = g.output_start + g.p * (g.input_end - g.input_start);
                    assert!(g.input_start == prev.0 && (g.output_start - prev.1).abs() <= 32.0 * f64::EPSILON * prev.1 && g.input_end > g.input_start && e > g.output_start && g.p > 0.0);
                    prev = (g.input_end, e);
                }
                for &(x, y) in &z.ends {
                    assert_eq!(quote(&p, &s, &pool, i, j, x), Some(y), "pair {n} dir {i}: anchor");
                    anchors += 1;
                }
                if z.complete {
                    assert_eq!(quote(&p, &s, &pool, i, j, z.ends.last().unwrap().0 + U256::from(1u8)), None, "pair {n}: over the cap");
                }
                for _ in 0..24 {
                    let x = U256::from((z.cap * 10f64.powf(-12.0 * r.unit())).max(1.0) as u128).min(z.ends.last().unwrap().0);
                    let Some(e) = quote(&p, &s, &pool, i, j, x) else {
                        // (v2.1+: an output that rounds to 0 reverts)
                        assert!(z.value(to_f64(x).min(z.cap)).unwrap() < z.bound(to_f64(x)) + 1.0, "pair {n}: None at {x}");
                        none += 1;
                        continue;
                    };
                    let xf = to_f64(x);
                    let (m, b, u, t) = (z.value(xf.min(z.cap)).unwrap(), z.bound(xf), z.under(xf), z.tol(xf));
                    let err = m - to_f64(e);
                    assert!(err >= -u - t && err <= b + t, "pair {n} dir {i} x {x}: M {m} E {e} bound {b} under {u} tol {t}");
                    if (err - t) / b > worst {
                        (worst, at) = ((err - t) / b, format!("pair {n} dir {i} x {x} M {m:.6e} E {e} bound {b:.4} tol {t:.3e} k {}", z.near(xf).end()));
                    }
                    sizes += 1;
                }
            }
        }
        eprintln!("lb segments: {dirs} directions, {anchors} anchors equal, {sizes} sizes in bound ({none} zero-output None), worst (M-E)/bound {worst:.3} at [{at}]");
        assert!(sizes >= 10_000);
    }
}
