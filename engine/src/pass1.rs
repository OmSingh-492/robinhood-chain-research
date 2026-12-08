#![allow(dead_code)] // (S1: wired into the search in S2)
//! M2's first pass (m2.conf closed=1/2; the owner's two-pass design, 2026-11-24): cycles of 2 and 3 hops made only of
//! class-A pools (`ports::segments` gives every edge of the pool its SwapSegments), each priced in closed form on its
//! composed segments. One cycle per moved pool, its best; the exact path (`Search::pass1`) plans and checks that one.
use crate::graph::{FxMap, FxSet};
use crate::native::segments::{Segments, SwapSegment};

/// A class-A edge: its pool, tokens (search ids), segments and largest marginal rate (each segment's rate at its start,
/// the most: within one p / (1 + q d)^2 falls, so from zero the output is at most `rmax` times the input). A hop of the
/// quote-only lane (m2.conf p1_lane: a fast exact quote, a proven rate bound) has no segments (`lane`).
pub struct Hop {
    pub p: u32,
    pub a: u32,
    pub b: u32,
    pub s: Segments,
    pub rmax: f64,
    /// concave segments (each q >= 0, each start rate at most the one before ends at): `dominates` needs it
    pub concave: bool,
    /// its hop's part of a cycle's cost (`Search::costs`: pays for its own transfer, flat fee in wei): None unknown
    pub cost: Option<(bool, f64)>,
}

/// Class-A edges by edge, by pool, by (token in, token out), and each token's neighbours both ways (with edge counts).
#[derive(Default)]
pub struct Index {
    pub hop: FxMap<u32, Hop>,
    pub pool: FxMap<u32, Vec<u32>>,
    pair: FxMap<(u32, u32), Vec<u32>>,
    nout: FxMap<u32, FxMap<u32, u32>>,
    nin: FxMap<u32, FxMap<u32, u32>>,
    /// per token pair (in, out): the largest rmax and the largest proven input cap of its edges (infinite where one is
    /// quote-only or its walk was cut short): `cycles_pruned` skips a third token on them with all its pools
    pstat: FxMap<(u32, u32), (f64, f64)>,
    /// per pool its hop cost part, set before `set` (`Search::costs`); per edge a dominating edge on its pair
    /// (`dominates`), kept for the pairs `set`/`remove` touched by `refront`
    pub cost: FxMap<u32, (bool, f64)>,
    dom: FxMap<u32, u32>,
    dirty: FxSet<(u32, u32)>,
}

/// A hop's rmax and proven input cap for the pair statistics (infinite: quote-only, or the walk cut short).
fn hop_stat(h: &Hop) -> (f64, f64) {
    if h.lane() {
        return (f64::INFINITY, f64::INFINITY);
    }
    (h.rmax, if h.s.complete { h.s.segs.last().map_or(0.0, |z| z.input_end) } else { f64::INFINITY })
}

/// A share of one pool's cycles for one worker (`Index::parts`): its edge (usize::MAX: all), and of the third tokens of
/// its 3-hop cycles those with id % n == chunk (the 2-hop ones go with chunk 0). `ALL`: every cycle.
pub type Part = (usize, u32, u32);
pub const ALL: Part = (usize::MAX, 0, 1);

/// A pool's best cycle: net (wei, less `cost`), gain and input at the optimum and the first cap (start units), start
/// token and edges from it, and the edge whose walk was cut short where the optimum is at its end (`complete` false:
/// that hop is walked whole and the pool's best found again).
#[derive(Clone, Debug, Default)]
pub struct Best {
    pub net: f64,
    pub gain: f64,
    pub x: f64,
    pub cap: f64,
    pub s: u32,
    pub path: Vec<u32>,
    pub short: Option<u32>,
}

pub fn rmax(s: &[SwapSegment]) -> f64 {
    s.iter().map(|x| x.p).fold(0.0, f64::max)
}

fn dec(m: &mut FxMap<u32, FxMap<u32, u32>>, a: u32, b: u32) {
    if let Some(x) = m.get_mut(&a) {
        if let Some(c) = x.get_mut(&b) {
            *c -= 1;
            if *c == 0 {
                x.remove(&b);
            }
        }
        if x.is_empty() {
            m.remove(&a);
        }
    }
}

impl Hop {
    pub fn lane(&self) -> bool {
        self.s.segs.is_empty()
    }
}

impl Index {
    pub fn remove(&mut self, p: u32) {
        let mut touched = vec![];
        for e in self.pool.remove(&p).unwrap_or_default() {
            let Some(h) = self.hop.remove(&e) else { continue };
            if let Some(v) = self.pair.get_mut(&(h.a, h.b)) {
                v.retain(|&x| x != e);
                if v.is_empty() {
                    self.pair.remove(&(h.a, h.b));
                }
            }
            (dec(&mut self.nout, h.a, h.b), dec(&mut self.nin, h.b, h.a));
            touched.push((h.a, h.b));
        }
        for (a, b) in touched {
            self.restat(a, b);
        }
    }

    fn restat(&mut self, a: u32, b: u32) {
        self.dirty.insert((a, b));
        let st = self.pair.get(&(a, b)).into_iter().flatten().filter_map(|e| self.hop.get(e)).map(hop_stat)
            .fold(None, |acc: Option<(f64, f64)>, (r, c)| Some(acc.map_or((r, c), |(r0, c0)| (r0.max(r), c0.max(c)))));
        match st {
            Some(x) => self.pstat.insert((a, b), x),
            None => self.pstat.remove(&(a, b)),
        };
    }

    /// Pool p's edges (edge, token in, token out, segments) replace its old ones; none: it leaves.
    pub fn set(&mut self, p: u32, es: Vec<(u32, u32, u32, Segments)>) {
        self.remove(p);
        if es.is_empty() {
            return;
        }
        let mut ids = Vec::with_capacity(es.len());
        for (e, a, b, s) in es {
            let rmax = rmax(&s.segs);
            self.pair.entry((a, b)).or_default().push(e);
            *self.nout.entry(a).or_default().entry(b).or_default() += 1;
            *self.nin.entry(b).or_default().entry(a).or_default() += 1;
            let (concave, cost) = (concave(&s.segs), self.cost.get(&p).copied());
            self.hop.insert(e, Hop { p, a, b, s, rmax, concave, cost });
            ids.push(e);
        }
        for e in &ids {
            let (a, b) = (self.hop[e].a, self.hop[e].b);
            self.restat(a, b);
        }
        self.pool.insert(p, ids);
    }

    /// Pool p's cycles split for the workers: one part per edge, and an edge with many third tokens (a hub pair's) in
    /// chunks of about 256 of them, at most 8. Together the parts list each cycle once, as `ALL` does.
    pub fn parts(&self, p: u32) -> Vec<Part> {
        let mut v = vec![];
        for (k, e) in self.pool.get(&p).into_iter().flatten().enumerate() {
            let Some(h) = self.hop.get(e) else { continue };
            let deg = self.nout.get(&h.b).map_or(0, |x| x.len()).min(self.nin.get(&h.a).map_or(0, |x| x.len()));
            let n = (deg / 256).clamp(1, 8) as u32;
            v.extend((0..n).map(|j| (k, j, n)));
        }
        if v.is_empty() {
            v.push(ALL);
        }
        v
    }

    /// The dominators of the pairs changed since the last call (`dominates`; a dominator is never dominated back: its
    /// largest output is larger by the margin, so the largest of a pair is never skipped)
    pub fn refront(&mut self) {
        for (a, b) in std::mem::take(&mut self.dirty) {
            let es: Vec<u32> = self.pair.get(&(a, b)).cloned().unwrap_or_default();
            for &y in &es {
                self.dom.remove(&y);
                let Some(hy) = self.hop.get(&y) else { continue };
                if let Some(&d) = es.iter().find(|&&d| d != y && self.hop.get(&d).is_some_and(|hd| dominates(hd, hy))) {
                    self.dom.insert(y, d);
                }
            }
        }
    }

    /// Edge y needs no listing: a dominator of it on its pair is usable here (`ok`, a pool other than `not`): every cycle
    /// with y nets at most the same cycle with the dominator, listed in its place.
    fn dominated(&self, y: u32, ok: &dyn Fn(u32) -> bool, not: &[u32]) -> bool {
        self.dom.get(&y).is_some_and(|&d| ok(d) && self.hop.get(&d).is_some_and(|h| !not.contains(&h.p)))
    }

    /// `cycles` less the 3-hop cycles `best` would screen out, skipped a third token c at a time (with all its pools)
    /// by the pair statistics: none of them can pass the rate test (the best rates of p's edge and of the pairs b -> c and
    /// c -> a multiply to at most 1), or no rotation of any of them can gain over `need` by its first hop's cap (each
    /// pair's largest proven cap and the best rate product; `wei` of each rotation's start token), as `best` screens.
    pub fn cycles_pruned(&self, p: u32, part: Part, ok: &dyn Fn(u32) -> bool, wei: &dyn Fn(u32) -> f64, need: f64, f: &mut dyn FnMut(&[u32])) {
        let pool = |e: &u32| self.hop.get(e).map(|h| h.p);
        for (k, &e) in self.pool.get(&p).into_iter().flatten().enumerate() {
            let Some(h) = self.hop.get(&e) else { continue };
            if !ok(e) || (part.0 != usize::MAX && part.0 != k) {
                continue;
            }
            for &x in self.pair.get(&(h.b, h.a)).into_iter().flatten() {
                if part.1 == 0 && pool(&x).is_some_and(|q| q != p) && ok(x) && !self.dominated(x, ok, &[p]) {
                    f(&[e, x]);
                }
            }
            let (Some(o), Some(i)) = (self.nout.get(&h.b), self.nin.get(&h.a)) else { continue };
            let (small, big) = if o.len() <= i.len() { (o, i) } else { (i, o) };
            let ((r0, c0), (wa, wb)) = (hop_stat(h), (wei(h.a), wei(h.b)));
            for &c in small.keys() {
                if c == h.a || c == h.b || !big.contains_key(&c) || (part.2 > 1 && c % part.2 != part.1) {
                    continue;
                }
                let (Some(&(r1, c1)), Some(&(r2, c2))) = (self.pstat.get(&(h.b, c)), self.pstat.get(&(c, h.a))) else { continue };
                let pm = r0 * r1 * r2;
                if pm * (1.0 + 1e-12) <= 1.0 {
                    continue;
                }
                let g = (pm * (1.0 + 1e-9) - 1.0).max(0.0);
                if g * c0 * wa <= need && g * c1 * wb <= need && g * c2 * wei(c) <= need {
                    continue;
                }
                for &y in self.pair.get(&(h.b, c)).into_iter().flatten() {
                    let Some(py) = pool(&y).filter(|&q| q != p) else { continue };
                    if !ok(y) || self.dominated(y, ok, &[p]) {
                        continue;
                    }
                    for &z in self.pair.get(&(c, h.a)).into_iter().flatten() {
                        let Some(pz) = pool(&z) else { continue };
                        if pz != p && pz != py && ok(z) && !self.dominated(z, ok, &[p, py]) {
                            f(&[e, y, z]);
                        }
                    }
                }
            }
        }
    }

    /// Every cycle of 2 and 3 hops through pool p, of distinct class-A pools whose edges pass `ok`, once each, from p's
    /// edge. 3 hops a -> b -> c -> a: the common neighbours c of b (out) and a (in), iterated on the side with fewer.
    pub fn cycles(&self, p: u32, ok: &dyn Fn(u32) -> bool, f: &mut dyn FnMut(&[u32])) {
        // (lookups never panic: an index at odds with itself loses cycles, never the engine)
        let pool = |e: &u32| self.hop.get(e).map(|h| h.p);
        for &e in self.pool.get(&p).into_iter().flatten() {
            let Some(h) = self.hop.get(&e) else { continue };
            if !ok(e) {
                continue;
            }
            for &x in self.pair.get(&(h.b, h.a)).into_iter().flatten() {
                if pool(&x).is_some_and(|q| q != p) && ok(x) {
                    f(&[e, x]);
                }
            }
            let (Some(o), Some(i)) = (self.nout.get(&h.b), self.nin.get(&h.a)) else { continue };
            let (small, big) = if o.len() <= i.len() { (o, i) } else { (i, o) };
            for &c in small.keys() {
                if c == h.a || c == h.b || !big.contains_key(&c) {
                    continue;
                }
                for &y in self.pair.get(&(h.b, c)).into_iter().flatten() {
                    let Some(py) = pool(&y).filter(|&q| q != p) else { continue };
                    if !ok(y) {
                        continue;
                    }
                    for &z in self.pair.get(&(c, h.a)).into_iter().flatten() {
                        let Some(pz) = pool(&z) else { continue };
                        if pz != p && pz != py && ok(z) {
                            f(&[e, y, z]);
                        }
                    }
                }
            }
        }
    }

    /// Pool p's best cycle by net: over its cycles (`cycles`) and their start tokens (`wei`: wei per unit, 0 where a
    /// token may not start one), the closed-form gain valued in wei less `cost` of the rotation. Counted in `n`: cycles,
    /// screened out (product of the hops' largest rates <= 1: no gain at any size), optimised (rotations walked). A cycle
    /// with a quote-only hop goes to `lane` instead.
    pub fn best(&self, p: u32, part: Part, ok: &dyn Fn(u32) -> bool, wei: &dyn Fn(u32) -> f64, cost: &dyn Fn(&[u32]) -> f64, need: f64, n: &mut [u64; 3], lane: &mut dyn FnMut(&[u32])) -> Option<Best> {
        let (mut best, mut short): (Option<Best>, Option<u32>) = (None, None);
        self.cycles_pruned(p, part, ok, wei, need, &mut |c| {
            n[0] += 1;
            let l = c.len();
            let Some(hs) = c.iter().map(|e| self.hop.get(e)).collect::<Option<Vec<&Hop>>>() else { return };
            if hs.iter().any(|h| h.lane()) {
                return lane(c);
            }
            let prod = hs.iter().map(|h| h.rmax).product::<f64>();
            if prod * (1.0 + 1e-12) <= 1.0 {
                n[1] += 1;
                return;
            }
            for r in 0..l {
                let s = hs[r].a;
                let w = wei(s);
                if !(w > 0.0) {
                    continue;
                }
                // (value screen, the old search's pruning on fresh segments: from zero every hop pays at most rmax times its
                // input, so the rotation gains at most (prod - 1) times its first hop's largest input, and its output, so
                // its gain, is at most any hop's largest output times the later hops' rmax; caps only where proven. Where
                // the least of these, valued, cannot net over `need`, no input of this rotation can: counted screened)
                if value_bound(&hs, r, prod) * w <= need {
                    n[1] += 1;
                    continue;
                }
                let (mut rot, mut segs) = ([0u32; 3], [&[][..]; 3]);
                for j in 0..l {
                    rot[j] = c[(r + j) % l];
                    segs[j] = hs[(r + j) % l].s.segs.as_slice();
                }
                n[2] += 1;
                let Some((x, g, cap, at)) = optimum(&segs[..l]) else { continue };
                let net = g * w - cost(&rot[..l]);
                // (an optimum at the end of a walk cut short may lie further: the pool is walked whole and found again)
                if x >= cap * (1.0 - 1e-9) && !hs[(r + at) % l].s.complete {
                    short = short.or(Some(rot[at]));
                }
                if best.as_ref().is_none_or(|b| net > b.net) {
                    best = Some(Best { net, gain: g, x, cap, s, path: rot[..l].to_vec(), short: None });
                }
            }
        });
        best.map(|b| Best { short, ..b })
    }

    /// How many cycles an edge a -> b of pool p would close with class-A hops: paths b -> a of 1 and 2 hops of other pools
    /// (m2.conf qprobe: what a quote-only hop would cost pass 1).
    pub fn closing(&self, a: u32, b: u32, p: u32) -> u64 {
        let other = |e: &u32| self.hop.get(e).is_some_and(|h| h.p != p);
        let mut n = self.pair.get(&(b, a)).map_or(0, |v| v.iter().filter(|e| other(e)).count() as u64);
        if let (Some(o), Some(i)) = (self.nout.get(&b), self.nin.get(&a)) {
            let (small, big) = if o.len() <= i.len() { (o, i) } else { (i, o) };
            for &c in small.keys().filter(|&&c| c != a && c != b && big.contains_key(&c)) {
                let (x, y) = (self.pair.get(&(b, c)).map_or(0, |v| v.iter().filter(|e| other(e)).count()), self.pair.get(&(c, a)).map_or(0, |v| v.iter().filter(|e| other(e)).count()));
                n += (x * y) as u64;
            }
        }
        n
    }

    /// `b`'s cycle from each start token it may start from (`wei` > 0) with a gain there, `b` first: the exact path prices
    /// them all (the closed form ranks starts only roughly: a sale, its gas and the price table differ by start).
    pub fn starts(&self, b: &Best, wei: &dyn Fn(u32) -> f64, cost: &dyn Fn(&[u32]) -> f64) -> Vec<Best> {
        let l = b.path.len();
        let mut v = vec![b.clone()];
        for r in 1..l {
            let rot: Vec<u32> = (0..l).map(|j| b.path[(r + j) % l]).collect();
            let Some(hs) = rot.iter().map(|e| self.hop.get(e)).collect::<Option<Vec<&Hop>>>() else { continue };
            let (s, w) = (hs[0].a, wei(hs[0].a));
            let segs: Vec<&[SwapSegment]> = hs.iter().map(|h| h.s.segs.as_slice()).collect();
            if let Some((x, g, cap, _)) = optimum(&segs).filter(|_| w > 0.0) {
                v.push(Best { net: g * w - cost(&rot), gain: g, x, cap, s, path: rot, short: None });
            }
        }
        v
    }
}

/// Concave segments: each q >= 0 and each segment's start rate at most the rate the one before ends at.
pub fn concave(s: &[SwapSegment]) -> bool {
    s.iter().all(|z| z.q >= 0.0) && s.windows(2).all(|w| { let d = w[0].input_end - w[0].input_start; w[1].p <= w[0].p / (1.0 + w[0].q * d).powi(2) * (1.0 + 1e-12) })
}

/// Edge d does at least as well as edge y on their pair at every input, at no more cost a hop: d concave, y's walk
/// complete, and d's output at y's largest output M over y's rmax is at least M by a margin (then d's output, at or above
/// its chord to that point, is at least rmax x >= y's output up to it, and at least M >= y's output past it; the margin
/// covers the segments' error bounds); d pays its own transfer only where y does, its flat fee at most y's. Swapping y
/// for d in a cycle (same tokens, same start) never lowers its gain at any input, nor raises its cost.
pub fn dominates(d: &Hop, y: &Hop) -> bool {
    if d.lane() || y.lane() || !d.concave || !y.s.complete || !(y.rmax > 0.0) {
        return false;
    }
    let (Some(cd), Some(cy)) = (d.cost, y.cost) else { return false };
    if (cd.0 && !cy.0) || cd.1 > cy.1 {
        return false;
    }
    let (Some(zy), Some(zd)) = (y.s.segs.last(), d.s.segs.last()) else { return false };
    let dy = zy.input_end - zy.input_start;
    let m = zy.output_start + zy.p * dy / (1.0 + zy.q * dy);
    let x = m / y.rmax;
    m > 0.0 && x.is_finite() && x <= zd.input_end && d.s.value(x).is_some_and(|v| v >= m * (1.0 + 1e-6))
}

/// An upper bound of what rotation `r` of the hops `hs` gains, in its start token's units (`Index::best`'s value screen):
/// the least of (prod - 1) x the first hop's largest input and, for each hop k, its largest output x the rmax of the hops
/// after it; a hop's cap counts only where its walk reached the price limit (`complete`). Infinite where none counts.
pub fn value_bound(hs: &[&Hop], r: usize, prod: f64) -> f64 {
    let (l, eps) = (hs.len(), 1.0 + 1e-9);
    let h = |j: usize| hs[(r + j) % l];
    let top = |x: &Hop| x.s.segs.last().map(|z| { let d = z.input_end - z.input_start; (z.input_end, z.output_start + z.p * d / (1.0 + z.q * d)) });
    let mut ub = f64::INFINITY;
    if h(0).s.complete && let Some((cap, _)) = top(h(0)) {
        ub = ub.min((prod * eps - 1.0).max(0.0) * cap);
    }
    for k in 0..l {
        if h(k).s.complete && let Some((_, out)) = top(h(k)) {
            ub = ub.min(out * eps * (k + 1..l).map(|j| h(j).rmax * eps).product::<f64>());
        }
    }
    ub
}

/// A cycle's best input (start units), its gain there, and the input where the first hop reaches its cap: the
/// composed function walked interval by interval (stretches where every hop stays in one segment), every interval up
/// to that cap (pieces need not be concave: limit-order ticks, bins). From x, its hops at offsets u_k in their segments,
/// input d more gains P d / (1 + Q d) - d, with each hop's local p' = p / (1 + q u)^2, q' = q / (1 + q u) composed in
/// order (P' = P p', Q' = Q + P q'): concave there, best at d = (sqrt P - 1) / Q where P > 1 (the interval's end if
/// Q = 0). An interval ends where a hop's input reaches its segment's end (w more: d = w / (P - Q w), P the hops'
/// before it). None: no gain anywhere. Also the hop whose last segment ended the walk.
pub fn optimum(hops: &[&[SwapSegment]]) -> Option<(f64, f64, f64, usize)> {
    let n = hops.len();
    if n == 0 || n > 4 || hops.iter().any(|h| h.is_empty() || h[0].input_start != 0.0) {
        return None;
    }
    let (mut k, mut u) = ([0usize; 4], [0.0f64; 4]);
    let (mut x, mut gain, mut best, mut last) = (0.0, 0.0, None::<(f64, f64)>, 0);
    loop {
        let (mut pp, mut qq, mut len, mut at) = (1.0f64, 0.0f64, f64::INFINITY, 0usize);
        let mut pre = [(1.0f64, 0.0f64); 4];
        for j in 0..n {
            let s = &hops[j][k[j]];
            pre[j] = (pp, qq);
            let w = s.input_end - s.input_start - u[j];
            let lim = if !(w > 0.0) { 0.0 } else if pp > qq * w { w / (pp - qq * w) } else { f64::INFINITY };
            if lim < len {
                (len, at) = (lim, j);
            }
            let r = 1.0 + s.q * u[j];
            (qq, pp) = (qq + pp * s.q / r, pp * s.p / (r * r));
        }
        if !len.is_finite() {
            break;
        }
        if pp > 1.0 {
            let d = if qq > 0.0 { ((pp.sqrt() - 1.0) / qq).min(len) } else { len };
            let g = gain + pp * d / (1.0 + qq * d) - d;
            if g > best.map_or(0.0, |b| b.1) {
                best = Some((x + d, g));
            }
        }
        for j in 0..n {
            u[j] += pre[j].0 * len / (1.0 + pre[j].1 * len);
        }
        (gain, x) = (gain + pp * len / (1.0 + qq * len) - len, x + len);
        (k[at], u[at]) = (k[at] + 1, 0.0);
        if k[at] == hops[at].len() {
            last = at;
            break;
        }
    }
    best.map(|(bx, g)| (bx, g, x, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn u(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
        fn n(&mut self, k: usize) -> usize {
            (self.u() * k as f64) as usize % k
        }
    }

    fn end(s: &SwapSegment) -> f64 {
        let d = s.input_end - s.input_start;
        s.output_start + s.p * d / (1.0 + s.q * d)
    }

    /// Random continuous segments at scale `sc` with first rate `p0`; `concave`: each starts at most at the rate the
    /// one before ends at, else anywhere from half to 1.5 times that (non-concave).
    fn segs(r: &mut Rng, sc: f64, p0: f64, concave: bool) -> Vec<SwapSegment> {
        let (mut v, mut x, mut y, mut p) = (vec![], 0.0, 0.0, p0);
        for _ in 0..1 + r.n(8) {
            let w = sc * 10f64.powf(r.u() * 3.0 - 2.0);
            let q = if r.n(6) == 0 { 0.0 } else { r.u() * 3.0 / w };
            let s = SwapSegment { input_start: x, input_end: x + w, output_start: y, p, q };
            (x, y) = (s.input_end, end(&s));
            let at_end = p / (1.0 + q * w).powi(2);
            p = if concave { at_end * (0.7 + 0.3 * r.u()) } else { at_end * (0.5 + r.u()) };
            v.push(s);
        }
        v
    }

    fn val(s: &[SwapSegment], x: f64) -> Option<f64> {
        // (an input a rounding over the cap is at it)
        let top = s.last()?.input_end;
        let x = if x > top && x <= top * (1.0 + 1e-12) { top } else { x };
        let t = s.get(s.partition_point(|s| s.input_end < x))?;
        let d = (x - t.input_start).max(0.0);
        Some(t.output_start + t.p * d / (1.0 + t.q * d))
    }

    fn chain(hs: &[&[SwapSegment]], x: f64) -> Option<f64> {
        hs.iter().try_fold(x, |a, h| val(h, a))
    }

    /// The most gain on a grid of `m` inputs up to hop 0's cap (inputs past a later cap are out).
    fn brute(hs: &[&[SwapSegment]], m: usize) -> f64 {
        let top = hs[0].last().unwrap().input_end;
        (0..=m).filter_map(|i| {
            let x = top * i as f64 / m as f64;
            chain(hs, x).map(|y| y - x)
        }).fold(0.0, f64::max)
    }

    /// Pass 1's deepening (search.rs `pass1`: a concave pool's walk cut at 64 bitmap steps, then at 512, then whole): on
    /// random dense CL pools (spacing 1 or 10, 200-3,000 positions, each a tick on either side of the price within 300 to
    /// 40,000 spacings) in a cycle with a
    /// constant-product pair, the segments of a cut walk are the whole walk's first ones, and wherever the optimum on
    /// a cut walk lies inside it (as `best` asks: below its cap, or a complete walk) it is the whole walk's optimum.
    /// Printed: at which depth the optimum was found, and the walk's segments there.
    #[test]
    fn deepening_finds_the_whole_walks_optimum() {
        use crate::native::{Cl, sqrt_at};
        use alloy_primitives::U256;
        let mut r = Rng(0xdee9_0001);
        let (mut at, mut segs) = ([0u64; 3], [0usize; 3]);
        for k in 0..3_000 {
            let (ts, span) = ([1, 10][k % 2], [300, 3_000, 40_000][k / 2 % 3]);
            let mut nets = std::collections::BTreeMap::<i32, i128>::new();
            let mut liq = 0u128;
            for _ in 0..200 + r.n(2_800) {
                let (lo, hi) = (-(1 + r.n(span) as i32) * ts, (1 + r.n(span) as i32) * ts);
                let l = ((1.0 + 9.0 * r.u()) * 1e18) as i128;
                (*nets.entry(lo).or_default() += l, *nets.entry(hi).or_default() -= l, liq += l as u128);
            }
            let mut words = std::collections::HashMap::<i32, U256>::new();
            for &t in nets.keys() {
                let c = t.div_euclid(ts);
                *words.entry(c >> 8).or_default() |= U256::from(1u8) << (c & 255) as usize;
            }
            let (word, net) = (|wp: i32| words.get(&wp).copied().unwrap_or_default(), |t: i32| nets.get(&t).copied().unwrap_or(0));
            let c = Cl { sqrt: sqrt_at(3) + U256::from(1u8), tick: 3, liq: U256::from(liq), fee: 2500, ts, v4: true, word: &word, net: &net, gap: None };
            let zf = k / 6 % 2 == 0;
            let whole = crate::native::segments::segments(&c, zf, 10_000).unwrap();
            // (the pair back at a price 0.1% to 300% better than the pool's spot, as deep as 10^0..10^4 times its liquidity)
            let (rate, depth) = ((1.0 + 0.001 * 3000f64.powf(r.u())) / whole.rate0, whole.segs[0].input_end * whole.rate0 * 10f64.powf(4.0 * r.u()));
            let back = [SwapSegment { input_start: 0.0, input_end: 1e300, output_start: 0.0, p: rate, q: rate / depth }];
            let full = optimum(&[&whole.segs, &back]).unwrap();
            for (d, b) in [64usize, 512, usize::MAX].into_iter().enumerate() {
                let z = crate::native::segments::segments(&c, zf, b).unwrap();
                assert!(z.segs.len() <= whole.segs.len() && z.segs[..z.segs.len() - 1] == whole.segs[..z.segs.len() - 1], "pool {k}: the cut walk's segments are the whole walk's first ones");
                let o = optimum(&[&z.segs, &back]).unwrap();
                if o.0 >= o.2 * (1.0 - 1e-9) && o.3 == 0 && !z.complete {
                    continue;
                }
                assert!((o.1 - full.1).abs() <= 1e-9 * full.1.abs().max(1.0) && (o.0 - full.0).abs() <= 1e-9 * full.0.max(1.0), "pool {k} at {b} steps: optimum {o:?} whole {full:?}");
                (at[d], segs[d]) = (at[d] + 1, segs[d] + z.segs.len());
                break;
            }
        }
        eprintln!("deepening: optimum found at 64 steps {} times (mean {} segments), at 512 {} ({}), whole {} ({})", at[0], segs[0] / at[0].max(1) as usize, at[1], segs[1] / at[1].max(1) as usize, at[2], segs[2] / at[2].max(1) as usize);
        assert_eq!(at.iter().sum::<u64>(), 3_000);
    }

    #[test]
    fn optimum_against_brute_force() {
        let mut r = Rng(0x9e3779b97f4a7c15);
        let (mut found, mut none) = (0, 0);
        for t in 0..3000 {
            let n = 2 + r.n(2);
            let concave = t % 2 == 0;
            let sc = 10f64.powf(15.0 + r.u() * 6.0);
            let mut hs: Vec<Vec<SwapSegment>> = vec![];
            let mut rate = 1.0;
            for j in 0..n {
                // (token units differ per hop: rates multiply back to about 1 over the cycle)
                let p0 = if j + 1 == n { (0.97 + 0.08 * r.u()) / rate } else { 10f64.powf(r.u() * 4.0 - 2.0) };
                rate *= p0;
                hs.push(segs(&mut r, sc * rate / p0, p0, concave));
            }
            let hr: Vec<&[SwapSegment]> = hs.iter().map(|h| h.as_slice()).collect();
            let b = brute(&hr, 20_000);
            match optimum(&hr) {
                Some((x, g, cap, _)) => {
                    found += 1;
                    let y = chain(&hr, x).expect("optimum inside the caps");
                    assert!((y - x - g).abs() <= 1e-9 * (x + y), "t {t}: value {} claimed {g}", y - x);
                    assert!(g >= b - 1e-9 * cap, "t {t}: grid {b} > optimum {g}");
                    assert!(x <= cap * (1.0 + 1e-12) && chain(&hr, cap * (1.0 - 1e-12)).is_some(), "t {t}: cap");
                }
                None => {
                    none += 1;
                    assert!(b <= 1e-9 * hr[0].last().unwrap().input_end, "t {t}: grid gains {b}, optimum none");
                }
            }
        }
        assert!(found > 500 && none > 200, "found {found} none {none}");
    }

    #[test]
    fn screen_is_sound() {
        let mut r = Rng(0x1234_5678_9abc_def1);
        let mut screened = 0;
        for t in 0..3000 {
            let n = 2 + r.n(2);
            let mut hs: Vec<Vec<SwapSegment>> = vec![];
            for _ in 0..n {
                let p0 = 0.5 + r.u();
                hs.push(segs(&mut r, 1e18, p0, t % 2 == 0));
            }
            // each hop's slope anywhere is at most its rmax
            for h in &hs {
                let top = h.last().unwrap().input_end;
                for _ in 0..20 {
                    let (x, d) = (r.u() * top * 0.99, top * 1e-4);
                    let s = (val(h, x + d).unwrap() - val(h, x).unwrap()) / d;
                    assert!(s <= rmax(h) * (1.0 + 1e-9), "slope {s} > rmax {}", rmax(h));
                }
            }
            let hr: Vec<&[SwapSegment]> = hs.iter().map(|h| h.as_slice()).collect();
            if hs.iter().map(|h| rmax(h)).product::<f64>() * (1.0 + 1e-12) <= 1.0 {
                screened += 1;
                assert!(optimum(&hr).is_none(), "t {t}: screened cycle has an optimum");
                assert!(brute(&hr, 5_000) <= 1e-9 * 1e18 * 1e3, "t {t}: screened cycle gains");
            }
        }
        assert!(screened > 300, "screened {screened}");
    }

    fn naive(ix: &Index, p: u32, ok: &dyn Fn(u32) -> bool) -> Vec<Vec<u32>> {
        let es: Vec<u32> = ix.hop.keys().copied().filter(|&e| ok(e)).collect();
        let h = |e: u32| &ix.hop[&e];
        let mut v = vec![];
        for &e in es.iter().filter(|&&e| h(e).p == p) {
            for &x in &es {
                if h(x).p != p && h(x).a == h(e).b && h(x).b == h(e).a {
                    v.push(vec![e, x]);
                }
                for &y in &es {
                    let ps = [h(e).p, h(x).p, h(y).p];
                    if ps[0] != ps[1] && ps[1] != ps[2] && ps[0] != ps[2] && h(x).a == h(e).b && h(y).a == h(x).b && h(y).b == h(e).a {
                        v.push(vec![e, x, y]);
                    }
                }
            }
        }
        v.sort();
        v
    }

    #[test]
    fn value_screen_never_drops_a_cycle_over_the_need() {
        let mut r = Rng(0x5eed_1234_abcd_0001);
        let mk = |r: &mut Rng, sc: f64| {
            let mut s = Segments::default();
            let (c, p0) = (r.n(2) == 0, 0.8 + 0.5 * r.u());
            s.segs = segs(r, sc, p0, c);
            (s.complete, s.cap) = (true, s.segs.last().map_or(0.0, |z| z.input_end));
            s
        };
        let (mut tested, mut screened) = (0u64, 0u64);
        for _ in 0..200 {
            let (nt, np) = (3 + r.n(4), 4 + r.n(12));
            let mut ix = Index::default();
            for p in 0..np as u32 {
                let a = r.n(nt) as u32;
                let b = (a + 1 + r.n(nt - 1) as u32) % nt as u32;
                let sc = 10f64.powf(r.u() * 6.0 - 3.0);
                let (x, y) = (mk(&mut r, sc), mk(&mut r, sc));
                ix.set(p, vec![(2 * p, a, b, x), (2 * p + 1, b, a, y)]);
            }
            let w: Vec<f64> = (0..nt).map(|_| 10f64.powf(r.u() * 4.0 - 2.0)).collect();
            let (wei, cost) = (|s: u32| w[s as usize], |_: &[u32]| 0.05);
            for p in 0..np as u32 {
                let mut n = [0u64; 3];
                let all = ix.best(p, ALL, &|_| true, &wei, &cost, f64::NEG_INFINITY, &mut n, &mut |_| {});
                for need in [0.0, 0.01, 0.1, 1.0, 10.0] {
                    let mut n2 = [0u64; 3];
                    let got = ix.best(p, ALL, &|_| true, &wei, &cost, need, &mut n2, &mut |_| {});
                    screened += (n2[1] > n[1]) as u64;
                    if let Some(b) = all.as_ref().filter(|b| b.net > need) {
                        tested += 1;
                        let g = got.as_ref().expect("a cycle netting over the need was screened out");
                        assert!((g.net - b.net).abs() <= 1e-9 * b.net.abs().max(1.0), "need {need}: {} vs {}", g.net, b.net);
                    }
                }
            }
        }
        assert!(tested > 100 && screened > 0, "tested {tested} screened {screened}");
    }

    #[test]
    fn pair_pruning_drops_only_cycles_best_screens_out() {
        let mut r = Rng(0xfeed_0001_2345_6789);
        let mk = |r: &mut Rng, sc: f64| {
            let mut s = Segments::default();
            let (c, p0, done) = (r.n(2) == 0, 0.7 + 0.6 * r.u(), r.n(5) != 0);
            s.segs = segs(r, sc, p0, c);
            (s.complete, s.cap) = (done, s.segs.last().map_or(0.0, |z| z.input_end));
            s
        };
        let (mut dropped, mut kept) = (0u64, 0u64);
        for _ in 0..150 {
            let (nt, np) = (3 + r.n(4), 4 + r.n(14));
            let mut ix = Index::default();
            for p in 0..np as u32 {
                let a = r.n(nt) as u32;
                let b = (a + 1 + r.n(nt - 1) as u32) % nt as u32;
                let sc = 10f64.powf(r.u() * 6.0 - 3.0);
                let (x, y) = (mk(&mut r, sc), mk(&mut r, sc));
                ix.set(p, vec![(2 * p, a, b, x), (2 * p + 1, b, a, y)]);
            }
            // (pools leave and come back: the pair statistics follow)
            for _ in 0..np / 4 {
                ix.remove(r.n(np) as u32);
            }
            let w: Vec<f64> = (0..nt).map(|_| if r.n(6) == 0 { 0.0 } else { 10f64.powf(r.u() * 4.0 - 2.0) }).collect();
            let wei = |s: u32| w[s as usize];
            for p in 0..np as u32 {
                for need in [f64::NEG_INFINITY, 0.0, 0.01, 1.0, 10.0] {
                    let (mut all, mut got) = (vec![], vec![]);
                    ix.cycles(p, &|_| true, &mut |c| all.push(c.to_vec()));
                    ix.cycles_pruned(p, ALL, &|_| true, &wei, need, &mut |c| got.push(c.to_vec()));
                    got.sort();
                    for c in all {
                        if got.binary_search(&c).is_ok() {
                            kept += 1;
                            continue;
                        }
                        dropped += 1;
                        let hs: Vec<&Hop> = c.iter().map(|e| &ix.hop[e]).collect();
                        let prod = hs.iter().map(|h| h.rmax).product::<f64>();
                        let screened = prod * (1.0 + 1e-12) <= 1.0 || (0..c.len()).all(|k| { let wk = wei(hs[k].a); !(wk > 0.0) || value_bound(&hs, k, prod) * wk <= need });
                        assert!(screened, "a cycle best would optimise was pruned: {c:?} need {need}");
                    }
                }
            }
        }
        assert!(dropped > 100 && kept > 100, "dropped {dropped} kept {kept}");
    }

    #[test]
    fn dominance_keeps_every_pools_best() {
        let mut r = Rng(0xd0d0_c0c0_1111_2222);
        let mk = |r: &mut Rng, sc: f64| {
            let mut s = Segments::default();
            let (c, p0, done) = (r.n(3) != 0, 0.8 + 0.4 * r.u(), r.n(6) != 0);
            s.segs = segs(r, sc, p0, c);
            (s.complete, s.cap) = (done, s.segs.last().map_or(0.0, |z| z.input_end));
            s
        };
        let (mut cmp, mut skipped) = (0u64, 0u64);
        for _ in 0..200 {
            let (nt, np) = (3 + r.n(3), 6 + r.n(16));
            let (mut ix, mut plain) = (Index::default(), Index::default());
            for p in 0..np as u32 {
                let a = r.n(nt) as u32;
                let b = (a + 1 + r.n(nt - 1) as u32) % nt as u32;
                let sc = 10f64.powf(r.u() * 3.0 - 1.0);
                let (x, y) = (mk(&mut r, sc), mk(&mut r, sc));
                ix.cost.insert(p, (r.n(2) == 0, if r.n(5) == 0 { r.u() * 0.01 } else { 0.0 }));
                plain.cost.insert(p, ix.cost[&p]);
                ix.set(p, vec![(2 * p, a, b, x.clone()), (2 * p + 1, b, a, y.clone())]);
                plain.set(p, vec![(2 * p, a, b, x), (2 * p + 1, b, a, y)]);
            }
            ix.refront();
            skipped += ix.dom.len() as u64;
            let w: Vec<f64> = (0..nt).map(|_| 10f64.powf(r.u() * 2.0 - 1.0)).collect();
            let wei = |s: u32| w[s as usize];
            // (a cycle's cost: the plain part of the costs model, per hop: more where the pool pays its own transfer, + flat)
            fn cost_of(ix: &Index, rot: &[u32]) -> f64 {
                rot.iter().map(|e| { let c = ix.hop[e].cost.unwrap(); 0.01 + if c.0 { 0.002 } else { 0.0 } + c.1 }).sum::<f64>()
            }
            let (ci, cp) = (|rot: &[u32]| cost_of(&ix, rot), |rot: &[u32]| cost_of(&plain, rot));
            for p in 0..np as u32 {
                let mut n = [0u64; 3];
                let got = ix.best(p, ALL, &|_| true, &wei, &ci, f64::NEG_INFINITY, &mut n, &mut |_| {});
                let all = plain.best(p, ALL, &|_| true, &wei, &cp, f64::NEG_INFINITY, &mut n, &mut |_| {});
                match (all, got) {
                    (Some(a), Some(g)) => {
                        cmp += 1;
                        assert!(g.net >= a.net - 1e-9 * a.net.abs().max(1.0), "pool {p}: best {} with dominance, {} without", g.net, a.net);
                    }
                    (Some(a), None) => panic!("pool {p}: no cycle with dominance, {} without", a.net),
                    _ => {}
                }
            }
        }
        assert!(cmp > 200 && skipped > 50, "compared {cmp} skipped {skipped}");
    }

    #[test]
    fn parts_list_each_cycle_once() {
        let mut r = Rng(0x0a17_5eed_0000_0003);
        for _ in 0..60 {
            let (nt, np) = (3 + r.n(5), 5 + r.n(40));
            let mut ix = Index::default();
            for p in 0..np as u32 {
                let a = r.n(nt) as u32;
                let b = (a + 1 + r.n(nt - 1) as u32) % nt as u32;
                ix.set(p, vec![(2 * p, a, b, Segments::default()), (2 * p + 1, b, a, Segments::default())]);
            }
            for p in 0..np as u32 {
                let (mut all, mut split) = (vec![], vec![]);
                ix.cycles_pruned(p, ALL, &|_| true, &|_| 1.0, f64::NEG_INFINITY, &mut |c| all.push(c.to_vec()));
                for n in [1u32, 2, 3, 8] {
                    split.clear();
                    for k in 0..2usize {
                        for j in 0..n {
                            ix.cycles_pruned(p, (k, j, n), &|_| true, &|_| 1.0, f64::NEG_INFINITY, &mut |c| split.push(c.to_vec()));
                        }
                    }
                    let (mut a, mut b) = (all.clone(), split.clone());
                    (a.sort(), b.sort());
                    assert_eq!(a, b, "pool {p} chunks {n}");
                }
            }
        }
    }

    #[test]
    fn cycles_against_naive_loop() {
        let mut r = Rng(0xdead_beef_cafe_f00d);
        for _ in 0..40 {
            let (nt, np) = (3 + r.n(8), 5 + r.n(60));
            let mut ix = Index::default();
            let mut pools: Vec<(u32, u32)> = vec![];
            for p in 0..np as u32 {
                let a = r.n(nt) as u32;
                let b = (a + 1 + r.n(nt - 1) as u32) % nt as u32;
                pools.push((a, b));
                if r.n(4) != 0 {
                    ix.set(p, vec![(2 * p, a, b, Segments::default()), (2 * p + 1, b, a, Segments::default())]);
                }
            }
            for round in 0..3 {
                let bad = r.n(1000) as u32;
                let ok = |e: u32| e % 97 != bad % 97;
                for p in 0..np as u32 {
                    let mut got = vec![];
                    ix.cycles(p, &ok, &mut |c| got.push(c.to_vec()));
                    got.sort();
                    let n = got.len();
                    got.dedup();
                    assert_eq!(n, got.len(), "a cycle twice");
                    assert_eq!(got, naive(&ix, p, &ok), "pool {p} round {round}");
                }
                // pools leave and come back (moved, class changed)
                for _ in 0..np / 3 {
                    let p = r.n(np) as u32;
                    let (a, b) = pools[p as usize];
                    if r.n(2) == 0 { ix.remove(p) } else { ix.set(p, vec![(2 * p, a, b, Segments::default()), (2 * p + 1, b, a, Segments::default())]) }
                }
            }
        }
    }
}
