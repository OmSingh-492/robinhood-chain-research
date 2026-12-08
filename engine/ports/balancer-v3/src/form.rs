//! A weighted pool of equal weights (in the pair swapped) or a virtual-balance pool, as `ports::segments` (the first
//! pass) prices it: `quote_at`'s WeightedMath with the power shortcut y = 1 (out = bo (1 - bi / (bi + net))) or the
//! virtual callback (the same on the virtual pair, its output capped at the live balance less 1e6 scaled units) is a
//! constant product. In raw token units, with the scaled reserves bi, bo, the scaling factors d and rates r (the output's
//! rounded up) and g = 1 - fee: Ri = bi / (di ri), Ro = bo / (dj rj), out = Ro g x / (Ri + g x): one segment p = g Ro / Ri,
//! q = g / Ri. Its error (every rounding the pool's way, so the model is above the exact output): the scaled input's
//! floor and the fee's ceiling (under a raw unit each, p each), the ratio's 1e-18 (Ro 1e-18 twice), the scaled and raw
//! outputs' floors (a unit each): bound = 2 p + 2e-18 Ro + 3. The cap: the 30% input limit (weighted); the other
//! refusals (minimum balances and trade, the raw balance, 128-bit balances) are left to `quote` (`Segments::trim`).
//! Tests below: against `quote_at` on random pools.
use super::*;

#[derive(Clone, Copy, Debug)]
pub struct Form {
    pub p: f64,
    pub q: f64,
    /// raw input cap
    pub cap: f64,
    /// raw output cap (virtual pools: the live balance less 1e6 scaled units)
    pub out_cap: Option<f64>,
    pub bound: f64,
}

fn f(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

/// The form of tokens[i] -> tokens[j] at this state; None for every other pool (stable, unequal weights, a surge fee).
pub fn form(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Form> {
    form_of(p, &snapshot(p, s, pool.address)?, i, j)
}

fn form_of(p: &Params, k: &Snapshot, i: usize, j: usize) -> Option<Form> {
    let n = k.live.len();
    if i == j || i >= n || j >= n || k.surge.is_some() || k.fee > MAX_FEE {
        return None;
    }
    let (bi, bo, out_cap) = match &k.virtual_balances {
        Some(v) => (v[i], v[j], Some(k.live[j].checked_sub(u(1_000_000))?)),
        None if !p.weights.is_empty() && p.weights[i] == p.weights[j] => (if p.min_balances.is_empty() { k.live[i] } else { k.live[i].checked_add(u(1))? }, k.live[j], None),
        None => return None,
    };
    let (si, so) = (f(p.dec[i]) * f(k.rates[i]) / 1e18, f(p.dec[j]) * f(rate_up(k.rates[j])?) / 1e18);
    let (ri, ro, g) = (f(bi) / si, f(bo) / so, 1.0 - f(k.fee) / 1e18);
    let (pr, q) = (g * ro / ri, g / ri);
    let cap = if k.virtual_balances.is_some() { f(MASK128) / si } else { 0.3 * f(bi) / si / g };
    (pr > 0.0 && pr.is_finite() && q > 0.0 && cap > 0.0).then_some(Form { p: pr, q, cap, out_cap: out_cap.map(|c| f(c) / so), bound: 2.0 * pr + 2e-18 * ro + 3.0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn unit(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    #[test]
    fn form_matches_quote_at() {
        let mut r = Rng(0xba13_0001);
        let (mut n, mut worst) = (0u64, 0f64);
        for k in 0..20_000 {
            let tokens = 2 + (r.next() % 4) as usize;
            let big = |r: &mut Rng| U256::from(((1.0 + 9.0 * r.unit()) * 10f64.powi(18 + (r.next() % 12) as i32)) as u128);
            let dec: Vec<U256> = (0..tokens).map(|_| U256::from(10u64).pow(U256::from([0u64, 12, 10][(r.next() % 3) as usize]))).collect();
            let rates: Vec<U256> = (0..tokens).map(|_| if r.next() % 3 == 0 { ONE + U256::from(r.next() % 1_000_000_000_000_000) } else { ONE }).collect();
            let live: Vec<U256> = (0..tokens).map(|_| big(&mut r)).collect();
            let virt = k % 3 == 0;
            let w = ONE / u(tokens as u64);
            let p = Params {
                vault: Address::ZERO, cfg: B256::ZERO, bal: vec![], tok: vec![], dec: dec.clone(), surge: None,
                weights: if virt { vec![] } else { vec![w; tokens] }, min_balances: if virt || k % 2 == 0 { vec![] } else { live.iter().map(|l| *l / u(1_000_000)).collect() }, virtual_pool: None,
                certified_weighted_input: true, buf_end: 0, buf_dur: 0, min_trade: u(1_000_000),
            };
            let raw: Vec<U256> = live.iter().zip(&dec).zip(&rates).map(|((l, d), rt)| *l * ONE / (*d * *rt)).collect();
            let snap = Snapshot {
                live: live.clone(), rates, raw, amp: U256::ZERO, fee: U256::from(r.next() % 30_000_000_000_000_000), surge: None, agg: U256::ZERO, rec: true,
                static_weighted: !virt, virtual_balances: virt.then(|| live.iter().map(|l| *l * u(1 + r.next() % 4)).collect()),
            };
            let (i, j) = (0, 1 + (r.next() as usize) % (tokens - 1));
            let Some(fm) = form_of(&p, &snap, i, j) else { continue };
            for _ in 0..8 {
                let xf = fm.cap * 10f64.powf(-10.0 * r.unit());
                let x = U256::from(xf as u128);
                let Some(e) = quote_at(&p, &snap, i, j, x) else { continue };
                let xf = f(x);
                let m = fm.p * xf / (1.0 + fm.q * xf);
                let m = fm.out_cap.map_or(m, |c| m.min(c));
                let err = m - f(e);
                // (f64 rounding as the engine's segments count it: `Segments::tol`, one segment)
                let tol = 56.0 * f64::EPSILON * (m + fm.p * xf);
                assert!(err >= -1.0 - tol && err <= fm.bound + tol, "pool {k} {i}->{j} x {x}: M {m} E {e} bound {}", fm.bound);
                worst = worst.max((err - tol) / fm.bound);
                n += 1;
            }
        }
        eprintln!("balancer v3 form: {n} sizes in bound, worst (M-E)/bound {worst:.3}");
        assert!(n >= 10_000);
    }
}
