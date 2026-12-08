//! `form` against `out`: for random volatile pairs of every fee form, `out` equals the integer formula `form` gives
//! (floor(x' a ro / (ri b + x' a)), x' the input less its floored parts) at every sampled input, None where it is None.
use super::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn big(&mut self) -> U256 {
        U256::from(((1.0 + 9.0 * (self.next() >> 11) as f64 / (1u64 << 53) as f64) * 10f64.powi(3 + (self.next() % 30) as i32)) as u128)
    }
}

#[test]
fn form_equals_out() {
    let mut r = Rng(0xfeed_2222);
    let (mut eq, mut none) = (0u64, 0u64);
    for k in 0..20_000 {
        let fee = match k % 5 {
            0 => Fee::Dir(u(r.next() % 3000)),
            1 => { let d = [1000, 10_000, 100_000][(r.next() % 3) as usize]; Fee::Uni(u(r.next() % (d / 10)), d) }
            2 => Fee::Div(u(1 + r.next() % 1000)),
            3 => Fee::Bps(u(r.next() % 100)),
            _ => Fee::Ppm(u(r.next() % 10_000)),
        };
        let c = Ctx { kind: Kind::Gen, r: [r.big(), r.big()], d: [e18(), e18()], fee, stable: false, tin0: r.next() % 2 == 0 };
        let (ri, ro, a, b, parts) = form_of(&c).unwrap();
        for _ in 0..8 {
            let x = r.big();
            let xp = parts.iter().try_fold(x, |v, &(n, d)| v.checked_sub(x * u(n) / u(d)));
            let f = xp.and_then(|xp| (xp * u(a)).checked_mul(ro)?.checked_div(ri * u(b) + xp * u(a)));
            assert_eq!(out(&c, x), f, "pair {k}: x {x}");
            if f.is_some() { eq += 1 } else { none += 1 }
        }
    }
    eprintln!("v2 form: {eq} inputs equal to the formula, {none} None on both");
    assert!(eq >= 100_000);
}
