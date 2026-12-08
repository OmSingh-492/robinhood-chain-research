//! `form` against `quote`: on random reserves and fees of the three kinds a contract trades, `quote` equals the form's
//! formula floor(xa a ro / (ri b + xa a)), xa = x less each floor(x num / den), wherever it fills, and fills wherever that
//! output is in (0, ro) within the form's input reserve (and the kind's other checks, left to `trim`).
use super::*;
use std::collections::HashMap;

struct St(HashMap<(Address, B256), U256>);
impl State for St {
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
        1
    }
    fn l1_number(&self) -> u64 {
        1
    }
    fn timestamp(&self) -> u64 {
        1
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
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn big(&mut self, lo: f64, hi: f64) -> U256 {
        let e = lo + (hi - lo) * self.unit();
        let v = 10f64.powf(e);
        if v < 3.4e38 { U256::from(v as u128) } else { U256::from((v / 2f64.powi(64)) as u128) << 64usize }
    }
}

#[test]
fn form_matches_quote() {
    let mut r = Rng(0x0dd2_f0e1);
    let (a, fac, imp) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xfa), U256::from(0x1234u64));
    let t = [Address::repeat_byte(1), Address::repeat_byte(2)];
    let (mut states, mut fills, mut refused) = (0u64, 0u64, 0u64);
    for k in 0..30_000u64 {
        let mut w = HashMap::new();
        let (r0, r1) = (r.big(0.0, 33.0), r.big(0.0, 33.0));
        let kind = match k % 3 {
            0 => {
                w.insert((a, key(10)), (r0 & m112()) | ((r1 & m112()) << 112usize));
                w.insert((a, key(15)), U256::from(r.next() % 1_100_000));
                Kind::Classic
            }
            1 => {
                w.insert((a, key(16)), r0);
                w.insert((a, key(17)), r1);
                w.insert((fac, B256::from(IMPL)), imp);
                if r.next() % 2 == 0 {
                    w.insert((fac, mkey(a, 0x9f)), U256::from(r.next() % 10_500));
                } else {
                    w.insert((fac, key(0x9a)), U256::from(r.next() % 10_500));
                }
                Kind::Pair { fac, imp }
            }
            _ => {
                w.insert((a, key(3)), r0);
                w.insert((a, key(4)), r1);
                Kind::Grad { fee: U256::from(r.next() % 10_500) }
            }
        };
        let (p, s, pool) = (Params { kind, t }, St(w), Pool { address: a, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() });
        for i in 0..2 {
            let Some((ri, ro, fa, fb, tin, max)) = form(&p, &s, &pool, i, 1 - i) else {
                // (no form: a fee of 100% or more, or no output reserve; `quote` fills nothing then)
                assert!((0..20).all(|_| quote(&p, &s, &pool, i, 1 - i, r.big(0.0, 40.0)).is_none()), "state {k} dir {i}: no form but quote fills");
                continue;
            };
            states += 1;
            for _ in 0..12 {
                let hi = 1.0 + 38.0 * r.unit();
                let x = r.big(0.0, hi);
                let xa = tin.iter().try_fold(x, |v, &(n, d)| v.checked_sub(x.checked_mul(U256::from(n))? / U256::from(d)));
                let y = xa.and_then(|xa| xa.checked_mul(U256::from(fa))?.checked_mul(ro)?.checked_div(ri.checked_mul(U256::from(fb))?.checked_add(xa * U256::from(fa))?));
                match quote(&p, &s, &pool, i, 1 - i, x) {
                    Some(q) => {
                        assert_eq!(Some(q), y, "state {k} dir {i} x {x}");
                        fills += 1;
                    }
                    None => {
                        // (within the form's input reserve every input whose formula pays in (0, ro) fills: the products
                        // the K checks take are within 256 bits there; a state whose own reserve product is not, fills
                        // nothing, which `trim` finds)
                        let inside = ri.checked_add(x).is_some_and(|v| v <= max) && y.is_some_and(|y| !y.is_zero() && y < ro);
                        assert!(!inside, "state {k} dir {i} x {x}: formula {y:?} but quote None");
                        refused += 1;
                    }
                }
            }
        }
    }
    eprintln!("v2odd form: {states} directions with a form, {fills} inputs where quote equals the formula, {refused} refused (outside the cap, or paying 0 or all of ro)");
    assert!(states >= 10_000 && fills >= 100_000);
}
