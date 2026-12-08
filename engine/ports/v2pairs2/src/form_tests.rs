//! `form` against `quote` on random ReisaPair states (reserves, tax, fee, share, protocol cut, notes, quote side): `quote`
//! equals the form's formula wherever it fills: y = floor(ain ro / (ri + ain)) with ain = x less the input parts, then
//! less the output parts, up to the form's `room` (beyond it the pair pays at most `room`); and fills wherever that pays
//! in (0, ro) and the pair's own caps (uint112 balance, notes) pass.
use super::*;
use std::collections::HashMap;

struct St(HashMap<(Address, B256), U256>, u64);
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
        self.1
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
    fn big(&mut self, lo: f64, hi: f64) -> U256 {
        let e = lo + (hi - lo) * ((self.next() >> 11) as f64 / (1u64 << 53) as f64);
        U256::from(10f64.powf(e).min(3.4e38) as u128)
    }
}

#[test]
fn form_matches_quote() {
    let mut r = Rng(0x2e15_a001);
    let a = Address::repeat_byte(0xaa);
    let t = [Address::repeat_byte(1), Address::repeat_byte(2)];
    let (mut dirs, mut fills, mut capped, mut roomed) = (0u64, 0u64, 0u64, 0u64);
    for k in 0..20_000u64 {
        let (r0, r1) = (r.big(0.0, 33.8) & m112(), r.big(0.0, 33.8) & m112());
        let (tax, fee, cut, sh, psh) = (r.next() % 2_100, 5 + r.next() % 500, r.next() % 5_001, r.next() % 10_001, r.next() % 10_001);
        let w7 = U256::from(tax) << 176usize | U256::from(fee) << 160usize | U256::from(r.next() % 2) << 192usize | U256::from(cut) << 200usize;
        let w11 = U256::from(sh) << 160usize | U256::from(psh) << 176usize | U256::from(r.next() % 3) << 192usize;
        // (notes near the uint112 limit: the gross output the notes take ends inside the curve's)
        let near = |r: &mut Rng| m112() - (r.big(0.0, 33.0) & m112());
        let w12 = match k % 4 { 0 => near(&mut r) | near(&mut r) << 112usize, 1 => r.big(30.0, 33.8) & m112() | (r.big(30.0, 33.8) & m112()) << 112usize, _ => U256::ZERO };
        let w: HashMap<_, _> = [(key(7), w7), (key(8), r0 | r1 << 112usize), (key(11), w11), (key(12), w12)].into_iter().map(|(k, v)| ((a, k), v)).collect();
        let (p, s, pool) = (Params { kind: Kind::Reisa, t }, St(w, 1 + r.next() % 2), Pool { address: a, hub: Address::ZERO, id: B256::ZERO, tokens: t.to_vec() });
        for i in 0..2 {
            let Some((ri, ro, tin, tout, room)) = form(&p, &s, &pool, i, 1 - i) else {
                // (a note already past the limit: no gross output passes, `quote` pays nothing)
                assert!(quote(&p, &s, &pool, i, 1 - i, r.big(0.0, 36.0)).is_none());
                continue;
            };
            dirs += 1;
            let off = |v: U256, parts: &[(u64, u64)]| parts.iter().fold(v, |acc, &(n, d)| acc - v * U256::from(n) / U256::from(d));
            for _ in 0..12 {
                let x = r.big(0.0, 36.0);
                let ain = off(x, &tin);
                let y = ain.checked_mul(ro).and_then(|v| v.checked_div(ri + ain)).filter(|y| !y.is_zero() && *y < ro);
                match quote(&p, &s, &pool, i, 1 - i, x) {
                    Some(q) if room.is_some_and(|c| y.is_none_or(|y| off(y, &tout) > c)) => {
                        assert!(q <= room.unwrap(), "state {k} dir {i} x {x}: past the room {room:?} the pair pays {q}");
                        roomed += 1;
                    }
                    Some(q) => {
                        assert_eq!(Some(q), y.map(|y| off(y, &tout)), "state {k} dir {i} x {x}");
                        fills += 1;
                    }
                    // (refused: by the uint112 balance or a fee note, or a formula paying 0 or all of ro)
                    None => capped += y.is_some() as u64,
                }
            }
        }
    }
    eprintln!("v2pairs2 form: {dirs} directions, {fills} inputs where quote equals the formula, {capped} refused by the pair's caps, {roomed} past the room paying at most it");
    assert!(dirs >= 10_000 && fills >= 100_000);
}
