//! A BinHookV2 pool's exact-input swap as SwapSegments (profitability.rs): its bins are constant-sum, so each bin with
//! output on the way is one affine segment (q = 0): rate (1 - fee_k) price_k with that bin's own fee (`Slot::fee`), its
//! width the real gross input that drains it (reserve / price / (1 - fee)), as `eval` walks them; the protocol fee on the
//! output is the engine's share (`Segments::kept_n`). Per bin, in the engine's segments layout: its integer start input,
//! rate, bound 1 + 2 rate (3 k + 2) (k bins crossed: each drains for at most 1 / (1 - fee) + 1 <= 3 units more than its
//! real input at fees under 50%, the partial bin's fee ceiling costs under one input unit, its output floor one unit) and
//! no dust. `complete`: the walk ran out of bins (a larger input is a partial fill: None). tests/segments.rs: against
//! `quote` on the recorded fixtures.
use super::*;

/// (segments as [input_start, input_end, output_start, p, q], exact (input, output) at each end, complete, per bin
/// [start input, rate, bound, dust], the protocol fee in pips on the output)
pub type Segs = (Vec<[f64; 5]>, Vec<(U256, U256)>, bool, Vec<[f64; 4]>, u32);

fn f(x: U256) -> f64 {
    x.as_limbs().iter().rev().fold(0.0, |a, &l| a * 18446744073709551616.0 + l as f64)
}

pub fn segments(p: &Params, s: &dyn State, pool: &Pool, i: usize, j: usize) -> Option<Segs> {
    if i > 1 || j > 1 || i == j || pool.tokens.len() != 2 {
        return None;
    }
    let zf = i == 0;
    let w = W { s, h: pool.address, base: pools_base(pool.id) };
    let sl = Slot::read(s, rd(s, w.h, w.base))?;
    let s0 = rd(s, pool.hub, mapkey(U256::from_be_bytes(pool.id.0), U256::from(6u8)));
    let pr = if p.collector { bits(s0, if zf { 184 } else { 196 }, 12) as u32 } else { 0 };
    let (mut bin, mut xin, mut xout, mut complete) = (sl.active, U256::ZERO, U256::ZERO, false);
    let (mut segs, mut ends, mut at) = (vec![], vec![], vec![]);
    for k in 0..4096 {
        let (r0, r1) = w.bin(bin);
        let (avail, rin) = if zf { (r1, r0) } else { (r0, r1) };
        if !avail.is_zero() {
            let px = price(bin, p.ts);
            let fee = U256::from(sl.fee(p.fee, bin, p.ts));
            let net = if zf { muldiv_up(avail, Q128, px)? } else { muldiv_up(avail, px, Q128)? };
            let gross = net + muldiv_up(net, fee, E6 - fee)?;
            if (rin + gross).bit_len() > 128 {
                break;
            }
            let (pf, g) = (f(px) / 2f64.powi(128), 1.0 - f(fee) / 1e6);
            let r = g * if zf { pf } else { 1.0 / pf };
            let (x0, y0) = segs.last().map_or((0.0, 0.0), |t: &[f64; 5]| (t[1], t[2] + t[3] * (t[1] - t[0])));
            at.push([f(xin), r, 1.0 + 2.0 * r * (3.0 * at.len() as f64 + 2.0), 0.0]);
            (xin, xout) = (xin + gross, xout + avail);
            let x1 = x0 + f(avail) / r;
            if !(r > 0.0 && r.is_finite() && x1 > x0 && y0 + r * (x1 - x0) > y0) {
                return None;
            }
            segs.push([x0, x1, y0, r, 0.0]);
            ends.push((xin, xout));
        }
        let Some(n) = w.next(bin, zf) else {
            complete = true;
            break;
        };
        bin = n;
        let _ = k;
    }
    (!segs.is_empty()).then_some((segs, ends, complete, at, pr))
}
