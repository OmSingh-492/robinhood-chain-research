//! Closed-form, continuous two- and three-pool cycle optimization (Rust 2021, std only).
//!
//! Pools supply **verified** directional swap segments, including their swap fees.
//! Different implementations can implement `Pool`; a family name or getter ABI is
//! insufficient evidence for its swap math. Curves without a certified exact piecewise
//! linear-fractional representation, unknown hooks/taxes or access rules, and
//! non-affine execution costs must return `Unsupported`.
//! No RPC client, snapshot parser, protocol adapter, or transaction executor is included.
//! A snapshot's quote.supported flag alone does not establish this mathematical model.
//!
//! For a constant-product hop with input/output reserves r/s, input fee factor gamma
//! and output fee factor eta: p = eta * gamma * s / r, q = gamma / r. At each
//! partition origin, compose local increments with P_new = P_old*p and
//! Q_new = Q_old + P_old*q. The cycle increment is P*d/(1+Q*d).
//! With affine external cost g+m*x, a stationary increment is
//! d = (sqrt(P/(1+m))-1)/Q. Both endpoints and every valid stationary point are
//! compared across all partitions and route orders. An affine partition (Q=0) is
//! optimized at an endpoint. Fixed gas leaves the optimum unchanged only when its
//! estimate really is input-independent; proportional fees change the stationary input.
//!
//! Amounts use consistent, suitably scaled units for each token, not necessarily raw
//! integer units. Results optimize the supplied continuous model using `f64`; they do
//! not certify executable integer profit or an integer optimum. Exact deployed rounding
//! and the entire transaction must be validated separately before trading. Even ordinary
//! V2 pools (183 -> 168, then 55 -> 163; 0.3% fees) have continuous optimum 29.2433,
//! while integer inputs 29/30 profit 17 and inputs 25/28/31/34 profit 18.
//! Roundoff-scale positive profit returns Numerical; an f64 result is not a proof of
//! strict profitability at arbitrary precision or a guarantee of future inclusion.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Token {
    pub chain_id: u64,
    pub address: [u8; 20],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateId {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ExecutionContext {
    pub state: StateId,
    pub caller: [u8; 20],
    pub recipient: [u8; 20],
    pub expected_timestamp: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub start_token: Token,
    /// Caller-imposed finite capital limit, in starting-token units.
    pub max_input: f64,
    pub context: ExecutionContext,
}

/// On [input_start, input_end], the total swap output is
/// output_start + p * (input - input_start) / (1 + q * (input - input_start)).
/// Segments must cover a finite, contiguous domain starting at (0, 0), be continuous,
/// strictly increasing and executable at their endpoints in the supplied context.
/// The final endpoint must be a proven execution/capital cap, not merely the limit
/// of available tick/bin data; otherwise a claimed global optimum would be unjustified.
/// A negative q is permitted when the denominator remains positive throughout.
/// Constant product, constant-fee tick ranges and affine bins fit this representation.
#[derive(Clone, Copy, Debug)]
pub struct SwapSegment {
    pub input_start: f64,
    pub input_end: f64,
    pub output_start: f64,
    pub p: f64,
    pub q: f64,
}

pub trait Pool {
    /// Canonical physical-pool identity; different views of one pool share this ID.
    fn id(&self) -> &str;
    fn state(&self) -> StateId;
    fn tokens(&self) -> [Token; 2];
    /// Must resolve direction, fees, access and time-dependent behavior, or fail.
    /// Swap fees and transfer taxes already present here must not be charged again.
    fn swap_segments(
        &self,
        token_in: Token,
        context: &ExecutionContext,
    ) -> Result<Vec<SwapSegment>, Error>;
}

pub struct Hop<'a> {
    pub pool: &'a dyn Pool,
    pub token_in: Token,
    pub token_out: Token,
}

/// One affine estimate, valid for every positive input in this route's feasible domain.
/// Gas is a fixed estimate for the complete bundled transaction, not standalone swaps.
/// On Nitro, l2_execution_gas MUST EXCLUDE gas representing the L1 data fee; supply
/// that fee once through l1_data_fee_native. native_to_start includes token-unit scaling.
/// Use a conservative fixed gas bound if tick/bin crossings affect execution costs.
/// If a single affine estimate is inappropriate, return Unsupported instead.
#[derive(Clone, Copy, Debug)]
pub struct CostEstimate {
    pub state: StateId,
    pub l2_execution_gas: u64,
    pub l2_gas_price_native: f64,
    pub l1_data_fee_native: f64,
    pub native_to_start: f64,
    pub fixed_other_start: f64,
    /// External proportional charges, e.g. flash-loan fees; never pool swap fees.
    pub proportional_other: f64,
    pub valid_up_to: f64,
}

pub trait CostEstimator {
    /// Called afresh for every structurally valid ordered route on every invocation.
    /// Estimate execution, L1 data, other fees and conversion at the requested context.
    /// The estimate is conditional on unchanged state; future inclusion is not guaranteed.
    fn estimate(
        &self,
        route: &[Hop<'_>],
        request: &Request,
        maximum_feasible_input: f64,
    ) -> Result<CostEstimate, Error>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CostBreakdown {
    pub l2_execution_start: f64,
    pub l1_data_start: f64,
    pub fixed_other_start: f64,
    pub proportional_start: f64,
    pub total_start: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelScope {
    ContinuousPiecewiseLinearFractional,
}

#[derive(Clone, Debug)]
pub struct Profitability {
    pub profitable: bool,
    /// Zero means no trade; all amounts are in starting-token units.
    pub optimal_input: f64,
    pub output: f64,
    pub estimated_net_profit: f64,
    pub estimated_cost: CostBreakdown,
    pub route: Vec<String>,
    pub model: ModelScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Unsupported(&'static str),
    Invalid(&'static str),
    StateMismatch,
    NoCycle,
    Numerical,
}

/// Find the best continuous two-pool cycle in either order, beginning in start_token.
/// Unsupported or inconsistent routes return an error, never a false profitability result.
pub fn two_hop_profitability(
    pools: [&dyn Pool; 2],
    request: &Request,
    costs: &dyn CostEstimator,
) -> Result<Profitability, Error> {
    optimize(&pools, &[&[0, 1], &[1, 0]], request, costs)
}

/// Find the best continuous three-pool cycle among all six pool orderings.
pub fn three_hop_profitability(
    pools: [&dyn Pool; 3],
    request: &Request,
    costs: &dyn CostEstimator,
) -> Result<Profitability, Error> {
    optimize(
        &pools,
        &[
            &[0, 1, 2],
            &[0, 2, 1],
            &[1, 0, 2],
            &[1, 2, 0],
            &[2, 0, 1],
            &[2, 1, 0],
        ],
        request,
        costs,
    )
}

#[derive(Clone, Copy)]
struct Piece {
    lo: f64,
    hi: f64,
    y0: f64,
    p: f64,
    q: f64,
}

impl Piece {
    fn value(self, x: f64) -> Result<f64, Error> {
        let denominator = 1.0 + self.q * (x - self.lo);
        let y = self.y0 + self.p * (x - self.lo) / denominator;
        if denominator > 0.0 && denominator.is_finite() && y.is_finite() {
            Ok(y)
        } else {
            Err(Error::Numerical)
        }
    }

    fn inverse(self, y: f64) -> Result<f64, Error> {
        if y == self.y0 {
            return Ok(self.lo);
        }
        if y == self.value(self.hi)? {
            return Ok(self.hi);
        }
        let dy = y - self.y0;
        let denominator = self.p - self.q * dy;
        let x = self.lo + dy / denominator;
        if denominator <= 0.0
            || !denominator.is_finite()
            || !x.is_finite()
            || (x < self.lo && !close(x, self.lo))
            || (x > self.hi && !close(x, self.hi))
        {
            return Err(Error::Numerical);
        }
        Ok(x.max(self.lo).min(self.hi))
    }
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() <= 32.0 * f64::EPSILON * a.abs().max(b.abs()).max(f64::MIN_POSITIVE)
}

fn segments_valid(segments: &[SwapSegment]) -> Result<(), Error> {
    if segments.is_empty() {
        return Err(Error::Unsupported("missing swap segments"));
    }
    if segments[0].output_start != 0.0 {
        return Err(Error::Invalid("swap output must start at zero"));
    }
    let (mut input, mut output) = (0.0, 0.0);
    for s in segments {
        if ![s.input_start, s.input_end, s.output_start, s.p, s.q]
            .iter()
            .all(|v| v.is_finite())
            || s.input_start != input
            || !close(s.output_start, output)
            || s.input_end <= s.input_start
            || s.output_start < 0.0
            || s.p <= 0.0
        {
            return Err(Error::Invalid(
                "invalid, incomplete or discontinuous swap segments",
            ));
        }
        let d = 1.0 + s.q * (s.input_end - s.input_start);
        output = s.output_start + s.p * (s.input_end - s.input_start) / d;
        if d <= 0.0 || !d.is_finite() || !output.is_finite() || output <= s.output_start {
            return Err(Error::Invalid("non-increasing segment or denominator pole"));
        }
        input = s.input_end;
    }
    Ok(())
}

// Intersect ordered prefix-output ranges with ordered hop-input ranges. Both cursors
// move forward, so the composed partition has at most the sum of the segment counts.
fn compose(prefixes: Vec<Piece>, segments: &[SwapSegment]) -> Result<Vec<Piece>, Error> {
    let mut result = Vec::new();
    let mut index = 0;
    for prefix in prefixes {
        let end = prefix.value(prefix.hi)?;
        while index < segments.len() && segments[index].input_end <= prefix.y0 {
            index += 1;
        }
        while index < segments.len() && segments[index].input_start < end {
            let s = segments[index];
            let ylo = prefix.y0.max(s.input_start);
            let yhi = end.min(s.input_end);
            if yhi > ylo {
                let lo = prefix.inverse(ylo)?;
                let hi = prefix.inverse(yhi)?;
                let d1 = 1.0 + prefix.q * (lo - prefix.lo);
                let d2 = 1.0 + s.q * (ylo - s.input_start);
                let p1 = prefix.p / d1 / d1;
                let p2 = s.p / d2 / d2;
                let piece = Piece {
                    lo,
                    hi,
                    y0: s.output_start + s.p * (ylo - s.input_start) / d2,
                    p: p1 * p2,
                    // Use the OLD prefix derivative in the q recurrence.
                    q: prefix.q / d1 + p1 * s.q / d2,
                };
                if d1 <= 0.0
                    || d2 <= 0.0
                    || !d1.is_finite()
                    || !d2.is_finite()
                    || hi <= lo
                    || piece.p <= 0.0
                    || ![piece.lo, piece.hi, piece.y0, piece.p, piece.q]
                        .iter()
                        .all(|v| v.is_finite())
                {
                    return Err(Error::Numerical);
                }
                piece.value(hi)?;
                result.push(piece);
            }
            if s.input_end >= end {
                break;
            }
            index += 1;
        }
    }
    if result.is_empty() {
        return Err(Error::Invalid("no positive feasible input"));
    }
    Ok(result)
}

// Replay the cached hop maps without clamping any downstream input. An inverse-
// mapped cap can overshoot by a few ulps; lower only the original cycle input.
fn replay(segments: &[Vec<SwapSegment>], mut amount: f64) -> Result<Option<f64>, Error> {
    for hop in segments {
        let index = hop.partition_point(|s| s.input_end < amount);
        let Some(s) = hop.get(index) else {
            return Ok(None);
        };
        if amount < s.input_start {
            return Err(Error::Numerical);
        }
        let denominator = 1.0 + s.q * (amount - s.input_start);
        amount = s.output_start + s.p * (amount - s.input_start) / denominator;
        if !denominator.is_finite() || denominator <= 0.0 || !amount.is_finite() {
            return Err(Error::Numerical);
        }
    }
    Ok(Some(amount))
}

fn feasible(segments: &[Vec<SwapSegment>], mut input: f64) -> Result<(f64, f64), Error> {
    for _ in 0..64 {
        if let Some(output) = replay(segments, input)? {
            return Ok((input, output));
        }
        if input <= 0.0 {
            return Err(Error::Numerical);
        }
        input = f64::from_bits(input.to_bits() - 1);
    }
    Err(Error::Numerical)
}

fn cost_breakdown(cost: CostEstimate, input: f64) -> Result<CostBreakdown, Error> {
    let mut b = CostBreakdown {
        l2_execution_start: cost.l2_execution_gas as f64
            * cost.l2_gas_price_native
            * cost.native_to_start,
        l1_data_start: cost.l1_data_fee_native * cost.native_to_start,
        fixed_other_start: cost.fixed_other_start,
        proportional_start: cost.proportional_other * input,
        total_start: 0.0,
    };
    b.total_start =
        b.l2_execution_start + b.l1_data_start + b.fixed_other_start + b.proportional_start;
    if b.total_start.is_finite() {
        Ok(b)
    } else {
        Err(Error::Numerical)
    }
}

fn optimize(
    pools: &[&dyn Pool],
    orders: &[&[usize]],
    request: &Request,
    costs: &dyn CostEstimator,
) -> Result<Profitability, Error> {
    let state = request.context.state;
    if !request.max_input.is_finite()
        || request.max_input <= 0.0
        || request.start_token.chain_id != state.chain_id
        || request.context.expected_timestamp < state.timestamp
    {
        return Err(Error::Invalid(
            "invalid capital, chain or execution timestamp",
        ));
    }
    for (i, pool) in pools.iter().enumerate() {
        let tokens = pool.tokens();
        if pool.state() != state {
            return Err(Error::StateMismatch);
        }
        if pool.id().is_empty()
            || pools[..i].iter().any(|p| p.id() == pool.id())
            || tokens[0] == tokens[1]
            || tokens.iter().any(|t| t.chain_id != state.chain_id)
        {
            return Err(Error::Invalid("duplicate pool identity or invalid tokens"));
        }
    }
    let mut best = Profitability {
        profitable: false,
        optimal_input: 0.0,
        output: 0.0,
        estimated_net_profit: 0.0,
        estimated_cost: CostBreakdown::default(),
        route: Vec::new(),
        model: ModelScope::ContinuousPiecewiseLinearFractional,
    };
    let mut cycle_found = false;
    for order in orders {
        let mut token = request.start_token;
        let mut route = Vec::new();
        for &i in *order {
            let pool = pools[i];
            let pair = pool.tokens();
            let next = if pair[0] == token {
                pair[1]
            } else if pair[1] == token {
                pair[0]
            } else {
                break;
            };
            route.push(Hop {
                pool,
                token_in: token,
                token_out: next,
            });
            token = next;
        }
        if route.len() != pools.len() || token != request.start_token {
            continue;
        }
        cycle_found = true;
        let mut pieces = vec![Piece {
            lo: 0.0,
            hi: request.max_input,
            y0: 0.0,
            p: 1.0,
            q: 0.0,
        }];
        let mut route_segments = Vec::new();
        for hop in &route {
            let segments = hop.pool.swap_segments(hop.token_in, &request.context)?;
            segments_valid(&segments)?;
            pieces = compose(pieces, &segments)?;
            route_segments.push(segments);
        }
        let maximum = feasible(&route_segments, pieces.last().ok_or(Error::Numerical)?.hi)?.0;
        let cost = costs.estimate(&route, request, maximum)?;
        if cost.state != state {
            return Err(Error::StateMismatch);
        }
        if ![
            cost.l2_gas_price_native,
            cost.l1_data_fee_native,
            cost.native_to_start,
            cost.fixed_other_start,
            cost.proportional_other,
            cost.valid_up_to,
        ]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0)
            || cost.l2_execution_gas == 0
            || cost.native_to_start <= 0.0
            || cost.valid_up_to < maximum
        {
            return Err(Error::Invalid(
                "invalid costs or incomplete cost validity domain",
            ));
        }
        let slope = 1.0 + cost.proportional_other;
        if !slope.is_finite() {
            return Err(Error::Numerical);
        }
        for piece in pieces {
            let mut candidates = vec![piece.lo, piece.hi];
            if piece.q != 0.0 {
                // Stationarity: P/(1+Q*d)^2 = 1+proportional_fee. Check every
                // partition even if derivative jumps upward; no concavity assumption.
                // Divide sequentially to avoid overflowing q*sqrt(s)*(sqrt(p)+sqrt(s)).
                let delta =
                    ((piece.p - slope) / slope) / ((piece.p / slope).sqrt() + 1.0) / piece.q;
                if delta.is_nan() {
                    return Err(Error::Numerical);
                }
                if delta.is_finite() && delta > 0.0 && delta < piece.hi - piece.lo {
                    candidates.push(piece.lo + delta);
                }
            }
            for input in candidates {
                if input <= 0.0 {
                    continue;
                } // No trade pays no execution costs.
                let (input, output) = feasible(&route_segments, input.min(maximum))?;
                let breakdown = cost_breakdown(cost, input)?;
                let profit = output - input - breakdown.total_start;
                if !profit.is_finite() {
                    return Err(Error::Numerical);
                }
                if profit > best.estimated_net_profit {
                    best = Profitability {
                        profitable: true,
                        optimal_input: input,
                        output,
                        estimated_net_profit: profit,
                        estimated_cost: breakdown,
                        route: route.iter().map(|hop| hop.pool.id().to_owned()).collect(),
                        model: ModelScope::ContinuousPiecewiseLinearFractional,
                    };
                }
            }
        }
    }
    if best.profitable {
        let scale = best
            .output
            .abs()
            .max(best.optimal_input.abs())
            .max(best.estimated_cost.total_start);
        let relative_sum = best.output.abs() / scale
            + best.optimal_input.abs() / scale
            + best.estimated_cost.total_start / scale;
        if !scale.is_finite()
            || best.estimated_net_profit / scale <= 64.0 * f64::EPSILON * relative_sum
        {
            return Err(Error::Numerical);
        }
    }
    if cycle_found {
        Ok(best)
    } else {
        Err(Error::NoCycle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE: StateId = StateId {
        chain_id: 4663,
        block_number: 80029213,
        block_hash: [7; 32],
        timestamp: 100,
    };
    fn token(id: u8) -> Token {
        Token {
            chain_id: 4663,
            address: [id; 20],
        }
    }
    fn request(max_input: f64) -> Request {
        Request {
            start_token: token(1),
            max_input,
            context: ExecutionContext {
                state: STATE,
                caller: [3; 20],
                recipient: [4; 20],
                expected_timestamp: 101,
            },
        }
    }
    fn cp(r: f64, s: f64, fee_factor: f64, cap: f64) -> Vec<SwapSegment> {
        vec![SwapSegment {
            input_start: 0.0,
            input_end: cap,
            output_start: 0.0,
            p: fee_factor * s / r,
            q: fee_factor / r,
        }]
    }
    struct TestPool {
        id: &'static str,
        tokens: [Token; 2],
        forward: Vec<SwapSegment>,
        reverse: Vec<SwapSegment>,
    }
    impl Pool for TestPool {
        fn id(&self) -> &str {
            self.id
        }
        fn state(&self) -> StateId {
            STATE
        }
        fn tokens(&self) -> [Token; 2] {
            self.tokens
        }
        fn swap_segments(
            &self,
            input: Token,
            _: &ExecutionContext,
        ) -> Result<Vec<SwapSegment>, Error> {
            if input == self.tokens[0] {
                Ok(self.forward.clone())
            } else if input == self.tokens[1] {
                Ok(self.reverse.clone())
            } else {
                Err(Error::Unsupported("unknown direction"))
            }
        }
    }
    fn pool(
        id: &'static str,
        a: u8,
        b: u8,
        forward: Vec<SwapSegment>,
        reverse: Vec<SwapSegment>,
    ) -> TestPool {
        TestPool {
            id,
            tokens: [token(a), token(b)],
            forward,
            reverse,
        }
    }
    struct Costs {
        fixed: f64,
        slope: f64,
        calls: std::cell::Cell<usize>,
    }
    impl CostEstimator for Costs {
        fn estimate(&self, _: &[Hop<'_>], _: &Request, cap: f64) -> Result<CostEstimate, Error> {
            self.calls.set(self.calls.get() + 1);
            Ok(CostEstimate {
                state: STATE,
                l2_execution_gas: 10,
                l2_gas_price_native: 0.1,
                l1_data_fee_native: 0.5,
                native_to_start: 2.0,
                fixed_other_start: self.fixed,
                proportional_other: self.slope,
                valid_up_to: cap,
            })
        }
    }
    fn costs(fixed: f64, slope: f64) -> Costs {
        Costs {
            fixed,
            slope,
            calls: std::cell::Cell::new(0),
        }
    }
    fn value(segments: &[SwapSegment], input: f64) -> f64 {
        let s = segments.iter().find(|s| input <= s.input_end).unwrap();
        s.output_start + s.p * (input - s.input_start) / (1.0 + s.q * (input - s.input_start))
    }
    fn assert_near(a: f64, b: f64) {
        assert!(
            (a - b).abs() < 1e-9 * a.abs().max(b.abs()).max(1.0),
            "{a} != {b}"
        );
    }

    #[test]
    fn cp_closed_form_both_orders_and_live_costs() {
        let a = pool(
            "a",
            1,
            2,
            cp(100.0, 200.0, 0.997, 1000.0),
            cp(200.0, 100.0, 0.997, 1000.0),
        );
        let b = pool(
            "b",
            2,
            1,
            cp(100.0, 150.0, 0.997, 1000.0),
            cp(150.0, 100.0, 0.997, 1000.0),
        );
        let c = costs(0.0, 0.0);
        let result = two_hop_profitability([&a, &b], &request(100.0), &c).unwrap();
        let p = a.forward[0].p * b.forward[0].p;
        let q = a.forward[0].q + a.forward[0].p * b.forward[0].q;
        assert_near(result.optimal_input, (p.sqrt() - 1.0) / q);
        assert_near(
            result.estimated_net_profit,
            (p.sqrt() - 1.0).powi(2) / q - 3.0,
        );
        assert_eq!(result.route, ["a", "b"]);
        assert_eq!(c.calls.get(), 2);
        for i in 0..=10000 {
            let x = i as f64 / 100.0;
            let profit = value(&b.forward, value(&a.forward, x)) - x - 3.0;
            assert!(result.estimated_net_profit + 1e-9 >= profit);
        }
        let again = two_hop_profitability([&b, &a], &request(100.0), &c).unwrap();
        assert_near(again.optimal_input, result.optimal_input);
        assert_eq!(c.calls.get(), 4);
    }

    #[test]
    fn caps_proportional_fees_and_gas_threshold() {
        let a = pool(
            "a",
            1,
            2,
            cp(100.0, 200.0, 1.0, 5.0),
            cp(200.0, 100.0, 1.0, 100.0),
        );
        let b = pool(
            "b",
            2,
            1,
            cp(100.0, 150.0, 1.0, 100.0),
            cp(150.0, 100.0, 1.0, 100.0),
        );
        let capped = two_hop_profitability([&a, &b], &request(100.0), &costs(0.0, 0.0)).unwrap();
        assert_near(capped.optimal_input, 5.0);
        let a = pool(
            "a",
            1,
            2,
            cp(100.0, 200.0, 1.0, 100.0),
            cp(200.0, 100.0, 1.0, 100.0),
        );
        let with_loan = two_hop_profitability([&a, &b], &request(100.0), &costs(0.0, 0.1)).unwrap();
        assert_near(
            with_loan.optimal_input,
            ((3.0_f64 / 1.1).sqrt() - 1.0) / 0.03,
        );
        let no_trade =
            two_hop_profitability([&a, &b], &request(100.0), &costs(100.0, 0.0)).unwrap();
        assert!(!no_trade.profitable);
        assert_eq!(no_trade.optimal_input, 0.0);
        assert_eq!(no_trade.estimated_cost.total_start, 0.0);
    }

    #[test]
    fn heterogeneous_three_hop_and_nonconcave_partition() {
        let a = pool(
            "a",
            1,
            2,
            cp(100.0, 200.0, 1.0, 100.0),
            cp(200.0, 100.0, 1.0, 100.0),
        );
        let bins = vec![
            SwapSegment {
                input_start: 0.0,
                input_end: 5.0,
                output_start: 0.0,
                p: 0.2,
                q: 0.0,
            },
            SwapSegment {
                input_start: 5.0,
                input_end: 100.0,
                output_start: 1.0,
                p: 3.0,
                q: 0.0,
            },
        ];
        let b = pool("b", 2, 3, bins, cp(100.0, 10.0, 1.0, 100.0));
        let c = pool(
            "c",
            3,
            1,
            cp(100.0, 150.0, 1.0, 1000.0),
            cp(150.0, 100.0, 1.0, 100.0),
        );
        let result =
            three_hop_profitability([&c, &a, &b], &request(90.0), &costs(0.0, 0.0)).unwrap();
        assert!(result.profitable && result.optimal_input > 5.0);
        for i in 0..=90000 {
            let x = i as f64 / 1000.0;
            let y = value(&c.forward, value(&b.forward, value(&a.forward, x)));
            assert!(result.estimated_net_profit + 1e-9 >= y - x - 3.0);
        }
    }

    #[test]
    fn rejects_unresolved_duplicate_states_and_domains() {
        let a = pool(
            "a",
            1,
            2,
            cp(100.0, 200.0, 1.0, 100.0),
            cp(200.0, 100.0, 1.0, 100.0),
        );
        assert_eq!(
            two_hop_profitability([&a, &a], &request(10.0), &costs(0.0, 0.0)).unwrap_err(),
            Error::Invalid("duplicate pool identity or invalid tokens")
        );
        let b = pool("b", 2, 1, Vec::new(), cp(100.0, 100.0, 1.0, 100.0));
        assert!(matches!(
            two_hop_profitability([&a, &b], &request(10.0), &costs(0.0, 0.0)),
            Err(Error::Unsupported(_))
        ));
        let mut wrong = request(10.0);
        wrong.context.state.block_number += 1;
        assert_eq!(
            two_hop_profitability([&a, &b], &wrong, &costs(0.0, 0.0)).unwrap_err(),
            Error::StateMismatch
        );
        let b = pool(
            "b",
            2,
            1,
            vec![SwapSegment {
                input_start: 0.0,
                input_end: 1.0,
                output_start: 0.0,
                p: 1.0,
                q: -1.0,
            }],
            cp(100.0, 100.0, 1.0, 100.0),
        );
        assert!(matches!(
            two_hop_profitability([&a, &b], &request(10.0), &costs(0.0, 0.0)),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn convex_segment_stationary_point_is_not_a_maximum() {
        let a = pool(
            "a",
            1,
            2,
            vec![SwapSegment {
                input_start: 0.0,
                input_end: 60.0,
                output_start: 0.0,
                p: 0.5,
                q: -0.01,
            }],
            vec![SwapSegment {
                input_start: 0.0,
                input_end: 75.0,
                output_start: 0.0,
                p: 2.0,
                q: 0.02,
            }],
        );
        let linear = vec![SwapSegment {
            input_start: 0.0,
            input_end: 100.0,
            output_start: 0.0,
            p: 1.0,
            q: 0.0,
        }];
        let b = pool("b", 2, 1, linear.clone(), linear);
        let result = two_hop_profitability([&a, &b], &request(60.0), &costs(0.0, 0.0)).unwrap();
        assert_near(result.optimal_input, 60.0);
        assert_near(result.output, 75.0);
        assert_near(result.estimated_net_profit, 12.0);
        assert_eq!(result.route, ["a", "b"]);
    }

    #[test]
    fn rounded_continuous_optimum_is_not_integer_optimum() {
        let p = (0.997 * 168.0 / 183.0) * (0.997 * 163.0 / 55.0);
        let q = 0.997 / 183.0 + (0.997 * 168.0 / 183.0) * (0.997 / 55.0);
        let optimal = (f64::sqrt(p) - 1.0) / q;
        let profit = |x: u64| {
            let y = 997 * x * 168 / (1000 * 183 + 997 * x);
            (997 * y * 163 / (1000 * 55 + 997 * y)) as i64 - x as i64
        };
        assert_eq!(profit(optimal.floor() as u64), 17);
        assert_eq!(profit(optimal.ceil() as u64), 17);
        assert_eq!(profit(28), 18);
    }
}
