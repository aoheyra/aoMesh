//! Baseline comparison for the routing benchmark suite (issue 109).
//!
//! Host-side tooling behind feature `sim`, like [`crate::sim`]. The bench
//! target `benches/routing.rs` runs [`crate::sim::bench_scenarios`], turns
//! each [`Metrics`] into a [`BenchRow`] and compares it with the recorded
//! rows in `benches/baseline.csv`. The 50-node and 200-node rows there are
//! the published MSH-27 numbers.
//!
//! Every compared metric reports its relative deviation from the baseline.
//! A deviation beyond the tolerance ([`DEFAULT_TOLERANCE`], 5 percent) is
//! reported; it is a regression when it moves in the bad direction (lower
//! delivery, higher latency, overhead or duplicates) and an improvement
//! otherwise. Where the baseline value is zero the relative deviation is
//! undefined, so the absolute difference is used instead, in the metric's
//! own units: 0.05 for a ratio such as the duplicate ratio, but 0.05 ms of
//! latency or 0.05 transmissions per delivery for those metrics, so any
//! measurable increase over a zero latency or overhead baseline is a
//! regression. Every compared value must be finite and non-negative; a row
//! that is not is refused with [`BenchError::InvalidValue`] rather than
//! compared.

use crate::sim::Metrics;
use std::fmt;

/// Relative deviation that is reported: 5 percent, as issue 109 asks.
pub const DEFAULT_TOLERANCE: f64 = 0.05;

/// Column names of `benches/baseline.csv`, in [`BenchRow::csv_row`] order.
pub const CSV_HEADER: &str = "scenario,seed,nodes,submitted,delivered,delivery_ratio,mean_latency_ms,max_latency_ms,overhead,duplicate_ratio";

/// The benchmark metrics of one scenario run.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchRow {
    /// Scenario name; rows are matched on it.
    pub scenario: String,
    /// Scenario seed; must match the baseline exactly.
    pub seed: u64,
    /// Node count; must match the baseline exactly.
    pub nodes: usize,
    /// Messages submitted; must match the baseline exactly.
    pub submitted: u64,
    /// Messages delivered to their destination.
    pub delivered: u64,
    /// `delivered / submitted`. Higher is better.
    pub delivery_ratio: f64,
    /// Mean submit-to-deliver latency. Lower is better.
    pub mean_latency_ms: u64,
    /// Worst submit-to-deliver latency. Lower is better.
    pub max_latency_ms: u64,
    /// Transmissions per delivery. Lower is better.
    pub overhead: f64,
    /// Duplicate deliveries per delivery. Lower is better.
    pub duplicate_ratio: f64,
}

impl From<&Metrics> for BenchRow {
    fn from(m: &Metrics) -> Self {
        Self {
            scenario: m.scenario.to_owned(),
            seed: m.seed,
            nodes: m.nodes,
            submitted: m.submitted,
            delivered: m.delivered,
            delivery_ratio: m.delivery_ratio,
            mean_latency_ms: m.mean_latency_ms,
            max_latency_ms: m.max_latency_ms,
            overhead: m.overhead,
            duplicate_ratio: m.duplicate_ratio,
        }
    }
}

impl BenchRow {
    /// One CSV line with four decimal places on every ratio, matching the
    /// MSH-27 report's formatting.
    pub fn csv_row(&self) -> String {
        format!(
            "{},{},{},{},{},{:.4},{},{},{:.4},{:.4}",
            self.scenario,
            self.seed,
            self.nodes,
            self.submitted,
            self.delivered,
            self.delivery_ratio,
            self.mean_latency_ms,
            self.max_latency_ms,
            self.overhead,
            self.duplicate_ratio,
        )
    }
}

/// Why a baseline could not be read or compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchError {
    /// The first line that is neither blank nor a `#` comment is not
    /// [`CSV_HEADER`].
    Header,
    /// A data line has the wrong field count or an unparsable field.
    Line(usize),
    /// Two baseline lines name the same scenario.
    DuplicateScenario(String),
    /// A run has no baseline row.
    MissingBaseline(String),
    /// Seed, node count or submissions differ: a different experiment.
    ScenarioMismatch(String),
    /// A compared metric of the named scenario is negative or not finite.
    InvalidValue(String),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header => write!(f, "baseline header is not `{CSV_HEADER}`"),
            Self::Line(n) => write!(f, "baseline line {n} is malformed"),
            Self::DuplicateScenario(s) => write!(f, "baseline names `{s}` twice"),
            Self::MissingBaseline(s) => write!(f, "no baseline row for `{s}`"),
            Self::ScenarioMismatch(s) => {
                write!(
                    f,
                    "`{s}` seed, nodes or submissions differ from the baseline"
                )
            }
            Self::InvalidValue(s) => write!(f, "`{s}` has a negative or non-finite metric"),
        }
    }
}

impl std::error::Error for BenchError {}

/// Parses `benches/baseline.csv`. Blank lines and `#` comments are skipped.
pub fn parse_baseline(text: &str) -> Result<Vec<BenchRow>, BenchError> {
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'));
    match lines.next() {
        Some((_, header)) if header == CSV_HEADER => {}
        _ => return Err(BenchError::Header),
    }
    let mut rows: Vec<BenchRow> = Vec::new();
    for (n, line) in lines {
        let row = parse_row(line).ok_or(BenchError::Line(n))?;
        if rows.iter().any(|r| r.scenario == row.scenario) {
            return Err(BenchError::DuplicateScenario(row.scenario));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn parse_row(line: &str) -> Option<BenchRow> {
    let f: Vec<&str> = line.split(',').map(str::trim).collect();
    if f.len() != 10 || f[0].is_empty() {
        return None;
    }
    Some(BenchRow {
        scenario: f[0].to_owned(),
        seed: f[1].parse().ok()?,
        nodes: f[2].parse().ok()?,
        submitted: f[3].parse().ok()?,
        delivered: f[4].parse().ok()?,
        delivery_ratio: finite(f[5])?,
        mean_latency_ms: f[6].parse().ok()?,
        max_latency_ms: f[7].parse().ok()?,
        overhead: finite(f[8])?,
        duplicate_ratio: finite(f[9])?,
    })
}

/// A metric value: finite and non-negative, or the line is malformed.
fn finite(field: &str) -> Option<f64> {
    field.parse::<f64>().ok().filter(|v| valid(*v))
}

fn valid(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

/// Which way a metric should move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Better {
    /// Higher values are improvements.
    Higher,
    /// Lower values are improvements.
    Lower,
}

/// One compared metric of one scenario.
#[derive(Clone, Debug, PartialEq)]
pub struct Deviation {
    /// Scenario name.
    pub scenario: String,
    /// Metric name, as in [`CSV_HEADER`].
    pub metric: &'static str,
    /// Baseline value.
    pub baseline: f64,
    /// Measured value.
    pub measured: f64,
    /// `(measured - baseline) / baseline`, or the absolute difference when
    /// the baseline is zero.
    pub deviation: f64,
    /// Direction of improvement.
    pub better: Better,
}

impl Deviation {
    /// The relative deviation in percent, or `None` when the baseline is
    /// zero and only the absolute difference is defined.
    pub fn relative_percent(&self) -> Option<f64> {
        (self.baseline != 0.0).then_some(self.deviation * 100.0)
    }

    /// `measured - baseline`, in the metric's own units.
    pub fn absolute(&self) -> f64 {
        self.measured - self.baseline
    }

    /// Whether the deviation exceeds `tolerance` in either direction.
    pub fn exceeds(&self, tolerance: f64) -> bool {
        self.deviation.abs() > tolerance
    }

    /// Whether the deviation exceeds `tolerance` in the bad direction.
    pub fn is_regression(&self, tolerance: f64) -> bool {
        match self.better {
            Better::Higher => self.deviation < -tolerance,
            Better::Lower => self.deviation > tolerance,
        }
    }
}

/// Compares measured rows with baseline rows, one [`Deviation`] per metric.
///
/// Every measured row needs a baseline row of the same name, seed, node
/// count and submission count; otherwise the comparison is meaningless and
/// an error is returned. Baseline rows without a run are ignored, so a
/// single scenario can be benchmarked on its own.
pub fn compare(baseline: &[BenchRow], measured: &[BenchRow]) -> Result<Vec<Deviation>, BenchError> {
    let mut out = Vec::with_capacity(measured.len() * 5);
    for got in measured {
        let want = baseline
            .iter()
            .find(|b| b.scenario == got.scenario)
            .ok_or_else(|| BenchError::MissingBaseline(got.scenario.clone()))?;
        if want.seed != got.seed || want.nodes != got.nodes || want.submitted != got.submitted {
            return Err(BenchError::ScenarioMismatch(got.scenario.clone()));
        }
        let metrics: [(&'static str, f64, f64, Better); 5] = [
            (
                "delivery_ratio",
                want.delivery_ratio,
                got.delivery_ratio,
                Better::Higher,
            ),
            (
                "mean_latency_ms",
                want.mean_latency_ms as f64,
                got.mean_latency_ms as f64,
                Better::Lower,
            ),
            (
                "max_latency_ms",
                want.max_latency_ms as f64,
                got.max_latency_ms as f64,
                Better::Lower,
            ),
            ("overhead", want.overhead, got.overhead, Better::Lower),
            (
                "duplicate_ratio",
                want.duplicate_ratio,
                got.duplicate_ratio,
                Better::Lower,
            ),
        ];
        if metrics.iter().any(|(_, b, m, _)| !valid(*b) || !valid(*m)) {
            return Err(BenchError::InvalidValue(got.scenario.clone()));
        }
        for (metric, baseline, measured, better) in metrics {
            let deviation = if baseline == 0.0 {
                measured - baseline
            } else {
                (measured - baseline) / baseline
            };
            out.push(Deviation {
                scenario: got.scenario.clone(),
                metric,
                baseline,
                measured,
                deviation,
                better,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, delivery: f64, latency: u64, overhead: f64, dup: f64) -> BenchRow {
        BenchRow {
            scenario: name.to_owned(),
            seed: 7,
            nodes: 10,
            submitted: 20,
            delivered: (delivery * 20.0) as u64,
            delivery_ratio: delivery,
            mean_latency_ms: latency,
            max_latency_ms: latency * 2,
            overhead,
            duplicate_ratio: dup,
        }
    }

    #[test]
    fn csv_round_trips() {
        let r = row("a", 0.5, 100, 12.3456, 0.0);
        let text = format!("# note\n{CSV_HEADER}\n\n{}\n", r.csv_row());
        assert_eq!(parse_baseline(&text), Ok(vec![r]));
    }

    #[test]
    fn malformed_baselines_are_errors() {
        assert_eq!(parse_baseline("nope"), Err(BenchError::Header));
        assert_eq!(parse_baseline(""), Err(BenchError::Header));
        let bad = format!("{CSV_HEADER}\na,1,2,3,4,x,6,7,8,9");
        assert_eq!(parse_baseline(&bad), Err(BenchError::Line(2)));
        let nan = format!("{CSV_HEADER}\na,1,2,3,4,NaN,6,7,8,9");
        assert_eq!(parse_baseline(&nan), Err(BenchError::Line(2)));
        let short = format!("{CSV_HEADER}\na,1,2");
        assert_eq!(parse_baseline(&short), Err(BenchError::Line(2)));
        let r = row("a", 0.5, 100, 1.0, 0.0).csv_row();
        let dup = format!("{CSV_HEADER}\n{r}\n{r}");
        assert_eq!(
            parse_baseline(&dup),
            Err(BenchError::DuplicateScenario("a".into()))
        );
    }

    #[test]
    fn identical_runs_do_not_deviate() {
        let b = [row("a", 0.5, 100, 10.0, 0.0)];
        let d = compare(&b, &b).unwrap_or_default();
        assert_eq!(d.len(), 5);
        assert!(d.iter().all(|d| !d.exceeds(DEFAULT_TOLERANCE)));
    }

    fn deviations(baseline: &BenchRow, measured: &BenchRow) -> Vec<Deviation> {
        match compare(
            std::slice::from_ref(baseline),
            std::slice::from_ref(measured),
        ) {
            Ok(d) => {
                assert_eq!(d.len(), 5);
                d
            }
            Err(e) => panic!("comparison failed: {e}"),
        }
    }

    #[test]
    fn exact_boundary_is_not_a_regression() {
        // A zero duplicate-ratio baseline makes the deviation the measured
        // value itself, so the boundary is exactly DEFAULT_TOLERANCE with
        // no floating-point rounding and no padding.
        let b = row("a", 0.5, 100, 10.0, 0.0);
        let at = row("a", 0.5, 100, 10.0, DEFAULT_TOLERANCE);
        let d = deviations(&b, &at);
        let dup = &d[4];
        assert_eq!(dup.metric, "duplicate_ratio");
        assert_eq!(dup.deviation, DEFAULT_TOLERANCE);
        assert!(!dup.exceeds(DEFAULT_TOLERANCE));
        assert!(!dup.is_regression(DEFAULT_TOLERANCE));
        assert!(d.iter().all(|d| !d.is_regression(DEFAULT_TOLERANCE)));
    }

    #[test]
    fn past_boundary_and_direction() {
        let b = row("a", 0.8, 1000, 10.0, 0.0);
        let past = row("a", 0.75, 1051, 10.51, 0.06);
        assert!(
            deviations(&b, &past)
                .iter()
                .all(|d| d.is_regression(DEFAULT_TOLERANCE))
        );
        // Large improvements are reported but are not regressions.
        let better = row("a", 0.9, 500, 5.0, 0.0);
        let d = deviations(&b, &better);
        assert!(d.iter().any(|d| d.exceeds(DEFAULT_TOLERANCE)));
        assert!(d.iter().all(|d| !d.is_regression(DEFAULT_TOLERANCE)));
    }

    #[test]
    fn zero_baseline_has_no_percentage() {
        let b = row("a", 0.5, 100, 10.0, 0.0);
        let m = row("a", 0.5, 110, 10.0, 0.02);
        let d = deviations(&b, &m);
        let latency = &d[1];
        assert_eq!(latency.metric, "mean_latency_ms");
        assert_eq!(latency.relative_percent(), Some(10.0));
        assert_eq!(latency.absolute(), 10.0);
        let dup = &d[4];
        assert_eq!(dup.relative_percent(), None);
        assert_eq!(dup.absolute(), 0.02);
    }

    #[test]
    fn negative_and_non_finite_values_are_refused() {
        let neg = format!("{CSV_HEADER}\na,1,2,3,4,-0.5,6,7,8,0");
        assert_eq!(parse_baseline(&neg), Err(BenchError::Line(2)));
        let b = [row("a", 0.5, 100, 10.0, 0.0)];
        for bad in [f64::NAN, f64::INFINITY, -1.0] {
            let mut m = row("a", 0.5, 100, 10.0, 0.0);
            m.overhead = bad;
            assert_eq!(compare(&b, &[m]), Err(BenchError::InvalidValue("a".into())));
            let mut base = row("a", 0.5, 100, 10.0, 0.0);
            base.delivery_ratio = bad;
            assert_eq!(
                compare(&[base], &b),
                Err(BenchError::InvalidValue("a".into()))
            );
        }
    }

    #[test]
    fn different_experiments_are_refused() {
        let b = [row("a", 0.5, 100, 10.0, 0.0)];
        let mut other = row("a", 0.5, 100, 10.0, 0.0);
        other.seed = 8;
        assert_eq!(
            compare(&b, &[other]),
            Err(BenchError::ScenarioMismatch("a".into()))
        );
        assert_eq!(
            compare(&b, &[row("b", 0.5, 100, 10.0, 0.0)]),
            Err(BenchError::MissingBaseline("b".into()))
        );
    }
}
