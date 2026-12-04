//! Guards for the routing benchmark suite (issue 109).
//!
//! `benches/routing.rs` is the full comparison; this test keeps its inputs
//! honest under `cargo test`: the recorded baseline parses, its 50-node and
//! 200-node rows are the published MSH-27 rows, the suite reuses those
//! scenarios unchanged, and the new 10-node scenario is deterministic and
//! matches its recorded row. The two large scenarios already run in
//! `tests/sim_baseline.rs`, so they are not run a second time here.

#![cfg(all(feature = "sim", not(miri)))]

use ao_mesh::bench::{BenchRow, DEFAULT_TOLERANCE, compare, parse_baseline};
use ao_mesh::sim::{BENCH_10_SEED, baseline_scenarios, bench_scenarios, run};

const BASELINE: &str = include_str!("../benches/baseline.csv");
const BASELINE_ADR: &str = include_str!("../docs/adr/simulator-baseline.md");

fn baseline() -> Vec<BenchRow> {
    match parse_baseline(BASELINE) {
        Ok(rows) => rows,
        Err(e) => panic!("benches/baseline.csv: {e}"),
    }
}

#[test]
fn suite_covers_10_50_and_200_nodes_with_fixed_seeds() {
    let suite = bench_scenarios();
    let shape: Vec<(&str, usize, u64)> = suite.iter().map(|s| (s.name, s.nodes, s.seed)).collect();
    assert_eq!(
        shape,
        [
            ("bench-10", 10, BENCH_10_SEED),
            ("waypoint-50", 50, 1_297_303_632),
            ("scripted-200", 200, 1_297_303_752),
        ]
    );
    let msh27 = baseline_scenarios();
    for scenario in &suite[1..] {
        assert!(
            msh27.contains(scenario),
            "{} must be the MSH-27 scenario, unchanged",
            scenario.name
        );
    }
    let names: Vec<String> = baseline().into_iter().map(|r| r.scenario).collect();
    assert_eq!(names, ["bench-10", "waypoint-50", "scripted-200"]);
}

#[test]
fn msh27_rows_match_the_published_baseline() {
    for row in baseline().iter().filter(|r| r.scenario != "bench-10") {
        let published = format!(
            "| `{}` | {} | {} / {} | {:.4} | {:.4} | {} / {} |",
            row.scenario,
            row.seed,
            row.delivered,
            row.submitted,
            row.delivery_ratio,
            row.overhead,
            row.mean_latency_ms,
            row.max_latency_ms,
        );
        assert!(
            BASELINE_ADR.contains(&published),
            "benches/baseline.csv differs from the MSH-27 ADR: `{published}`"
        );
        assert_eq!(row.duplicate_ratio, 0.0);
    }
}

#[test]
fn bench_10_is_deterministic_and_matches_its_baseline() {
    let scenario = bench_scenarios().remove(0);
    let first = BenchRow::from(&run(scenario.clone()));
    let second = BenchRow::from(&run(scenario));
    assert_eq!(first, second, "same seed must give the same metrics");

    let deviations = match compare(&baseline(), std::slice::from_ref(&first)) {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(deviations.len(), 5);
    for d in &deviations {
        assert!(
            !d.exceeds(DEFAULT_TOLERANCE),
            "bench-10 {} deviates from the baseline: {:.4} -> {:.4} ({})",
            d.metric,
            d.baseline,
            d.measured,
            d.relative_percent().map_or_else(
                || "baseline is zero".to_owned(),
                |p| format!("{p:.2} percent")
            ),
        );
    }
    let recorded = baseline().remove(0);
    assert_eq!(first.csv_row(), recorded.csv_row());
}
