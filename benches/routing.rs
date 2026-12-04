//! Seeded routing benchmark suite (#118).
//!
//! Runs three fixed SimWorld networks of 10, 50 and 200 nodes and reports the
//! routing quality of each (delivery ratio, mean latency, overhead and
//! duplicate ratio) with the median release-mode wall time of three runs. The
//! 50- and 200-node rows are the MSH-27 `waypoint-50` and `scripted-200`
//! scenarios unchanged, so their quality columns must equal the published
//! MSH-27 baseline. `ring-10` is a static 10-node ring on the same settings,
//! connected by construction so its delivery measures routing rather than
//! partitions. Each repeat must also produce identical metrics.
//!
//! Every quality metric is deterministic for its seed, so the suite compares
//! each against `benches/routing_baseline.csv` and exits non-zero when any
//! deviates by more than 5% in either direction. A baseline value that is not
//! a finite number (`NaN`, `inf`) is rejected, and a non-finite deviation
//! fails, so no metric can pass unchecked. The baseline must start with the
//! exact header the suite writes, since values are read by column position,
//! and a scenario may appear only once. An improvement is reported
//! too: the baseline is then re-recorded in the same change, as the MSH-27
//! rules require. Wall time is printed, never compared: shared CI runners are
//! too noisy to gate on it.
//!
//! ```text
//! cargo bench --features sim --bench routing
//! cargo bench --features sim --bench routing -- --write-baseline
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ao_mesh::sim::{Metrics, Mobility, Scenario, Topology, baseline_scenarios, run};

/// Largest accepted relative deviation of a quality metric.
const TOLERANCE: f64 = 0.05;
/// A baseline this close to zero is compared by absolute difference instead,
/// since a relative change from zero is undefined.
const ZERO: f64 = 1e-9;
/// Timed runs per scenario; the median is reported.
const RUNS: usize = 3;
/// Quality columns, in CSV order after `scenario`.
const COLUMNS: [&str; 5] = [
    "nodes",
    "delivery_ratio",
    "mean_latency_ms",
    "overhead",
    "duplicate_ratio",
];

/// The 10-, 50- and 200-node suite.
fn suite() -> Vec<Scenario> {
    let msh27 = baseline_scenarios();
    let pick = |name: &str| {
        msh27
            .iter()
            .find(|scenario| scenario.name == name)
            .cloned()
            .unwrap_or_else(|| panic!("MSH-27 baseline has no {name} scenario"))
    };
    let waypoint = pick("waypoint-50");
    let random_10 = Scenario {
        name: "ring-10",
        seed: 1_297_303_510,
        nodes: 10,
        topology: Topology::Ring,
        mobility: Mobility::Static,
        messages: 10,
        ..waypoint.clone()
    };
    vec![random_10, waypoint, pick("scripted-200")]
}

fn quality(metrics: &Metrics) -> [f64; 5] {
    [
        metrics.nodes as f64,
        metrics.delivery_ratio,
        metrics.mean_latency_ms as f64,
        metrics.overhead,
        metrics.duplicate_ratio,
    ]
}

fn csv_row(name: &str, values: &[f64; 5]) -> String {
    format!(
        "{name},{},{:.4},{},{:.4},{:.4}",
        values[0] as u64, values[1], values[2] as u64, values[3], values[4]
    )
}

fn baseline_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("benches/routing_baseline.csv")
}

/// The baseline header, in the column order `csv_row` writes.
fn csv_header() -> String {
    format!("scenario,{}", COLUMNS.join(","))
}

fn read_baseline() -> Result<BTreeMap<String, [f64; 5]>, String> {
    let path = baseline_path();
    let text = fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    // Values are read by position, so a missing or reordered header would
    // compare the wrong metrics (or drop the first row as a header).
    let expected = csv_header();
    match text.lines().next() {
        Some(header) if header == expected => {}
        Some(header) => {
            return Err(format!(
                "line 1: expected header `{expected}`, found `{header}`"
            ));
        }
        None => return Err(format!("{} is empty", path.display())),
    }
    let mut rows = BTreeMap::new();
    for (index, line) in text.lines().enumerate().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() != COLUMNS.len() + 1 {
            return Err(format!("line {}: expected 6 fields", index + 1));
        }
        let mut values = [0.0_f64; 5];
        for (value, field) in values.iter_mut().zip(&fields[1..]) {
            *value = field
                .parse()
                .map_err(|error| format!("line {}: {field}: {error}", index + 1))?;
            // `NaN` and infinities parse as f64 but make every comparison
            // false, which would let a metric pass unchecked.
            if !value.is_finite() {
                return Err(format!(
                    "line {}: {field} is not a finite number",
                    index + 1
                ));
            }
        }
        // A second row for the same scenario would silently replace the
        // first and could hide a regression that row would have flagged.
        if rows.insert(fields[0].to_owned(), values).is_some() {
            return Err(format!(
                "line {}: duplicate row for scenario {}",
                index + 1,
                fields[0]
            ));
        }
    }
    Ok(rows)
}

fn deviation(baseline: f64, current: f64) -> f64 {
    if baseline.abs() < ZERO {
        (current - baseline).abs()
    } else {
        (current - baseline).abs() / baseline.abs()
    }
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn main() -> ExitCode {
    // `cargo bench` passes `--bench` to every target; only our own flag counts.
    let write = std::env::args().any(|arg| arg == "--write-baseline");

    let mut measured = Vec::new();
    for scenario in suite() {
        let mut times = Vec::with_capacity(RUNS);
        let mut metrics = None;
        for _ in 0..RUNS {
            let start = Instant::now();
            let run_metrics = run(scenario.clone());
            times.push(start.elapsed());
            if let Some(previous) = &metrics {
                assert_eq!(
                    previous, &run_metrics,
                    "{} is not deterministic for its seed",
                    scenario.name
                );
            }
            metrics = Some(run_metrics);
        }
        let metrics = metrics.expect("RUNS is non-zero");
        measured.push((scenario.name, quality(&metrics), median(times)));
    }

    if write {
        let mut text = csv_header();
        text.push('\n');
        for (name, values, _) in &measured {
            text.push_str(&csv_row(name, values));
            text.push('\n');
        }
        let path = baseline_path();
        if let Err(error) = fs::write(&path, text) {
            eprintln!("cannot write {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
        println!("wrote {}", path.display());
        return ExitCode::SUCCESS;
    }

    let baseline = match read_baseline() {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let mut failed = false;
    println!(
        "{:<14} {:>16} {:>14} {:>14} {:>8} {:>10}",
        "scenario", "metric", "baseline", "current", "dev %", "wall ms"
    );
    for (name, values, wall) in &measured {
        let Some(expected) = baseline.get(*name) else {
            eprintln!("{name}: no baseline row; run with --write-baseline");
            failed = true;
            continue;
        };
        for (column, (&base, &current)) in COLUMNS.iter().zip(expected.iter().zip(values)) {
            let dev = deviation(base, current);
            // A non-finite deviation (a NaN metric, say) is a failure, never
            // a pass: `NaN > TOLERANCE` is false.
            let flag = if !dev.is_finite() {
                failed = true;
                "  <-- not a finite number"
            } else if dev > TOLERANCE {
                failed = true;
                "  <-- beyond 5%"
            } else {
                ""
            };
            println!(
                "{name:<14} {column:>16} {base:>14.4} {current:>14.4} {:>8.2} {:>10}{flag}",
                dev * 100.0,
                wall.as_millis()
            );
        }
    }
    if failed {
        eprintln!("routing quality deviates from benches/routing_baseline.csv by more than 5%");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
