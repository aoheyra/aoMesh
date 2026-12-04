//! Routing benchmark suite and MSH-27 baseline comparison (issue 109).
//!
//! Run with `cargo bench --features sim --bench routing`. It runs the seeded
//! 10-, 50- and 200-node scenarios from
//! [`ao_mesh::sim::bench_scenarios`], prints their metrics as CSV on stdout,
//! then compares delivery ratio, latency, overhead and duplicate ratio with
//! `benches/baseline.csv`. Every deviation beyond 5 percent is reported; the
//! process exits with status 1 if any of them is a regression, so CI or a
//! reviewer can use it as a gate. Wall-clock time per scenario is printed on
//! stderr as information only; it is host-dependent and never compared.
//!
//! `--record PATH` additionally writes the measured rows in baseline format,
//! for a reviewed re-baseline. Other arguments (such as the `--bench` flag
//! Cargo passes) are ignored.

use ao_mesh::bench::{BenchRow, CSV_HEADER, DEFAULT_TOLERANCE, compare, parse_baseline};
use ao_mesh::sim::{bench_scenarios, run};
use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

const BASELINE: &str = include_str!("baseline.csv");

fn main() -> ExitCode {
    match bench() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("bench error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn bench() -> Result<bool, Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let record = args
        .iter()
        .position(|a| a == "--record")
        .map(|i| match args.get(i + 1) {
            Some(path) if !path.starts_with('-') => Ok(path.clone()),
            _ => Err("--record needs a path that is not an option"),
        })
        .transpose()?;

    let baseline = parse_baseline(BASELINE)?;
    let mut measured = Vec::new();
    println!("{CSV_HEADER}");
    for scenario in bench_scenarios() {
        let name = scenario.name;
        let started = Instant::now();
        let metrics = run(scenario);
        eprintln!("{name}: {} ms wall clock", started.elapsed().as_millis());
        let row = BenchRow::from(&metrics);
        println!("{}", row.csv_row());
        measured.push(row);
    }
    if let Some(path) = record {
        let mut text = format!("{CSV_HEADER}\n");
        for row in &measured {
            text.push_str(&row.csv_row());
            text.push('\n');
        }
        fs::write(&path, text)?;
        eprintln!("recorded {} rows to {path}", measured.len());
    }

    let deviations = compare(&baseline, &measured)?;
    let mut regressions = 0usize;
    println!();
    // deviation_pct is empty where the baseline is zero: the relative
    // change is undefined there, and abs_diff (in the metric's own units)
    // is what the tolerance is applied to.
    println!("scenario,metric,baseline,measured,abs_diff,deviation_pct,verdict");
    for d in &deviations {
        let verdict = if d.is_regression(DEFAULT_TOLERANCE) {
            regressions += 1;
            "REGRESSION"
        } else if d.exceeds(DEFAULT_TOLERANCE) {
            "improvement"
        } else {
            "ok"
        };
        let pct = d
            .relative_percent()
            .map_or_else(String::new, |p| format!("{p:.2}"));
        println!(
            "{},{},{:.4},{:.4},{:.4},{pct},{verdict}",
            d.scenario,
            d.metric,
            d.baseline,
            d.measured,
            d.absolute(),
        );
    }
    let beyond = deviations
        .iter()
        .filter(|d| d.exceeds(DEFAULT_TOLERANCE))
        .count();
    eprintln!(
        "{beyond} deviation(s) beyond {:.0} percent, {regressions} regression(s)",
        DEFAULT_TOLERANCE * 100.0
    );
    Ok(regressions == 0)
}
