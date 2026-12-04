//! Representative workload for profile-guided optimisation (#119).
//!
//! Runs the MSH-27 `waypoint-50` scenario unchanged: 50 mobile nodes for
//! 60 s of settling and 60 s of traffic. The simulator steps every engine
//! once per 50 ms tick, so this is 2,400 tick-driven steps per node, plus
//! the data, hello and sync inputs the traffic causes. It prints the
//! scenario's CSV row so a PGO-optimised build can be checked to behave
//! exactly like the instrumented one.
//!
//! `.github/workflows/pgo.yml` builds this with `-Cprofile-generate`, runs it
//! and publishes the merged profile; see `docs/pgo.md`.

use ao_mesh::sim::{Metrics, baseline_scenarios, run};

fn main() -> Result<(), String> {
    let scenario = baseline_scenarios()
        .into_iter()
        .find(|scenario| scenario.name == "waypoint-50")
        .ok_or("MSH-27 baseline has no waypoint-50 scenario")?;
    println!("{}", Metrics::csv_header());
    println!("{}", run(scenario).csv_row());
    Ok(())
}
