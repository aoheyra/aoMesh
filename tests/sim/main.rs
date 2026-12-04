//! Every SimWorld regression gate in one test binary (#115).
//!
//! Each module was a separate `tests/sim_*.rs` binary. They share no state:
//! every gate builds its own scenarios from the fixed seeds in
//! [`ao_mesh::sim`], so running them as modules of one binary gives the same
//! rows and verdicts while linking `ao_mesh` once instead of thirteen times.
//! Run one gate with `cargo test --all-features --test sim <module>::`, for
//! example `--test sim baseline::` for the MSH-27 published baseline.
//!
//! Add a new gate as a module here rather than a new `tests/sim_*.rs` file.

#![cfg(all(feature = "sim", not(miri)))]

mod baseline;
mod budgets;
mod channels;
mod directory;
mod linkhint;
mod observability;
mod presence;
mod receipts;
mod restart;
mod routehint;
mod spray;
mod suppression;
mod telemetry;
