# Profile-guided optimisation (#119)

`.github/workflows/pgo.yml` collects PGO data for `ao_mesh` every Monday and
on manual dispatch, and publishes it as the `ao_mesh-pgo` artifact.

## Workload

`examples/pgo_workload.rs` runs the MSH-27 `waypoint-50` scenario unchanged:
50 mobile nodes, 60 s of settling and 60 s of traffic. The simulator steps
every engine once per 50 ms tick, so the profile covers 2,400 tick-driven
`MeshEngine::handle` steps per node plus the data, hello and sync inputs the
traffic causes. The example prints the scenario's metrics row.

## What the workflow does

1. Builds the workload with `-Cprofile-generate` and runs it.
2. Merges the raw profiles with the toolchain's `llvm-profdata` into
   `pgo/ao_mesh.profdata`, and records `rustc -vV` in
   `pgo/rustc-version.txt` and the metrics row in `pgo/workload.csv`.
3. Rebuilds with `-Cprofile-use` and fails if the optimised workload prints a
   different metrics row, so the profile can never change behaviour unseen.
4. Uploads `pgo/` as the artifact.

## Using the profile

A profile only matches the compiler that produced it. With the toolchain
named in `rustc-version.txt`, pass the merged profile to the compiler; `rustc`
reads `.profdata` directly, so no extra component is needed:

```bash
RUSTFLAGS="-Cprofile-use=$PWD/pgo/ao_mesh.profdata" \
  cargo build --release --features sim --example pgo_workload
```

Downstream crates (aoheyra) pass the same flag when they build `ao_mesh`.

Only collecting a new profile needs `llvm-tools-preview`, for the
`llvm-profdata merge` step that turns the raw `.profraw` files into
`.profdata`; the workflow installs it for that step.

## Measured effect

On Rust 1.97 in a shared Linux container, the median of five runs of the
workload was 308 ms for a plain release build and 334 ms with the profile;
the binary grew from 2,288,432 to 2,458,880 bytes. That difference is within
the noise of the machine, so no speed or size gain is claimed. Measure on the
target device before enabling PGO in a release build.
