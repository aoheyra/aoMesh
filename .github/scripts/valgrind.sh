#!/usr/bin/env bash
# Memcheck and Callgrind profiles of the ao_mesh test suite (#120).
#
# Usage: .github/scripts/valgrind.sh [OUT_DIR]   (default: valgrind-out)
#
# Builds the release test binaries with every feature, then:
#  - runs every integration test binary under Memcheck; any memory error or
#    definite leak fails the run. The sim binary is skipped here because its
#    seeded networks simulate minutes of up to 200 nodes, which takes hours
#    under Memcheck; its code paths are covered by the other binaries.
#  - records a Callgrind profile and an annotated report for the engine
#    tests and for the MSH-27 baseline gate (`--test sim baseline::`).
# Tests run exactly as under `cargo test`: same binaries, same filters, and a
# failing test fails this script. Known false positives belong in
# .github/valgrind/ao_mesh.supp, each with a comment naming its cause.
set -euo pipefail

out=${1:-valgrind-out}
root=$(cd "$(dirname "$0")/../.." && pwd)
supp="$root/.github/valgrind/ao_mesh.supp"
mkdir -p "$out"

# Build first and check the build's own exit status: a process substitution
# would hide it, and a build that fails after emitting some binaries must not
# pass with a partial suite. json-render-diagnostics keeps the artifact
# records on stdout for the filter and prints compiler errors on stderr, so a
# failed build shows why it failed.
list="$out/test-binaries.txt"
if ! cargo test --release --all-features --no-run \
    --message-format=json-render-diagnostics \
    | python3 -c '
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") \
            and msg["profile"]["test"] and "test" in msg["target"]["kind"]:
        print(msg["target"]["name"] + " " + msg["executable"])
' > "$list"; then
  echo 'building the test binaries failed' >&2
  exit 1
fi
mapfile -t binaries < <(sort "$list")
if [ "${#binaries[@]}" -eq 0 ]; then
  echo 'no test binaries were built' >&2
  exit 1
fi
# The Callgrind profiles need these two targets; a rename or removal must
# fail here rather than silently skip a profile.
for required in engine sim; do
  if ! grep -q "^$required " "$list"; then
    echo "required test target '$required' was not built" >&2
    exit 1
  fi
done

status=0
for entry in "${binaries[@]}"; do
  name=${entry%% *}
  binary=${entry#* }
  if [ "$name" = sim ]; then
    continue
  fi
  echo "== memcheck $name"
  code=0
  valgrind --tool=memcheck --error-exitcode=99 --leak-check=full \
    --errors-for-leak-kinds=definite --suppressions="$supp" \
    --log-file="$out/memcheck-$name.log" \
    "$binary" --test-threads=1 > "$out/memcheck-$name.out" 2>&1 || code=$?
  # 99 is Memcheck's own verdict; any other non-zero code is the test
  # binary failing exactly as it would under plain `cargo test`.
  if [ "$code" -eq 99 ]; then
    echo "memcheck found errors in $name; see $out/memcheck-$name.log" >&2
    status=1
  elif [ "$code" -ne 0 ]; then
    echo "tests failed in $name (exit $code); see $out/memcheck-$name.out" >&2
    status=1
  fi
done

# Callers use `profile ... || status=1`, which turns off errexit inside the
# function, so each step's status is checked explicitly: a failing test under
# Callgrind must fail the run even when the annotation step succeeds.
profile() {
  local label=$1 binary=$2 code=0 count
  shift 2
  # A filter that matches no test exits 0, which would pass with an empty
  # profile, so the same filter must select at least one test first.
  if ! count=$("$binary" --list "$@" | grep -c ': test$'); then
    echo "no tests match the callgrind filter for $label" >&2
    return 1
  fi
  echo "== callgrind $label ($count tests)"
  valgrind --tool=callgrind --callgrind-out-file="$out/callgrind-$label.out" \
    "$binary" --test-threads=1 "$@" > "$out/callgrind-$label.log" 2>&1 || code=$?
  if [ "$code" -ne 0 ]; then
    echo "tests failed under callgrind in $label (exit $code); see $out/callgrind-$label.log" >&2
    return "$code"
  fi
  callgrind_annotate "$out/callgrind-$label.out" > "$out/callgrind-$label.txt"
}

for entry in "${binaries[@]}"; do
  name=${entry%% *}
  binary=${entry#* }
  case "$name" in
    engine) profile engine "$binary" || status=1 ;;
    sim) profile sim-baseline "$binary" baseline:: || status=1 ;;
  esac
done
exit "$status"
