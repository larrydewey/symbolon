#!/usr/bin/env bash
# signin_bench.sh once per profile, each in a fresh household (the relay's
# mailbox limit), with TLS, then the table.
#   BIN=... OUT=dir RUNS=10 tests/timing/bench_all.sh [PROFILE...]
set -uo pipefail
cd "$(dirname "$0")/../.."
OUT="${OUT:-$PWD/target/timing}"
for p in "${@:-lan wifi mobile remote}"; do
  for q in $p; do PROFILES="$q" TLS="${TLS-1}" OUT="$OUT" tests/timing/signin_bench.sh || exit 1; done
done
python3 tests/timing/summarize.py "$OUT"
