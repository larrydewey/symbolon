#!/usr/bin/env bash
# The relying party's reference verifier (rp/pqverify.resid, built as
# target/symbolon-pqverify) against the published test vectors of SPEC
# 6.3.8.7 (tests/vectors/pq-passkey.txt): each case's record is written,
# the verifier run, and its answer compared with the case's `expect`.
#   tests/pq_passkey_vectors.sh [VERIFIER] [VECTORS]
set -uo pipefail
cd "$(dirname "$0")/.."
V="${1:-$PWD/target/symbolon-pqverify}"
F="${2:-$PWD/tests/vectors/pq-passkey.txt}"
[ -x "$V" ] || { echo "SKIP pq_passkey_vectors (build $V first)"; exit 0; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
fail=0; n=0
run_case() {
  local name="$1" kind="$2" rpid="$3" ad="$4" cdh="$5" cid="$6" sig="$7" expect="$8"
  local got
  if [ "$kind" = register ]; then
    got=$(ulimit -v 4000000; timeout 120 "$V" register "$rpid" "$W/rec" "$ad" "$cdh")
  else
    got=$(ulimit -v 4000000; timeout 120 "$V" assert "$rpid" "$W/rec" "$ad" "$cdh" "$cid" "$sig")
  fi
  n=$((n + 1))
  if [ "$got" = "$expect" ]; then echo "ok $name"; else echo "FAIL $name: got \"$got\", expected \"$expect\""; fail=1; fi
}
while IFS= read -r line; do
  case "$line" in
    "case "*) name=${line#case }; kind=; rpid=; ad=; cdh=; cid=; sig=; expect=; : > "$W/rec" ;;
    "kind "*) kind=${line#kind } ;;
    "rp-id "*) rpid=${line#rp-id } ;;
    "record-"*) echo "${line#record-}" >> "$W/rec" ;;
    "authenticator-data "*) ad=${line#authenticator-data } ;;
    "client-data-hash "*) cdh=${line#client-data-hash } ;;
    "credential-id "*) cid=${line#credential-id } ;;
    "signature "*) sig=${line#signature } ;;
    "expect "*) expect=${line#expect } ;;
    end) run_case "$name" "$kind" "$rpid" "$ad" "$cdh" "$cid" "$sig" "$expect" ;;
  esac
done < "$F"
[ "$n" -gt 0 ] || { echo "FAIL pq_passkey_vectors: no cases read"; exit 1; }
if [ $fail = 0 ]; then echo "PASS pq_passkey_vectors ($n cases)"; else echo "FAIL pq_passkey_vectors"; exit 1; fi
