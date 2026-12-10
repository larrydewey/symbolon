#!/usr/bin/env bash
# A passkey sign-in's progress and cancel, end to end (SPEC 10.4.1), on a
# test household on loopback (a relay, three witnesses, a cosigner, one
# device):
#   stages: the agent's progress lines come in the order the app maps to
#           its stages, and under the duress PIN in the same order;
#   cancel: a sign-in stopped in the middle of its rounds (DIR/cancel-PID)
#           ends within seconds, leaves no stop file, counts as no abort on
#           either side, and the cosigner serves the next sign-in at once
#           instead of waiting out the cancelled session.
#   BIN=target/symbolon tests/signin_e2e.sh
set -uo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build $BIN first"; exit 2; }
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; pkill -f -- "$W/" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
run() { ( ulimit -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
runs() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=4000; timeout "$1" "${@:2}" ); }
runc() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=16000; timeout "$1" "${@:2}" ); }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log "$W"/*.err; do [ -f "$f" ] && { echo "== $f"; tail -5 "$f"; }; done; KEEP=1; exit 1; }
now_ms() { date +%s%3N; }
export SYMBOLON_TEST_FAST_KDF=1

python3 - "$W" <<'PY'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
open(f'{sys.argv[1]}/device.primes', 'w').write(f"{k[0]['P']} {k[0]['Q']}\n")
open(f'{sys.argv[1]}/kit.primes', 'w').write(f"{k[1]['P']} {k[1]['Q']}\n")
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
PY

RP=$(port)
runs 3600 "$BIN" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP" > "$W/relay.log" 2>&1 & PIDS+=($!)
WS=()
for i in 1 2 3; do
  P=$(port)
  KEY=$(run 30 "$BIN" witness keygen "$W/w$i.key") || fail "witness keygen"
  runs 3600 "$BIN" witness serve "$W/w$i" "$P" "$W/w$i.key" > "$W/w$i.log" 2>&1 & PIDS+=($!)
  WS+=("127.0.0.1:$P:$KEY")
  wait_port "$P" || fail "witness $i did not start"
done
wait_port "$RP" || fail "relay did not start"

COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP" 2> "$W/cosnew.err") || fail "cosigner new"
DEV=$(printf '24682468\n13571357\n' | run 600 "$BIN" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair"
runc 3600 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" >> "$W/cosigner.log" 2>&1 & PIDS+=($!)
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"
# One passkey offered under the duress PIN too (SPEC 14.2: the subset).
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" signin.example.com --uv --duress > "$W/wareg.log" 2>&1 || fail "webauthn register"
CID=$(awk '/^credential-id/ {print $2}' "$W/wareg.log")
CDH=$(printf '%s' '{"type":"webauthn.get","challenge":"abc","origin":"https://signin.example.com"}' | sha256sum | cut -d' ' -f1)

assert() { printf '%s\n' "$1" | run 300 "$BIN" device webauthn assert "$W/dev" signin.example.com "$CID" "$CDH" --uv; }
# The stages in order, without the waits for mail (their number depends on timing).
stages() { awk '$1 == "progress" && $2 != "wait" && $2 != "mail" {print $2}' "$1" | tr '\n' ' '; }

# A first signature settles the files an inception leaves.
assert 24682468 > "$W/a0.out" 2> "$W/a0.err" || fail "first sign-in: $(tail -2 "$W/a0.err")"

# Stages: a sign-in's lines, in the order the app maps them.
assert 24682468 > "$W/a1.out" 2> "$W/a1.err" || fail "sign-in: $(tail -2 "$W/a1.err")"
S1=$(stages "$W/a1.err")
case "$S1" in
  "start pin unlocked settled share log request relay-session mailbox invite context round-1 "*"rounds-done saved signed ") ;;
  *) fail "the stages of a sign-in: $S1" ;;
esac
grep -q '^signature-der ' "$W/a1.out" || fail "no signature"
# Under the duress PIN: the same stages in the same order, and an answer of the same form.
assert 13571357 > "$W/d1.out" 2> "$W/d1.err"; DRC=$?
SD=$(stages "$W/d1.err")
[ "$SD" = "$S1" ] || fail "duress stages differ: '$SD' against '$S1'"
form() { awk 'NF > 1 {print $1, length($2)} NF == 1 {print "raw", length($1)}' "$1" | tr '\n' ' '; }
[ "$DRC" -eq 0 ] && [ "$(form "$W/d1.out" | sed 's/signature-der [0-9]*/signature-der/; s/raw [0-9]*$/raw/')" = "$(form "$W/a1.out" | sed 's/signature-der [0-9]*/signature-der/; s/raw [0-9]*$/raw/')" ] || fail "the duress sign-in's answer differs in form (rc $DRC)"
echo "ok stages, and the same under the duress PIN"

# Cancel in the middle of the rounds.
AB_DEV=$(od -An -tx1 "$W/dev/aborts.bin" 2>/dev/null | tr -d ' \n')
AB_COS=$(find "$W/cos" -name 'aborts*' -exec od -An -tx1 {} + 2>/dev/null | tr -d ' \n')
( ulimit -v 40000000; ulimit -s unlimited; exec "$BIN" device webauthn assert "$W/dev" signin.example.com "$CID" "$CDH" --uv <<< 24682468 ) > "$W/c1.out" 2> "$W/c1.err" &
CP=$!
for _ in $(seq 600); do grep -q '^progress round-2 ' "$W/c1.err" && break; kill -0 "$CP" 2>/dev/null || break; sleep 0.05; done
grep -q '^progress round-2 ' "$W/c1.err" || fail "the sign-in to cancel did not reach its rounds"
T0=$(now_ms)
: > "$W/dev/cancel-$CP"
wait "$CP"; CRC=$?
T1=$(now_ms)
[ "$CRC" -ne 0 ] || fail "a cancelled sign-in succeeded"
grep -q 'cancelled' "$W/c1.err" || fail "the agent did not say it was cancelled: $(tail -2 "$W/c1.err")"
[ $((T1 - T0)) -lt 4000 ] || fail "the cancel took $((T1 - T0)) ms"
grep -q '^signature' "$W/c1.out" && fail "a cancelled sign-in printed a signature"
[ -e "$W/dev/cancel-$CP" ] && fail "the stop file was left behind"
echo "ok cancel: the agent stopped $((T1 - T0)) ms after the request"
# The cosigner was told: the next sign-in is served at once, not after the
# cancelled session's two-minute round wait.
T2=$(now_ms)
assert 24682468 > "$W/a2.out" 2> "$W/a2.err" || fail "the sign-in after a cancel: $(tail -2 "$W/a2.err")"
T3=$(now_ms)
[ $((T3 - T2)) -lt 30000 ] || fail "the sign-in after a cancel took $((T3 - T2)) ms"
[ "$(od -An -tx1 "$W/dev/aborts.bin" 2>/dev/null | tr -d ' \n')" = "$AB_DEV" ] || fail "the device counted the cancel as an abort"
[ "$(find "$W/cos" -name 'aborts*' -exec od -An -tx1 {} + 2>/dev/null | tr -d ' \n')" = "$AB_COS" ] || fail "the cosigner counted the cancel as an abort"
echo "ok after a cancel: the next sign-in took $((T3 - T2)) ms; no abort counted"

# Cancel as soon as the PIN is taken: the agent stops before its request
# leaves the device (or, if it got further, ends the session as above), and
# the next sign-in is not held up.
( ulimit -v 40000000; ulimit -s unlimited; exec "$BIN" device webauthn assert "$W/dev" signin.example.com "$CID" "$CDH" --uv <<< 24682468 ) > /dev/null 2> "$W/c2.err" &
CP=$!
for _ in $(seq 400); do grep -q '^progress pin ' "$W/c2.err" && break; sleep 0.01; done
: > "$W/dev/cancel-$CP"
wait "$CP"; [ $? -ne 0 ] && grep -q cancelled "$W/c2.err" || fail "the early cancel: $(tail -2 "$W/c2.err")"
grep -q '^progress invite ' "$W/c2.err" && echo "(the request had left: the session was ended)"
[ -e "$W/dev/cancel-$CP" ] && fail "the stop file was left behind"
T4=$(now_ms)
assert 24682468 > /dev/null 2> "$W/a3.err" || fail "the sign-in after an early cancel: $(tail -2 "$W/a3.err")"
T5=$(now_ms)
[ $((T5 - T4)) -lt 30000 ] || fail "the sign-in after an early cancel took $((T5 - T4)) ms"
echo "ok an early cancel"

echo "PASS signin_e2e"
