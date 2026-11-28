#!/usr/bin/env bash
# `symbolon device witnesses` end to end on loopback (SPEC 8.2, 20.3): a
# relay, three witnesses and a cosigner as processes, a device (one device,
# so policy[1] is 1) taken through inception; then
#   - a witness whose address or key is wrong is refused before anything is
#     signed (its time, for a fresh nonce, must verify under the key given),
#     and so is a change that leaves an even number of witnesses (R4-6);
#   - two witnesses are added (five): two new and one old make a majority,
#     a weakening, so the set-policy is pending for the recovery delay;
#     running the command again says so; the device vetoes it;
#   - a witness is replaced, with the witness it replaces stopped: delayed
#     as well, co-signed by the other two; the device vetoes it.
set -uo pipefail
cd "$(dirname "$0")/.."
# The tests' Argon2id parameters (--fast-kdf) are refused without this.
export SYMBOLON_TEST_FAST_KDF=1
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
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
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; KEEP=1; exit 1; }

python3 - "$W" <<'EOF'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
for name, i in (('device', 0), ('kit', 1)):
    open(f'{sys.argv[1]}/{name}.primes', 'w').write(f"{k[i]['P']} {k[i]['Q']}\n")
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
EOF

RP=$(port)
runs 3600 "$BIN" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP" > "$W/relay.log" 2>&1 & PIDS+=($!)
WS=()
for i in 1 2 3 4 5 6; do
  P=$(port)
  KEY=$(run 30 "$BIN" witness keygen "$W/w$i.key") || fail "witness keygen"
  WS+=("127.0.0.1:$P:$KEY"); WPORT[$i]=$P; WKEY[$i]=$KEY
done
# Witnesses 1 to 4 and 6 run; 5 has a key and a port but never runs.
for i in 1 2 3 4 6; do
  runs 3600 "$BIN" witness serve "$W/w$i" "${WPORT[$i]}" "$W/w$i.key" > "$W/w$i.log" 2>&1 & PIDS+=($!)
  wait_port "${WPORT[$i]}" || fail "witness $i did not start"
done
wait_port "$RP" || fail "relay did not start"

COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP") || fail "cosigner new"
DEV=$(printf '24682468\n13571357\n' | run 120 "$BIN" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair"
runc 3600 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" > "$W/cosigner.log" 2>&1 & PIDS+=($!)

echo "inception (key generation with three parties; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"

# Refused before anything is signed: a witness that does not run, one that
# runs under another key (each named with a sixth, running witness, so the
# policy would hold five), a key already in the policy, too few left, an even
# number (R4-6), a wrong PIN.
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --add "${WS[4]}" --add "${WS[5]}" > "$W/dead.log" 2>&1 && fail "a witness that does not answer was added"
grep -q "does not answer" "$W/dead.log" || fail "dead witness: $(cat "$W/dead.log")"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --add "127.0.0.1:${WPORT[4]}:${WKEY[5]}" --add "${WS[5]}" > "$W/typo.log" 2>&1 && fail "a witness under the wrong key was added"
grep -q "does not answer" "$W/typo.log" || fail "wrong key: $(cat "$W/typo.log")"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --add "127.0.0.1:${WPORT[4]}:${WKEY[1]}" > "$W/dup.log" 2>&1 && fail "a key already in the policy was added"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --remove "127.0.0.1:${WPORT[1]}" > "$W/few.log" 2>&1 && fail "the policy was left with two witnesses"
grep -q "at least three" "$W/few.log" || fail "too few: $(cat "$W/few.log")"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --add "${WS[3]}" > "$W/even.log" 2>&1 && fail "a fourth witness was added"
grep -q "odd number" "$W/even.log" || fail "even: $(cat "$W/even.log")"
printf '9999\n' | run 300 "$BIN" device witnesses "$W/dev" --add "${WS[3]}" --add "${WS[5]}" > "$W/pin.log" 2>&1 && fail "a wrong PIN changed the witnesses"
run 120 "$BIN" device status "$W/dev" > "$W/s0.log" 2>&1 || fail "status"
grep -q 'head sequence 0 ' "$W/s0.log" || fail "a refused change reached the log: $(cat "$W/s0.log")"
echo "refused before signing: a witness that does not answer, one under another key, a duplicate key, too few, an even number, a wrong PIN"

# Two witnesses added to three: two new and one old would make a majority
# of five, a weakening, so it waits out the recovery delay even though one
# device is policy[1] here.
printf '24682468\n' | run 600 "$BIN" device witnesses "$W/dev" --add "${WS[3]}" --add "${WS[5]}" > "$W/add.log" 2>&1 || fail "add: $(cat "$W/add.log")"
grep -q "take effect once the recovery delay" "$W/add.log" || fail "add not delayed: $(cat "$W/add.log")"
run 120 "$BIN" device status "$W/dev" > "$W/s1.log" 2>&1 || fail "status"
grep -q 'head sequence 1 .* pending 1' "$W/s1.log" || fail "status after add: $(cat "$W/s1.log")"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --add "${WS[3]}" --add "${WS[5]}" > "$W/again.log" 2>&1 || fail "add again: $(cat "$W/again.log")"
grep -q "pending already" "$W/again.log" || fail "add again: $(cat "$W/again.log")"
printf '24682468\n' | run 600 "$BIN" device veto "$W/dev" > "$W/veto1.log" 2>&1 || fail "veto: $(cat "$W/veto1.log")"
run 120 "$BIN" device status "$W/dev" > "$W/s2.log" 2>&1 || fail "status"
grep -q 'head sequence 2 .* pending 0' "$W/s2.log" || fail "status after veto: $(cat "$W/s2.log")"
echo "adding two witnesses is delayed; running it again reports it pending; the device vetoes it"

# Replacing witness 1 (stopped) with witness 4: the set-policy is co-signed
# by witnesses 2 and 3, a majority of the three, and is delayed.
kill "$(pgrep -f -- "witness child $W/w1 " | head -1)" 2>/dev/null; pkill -f -- "witness serve $W/w1 " 2>/dev/null
printf '24682468\n' | run 600 "$BIN" device witnesses "$W/dev" --remove "127.0.0.1:${WPORT[1]}" --add "${WS[3]}" > "$W/rm.log" 2>&1 || fail "replace: $(cat "$W/rm.log")"
grep -q "take effect once the recovery delay" "$W/rm.log" || fail "replace not delayed: $(cat "$W/rm.log")"
run 120 "$BIN" device status "$W/dev" > "$W/s3.log" 2>&1 || fail "status"
grep -q 'head sequence 3 .* pending 1' "$W/s3.log" || fail "status after replace: $(cat "$W/s3.log")"
printf '24682468\n' | run 300 "$BIN" device witnesses "$W/dev" --remove "127.0.0.1:${WPORT[1]}" --add "${WS[3]}" > "$W/rm2.log" 2>&1 || fail "replace again: $(cat "$W/rm2.log")"
grep -q "pending already" "$W/rm2.log" || fail "replace again: $(cat "$W/rm2.log")"
echo "replacing a witness is delayed (co-signed without the witness replaced); running it again reports it pending"

printf '24682468\n' | run 600 "$BIN" device veto "$W/dev" > "$W/veto.log" 2>&1 || fail "veto: $(cat "$W/veto.log")"
run 120 "$BIN" device status "$W/dev" > "$W/s4.log" 2>&1 || fail "status"
grep -q 'head sequence 4 .* pending 0' "$W/s4.log" || fail "status after veto: $(cat "$W/s4.log")"
echo "the device vetoes the replacement; the log keeps its three witnesses"
echo "PASS"
