#!/usr/bin/env bash
# An upgrade of a household with two devices, from an older release, end
# to end: a relay, three witnesses, a cosigner and two devices made with
# OLD (a released binary, e.g. v0.12.1's symbolon-v0.12.1-linux-x86_64),
# the second enrolled, both signing. The servers move to this build first;
# then, as happened on a real household (2026-12-06), the quorum's first
# device runs the security update and leads the key refresh, and only while
# it waits does the second device run its own update: that update moves the
# second device's transport key before it looks for the refresh to join.
# Both finish, the refresh is done on both, and both sign afterwards.
#
#   OLD=/path/to/symbolon-v0.12.1-linux-x86_64 tests/upgrade2_e2e.sh
set -uo pipefail
cd "$(dirname "$0")/.."
export SYMBOLON_TEST_FAST_KDF=1
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
OLD="${OLD:-}"
[ -n "$OLD" ] && [ -x "$OLD" ] || { echo "SKIP upgrade2_e2e: set OLD to an older release's binary"; exit 0; }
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
wait_closed() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null || return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; KEEP=1; exit 1; }

python3 - "$W" <<'EOF'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
for name, i in (('device', 0), ('kit', 1), ('devrs', 3), ('dev2', 5), ('dev2rs', 0)):
    open(f'{sys.argv[1]}/{name}.primes', 'w').write(f"{k[i]['P']} {k[i]['Q']}\n")
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
EOF
[ -s "$W/cosigner.primes" ] || fail "the Paillier primes (~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json)"

RP=$(port); WP=($(port) $(port) $(port))
SRV=()
serve() {   # BINARY SUFFIX: the relay, the witnesses and the cosigner
  local b=$1 s=$2
  runs 3600 "$b" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP" > "$W/relay-$s.log" 2>&1 & SRV+=($!); PIDS+=($!)
  for i in 0 1 2; do
    runs 3600 "$b" witness serve "$W/w$i" "${WP[$i]}" "$W/w$i.key" > "$W/w$i-$s.log" 2>&1 & SRV+=($!); PIDS+=($!)
    wait_port "${WP[$i]}" || fail "witness $i ($s) did not start"
  done
  wait_port "$RP" || fail "relay ($s) did not start"
}
serve_cos() { runc 3600 "$1" cosigner serve "$W/cos" "$W/cosigner.primes" > "$W/cosigner-$2.log" 2>&1 & SRV+=($!); PIDS+=($!); }
stop_all() { for p in "${SRV[@]}"; do kill "$p" 2>/dev/null; done; pkill -f -- "$W/(relay|w[0-9]|cos)( |$)" 2>/dev/null; SRV=(); wait_closed "$RP" || fail "the old relay did not stop"; for i in 0 1 2; do wait_closed "${WP[$i]}" || fail "old witness $i did not stop"; done; sleep 1; }

# ─── The household under the old release ───────────────────────
WS=()
for i in 0 1 2; do KEY=$(run 30 "$OLD" witness keygen "$W/w$i.key") || fail "witness keygen (old)"; WS+=("127.0.0.1:${WP[$i]}:$KEY"); done
serve "$OLD" old
COS=$(run 60 "$OLD" cosigner new "$W/cos" 127.0.0.1 "$RP" 2> "$W/cosnew.log") || fail "cosigner new (old)"
DEV=$(printf '24682468\n\n' | run 120 "$OLD" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (old)"
run 60 "$OLD" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair (old)"
serve_cos "$OLD" old
echo "inception under the old release (a minute or two)..."
printf '24682468\n' | run 1800 "$OLD" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init (old)"
# The second device, enrolled under the old release (epoch 2).
DEV2=$(printf '11111111\n\n' | run 120 "$OLD" device new "$W/dev2" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (second, old)"
printf '11111111\n' | run 1800 "$OLD" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/join.log" 2>&1 & JP=$!
echo "enrollment under the old release (a minute or two)..."
printf '24682468\n' | run 1800 "$OLD" device enroll "$W/dev" "$DEV2" "$W/devrs.primes" > "$W/enroll.log" 2>&1 || fail "enroll (old)"
wait $JP || fail "join (old): $(tail -3 "$W/join.log")"
printf '24682468\n' | run 300 "$OLD" device register "$W/dev" login.example.com > "$W/reg.log" 2>&1 || fail "register (old)"
CID=$(awk '/^credential-id/ {print $2}' "$W/reg.log"); PUB=$(awk '/^public-key/ {print $2}' "$W/reg.log")
MSG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"before the upgrade").hexdigest())')
printf '11111111\n' | run 600 "$OLD" device sign "$W/dev2" login.example.com "$CID" "$MSG" > "$W/sign-old.log" 2>&1 || fail "sign (old, second device): $(tail -2 "$W/sign-old.log")"
echo "old release: two devices (the second enrolled), a credential registered and used"

# ─── The servers move first ────────────────────────────────────
stop_all
serve "$BIN" new
serve_cos "$BIN" new
echo "servers moved to this build"

# ─── The first device's update leads the refresh; the second joins late ──
run 120 "$BIN" device status "$W/dev" > "$W/status0.log" 2>&1
grep -q '^security-update due' "$W/status0.log" || fail "the update is not due: $(cat "$W/status0.log")"
# The first device has no new primes to give: the refresh uses devrs's
# (keys6 3) for it; the second device gets keys6 0, the first device's old
# ones (each epoch's parties hold distinct moduli).
if [ "${ORDER:-}" = reverse ]; then
  # SPEC 30.3, the other order: the joining device starts first and the
  # leader (the household's first device) only minutes later, well past
  # the 120 s an invitation was once waited for.
  printf '11111111\n\n' | run 2400 "$BIN" device security-update "$W/dev2" "$W/dev2rs.primes" > "$W/update2.log" 2>&1 & U2=$!
  for _ in $(seq 600); do grep -q 'security re-share: waiting for' "$W/update2.log" 2>/dev/null && break; kill -0 $U2 2>/dev/null || break; sleep 1; done
  grep -q 'security re-share: waiting for' "$W/update2.log" || fail "the second device did not wait: $(tail -5 "$W/update2.log")"
  echo "second device: updated first, waiting ($(grep -o 'waiting for [^(:]*' "$W/update2.log" | head -1))"
  sleep 150
  grep -q 'security re-share: refreshing' "$W/update2.log" && fail "the second device led a refresh of its own"
  printf '24682468\n\n' | run 2400 "$BIN" device security-update "$W/dev" "$W/devrs.primes" > "$W/update1.log" 2>&1 || fail "first device's update: $(grep -v '^Finish the security update' "$W/update1.log" | tail -4)"
  wait $U2 || fail "second device's update: $(grep -v '^Finish the security update' "$W/update2.log" | tail -4)"
else
printf '24682468\n\n' | run 2400 "$BIN" device security-update "$W/dev" "$W/devrs.primes" > "$W/update1.log" 2>&1 & U1=$!
# SPEC 30.3: it waits, by name, for the second device to finish its own
# update before it invites anyone.
for _ in $(seq 600); do grep -q 'security re-share: waiting for' "$W/update1.log" 2>/dev/null && break; kill -0 $U1 2>/dev/null || break; sleep 1; done
grep -q 'security re-share: waiting for .* to finish the security update' "$W/update1.log" || fail "the first device did not wait for the second: $(tail -5 "$W/update1.log")"
grep -q 'security re-share: refreshing' "$W/update1.log" && fail "the first device started the refresh before the second had updated"
echo "first device: updated, waiting for the second to finish its update ($(grep -o 'waiting for [^(]*' "$W/update1.log" | head -1))"
sleep 5
printf '11111111\n\n' | run 2400 "$BIN" device security-update "$W/dev2" "$W/dev2rs.primes" > "$W/update2.log" 2>&1 || fail "second device's update: $(grep -v '^Finish the security update' "$W/update2.log" | tail -4)"
wait $U1 || fail "first device's update: $(grep -v '^Finish the security update' "$W/update1.log" | tail -4)"
fi
for d in 1 2; do grep -q 'security update: done' "$W/update$d.log" && grep -q 'security re-share: done' "$W/update$d.log" || fail "device $d did not finish: $(tail -5 "$W/update$d.log")"; done
grep -q 'joining the refresh' "$W/update2.log" || fail "the second device led a refresh of its own: $(grep 're-share' "$W/update2.log")"
grep -q 'security re-share: refreshing' "$W/update1.log" || fail "the first device did not lead: $(grep 're-share' "$W/update1.log")"
# SPEC 30.8: the update ran the leak scan itself, before the refresh.
for d in 1 2; do grep -q 'security update: checked .* no sign of the old flaw' "$W/update$d.log" || fail "device $d: the update did not run the leak scan: $(grep 'security update' "$W/update$d.log")"; done
for d in dev dev2; do
  run 120 "$BIN" device status "$W/$d" > "$W/status-$d.log" 2>&1 || fail "status ($d)"
  grep -q '^security-update due' "$W/status-$d.log" && fail "$d: the update is still due"
  grep -q '^security-reshare done' "$W/status-$d.log" || fail "$d: the refresh is not done: $(grep security "$W/status-$d.log")"
  grep -q 'epoch 3 parties 4 threshold 2' "$W/status-$d.log" || fail "$d: not at the refreshed epoch: $(grep head "$W/status-$d.log")"
done
echo "this build: both devices updated, the refresh joined by the second and done on both (epoch 3)"
MSG2=$(python3 -c 'import hashlib; print(hashlib.sha256(b"after the upgrade").hexdigest())')
for d in dev:24682468 dev2:11111111; do
  printf '%s\n' "${d#*:}" | run 600 "$BIN" device sign "$W/${d%%:*}" login.example.com "$CID" "$MSG2" > "$W/sign-${d%%:*}.log" 2>&1 || fail "sign after the update (${d%%:*}): $(tail -2 "$W/sign-${d%%:*}.log")"
  python3 - "$PUB" "$MSG2" "$(tail -1 "$W/sign-${d%%:*}.log")" <<'EOF2' || fail "the signature after the update does not verify (${d%%:*})"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
k = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
k.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
EOF2
done
echo "both devices sign under the same credential after the refresh (OpenSSL)"
echo "PASS upgrade2_e2e"
