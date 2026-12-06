#!/usr/bin/env bash
# An upgrade from an older release end to end: a household made with OLD
# (a released binary, e.g. v0.12.1's symbolon-v0.12.1-linux-x86_64): a
# relay, three witnesses, a cosigner and a device with no duress PIN, set
# up and used. Then the servers move to this build
# first, as the release notes ask, and the device runs the security update
# under this build: the transport key move published through the new relay
# and witnesses, the duress step (which signs in at the relay: the device has no
# session yet), the
# format move, and the household's key refresh with the cosigner. The
# device signs afterwards.
#
#   OLD=/path/to/symbolon-v0.12.1-linux-x86_64 tests/upgrade_e2e.sh
set -uo pipefail
cd "$(dirname "$0")/.."
export SYMBOLON_TEST_FAST_KDF=1
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
OLD="${OLD:-}"
[ -n "$OLD" ] && [ -x "$OLD" ] || { echo "SKIP upgrade_e2e: set OLD to an older release's binary"; exit 0; }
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
for name, i in (('device', 0), ('kit', 1), ('devrs', 3)):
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
printf '24682468\n' | run 300 "$OLD" device register "$W/dev" login.example.com > "$W/reg.log" 2>&1 || fail "register (old)"
CID=$(awk '/^credential-id/ {print $2}' "$W/reg.log"); PUB=$(awk '/^public-key/ {print $2}' "$W/reg.log")
MSG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"before the upgrade").hexdigest())')
printf '24682468\n' | run 600 "$OLD" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/sign-old.log" 2>&1 || fail "sign (old): $(tail -2 "$W/sign-old.log")"
# The case this test is for: no session at the relay before the update.
[ -s "$W/dev/relay.token" ] && fail "the old device has a relay session: the update's sign-in is not exercised"
echo "old release: household made, credential registered and used (the device has not signed in at the relay: registering and signing need no session)"

# ─── The servers move first ────────────────────────────────────
stop_all
serve "$BIN" new
serve_cos "$BIN" new
echo "servers moved to this build"

# ─── The device's security update under this build ─────────────
run 120 "$BIN" device status "$W/dev" > "$W/status0.log" 2>&1
grep -q '^security-update due' "$W/status0.log" || fail "the update is not due: $(cat "$W/status0.log")"
printf '24682468\n\n' | run 2400 "$BIN" device security-update "$W/dev" "$W/devrs.primes" > "$W/update.log" 2>&1 || fail "security-update: $(grep -v '^Finish the security update' "$W/update.log" | tail -3)"
grep -q 'security update: done' "$W/update.log" || fail "security-update did not finish: $(tail -5 "$W/update.log")"
tail -1 "$W/update.log" | grep -q '^Finish the security update' && fail "a reminder after a finished update"
run 120 "$BIN" device status "$W/dev" > "$W/status.log" 2>&1 || fail "status after the update"
grep -q '^security-update due' "$W/status.log" && fail "the update is still due: $(cat "$W/status.log")"
grep -q '^security-reshare done' "$W/status.log" || fail "the key refresh did not run: $(grep security "$W/status.log")"
MSG2=$(python3 -c 'import hashlib; print(hashlib.sha256(b"after the upgrade").hexdigest())')
printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG2" > "$W/sign-new.log" 2>&1 || fail "sign after the update: $(tail -2 "$W/sign-new.log")"
python3 - "$PUB" "$MSG2" "$(tail -1 "$W/sign-new.log")" <<'EOF' || fail "the signature after the update does not verify"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
k = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
k.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
EOF
echo "this build: the security update finished (transport key, duress step, format, key refresh) and the device signs under the same credential (OpenSSL)"
echo "PASS upgrade_e2e"
