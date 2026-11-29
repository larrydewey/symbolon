#!/usr/bin/env bash
# Suite 2 end to end (SPEC 6.3) on loopback: a relay, three witnesses and a
# cosigner; a device set up at suite 1 signs for a credential; then
# `device migrate` with the kit moves the log to suite 2. After it: the
# same credential signs (the session runs in suite-2 envelopes, checked
# under the same key with OpenSSL), the application socket reports suite 2
# and each party's LK and KK, a cosigner grant carries its composite
# signature, a second device is enrolled (propose and reshare events under
# both keys, the kit's material in a suite-2 envelope) and signs, and a kit
# recovery is filed under both keys and vetoed.
set -uo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; pkill -f -- "$W/" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
export SYMBOLON_TEST_FAST_KDF=1
run() { ( ulimit -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
runs() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=4000; timeout "$1" "${@:2}" ); }
runc() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=16000; timeout "$1" "${@:2}" ); }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; KEEP=1; exit 1; }
verify_sig() {
python3 - "$1" "$2" "$3" <<'EOF'
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
EOF
}

python3 - "$W" <<'EOF'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
for name, i in (('device', 0), ('kit', 1), ('devrs', 3), ('dev2', 5)):
    open(f'{sys.argv[1]}/{name}.primes', 'w').write(f"{k[i]['P']} {k[i]['Q']}\n")
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
EOF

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
COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP") || fail "cosigner new"
DEV=$(printf '24682468\n13571357\n' | run 120 "$BIN" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair"
runc 3600 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" > "$W/cosigner.log" 2>&1 & PIDS+=($!)

echo "inception at suite 1 (a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"
KIT=$(sed -n 's/^RECOVERY KIT (write it down; it is shown once): //p' "$W/init.log")
LOG=$(awk '/^log / {print $2}' "$W/init.log")
[ ${#KIT} -eq 64 ] || fail "no kit seed"
run 120 "$BIN" device status "$W/dev" > "$W/st0.log" 2>&1 && grep -q '^suite 1$' "$W/st0.log" || fail "status at suite 1: $(cat "$W/st0.log")"
printf '24682468\n' | run 300 "$BIN" device register "$W/dev" login.example.com > "$W/reg.log" 2>&1 || fail "register"
CID=$(awk '/^credential-id/ {print $2}' "$W/reg.log"); PUB=$(awk '/^public-key/ {print $2}' "$W/reg.log")
MSG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"before the migrate").hexdigest())')
printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/sign1.log" 2>&1 || fail "sign at suite 1"
verify_sig "$PUB" "$MSG" "$(tail -1 "$W/sign1.log")" || fail "the suite-1 signature does not verify"
printf '24682468\nhunter2\n' | run 300 "$BIN" device vault put "$W/dev" mail > "$W/v1.log" 2>&1 || fail "vault put"
echo "suite 1: inception, a credential, a signature (OpenSSL), a vault item"

# The migrate: the kit is presented; the cosigner and the witnesses bind
# their suite-2 keys and sign under them.
printf '99999999\n' | run 600 "$BIN" device migrate "$W/dev" "$KIT" > "$W/mig0.log" 2>&1 && fail "migrated with a wrong PIN"
printf '24682468\n' | run 600 "$BIN" device migrate "$W/dev" "$(python3 -c 'print("ab"*32)')" > "$W/mig1.log" 2>&1 && fail "migrated with another kit"
grep -q "not this identity's" "$W/mig1.log" || fail "another kit: $(cat "$W/mig1.log")"
printf '24682468\n' | run 900 "$BIN" device migrate "$W/dev" "$KIT" > "$W/mig.log" 2>&1 || fail "migrate: $(tail -3 "$W/mig.log")"
grep -q '^migrated: suite 2' "$W/mig.log" || fail "migrate: $(cat "$W/mig.log")"
run 120 "$BIN" device status "$W/dev" > "$W/st1.log" 2>&1 && grep -q '^suite 2$' "$W/st1.log" || fail "status after the migrate: $(cat "$W/st1.log")"
printf '24682468\n' | run 600 "$BIN" device migrate "$W/dev" "$KIT" > "$W/mig2.log" 2>&1
grep -q "suite 2 already" "$W/mig2.log" || fail "a second migrate: $(cat "$W/mig2.log")"
echo "migrate: the log is at suite 2 (cosigner, kit and witnesses bound); a wrong PIN or kit refused"

# The same credential signs after it, its session in suite-2 envelopes.
MSG2=$(python3 -c 'import hashlib; print(hashlib.sha256(b"after the migrate").hexdigest())')
printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG2" > "$W/sign2.log" 2>&1 || fail "sign at suite 2: $(tail -3 "$W/sign2.log")"
verify_sig "$PUB" "$MSG2" "$(tail -1 "$W/sign2.log")" || fail "the suite-2 session's signature does not verify"
grep -q "suite-1 envelope from a party with suite-2 keys" "$W/cosigner.log" && fail "a suite-1 envelope after the migrate"
echo "suite 2: the credential signs under the same key (OpenSSL), in suite-2 envelopes"

# The application socket: suite 2, the parties' LK and KK, a grant with
# its composite signature.
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress "grant:hythe unlock" --name-only > /dev/null 2>&1 || fail "app allow"
AS="$W/app.sock"
printf '24682468\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$AS" --poll 2 ) > "$W/app.log" 2>&1 & PIDS+=($!)
for _ in $(seq 300); do [ -S "$AS" ] && break; sleep 0.1; done
for _ in $(seq 60); do run 120 "$BIN" app call "$AS" log_head > "$W/ahead.log" 2>&1 && break; sleep 1; done
grep -q "^result.4 2$" "$W/ahead.log" || fail "app log_head suite: $(head -8 "$W/ahead.log")"
[ "$(grep -c '^result.8.[0-9].5 ' "$W/ahead.log")" -eq 3 ] && [ "$(grep -c '^result.8.[0-9].6 ' "$W/ahead.log")" -eq 3 ] || fail "app log_head: not every party has an LK and a KK"
DG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"a hythe share request").hexdigest())')
run 120 "$BIN" app call "$AS" cosign_grant "hythe unlock" "$DG" > "$W/agrant.log" 2>&1 || fail "grant: $(cat "$W/agrant.log"); $(tail -3 "$W/app.log")"
[ "$(sed -n 's/^result.3 //p' "$W/agrant.log" | wc -c)" -eq $((4691 * 2 + 1)) ] || fail "the grant has no composite signature"
echo "app socket: suite 2, every party's LK and KK, a grant with the cosigner's composite signature"

# The rotation after the migrate: a new vault key (items sealed again,
# the profile with it) and a refresh of the shares, the kit's material
# wrapped again in a suite-2 envelope.
OLDVAULT=$(curl -sS "http://127.0.0.1:$RP/blob/vault-$LOG" | sha256sum)
printf '24682468\n' | run 1800 "$BIN" device rotate-keys "$W/dev" "$W/devrs.primes" > "$W/rot.log" 2>&1 || fail "rotate-keys: $(tail -3 "$W/rot.log")"
grep -q "^rotated the vault key" "$W/rot.log" || fail "rotate-keys: $(cat "$W/rot.log")"
[ "$(curl -sS "http://127.0.0.1:$RP/blob/vault-$LOG" | sha256sum)" != "$OLDVAULT" ] || fail "the vault was not published again"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" mail 2>&1)" = "hunter2" ] || fail "vault get after the rotation"
run 120 "$BIN" device status "$W/dev" > "$W/st3.log" 2>&1 && grep -q 'epoch 2 parties 3' "$W/st3.log" || fail "status after the rotation: $(cat "$W/st3.log")"
MSGR=$(python3 -c 'import hashlib; print(hashlib.sha256(b"after the rotation").hexdigest())')
printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSGR" > "$W/signr.log" 2>&1 || fail "sign after the rotation: $(tail -3 "$W/signr.log")"
verify_sig "$PUB" "$MSGR" "$(tail -1 "$W/signr.log")" || fail "the signature after the rotation does not verify"
echo "rotate-keys: a new vault key, the item opens under it, the shares refreshed (epoch 2), the credential still signs"

# A second device enrolled into the suite-2 log.
DEV2=$(printf '11111111\n\n' | run 120 "$BIN" device new "$W/dev2" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (second)"
printf '11111111\n' | run 1800 "$BIN" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/join.log" 2>&1 & JP=$!
echo "enrollment at suite 2 (re-share; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device enroll "$W/dev" "$DEV2" "$W/devrs.primes" > "$W/enroll.log" 2>&1 || fail "enroll at suite 2: $(tail -3 "$W/enroll.log")"
wait $JP || fail "join: $(tail -3 "$W/join.log")"
run 120 "$BIN" device status "$W/dev2" > "$W/st2.log" 2>&1
grep -q 'epoch 3 parties 4 threshold 2' "$W/st2.log" && grep -q '^suite 2$' "$W/st2.log" || fail "status after the enrollment: $(cat "$W/st2.log")"
MSG3=$(python3 -c 'import hashlib; print(hashlib.sha256(b"the second device").hexdigest())')
printf '11111111\n' | run 600 "$BIN" device sign "$W/dev2" login.example.com "$CID" "$MSG3" > "$W/sign3.log" 2>&1 || fail "sign from the enrolled device"
verify_sig "$PUB" "$MSG3" "$(tail -1 "$W/sign3.log")" || fail "the enrolled device's signature does not verify"
echo "enrollment at suite 2: epoch 3, the new device signs under the same key (OpenSSL)"

# A kit recovery under suite 2: the kit signs with both keys; a device vetoes.
DEV3=$(printf '33333333\n\n' | run 120 "$BIN" device new "$W/dev3" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (recovering)"
printf '\n\n' | run 300 "$BIN" device recover "$W/dev3" "$KIT" "$LOG" > "$W/recover.log" 2>&1 || fail "recover at suite 2: $(cat "$W/recover.log")"
grep -q 'recovery pending: 1' "$W/recover.log" || fail "recover: $(cat "$W/recover.log")"
printf '24682468\n' | run 300 "$BIN" device veto "$W/dev" > "$W/veto.log" 2>&1 || fail "veto at suite 2: $(cat "$W/veto.log")"
grep -q 'pending now 0' "$W/veto.log" || fail "veto: $(cat "$W/veto.log")"
echo "recovery at suite 2: filed under the kit's two keys, vetoed under the device's two"
echo "PASS pq_e2e"
