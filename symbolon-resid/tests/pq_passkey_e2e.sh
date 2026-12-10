#!/usr/bin/env bash
# The post-quantum proof for passkeys end to end (SPEC 6.3.8) on loopback:
# a household set up at suite 1 and migrated to suite 2, as pq_e2e.sh
# does; then a credential made before any root (no proof), `device pq
# rotate` (generation 1), a registration and sign-ins with the proof,
# each checked by the reference relying party (symbolon-pqverify), which
# shares no code with the agent; a sign-in without the proof refused by
# that relying party; a credential of the duress subset signing with the
# same key under either PIN; a second rotation followed by the relying
# party along the chain, under both PINs; and a second device enrolled
# after it, whose proof the relying party takes as the household's.
set -uo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-$PWD/target/symbolon}"
RPV="${RPV:-$PWD/target/symbolon-pqverify}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
[ -x "$RPV" ] || { echo "build target/symbolon-pqverify first (rp/pqverify.resid)"; exit 2; }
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
field() { awk -v k="$2" '$1 == k {print $2}' "$1" | tail -1; }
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
printf '24682468\n' | run 900 "$BIN" device migrate "$W/dev" "$KIT" > "$W/mig.log" 2>&1 || fail "migrate: $(tail -3 "$W/mig.log")"
grep -q '^migrated: suite 2' "$W/mig.log" || fail "migrate: $(cat "$W/mig.log")"
run 120 "$BIN" device status "$W/dev" > "$W/st1.log" 2>&1 && grep -q '^suite 2$' "$W/st1.log" || fail "status after the migrate: $(cat "$W/st1.log")"
echo "migrate: the log is at suite 2"

# The relying party's client data hash for a ceremony: its challenge starts
# with "symbolon-pq1" (6.3.8.1); the agent is told by --pq, as the app and
# the extension tell it when they see the prefix.
cdh() { python3 -c 'import hashlib, sys; print(hashlib.sha256(("{\"type\":\"webauthn.%s\",\"challenge\":\"%s\",\"origin\":\"https://%s\"}" % tuple(sys.argv[1:4])).encode()).hexdigest())' "$1" "$("$RPV" challenge)" "$2"; }
status_gen() { printf '%s\n' "$2" | run 300 "$BIN" device pq status "$1" 2>&1 | awk '/^generation/ {print $2}'; }
# rp_assert DIR PIN RP CID RECORD LOG: a sign-in with the proof, checked by
# the relying party; prints its verdict.
rp_assert() {
  local C; C=$(cdh get "$3")
  printf '%s\n' "$2" | run 600 "$BIN" device webauthn assert "$1" "$3" "$4" "$C" --pq > "$6" 2>&1 || { echo "assert failed: $(tail -2 "$6")"; return; }
  run 60 "$RPV" assert "$3" "$5" "$(field "$6" authenticator-data)" "$C" "$4" "$(field "$6" signature-der)"
}

# Before any root: the credential is made without the proof.
C0=$(cdh create early.example.com)
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" early.example.com --pq "$C0" > "$W/reg0.log" 2>&1 || fail "register before a root: $(cat "$W/reg0.log")"
grep -q "no post-quantum root yet" "$W/reg0.log" || fail "register before a root: $(cat "$W/reg0.log")"
case "$(run 60 "$RPV" register early.example.com "$W/early.rec" "$(field "$W/reg0.log" authenticator-data)" "$C0")" in "refused:"*"no post-quantum proof"*) ;; *) fail "the relying party took a registration without a proof";; esac
[ "$(status_gen "$W/dev" 24682468)" = "0" ] || fail "a root before any rotation"
echo "before a root: the credential is made without the proof, and the relying party that asks refuses it"

echo "pq rotate: generation 1 (a refresh of the shares; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device pq rotate "$W/dev" "$W/devrs.primes" > "$W/rot1.log" 2>&1 || fail "pq rotate: $(tail -3 "$W/rot1.log")"
[ "$(status_gen "$W/dev" 24682468)" = "1" ] || fail "generation after the rotation: $(cat "$W/rot1.log")"

# Registration and sign-in with the proof.
CR=$(cdh create login.example.com)
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" login.example.com --uv --pq "$CR" > "$W/reg1.log" 2>&1 || fail "register: $(cat "$W/reg1.log")"
CID=$(field "$W/reg1.log" credential-id)
[ "$(run 60 "$RPV" register login.example.com "$W/login.rec" "$(field "$W/reg1.log" authenticator-data)" "$CR")" = "ok" ] || fail "the relying party refused the registration"
[ "$(rp_assert "$W/dev" 24682468 login.example.com "$CID" "$W/login.rec" "$W/get1.log")" = "ok" ] || fail "sign-in with the proof: $(rp_assert "$W/dev" 24682468 login.example.com "$CID" "$W/login.rec" "$W/get1b.log")"
# Without --pq: the classical assertion, which this relying party refuses.
C=$(cdh get login.example.com)
printf '24682468\n' | run 600 "$BIN" device webauthn assert "$W/dev" login.example.com "$CID" "$C" > "$W/get0.log" 2>&1 || fail "classical assert"
V=$(run 60 "$RPV" assert login.example.com "$W/login.rec" "$(field "$W/get0.log" authenticator-data)" "$C" "$CID" "$(field "$W/get0.log" signature-der)")
case "$V" in "refused:"*"no post-quantum proof"*) ;; *) fail "a sign-in without the proof: $V";; esac
# For another relying party, the proof is refused even with a valid ES256.
cp "$W/login.rec" "$W/other.rec"
[ "$(rp_assert "$W/dev" 24682468 login.example.com "$CID" "$W/other.rec" "$W/get2.log")" = "ok" ] || fail "second sign-in"
V=$(run 60 "$RPV" assert evil.example.net "$W/other.rec" "$(field "$W/get2.log" authenticator-data)" "$(cdh get evil.example.net)" "$CID" "$(field "$W/get2.log" signature-der)")
case "$V" in refused:*) ;; *) fail "another relying party took the proof: $V";; esac
echo "generation 1: registration and sign-ins with the proof (reference relying party), none without it or elsewhere"

# A credential of the duress subset, registered under the real PIN; it is
# signed for under both PINs at the end (a duress sign-in opens the duress
# window, which refuses re-shares, 14.3).
CD=$(cdh create duress.example.com)
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" duress.example.com --duress --pq "$CD" > "$W/regd.log" 2>&1 || fail "register --duress: $(cat "$W/regd.log")"
DCID=$(field "$W/regd.log" credential-id)
[ "$(run 60 "$RPV" register duress.example.com "$W/duress.rec" "$(field "$W/regd.log" authenticator-data)" "$CD")" = "ok" ] || fail "the relying party refused the duress-subset registration"
[ "$(rp_assert "$W/dev" 24682468 duress.example.com "$DCID" "$W/duress.rec" "$W/getd0.log")" = "ok" ] || fail "the subset credential with the proof"

echo "pq rotate: generation 2..."
printf '24682468\n' | run 1800 "$BIN" device pq rotate "$W/dev" "$W/devrs.primes" > "$W/rot2.log" 2>&1 || fail "second pq rotate: $(tail -3 "$W/rot2.log")"
[ "$(status_gen "$W/dev" 24682468)" = "2" ] || fail "generation after the second rotation"
cp "$W/login.rec" "$W/login-old.rec"
[ "$(rp_assert "$W/dev" 24682468 login.example.com "$CID" "$W/login.rec" "$W/get3.log")" = "ok rotated" ] || fail "the relying party did not follow the chain"
grep -q '^retired ' "$W/login.rec" || fail "the old key was not retired"
[ "$(rp_assert "$W/dev" 24682468 login.example.com "$CID" "$W/login.rec" "$W/get4.log")" = "ok" ] || fail "sign-in after the move"
# An old sign-in, replayed to the moved relying party, is refused.
cp "$W/login.rec" "$W/login-frozen.rec"
V=$(run 60 "$RPV" assert login.example.com "$W/login-frozen.rec" "$(field "$W/get2.log" authenticator-data)" "$(cdh get login.example.com)" "$CID" "$(field "$W/get2.log" signature-der)")
case "$V" in refused:*) ;; *) fail "an old sign-in was taken: $V";; esac
echo "generation 2: the relying party followed the chain; the old key is retired, an old sign-in refused"

DEV2=$(printf '11111111\n\n' | run 120 "$BIN" device new "$W/dev2" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (second)"
printf '11111111\n' | run 1800 "$BIN" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/join.log" 2>&1 & JP=$!
echo "enrollment of a second device (a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device enroll "$W/dev" "$DEV2" "$W/devrs.primes" > "$W/enroll.log" 2>&1 || fail "enroll: $(tail -3 "$W/enroll.log")"
wait $JP || fail "join: $(tail -3 "$W/join.log")"
[ "$(status_gen "$W/dev2" 11111111)" = "2" ] || fail "the enrolled device has no roots"
[ "$(status_gen "$W/dev" 24682468)" = "2" ] || fail "an enrollment changed the generation"
[ "$(rp_assert "$W/dev2" 11111111 login.example.com "$CID" "$W/login.rec" "$W/get5.log")" = "ok" ] || fail "the enrolled device's proof"
echo "a second device: the roots dealt with its share, its proof the household's"

# Duress: the subset credential under either PIN, each to a relying party
# still at generation 1, so each proof carries the chain: the same key, the
# same chain, the same sizes.
cp "$W/duress.rec" "$W/duress-b.rec"
[ "$(rp_assert "$W/dev" 24682468 duress.example.com "$DCID" "$W/duress.rec" "$W/getd1.log")" = "ok rotated" ] || fail "the subset credential under the real PIN"
[ "$(status_gen "$W/dev" 13571357)" = "2" ] || fail "the duress profile does not see generation 2"
[ "$(rp_assert "$W/dev" 13571357 duress.example.com "$DCID" "$W/duress-b.rec" "$W/getd2.log")" = "ok rotated" ] || fail "the subset credential under the duress PIN"
cmp -s "$W/duress.rec" "$W/duress-b.rec" || fail "the two PINs left the relying party different records"
L1=$(field "$W/getd1.log" authenticator-data); L2=$(field "$W/getd2.log" authenticator-data)
[ ${#L1} -eq ${#L2} ] || fail "the duress sign-in's proof differs in size"
printf '13571357\n' | run 600 "$BIN" device webauthn assert "$W/dev" login.example.com "$CID" "$(cdh get login.example.com)" --pq > "$W/getd3.log" 2>&1 && fail "the duress profile signed outside its subset"
echo "duress subset: one key and one chain under either PIN, the same sizes; nothing outside the subset"
echo "PASS pq_passkey_e2e"
