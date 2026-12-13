#!/usr/bin/env bash
# The household's passkey list (SPEC 10.3.1, src/agent/passkeys.resid) end
# to end on loopback: one device makes two passkeys (one usable under the
# duress PIN) and records them in the vault; a second device, enrolled
# after, lists them with the right public keys and flags, and from then on
# signs for the duress one under its own duress PIN (before the list it
# could not); a credential ID of another household, or one presented with
# another site, is refused; recording again says "known"; a removal on one
# device shows on the other, and recording a removed passkey again says
# "removed"; a passkey removed before it was ever recorded stays removed;
# under the duress PIN the list is empty and recording is refused; the
# records stay out of `vault list`.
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
field() { awk -v k="$2" '$1 == k {print $2}' "$1" | tail -1; }
hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
verify_sig() {
python3 - "$1" "$2" "$3" <<'EOF'
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
EOF
}
# A WebAuthn assertion's signature over authenticatorData || clientDataHash.
verify_assert() {
python3 - "$1" "$2" "$3" <<'EOF'
import hashlib, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
pub, log, cdh = sys.argv[1], sys.argv[2], sys.argv[3]
f = dict(l.split(' ', 1) for l in open(log).read().split('\n') if ' ' in l)
ad, der = bytes.fromhex(f['authenticator-data'].strip()), bytes.fromhex(f['signature-der'].strip())
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(pub)).verify(der, ad + bytes.fromhex(cdh), ec.ECDSA(hashes.SHA256()))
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
echo "inception (a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"

# Two passkeys made on the first device, one usable under the duress PIN.
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" login.example.com --uv > "$W/reg1.log" 2>&1 || fail "register: $(cat "$W/reg1.log")"
C1=$(field "$W/reg1.log" credential-id); P1=$(field "$W/reg1.log" public-key)
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" bank.example.com --uv --duress > "$W/reg2.log" 2>&1 || fail "register --duress: $(cat "$W/reg2.log")"
C2=$(field "$W/reg2.log" credential-id); P2=$(field "$W/reg2.log" public-key)
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" old.example.com > "$W/reg3.log" 2>&1 || fail "register: $(cat "$W/reg3.log")"
C3=$(field "$W/reg3.log" credential-id)
[ ${#C1} -eq 64 ] && [ ${#C2} -eq 64 ] && [ ${#C3} -eq 64 ] || fail "credential IDs"

# A second device, enrolled after the passkeys were made; its own duress PIN.
DEV2=$(printf '11111111\n22223333\n' | run 120 "$BIN" device new "$W/dev2" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new (second)"
printf '11111111\n' | run 1800 "$BIN" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/join.log" 2>&1 & JP=$!
echo "enrollment of a second device (a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device enroll "$W/dev" "$DEV2" "$W/devrs.primes" > "$W/enroll.log" 2>&1 || fail "enroll: $(tail -3 "$W/enroll.log")"
wait $JP || fail "join: $(tail -3 "$W/join.log")"
[ -z "$(printf '11111111\n' | run 300 "$BIN" device webauthn list "$W/dev2" 2>/dev/null)" ] || fail "a list before anything was recorded"

# Before the list reaches it, the second device's duress profile does not
# have the duress passkey.
CDH=$(printf '%s' '{"type":"webauthn.get","challenge":"abc","origin":"https://bank.example.com"}' | sha256sum | cut -d' ' -f1)
printf '22223333\n' | run 600 "$BIN" device webauthn assert "$W/dev2" bank.example.com "$C2" "$CDH" > "$W/d2pre.log" 2>&1 && fail "the second device's duress PIN signed for a passkey it was never given"

# Recording: the first device's list, as its app sends it.
printf '24682468\n%s %s %s %s %s 0\n%s %s - - - 1\n\n' "$(hx login.example.com)" "$C1" "$(hx user-1)" "$(hx jo)" "$(hx 'Jo Doe')" "$(hx bank.example.com)" "$C2" \
  | run 300 "$BIN" device webauthn record "$W/dev" > "$W/rec1.log" 2>&1 || fail "record: $(cat "$W/rec1.log")"
grep -qx "recorded $C1" "$W/rec1.log" && grep -qx "recorded $C2" "$W/rec1.log" || fail "record: $(cat "$W/rec1.log")"
printf '24682468\n%s %s - - - 0\n\n' "$(hx login.example.com)" "$C1" | run 300 "$BIN" device webauthn record "$W/dev" > "$W/rec2.log" 2>&1 || fail "record again: $(cat "$W/rec2.log")"
grep -qx "known $C1" "$W/rec2.log" || fail "record again: $(cat "$W/rec2.log")"
# Another household's ID (random), and this household's ID with another site.
BOGUS=$(python3 -c 'import os; print(os.urandom(32).hex())')
printf '24682468\n%s %s - - - 0\n%s %s - - - 0\nnot a line\n\n' "$(hx login.example.com)" "$BOGUS" "$(hx evil.example.net)" "$C1" \
  | run 300 "$BIN" device webauthn record "$W/dev" > "$W/rec3.log" 2>&1 || fail "record refusals: $(cat "$W/rec3.log")"
grep -q "^refused $BOGUS " "$W/rec3.log" && grep -q "^refused $C1 " "$W/rec3.log" && grep -q "^refused - " "$W/rec3.log" && ! grep -q "^recorded" "$W/rec3.log" \
  || fail "record refusals: $(cat "$W/rec3.log")"
# An item someone named as a record is left alone by record and forget.
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" squat.example.com > "$W/reg4.log" 2>&1 || fail "register: $(cat "$W/reg4.log")"
C4=$(field "$W/reg4.log" credential-id)
printf '24682468\nmine\n' | run 300 "$BIN" device vault put "$W/dev" "webauthn $C4" > "$W/squat.log" 2>&1 || fail "vault put: $(cat "$W/squat.log")"
printf '24682468\n%s %s - - - 0\n\n' "$(hx squat.example.com)" "$C4" | run 300 "$BIN" device webauthn record "$W/dev" > "$W/rec6.log" 2>&1 || fail "record over an item: $(cat "$W/rec6.log")"
grep -q "^refused $C4 " "$W/rec6.log" || fail "record wrote over another item: $(cat "$W/rec6.log")"
printf '24682468\n' | run 300 "$BIN" device webauthn forget "$W/dev" "$C4" > "$W/fg4.log" 2>&1 && fail "forget wrote over another item"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" "webauthn $C4" 2>/dev/null)" = "mine" ] || fail "the item under the record's name changed"
echo "record: two passkeys recorded, again known; another household's ID, another site, a bad line and another item under the name refused"

# The second device lists them: the public keys are the ones register printed.
printf '11111111\n' | run 300 "$BIN" device webauthn list "$W/dev2" > "$W/list2.out" 2> "$W/list2.err" || fail "list on the second device: $(cat "$W/list2.err")"
grep -qx "passkey $C1 $(hx login.example.com) $(hx user-1) $(hx jo) $(hx 'Jo Doe') $P1 -" "$W/list2.out" || fail "list: $(cat "$W/list2.out")"
grep -qx "passkey $C2 $(hx bank.example.com) - - - $P2 duress" "$W/list2.out" || fail "list: $(cat "$W/list2.out")"
[ "$(wc -l < "$W/list2.out")" -eq 2 ] || fail "list: $(cat "$W/list2.out")"
grep -q "now works under the duress PIN" "$W/list2.err" || fail "list did not add the duress passkey: $(cat "$W/list2.err")"
printf '11111111\n' | run 300 "$BIN" device webauthn list "$W/dev2" 2> "$W/list2b.err" > /dev/null || fail "list again"
grep -q "now works under the duress PIN" "$W/list2b.err" && fail "the duress passkey was added twice"
echo "list: the second device sees both, with their accounts, keys and the duress flag"

# The second device signs for both; for the duress one under its duress PIN too.
CDH1=$(printf '%s' '{"type":"webauthn.get","challenge":"abc","origin":"https://login.example.com"}' | sha256sum | cut -d' ' -f1)
printf '11111111\n' | run 600 "$BIN" device webauthn assert "$W/dev2" login.example.com "$C1" "$CDH1" --uv > "$W/a1.log" 2>&1 || fail "the second device's assertion: $(tail -2 "$W/a1.log")"
verify_assert "$P1" "$W/a1.log" "$CDH1" || fail "the second device's assertion does not verify"

# Removing on the second device; the first sees it, and cannot record it again.
printf '11111111\n' | run 300 "$BIN" device webauthn forget "$W/dev2" "$C1" > "$W/fg1.log" 2>&1 || fail "forget: $(cat "$W/fg1.log")"
grep -qx "removed $C1" "$W/fg1.log" || fail "forget: $(cat "$W/fg1.log")"
printf '24682468\n' | run 300 "$BIN" device webauthn list "$W/dev" > "$W/list1.out" 2>&1 || fail "list on the first device"
grep -q "^passkey $C1 .* removed$" "$W/list1.out" || fail "the removal did not reach the first device: $(cat "$W/list1.out")"
printf '24682468\n%s %s - - - 0\n\n' "$(hx login.example.com)" "$C1" | run 300 "$BIN" device webauthn record "$W/dev" > "$W/rec4.log" 2>&1 || fail "record removed"
grep -qx "removed $C1" "$W/rec4.log" || fail "a removed passkey recorded again: $(cat "$W/rec4.log")"
# A passkey removed before any device recorded it stays removed.
printf '24682468\n' | run 300 "$BIN" device webauthn forget "$W/dev" "$C3" > "$W/fg3.log" 2>&1 || fail "forget unrecorded: $(cat "$W/fg3.log")"
printf '11111111\n%s %s - - - 0\n\n' "$(hx old.example.com)" "$C3" | run 300 "$BIN" device webauthn record "$W/dev2" > "$W/rec5.log" 2>&1 || fail "record after forget"
grep -qx "removed $C3" "$W/rec5.log" || fail "a passkey removed before it was recorded: $(cat "$W/rec5.log")"
echo "forget: a removal reaches the other device and is not undone by a later record"

# The records stay out of the vault's item list.
printf '24682468\nhunter2\n' | run 300 "$BIN" device vault put "$W/dev" mail > "$W/put.log" 2>&1 || fail "vault put"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" 2>/dev/null | sort | tr '\n' ' ')" = "mail webauthn $C4 " ] || fail "vault list shows the passkey records"

# Under the duress PIN: no list, no recording.
[ -z "$(printf '13571357\n' | run 300 "$BIN" device webauthn list "$W/dev" 2>/dev/null)" ] || fail "the duress PIN listed the passkeys"
printf '13571357\n%s %s - - - 0\n\n' "$(hx bank.example.com)" "$C2" | run 300 "$BIN" device webauthn record "$W/dev" > "$W/recd.log" 2>&1 && fail "recorded under the duress PIN"
grep -qi "wrong PIN" "$W/recd.log" && fail "recording under the duress PIN said wrong PIN"
echo "duress PIN: an empty list, recording refused (not as a wrong PIN)"

# Last (a duress sign-in opens the duress window): the second device signs
# for the duress passkey under its own duress PIN, with the same key.
printf '22223333\n' | run 600 "$BIN" device webauthn assert "$W/dev2" bank.example.com "$C2" "$CDH" > "$W/d2.log" 2>&1 || fail "the second device's duress assertion: $(tail -2 "$W/d2.log")"
verify_assert "$P2" "$W/d2.log" "$CDH" || fail "the second device's duress assertion does not verify"
echo "duress subset: the second device signs for the duress passkey under its duress PIN"
echo "PASS passkeysync_e2e"
