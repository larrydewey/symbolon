#!/usr/bin/env bash
# Security keys as a second factor end to end (SPEC 9.4): the stack of
# cli_e2e.sh with an unprotected device, and a CTAP2 authenticator written
# from the specification (tests/fido/authenticator.py) holding two keys,
# reached through SYMBOLON_FIDO_SOCKET:
#   a key is added (two touches); the profiles are then sealed under W and
#   the device opens only with an enrolled key present;
#   a backup key is added, the first removed, and the backup alone opens it;
#   refused: a key that does not hold the credential, no touch, a wrong
#   assertion signature, a wrong PIN with the key present;
#   removing the last key returns the device to the PIN alone.
set -uo pipefail
cd "$(dirname "$0")/.."
# The tests' Argon2id parameters (--fast-kdf) are refused without this.
export SYMBOLON_TEST_FAST_KDF=1
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
python3 -I -c "import fido2, cryptography" 2>/dev/null || { echo "SKIP fido_e2e: python-fido2 or cryptography missing"; exit 0; }
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; pkill -f -- "$W/" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
run() { ( ulimit -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
# Long-running servers: a heap budget, so a leak aborts the server, not the machine.
runs() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=4000; timeout "$1" "${@:2}" ); }
# The cosigner: one re-share in one process takes up to ~10 GB (memory is not
# reclaimed within a protocol session).
runc() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=16000; timeout "$1" "${@:2}" ); }
# The browser needs more address space than the cap allows: soft cap only,
# which its launcher lifts.
runb() { ( ulimit -S -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; ls -la "$W"/relay/mbox/*/ 2>/dev/null | awk '{print $5}' | sort -n | tail -3 | sed 's/^/largest mailbox message: /'; KEEP=1; exit 1; }

python3 - "$W" <<'EOF'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
for name, i in (('device', 0), ('kit', 1)):
    open(f'{sys.argv[1]}/{name}.primes', 'w').write(f"{k[i]['P']} {k[i]['Q']}\n")
# The cosigner: line 1 for key generation, line 2 for the re-share.
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
EOF

RP=$(port)
runs 3600 "$BIN" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP" > "$W/relay.log" 2>&1 & PIDS+=($!)
WS=()
for i in 1 2 3; do
  P=$(port)
  KEY=$(run 30 "$BIN" witness keygen "$W/w$i.key") || fail "witness keygen"
  runs 3600 "$BIN" witness serve "$W/w$i" "$P" "$W/w$i.key" > "$W/w$i.log" 2>&1 & WPID[$i]=$!; PIDS+=($!)
  WS+=("127.0.0.1:$P:$KEY"); WPORT[$i]=$P
  wait_port "$P" || fail "witness $i did not start"
done
wait_port "$RP" || fail "relay did not start"

COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP") || fail "cosigner new"
DEV=$(printf '24682468\n13571357\n' | run 120 "$BIN" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf) || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair"
runc 3600 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" > "$W/cosigner.log" 2>&1 & PIDS+=($!)
echo "inception (key generation with three parties; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"


# --- the authenticator --------------------------------------------------
mkdir -m 700 "$W/fido"
echo main > "$W/fido/present"; echo main > "$W/fido/target"; echo ok > "$W/fido/mode"
export SYMBOLON_FIDO_SOCKET="$W/fido/ctap.sock"
python3 -I tests/fido/authenticator.py "$SYMBOLON_FIDO_SOCKET" "$W/fido" > "$W/fido.log" 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S "$SYMBOLON_FIDO_SOCKET" ] && break; sleep 0.1; done
present() { printf '%s\n' "$@" > "$W/fido/present"; }
put() { printf '24682468\n%s\n' "$2" | run 300 "$BIN" device vault put "$W/dev" "$1" > "$W/put.log" 2>&1; }
get() { printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" "$1" 2> "$W/get.err"; }

put before secret-0 || fail "vault put before any key: $(cat "$W/put.log")"
printf '24682468\n' | run 300 "$BIN" device key add "$W/dev" main > "$W/add.log" 2>&1 || fail "key add: $(cat "$W/add.log") $(tail -3 "$W/fido/log")"
[ "$(printf '24682468\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep -v "^fills ")" = "$(printf main | od -v -An -tx1 | tr -d ' \n')" ] || fail "key list"
[ "$(printf '13571357\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep -v "^fills ")" = "$(printf main | od -v -An -tx1 | tr -d ' \n')" ] || fail "key list under the duress PIN"
run 30 "$BIN" device key list "$W/dev" > /dev/null 2>&1 && fail "the key list was shown without the PIN"
[ "$(stat -c %s "$W/dev/profile_a")" = 20765 ] && [ "$(stat -c %s "$W/dev/profile_b")" = 20765 ] && [ ! -e "$W/dev/security-keys" ] || fail "the profile files are not of format 3"
grep -q main "$W/dev/profile_a" "$W/dev/profile_b" && fail "a key's name is readable in the profile files"
[ "$(get before)" = secret-0 ] || fail "vault get with the key: $(cat "$W/get.err")"
put after secret-1 || fail "vault put with the key: $(cat "$W/put.log")"
grep -c assert "$W/fido/log" > /dev/null || fail "the key was not asked"
echo "added: the profiles are sealed under W; the vault opens with the key touched"

present other
get before > /dev/null && fail "opened with a key that does not hold the credential"
grep -q "none of the enrolled security keys is present" "$W/get.err" || fail "other key: $(cat "$W/get.err")"
present
get before > /dev/null && fail "opened with no key"
grep -q "no security key answers" "$W/get.err" || fail "no key: $(cat "$W/get.err")"
present main; echo deny > "$W/fido/mode"
get before > /dev/null && fail "opened without a touch"
grep -q "operation denied" "$W/get.err" || fail "deny: $(cat "$W/get.err")"
echo badsig > "$W/fido/mode"
get before > /dev/null && fail "opened with a wrong assertion signature"
grep -q "signature does not verify" "$W/get.err" || fail "badsig: $(cat "$W/get.err")"
echo ok > "$W/fido/mode"
printf '11111111\n' | run 300 "$BIN" device vault get "$W/dev" before > /dev/null 2>&1 && fail "opened with a wrong PIN and the key"
echo "refused: another key, no key, no touch, a wrong signature, a wrong PIN"

# Fills (SPEC 22.7): opening for a fill, the key signs over the request
# (SYMBOLON_FILL) instead of a random challenge, and the fill record keeps
# the assertion, which checks out against the key's public key.
REQ='fill login https://mail.example https://mail.example current-password,username'
printf '24682468\n' | SYMBOLON_FILL="$REQ" run 300 "$BIN" device vault list "$W/dev" > "$W/fill.log" 2>&1 || fail "a fill's vault list: $(cat "$W/fill.log")"
[ "$(grep -c '^fill ' "$W/dev/fill-record")" = 1 ] || fail "no fill record: $(cat "$W/dev/fill-record" 2>&1)"
python3 -I - "$W/dev/fill-record" "$W/fido/main.json" "$REQ" <<'PY' || fail "the fill record does not check out"
import sys, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
_, t, cred, cdh, ad, sig, req = open(sys.argv[1]).read().split("\n")[0].split(" ")
assert bytes.fromhex(req).decode() == sys.argv[3], "the request is not the one asked"
assert bytes.fromhex(cdh) == hashlib.sha256(b"symbolon v1 fill" + sys.argv[3].encode()).digest(), "the key did not sign over the request"
import json
from cryptography.hazmat.primitives import serialization
# The credential's public key, from the authenticator's own record (the
# device's list is sealed under the PIN).
pub = serialization.load_der_private_key(bytes.fromhex(json.load(open(sys.argv[2]))['creds'][cred]['priv']), None).public_key()
pub.verify(bytes.fromhex(sig), bytes.fromhex(ad) + bytes.fromhex(cdh), ec.ECDSA(hashes.SHA256()))
assert bytes.fromhex(ad)[32] & 1, "no user presence in the record"
PY
# A plain opening is no fill: nothing is recorded.
get before > /dev/null || fail "plain get: $(cat "$W/get.err")"
[ "$(grep -c '^fill ' "$W/dev/fill-record")" = 1 ] || fail "a plain opening was recorded as a fill"
echo "a fill: the key signed over the request, and the record checks out against the key"

present main backup; echo backup > "$W/fido/target"
printf '24682468\n' | run 300 "$BIN" device key add "$W/dev" backup > "$W/add2.log" 2>&1 || fail "add backup: $(cat "$W/add2.log")"
printf '24682468\n' | run 300 "$BIN" device key remove "$W/dev" main > "$W/rm.log" 2>&1 || fail "remove main: $(cat "$W/rm.log")"
present backup
[ "$(get after)" = secret-1 ] || fail "the backup key alone: $(cat "$W/get.err")"
present main
get after > /dev/null && fail "the removed key still opens it"
echo "a backup key added and the first removed: only the backup opens it"

# The move to format 3 cut short before its record (SPEC 9.4): changes are
# refused under either PIN alike; the update, run again with both PINs,
# asks each enrolled key for a touch and renews both wrap keys.
present backup
sed -i 's/ keys-v3//' "$W/dev/security-update"
printf '24682468\n' | run 300 "$BIN" device key fills "$W/dev" any > "$W/f3r.log" 2>&1 && fail "a change was taken before the update finished"
printf '13571357\n' | run 300 "$BIN" device key fills "$W/dev" any > "$W/f3d.log" 2>&1 && fail "a change was taken under the duress PIN before the update finished"
[ "$(grep -v '^Finish' "$W/f3r.log")" = "$(grep -v '^Finish' "$W/f3d.log")" ] || fail "the refusals differ: $(cat "$W/f3r.log") / $(cat "$W/f3d.log")"
grep -q "finish the security update first" "$W/f3r.log" || fail "refusal: $(cat "$W/f3r.log")"
printf '24682468\n13571357\n' | run 600 "$BIN" device security-update "$W/dev" "$W/device.primes" > "$W/f3.log" 2>&1 || fail "security-update to format 3: $(cat "$W/f3.log")"
grep -q "each under a new wrap key" "$W/f3.log" || fail "the wrap keys were not renewed: $(cat "$W/f3.log")"
grep -q " keys-v3" "$W/dev/security-update" || fail "format 3 not recorded"
[ "$(get after)" = secret-1 ] || fail "the backup key after the move: $(cat "$W/get.err")"
[ "$(printf '13571357\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep -v "^fills ")" = "$(printf backup | od -v -An -tx1 | tr -d ' \n')" ] || fail "key list under the duress PIN after the move"
echo "format 3 cut short: changes refused alike under either PIN; the update again renews the wrap keys with every key touched"
# --forget-missing-keys with the key present: nothing to forget, both renewed.
sed -i 's/ keys-v3//' "$W/dev/security-update"
printf '24682468\n13571357\n' | run 600 "$BIN" device security-update "$W/dev" "$W/device.primes" --forget-missing-keys > "$W/f3f.log" 2>&1 || fail "security-update --forget-missing-keys: $(cat "$W/f3f.log")"
grep -q "each under a new wrap key" "$W/f3f.log" || fail "forget: $(cat "$W/f3f.log")"
grep -q "no longer enrolled" "$W/f3f.log" && fail "a present key was forgotten: $(cat "$W/f3f.log")"
[ "$(get after)" = secret-1 ] || fail "the backup key after --forget-missing-keys: $(cat "$W/get.err")"
echo "--forget-missing-keys with every key present forgets none"

present backup
printf '24682468\n' | run 300 "$BIN" device key remove "$W/dev" backup > "$W/rm2.log" 2>&1 || fail "remove the last key: $(cat "$W/rm2.log")"
[ -z "$(printf '24682468\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep -v "^fills ")" ] || fail "the list is not empty after the last key"
present
[ "$(get after)" = secret-1 ] || fail "PIN alone after removing every key: $(cat "$W/get.err")"
echo "the last key removed: the PIN alone opens the device again"
# "keys" (SPEC 22.7 item 2): with no key enrolled, a fill is refused before
# the PIN is asked; a plain opening still works; "any" lets fills through.
printf '24682468\n' | run 300 "$BIN" device key fills "$W/dev" keys > "$W/pol.log" 2>&1 || fail "key fills keys: $(cat "$W/pol.log")"
grep -q "fills nothing until one is" "$W/pol.log" || fail "policy message: $(cat "$W/pol.log")"
printf '24682468\n' | SYMBOLON_FILL="$REQ" run 300 "$BIN" device vault list "$W/dev" > "$W/pfill.log" 2>&1 && fail "a fill without a key went through under keys"
grep -q "fills only with a security key" "$W/pfill.log" || fail "policy refusal: $(cat "$W/pfill.log")"
[ "$(get after)" = secret-1 ] || fail "a plain opening under keys: $(cat "$W/get.err")"
printf '11111111\n' | run 300 "$BIN" device key fills "$W/dev" any > /dev/null 2>&1 && fail "the policy changed with a wrong PIN"
printf '24682468\n' | run 300 "$BIN" device key fills "$W/dev" any > /dev/null 2>&1 || fail "key fills any"
printf '24682468\n' | SYMBOLON_FILL="$REQ" run 300 "$BIN" device vault list "$W/dev" > /dev/null 2>&1 || fail "a fill under any"
# Under the duress PIN the change is acted: its list shows it, the file
# (the real profile's policy) stays byte for byte.
POL=$(od -An -tx1 "$W/dev/fill-policy")
printf '13571357\n' | run 300 "$BIN" device key fills "$W/dev" keys > /dev/null 2>&1 || fail "key fills keys under the duress PIN"
[ "$(od -An -tx1 "$W/dev/fill-policy")" = "$POL" ] || fail "the duress PIN changed the device's fill policy"
[ "$(printf '13571357\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep '^fills ')" = "fills keys" ] || fail "the duress change does not show"
[ "$(printf '24682468\n' | run 30 "$BIN" device key list "$W/dev" --pin | grep '^fills ')" = "fills any" ] || fail "the real profile's policy changed"
echo "fills need a key when set so (refused with none enrolled); a wrong PIN changes nothing; a duress change shows there only"
echo "PASS fido_e2e"
