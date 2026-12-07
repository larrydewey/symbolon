#!/usr/bin/env bash
# The command-line agent end to end on loopback: a relay, three witnesses
# and a cosigner as processes; a device (unprotected profile, fast KDF) set
# up, paired and taken through inception with Paillier primes from the
# Resid CGGMP oracle's fixtures; a credential registered and used; the
# signature checked by Python's cryptography (OpenSSL) under the public key
# the agent printed. Also: a wrong PIN and a credential ID presented for
# another relying party are refused.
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
# Long-running servers: a heap budget, so a leak aborts the server, not the machine.
runs() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=4000; timeout "$1" "${@:2}" ); }
# The cosigner: one re-share in one process takes up to ~10 GB (memory is not
# reclaimed within a protocol session).
runc() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=16000; timeout "$1" "${@:2}" ); }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; ls -la "$W"/relay/mbox/*/ 2>/dev/null | awk '{print $5}' | sort -n | tail -3 | sed 's/^/largest mailbox message: /'; KEEP=1; exit 1; }

python3 - "$W" <<'EOF'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
for name, i in (('device', 0), ('kit', 1), ('devrs', 3), ('dev2', 5), ('dev3', 3)):
    open(f'{sys.argv[1]}/{name}.primes', 'w').write(f"{k[i]['P']} {k[i]['Q']}\n")
# The cosigner: line 1 for key generation, line 2 for the re-share.
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
EOF

# TLS=1: the relay and the witnesses serve HTTPS with a certificate for
# 127.0.0.1 from a test CA; the device and the cosigner trust that CA.
SERVE_TLS=(); CA=()
if [ -n "${TLS:-}" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=symbolon-test-ca \
    -keyout "$W/ca.key" -out "$W/ca.pem" >/dev/null 2>&1 || fail "test CA"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=127.0.0.1 -keyout "$W/srv.key" -out "$W/srv.csr" >/dev/null 2>&1 || fail "server key"
  printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > "$W/srv.ext"
  openssl x509 -req -in "$W/srv.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -days 2 -extfile "$W/srv.ext" -out "$W/srv.pem" >/dev/null 2>&1 || fail "server cert"
  cat "$W/srv.pem" "$W/ca.pem" > "$W/chain.pem"
  SERVE_TLS=(--tls "$W/chain.pem" "$W/srv.key"); CA=(--ca "$W/ca.pem")
fi

RP=$(port)
runs 3600 "$BIN" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP" "${SERVE_TLS[@]}" "${CA[@]}" ${RELAY_STORE:+--store "$RELAY_STORE"} > "$W/relay.log" 2>&1 & PIDS+=($!)
WS=()
for i in 1 2 3; do
  P=$(port)
  KEY=$(run 30 "$BIN" witness keygen "$W/w$i.key") || fail "witness keygen"
  runs 3600 "$BIN" witness serve "$W/w$i" "$P" "$W/w$i.key" "${SERVE_TLS[@]}" > "$W/w$i.log" 2>&1 & WPID[$i]=$!; PIDS+=($!)
  WS+=("127.0.0.1:$P:$KEY"); WPORT[$i]=$P
  wait_port "$P" || fail "witness $i did not start"
done
wait_port "$RP" || fail "relay did not start"

# SEAL=1: the cosigner's keys sealed at rest to a passphrase (C-8,
# agent/cosseal.resid); without, and with no TPM here, they stay in the
# clear and the cosigner says so.
COSSEAL=(); COSSERVE=()
if [ -n "${SEAL:-}" ]; then
  printf 'correct horse battery staple\n' > "$W/cos.pass"
  COSSEAL=(--seal passphrase --passphrase-file "$W/cos.pass" --fast-kdf); COSSERVE=(--passphrase-file "$W/cos.pass")
fi
COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP" "${CA[@]}" "${COSSEAL[@]}" 2> "$W/cosnew.err") || fail "cosigner new: $(cat "$W/cosnew.err")"
if [ -n "${SEAL:-}" ]; then
  run 30 "$BIN" cosigner status "$W/cos" | grep '"sealed": true, "seal": "passphrase"' > /dev/null || fail "cosigner status: not sealed"
  head -c 8 "$W/cos/root" | grep -q SYMBSEA2 || fail "the cosigner's root key is not sealed"
elif [ ! -w /dev/tpmrm0 ]; then
  grep -q 'in the clear' "$W/cosnew.err" || fail "no warning for a cosigner in the clear"
  run 30 "$BIN" cosigner status "$W/cos" | grep '"sealed": false' > /dev/null || fail "cosigner status: sealed?"
fi
# The tests' Argon2id parameters and short PINs are refused (D-7).
printf '24682468\n\n' | env -u SYMBOLON_TEST_FAST_KDF "$BIN" device new "$W/devfast" 127.0.0.1 "$RP" --unprotected --fast-kdf > "$W/fast.log" 2>&1 && fail "--fast-kdf was taken without SYMBOLON_TEST_FAST_KDF=1"
grep -q "for tests only" "$W/fast.log" && [ ! -e "$W/devfast/config.cbor" ] || fail "--fast-kdf refusal: $(cat "$W/fast.log")"
printf 'correct horse battery staple\n' > "$W/cosfast.pass"
env -u SYMBOLON_TEST_FAST_KDF "$BIN" cosigner new "$W/cosfast" 127.0.0.1 "$RP" --seal passphrase --passphrase-file "$W/cosfast.pass" --fast-kdf > "$W/cosfast.log" 2>&1 && fail "cosigner --fast-kdf was taken without SYMBOLON_TEST_FAST_KDF=1"
grep -q "for tests only" "$W/cosfast.log" && [ ! -e "$W/cosfast/root" ] || fail "cosigner --fast-kdf refusal: $(cat "$W/cosfast.log")"
printf '1234567\n\n' | run 120 "$BIN" device new "$W/devshort" 127.0.0.1 "$RP" --unprotected --fast-kdf > "$W/short.log" 2>&1 && fail "a 7-character PIN was taken"
grep -q "at least 8 characters" "$W/short.log" || fail "short PIN refusal: $(cat "$W/short.log")"
DEV=$(printf '24682468\n13571357\n' | run 120 "$BIN" device new "$W/dev" 127.0.0.1 "$RP" --unprotected --fast-kdf "${CA[@]}") || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" "${COSSERVE[@]}" || fail "cosigner pair"
runc 3600 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" "${COSSERVE[@]}" > "$W/cosigner.log" 2>&1 & PIDS+=($!)

echo "inception (key generation with three parties; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"
grep -q '^log ' "$W/init.log" || fail "no log id printed"
grep -q 'RECOVERY KIT' "$W/init.log" || fail "no kit printed"
if [ -n "${SEAL:-}" ]; then
  for f in root cg-1.cfg; do head -c 8 "$W/cos/$f" | grep -q SYMBSEA2 || fail "the cosigner's $f is not sealed"; done
fi
run 120 "$BIN" device status "$W/dev" > "$W/status.log" 2>&1 || fail "status"
grep -q 'head sequence 0 epoch 1 parties 3 threshold 2' "$W/status.log" || fail "status: $(cat "$W/status.log")"
# The inception dealt the vault OPRF key (SPEC 18.10.1); its public key C_0
# stays the same through every re-share and the recovery below.
C0=$(sed -n 's/^protected on //p' "$W/status.log")
[ -n "$C0" ] || fail "the inception has no vault OPRF key: $(cat "$W/status.log")"

printf '24682468\n' | run 300 "$BIN" device register "$W/dev" login.example.com > "$W/reg.log" 2>&1 || fail "register"
CID=$(awk '/^credential-id/ {print $2}' "$W/reg.log"); PUB=$(awk '/^public-key/ {print $2}' "$W/reg.log")
[ ${#CID} -eq 64 ] && [ ${#PUB} -eq 130 ] || fail "register output"
MSG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"authenticatorData||clientDataHash").hexdigest())')

printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/sign.log" 2>&1 || fail "sign"
SIG=$(tail -1 "$W/sign.log")
python3 - "$PUB" "$MSG" "$SIG" <<'EOF' || fail "signature does not verify in OpenSSL"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
k = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
k.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
print("signature verifies under the credential's key (OpenSSL)")
EOF
# WebAuthn (SPEC 10.4): a registration and an assertion as a site sees
# them, checked with python-fido2: attestation "none", the RP ID hash,
# truthful flags, the credential's COSE key, and an ES256 signature over
# authenticatorData || clientDataHash.
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" webauthn.example.com --uv > "$W/wareg.log" 2>&1 || fail "webauthn register: $(cat "$W/wareg.log")"
WCID=$(awk '/^credential-id/ {print $2}' "$W/wareg.log")
CDH=$(printf '%s' '{"type":"webauthn.get","challenge":"abc","origin":"https://webauthn.example.com"}' | sha256sum | cut -d' ' -f1)
printf '24682468\n' | run 600 "$BIN" device webauthn assert "$W/dev" webauthn.example.com "$WCID" "$CDH" --uv > "$W/waget.log" 2>&1 || fail "webauthn assert: $(tail -2 "$W/waget.log")"
printf '24682468\n' | run 600 "$BIN" device webauthn assert "$W/dev" evil.example.net "$WCID" "$CDH" > "$W/waevil.log" 2>&1 && fail "a WebAuthn assertion for another RP"
python3 - "$W/wareg.log" "$W/waget.log" "$CDH" <<'PY' || fail "WebAuthn responses do not verify (python-fido2)"
import hashlib, sys
from fido2.webauthn import AttestationObject, AuthenticatorData
from fido2.cose import CoseKey
f = lambda path, k: next(l.split()[1] for l in open(path) if l.startswith(k + " "))
reg, get, cdh = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
ao = AttestationObject(bytes.fromhex(f(reg, "attestation-object")))
ad = ao.auth_data
assert ao.fmt == "none" and ao.att_stmt == {}, ao.fmt
assert ad.rp_id_hash == hashlib.sha256(b"webauthn.example.com").digest()
F = AuthenticatorData.FLAG
assert ad.flags & F.UP and ad.flags & F.UV and ad.flags & F.BE and ad.flags & F.BS and ad.flags & F.AT, ad.flags
assert ad.counter == 0
cd = ad.credential_data
assert cd.credential_id.hex() == f(reg, "credential-id")
assert bytes(cd.aaguid).hex() == "5e7b0c1f4a2d4c8e9b316a0d2f87c4e1"
pub = bytes.fromhex(f(reg, "public-key"))
assert cd.public_key[-2] == pub[1:33] and cd.public_key[-3] == pub[33:65] and cd.public_key[3] == -7
gad = AuthenticatorData(bytes.fromhex(f(get, "authenticator-data")))
assert gad.rp_id_hash == ad.rp_id_hash and gad.flags & F.UP and gad.flags & F.UV and not gad.flags & F.AT
CoseKey.parse(dict(cd.public_key)).verify(bytes(gad) + cdh, bytes.fromhex(f(get, "signature-der")))
print("WebAuthn: attestation and assertion verify (python-fido2)")
PY

# Duress (SPEC 9.2, 14): a credential in the duress subset signs under the
# duress PIN; one outside it cannot; while the duress window is open the
# cosigner refuses authority requests (an enrollment) as if unreachable;
# the window ends by witness time.
printf '24682468\n' | run 300 "$BIN" device register "$W/dev" login2.example.com --duress > "$W/reg2.log" 2>&1 || fail "register --duress"
CID2=$(awk '/^credential-id/ {print $2}' "$W/reg2.log"); PUB2=$(awk '/^public-key/ {print $2}' "$W/reg2.log")
MSGD=$(python3 -c 'import hashlib; print(hashlib.sha256(b"under duress").hexdigest())')
printf '13571357\n' | run 600 "$BIN" device sign "$W/dev" login2.example.com "$CID2" "$MSGD" > "$W/dsign.log" 2>&1 || fail "duress sign: $(tail -2 "$W/dsign.log")"
python3 - "$PUB2" "$MSGD" "$(tail -1 "$W/dsign.log")" <<'PY' || fail "the duress signature does not verify"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
PY
printf '13571357\n' | run 300 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/dsign2.log" 2>&1 && fail "the duress profile signed outside its subset"
grep -q 'not for this relying party' "$W/dsign2.log" || fail "outside the subset: $(cat "$W/dsign2.log")"
DEVX=$(printf '44444444\n\n' | run 120 "$BIN" device new "$W/devx" 127.0.0.1 "$RP" --unprotected --fast-kdf "${CA[@]}") || fail "device new (throwaway)"
printf '24682468\n' | run 600 "$BIN" device enroll "$W/dev" "$DEVX" "$W/devrs.primes" > "$W/denroll.log" 2>&1 && fail "an enrollment ran during duress"
grep -q 'unreachable' "$W/denroll.log" || fail "enrollment during duress: $(tail -2 "$W/denroll.log")"
for i in 1 2 3; do
  pkill -f -- "witness (serve|child) $W/w$i " 2>/dev/null
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/${WPORT[$i]}") 2>/dev/null || break; sleep 0.1; done
  runs 3600 "$BIN" witness serve "$W/w$i" "${WPORT[$i]}" "$W/w$i.key" 4000 "${SERVE_TLS[@]}" > "$W/w$i-duress.log" 2>&1 & PIDS+=($!)
  wait_port "${WPORT[$i]}" || fail "witness $i did not restart"
done
echo "duress: the subset signs (OpenSSL), nothing else does, authority refused as an outage, window ended by witness time"
printf '9999\n' | run 300 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/badpin.log" 2>&1 && fail "a wrong PIN signed"
grep -q 'wrong PIN' "$W/badpin.log" || fail "wrong PIN: $(cat "$W/badpin.log")"
printf '24682468\n' | run 300 "$BIN" device sign "$W/dev" evil.example.net "$CID" "$MSG" > "$W/otherrp.log" 2>&1 && fail "another RP's request signed"
grep -q 'not for this relying party' "$W/otherrp.log" || fail "other RP: $(cat "$W/otherrp.log")"
# The vault (SPEC 18): put, get, overwrite, list; tampering and rollback at
# the relay are refused.
LOG=$(awk '/^log / {print $2}' "$W/init.log")
# The vault as the relay stores it, read through the relay itself; written
# back into the relay's file store, standing for a relay that tampers (the
# relay itself takes a vault state only above the version it holds, so
# a stale or same-version state cannot be written through it).
RURL="$([ -n "${TLS:-}" ] && echo https || echo http)://127.0.0.1:$RP/blob/vault-$LOG"
getb() { curl -sS ${TLS:+--cacert "$W/ca.pem"} -o "$1" "$RURL"; }
putb() { cp "$1" "$W/relay/blob/vault-$LOG"; }
printf '24682468\nhunter2\n' | run 300 "$BIN" device vault put "$W/dev" mail > "$W/v1.log" 2>&1 || fail "vault put"
getb "$W/vault.v1"
printf '24682468\nc0rrect-horse\n' | run 300 "$BIN" device vault put "$W/dev" mail > "$W/v2.log" 2>&1 || fail "vault overwrite"
printf '24682468\ns3cret\n' | run 300 "$BIN" device vault put "$W/dev" bank > "$W/v3.log" 2>&1 || fail "vault put 2"
grep -q 'vault version 3, 2 items' "$W/v3.log" || fail "vault versions: $(cat "$W/v3.log")"
# Through the relay, a state not above the stored version is refused (R3D-2).
[ "$(curl -sS ${TLS:+--cacert "$W/ca.pem"} -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cut -d' ' -f1 "$W/dev/relay.token")" -X PUT --data-binary @"$W/vault.v1" "$RURL")" = 409 ] || fail "the relay took an older vault state"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" mail 2>&1)" = "c0rrect-horse" ] || fail "vault get"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" 2>&1 | sort | tr '\n' ' ')" = "bank mail " ] || fail "vault list"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" --kinds 2>&1 | sort | tr '\n' ' ')" = "secret bank secret mail " ] || fail "vault list --kinds"
if [ -z "${RELAY_STORE:-}" ]; then
getb "$W/vault.good"
cp "$W/vault.good" "$W/vault.bad"
python3 - "$W/vault.bad" <<'PY'
import sys
b = bytearray(open(sys.argv[1], 'rb').read()); b[len(b) // 2] ^= 1; open(sys.argv[1], 'wb').write(b)
PY
putb "$W/vault.bad"
# A state that does not verify is never accepted: reading falls back to
# this device's copy and says why; changing refuses.
printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" mail > "$W/vt.log" 2> "$W/vt.err" || fail "the local copy after tampering: $(cat "$W/vt.err")"
[ "$(cat "$W/vt.log")" = "c0rrect-horse" ] && grep -q 'local copy:' "$W/vt.err" || fail "a tampered vault was read: $(cat "$W/vt.log" "$W/vt.err")"
printf '24682468\nx\n' | run 300 "$BIN" device vault put "$W/dev" other > "$W/vtp.log" 2>&1 && fail "a change was made over a tampered vault"
putb "$W/vault.v1"
printf '24682468\n' | run 300 "$BIN" device vault get "$W/dev" mail > "$W/vr.log" 2>&1 || fail "the local copy after rollback"
grep -q 'local copy: .*backwards' "$W/vr.log" && grep -q '^c0rrect-horse$' "$W/vr.log" || fail "rollback: $(cat "$W/vr.log")"
putb "$W/vault.good"
echo "vault: put/get/list, tampering and rollback refused (reads use the device's verified copy)"
else
echo "vault: put/get/list (tampering and rollback need the file store: RELAY_STORE is set)"
fi
# Typed items (SPEC 18.2): set, list --long, show, delete; bad input refused.
hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
printf '24682468\nnumber %s\nexpiry %s\ncvv %s\n' "$(hx 4111111111111111)" "$(hx 12/30)" "$(hx 123)" | run 300 "$BIN" device vault set "$W/dev" "my visa" card > "$W/card.log" 2>&1 || fail "vault set card: $(cat "$W/card.log")"
printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" --long > "$W/long.log" 2>&1 || fail "vault list --long"
grep -qx "card $(hx 'my visa') $(hx 1111) -" "$W/long.log" && grep -qx "secret $(hx bank) - -" "$W/long.log" || fail "vault list --long: $(cat "$W/long.log")"
printf '24682468\n' | run 300 "$BIN" device vault show "$W/dev" "my visa" > "$W/show.log" 2>&1 || fail "vault show"
grep -qx "type $(hx card)" "$W/show.log" && grep -qx "number $(hx 4111111111111111)" "$W/show.log" && grep -qx "cvv $(hx 123)" "$W/show.log" || fail "vault show: $(cat "$W/show.log")"
# One-time codes (SPEC 18.7): the agent's code for a login's otpauth key
# matches one computed apart from it; only the code leaves, never the key.
OTP='otpauth://totp/Ex:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Ex'
printf '24682468\norigin %s\nusername %s\ncurrent %s\ntotp %s\n' "$(hx https://ex.example)" "$(hx alice)" "$(hx pw-1)" "$(hx "$OTP")" | run 300 "$BIN" device vault set "$W/dev" ex login > "$W/otpset.log" 2>&1 || fail "vault set login with totp: $(cat "$W/otpset.log")"
printf '24682468\n' | run 300 "$BIN" device vault code "$W/dev" ex > "$W/code.log" 2>&1 || fail "vault code: $(cat "$W/code.log")"
# The agent ran first: its step is Python's, or the one before it.
WANT=$(python3 -I -c 'import hmac,hashlib,struct,time,base64
k=base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); n=int(time.time())//30
def c(t):
    h=hmac.new(k,struct.pack(">Q",t),hashlib.sha1).digest(); o=h[-1]&15
    return "%06d" % ((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000)
print(c(n), c(n-1))')
GOT=$(awk '{print $2}' "$W/code.log")
case " $WANT " in *" $GOT "*) ;; *) fail "vault code: got $GOT, want one of $WANT ($(cat "$W/code.log"))" ;; esac
grep -q '^code [0-9]\{6\} 30 [0-9]*$' "$W/code.log" || fail "vault code output: $(cat "$W/code.log")"
grep -qi "GEZDGNBV" "$W/code.log" && fail "vault code printed the key"
printf '24682468\n' | run 300 "$BIN" device vault code "$W/dev" "my visa" > "$W/nocode.log" 2>&1 && fail "a card gave a code"
grep -q "no one-time code key" "$W/nocode.log" || fail "no key: $(cat "$W/nocode.log")"
# For a fill, show gives only what a fill uses, the code instead of its key.
printf '24682468\n' | SYMBOLON_FILL='fill login https://ex.example https://ex.example current-password,one-time-code,username' \
    run 300 "$BIN" device vault show "$W/dev" ex > "$W/fillshow.log" 2>&1 || fail "vault show for a fill: $(cat "$W/fillshow.log")"
grep -q "^current $(hx pw-1)$" "$W/fillshow.log" && grep -q "^username $(hx alice)$" "$W/fillshow.log" || fail "fill show: $(cat "$W/fillshow.log")"
grep -q '^otp \(3[0-9]\)\{6\}$' "$W/fillshow.log" || fail "fill show gave no code: $(cat "$W/fillshow.log")"
grep -q '^totp ' "$W/fillshow.log" && fail "fill show gave the one-time code key"
printf '24682468\n' | run 300 "$BIN" device vault show "$W/dev" ex | grep '^totp ' > /dev/null || fail "plain show lost the key (the editor needs it)"
# A login's linked apps (SPEC 22.6 item 8) are a fifth column of list --long,
# and a fill's show does not give them.
printf '24682468\norigin %s\nusername %s\ncurrent %s\napps %s\n' "$(hx https://ex.example)" "$(hx alice)" "$(hx pw-1)" "$(hx "com.example.app abab")" | run 300 "$BIN" device vault set "$W/dev" ex login > /dev/null 2>&1 || fail "vault set with apps"
printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" --long | grep "^login $(hx ex) $(hx https://ex.example) - $(hx "com.example.app abab")$" > /dev/null || fail "list --long without the apps column"
printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" --long | awk -v ex="$(hx ex)" 'NF != 4 && $2 != ex {bad = 1} END {exit bad}' || fail "an item with no apps grew a column"
printf '24682468\n' | run 300 "$BIN" device vault delete "$W/dev" ex > "$W/otpdel.log" 2>&1 || fail "vault delete ex: $(cat "$W/otpdel.log")"
echo "one-time code: $GOT, as computed apart; a card has none"
printf '24682468\nexpiry %s\n' "$(hx 12/30)" | run 300 "$BIN" device vault set "$W/dev" nonum card > "$W/bad1.log" 2>&1 && fail "a card without a number was stored"
printf '24682468\nBad-Name %s\n' "$(hx x)" | run 300 "$BIN" device vault set "$W/dev" bad note > "$W/bad2.log" 2>&1 && fail "a bad field name was stored"
printf '24682468\ntext zz\n' | run 300 "$BIN" device vault set "$W/dev" bad note > "$W/bad3.log" 2>&1 && fail "a non-hex value was stored"
printf '24682468\ntext %s\n' "$(hx hi)" | run 300 "$BIN" device vault set "$W/dev" bad spaceship > "$W/bad4.log" 2>&1 && fail "an unknown type was stored"
printf '24682468\n' | run 300 "$BIN" device vault delete "$W/dev" "my visa" > "$W/del.log" 2>&1 || fail "vault delete: $(cat "$W/del.log")"
[ "$(printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" 2>&1 | sort | tr '\n' ' ')" = "bank mail " ] || fail "vault list after delete"
printf '24682468\n' | run 300 "$BIN" device vault delete "$W/dev" "my visa" > "$W/del2.log" 2>&1 && fail "deleted a missing item"
echo "vault: typed items set, listed, shown and deleted; bad input refused"
# Importing (SPEC 18.9): a Bitwarden JSON export and a LastPass CSV, each
# as one new vault version; fields mapped, folders kept, clashing names
# numbered; a password-protected export and a stranger's CSV refused.
FX=tests/fixtures/import
field() { # field NAME FIELD: the field's text, from `vault show`
    printf '24682468\n' | run 300 "$BIN" device vault show "$W/dev" "$1" 2>/dev/null | python3 -c "
import sys
for l in sys.stdin:
    p = l.split()
    if p and p[0] == sys.argv[1]: print(bytes.fromhex(p[1] if len(p) > 1 else '').decode(), end='')" "$2"
}
run 60 "$BIN" device vault import "$W/dev" $FX/bitwarden.json --dry-run > "$W/imd.log" 2>&1 || fail "import dry run: $(cat "$W/imd.log")"
grep -qx "total 10" "$W/imd.log" && grep -qx "item login $(hx 'GitHub (2)') -" "$W/imd.log" && grep -qx "item card $(hx 'Visa 💳') $(hx Banking)" "$W/imd.log" \
  && grep -qx "item passkey $(hx 'GitHub passkey (octo)') -" "$W/imd.log" && grep -q "^skip $(hx 'github.com passkey (octo-ed)') " "$W/imd.log" || fail "import dry run: $(cat "$W/imd.log")"
printf '24682468\n' | run 600 "$BIN" device vault import "$W/dev" $FX/bitwarden.json > "$W/imp.log" 2>&1 || fail "import bitwarden: $(cat "$W/imp.log")"
grep -qx "total 10" "$W/imp.log" && grep -qx "warn $(hx '1 passkey came across as Synced passkeys: each signs on this device alone, without your cosigner. Make a Symbolon passkey at each of those sites, then delete the imported one')" "$W/imp.log" || fail "import bitwarden: $(cat "$W/imp.log")"
CA_NAME='Crédit Agricole – compte'
[ "$(field "$CA_NAME" origin)" = "https://www.credit-agricole.fr" ] && [ "$(field "$CA_NAME" current)" = 'S3crét "quoted" pass' ] \
  && [ "$(field "$CA_NAME" folder)" = Banking ] && [ "$(field "$CA_NAME" totp)" = "otpauth://totp/CA:marie?secret=JBSWY3DPEHPK3PXP" ] \
  && [ "$(field "$CA_NAME" custom_0)" = "$(printf 'Security question\0371\037Blue')" ] \
  && [ "$(field "$CA_NAME" custom_3)" = "$(printf 'Website\0370\037https://www.credit-agricole.fr/particulier/acceder.html')" ] \
  && [ "$(field "$CA_NAME" custom_4)" = "$(printf 'Website\0370\037androidapp://fr.ca.app')" ] || fail "imported login: $(printf '24682468\n' | "$BIN" device vault show "$W/dev" "$CA_NAME" 2>&1)"
[ "$(field 'Visa 💳' number)" = 4111111111111111 ] && [ "$(field 'Visa 💳' expiry)" = 03/29 ] && [ "$(field 'Visa 💳' cvv)" = 123 ] || fail "imported card"
[ "$(field Me full_name)" = "Dr Marie Curie" ] && [ "$(field Me address)" = "$(printf '1 Rue de la Paix\nParis 75002\nFR')" ] && [ "$(field Me document)" = X1234567 ] || fail "imported identity"
[ "$(field 'Laptop key' type)" = secret ] && [ "$(field portal.acme.example folder)" = "Work/Clients" ] && [ "$(field 'GitHub (2)' current)" = pw2 ] || fail "imported key, folder or renamed login"
# The export's passkey came across as a Synced passkey (SPEC 5.2, 22.3): kept
# with its key, marked to migrate; it signs a WebAuthn assertion on this
# device alone, under the key the export held (checked with python-fido2),
# for its own site only, and not under the duress PIN.
SPK='GitHub passkey (octo)'
SPUB=046903267335530bebdbccf480b132e7809cbc768812a515ab374e4ea66f504fa2400bc42e4a819d1fc27c7d0e79b9cfee56457c98a6412e7dd976382799589c5e
SCID=3f2a9c1e7b4d4e8a9c0f1d2e3f4a5b6c
[ "$(field "$SPK" type)" = passkey ] && [ "$(field "$SPK" profile)" = synced ] && [ "$(field "$SPK" migrate)" = 1 ] && [ "$(field "$SPK" public_key)" = $SPUB ] \
  && [ "$(field "$SPK" credential_id)" = $SCID ] && [ -n "$(field "$SPK" imported)" ] || fail "imported passkey: $(printf '24682468\n' | "$BIN" device vault show "$W/dev" "$SPK" 2>&1)"
printf '24682468\n' | run 300 "$BIN" device webauthn synced "$W/dev" > "$W/synced.log" 2>&1 || fail "webauthn synced: $(cat "$W/synced.log")"
grep -qx "passkey $SCID $(hx github.com) $(hx octo-user-handle) $(hx octo) $(hx 'The Octocat') $SPUB -" "$W/synced.log" || fail "webauthn synced: $(cat "$W/synced.log")"
SCDH=$(printf '%s' '{"type":"webauthn.get","challenge":"xyz","origin":"https://github.com"}' | sha256sum | cut -d' ' -f1)
printf '24682468\n' | run 300 "$BIN" device webauthn assert "$W/dev" github.com $SCID "$SCDH" --uv > "$W/sget.log" 2>&1 || fail "synced assert: $(cat "$W/sget.log")"
python3 - "$W/sget.log" "$SCDH" "$SPUB" <<'PY' || fail "synced assertion does not verify (python-fido2): $(cat "$W/sget.log")"
import hashlib, sys
from fido2.webauthn import AuthenticatorData
from fido2.cose import ES256
from cryptography.hazmat.primitives.asymmetric import ec
f = lambda k: next(l.split()[1] for l in open(sys.argv[1]) if l.startswith(k + " "))
assert f("profile") == "synced" and bytes.fromhex(f("user-handle")) == b"octo-user-handle"
ad = AuthenticatorData(bytes.fromhex(f("authenticator-data")))
F = AuthenticatorData.FLAG
assert ad.rp_id_hash == hashlib.sha256(b"github.com").digest() and ad.flags & F.UP and ad.flags & F.UV and ad.flags & F.BE and ad.flags & F.BS and ad.counter == 0
ES256.from_cryptography_key(ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(sys.argv[3]))).verify(bytes(ad) + bytes.fromhex(sys.argv[2]), bytes.fromhex(f("signature-der")))
print("Synced passkey: assertion verifies under the imported key (python-fido2)")
PY
printf '24682468\n' | run 300 "$BIN" device webauthn assert "$W/dev" evil.example.net $SCID "$SCDH" > "$W/sevil.log" 2>&1 && fail "a Synced passkey signed for another RP"
grep -q "A-12" "$W/sevil.log" || fail "synced assert for another RP: $(cat "$W/sevil.log")"
printf '13571357\n' | run 600 "$BIN" device webauthn assert "$W/dev" github.com $SCID "$SCDH" > "$W/sdur.log" 2>&1 && fail "a Synced passkey signed under the duress PIN"
# Migrating it (SPEC 22.3 step 4, 26.5): not retired while nothing replaces
# it; a Symbolon passkey registered at the same site replaces it (not one
# for another site); the imported one still signs and says what replaced
# it; the new one signs with the cosigner; then the imported one is retired.
printf '24682468\n' | run 300 "$BIN" device webauthn retire "$W/dev" $SCID > "$W/sret0.log" 2>&1 && fail "retired an imported passkey nothing replaced"
grep -q "nothing replaces" "$W/sret0.log" || fail "retire before replacing: $(cat "$W/sret0.log")"
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" gitlab.com --replaces $SCID > "$W/srep0.log" 2>&1 && fail "replaced a passkey of another site"
grep -q "not gitlab.com" "$W/srep0.log" && ! grep -q "^credential-id" "$W/srep0.log" || fail "replace for another site: $(cat "$W/srep0.log")"
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" github.com --uv --replaces $SCID > "$W/srep.log" 2>&1 || fail "register --replaces: $(cat "$W/srep.log")"
NCID=$(awk '/^credential-id/ {print $2}' "$W/srep.log")
[ ${#NCID} -eq 64 ] && grep -qx "replaces-recorded $NCID" "$W/srep.log" || fail "register --replaces: $(cat "$W/srep.log")"
[ "$(field "$SPK" replaced_by)" = "$NCID" ] && [ "$(field "$SPK" migrate)" = registered ] || fail "replacement not recorded"
printf '24682468\n' | run 300 "$BIN" device webauthn synced "$W/dev" 2>&1 | grep "^passkey $SCID .* $NCID$" > /dev/null || fail "synced list does not show the replacement"
printf '24682468\n' | run 300 "$BIN" device webauthn assert "$W/dev" github.com $SCID "$SCDH" > "$W/sget2.log" 2>&1 || fail "the replaced passkey no longer signs: $(cat "$W/sget2.log")"
grep -qx "replaced-by $NCID" "$W/sget2.log" || fail "assert does not say what replaced it: $(cat "$W/sget2.log")"
printf '24682468\n' | run 600 "$BIN" device webauthn assert "$W/dev" github.com $NCID "$SCDH" --uv > "$W/nget.log" 2>&1 || fail "the new passkey does not sign: $(tail -2 "$W/nget.log")"
grep -q "^signature-der " "$W/nget.log" && ! grep -q "^profile synced" "$W/nget.log" || fail "the new passkey: $(cat "$W/nget.log")"
printf '24682468\n' | run 300 "$BIN" device webauthn retire "$W/dev" $SCID > "$W/sret.log" 2>&1 || fail "retire: $(cat "$W/sret.log")"
grep -qx "retired $(hx github.com)" "$W/sret.log" && grep -q "^note " "$W/sret.log" || fail "retire: $(cat "$W/sret.log")"
[ -z "$(printf '24682468\n' | run 300 "$BIN" device webauthn synced "$W/dev" 2>/dev/null)" ] || fail "a retired passkey is still listed"
printf '24682468\n' | run 300 "$BIN" device webauthn assert "$W/dev" github.com $SCID "$SCDH" > /dev/null 2>&1 && fail "a retired passkey signed"
echo "Synced passkey: replaced by a Symbolon passkey at its site, then retired"
printf '24682468\n' | run 600 "$BIN" device vault import "$W/dev" $FX/lastpass.csv > "$W/iml.log" 2>&1 || fail "import lastpass: $(cat "$W/iml.log")"
grep -qx "total 8" "$W/iml.log" || fail "import lastpass: $(cat "$W/iml.log")"
[ "$(field Mastercard expiry)" = 01/28 ] && [ "$(field Mastercard notes)" = "$(printf 'Line one\nLine two')" ] && [ "$(field Mastercard folder)" = Finance/Cards ] \
  && [ "$(field Checking routing)" = 021000021 ] && [ "$(field 'Home address' phone)" = 5551234567 ] && [ "$(field 'Home Wi-Fi' ssid)" = HomeNet ] || fail "imported LastPass notes"
printf '24682468\n' | run 600 "$BIN" device vault import "$W/dev" $FX/1password.csv > /dev/null 2>&1 || fail "import 1password"
printf '24682468\n' | run 600 "$BIN" device vault import "$W/dev" $FX/1password.csv > /dev/null 2>&1 || fail "import 1password again"
[ "$(field 'Dropbox (2)' current)" = oppw ] || fail "a second import did not number the clashing name"
# 1Password through its CLI: the app hands `op item get --reveal` output
# over standard input as one line, then the PIN.
OPJ=$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))' $FX/1password-op.json)
printf '%s\n' "$OPJ" | run 60 "$BIN" device vault import "$W/dev" - --format 1password-op --dry-run > "$W/imo.log" 2>&1 || fail "1password-op dry run: $(cat "$W/imo.log")"
grep -qx "total 6" "$W/imo.log" && grep -qx "item card $(hx 'Travel card') $(hx Shared)" "$W/imo.log" && grep -qx "item secret $(hx 'Build key') $(hx Personal)" "$W/imo.log" || fail "1password-op dry run: $(cat "$W/imo.log")"
printf '%s\n24682468\n' "$OPJ" | run 600 "$BIN" device vault import "$W/dev" - --format 1password-op > "$W/imo2.log" 2>&1 || fail "import 1password-op: $(cat "$W/imo2.log")"
[ "$(field 'Example login' current)" = op-pass-1 ] && [ "$(field 'Example login' origin)" = https://login.example.com ] && [ "$(field 'Example login' totp)" = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" ] \
  && [ "$(field 'Example login' custom_0)" = "$(printf 'Security: answer\0371\037blue')" ] && [ "$(field 'Travel card' expiry)" = 04/30 ] && [ "$(field 'Travel card' cvv)" = 321 ] \
  && [ "$(field 'Door code' text)" = '1234#' ] && [ "$(field 'Me (2)' full_name)" = "Jo Example" ] && [ "$(field 'Wi-Fi key' secret)" = w1f1-pass ] || fail "imported 1password-op items"
# Another app's export through Android's Credential Exchange (CXF 1.0).
CXJ=$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))' $FX/cxf.json)
printf '%s\n' "$CXJ" | run 60 "$BIN" device vault import "$W/dev" - --format cxf --dry-run > "$W/imx.log" 2>&1 || fail "cxf dry run: $(cat "$W/imx.log")"
grep -qx "total 6" "$W/imx.log" && grep -qx "item login $(hx Payroll) $(hx Work)" "$W/imx.log" && grep -qx "item secret $(hx 'Build box') $(hx Work/Servers)" "$W/imx.log" \
  && grep -qx "item passkey $(hx 'webauthn.example passkey (jo)') -" "$W/imx.log" || fail "cxf dry run: $(cat "$W/imx.log")"
printf '%s\n24682468\n' "$CXJ" | run 600 "$BIN" device vault import "$W/dev" - --format cxf > "$W/imx2.log" 2>&1 || fail "import cxf: $(cat "$W/imx2.log")"
[ "$(field Payroll current)" = cx-pass-1 ] && [ "$(field Payroll totp)" = JBSWY3DPEHPK3PXP ] && [ "$(field Payroll notes)" = "payroll note" ] \
  && [ "$(field Payroll custom_1)" = "$(printf 'PIN\0371\0379876')" ] && [ "$(field Visa expiry)" = 04/30 ] && [ "$(field 'Home Wi-Fi (2)' ssid)" = HomeNet ] \
  && [ "$(field 'webauthn.example passkey (jo)' public_key)" = "$(cat $FX/cxf.pub)" ] && [ "$(field 'webauthn.example passkey (jo)' source)" = credential-exchange ] \
  && field 'Build box' secret | grep -q "BEGIN PRIVATE KEY" || fail "imported cxf items"
printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" --long > "$W/imlong.log" 2>&1
grep -qx "card $(hx Mastercard) $(hx 4444) $(hx Finance/Cards)" "$W/imlong.log" || fail "list --long folder: $(cat "$W/imlong.log")"
run 60 "$BIN" device vault import "$W/dev" $FX/bitwarden_encrypted.json --dry-run > "$W/ime.log" 2>&1 && fail "a password-protected export was read"
grep -q "password-protected" "$W/ime.log" || fail "encrypted export: $(cat "$W/ime.log")"
run 60 "$BIN" device vault import "$W/dev" $FX/notapm.csv --dry-run > /dev/null 2>&1 && fail "a CSV that is not an export was read"
for f in bitwarden.csv chrome.csv firefox.csv keepassxc.csv; do run 60 "$BIN" device vault import "$W/dev" $FX/$f --dry-run > "$W/im1.log" 2>&1 || fail "dry run $f: $(cat "$W/im1.log")"; done
# What came in is deleted again, so the steps below see the vault as before.
printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" 2>/dev/null | grep -vx 'bank\|mail' | while IFS= read -r n; do printf '24682468\n' | run 300 "$BIN" device vault delete "$W/dev" "$n" > /dev/null 2>&1 || fail "delete $n"; done
[ "$(printf '24682468\n' | run 300 "$BIN" device vault list "$W/dev" 2>&1 | sort | tr '\n' ' ')" = "bank mail " ] || fail "vault list after the imports were removed"
echo "vault: Bitwarden, LastPass and 1Password exports (and 1Password CLI output) imported with folders; bad exports refused"
# The application socket (SPEC 22.4) over this log: the verified head,
# the restricted bit, a cosigner grant for "hythe unlock" (SPEC 12.5)
# checked here under the cosigner's key, and a subscription that follows
# the enrollment's new epoch and the recovery and veto below.
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress "grant:hythe unlock" --name-only > "$W/aallow.log" 2>&1 || fail "app allow: $(cat "$W/aallow.log")"
AS="$W/app.sock"
printf '24682468\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$AS" --poll 2 ) > "$W/app.log" 2>&1 & PIDS+=($!)
for _ in $(seq 300); do [ -S "$AS" ] && break; sleep 0.1; done
appcall() { run 120 "$BIN" app call "$AS" "$@"; }
for _ in $(seq 60); do appcall log_head > "$W/ahead.log" 2>&1 && break; sleep 1; done
grep -q "^result.4 1$" "$W/ahead.log" && grep -q "^result.5 1$" "$W/ahead.log" && grep -q "^result.6 2$" "$W/ahead.log" && grep -q "^result.8 \[3\]$" "$W/ahead.log" \
  || fail "app log_head: $(cat "$W/ahead.log")"
grep -q "^result.1 $LOG$" "$W/ahead.log" || fail "app log_head names another log"
appcall duress_state > "$W/aduress.log" 2>&1; grep -q "^result.1 false$" "$W/aduress.log" || fail "app duress_state: $(cat "$W/aduress.log")"
DG=$(python3 -c 'import hashlib; print(hashlib.sha256(b"a hythe share request").hexdigest())')
appcall cosign_grant "hythe unlock" "$DG" > "$W/agrant.log" 2>&1 || fail "app cosign_grant: $(cat "$W/agrant.log"); $(tail -3 "$W/app.log")"
grep -q "^result.4 false$" "$W/agrant.log" || fail "grant: $(cat "$W/agrant.log")"
python3 - "$W/ahead.log" "$W/agrant.log" "$DG" <<'EOF' || fail "the grant does not verify under the cosigner's key"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
kv = lambda f: dict(l.rstrip('\n').split(' ', 1) for l in open(f) if ' ' in l)
h, g = kv(sys.argv[1]), kv(sys.argv[2])
cos = [h[f'result.8.{i}.4'] for i in range(3) if h[f'result.8.{i}.2'] == '2'][0]
tbs, sig = bytes.fromhex(g['result.1']), bytes.fromhex(g['result.2'])
assert bytes.fromhex(sys.argv[3]) in tbs and b'symbolon v1 cosign grant' in tbs and b'hythe unlock' in tbs
key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(cos))
key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), tbs, ec.ECDSA(hashes.SHA256()))
EOF
appcall cosign_grant "other app" "$DG" > "$W/agrant2.log" 2>&1; grep -q "^status 1$" "$W/agrant2.log" || fail "a purpose not granted to the app: $(cat "$W/agrant2.log")"
( run 1300 "$BIN" app call "$AS" subscribe epoch,recovery --count 6 --wait 1200 > "$W/asub.log" 2>&1 ) & SUBP=$!
echo "app socket: the verified head, the restricted bit, a cosigner grant (OpenSSL), a purpose not given refused"
# Enrollment (SPEC 11.1, 11.3): a second device joins; the quorum
# re-shares to epoch 2; both devices sign for the same credential; the new
# one reads the vault.
DEV2=$(printf '11111111\n\n' | run 120 "$BIN" device new "$W/dev2" 127.0.0.1 "$RP" --unprotected --fast-kdf "${CA[@]}") || fail "device new (second)"
printf '11111111\n' | run 1800 "$BIN" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/join.log" 2>&1 & JP=$!
echo "enrollment (re-share with fresh Paillier keys; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device enroll "$W/dev" "$DEV2" "$W/devrs.primes" > "$W/enroll.log" 2>&1 || fail "enroll"
wait $JP || fail "join"
run 120 "$BIN" device status "$W/dev2" > "$W/status2.log" 2>&1 || fail "status (second)"
grep -q 'epoch 2 parties 4 threshold 2' "$W/status2.log" || fail "status after enrollment: $(cat "$W/status2.log")"
grep -q "protected on $C0" "$W/status2.log" || fail "the enrollment changed or dropped the vault OPRF key: $(cat "$W/status2.log")"
MSG2=$(python3 -c 'import hashlib; print(hashlib.sha256(b"second device").hexdigest())')
printf '11111111\n' | run 600 "$BIN" device sign "$W/dev2" login.example.com "$CID" "$MSG2" > "$W/sign2.log" 2>&1 || fail "sign from the enrolled device"
printf '24682468\n' | run 600 "$BIN" device sign "$W/dev" login.example.com "$CID" "$MSG" > "$W/sign3.log" 2>&1 || fail "sign at epoch 2"
for pair in "$MSG2 $(tail -1 "$W/sign2.log")" "$MSG $(tail -1 "$W/sign3.log")"; do
python3 - "$PUB" $pair <<'PY' || fail "epoch-2 signature does not verify"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
PY
done
[ "$(printf '11111111\n' | run 300 "$BIN" device vault get "$W/dev2" mail 2>&1)" = "c0rrect-horse" ] || fail "vault from the enrolled device"
echo "enrollment: epoch 2, both devices sign under the same credential key (OpenSSL), the new one reads the vault"
PLAIN=$(sed -n 's/^RECOVERY KIT (write it down; it is shown once): //p' "$W/init.log")
# The kit was made without a passphrase (init read only the PIN). `device
# kit status` says so and points at the replacement (SPEC 13.2).
run 60 "$BIN" device kit status "$W/dev" > "$W/kstat.log" 2>&1 || fail "kit status"
[ "$(head -1 "$W/kstat.log")" = "kit: no passphrase" ] && grep -q "kit renew $W/dev\$" "$W/kstat.log" || fail "kit status (plain): $(cat "$W/kstat.log")"
# The kit replaced by a new one under a passphrase: the rotate-recovery,
# signed by this device alone. With two devices it is delayed and
# vetoable (SPEC 8.2: the floor of policy[1] holds for the quorum in
# force, though the stored policy[1] is still the inception's 1), so a
# device holding one device cannot kill the owner's kit at once. The
# second device lists it (`device pending`) and confirms it (`device
# confirm`, a confirm event): in force at once, without the delay. The
# device that signed it cannot confirm it itself. `kit renew` again then
# re-shares with the cosigner to the new kit; the second device takes
# part, as it did in the enrollment.
# The floor holds for events witnessed from the release cutover
# (2026-12-01T00:00:00Z, SPEC 8.2) on: the witnesses restart with clocks
# moved past it first (at least 5000 s ahead, more than the duress test's
# 4000, while real time is before it), so the rotate-recovery is
# witnessed after the cutover whatever the date the suite runs on.
CUTOVER=1796083200
SHIFT=$(( CUTOVER - $(date +%s) + 1000 )); [ "$SHIFT" -lt 5000 ] && SHIFT=5000
for i in 1 2 3; do
  pkill -f -- "witness (serve|child) $W/w$i " 2>/dev/null
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/${WPORT[$i]}") 2>/dev/null || break; sleep 0.1; done
  runs 3600 "$BIN" witness serve "$W/w$i" "${WPORT[$i]}" "$W/w$i.key" "$SHIFT" "${SERVE_TLS[@]}" > "$W/w$i-cutover.log" 2>&1 & PIDS+=($!)
  wait_port "${WPORT[$i]}" || fail "witness $i did not restart"
done
KP='lantern orchard pebble'
echo "kit replacement (rotate-recovery: delayed with two devices)..."
printf '24682468\n%s\n%s\n' "$KP" "$KP" | run 1800 "$BIN" device kit renew "$W/dev" "$W/devrs.primes" > "$W/renew.log" 2>&1 || fail "kit renew: $(tail -3 "$W/renew.log")"
KIT=$(sed -n 's/^NEW RECOVERY KIT (write it down; it is shown once): //p' "$W/renew.log")
[ "${#KIT}" = 136 ] && [ "${KIT:0:2}" = 01 ] || fail "the new kit is not a protected sheet: $KIT"
grep -q '^kit replacement pending' "$W/renew.log" || fail "one device of two replaced the kit at once: $(cat "$W/renew.log")"
run 120 "$BIN" device status "$W/dev2" | grep 'epoch 2 parties 4 threshold 2 pending 1' > /dev/null || fail "status with the replacement pending"
run 120 "$BIN" device pending "$W/dev2" > "$W/pending.log" 2>&1 || fail "device pending: $(cat "$W/pending.log")"
KID=$(sed -n 's/^new kit id \([0-9a-f]\{16\}\) .*/\1/p' "$W/renew.log")
[ "${#KID}" = 16 ] || fail "kit renew did not print the new kit's id: $(cat "$W/renew.log")"
grep -Eq "^[0-9]+ [0-9a-f]{64} [0-9]+ confirmable rotate-recovery: a new kit, id $KID; signed by .* \\(one device alone" "$W/pending.log" || fail "device pending: $(cat "$W/pending.log")"
RSEQ=$(awk 'NR == 1 {print $1}' "$W/pending.log")
printf '24682468\ny\n' | run 600 "$BIN" device confirm "$W/dev" "$RSEQ" > "$W/confirm-self.log" 2>&1 && fail "the device that signed the kit replacement confirmed it itself"
grep -q 'another device of the household must confirm it' "$W/confirm-self.log" || fail "self-confirm: $(cat "$W/confirm-self.log")"
printf '11111111\nn\n' | run 600 "$BIN" device confirm "$W/dev2" "$RSEQ" > "$W/confirm-no.log" 2>&1 && fail "confirmed without a yes"
run 120 "$BIN" device status "$W/dev2" | grep 'pending 1' > /dev/null || fail "a confirm without a yes changed the log"
printf '11111111\ny\n' | run 600 "$BIN" device confirm "$W/dev2" "$RSEQ" > "$W/confirm.log" 2>&1 || fail "device confirm: $(cat "$W/confirm.log")"
grep -q "confirmed event $RSEQ: in force now; pending now 0" "$W/confirm.log" || fail "device confirm: $(cat "$W/confirm.log")"
run 120 "$BIN" device status "$W/dev" | grep 'epoch 2 parties 4 threshold 2 pending 0' > /dev/null || fail "status after the confirm"
[ "$(run 120 "$BIN" device pending "$W/dev")" = "nothing is pending" ] || fail "device pending after the confirm"
echo "kit replacement: pending, confirmed by the second device, in force at once (no delay)"
printf '11111111\n' | run 1800 "$BIN" device join "$W/dev2" "$DEV" "$W/dev2.primes" > "$W/kjoin.log" 2>&1 & KJ=$!
echo "kit replacement re-share (both devices; a minute or two)..."
printf '24682468\n' | run 1800 "$BIN" device kit renew "$W/dev" "$W/devrs.primes" > "$W/renew2.log" 2>&1 || fail "kit renew (after the confirm): $(tail -3 "$W/renew2.log")"
wait $KJ || fail "the second device in the kit's re-share: $(tail -3 "$W/kjoin.log")"
grep -q '^kit replaced' "$W/renew2.log" || fail "kit renew: $(cat "$W/renew2.log")"
[ "$(run 60 "$BIN" device kit status "$W/dev" | head -1)" = "kit: protected by a passphrase" ] || fail "kit status (protected)"
run 120 "$BIN" device status "$W/dev2" | grep 'epoch 3 parties 4 threshold 2 pending 0' > /dev/null || fail "status after the kit replacement"
MSGK=$(python3 -c 'import hashlib; print(hashlib.sha256(b"after the kit replacement").hexdigest())')
printf '11111111\n' | run 600 "$BIN" device sign "$W/dev2" login.example.com "$CID" "$MSGK" > "$W/signk.log" 2>&1 || fail "sign at epoch 3: $(tail -2 "$W/signk.log")"
echo "kit: replaced by a new one under a passphrase (epoch 3, both devices re-shared)"
DEV3=$(printf '33333333\n\n' | run 120 "$BIN" device new "$W/dev3" 127.0.0.1 "$RP" --unprotected --fast-kdf "${CA[@]}") || fail "device new (recovering)"
# The old sheet is dead: the log refuses its recover.
printf '\n' | run 600 "$BIN" device recover "$W/dev3" "$PLAIN" "$LOG" > "$W/recover-old.log" 2>&1 && fail "the replaced kit started a recovery"
# A protected kit with the wrong passphrase: refused before anything is sent.
printf 'lantern orchard pebbles\n\n' | run 600 "$BIN" device recover "$W/dev3" "$KIT" "$LOG" > "$W/recover-bad.log" 2>&1 && fail "recovered with a wrong passphrase"
grep -q 'wrong passphrase' "$W/recover-bad.log" || fail "recover (wrong passphrase): $(cat "$W/recover-bad.log")"
run 120 "$BIN" device status "$W/dev" > "$W/st-refused.log" 2>&1; grep -q 'pending 0' "$W/st-refused.log" || fail "a refused recovery left a pending event: $(cat "$W/st-refused.log")"
# Kit recovery (SPEC 13.2, 13.4) up to the delay: a new device reveals the
# kit; the cosigner refuses to release its half before the delay; a device
# vetoes; the release is still refused.
printf '%s\n\n' "$KP" | run 600 "$BIN" device recover "$W/dev3" "$KIT" "$LOG" > "$W/recover.log" 2>&1 || fail "recover: $(cat "$W/recover.log")"
grep -q 'recovery pending: 1' "$W/recover.log" || fail "recover: $(cat "$W/recover.log")"
grep -q 'NEW RECOVERY KIT' "$W/recover.log" || fail "no new kit"
run 120 "$BIN" device status "$W/dev" > "$W/st-recover.log" 2>&1; grep -q 'pending 1' "$W/st-recover.log" || fail "status does not show the pending recovery: $(cat "$W/st-recover.log")"
printf '33333333\n' | run 300 "$BIN" device recover-release "$W/dev3" > "$W/rel1.log" 2>&1 && fail "the kit half was released before the delay"
# Since S-5 (the cosigner's peers come only from the quorum) the cosigner
# does not answer a party whose recovery is pending: the release fails
# with no answer rather than an explicit refusal.
grep -Eq 'refused|no answer from the cosigner' "$W/rel1.log" || fail "release: $(cat "$W/rel1.log")"
printf '24682468\n' | run 300 "$BIN" device veto "$W/dev" > "$W/veto.log" 2>&1 || fail "veto: $(cat "$W/veto.log")"
grep -q 'pending now 0' "$W/veto.log" || fail "veto: $(cat "$W/veto.log")"
printf '33333333\n' | run 300 "$BIN" device recover-release "$W/dev3" > "$W/rel2.log" 2>&1 && fail "the kit half was released after a veto"
echo "recovery: pending, release refused before the delay, vetoed, still refused"
# The subscriber saw the new epoch, then the recovery pending and vetoed.
wait $SUBP || fail "the subscription: $(cat "$W/asub.log")"
grep -q "^event epoch.5 2$" "$W/asub.log" && grep -q "^event epoch.8 \[4\]$" "$W/asub.log" || fail "no epoch event: $(cat "$W/asub.log")"
grep -q "^event recovery.3 pending$" "$W/asub.log" && grep -q "^event recovery.3 vetoed$" "$W/asub.log" && grep -q "^event recovery.2 6$" "$W/asub.log" \
  || fail "no recovery events: $(cat "$W/asub.log")"
# The kit replacement, filed and confirmed within a second (between two of
# the agent's checks): reported pending, then effective.
grep -q "^event recovery.2 5$" "$W/asub.log" && grep -q "^event recovery.3 effective$" "$W/asub.log" \
  || fail "no event for the confirmed kit replacement: $(cat "$W/asub.log")"
echo "app socket: a subscriber followed the enrollment's epoch 2, the kit replacement (pending, then in force) and the recovery, pending then vetoed"
# The recovery again, past the delay: the witnesses restart with clocks
# moved forward (the witness majority is trusted for time); the recovered
# device gets the cosigner's half, assembles the kit's share, re-shares
# with the cosigner, and signs for the credential made at the start.
printf '%s\n\n' "$KP" | run 600 "$BIN" device recover "$W/dev3" "$KIT" "$LOG" > "$W/recover2.log" 2>&1 || fail "second recover: $(cat "$W/recover2.log")"
for i in 1 2 3; do
  pkill -f -- "witness (serve|child) $W/w$i " 2>/dev/null; wait "${WPID[$i]}" 2>/dev/null
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/${WPORT[$i]}") 2>/dev/null || break; sleep 0.1; done
  runs 3600 "$BIN" witness serve "$W/w$i" "${WPORT[$i]}" "$W/w$i.key" $((SHIFT + 526800)) "${SERVE_TLS[@]}" > "$W/w$i-later.log" 2>&1 & PIDS+=($!)
  wait_port "${WPORT[$i]}" || fail "witness $i did not restart"
done
echo "recovery finish (release, kit share, re-share; a minute or two)..."
printf '33333333\n%s\n' "$KP" | run 1800 "$BIN" device recover-finish "$W/dev3" "$KIT" "$W/dev3.primes" > "$W/finish.log" 2>&1 || fail "recover-finish: $(tail -3 "$W/finish.log")"
run 120 "$BIN" device status "$W/dev3" > "$W/status3.log" 2>&1 || fail "status (recovered)"
grep -q 'parties 3 threshold 2' "$W/status3.log" || fail "status after recovery: $(cat "$W/status3.log")"
grep -q "protected on $C0" "$W/status3.log" || fail "the recovery changed or dropped the vault OPRF key: $(cat "$W/status3.log")"
MSG3=$(python3 -c 'import hashlib; print(hashlib.sha256(b"recovered device").hexdigest())')
printf '33333333\n' | run 600 "$BIN" device sign "$W/dev3" login.example.com "$CID" "$MSG3" > "$W/sign4.log" 2>&1 || fail "sign from the recovered device: $(tail -2 "$W/sign4.log")"
python3 - "$PUB" "$MSG3" "$(tail -1 "$W/sign4.log")" <<'PY' || fail "the recovered device's signature does not verify"
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
pub, msg, sig = (bytes.fromhex(x) for x in sys.argv[1:4])
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub).verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
PY
[ "$(printf '33333333\n' | run 300 "$BIN" device vault get "$W/dev3" mail 2>&1)" = "c0rrect-horse" ] || fail "vault from the recovered device"
echo "recovery finished: the recovered device signs under the same credential key (OpenSSL) and reads the vault"
grep -q "(TLS)" "$W/relay.log" || [ -z "${TLS:-}" ] || fail "the relay did not serve TLS"
# A new PIN on the unprotected profile.
printf '33333333\n31415926\n' | run 300 "$BIN" device pin "$W/dev3" > "$W/pin.log" 2>&1 || fail "PIN change: $(cat "$W/pin.log")"
[ "$(printf '31415926\n' | run 300 "$BIN" device vault get "$W/dev3" mail 2>&1)" = "c0rrect-horse" ] || fail "vault under the new PIN"
printf '33333333\n' | run 300 "$BIN" device vault get "$W/dev3" mail > /dev/null 2>&1 && fail "the old PIN still opens"
printf '31415926\n33333333\n' | run 300 "$BIN" device pin "$W/dev3" > /dev/null 2>&1 || fail "PIN change back"
echo "PIN change: the profile opens under the new PIN only"
# Offline (SPEC 18.8): with the relay gone, the vault reads from the
# device's copy; changes are refused.
pkill -f -- "relay (serve|child) $W/relay" 2>/dev/null; sleep 1
printf '33333333\n' | run 300 "$BIN" device vault get "$W/dev3" mail > "$W/off.log" 2> "$W/off.err" || fail "offline read: $(cat "$W/off.err")"
[ "$(cat "$W/off.log")" = "c0rrect-horse" ] && grep -q 'local copy:' "$W/off.err" || fail "offline read: $(cat "$W/off.log" "$W/off.err")"
printf '33333333\n' | run 300 "$BIN" device vault list "$W/dev3" --long > "$W/offl.log" 2>&1 || fail "offline list"
printf '33333333\nx\n' | run 300 "$BIN" device vault put "$W/dev3" other > "$W/offp.log" 2>&1 && fail "an offline change was made"
echo "offline: the vault reads from the device's verified copy; changes wait for the relay"
if [ -n "${SEAL:-}" ]; then
  for f in "$W"/cos/root "$W"/cos/cg-*.cfg "$W"/cos/kit-b-* "$W"/cos/kit-half* "$W"/cos/kv-* "$W"/cos/state.cbor; do [ -e "$f" ] || continue; head -c 8 "$f" | grep -q SYMBSEA2 || fail "$f is not sealed"; done
  echo "sealed cosigner: every share, kit part and OPRF share on its disk is sealed: $(cd "$W/cos" && ls cg-*.cfg kit-b-* 2>/dev/null | tr '\n' ' ')"
fi
echo "PASS cli_e2e${TLS:+ (TLS)}${SEAL:+ (sealed cosigner)}"
