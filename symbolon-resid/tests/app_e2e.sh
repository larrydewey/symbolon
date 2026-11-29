#!/usr/bin/env bash
# The application socket (SPEC 22.4) on one device, without a log: who may
# ask (the allow list by the executable's SHA-256, the real PIN to change
# it), what a locked agent answers, the restricted bit under each PIN,
# refusals for other executables and for grants not given, and the audit
# lines. The client here is this binary, a Resid program in secret mode:
# not dumpable, so the kernel hides its /proc/PID/exe from the agent and it
# is known only through an entry allowed --name-only (SPEC 22.4.1); a
# Python client, whose executable the agent can read, is matched by digest. tests/cli_e2e.sh takes the socket through a
# whole log: the head, a subscription across an enrollment and a
# recovery, and a cosigner grant.
set -uo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
export SYMBOLON_TEST_FAST_KDF=1
run() { ( ulimit -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; KEEP=1; exit 1; }
COMM=$(basename "$BIN" | cut -c1-15)   # the name the kernel gives the client process
wait_sock() { for _ in $(seq 300); do [ -S "$1" ] && return 0; sleep 0.1; done; return 1; }

printf '24682468\n13571357\n' | run 120 "$BIN" device new "$W/dev" 127.0.0.1 9 --unprotected --fast-kdf > "$W/new.log" 2>&1 || fail "device new"

# Allowing needs the real PIN; the duress PIN is refused as a wrong one is.
printf '0000\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress > "$W/allow0.log" 2>&1 && fail "allowed with a wrong PIN"
printf '13571357\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress > "$W/allow1.log" 2>&1 && fail "allowed under the duress PIN"
grep -q "wrong PIN" "$W/allow1.log" || fail "the duress PIN's refusal is not a wrong PIN's: $(cat "$W/allow1.log")"
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress > "$W/allow.log" 2>&1 || fail "allow: $(cat "$W/allow.log")"
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" bad "$BIN" vault > "$W/allowbad.log" 2>&1 && fail "a grant that does not exist was accepted"
run 30 "$BIN" app list "$W/dev" > "$W/list.log" 2>&1 || fail "list"
SUM=$(sha256sum "$BIN" | cut -d' ' -f1)
grep -q "^symbolon $SUM log,duress $BIN$" "$W/list.log" || fail "list: $(cat "$W/list.log")"

call() { run 60 "$BIN" app call "$@"; }

# Allowed by digest only, a hidden executable is not recognised.
S="$W/digest.sock"
printf '\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$S" --poll 2 ) > "$W/served.log" 2>&1 & PIDS+=($!)
wait_sock "$S" || fail "the socket did not appear"
call "$S" hello > "$W/hd.log" 2>&1; grep -q "^status 1$" "$W/hd.log" || fail "a hidden executable matched a digest-only entry: $(cat "$W/hd.log")"
grep -q "app unknown ($COMM, executable hidden)" "$W/dev/app-audit" || fail "audit: $(tail -3 "$W/dev/app-audit")"
kill "${PIDS[-1]}"
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" symbolon "$BIN" log duress --name-only > "$W/allow2.log" 2>&1 || fail "allow --name-only: $(cat "$W/allow2.log")"
run 30 "$BIN" app list "$W/dev" > "$W/list2.log" 2>&1 || fail "list"
grep -q "^symbolon $SUM log,duress $BIN name-only$" "$W/list2.log" && [ "$(wc -l < "$W/list2.log")" -eq 1 ] || fail "list: $(cat "$W/list2.log")"

# Locked: hello and refusals work, the unlock-dependent methods say locked,
# and without a log there is no head.
S="$W/locked.sock"
printf '\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$S" --poll 2 ) > "$W/serve0.log" 2>&1 & PIDS+=($!)
wait_sock "$S" || fail "the socket did not appear"
call "$S" hello > "$W/hello.log" 2>&1 || fail "hello: $(cat "$W/hello.log")"
grep -q "^result.2 symbolon$" "$W/hello.log" && grep -q "^result.1 1$" "$W/hello.log" || fail "hello: $(cat "$W/hello.log")"
call "$S" duress_state > "$W/d0.log" 2>&1; grep -q "^status 2$" "$W/d0.log" || fail "locked duress_state: $(cat "$W/d0.log")"
call "$S" cosign_grant "hythe unlock" "$(printf '%064d' 0)" > "$W/g0.log" 2>&1; grep -q "^status 1$" "$W/g0.log" || fail "a grant not given was not refused: $(cat "$W/g0.log")"
call "$S" log_head > "$W/h0.log" 2>&1; grep -q "^status 3$" "$W/h0.log" || fail "a head without a log: $(cat "$W/h0.log")"
call "$S" export_vault > "$W/u0.log" 2>&1; grep -q "^status 4$" "$W/u0.log" || fail "an unknown method: $(cat "$W/u0.log")"

# Another executable, not on the list, is refused whatever it asks.
python3 - "$S" > "$W/py.log" 2>&1 <<'EOF' || fail "python client: $(cat "$W/py.log")"
import socket, struct, sys
def ask(method):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    m = method.encode()
    body = bytes([0xa2, 0x01, 0x60 + len(m)]) + m + bytes([0x02, 0x05])   # {1: method, 2: 5}
    s.sendall(struct.pack('>I', len(body)) + body)
    n = struct.unpack('>I', s.recv(4))[0]
    r = s.recv(n); s.close(); return r
for m in ('hello', 'log_head'):
    r = ask(m)
    assert r == bytes([0xa2, 0x02, 0x05, 0x04, 0x01]), (m, r.hex())   # {2: 5, 4: 1}: refused
print('refused')
EOF
grep -q refused "$W/py.log" || fail "python: $(cat "$W/py.log")"
grep -q "app unknown (python3" "$W/dev/app-audit" || fail "the audit does not name the refused executable: $(tail -3 "$W/dev/app-audit")"
grep -q "app symbolon ($BIN, by process name only) pid [0-9]* hello status 0" "$W/dev/app-audit" || fail "audit: $(tail -3 "$W/dev/app-audit")"
kill "${PIDS[-1]}"

# Unlocked under each PIN: the bit, and nothing that tells them apart by size.
for pin in 24682468 13571357; do
  S="$W/u$pin.sock"
  printf '%s\n' "$pin" | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$S" --poll 2 ) > "$W/serve$pin.log" 2>&1 & PIDS+=($!)
  wait_sock "$S" || fail "the socket did not appear ($pin): $(cat "$W/serve$pin.log")"
  call "$S" duress_state > "$W/d$pin.log" 2>&1 || fail "duress_state ($pin): $(cat "$W/d$pin.log")"
  kill "${PIDS[-1]}"
done
grep -q "^result.1 false$" "$W/d24682468.log" || fail "the real PIN: $(cat "$W/d24682468.log")"
grep -q "^result.1 true$" "$W/d13571357.log" || fail "the duress PIN: $(cat "$W/d13571357.log")"
printf '99999999\n' | ( ulimit -s unlimited; timeout 120 "$BIN" app serve "$W/dev" "$W/x.sock" ) > "$W/servex.log" 2>&1 && fail "served after a wrong PIN"

# A grant revoked is refused at once (the list is read when the agent starts).
printf '24682468\n' | run 120 "$BIN" app revoke "$W/dev" symbolon > "$W/rev.log" 2>&1 || fail "revoke"
S="$W/r.sock"
printf '\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$S" ) > "$W/server.log" 2>&1 & PIDS+=($!)
wait_sock "$S" || fail "the socket did not appear"
call "$S" hello > "$W/hr.log" 2>&1; grep -q "^status 1$" "$W/hr.log" || fail "revoked, still answered: $(cat "$W/hr.log")"
kill "${PIDS[-1]}"

# An application key (SPEC 22.4.1): a hidden executable known by the key
# it proves it holds, for each connection's challenge; never by its name.
KPUB=$(run 30 "$BIN" app keygen "$W/app.key") || fail "app keygen"
OTHER=$(run 30 "$BIN" app keygen "$W/other.key") || fail "app keygen (other)"
printf '24682468\n' | run 120 "$BIN" app allow "$W/dev" keyed "$BIN" log duress --name-only --key "$KPUB" > "$W/allowk.log" 2>&1 || fail "allow --key: $(cat "$W/allowk.log")"
run 30 "$BIN" app list "$W/dev" | grep -q "^keyed .* key $KPUB$" || fail "list: no key"
S="$W/k.sock"
printf '13571357\n' | ( ulimit -s unlimited; exec "$BIN" app serve "$W/dev" "$S" ) > "$W/servek.log" 2>&1 & PIDS+=($!)
wait_sock "$S" || fail "the socket did not appear"
call "$S" duress_state --key-file "$W/app.key" > "$W/k1.log" 2>&1; grep -q "^result.1 true$" "$W/k1.log" || fail "by key: $(cat "$W/k1.log")"
grep -q "app keyed ($BIN, by its key) pid [0-9]* duress_state status 0" "$W/dev/app-audit" || fail "audit: $(tail -2 "$W/dev/app-audit")"
call "$S" hello --key-file "$W/other.key" > "$W/k2.log" 2>&1; grep -q "^status 1$" "$W/k2.log" || fail "another key was answered: $(cat "$W/k2.log")"
grep -q "a key not on the list" "$W/dev/app-audit" || fail "audit: $(tail -2 "$W/dev/app-audit")"
# Without the key, the same program is not known by its name (--name-only does not apply to a keyed entry).
call "$S" hello > "$W/k3.log" 2>&1; grep -q "^status 1$" "$W/k3.log" || fail "a keyed entry matched by name: $(cat "$W/k3.log")"
# A proof for another connection's challenge does not verify (python replays a signed request without asking).
python3 - "$S" "$W/k1.log" > "$W/k4.log" 2>&1 <<'EOF' || fail "replay: $(cat "$W/k4.log")"
import socket, struct, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
# {1: "hello", 2: 2, 3: {}, 4: {1: 32 zero bytes, 2: 64 zero bytes}}: a proof for no challenge
body = bytes([0xa4, 0x01, 0x65]) + b'hello' + bytes([0x02, 0x02, 0x03, 0xa0, 0x04, 0xa2, 0x01, 0x58, 32]) + bytes(32) + bytes([0x02, 0x58, 64]) + bytes(64)
s.sendall(struct.pack('>I', len(body)) + body)
n = struct.unpack('>I', s.recv(4))[0]; r = s.recv(n)
assert r == bytes([0xa2, 0x02, 0x02, 0x04, 0x01]), r.hex()
print('refused')
EOF

echo "PASS: app socket: allow list by digest, by name (hidden executables) or by an application key under the real PIN, locked answers, other executables and keys refused and audited, the restricted bit under each PIN"
