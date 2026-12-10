#!/usr/bin/env bash
# Where a passkey sign-in's time goes (SPEC 10.4.1). Sets up a test
# household on loopback (a relay, three witnesses, a cosigner, one device
# with the real Argon2id parameters unless KDF=fast), registers a WebAuthn
# credential, then runs `device webauthn assert` RUNS times under each
# network profile, through tests/timing/netem.py proxies between the device
# and the servers (the cosigner sits next to the relay, as on a Symbolon
# Home box, and reaches it directly). Each run's progress lines (agent and
# cosigner, one monotonic clock) go to OUT/NAME-N.trace; summarize.py
# makes the table.
#   BIN=target/symbolon OUT=dir RUNS=10 PROFILES="lan wifi mobile" TLS=1 tests/timing/signin_bench.sh
# The relay takes at most 256 messages per mailbox in 10 minutes, about 40
# signatures: run each profile in its own household (bench_all.sh).
set -uo pipefail
cd "$(dirname "$0")/../.."
BIN="${BIN:-$PWD/target/symbolon}"
OUT="${OUT:-$PWD/target/timing}"
RUNS="${RUNS:-10}"
PROFILES="${PROFILES:-lan wifi mobile}"
[ -x "$BIN" ] || { echo "build $BIN first"; exit 2; }
mkdir -p "$OUT"
W="$(mktemp -d)"
PIDS=(); PROXY=()
cleanup() { for p in "${PIDS[@]}" "${PROXY[@]}"; do kill "$p" 2>/dev/null; done; pkill -f -- "$W/" 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
run() { ( ulimit -v 40000000; ulimit -s unlimited; timeout "$1" "${@:2}" ); }
runs() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=4000; timeout "$1" "${@:2}" ); }
runc() { ( ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=16000; timeout "$1" "${@:2}" ); }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
fail() { echo "FAIL: $*"; for f in "$W"/*.log; do echo "== $f"; tail -5 "$f"; done; KEEP=1; exit 1; }
export SYMBOLON_TEST_FAST_KDF=1
FASTKDF=(); [ "${KDF:-real}" = fast ] && FASTKDF=(--fast-kdf)

python3 - "$W" <<'PY'
import json, os, sys
k = json.load(open(os.path.expanduser('~/git/larry/resid/tests/crypto/cggmp_oracle/keys6.json')))
open(f'{sys.argv[1]}/device.primes', 'w').write(f"{k[0]['P']} {k[0]['Q']}\n")
open(f'{sys.argv[1]}/kit.primes', 'w').write(f"{k[1]['P']} {k[1]['Q']}\n")
open(f'{sys.argv[1]}/cosigner.primes', 'w').write(f"{k[2]['P']} {k[2]['Q']}\n{k[4]['P']} {k[4]['Q']}\n")
PY

# Network profiles: round-trip ms, jitter ms, up and down kbit/s (0 = no limit).
profile() {
  case "$1" in
    lan)    echo "0 0 0 0" ;;            # loopback: the box on this machine
    wifi)   echo "8 4 50000 100000" ;;   # a phone on home Wi-Fi to the box
    mobile) echo "70 25 5000 20000" ;;   # a phone on mobile data to the box at home
    remote) echo "40 10 20000 50000" ;;  # a laptop away from home to the box
    *) echo "unknown profile $1" >&2; exit 2 ;;
  esac
}
start_proxies() {
  for p in "${PROXY[@]}"; do kill "$p" 2>/dev/null; done; PROXY=()
  read -r rtt jit up down <<< "$(profile "$1")"
  python3 tests/timing/netem.py "$PRP" 127.0.0.1 "$RP" "$rtt" "$jit" "$up" "$down" & PROXY+=($!)
  for i in 1 2 3; do python3 tests/timing/netem.py "${PWP[$i]}" 127.0.0.1 "${WPORT[$i]}" "$rtt" "$jit" "$up" "$down" & PROXY+=($!); done
  wait_port "$PRP" || fail "proxy"
}

# TLS=1 (as a Symbolon Home relay always is): the relay and the witnesses
# serve HTTPS with a certificate from a test CA the device and cosigner trust.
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

RP=$(port); PRP=$(port)
runs 7200 "$BIN" relay serve "$W/relay" "$RP" --allow-private-witnesses --name "127.0.0.1:$RP,127.0.0.1:$PRP" "${SERVE_TLS[@]}" "${CA[@]}" > "$W/relay.log" 2>&1 & PIDS+=($!)
WS=()
for i in 1 2 3; do
  P=$(port); WPORT[$i]=$P; PWP[$i]=$(port)
  KEY=$(run 30 "$BIN" witness keygen "$W/w$i.key") || fail "witness keygen"
  runs 7200 "$BIN" witness serve "$W/w$i" "$P" "$W/w$i.key" "${SERVE_TLS[@]}" > "$W/w$i.log" 2>&1 & PIDS+=($!)
  WS+=("127.0.0.1:${PWP[$i]}:$KEY")
  wait_port "$P" || fail "witness $i did not start"
done
wait_port "$RP" || fail "relay did not start"
start_proxies lan

COS=$(run 60 "$BIN" cosigner new "$W/cos" 127.0.0.1 "$RP" "${CA[@]}" 2> "$W/cosnew.err") || fail "cosigner new"
DEV=$(printf '24682468\n13571357\n' | run 600 "$BIN" device new "$W/dev" 127.0.0.1 "$PRP" --unprotected "${FASTKDF[@]}" "${CA[@]}") || fail "device new"
run 60 "$BIN" cosigner pair "$W/cos" "$DEV" || fail "cosigner pair"
runc 7200 "$BIN" cosigner serve "$W/cos" "$W/cosigner.primes" >> "$W/cosigner.log" 2>&1 & PIDS+=($!)
echo "inception..."
printf '24682468\n' | run 1800 "$BIN" device init "$W/dev" "$COS" "${WS[0]}" "${WS[1]}" "${WS[2]}" "$W/device.primes" "$W/kit.primes" > "$W/init.log" 2>&1 || fail "device init"
printf '24682468\n' | run 300 "$BIN" device webauthn register "$W/dev" webauthn.example.com --uv > "$W/wareg.log" 2>&1 || fail "webauthn register"
WCID=$(awk '/^credential-id/ {print $2}' "$W/wareg.log")
CDH=$(printf '%s' '{"type":"webauthn.get","challenge":"abc","origin":"https://webauthn.example.com"}' | sha256sum | cut -d' ' -f1)
# One warm-up signature: the first one after an inception also settles files.
printf '24682468\n' | run 600 "$BIN" device webauthn assert "$W/dev" webauthn.example.com "$WCID" "$CDH" --uv > "$W/warm.log" 2>&1 || fail "warm-up: $(tail -2 "$W/warm.log")"

for prof in $PROFILES; do
  start_proxies "$prof"
  for n in $(seq "$RUNS"); do
    off=$(stat -c %s "$W/cosigner.log")
    run 600 python3 tests/timing/timed.py $'24682468\n' "$BIN" device webauthn assert "$W/dev" webauthn.example.com "$WCID" "$CDH" --uv > "$W/a.out" 2> "$W/a.err" || fail "assert ($prof $n): $(tail -4 "$W/a.err")"
    { grep -E '^(spawn|exit) ' "$W/a.err"
      grep '^progress' "$W/a.err" | sed 's/^/agent /'
      tail -c +$((off + 1)) "$W/cosigner.log" | grep -a '^progress' | sed 's/^/cosigner /'; } > "$OUT/$prof-$n.trace"
    t=$(awk '/^spawn/ {s=$2} /^exit/ {e=$2} END {print e-s}' "$OUT/$prof-$n.trace")
    echo "$prof $n: $t ms"
  done
done
