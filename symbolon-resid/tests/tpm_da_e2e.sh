#!/usr/bin/env bash
# The TPM profile's unlock keys against the TPM's dictionary-attack lockout
# (SPEC 9.1, D-9), end to end: the agent binary on the IBM TPM 2.0
# simulator, which counts failed authorizations as a TPM does, reached as
# /dev/tpmrm0 through tests/tpm_bridge.py. No network: `device new`,
# `device key list --pin` (an unlock), `device pin`, `device
# security-update` on a device not yet in a log.
#
# Checks, reading the TPM's lockout count (TPM_PT_LOCKOUT_COUNTER) after
# each step: correct unlocks under the PIN and the duress PIN cost nothing,
# with and without a duress PIN; a wrong PIN costs two counts (both keys);
# a PIN change costs nothing and takes only a PIN that asks the profile's
# own key (the other profile's PIN is refused, under either PIN, with the
# same words); correct PINs still open past the second key's ceiling;
# wrong PINs stop one short of the lockout, with "too many wrong PINs;
# wait N minutes", the same under either PIN; a device made before the
# order (no unlock-order) is due a security update, which writes the
# order.
#
# Needs: root (the bridge bind-mounts a pseudo-terminal at /dev/tpmrm0,
# which must not exist: a machine with a TPM is left alone), unshare(1),
# and RESID_TPM_SIMULATOR naming the simulator's tpm_server (Resid's
# tests/device/tpm-sim/build.sh builds it). The agent's device host runs
# only under the Yama ptrace policy; on a kernel without Yama each command
# runs in a mount namespace whose /proc/sys/kernel/yama/ptrace_scope reads
# 1 (the policy's guarantee is not what is tested here).
set -uo pipefail
export SYMBOLON_TEST_FAST_KDF=1
cd "$(dirname "$0")/.."
BIN="${BIN:-$PWD/target/symbolon}"
[ -x "$BIN" ] || { echo "build target/symbolon first"; exit 2; }
SIM="${RESID_TPM_SIMULATOR:-}"
[ -x "$SIM" ] || { echo "SKIP tpm_da_e2e: set RESID_TPM_SIMULATOR to the IBM TPM simulator's tpm_server"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "SKIP tpm_da_e2e: needs root (a pseudo-terminal bind-mounted at /dev/tpmrm0)"; exit 0; }
[ -e /dev/tpmrm0 ] && { echo "SKIP tpm_da_e2e: this machine has /dev/tpmrm0"; exit 0; }
BRIDGE="$PWD/tests/tpm_bridge.py"
W="$(mktemp -d)"
BPID=""
cleanup() { [ -n "$BPID" ] && kill "$BPID" 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
trap "exit 1" INT TERM HUP
fail() { echo "FAIL: $*"; KEEP=1; exit 1; }

python3 "$BRIDGE" serve "$SIM" "$W/sim" /dev/tpmrm0 "$W/ready" 32 600 > "$W/bridge.log" 2>&1 & BPID=$!
for _ in $(seq 100); do [ -f "$W/ready" ] && break; sleep 0.1; done
[ -f "$W/ready" ] || fail "the bridge did not start: $(cat "$W/bridge.log")"

if [ -f /proc/sys/kernel/yama/ptrace_scope ] && [ "$(cat /proc/sys/kernel/yama/ptrace_scope)" != 0 ]; then
  agent() { ( ulimit -s unlimited; timeout 120 "$BIN" "$@" ); }
else
  agent() { unshare -m bash -c 'mount -t tmpfs none /proc/sys/kernel && mkdir -p /proc/sys/kernel/yama && echo 1 > /proc/sys/kernel/yama/ptrace_scope && ulimit -s unlimited && exec timeout 120 "$@"' agent "$BIN" "$@"; }
fi
count() { python3 "$BRIDGE" da /dev/tpmrm0 | cut -d' ' -f1; }
reset() { python3 "$BRIDGE" reset /dev/tpmrm0 || fail "lockout reset"; }
# An unlock: 0 when the PIN opened a profile.
opens() { printf '%s\n' "$2" | agent device key list "$1" --pin > "$W/u.out" 2> "$W/u.err"; }
expect_count() { local c; c=$(count); [ "$c" = "$1" ] || fail "$2: the TPM's lockout count is $c, expected $1"; }

# ── A device with a duress PIN ──
printf '24682468\n13571357\n' | agent device new "$W/d" 127.0.0.1 1 --fast-kdf > "$W/new.out" 2> "$W/new.err" || fail "device new: $(cat "$W/new.err")"
expect_count 0 "after device new"
for i in $(seq 10); do
  opens "$W/d" 24682468 || fail "the PIN did not open (unlock $i): $(cat "$W/u.err")"
  opens "$W/d" 13571357 || fail "the duress PIN did not open (unlock $i): $(cat "$W/u.err")"
done
expect_count 0 "after 20 correct unlocks (PIN and duress PIN)"
echo "20 correct unlocks under the PIN and the duress PIN: lockout count 0"
[ -f "$W/d/unlock-order" ] || fail "device new wrote no unlock-order"
opens "$W/d" 99999999 && fail "a wrong PIN opened"
grep -q "wrong PIN" "$W/u.err" || fail "wrong PIN: $(cat "$W/u.err")"
expect_count 2 "after one wrong PIN"
echo "a wrong PIN: two counts (both keys asked, as before)"
agent device status "$W/d" > "$W/st.out" 2>&1
grep -q "security-update due" "$W/st.out" && fail "a new device is due a security update: $(cat "$W/st.out")"

# ── PIN changes ──
# Under the PIN: the duress PIN is refused, with the words of any PIN that
# asks the other key; a PIN that asks the profile's own key is taken.
printf '24682468\n13571357\n' | agent device pin "$W/d" > "$W/p.out" 2> "$W/p.err" && fail "the duress PIN was taken as the new PIN"
grep -qF "About one PIN in two doesn't suit this computer's security chip. Please choose another." "$W/p.err" || fail "duress PIN as new PIN: $(cat "$W/p.err")"
# Under the duress PIN: the PIN is refused the same way.
printf '13571357\n24682468\n' | agent device pin "$W/d" > "$W/p.out" 2> "$W/p.err" && fail "the PIN was taken as the new duress PIN"
grep -qF "About one PIN in two doesn't suit this computer's security chip. Please choose another." "$W/p.err" || fail "PIN as new duress PIN: $(cat "$W/p.err")"
expect_count 2 "after the refused PIN changes"
newpin() {   # $1 the PIN now; prints the first of 50000000..50000099 taken as the new one
  local p refused=0
  for p in $(seq 50000000 50000099); do
    [ "$p" = "$3" ] && continue
    if printf '%s\n%s\n' "$1" "$p" | agent device pin "$2" > "$W/p.out" 2> "$W/p.err"; then echo "$p $refused"; return 0; fi
    grep -qF "About one PIN in two doesn't suit this computer's security chip. Please choose another." "$W/p.err" || fail "device pin: $(cat "$W/p.err")"
    refused=$((refused + 1))
  done
  fail "no new PIN taken in 100"
}
read -r NP R1 < <(newpin 24682468 "$W/d" 13571357)
read -r ND R2 < <(newpin 13571357 "$W/d" "$NP")
echo "PIN changes: new PIN $NP after $R1 refused, new duress PIN $ND after $R2 refused"
expect_count 2 "after two PIN changes"
for i in $(seq 5); do
  opens "$W/d" "$NP" || fail "the new PIN did not open: $(cat "$W/u.err")"
  opens "$W/d" "$ND" || fail "the new duress PIN did not open: $(cat "$W/u.err")"
done
expect_count 2 "after 10 unlocks under the new PINs"
opens "$W/d" 24682468 && fail "the old PIN still opens"
expect_count 4 "after the old PIN"
echo "PIN changes cost nothing; the new PINs open at no cost; the old one is a wrong PIN"

# ── The cap ──
# Wrong PINs (two counts each) up to 30 of 32: past the second key's
# ceiling (29) but not the first's (30).
for i in $(seq 40); do
  [ "$(count)" -ge 30 ] && break
  opens "$W/d" 99999999 && fail "a wrong PIN opened"
  grep -q "too many wrong PINs" "$W/u.err" && fail "refused below the cap: $(cat "$W/u.err")"
done
expect_count 30 "after wrong PINs up to the second key's ceiling"
# A count pushed past the second key's ceiling keeps no correct PIN out:
# its own key is asked first and costs nothing.
opens "$W/d" "$NP" || fail "the PIN was refused at count 30: $(cat "$W/u.err")"
opens "$W/d" "$ND" || fail "the duress PIN was refused at count 30: $(cat "$W/u.err")"
expect_count 30 "after correct unlocks at count 30"
# A wrong PIN there: the first key's count, then the wait.
opens "$W/d" 99999999 && fail "a wrong PIN opened"
grep -q "too many wrong PINs; wait 20 minutes" "$W/u.err" || fail "no refusal at the cap: $(cat "$W/u.err")"
expect_count 31 "where the agent stops (limit 32)"
# One short of the lockout: nothing is tried, under either PIN alike.
opens "$W/d" "$NP" && fail "the PIN was tried one short of the lockout"
cp "$W/u.err" "$W/u1.err"
opens "$W/d" "$ND" && fail "the duress PIN was tried one short of the lockout"
cmp -s "$W/u.err" "$W/u1.err" || fail "the refusals differ: $(cat "$W/u1.err") / $(cat "$W/u.err")"
grep -q "too many wrong PINs; wait 10 minutes" "$W/u.err" || fail "at the cap: $(cat "$W/u.err")"
expect_count 31 "after refused unlocks"
echo "correct PINs open at count 30 of 32; wrong PINs stop at 31: \"$(grep -o 'too many wrong PINs; wait [0-9]* minutes' "$W/u.err")\" under either PIN"
reset
opens "$W/d" "$NP" || fail "the PIN did not open after the count was reset"

# ── A device made before the order ──
rm "$W/d/unlock-order"
agent device status "$W/d" > "$W/st.out" 2> "$W/st.err"
grep -q "security-update due" "$W/st.out" || fail "a device without its order is not due an update"
grep -q "security chip" "$W/st.err" || fail "reminder: $(cat "$W/st.err")"
printf '%s\n99999999\n' "$NP" | agent device security-update "$W/d" "$W/none.primes" > "$W/su.out" 2> "$W/su.err" && fail "the update took a wrong duress PIN"
grep -q "not this device's duress PIN" "$W/su.err" || fail "wrong duress PIN: $(cat "$W/su.err") $(cat "$W/su.out")"
[ -f "$W/d/unlock-order" ] && fail "a refused update wrote the order"
printf '%s\n\n' "$NP" | agent device security-update "$W/d" "$W/none.primes" > "$W/su.out" 2> "$W/su.err" && fail "the update took no duress PIN on a device with one"
printf '%s\n' "$ND" | agent device security-update "$W/d" "$W/none.primes" > "$W/su.out" 2> "$W/su.err" && fail "the update ran under the duress PIN"
reset
printf '%s\n%s\n' "$NP" "$ND" | agent device security-update "$W/d" "$W/none.primes" > "$W/su.out" 2> "$W/su.err" || fail "security-update: $(cat "$W/su.err") $(cat "$W/su.out")"
grep -q "each PIN asks its own unlock key first" "$W/su.out" || fail "update: $(cat "$W/su.out")"
[ -f "$W/d/unlock-order" ] || fail "the update wrote no order"
reset
for i in $(seq 5); do
  opens "$W/d" "$NP" || fail "the PIN did not open after the update"
  opens "$W/d" "$ND" || fail "the duress PIN did not open after the update"
done
expect_count 0 "after 10 unlocks once updated"
agent device status "$W/d" > "$W/st.out" 2>&1
grep -q "security-update due" "$W/st.out" && fail "still due after the update"
echo "a device without its order: due an update; the update (both PINs) writes it; unlocks then cost nothing"

# ── The move to format 3, cut short before its record (SPEC 9.4) ──
# Run again with both PINs: no lockout count, the unlock order unchanged.
cp "$W/d/unlock-order" "$W/order.before"
sed -i 's/ keys-v3//' "$W/d/security-update"
agent device status "$W/d" > "$W/st.out" 2>&1
grep -q "security-update due" "$W/st.out" || fail "a device not in format 3 is not due an update"
reset
printf '%s\n%s\n' "$NP" "$ND" | agent device security-update "$W/d" "$W/none.primes" > "$W/su.out" 2> "$W/su.err" || fail "security-update (format 3): $(cat "$W/su.err") $(cat "$W/su.out")"
grep -q "the profiles are in format 3" "$W/su.out" || fail "update: $(cat "$W/su.out")"
expect_count 0 "after the move to format 3"
cmp -s "$W/d/unlock-order" "$W/order.before" || fail "the move to format 3 changed the unlock order"
for i in $(seq 5); do
  opens "$W/d" "$NP" || fail "the PIN did not open after the move"
  opens "$W/d" "$ND" || fail "the duress PIN did not open after the move"
done
expect_count 0 "after 10 unlocks in format 3"
echo "format 3 run again with both PINs: lockout count 0, the unlock order as it was, unlocks cost nothing"
agent device forget "$W/d" > /dev/null 2>&1 || fail "device forget"

# ── A device made in format 2 (OLD_BIN: an agent before format 3) ──
if [ -x "${OLD_BIN:-}" ]; then
  old() { ( ulimit -s unlimited; timeout 120 "$OLD_BIN" "$@" ); }
  [ -f /proc/sys/kernel/yama/ptrace_scope ] && [ "$(cat /proc/sys/kernel/yama/ptrace_scope)" != 0 ] || old() { unshare -m bash -c 'mount -t tmpfs none /proc/sys/kernel && mkdir -p /proc/sys/kernel/yama && echo 1 > /proc/sys/kernel/yama/ptrace_scope && ulimit -s unlimited && exec timeout 120 "$@"' agent "$OLD_BIN" "$@"; }
  printf '24682468\n13571357\n' | old device new "$W/o" 127.0.0.1 1 --fast-kdf > "$W/onew.out" 2> "$W/onew.err" || fail "device new (old agent): $(cat "$W/onew.err")"
  [ "$(stat -c %s "$W/o/profile_a")" = 20737 ] || fail "the old agent did not write format 2"
  cp "$W/o/unlock-order" "$W/oorder.before"
  reset
  opens "$W/o" 24682468 || fail "the PIN did not open a format-2 device: $(cat "$W/u.err")"
  opens "$W/o" 13571357 || fail "the duress PIN did not open a format-2 device: $(cat "$W/u.err")"
  printf '24682468\n50000001\n' | agent device pin "$W/o" > /dev/null 2> "$W/op1.err" && fail "a PIN change was taken in format 2"
  printf '13571357\n50000001\n' | agent device pin "$W/o" > /dev/null 2> "$W/op2.err" && fail "a PIN change was taken in format 2 under the duress PIN"
  cmp -s "$W/op1.err" "$W/op2.err" || fail "the refusals differ: $(cat "$W/op1.err") / $(cat "$W/op2.err")"
  expect_count 0 "after unlocks and refused changes in format 2"
  printf '24682468\n13571357\n' | agent device security-update "$W/o" "$W/none.primes" > "$W/osu.out" 2> "$W/osu.err" || fail "security-update (format 2 to 3): $(cat "$W/osu.err") $(cat "$W/osu.out")"
  expect_count 0 "after the move from format 2"
  cmp -s "$W/o/unlock-order" "$W/oorder.before" || fail "the move from format 2 changed the unlock order"
  [ "$(stat -c %s "$W/o/profile_a")" = 20765 ] && [ "$(stat -c %s "$W/o/profile_b")" = 20765 ] || fail "not in format 3 after the update"
  for i in $(seq 5); do
    opens "$W/o" 24682468 || fail "the PIN did not open after the move from format 2"
    opens "$W/o" 13571357 || fail "the duress PIN did not open after the move from format 2"
  done
  expect_count 0 "after 10 unlocks once moved from format 2"
  echo "a device made in format 2: opens, refuses changes alike, moves with both PINs at lockout count 0, its unlock order kept"
  agent device forget "$W/o" > /dev/null 2>&1 || fail "device forget (format 2)"
else
  echo "(no OLD_BIN: the move from a device made in format 2 is not run)"
fi

# ── A device without a duress PIN ──
printf '24682468\n\n' | agent device new "$W/s" 127.0.0.1 1 --fast-kdf > "$W/new.out" 2> "$W/new.err" || fail "device new (no duress PIN): $(cat "$W/new.err")"
[ -f "$W/s/unlock-order" ] || fail "no unlock-order without a duress PIN"
for i in $(seq 10); do opens "$W/s" 24682468 || fail "the PIN did not open (no duress PIN)"; done
expect_count 0 "after 10 unlocks without a duress PIN"
opens "$W/s" 13571357 && fail "a wrong PIN opened (no duress PIN)"
expect_count 2 "after a wrong PIN (no duress PIN)"
echo "without a duress PIN: 10 unlocks cost nothing, a wrong PIN two counts"
agent device forget "$W/s" > /dev/null 2>&1 || fail "device forget"
echo "PASS tpm_da_e2e"
