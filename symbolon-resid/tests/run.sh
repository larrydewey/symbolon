#!/usr/bin/env bash
# Runs every Symbolon test suite with the Resid checkout's compiler, whose
# standard library (../resid/lib) carries the CGGMP modules Symbolon needs
# (lib/cggmp_blind.resid is not in an older ~/.resid install).
# --verify-lib-dev: lib/verify/tpm.resid gained tpm_verify_certify and
# tpm_ak_pubkey (2026-10-29) and is not yet re-pinned in the compiler.
set -euo pipefail
cd "$(dirname "$0")/.."
# The installed Resid (~/.resid, install.sh): one compiler and standard
# library for every project; RESIDC overrides (CI uses its checkout).
# Symbolon needs Resid master (2026-11-26 or later): the blind round 7 of
# lib/cggmp_blind.resid (c9b52e1a), the checked re-share dealer
# (46488ab9), process.run_with_fds (ca018bab), and for suite 2 (SPEC 6.3)
# lib/pqhybrid.resid, lib/mldsa.resid, lib/sha3kdf.resid and ML-KEM-1024.
# An older install (0.14.0) does not build it; set RESIDC to a checkout's.
RC="${RESIDC:-$(command -v residc || echo "$HOME/.resid/bin/residc")}"
fail=0
for t in $(find src rp -name '*_test.resid' | sort); do
    case "$t" in src/net/net_test.resid) continue ;; esac   # needs the services: tests/net_e2e.sh
    line=$( (ulimit -v 40000000; ulimit -s unlimited; export RESID_MEM_LIMIT=10000; timeout 1500 "$RC" test "$t" --verify-lib-dev) 2>&1 | grep 'Failures:' || echo "Failures: build error")
    echo "$t: $line"
    case "$line" in *"Failures: 0 "*) ;; *) fail=1 ;; esac
done
echo "src/net/net_test.resid (services): $(tests/net_e2e.sh 2>&1 | grep 'Failures:' || echo 'Failures: e2e error')"
echo "tests/cli_e2e.sh: $(tests/cli_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/app_e2e.sh: $(tests/app_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/pq_e2e.sh: $(tests/pq_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/pq_passkey_vectors.sh: $(tests/pq_passkey_vectors.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/pq_passkey_e2e.sh: $(tests/pq_passkey_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/passkeysync_e2e.sh: $(tests/passkeysync_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/cli_e2e.sh (TLS): $(TLS=1 tests/cli_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/tpm_e2e.sh: $(tests/tpm_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/tpm_da_e2e.sh: $(tests/tpm_da_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/home_e2e.sh: $(tests/home_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/share_e2e.sh: $(tests/share_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/org_e2e.sh: $(tests/org_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/store_e2e.sh: $(tests/store_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/rotate_e2e.sh: $(tests/rotate_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/breach_e2e.sh: $(tests/breach_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/fill_lock_e2e.sh: $(tests/fill_lock_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/browser_e2e.sh: $(tests/browser_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/signin_e2e.sh: $(tests/signin_e2e.sh 2>&1 | grep -E "PASS|FAIL" | head -1)"
echo "tests/ssh_e2e.sh: $(tests/ssh_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/fido_e2e.sh: $(tests/fido_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/link_e2e.sh: $(tests/link_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/protected_e2e.sh: $(tests/protected_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/bitwarden_e2e.sh: $(tests/bitwarden_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/lastpass_e2e.sh: $(tests/lastpass_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/duress_alert_e2e.sh: $(tests/duress_alert_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/upgrade_e2e.sh (OLD=an older release's binary): $(tests/upgrade_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/upgrade2_e2e.sh (OLD=an older release's binary): $(tests/upgrade2_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/upgrade2_e2e.sh, leader last (OLD=...): $(ORDER=reverse tests/upgrade2_e2e.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
echo "tests/fido_usb.sh (by hand, a key plugged in): $(tests/fido_usb.sh 2>&1 | grep -E "PASS|FAIL|SKIP" | head -1)"
exit $fail
