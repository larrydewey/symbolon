#!/usr/bin/env bash
# Android autofill end to end, through the system (SPEC 22.6), on an emulator
# or a test phone: a demo stack (tools/demo.sh --lan --reset), a device set up
# in the app with a login saved for the autofill test app
# (integration_test/phone_demo_test.dart), then AutofillFillTest
# (android/app/src/androidTest) fills that login into another app's fields.
#
#   tools/autofill_e2e.sh <adb serial>             all of it
#   tools/autofill_e2e.sh <adb serial> --fill-only only the fill, on a device
#                                                  an earlier run left set up
#
# A full run uninstalls the app from that device first (the demo test starts
# from a fresh install): never point it at a phone whose Symbolon holds
# anything real. The fill reinstalls the debug app over it (adb install -r),
# keeping its data. A full run takes about 20-30 minutes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SERIAL="${1:?usage: tools/autofill_e2e.sh <adb serial> [--fill-only]}"
FLUTTER="${FLUTTER:-flutter}"
export ANDROID_SERIAL="$SERIAL"

# The debug app (this tree's code) and the test app, installed over what is
# there, then AutofillFillTest run by the instrumentation.
fill_test() {
  ( cd "$HERE/android" && ./gradlew --console=plain -q app:assembleDebug app:assembleDebugAndroidTest )
  adb -s "$SERIAL" install -r "$HERE/build/app/outputs/apk/debug/app-debug.apk" >/dev/null
  adb -s "$SERIAL" install -r "$HERE/build/app/outputs/apk/androidTest/debug/app-debug-androidTest.apk" >/dev/null
  adb -s "$SERIAL" shell run-as dev.symbolon.app test -d files/device \
    || { echo "no device set up in the app (an earlier run's was uninstalled?): run without --fill-only"; return 1; }
  local out
  out=$(adb -s "$SERIAL" shell am instrument -w -e class dev.symbolon.symbolon_ui.AutofillFillTest \
    dev.symbolon.app.test/androidx.test.runner.AndroidJUnitRunner)
  echo "$out"
  grep -q '^OK (1 test)' <<< "$out"
}
[ "${2:-}" = --fill-only ] && { fill_test; exit; }

# The test APK is signed with the same debug key as the debug app.
CERT=$(keytool -list -v -keystore "$HOME/.android/debug.keystore" -storepass android -alias androiddebugkey 2>/dev/null \
  | awk '/SHA256:/ {print $2; exit}')
[ -n "$CERT" ] || { echo "cannot read the debug key's certificate from ~/.android/debug.keystore"; exit 2; }

"$HERE/tools/demo.sh" --lan --reset
HOST=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
trap 'pkill -f -- "${DEMO:-$HOME/.local/share/symbolon/demo}-lan/" 2>/dev/null || true' EXIT

adb -s "$SERIAL" uninstall dev.symbolon.app >/dev/null 2>&1 || true
cd "$HERE"
# flutter drive --keep-app-running: the app stays installed, set up
# (flutter test, and flutter drive stopping it, uninstall it).
"$FLUTTER" drive --keep-app-running --driver=test_driver/integration_test.dart --target=integration_test/phone_demo_test.dart -d "$SERIAL" \
  --dart-define=DEMO_URL="http://$HOST:47000" --dart-define=TEST_APP_CERT="$CERT"

fill_test

