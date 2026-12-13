#!/bin/sh
# Builds the Android app, as .github/workflows/apk.yml did: the agent
# (libsymbolon.so for arm64-v8a and x86_64, tools/bundle-agent.sh), then
# the APK, into /work/out.
#
#   .gneist/apk.sh           push, pull request: debug-signed without the keystore
#   .gneist/apk.sh release   tag pipeline: release-signed only, plus SHA256SUMS
#
# Secrets (environment): ANDROID_KEYSTORE_BASE64, ANDROID_KEYSTORE_PASSWORD,
# ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD, RESID_SIGNING_KEY (hex seed),
# PYLON_CERT_SHA256 (optional; was a repository variable on GitHub).
set -eu
mode=${1:-}
FORGE=https://git.deweyfamily.synology.me
# A Resid release, not its master: the agent in the APK must match the
# Linux binaries built by hand against the same release.
RESID_REF=v0.16.0
# The Resid packages, each at a fixed commit.
RESID_JSON=937cda69ae9d15caed7a3c6fb3cce5b51b10ab4d
RESID_CSV=516886ae77dc57d01294e92d5f2b9b2dc55ff9bb
RESID_SERIAL=32a664b26e6c5dad3f58c82f3f1e69e5b539e0f2
FLUTTER=3.50.1
# The NDK Flutter 3.50.1 builds with (flutter.ndkVersion); its clang, lld
# and AArch64 builtins also build the agent (GitHub: the runner's clang).
NDK=28.2.13676358

# Only a release-signed APK goes out (Obtainium updates an installed app
# only from an APK signed with the same key): fail before the long build.
if [ "$mode" = release ] && [ -z "${ANDROID_KEYSTORE_BASE64:-}" ]; then
  echo "no release keystore in the secrets: not building a debug-signed release APK"
  exit 1
fi

echo "== sources"
# In /tmp/ci: the image's / is read-only to the job, and resid.toml's
# paths (../../resid-json from /work/symbolon-resid) point there. The CI
# checkout's resid.toml is pointed at /tmp/ci instead (relative paths, as
# before).
git -c advice.detachedHead=false clone -q --depth 1 --branch "$RESID_REF" "$FORGE/resid.git" /tmp/ci/resid
for p in "resid-json $RESID_JSON" "resid-csv $RESID_CSV" "resid-serial $RESID_SERIAL"; do
  set -- $p
  git clone -q "$FORGE/$1.git" "/tmp/ci/$1"
  git -C "/tmp/ci/$1" -c advice.detachedHead=false checkout -q "$2"
done

sed -i 's#"\.\./\.\./resid-#"../../tmp/ci/resid-#' /work/symbolon-resid/resid.toml
grep -q '"../../tmp/ci/resid-json"' /work/symbolon-resid/resid.toml

echo "== toolchain"
yes | sdkmanager --install "ndk;$NDK" > /tmp/sdkmanager.log 2>&1 || { tail -n 40 /tmp/sdkmanager.log; exit 1; }
NDK_HOME="$ANDROID_HOME/ndk/$NDK"
RESID_AARCH64_BUILTINS=$(find "$NDK_HOME" -name 'libclang_rt.builtins-aarch64-android.a' | head -1)
test -n "$RESID_AARCH64_BUILTINS"
export RESID_AARCH64_BUILTINS
export RESID_HOME=/tmp/ci/resid/build/boot
# Resid commits the compiler (stage2.bin), not the residc wrapper.
mkdir -p /tmp/ci/bin
printf '#!/bin/sh\nexec /tmp/ci/resid/build/boot/stage2.bin "$@"\n' > /tmp/ci/bin/residc
chmod +x /tmp/ci/bin/residc
PATH_BASE="/tmp/ci/bin:$PATH"
export PATH="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH_BASE"
mkdir -p /tmp/ci/resid/target
/tmp/ci/resid/build/boot/stage2.bin /tmp/ci/resid/tools/resid-manifest.resid -o /tmp/ci/resid/target/resid-manifest --profile debug
export MANIFEST=/tmp/ci/resid/target/resid-manifest

echo "== signing material"
keys=/tmp/keys
trap 'rm -rf "$keys"' EXIT
(umask 077 && mkdir -p "$keys")
if [ -n "${RESID_SIGNING_KEY:-}" ]; then
  (umask 077 && printf '%s\n' "$RESID_SIGNING_KEY" > "$keys/resid-ed25519.key")
else
  residc keygen "$keys" > /dev/null
fi
export RESID_SIGNING_KEY="$keys/resid-ed25519.key"
if [ -n "${ANDROID_KEYSTORE_BASE64:-}" ]; then
  (umask 077 && printf '%s' "$ANDROID_KEYSTORE_BASE64" | base64 -d > "$keys/release.jks")
  export ANDROID_KEYSTORE="$keys/release.jks"
  signed=release
else
  signed=debug
fi
unset ANDROID_KEYSTORE_BASE64

echo "== agent for Android"
(cd /work/symbolon-flutter && RESIDC=residc RESID_MEM_LIMIT=14000 RESID_LIB=/tmp/ci/resid/lib bash tools/bundle-agent.sh)
export PATH="$PATH_BASE"

if [ -n "${PYLON_CERT_SHA256:-}" ]; then
  echo "== apps allowed to use the SSH agent"
  f=/work/symbolon-flutter/android/app/src/main/res/values/ssh_agent_callers.xml
  {
    echo '<?xml version="1.0" encoding="utf-8"?>'
    echo '<resources>'
    echo '    <string-array name="ssh_agent_callers">'
    for c in $(echo "$PYLON_CERT_SHA256" | tr ',' ' '); do
      echo "$c" | grep -Eq '^[0-9A-Fa-f:]{64,95}$' || { echo "bad certificate digest: $c" >&2; exit 1; }
      echo "        <item>$c</item>"
    done
    echo '    </string-array>'
    echo '</resources>'
  } > "$f.new"
  mv "$f.new" "$f"
  cat "$f"
fi

echo "== Java 25 and Flutter $FLUTTER"
mkdir -p /tmp/ci/jdk
curl -fsSL https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse |
  tar --no-same-owner -xz -C /tmp/ci/jdk --strip-components=1
test -x /tmp/ci/jdk/bin/java
export JAVA_HOME=/tmp/ci/jdk
git -c advice.detachedHead=false clone -q --depth 1 --branch "$FLUTTER" https://github.com/flutter/flutter.git /tmp/ci/flutter
# Flutter unpacks its downloads with tar, which as root would chown them:
# not allowed without capabilities.
export TAR_OPTIONS=--no-same-owner
export PATH="/tmp/ci/flutter/bin:$JAVA_HOME/bin:$PATH"
flutter config --no-analytics > /dev/null
flutter --version

# Flutter's own Gradle build declares no plugin repositories, so its
# Kotlin plugins came from the Gradle Plugin Portal alone, which failed
# once: Maven Central and Google first, the portal last.
mkdir -p "$HOME/.gradle/init.d"
cat > "$HOME/.gradle/init.d/repositories.gradle" <<'EOF'
beforeSettings { settings ->
    settings.pluginManagement.repositories {
        mavenCentral()
        google()
        gradlePluginPortal()
    }
}
EOF
# Not on GitHub: the project asks for an 8 GB heap, and a job here has
# about 5 GB, beside Flutter's ~1 GB Dart compiler. User-level properties
# override android/gradle.properties.
cat > "$HOME/.gradle/gradle.properties" <<'EOF'
org.gradle.jvmargs=-Xmx1280m -XX:MaxMetaspaceSize=640m -XX:ReservedCodeCacheSize=192m -XX:+UseSerialGC -Dfile.encoding=UTF-8
kotlin.compiler.execution.strategy=in-process
org.gradle.workers.max=1
EOF
# The wrapper's own JVM (Flutter's gradlew sets no -Xmx) would take 1.25 GB.
export GRADLE_OPTS=-Xmx128m

echo "== test and build the APK"
cd /work/symbolon-flutter
flutter pub get
flutter analyze
flutter test
# Once more after a minute if it fails: a repository's hiccup should not
# cost the release its APK.
flutter build apk --release || { echo "the build failed; trying once more in 60 s"; sleep 60; flutter build apk --release; }

# The release asset is symbolon-vX.Y.Z.apk, the name Obtainium follows.
if [ "$mode" = release ]; then name="symbolon-$GNEIST_TAG"; else name="symbolon-$GNEIST_COMMIT"; fi
[ "$signed" = release ] || name="$name-debug-signed"
out=/work/out
mkdir -p "$out"
cp build/app/outputs/flutter-apk/app-release.apk "$out/$name.apk"
cd "$out"
if [ "$mode" = release ]; then
  # SHA256SUMS lists every asset of the release: the publish job's (the
  # extension) is fetched from the release, its APK line replaced.
  curl -fsSL "$FORGE/r/$GNEIST_REPO/releases/$GNEIST_TAG/files/SHA256SUMS" -o sums.old
  grep -v " $name.apk\$" sums.old > sums.new || true
  sha256sum "$name.apk" >> sums.new
  sort -k2 sums.new > SHA256SUMS
  rm -f sums.old sums.new
  cat SHA256SUMS
else
  sha256sum "$name.apk" > "$name.apk.sha256"
fi
ls -la "$out"
