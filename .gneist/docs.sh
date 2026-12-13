#!/bin/sh
# Exports the Symbolon guide to /work/website/dist, as
# .github/workflows/docs.yml did: the Resid repository's committed compiler
# builds resid-book, which exports every page of website/ to static HTML.
set -eu
FORGE=https://git.deweyfamily.synology.me
NDK=28.2.13676358

# The compiler, the book server and the libraries its Datastar SDK
# imports, side by side (resid-book's resid.toml: ../resid-datastar, ...),
# in /tmp/ci: the image's / is read-only to the job.
for r in resid resid-book resid-datastar resid-json resid-serial resid-toml; do
  git clone -q --depth 1 "$FORGE/$r.git" "/tmp/ci/$r"
done

# residc links with clang (GitHub: the runner's); here the NDK's.
yes | sdkmanager --install "ndk;$NDK" > /tmp/sdkmanager.log 2>&1 || { tail -n 40 /tmp/sdkmanager.log; exit 1; }
export PATH="$ANDROID_HOME/ndk/$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export RESID_HOME=/tmp/ci/resid/build/boot

cd /tmp/ci/resid
mkdir -p target
build/boot/stage2.bin tools/resid-manifest.resid -o target/resid-manifest --profile debug
cd /tmp/ci/resid-book
/tmp/ci/resid/target/resid-manifest depmap resid.toml deps.txt
/tmp/ci/resid/build/boot/stage2.bin src/site.resid -o resid-book --profile debug -depmap deps.txt
./resid-book export /work/website/book.toml /work/website/dist
