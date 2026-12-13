#!/bin/sh
# Signs a release's SHA256SUMS with the release key (SPEC 30.5), as
# .github/workflows/sign.yml did, into /work/out/SHA256SUMS.sig: the
# Ed25519 signature over the file's exact bytes, in hex on one line.
#
# Not like GitHub: a manual run takes no input, so the release is the one
# for this branch's app version (symbolon-flutter/pubspec.yaml), and a job
# cannot add files to a release: SHA256SUMS.sig is a CI artifact, to attach
# to the release by hand.
#
# It first checks every line of SHA256SUMS against the asset it names and
# that every asset but the two checksum files has a line, so what it signs
# is what the release holds.
set -eu
FORGE=https://git.deweyfamily.synology.me
# The public half pinned in symbolon-resid/src/agent/release.resid.
RELEASE_PUB=551b2965d1076ef2b57cf90c811c924ae02872ff77d664fdc1433149b914f33c

v=$(sed -n 's/^version: *\([0-9][0-9.]*\)+[0-9]*$/\1/p' symbolon-flutter/pubspec.yaml)
test -n "$v" || { echo "no version in symbolon-flutter/pubspec.yaml"; exit 1; }
TAG="v$v"
echo "signing release $TAG"

rel=/tmp/rel
mkdir -p "$rel" && cd "$rel"
# The release's files, from its page (public repositories only).
curl -fsSL "$FORGE/r/$GNEIST_REPO/releases/$TAG" -o /tmp/page.html
grep -o "/r/$GNEIST_REPO/releases/$TAG/files/[^\"]*" /tmp/page.html | sort -u > /tmp/files
test -s /tmp/files || { echo "$TAG has no files"; exit 1; }
while read -r path; do
  curl -fsSL -o "${path##*/}" "$FORGE$path"
done < /tmp/files
ls -la
[ -s SHA256SUMS ] || { echo "$TAG has no SHA256SUMS"; exit 1; }
sha256sum -c --strict SHA256SUMS
for f in *; do
  case "$f" in SHA256SUMS|SHA256SUMS.sig) continue ;; esac
  grep -q "  $f\$" SHA256SUMS || { echo "$f has no line in SHA256SUMS"; exit 1; }
done

[ -n "${SYMBOLON_RELEASE_KEY:-}" ] || { echo "the repository has no SYMBOLON_RELEASE_KEY secret"; exit 1; }
umask 077
k=/tmp/k
trap 'rm -f "$k".*' EXIT
# The 32-byte seed as a PKCS#8 Ed25519 private key (RFC 8410).
{ printf '%s' 302e020100300506032b657004220420; printf '%s' "$SYMBOLON_RELEASE_KEY" | tr -d ' \n'; } | xxd -r -p > "$k.der"
openssl pkey -inform DER -in "$k.der" -out "$k.pem"
pub=$(openssl pkey -in "$k.pem" -pubout -outform DER | tail -c 32 | xxd -p -c 64)
[ "$pub" = "$RELEASE_PUB" ] || { echo "the secret is not the pinned release key"; exit 1; }
openssl pkeyutl -sign -inkey "$k.pem" -rawin -in SHA256SUMS -out sig.bin
openssl pkey -in "$k.pem" -pubout -out "$k.pub"
openssl pkeyutl -verify -pubin -inkey "$k.pub" -rawin -in SHA256SUMS -sigfile sig.bin
rm -f "$k".*
mkdir -p /work/out
xxd -p -c 64 sig.bin > /work/out/SHA256SUMS.sig
cat /work/out/SHA256SUMS.sig
