#!/bin/sh
# Builds the release files into ./dist: sh build.sh [version] [arch...]
# (Git Bash on Windows works too.)
set -e
cd "$(dirname "$0")"
VERSION=${1:-dev}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- arm64 mipsle mips

rm -rf dist
mkdir -p dist
for arch in "$@"; do
	echo "build $arch"
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOMIPS=softfloat \
		go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "dist/awg-lite-linux-$arch" .
done
cp install.sh packaging/S99awg-lite README.md THIRD_PARTY_LICENSES dist/
[ ! -f LICENSE ] || cp LICENSE dist/

cd dist
# everything for an offline install; modes are set here because Windows has none
tar --owner=0 --group=0 --mode=755 -czf "../awg-lite-$VERSION.tar.gz" ./*
mv "../awg-lite-$VERSION.tar.gz" .
for arch in "$@"; do gzip -9 -n -k "awg-lite-linux-$arch"; done
sha256sum *.gz install.sh S99awg-lite | sed 's/ \*/  /' > SHA256SUMS
cat SHA256SUMS
