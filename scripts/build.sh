#!/bin/sh
# Builds the release binaries into dist/, each in a regular and a FIPS 140
# version, with their checksums.
set -eu
cd "$(dirname "$0")/.."

rm -rf dist
mkdir dist

for os in linux darwin windows; do
	for arch in amd64 arm64; do
		ext=
		[ "$os" = windows ] && ext=.exe

		for fips in off certified; do
			name=rypt
			[ "$fips" = certified ] && name=rypt-fips

			CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOFIPS140=$fips \
				go build -trimpath -ldflags="-s -w" \
				-o "dist/$name-$os-$arch$ext" ./cmd/rypt
		done
	done
done

cd dist
sha256sum rypt* > SHA256SUMS
