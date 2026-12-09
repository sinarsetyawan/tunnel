#!/usr/bin/env bash
# Build tunnelku-core untuk macOS (Apple Silicon + Intel) dan Linux, hasil di ../bin
set -euo pipefail
cd "$(dirname "$0")"
go mod tidy
go test ./...
mkdir -p ../bin
for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
  os=${target%/*}; arch=${target#*/}
  echo "build $os/$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "../bin/tunnelku-core-$os-$arch" .
done
echo "Selesai: $(ls ../bin)"
