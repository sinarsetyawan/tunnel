#!/usr/bin/env bash
# Build MBG (Wails) tanpa CLI wails: go build + bundel .app + dmg / exe Windows.
#   ./build.sh            arsitektur laptop ini
#   ARCH=amd64 ./build.sh Mac Intel
#   DEVTOOLS=1 ./build.sh  untuk mencoba: klik kanan -> Inspect Element (Console)
#   NO_DMG=1 ./build.sh    lewati pembuatan dmg
#   GOOS=windows ./build.sh             exe Windows (amd64; ARCH=arm64 untuk Windows ARM)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=..
TARGET="${GOOS:-darwin}"
if [ "$TARGET" = windows ]; then ARCH="${ARCH:-amd64}"; else ARCH="${ARCH:-$(go env GOARCH)}"; fi
unset GOOS
VERSION="${VERSION:-1.1.0}"
APP=build/MBG.app

# 1. Helper root (tunnelku-core) dari ../core - selalu dibangun ulang untuk target ini,
#    supaya perubahan di core/ pasti ikut (cache Go membuatnya cepat kalau tidak berubah).
#    core/build.sh tetap dipakai untuk menjalankan tes + membangun semua platform.
EXT=""; [ "$TARGET" = windows ] && EXT=".exe"
HELPER="$ROOT/bin/tunnelku-core-$TARGET-$ARCH$EXT"
mkdir -p "$ROOT/bin"
(cd "$ROOT/core" && CGO_ENABLED=0 GOOS="$TARGET" GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" -o "$HELPER" .)
mkdir -p assets/helper
cp "$HELPER" "assets/helper/tunnelku-core$EXT"

# Windows: driver Wintun resmi (https://www.wintun.net), dicek checksum-nya.
if [ "$TARGET" = windows ]; then
  WINTUN_ZIP=.cache/wintun-0.14.1.zip
  WINTUN_SHA=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
  mkdir -p .cache
  [ -f "$WINTUN_ZIP" ] || curl -fsSL -o "$WINTUN_ZIP" https://www.wintun.net/builds/wintun-0.14.1.zip
  echo "$WINTUN_SHA  $WINTUN_ZIP" | shasum -a 256 -c - >/dev/null \
    || { echo "Checksum $WINTUN_ZIP tidak cocok; hapus berkasnya lalu coba lagi." >&2; exit 1; }
  unzip -o -q -j "$WINTUN_ZIP" "wintun/bin/$ARCH/wintun.dll" -d assets/helper/
fi

# 2. Daftar admin (tidak ikut git)
if [ -f "$ROOT/config/admins.json" ]; then
  cp "$ROOT/config/admins.json" assets/admins.json
else
  echo "Peringatan: $ROOT/config/admins.json tidak ada; aplikasi dibangun tanpa admin." >&2
  echo '{"admins":[]}' > assets/admins.json
fi

# 3. Tampilan (frontend/src) disalin apa adanya; Go menanamnya dari frontend/dist.
rm -rf frontend/dist && mkdir -p frontend/dist
cp frontend/src/{index.html,app.js,api-wails.js,style.css,logo.png} frontend/dist/

# 4. Biner Windows: satu exe, helper + wintun.dll + tampilan ditanam di dalamnya.
if [ "$TARGET" = windows ]; then
  OUT=build/windows
  mkdir -p "$OUT"
  EXE="$OUT/MBG.exe"
  # Ikon + manifest (GUI, DPI-aware, minta hak administrator lewat UAC) + info versi.
  # Berkas rsrc_windows_*.syso otomatis ikut ditautkan go build untuk Windows saja.
  rm -f rsrc_windows_*.syso
  # go-winres dibangun sekali dari cache modul ke .cache/. "go run paket@versi" selalu
  # mengecek status deprecated ke proxy.golang.org, yang diblokir antivirus kantor.
  WINRES="$PWD/.cache/go-winres-v0.3.3"
  if [ ! -x "$WINRES" ]; then
    WINRES_SRC=$(go mod download -json github.com/tc-hib/go-winres@v0.3.3 | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')
    mkdir -p .cache
    (cd "$WINRES_SRC" && GOFLAGS=-mod=mod go build -o "$WINRES" .)
  fi
  "$WINRES" simply --arch "$ARCH" --out rsrc \
    --icon "$ROOT/build/icon.png" --manifest gui --admin \
    --product-name MBG --file-description MBG --original-filename MBG.exe \
    --product-version "$VERSION.0" --file-version "$VERSION.0"
  CGO_ENABLED=0 GOOS=windows GOARCH="$ARCH" \
    go build -tags "desktop,production${DEVTOOLS:+,devtools}" -trimpath -ldflags "-s -w -H windowsgui" -o "$EXE" .
  ZIP="build/MBG-$VERSION-windows-$ARCH.zip"
  rm -f "$ZIP"
  (cd "$OUT" && zip -q -9 "../$(basename "$ZIP")" MBG.exe)
  rm -f rsrc_windows_*.syso
  du -sh "$EXE" "$ZIP"
  exit 0
fi

# 4. Biner macOS
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
CGO_ENABLED=1 GOARCH="$ARCH" MACOSX_DEPLOYMENT_TARGET=13.0 CGO_LDFLAGS="-framework UniformTypeIdentifiers" \
  go build -tags "desktop,production${DEVTOOLS:+,devtools}" -trimpath -ldflags "-s -w" -o "$APP/Contents/MacOS/MBG" .

# 5. Bundel
cp "$ROOT/build/icon.icns" "$APP/Contents/Resources/icon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>MBG</string>
  <key>CFBundleDisplayName</key><string>MBG</string>
  <key>CFBundleExecutable</key><string>MBG</string>
  <key>CFBundleIdentifier</key><string>com.tunnelku.app</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict>
</plist>
PLIST
codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true   # tanda tangan ad-hoc

# 6. dmg
if [ -n "${NO_DMG:-}" ]; then du -sh "$APP"; exit 0; fi
DMG="build/MBG-$VERSION-wails-$ARCH.dmg"
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -quiet -volname MBG -srcfolder "$STAGE" -format ULFO "$DMG"
rm -rf "$STAGE"
du -sh "$APP" "$DMG"
