#!/usr/bin/env bash
# Build SatSet Yok v4: APK Android (native Java) + Desktop Electron (Windows x64)
# + SatSetYok-Setup.exe (installer Go) + SatSetYok-Portable.zip
# Kebutuhan: Node.js, Go 1.23+, JDK 17, Android SDK platform 34 + build-tools 34.0.0,
# Electron win32-x64 zip (diunduh otomatis ke ../.tools bila belum ada).
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
TOOLS="$ROOT/../.tools"
ELECTRON_VER="33.2.1"
ELECTRON_ZIP="${ELECTRON_ZIP:-$TOOLS/electron-v$ELECTRON_VER-win32-x64.zip}"

GO="${GO:-go}"; command -v "$GO" >/dev/null || GO="$TOOLS/go/bin/go"
export GOPATH="${GOPATH:-$TOOLS/gopath}"
export JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk}"
export PATH="$JAVA_HOME/bin:$PATH"
ANDROID_HOME="${ANDROID_HOME:-$TOOLS/android-sdk}"
BT="$ANDROID_HOME/build-tools/34.0.0"
AJ="$ANDROID_HOME/platforms/android-34/android.jar"
KEYSTORE="${KEYSTORE:-$ROOT/.signing/satsetyok.jks}"
if [ -z "${KEYSTORE_PASS:-}" ] && [ -f "$ROOT/.signing/password.txt" ]; then
  KEYSTORE_PASS="$(cat "$ROOT/.signing/password.txt")"
fi

mkdir -p release
echo "== Desktop Electron v4 (Windows x64) =="
if [ ! -f "$ELECTRON_ZIP" ]; then
  curl -L -o "$ELECTRON_ZIP" \
    "https://github.com/electron/electron/releases/download/v$ELECTRON_VER/electron-v$ELECTRON_VER-win32-x64.zip"
fi
rm -rf build/electron-app
mkdir -p build/electron-app
python3 - "$ELECTRON_ZIP" <<'PY'
import zipfile, sys, os
z = zipfile.ZipFile(sys.argv[1])
keep_locales = {"locales/en-US.pak", "locales/id.pak"}
for n in z.namelist():
    if n == "resources/default_app.asar":
        continue
    if n.startswith("locales/") and n not in keep_locales:
        continue
    z.extract(n, "build/electron-app")
print("electron diekstrak")
PY
APP=build/electron-app/resources/app
mkdir -p "$APP"
cp desktop-electron/package.json desktop-electron/main.js desktop-electron/preload.js \
   desktop-electron/core.js "$APP/"
cp -r desktop-electron/renderer desktop-electron/assets "$APP/"
mkdir -p "$APP/node_modules"
for m in qrcode dijkstrajs pngjs; do
  cp -r "desktop-electron/node_modules/$m" "$APP/node_modules/"
done
rm -rf "$APP/node_modules/qrcode/bin" "$APP/node_modules/qrcode/test" 2>/dev/null || true
mv build/electron-app/electron.exe build/electron-app/SatSetYok.exe
# Ikon + nama produk di exe (resedit, murni JS; opsional bila tersedia)
RESEDIT="$TOOLS/resedit/node_modules/.bin/resedit"
if [ -x "$RESEDIT" ]; then
  "$RESEDIT" --in build/electron-app/SatSetYok.exe --out build/electron-app/SatSetYok-icon.exe \
    --ignore-signed --icon "1,$ROOT/icon.ico" \
    --product-name "SatSet Yok" --product-version "4.0.2.0" \
    --file-version "4.0.2.0" --file-description "SatSet Yok - Kirim file cepat lewat WiFi lokal" \
    && mv build/electron-app/SatSetYok-icon.exe build/electron-app/SatSetYok.exe \
    && echo "ikon exe terpasang"
fi
# Payload installer + portable zip (kompresi maksimum)
python3 - <<'PY'
import zipfile, os
def pack(out, prefix=""):
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for root, dirs, files in os.walk("build/electron-app"):
            for f in files:
                p = os.path.join(root, f)
                z.write(p, os.path.join(prefix, os.path.relpath(p, "build/electron-app")))
pack("desktop/installer/payload.zip")
pack("release/SatSetYok-Portable.zip", "SatSet Yok")
print("payload + portable zip selesai")
PY
if command -v rsrc >/dev/null; then RSRC=rsrc; else RSRC="$TOOLS/gopath/bin/rsrc"; fi
if [ -x "$RSRC" ]; then
  "$RSRC" -ico icon.ico -arch amd64 -o desktop/installer/rsrc_windows_amd64.syso
fi
(cd desktop/installer && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO" build -trimpath \
  -ldflags="-s -w -H windowsgui" -o ../../release/SatSetYok-Setup.exe .)

echo "== Android APK (Java murni + ZXing QR, tanpa Gradle/AndroidX) =="
cd android
rm -rf build && mkdir -p build/classes build/gen
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/unsigned.apk -I "$AJ" --manifest AndroidManifest.xml \
  --java build/gen build/res.zip
javac -encoding UTF-8 -source 17 -target 17 -classpath "$AJ:libs/zxing-core-3.5.3.jar" -d build/classes \
  $(find src build/gen -name '*.java')
"$BT/d8" --min-api 29 --lib "$AJ" --output build/dex.zip $(find build/classes -name '*.class') libs/zxing-core-3.5.3.jar
python3 - <<'PY'
import zipfile, shutil
shutil.copy('build/unsigned.apk', 'build/with-dex.apk')
with zipfile.ZipFile('build/dex.zip') as z:
    dex = z.read('classes.dex')
with zipfile.ZipFile('build/with-dex.apk', 'a', zipfile.ZIP_DEFLATED) as z:
    z.writestr('classes.dex', dex)
PY
"$BT/zipalign" -p -f 4 build/with-dex.apk build/aligned.apk
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEYSTORE_PASS" --ks-key-alias satsetyok \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out ../release/SatSetYok.apk build/aligned.apk
rm -f ../release/SatSetYok.apk.idsig
cd "$ROOT"

echo "== Selesai =="
ls -lh release/
(cd release && sha256sum SatSetYok.apk SatSetYok-Setup.exe SatSetYok-Portable.zip)
