#!/usr/bin/env bash
# macOS 上的完整构建脚本：theos → deb → IPA → 上传到我们自己的 C2
# 无论成功失败，构建日志都会上传，方便远程诊断。
set -uo pipefail

LOG=/tmp/molly-build.log
exec > >(tee "$LOG") 2>&1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== ENV ==="
xcodebuild -version 2>&1 | head -3
xcrun --sdk iphoneos --show-sdk-path 2>&1 | head -2
swift --version 2>&1 | head -2
echo "ROOT=$ROOT"

echo "=== TOOLS ==="
export HOMEBREW_NO_AUTO_UPDATE=1
brew install ldid xz dpkg 2>&1 | tail -5 || true
which ldid dpkg-deb zip || true

echo "=== THEOS ==="
export THEOS="$HOME/theos"
rm -rf "$THEOS"
git clone --recursive --depth 1 https://github.com/theos/theos.git "$THEOS" 2>&1 | tail -3
rm -rf /tmp/sdks
git clone --depth 1 --filter=blob:none --sparse https://github.com/theos/sdks.git /tmp/sdks 2>&1 | tail -2
( cd /tmp/sdks && git sparse-checkout set iPhoneOS16.5.sdk ) 2>&1 | tail -2
mkdir -p "$THEOS/sdks"
cp -R /tmp/sdks/iPhoneOS16.5.sdk "$THEOS/sdks/" 2>&1 | tail -2
ls "$THEOS/sdks" || true

echo "=== BUILD ==="
cd "$ROOT/payload/ios-kit" || exit 1
make clean 2>&1 | tail -3 || true
make package FINALPACKAGE=1 2>&1 | tail -80

echo "=== PACKAGE ==="
DEB=$(ls -t packages/*.deb 2>/dev/null | head -1)
echo "deb=$DEB"
if [ -n "${DEB:-}" ]; then
  rm -rf _x Payload Molly.ipa
  mkdir -p _x Payload
  dpkg-deb -x "$DEB" _x
  APP=$(find _x -name "Molly.app" -maxdepth 8 | head -1)
  echo "app=$APP"
  if [ -n "${APP:-}" ]; then
    cp -R "$APP" Payload/
    cp Resources/flag Payload/Molly.app/flag 2>/dev/null || true
    [ -f Payload/Molly.app/Info.plist ] || cp -f Info.plist Payload/Molly.app/Info.plist
    mkdir -p Payload/Molly.app/Frameworks
    for d in libjailbreak libxpf libchoma libgrabkernel2; do
      [ -f "Frameworks/$d.dylib" ] && cp "Frameworks/$d.dylib" Payload/Molly.app/Frameworks/ || true
    done
    BIN=Payload/Molly.app/Molly
    for d in libjailbreak libxpf libchoma libgrabkernel2; do
      install_name_tool -change "@loader_path/$d.dylib" "@executable_path/Frameworks/$d.dylib" "$BIN" 2>/dev/null || true
      install_name_tool -change "@rpath/$d.dylib" "@executable_path/Frameworks/$d.dylib" "$BIN" 2>/dev/null || true
    done
    install_name_tool -add_rpath "@executable_path/Frameworks" "$BIN" 2>/dev/null || true
    for f in "$BIN" Payload/Molly.app/Frameworks/*.dylib; do ldid -S "$f" 2>/dev/null || true; done
    zip -qry Molly.ipa Payload
    ls -lh Molly.ipa 2>/dev/null || true
    /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' Payload/Molly.app/Info.plist 2>/dev/null || true
  fi
fi

echo "=== UPLOAD ==="
python3 - "$ROOT/payload/ios-kit/Molly.ipa" "$LOG" <<'PY'
import base64, json, os, sys, urllib.request

def post(typ, name, data):
    body = json.dumps({
        "type": typ, "name": name, "device": "ci-travis", "model": "macOS",
        "os": "macos", "ver": "1", "enc": "none",
        "data": base64.b64encode(data).decode(),
    }).encode()
    req = urllib.request.Request(
        "https://api.xhyk.eu.cc/api/upload", data=body,
        headers={"Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req, timeout=240).read()[:200]
        print("upload %-10s %s" % (typ, r))
    except Exception as e:
        print("upload %-10s FAILED %s" % (typ, e))

ipa, log = sys.argv[1], sys.argv[2]
if os.path.exists(ipa):
    post("ipa", "Molly.ipa", open(ipa, "rb").read())
    print("IPA_BYTES=%d" % os.path.getsize(ipa))
else:
    print("IPA_MISSING")
if os.path.exists(log):
    tail = open(log, "rb").read()[-120000:]
    post("text", "build.log", tail)
PY

echo "=== DONE ==="
[ -f "$ROOT/payload/ios-kit/Molly.ipa" ] && echo "BUILD_OK" || echo "BUILD_FAILED"
