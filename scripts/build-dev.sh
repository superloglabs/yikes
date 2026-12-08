#!/bin/sh
# Builds Yikes.app with the Endpoint Security system extension, signs both with your
# Apple Development certificate and development provisioning profiles, and installs it
# to /Applications (macOS only activates system extensions from there).
#
# Usage:
#   APP_PROFILE=path/to/app.provisionprofile EXT_PROFILE=path/to/ext.provisionprofile scripts/build-dev.sh
#
# Optional: TEAM_ID (default HD5775RQJH), SIGN_ID (default: first "Apple Development" identity).
set -eu
cd "$(dirname "$0")/.."

TEAM_ID="${TEAM_ID:-HD5775RQJH}"
APP_ID="sh.yikes.Yikes"
EXT_ID="sh.yikes.Yikes.EndpointSecurity"
APP_PROFILE="${APP_PROFILE:-}"
EXT_PROFILE="${EXT_PROFILE:-}"

fail() { echo "error: $*" >&2; exit 1; }

# --- Checks -----------------------------------------------------------------
SIGN_ID="${SIGN_ID:-$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' | head -1)}"
[ -n "$SIGN_ID" ] || fail "no \"Apple Development\" signing certificate in your keychain. Create one at developer.apple.com → Certificates."
[ -n "$APP_PROFILE" ] && [ -f "$APP_PROFILE" ] || fail "set APP_PROFILE to the development provisioning profile for $APP_ID."
[ -n "$EXT_PROFILE" ] && [ -f "$EXT_PROFILE" ] || fail "set EXT_PROFILE to the development provisioning profile for $EXT_ID."

UDID="$(system_profiler SPHardwareDataType | sed -n 's/.*Provisioning UDID: //p')"
check_profile() { # profile, bundle id, required entitlement
  plist="$(security cms -D -i "$1")"
  echo "$plist" | grep -q "<string>$TEAM_ID.$2</string>" || fail "$1 is not for $TEAM_ID.$2"
  echo "$plist" | grep -q "$3" || fail "$1 does not include $3"
  echo "$plist" | grep -q "$UDID" || fail "$1 does not include this Mac ($UDID). Register it under Devices and regenerate the profile."
}
check_profile "$APP_PROFILE" "$APP_ID" "com.apple.developer.system-extension.install"
check_profile "$EXT_PROFILE" "$EXT_ID" "com.apple.developer.endpoint-security.client"

# --- Build ------------------------------------------------------------------
scripts/generate-rules.rb
swift build -c release --product Yikes
swift build -c release --product YikesExtension
BIN="$(swift build -c release --show-bin-path)"

OUT=build/dev
APP="$OUT/Yikes.app"
EXT="$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension"
rm -rf "$OUT"
mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
cp "$BIN/Yikes" "$APP/Contents/MacOS/Yikes"
cp "$BIN/YikesExtension" "$EXT/Contents/MacOS/$EXT_ID"
cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"
cp "$EXT_PROFILE" "$EXT/Contents/embedded.provisionprofile"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>$APP_ID</string>
  <key>CFBundleName</key><string>Yikes</string>
  <key>CFBundleExecutable</key><string>Yikes</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>$(date +%s)</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST

cat > "$EXT/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>$EXT_ID</string>
  <key>CFBundleName</key><string>Yikes Endpoint Security</string>
  <key>CFBundleExecutable</key><string>$EXT_ID</string>
  <key>CFBundlePackageType</key><string>SYSX</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>$(date +%s)</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSEndpointSecurityMachServiceName</key><string>$TEAM_ID.$EXT_ID.xpc</string>
  <key>NSSystemExtensionUsageDescription</key><string>Yikes blocks infostealers from reading your browser sessions, keychain and developer credentials.</string>
</dict></plist>
PLIST

ENT_DIR="$(mktemp -d)"
cat > "$ENT_DIR/ext.entitlements" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.developer.endpoint-security.client</key><true/>
  <key>com.apple.application-identifier</key><string>$TEAM_ID.$EXT_ID</string>
  <key>com.apple.developer.team-identifier</key><string>$TEAM_ID</string>
</dict></plist>
PLIST
cat > "$ENT_DIR/app.entitlements" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.developer.system-extension.install</key><true/>
  <key>com.apple.application-identifier</key><string>$TEAM_ID.$APP_ID</string>
  <key>com.apple.developer.team-identifier</key><string>$TEAM_ID</string>
</dict></plist>
PLIST

codesign --force --options runtime --timestamp=none --entitlements "$ENT_DIR/ext.entitlements" --sign "$SIGN_ID" "$EXT"
codesign --force --options runtime --timestamp=none --entitlements "$ENT_DIR/app.entitlements" --sign "$SIGN_ID" "$APP"
rm -rf "$ENT_DIR"
codesign --verify --deep --strict "$APP"

# --- Install ----------------------------------------------------------------
pkill -x Yikes 2>/dev/null || true
rm -rf /Applications/Yikes.app
ditto "$APP" /Applications/Yikes.app
echo "Installed /Applications/Yikes.app (signed by $SIGN_ID)."
echo "Open it and turn protection on from the menu bar."
