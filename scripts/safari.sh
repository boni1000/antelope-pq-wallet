#!/bin/bash
# Safari: wrap dist/extension in a macOS + iOS app with Apple's converter (needs Xcode), then build the macOS app.
# The Xcode project in safari/ is generated; rerun this after every `npm run build`.
#   scripts/safari.sh            convert + build the macOS app (ad-hoc signed, for local testing)
#   scripts/safari.sh ios        also compile the iOS app for the simulator (no signing)
# To try it on macOS: Safari > Settings > Advanced > "Show features for web developers", then
# Develop > "Allow Unsigned Extensions"; open the built app once; enable the extension in Safari > Settings > Extensions.
set -euo pipefail
cd "$(dirname "$0")/.."
APP="Antelope PQ Wallet"
test -f dist/extension/manifest.json || npm run build
# Safari copy of the extension: adds nativeMessaging, used for the vault copy in safari-native/
rm -rf dist/safari-extension && cp -R dist/extension dist/safari-extension
node -e 'const f="dist/safari-extension/manifest.json",fs=require("fs"),m=JSON.parse(fs.readFileSync(f));m.permissions=[...new Set([...m.permissions,"nativeMessaging"])];fs.writeFileSync(f,JSON.stringify(m,null,2))'
rm -rf safari
xcrun safari-web-extension-converter dist/safari-extension \
  --project-location safari --app-name "$APP" --bundle-identifier io.github.boni1000.antelope-pq-wallet \
  --swift --copy-resources --no-open --no-prompt --force
cp safari-native/SafariWebExtensionHandler.swift "safari/$APP/Shared (Extension)/SafariWebExtensionHandler.swift"
PROJ="safari/$APP/$APP.xcodeproj"
xcodebuild -project "$PROJ" -scheme "$APP (macOS)" -configuration Debug -derivedDataPath safari/build \
  CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= build | tail -3
echo "macOS app: $(ls -d safari/build/Build/Products/Debug/*.app)"
if [ "${1:-}" = ios ]; then
  xcodebuild -project "$PROJ" -scheme "$APP (iOS)" -configuration Debug -sdk iphonesimulator -derivedDataPath safari/build-ios \
    CODE_SIGNING_ALLOWED=NO build | tail -3
fi
