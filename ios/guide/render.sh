#!/bin/sh
# 把 App 的感應動畫（ios/Taishe/Guide.swift 的 sense）算成官網首頁用的連續畫面 site/assets/sense.webp：
#   ios/guide/render.sh
# 改了 Guide.swift 的感應動畫或護照封面就重跑，兩邊才會一樣。護照封面先從 passport-cover.svg 匯出：
#   "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless --allow-file-access-from-files --virtual-time-budget=4000 --window-size=640,904 --screenshot=/tmp/cover.png "file://$PWD/ios/guide/passport-cover.svg"
#   sips -s format jpeg -s formatOptions 90 /tmp/cover.png --out ios/Taishe/Assets.xcassets/passport-cover.imageset/passport-cover.jpg
set -e
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Render.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
plutil -create xml1 "$app/Info.plist"
plutil -insert CFBundleIdentifier -string tw.taishe.render "$app/Info.plist"
plutil -insert CFBundleExecutable -string render "$app/Info.plist"
plutil -insert LSUIElement -bool YES "$app/Info.plist"

# 產生圖名的那次不會編譯圖庫，所以跑兩次
for symbols in "" "--bundle-identifier tw.taishe.render --generate-swift-asset-symbols $work/symbols.swift"; do
	xcrun actool Taishe/Assets.xcassets --compile "$app/Resources" --platform macosx --ui-framework-family uikit --target-device mac --minimum-deployment-target 26.0 $symbols >/dev/null
done

# 顏色和護照欄位跟 App 共用同一段原始碼
{
	echo 'import SwiftUI'
	sed -n '/^extension Color {/,/^}/p' Taishe/Forum.swift
	sed -n '/^struct Passport: /,/^}/p' Taishe/Verify.swift
} > "$work/shared.swift"

sdk=$(xcrun --sdk macosx --show-sdk-path)
xcrun swiftc -parse-as-library -O -swift-version 5 -default-isolation MainActor -target arm64-apple-ios26.0-macabi -sdk "$sdk" \
	-Fsystem "$sdk/System/iOSSupport/System/Library/Frameworks" -I "$sdk/System/iOSSupport/usr/lib/swift" -L "$sdk/System/iOSSupport/usr/lib/swift" \
	Taishe/Guide.swift guide/render.swift "$work/shared.swift" "$work/symbols.swift" -o "$app/MacOS/render"
"$app/MacOS/render" "$work/sense.png"
cwebp -quiet -q 62 -alpha_q 90 -m 6 -sharp_yuv "$work/sense.png" -o ../site/assets/sense.webp
ls -l ../site/assets/sense.webp
