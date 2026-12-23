#!/usr/bin/env bash
# Builds the npm packages into packaging/dist/npm from the compiled binaries.
# Needs: cargo target dirs filled (build-all.sh does that). Does not publish.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/packaging/dist/npm"
VERSION=$(awk -F'"' '/^version *=/{print $2; exit}' "$ROOT/Cargo.toml")
BIN=$(awk '/^\[\[bin\]\]/{b=1;next} b&&/^name *=/{gsub(/.*= *"|".*/,"");print;exit}' "$ROOT/Cargo.toml")
NAME=ai-lockfile
REPO_URL=https://github.com/cr0hn/ai-lockfile
# triple|node platform-arch|os|cpu
TARGETS="aarch64-apple-darwin|darwin-arm64|darwin|arm64
x86_64-apple-darwin|darwin-x64|darwin|x64
x86_64-unknown-linux-musl|linux-x64|linux|x64
aarch64-unknown-linux-musl|linux-arm64|linux|arm64
x86_64-pc-windows-msvc|win32-x64|win32|x64"

rm -rf "$OUT"; mkdir -p "$OUT"
PLATFORMS_JSON="{"; OPTDEPS="{"
while IFS='|' read -r triple key os cpu; do
  exe="$BIN"; [ "$os" = win32 ] && exe="$BIN.exe"
  src="$ROOT/target/$triple/release/$exe"
  [ -f "$src" ] || { echo "missing $src" >&2; exit 1; }
  # npm's spam filter rejected the name "-win32-x64", so that package is "-windows-x64".
  pkg="$NAME-${key/win32/windows}"
  d="$OUT/$pkg"; mkdir -p "$d/bin"
  cp "$src" "$d/bin/$exe"; chmod +x "$d/bin/$exe"
  cat > "$d/package.json" <<JSON
{
  "name": "$pkg",
  "version": "$VERSION",
  "description": "Prebuilt $BIN binary for $key (installed by $NAME)",
  "license": "MIT OR Apache-2.0",
  "repository": "$REPO_URL",
  "os": ["$os"],
  "cpu": ["$cpu"],
  "files": ["bin", "LICENSE-*"]
}
JSON
  cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$d/"
  PLATFORMS_JSON+="\"$key\":\"$pkg\","
  OPTDEPS+="\"$pkg\":\"$VERSION\","
done <<< "$TARGETS"
PLATFORMS_JSON="${PLATFORMS_JSON%,}}"; OPTDEPS="${OPTDEPS%,}}"

m="$OUT/$NAME"; mkdir -p "$m/bin"
sed "s|__PLATFORMS__|$PLATFORMS_JSON|; s|__BIN__|$BIN|g" "$ROOT/packaging/npm/main/bin/launcher.js.tpl" > "$m/bin/$BIN.js"
chmod +x "$m/bin/$BIN.js"
cat > "$m/package.json" <<JSON
{
  "name": "$NAME",
  "version": "$VERSION",
  "description": "ai.lock: a lockfile for the AI side of Python and TypeScript projects, checked in the build",
  "license": "MIT OR Apache-2.0",
  "repository": "$REPO_URL",
  "homepage": "$REPO_URL",
  "keywords": ["ai", "agents", "lockfile", "mcp", "ci"],
  "bin": { "$BIN": "bin/$BIN.js" },
  "files": ["bin", "README.md", "LICENSE-*"],
  "optionalDependencies": $OPTDEPS
}
JSON
cp "$ROOT/packaging/pypi/README.md" "$m/README.md"
cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$m/"
for p in "$OUT"/*/; do (cd "$p" && npm pack --silent --pack-destination "$OUT" >/dev/null); done
echo "npm packages in $OUT"
