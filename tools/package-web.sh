#!/bin/bash
# The web viewer as a website of its own: dist/web/, to be put on any web server with https. It finds
# computers by their 设备码 (外网直连); nothing runs on the server.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-$PWD/target}/web-viewer
out=dist/web

(cd crates/web-viewer && env -u CARGO_TARGET_DIR cargo build --lib --profile web --target wasm32-unknown-unknown --target-dir "$target")
rm -rf "$out"
mkdir -p "$out"
cp crates/web/page/* crates/web/site/* "$out/"
cp "$target/wasm32-unknown-unknown/web/uulan_web_viewer.wasm" "$out/viewer.wasm"

# What the gateway's answers say otherwise (crates/web/src/http.rs).
rules="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' https: wss:; base-uri 'none'; form-action 'none'"
perl -pi -e 's|<html lang="zh-CN">|<html lang="zh-CN" data-site>|; s|(<meta charset="utf-8">)|$1\n<meta http-equiv="Content-Security-Policy" content="'"$rules"'">\n<meta name="referrer" content="no-referrer">|' "$out/index.html"
grep -q 'data-site' "$out/index.html" && grep -q 'Content-Security-Policy' "$out/index.html"

# The worker keeps one whole version of the page: it starts at once, and without this server.
files=$(cd "$out" && ls | grep -v '^sw\.js$' | sed "s/.*/'&'/" | paste -sd, -)
version=$(cat "$out"/* | shasum -a 256 | cut -c1-16)
perl -pi -e "s|'VERSION'|'uulan-$version'|; s|\\['FILES'\\]|['./',$files]|" "$out/sw.js"
grep -q "$version" "$out/sw.js" && grep -q "viewer.wasm" "$out/sw.js"
touch "$out/.nojekyll"
du -sh "$out"
