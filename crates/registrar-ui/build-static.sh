#!/bin/sh
# Build the static registration UI into crates/registrar-ui/static.
set -eu
cd "$(dirname "$0")"

wasm-pack build --target web --release --out-dir pkg

rm -rf static
mkdir -p static/pkg
cp web/index.html web/app.js web/style.css web/aup.txt static/
cp pkg/registrar_ui.js pkg/registrar_ui_bg.wasm static/pkg/
printf 'Built %s/static\n' "$(pwd)"
