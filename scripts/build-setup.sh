#!/bin/sh
# Builds the one-file installer: target/release/paladin-setup.exe, carrying the release paladin.exe and
# paladin-app.exe built just before it.
set -e
cd "$(dirname "$0")/.."
cargo build --release --bin paladin --bin paladin-app -j 2
PALADIN_PAYLOAD="$(pwd -W 2>/dev/null || pwd)/target/release" cargo build --release --features setup --bin paladin-setup -j 2
ls -l target/release/paladin-setup.exe
