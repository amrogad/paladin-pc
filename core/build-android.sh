#!/bin/sh
# Builds the core for 64-bit Android phones and copies it into the Flutter app.
set -e
cd "$(dirname "$0")"
SDK="${ANDROID_HOME:-$LOCALAPPDATA/Android/Sdk}"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* | sort -V | tail -1)}"
BIN="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$BIN/aarch64-linux-android30-clang.cmd"
export CC_aarch64_linux_android="$BIN/aarch64-linux-android30-clang.cmd"
export AR_aarch64_linux_android="$BIN/llvm-ar.exe"
cargo build -j 2 --release --target aarch64-linux-android -p paladin-core
mkdir -p ../mobile/android/app/src/main/jniLibs/arm64-v8a
cp ../target/aarch64-linux-android/release/libpaladin_core.so ../mobile/android/app/src/main/jniLibs/arm64-v8a/
echo "copied libpaladin_core.so"
