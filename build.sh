#!/usr/bin/env bash
# Membuat FileManager.apk. Butuh Linux + Rust (rustup) + JDK + Android SDK & NDK.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:?set ANDROID_HOME ke folder Android SDK}"
BT="$SDK/build-tools/$(ls "$SDK/build-tools" | sort -V | tail -1)"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
[ -f "$ANDROID_JAR" ] || ANDROID_JAR="$(ls "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/$(ls "$SDK/ndk" | sort -V | tail -1)}"
TOOLS="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

rm -rf build FileManager.apk
mkdir -p build/classes build/dex build/apk/lib/arm64-v8a build/apk/lib/armeabi-v7a

# 1. Rust -> librfm.so (HP 64-bit dan 32-bit)
rustup target add aarch64-linux-android armv7-linux-androideabi
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLS/aarch64-linux-android24-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$TOOLS/armv7a-linux-androideabi24-clang"
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cargo build --release --target aarch64-linux-android
cargo build --release --target armv7-linux-androideabi
cp target/aarch64-linux-android/release/librfm.so build/apk/lib/arm64-v8a/
cp target/armv7-linux-androideabi/release/librfm.so build/apk/lib/armeabi-v7a/

# 2. Resource + manifest
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/unsigned.apk -I "$ANDROID_JAR" --manifest AndroidManifest.xml \
  --min-sdk-version 24 --target-sdk-version 34 --version-code 1 --version-name 1.0 build/res.zip

# 3. Java -> classes.dex
javac --release 8 -encoding UTF-8 -classpath "$ANDROID_JAR" -d build/classes java/id/rfm/*.java
"$BT/d8" --release --min-api 24 --lib "$ANDROID_JAR" --output build/dex $(find build/classes -name '*.class')

# 4. Rakit, rapikan, tanda tangani
(cd build/dex && zip -q ../unsigned.apk classes.dex)
(cd build/apk && zip -qr ../unsigned.apk lib)
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
[ -f debug.keystore ] || keytool -genkeypair -keystore debug.keystore -storepass android -keypass android \
  -alias rfm -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Debug"
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android --out FileManager.apk build/aligned.apk
"$BT/apksigner" verify FileManager.apk
echo "SELESAI: $PWD/FileManager.apk"
