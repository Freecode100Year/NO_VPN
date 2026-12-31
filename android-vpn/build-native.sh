#!/usr/bin/env bash
# Builds the native pieces of the non-root NO_VPN app into app/src/main/jniLibs/<abi>/:
#   libciadpi.so           ByeDPI (ciadpi) SOCKS5 proxy with DPI desync — run as a subprocess
#   libhev-socks5-tunnel.so hev-socks5-tunnel (tun2socks, with its bundled JNI) — loaded in-process
# Sources are the git checkouts under android-vpn/.src (byedpi, hev-socks5-tunnel).
# Needs the Android NDK. Reproducible from a clean checkout.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/.src"
NDK="${ANDROID_NDK_HOME:-$(ls -d /opt/android-sdk/ndk/* | sort -V | tail -1)}"
API=26
ABIS="arm64-v8a armeabi-v7a x86_64"
T="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
JNILIBS="$HERE/app/src/main/jniLibs"

cc_for() { # abi -> clang target
    case "$1" in
        arm64-v8a)   echo "$T/aarch64-linux-android$API-clang" ;;
        armeabi-v7a) echo "$T/armv7a-linux-androideabi$API-clang" ;;
        x86_64)      echo "$T/x86_64-linux-android$API-clang" ;;
    esac
}

rm -rf "$JNILIBS"
mkdir -p "$JNILIBS"

echo "==> Building ByeDPI (ciadpi)"
for abi in $ABIS; do
    CC="$(cc_for "$abi")"
    mkdir -p "$JNILIBS/$abi"
    make -C "$SRC/byedpi" clean >/dev/null 2>&1 || true
    make -C "$SRC/byedpi" CC="$CC" LDFLAGS="-pie" -j"$(nproc)"
    cp "$SRC/byedpi/ciadpi" "$JNILIBS/$abi/libciadpi.so"
    make -C "$SRC/byedpi" clean >/dev/null 2>&1 || true
    echo "    $abi: libciadpi.so built"
done

echo "==> Building hev-socks5-tunnel (tun2socks + JNI) via ndk-build"
cd "$SRC/hev-socks5-tunnel"
"$NDK/ndk-build" \
    NDK_PROJECT_PATH=. \
    APP_BUILD_SCRIPT=Android.mk \
    NDK_APPLICATION_MK=Application.mk \
    APP_ABI="$ABIS" \
    APP_PLATFORM="android-$API" \
    -j"$(nproc)"
for abi in $ABIS; do
    cp "$SRC/hev-socks5-tunnel/libs/$abi/libhev-socks5-tunnel.so" "$JNILIBS/$abi/"
    echo "    $abi: libhev-socks5-tunnel.so built"
done

echo "==> Done. jniLibs:"
find "$JNILIBS" -type f | sort
