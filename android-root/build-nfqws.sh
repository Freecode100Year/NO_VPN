#!/usr/bin/env bash
# Cross-compile zapret2's nfqws2 (the NFQUEUE desync engine) for Android with the NDK.
#
#   ANDROID_NDK=/path/to/ndk android-root/build-nfqws.sh [abi ...]
#
# abi: arm64-v8a (default), armeabi-v7a, x86_64. No arg = all three.
# Needs: an NDK (r26+), curl, tar, make, a C toolchain for the host. Root is NOT needed to build.
#
# What it does, per ABI: cross-compiles zlib, Lua 5.4 (PUC), libmnl, libnfnetlink and the core
# of libnetfilter_queue, then builds zapret2 `make -C nfq2 android`. Output: out/<abi>/nfqws2.
#
# zapret2 is MIT (see its docs/LICENSE.txt). nfqws2 needs the Lua strategy scripts at runtime
# (lua/*.lua, passed with --lua-init=@file) and, on the device, NFQUEUE kernel support + root.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HERE/.build}"
OUT="$HERE/out"
API="${API:-26}"
ZAPRET2_REF="${ZAPRET2_REF:-master}"

ZLIB_VER=1.3.1
LUA_VER=5.4.7
MNL_VER=1.0.5
NFNL_VER=1.0.2
NFQ_VER=1.0.5

NDK="${ANDROID_NDK:-${ANDROID_NDK_HOME:-}}"
[ -n "$NDK" ] || { echo "set ANDROID_NDK to your NDK path"; exit 1; }
TB="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
[ -d "$TB" ] || { echo "NDK toolchain not found at $TB"; exit 1; }

ABIS=("$@"); [ ${#ABIS[@]} -gt 0 ] || ABIS=(arm64-v8a armeabi-v7a x86_64)

mkdir -p "$WORK/dl" "$WORK/src" "$OUT"

fetch() { # url file
  local url="$1" f="$WORK/dl/$2"
  [ -s "$f" ] || { echo "  download $2"; curl -fsSL -o "$f" "$url"; }
}

prepare_sources() {
  fetch "https://github.com/madler/zlib/releases/download/v$ZLIB_VER/zlib-$ZLIB_VER.tar.gz" zlib.tgz
  fetch "https://www.lua.org/ftp/lua-$LUA_VER.tar.gz" lua.tgz
  fetch "https://www.netfilter.org/projects/libmnl/files/libmnl-$MNL_VER.tar.bz2" mnl.tbz
  fetch "https://www.netfilter.org/projects/libnfnetlink/files/libnfnetlink-$NFNL_VER.tar.bz2" nfnl.tbz
  fetch "https://www.netfilter.org/projects/libnetfilter_queue/files/libnetfilter_queue-$NFQ_VER.tar.bz2" nfq.tbz
  if [ ! -d "$WORK/src/zapret2" ]; then
    echo "  clone zapret2 ($ZAPRET2_REF)"
    git clone --depth 1 -b "$ZAPRET2_REF" https://github.com/bol-van/zapret2 "$WORK/src/zapret2"
  fi
}

triple() { case "$1" in
  arm64-v8a) echo aarch64-linux-android;;
  armeabi-v7a) echo armv7a-linux-androideabi;;
  x86_64) echo x86_64-linux-android;;
  *) echo "bad abi $1" >&2; exit 1;; esac; }
host_triple() { case "$1" in
  arm64-v8a) echo aarch64-linux-android;;
  armeabi-v7a) echo arm-linux-androideabi;;
  x86_64) echo x86_64-linux-android;;
  esac; }

build_abi() {
  local abi="$1" trip host pfx S
  trip="$(triple "$abi")"; host="$(host_triple "$abi")"
  pfx="$WORK/stage-$abi"; rm -rf "$pfx"; mkdir -p "$pfx/lib" "$pfx/include"
  S="$WORK/src/$abi"; rm -rf "$S"; mkdir -p "$S"
  export CC="$TB/${trip}${API}-clang" AR="$TB/llvm-ar" RANLIB="$TB/llvm-ranlib" STRIP="$TB/llvm-strip"
  export CFLAGS="-fPIC -Os" LDFLAGS=""
  echo "== [$abi] extract =="
  tar -C "$S" -xf "$WORK/dl/zlib.tgz"; tar -C "$S" -xf "$WORK/dl/lua.tgz"
  tar -C "$S" -xf "$WORK/dl/mnl.tbz"; tar -C "$S" -xf "$WORK/dl/nfnl.tbz"; tar -C "$S" -xf "$WORK/dl/nfq.tbz"

  echo "== [$abi] zlib =="
  ( cd "$S/zlib-$ZLIB_VER" && CHOST="$host" ./configure --prefix="$pfx" --static >/dev/null && make -j4 libz.a >/dev/null && make install >/dev/null )

  echo "== [$abi] lua =="
  ( cd "$S/lua-$LUA_VER" && make -C src liblua.a CC="$CC" AR="$AR rc" RANLIB="$RANLIB" \
      MYCFLAGS="-DLUA_USE_POSIX -DLUA_USE_DLOPEN -fPIC -Os" >/dev/null
    mkdir -p "$pfx/include/lua5.4"
    cp src/lua.h src/luaconf.h src/lualib.h src/lauxlib.h "$pfx/include/lua5.4/"
    cp src/liblua.a "$pfx/lib/liblua.a" )

  echo "== [$abi] libmnl =="
  ( cd "$S/libmnl-$MNL_VER" && ./configure --host="$host" --prefix="$pfx" --enable-static --disable-shared >/dev/null && make -j4 >/dev/null && make install >/dev/null )

  echo "== [$abi] libnfnetlink =="
  ( cd "$S/libnfnetlink-$NFNL_VER" && ./configure --host="$host" --prefix="$pfx" --enable-static --disable-shared >/dev/null && make -j4 >/dev/null && make install >/dev/null )
  # bionic already ships linux/netfilter/nfnetlink.h; drop libnfnetlink's clashing bundled copy.
  printf '#ifndef _NFNETLINK_H\n#define _NFNETLINK_H\n#include <linux/netfilter/nfnetlink.h>\n#endif\n' \
    > "$pfx/include/libnfnetlink/linux_nfnetlink.h"

  echo "== [$abi] libnetfilter_queue (core only) =="
  ( cd "$S/libnetfilter_queue-$NFQ_VER"
    export LIBNFNETLINK_CFLAGS="-I$pfx/include" LIBNFNETLINK_LIBS="-L$pfx/lib -lnfnetlink"
    export LIBMNL_CFLAGS="-I$pfx/include" LIBMNL_LIBS="-L$pfx/lib -lmnl"
    ./configure --host="$host" --prefix="$pfx" --enable-static --disable-shared >/dev/null
    mkdir -p "$pfx/include/libnetfilter_queue"
    cp include/libnetfilter_queue/*.h "$pfx/include/libnetfilter_queue/"
    # nfqws uses only the core nfq_* API (not the extra/ packet helpers, which need headers bionic lacks).
    cd src
    "$CC" $CFLAGS -DHAVE_CONFIG_H -I.. -I../include -I"$pfx/include" -c libnetfilter_queue.c -o lnq.o
    "$CC" $CFLAGS -DHAVE_CONFIG_H -I.. -I../include -I"$pfx/include" -c nlmsg.c -o nlmsg.o
    "$AR" rcs "$pfx/lib/libnetfilter_queue.a" lnq.o nlmsg.o )

  echo "== [$abi] nfqws2 =="
  make -C "$WORK/src/zapret2/nfq2" clean >/dev/null 2>&1 || true
  make -C "$WORK/src/zapret2/nfq2" android \
    CC="$CC" PKG_CONFIG=false LUA_JIT=0 MODULES=0 MINSIZE= \
    LUA_CFLAGS="-I$pfx/include/lua5.4 -I$pfx/include" \
    LUA_LIB="-L$pfx/lib -llua" \
    LDFLAGS="-Wl,--gc-sections -pie" >/dev/null
  mkdir -p "$OUT/$abi"
  cp "$WORK/src/zapret2/nfq2/nfqws2" "$OUT/$abi/nfqws2"
  "$STRIP" "$OUT/$abi/nfqws2" 2>/dev/null || true
  echo "== [$abi] done: $(file "$OUT/$abi/nfqws2")"
}

prepare_sources
for a in "${ABIS[@]}"; do build_abi "$a"; done
echo
echo "nfqws2 binaries:"
for a in "${ABIS[@]}"; do ls -l "$OUT/$a/nfqws2"; done
