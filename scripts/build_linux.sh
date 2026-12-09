#!/usr/bin/env bash
# Build quic_api (+ xquic, BoringSSL, libevent) as static libraries for Linux.
#
#   scripts/build_linux.sh
#
# The Linux counterpart of scripts/build_android.sh: same pinned dependencies, same
# output layout, so an application's build can point at either SDK. Everything is
# compiled -fPIC, so the archives can be linked into a shared library as well as
# into an executable. Needs only cmake, make and gcc/g++ (no Go, Ninja or clang).
#
# Environment:
#   JOBS        Parallel build jobs. Default: nproc. Use 1 on the 2 GB VMs.
#   ARCH        Output directory name. Default: uname -m.
#   BUILD_TYPE  CMake build type. Default: Release.
#   API_TESTS   1 (default) also builds build-linux/$ARCH/out/bin/api_selftest.
#
# Output: build-linux/$ARCH/out/{include,lib,bin}. Link an application with g++
# (BoringSSL needs the C++ runtime):
#   -lquic_api -lxquic-static -lssl -lcrypto -levent_core -lpthread -lm
set -euo pipefail

JOBS="${JOBS:-$(nproc)}"
ARCH="${ARCH:-$(uname -m)}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
API_TESTS="${API_TESTS:-1}"

LIBEVENT_VER=2.1.12-stable
LIBEVENT_URL="https://github.com/libevent/libevent/releases/download/release-${LIBEVENT_VER}/libevent-${LIBEVENT_VER}.tar.gz"
LIBEVENT_SHA256=92e6de1be9ec176428fd2367677e61ceffc2ee1cb119035037a27d346b0403bb

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ ! -f "$ROOT/boringssl/CMakeLists.txt" ]; then
    echo "boringssl submodule missing: run git submodule update --init --recursive" >&2
    exit 2
fi

B="$ROOT/build-linux/$ARCH"
DEPS="$ROOT/build-linux/_deps"
OUT="$B/out"
mkdir -p "$B" "$DEPS"

# CMake refuses a build directory that was configured from another checkout path.
reset_if_moved() {
    local dir="$1" cache="$1/CMakeCache.txt"
    [ -f "$cache" ] || return 0
    if ! grep -qx "CMAKE_CACHEFILE_DIR:INTERNAL=$dir" "$cache"; then
        echo "== $dir was configured at another path; rebuilding it"
        rm -rf "$dir"
    fi
}
reset_if_moved "$B/boringssl"
reset_if_moved "$B/libevent"
reset_if_moved "$B/xquic"

# Sections let the final link drop the parts of BoringSSL an application never calls.
SECTIONS="-ffunction-sections -fdata-sections"
COMMON=(
    -G "Unix Makefiles"
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON
)

echo "== BoringSSL ($ARCH)"
cmake -S "$ROOT/boringssl" -B "$B/boringssl" "${COMMON[@]}" -DBUILD_TESTING=OFF \
    -DCMAKE_C_FLAGS="$SECTIONS" -DCMAKE_CXX_FLAGS="$SECTIONS"
cmake --build "$B/boringssl" --target ssl crypto -j "$JOBS"
SSL_A="$(find "$B/boringssl" -name libssl.a | head -1)"
CRYPTO_A="$(find "$B/boringssl" -name libcrypto.a | head -1)"
[ -f "$SSL_A" ] && [ -f "$CRYPTO_A" ]

echo "== libevent $LIBEVENT_VER"
LE_SRC="$DEPS/libevent-$LIBEVENT_VER"
# The Android SDK build may already have fetched and verified the same tarball.
if [ ! -d "$LE_SRC" ] && [ -d "$ROOT/build-android/_deps/libevent-$LIBEVENT_VER" ]; then
    LE_SRC="$ROOT/build-android/_deps/libevent-$LIBEVENT_VER"
fi
if [ ! -d "$LE_SRC" ]; then
    curl -fL --retry 3 -o "$DEPS/libevent.tar.gz" "$LIBEVENT_URL"
    echo "$LIBEVENT_SHA256  $DEPS/libevent.tar.gz" | sha256sum -c -
    tar -xzf "$DEPS/libevent.tar.gz" -C "$DEPS"
fi
# libevent 2.1.12 declares cmake_minimum_required(3.1), which CMake 4 rejects, and
# only defines _GNU_SOURCE (needed for pipe2) the first time it is configured.
# Built from source rather than taken from the distribution so that it is PIC and
# the same version the Android SDK ships.
cmake -S "$LE_SRC" -B "$B/libevent" "${COMMON[@]}" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_C_FLAGS="-D_GNU_SOURCE $SECTIONS" \
    -DEVENT__LIBRARY_TYPE=STATIC \
    -DEVENT__DISABLE_OPENSSL=ON \
    -DEVENT__DISABLE_THREAD_SUPPORT=ON \
    -DEVENT__DISABLE_TESTS=ON \
    -DEVENT__DISABLE_REGRESS=ON \
    -DEVENT__DISABLE_SAMPLES=ON \
    -DEVENT__DISABLE_BENCHMARK=ON
cmake --build "$B/libevent" --target event_core_static -j "$JOBS"
EVENT_A="$B/libevent/lib/libevent_core.a"
[ -f "$EVENT_A" ]

# One include dir holding libevent's source headers plus its generated event-config.h.
rm -rf "$OUT"
mkdir -p "$OUT/include" "$OUT/lib" "$OUT/bin"
cp -r "$LE_SRC/include/." "$OUT/include/"
cp -r "$B/libevent/include/." "$OUT/include/"

echo "== xquic + quic_api"
# -Wno-error=dangling-pointer: src/tls/xqc_tls.c trips it under gcc >= 12 at -O2, and
# the tree builds with -Werror.
cmake -S "$ROOT" -B "$B/xquic" "${COMMON[@]}" \
    -DCMAKE_C_FLAGS="-Wno-error=dangling-pointer $SECTIONS" \
    -DSSL_TYPE=boringssl \
    -DSSL_PATH="$ROOT/boringssl" \
    -DSSL_INC_PATH="$ROOT/boringssl/include" \
    -DSSL_LIB_PATH="$SSL_A;$CRYPTO_A" \
    -DLIBEVENT_LIB="$EVENT_A" \
    -DLIBEVENT_INC_PATH="$OUT/include" \
    -DXQC_ENABLE_BBR2=1 \
    -DXQC_ENABLE_RENO=1 \
    -DXQC_ENABLE_EVENT_LOG=1 \
    -DXQC_ENABLE_TESTING=0 \
    -DGCOV=off \
    -DXQC_BUILD_APPS=OFF \
    -DXQC_BUILD_API_TESTS="$API_TESTS"
TARGETS=(quic_api)
if [ "$API_TESTS" = 1 ]; then
    TARGETS+=(api_selftest)
fi
cmake --build "$B/xquic" --target "${TARGETS[@]}" -j "$JOBS"

# Configuring writes include/xquic/xqc_configure.h into the source tree; it is tracked.
if ! git -C "$ROOT" diff --quiet -- include/xquic/xqc_configure.h; then
    echo "warning: include/xquic/xqc_configure.h changed; review before committing" >&2
fi

cp "$B/xquic/libquic_api.a" "$B/xquic/libxquic-static.a" "$SSL_A" "$CRYPTO_A" "$EVENT_A" "$OUT/lib/"
cp "$ROOT"/api/quic_api.h "$ROOT"/api/quic_rtp.h "$ROOT"/api/quic_fec.h "$OUT/include/"
cp -r "$ROOT/include/xquic" "$OUT/include/"
if [ "$API_TESTS" = 1 ]; then
    cp "$B/xquic/api_selftest" "$OUT/bin/"
fi

# What this SDK was built from, for builds that stamp it into their binaries.
git -C "$ROOT" describe --always --dirty --abbrev=12 > "$OUT/COMMIT" 2>/dev/null || echo unknown > "$OUT/COMMIT"

echo "== done: $OUT"
ls -l "$OUT/lib"
