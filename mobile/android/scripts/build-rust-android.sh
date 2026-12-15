#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/../.." && pwd)"

export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-/root/.agent-work/runtime/android-sdk}"
export ANDROID_HOME="${ANDROID_HOME:-$ANDROID_SDK_ROOT}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_SDK_ROOT/ndk/27.2.12479018}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/root/.agent-work/cache/meshharbor-android-target}"

PROFILE="release"
FEATURES="android-jni,rc-webrtc"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      shift
      ;;
    --release)
      PROFILE="release"
      shift
      ;;
    --no-rc)
      FEATURES="android-jni"
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: $0 [--release|--debug] [--no-rc]" >&2
      exit 1
      ;;
  esac
done

HOST_TAG="linux-x86_64"
case "$(uname -s)" in
  Darwin)
    HOST_TAG="darwin-x86_64"
    ;;
esac

TOOLCHAIN_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [[ ! -d "$TOOLCHAIN_BIN" ]]; then
  echo "Android NDK toolchain not found at $TOOLCHAIN_BIN" >&2
  exit 1
fi

export PATH="$HOME/.cargo/bin:$TOOLCHAIN_BIN:$PATH"

API_LEVEL=29
CLANG_AARCH64="$TOOLCHAIN_BIN/aarch64-linux-android${API_LEVEL}-clang"
CLANGXX_AARCH64="$TOOLCHAIN_BIN/aarch64-linux-android${API_LEVEL}-clang++"

if [[ ! -x "$CLANG_AARCH64" ]]; then
  echo "Missing NDK clang compiler: $CLANG_AARCH64" >&2
  exit 1
fi

export CC_aarch64_linux_android="$CLANG_AARCH64"
export CXX_aarch64_linux_android="$CLANGXX_AARCH64"
export AR_aarch64_linux_android="$TOOLCHAIN_BIN/llvm-ar"
export RANLIB_aarch64_linux_android="$TOOLCHAIN_BIN/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG_AARCH64"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$TOOLCHAIN_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="${CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/sysroot"

echo "==> Building meshharbor-mobile-core (aarch64-linux-android, profile=$PROFILE, features=$FEATURES)"
CARGO_ARGS=(
  build
  --manifest-path "$REPO_ROOT/Cargo.toml"
  -p meshharbor-mobile-core
  --target aarch64-linux-android
  --features "$FEATURES"
)
if [[ "$PROFILE" == "release" ]]; then
  CARGO_ARGS+=(--release)
fi

cargo "${CARGO_ARGS[@]}"

SO_SRC="$CARGO_TARGET_DIR/aarch64-linux-android/$PROFILE/libmeshharbor_mobile.so"
JNI_OUT_DIR="$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a"
SO_DST="$JNI_OUT_DIR/libmeshharbor_mobile.so"

if [[ ! -f "$SO_SRC" ]]; then
  echo "Expected shared library missing: $SO_SRC" >&2
  exit 1
fi

mkdir -p "$JNI_OUT_DIR"
cp -f "$SO_SRC" "$SO_DST"

if [[ "$PROFILE" == "release" && -x "$TOOLCHAIN_BIN/llvm-strip" ]]; then
  "$TOOLCHAIN_BIN/llvm-strip" --strip-unneeded "$SO_DST"
fi

echo "==> Installed: $SO_DST ($(du -h "$SO_DST" | awk '{print $1}'))"

if [[ -x "$TOOLCHAIN_BIN/llvm-nm" ]]; then
  echo "==> Verifying exported JNI symbols:"
  "$TOOLCHAIN_BIN/llvm-nm" -D "$SO_DST" | grep "Java_fans_itachi_meshharbor_core_NativeBridge_" || {
    echo "WARNING: Expected Java_fans_itachi_meshharbor_core_NativeBridge_* symbols not found!" >&2
    exit 1
  }
fi
