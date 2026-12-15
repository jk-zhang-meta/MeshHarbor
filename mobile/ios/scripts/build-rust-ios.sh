#!/usr/bin/env bash
# Build both MeshHarbor iOS Rust static libraries for device & simulator,
# verify zero WebRTC symbols in the NEPacketTunnelProvider library,
# stage into mobile/ios/Frameworks/, and generate MeshHarbor.xcodeproj via XcodeGen.
#
# Target environment: macOS with Xcode 16+/27.0, XcodeGen 2.46+, Rust 1.95+
# with targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"

PROFILE="release"
BUILD_DEVICE=1
BUILD_SIM=1
RUN_XCODEGEN=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      shift
      ;;
    --device-only)
      BUILD_SIM=0
      shift
      ;;
    --sim-only)
      BUILD_DEVICE=0
      shift
      ;;
    --skip-xcodegen)
      RUN_XCODEGEN=0
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: build-rust-ios.sh [--debug] [--device-only | --sim-only] [--skip-xcodegen]
  Compiles:
    1. libmeshharbor_mobile_vpn.a  (--no-default-features --features vpn-core)
       Strictly WebRTC-free for NEPacketTunnelProvider (<20 MiB RSS budget) & ShareExtension.
    2. libmeshharbor_mobile_app.a  (--no-default-features --features vpn-core,rc-webrtc)
       Includes WebRTC viewer & host support for Main App & ReplayKit Broadcast Extension.
  Stages into mobile/ios/Frameworks/{iphoneos,iphonesimulator,include}/
  and generates mobile/ios/MeshHarbor.xcodeproj via xcodegen.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

# Ensure cc-rs / ring resolve the per-target Apple SDK cleanly instead of host macOS SDK.
unset SDKROOT
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

CARGO_PROFILE_ARGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_PROFILE_ARGS+=(--release)
fi

TARGETS=()
if [[ "${BUILD_DEVICE}" -eq 1 ]]; then
  TARGETS+=("aarch64-apple-ios")
fi
if [[ "${BUILD_SIM}" -eq 1 ]]; then
  TARGETS+=("aarch64-apple-ios-sim")
fi

# Verify rustup targets are installed.
for target in "${TARGETS[@]}"; do
  if ! rustup target list --installed | grep -qx "${target}"; then
    echo "Installing missing Rust target: ${target}"
    rustup target add "${target}"
  fi
done

FRAMEWORKS_DIR="${IOS_DIR}/Frameworks"
mkdir -p "${FRAMEWORKS_DIR}/iphoneos" "${FRAMEWORKS_DIR}/iphonesimulator" "${FRAMEWORKS_DIR}/include"
cp "${REPO_ROOT}/crates/mobile-core/include/meshharbor_mobile.h" "${FRAMEWORKS_DIR}/include/meshharbor_mobile.h"

# Use isolated target dirs per feature set to avoid Cargo rebuild churn.
VPN_TARGET_DIR="${REPO_ROOT}/target/ios-vpn"
APP_TARGET_DIR="${REPO_ROOT}/target/ios-app"

sdk_subdir_for_target() {
  case "$1" in
    aarch64-apple-ios) echo "iphoneos" ;;
    aarch64-apple-ios-sim) echo "iphonesimulator" ;;
    *) echo "Unsupported target: $1" >&2; exit 1 ;;
  esac
}

echo "==> Building MeshHarbor mobile-core for iOS (profile=${PROFILE}, deployment=${IPHONEOS_DEPLOYMENT_TARGET})"

for target in "${TARGETS[@]}"; do
  sdk_dir="$(sdk_subdir_for_target "${target}")"

  echo ""
  echo "--> [1/2] Building WebRTC-free VPN staticlib (${target})..."
  CARGO_TARGET_DIR="${VPN_TARGET_DIR}" \
    cargo build \
      --manifest-path "${REPO_ROOT}/Cargo.toml" \
      -p meshharbor-mobile-core \
      --lib \
      --target "${target}" \
      --no-default-features \
      --features vpn-core \
      ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}

  vpn_src="${VPN_TARGET_DIR}/${target}/${PROFILE}/libmeshharbor_mobile.a"
  vpn_dst="${FRAMEWORKS_DIR}/${sdk_dir}/libmeshharbor_mobile_vpn.a"
  cp "${vpn_src}" "${vpn_dst}"

  # Guardrail: verify zero WebRTC symbols leaked into the NetworkExtension archive.
  if nm -gU "${vpn_dst}" 2>/dev/null | grep -qiE "webrtc_ice|webrtc_sctp|webrtc_dtls|webrtc_peer_connection"; then
    echo "ERROR: WebRTC symbols detected in ${vpn_dst}! NEPacketTunnelProvider MUST stay WebRTC-free." >&2
    exit 1
  fi
  echo "    Staged ${vpn_dst} ($(du -h "${vpn_dst}" | awk '{print $1}')) [WebRTC-free verified]"

  echo "--> [2/2] Building full App/Broadcast staticlib with rc-webrtc (${target})..."
  CARGO_TARGET_DIR="${APP_TARGET_DIR}" \
    cargo build \
      --manifest-path "${REPO_ROOT}/Cargo.toml" \
      -p meshharbor-mobile-core \
      --lib \
      --target "${target}" \
      --no-default-features \
      --features vpn-core,rc-webrtc \
      ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}

  app_src="${APP_TARGET_DIR}/${target}/${PROFILE}/libmeshharbor_mobile.a"
  app_dst="${FRAMEWORKS_DIR}/${sdk_dir}/libmeshharbor_mobile_app.a"
  cp "${app_src}" "${app_dst}"
  echo "    Staged ${app_dst} ($(du -h "${app_dst}" | awk '{print $1}'))"
done

if [[ "${RUN_XCODEGEN}" -eq 1 ]]; then
  echo ""
  echo "==> Generating MeshHarbor.xcodeproj via XcodeGen..."
  if ! command -v xcodegen >/dev/null 2>&1; then
    echo "ERROR: xcodegen not found. Install via 'brew install xcodegen'." >&2
    exit 1
  fi
  (cd "${IOS_DIR}" && xcodegen generate)
fi

echo ""
echo "==> Done! Open ${IOS_DIR}/MeshHarbor.xcodeproj or run:"
echo "    xcodebuild -project ${IOS_DIR}/MeshHarbor.xcodeproj -scheme MeshHarbor -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build"
