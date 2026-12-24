#!/usr/bin/env bash
# Repeatable CLI build script for Android native `libatago_ffi.so` and Kotlin UniFFI bindings (`AN-3a`).
# Usage:
#   ./scripts/build_android_ffi.sh              # builds arm64-v8a (default)
#   ./scripts/build_android_ffi.sh arm64-v8a x86_64
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export ANDROID_HOME="${ANDROID_HOME:-/home/galang/Android/Sdk}"
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_HOME}/ndk/29.0.14206865}"
API_LEVEL="${ANDROID_API_LEVEL:-26}"
PROFILE="${CARGO_PROFILE:-release}"
JNILIBS_DIR="${REPO_ROOT}/apps/android/app/src/main/jniLibs"
UNIFFI_OUT_DIR="${REPO_ROOT}/apps/android/app/src/main/java"

TOOLCHAIN_ROOT="${ATAGO_ANDROID_TOOLCHAIN:-${HOME}/.opt/atago-android-toolchain}"
if [ -d "${TOOLCHAIN_ROOT}" ]; then
  if [ -d "${TOOLCHAIN_ROOT}/rustup" ]; then
    export RUSTUP_HOME="${TOOLCHAIN_ROOT}/rustup"
  fi
  if [ -d "${TOOLCHAIN_ROOT}/cargo" ]; then
    export CARGO_HOME="${TOOLCHAIN_ROOT}/cargo"
    export PATH="${CARGO_HOME}/bin:${PATH}"
  fi
  if [ -d "${TOOLCHAIN_ROOT}/bin" ]; then
    export PATH="${TOOLCHAIN_ROOT}/bin:${PATH}"
  fi
fi

if [ "$#" -gt 0 ]; then
  ABIS=("$@")
else
  ABIS=("arm64-v8a")
fi

if [ ! -d "${NDK_HOME}" ]; then
  echo "ERROR: Android NDK not found at ${NDK_HOME}" >&2
  exit 1
fi

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}"
if [ ! -d "${TOOLCHAIN}" ]; then
  TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64"
fi
if [ ! -d "${TOOLCHAIN}" ]; then
  echo "ERROR: NDK LLVM toolchain not found under ${NDK_HOME}" >&2
  exit 1
fi

export PATH="${TOOLCHAIN}/bin:${PATH}"

build_abi() {
  local abi="$1"
  local target=""
  local clang_prefix=""
  local cargo_env_key=""
  case "${abi}" in
    arm64-v8a | aarch64-linux-android)
      abi="arm64-v8a"
      target="aarch64-linux-android"
      clang_prefix="aarch64-linux-android${API_LEVEL}"
      cargo_env_key="AARCH64_LINUX_ANDROID"
      ;;
    x86_64 | x86_64-linux-android)
      abi="x86_64"
      target="x86_64-linux-android"
      clang_prefix="x86_64-linux-android${API_LEVEL}"
      cargo_env_key="X86_64_LINUX_ANDROID"
      ;;
    *)
      echo "ERROR: Unsupported ABI '${abi}' (use arm64-v8a or x86_64)" >&2
      exit 1
      ;;
  esac

  local cc_bin="${TOOLCHAIN}/bin/${clang_prefix}-clang"
  local cxx_bin="${TOOLCHAIN}/bin/${clang_prefix}-clang++"
  local ar_bin="${TOOLCHAIN}/bin/llvm-ar"
  local ranlib_bin="${TOOLCHAIN}/bin/llvm-ranlib"

  if [ ! -x "${cc_bin}" ]; then
    echo "ERROR: NDK compiler not found at ${cc_bin}" >&2
    exit 1
  fi

  echo "=== Building atago-mobile-ffi for ${target} (${abi}) [profile=${PROFILE}, jobs=${CARGO_BUILD_JOBS}] ==="
  export "CC_${target//-/_}=${cc_bin}"
  export "CXX_${target//-/_}=${cxx_bin}"
  export "AR_${target//-/_}=${ar_bin}"
  export "RANLIB_${target//-/_}=${ranlib_bin}"
  export "CARGO_TARGET_${cargo_env_key}_LINKER=${cc_bin}"
  export "CARGO_TARGET_${cargo_env_key}_AR=${ar_bin}"

  if [ "${abi}" = "arm64-v8a" ] && [ -d "${TOOLCHAIN_ROOT}/openssl-arm64" ]; then
    export OPENSSL_STATIC=1
    export OPENSSL_DIR="${TOOLCHAIN_ROOT}/openssl-arm64"
    export OPENSSL_LIB_DIR="${TOOLCHAIN_ROOT}/openssl-arm64/lib"
    export OPENSSL_INCLUDE_DIR="${TOOLCHAIN_ROOT}/openssl-arm64/include"
    export AARCH64_LINUX_ANDROID_OPENSSL_STATIC=1
    export AARCH64_LINUX_ANDROID_OPENSSL_DIR="${TOOLCHAIN_ROOT}/openssl-arm64"
    export AARCH64_LINUX_ANDROID_OPENSSL_LIB_DIR="${TOOLCHAIN_ROOT}/openssl-arm64/lib"
    export AARCH64_LINUX_ANDROID_OPENSSL_INCLUDE_DIR="${TOOLCHAIN_ROOT}/openssl-arm64/include"
  fi

  local profile_flag=""
  local out_profile_dir="debug"
  if [ "${PROFILE}" = "release" ]; then
    profile_flag="--release"
    out_profile_dir="release"
  fi

  (
    cd "${REPO_ROOT}"
    cargo build -p atago-mobile-ffi --lib --target "${target}" ${profile_flag}
  )

  local so_src="${REPO_ROOT}/target/${target}/${out_profile_dir}/libatago_mobile_ffi.so"
  local so_dst_dir="${JNILIBS_DIR}/${abi}"
  mkdir -p "${so_dst_dir}"
  rm -f "${so_dst_dir}/libatago_ffi.so"
  cp "${so_src}" "${so_dst_dir}/libatago_mobile_ffi.so"
  echo "Copied ${so_dst_dir}/libatago_mobile_ffi.so"
}

FIRST_TARGET=""
for abi in "${ABIS[@]}"; do
  build_abi "${abi}"
  if [ -z "${FIRST_TARGET}" ]; then
    case "${abi}" in
      x86_64 | x86_64-linux-android) FIRST_TARGET="x86_64-linux-android" ;;
      *) FIRST_TARGET="aarch64-linux-android" ;;
    esac
  fi
done

OUT_PROFILE_DIR="debug"
if [ "${PROFILE}" = "release" ]; then
  OUT_PROFILE_DIR="release"
fi
LIB_FOR_BINDGEN="${REPO_ROOT}/target/${FIRST_TARGET}/${OUT_PROFILE_DIR}/libatago_mobile_ffi.so"

if ! command -v uniffi-bindgen >/dev/null 2>&1; then
  echo "ERROR: 'uniffi-bindgen' binary not found in PATH (expected under ${TOOLCHAIN_ROOT}/bin)." >&2
  exit 1
fi

echo "=== Generating Kotlin UniFFI bindings from ${LIB_FOR_BINDGEN} ==="
uniffi-bindgen generate --library "${LIB_FOR_BINDGEN}" --language kotlin --out-dir "${UNIFFI_OUT_DIR}"

if ! compgen -G "${UNIFFI_OUT_DIR}/uniffi/atago_ffi/*.kt" >/dev/null; then
  echo "ERROR: Expected Kotlin UniFFI bindings under ${UNIFFI_OUT_DIR}/uniffi/atago_ffi/*.kt were not generated." >&2
  exit 1
fi
if ! grep -q "class FfiOnboardingHandle" "${UNIFFI_OUT_DIR}/uniffi/atago_ffi/atago_ffi.kt" || \
   ! grep -q "class FfiLiveEngineHandle" "${UNIFFI_OUT_DIR}/uniffi/atago_ffi/atago_ffi.kt"; then
  echo "ERROR: Generated Kotlin UniFFI bindings are missing FfiOnboardingHandle or FfiLiveEngineHandle (check macro-scaffolding feature)." >&2
  exit 1
fi
if ! compgen -G "${UNIFFI_OUT_DIR}/uniffi/atago_owner_ffi/*.kt" >/dev/null; then
  echo "ERROR: Expected Kotlin UniFFI bindings under ${UNIFFI_OUT_DIR}/uniffi/atago_owner_ffi/*.kt were not generated." >&2
  exit 1
fi
if ! grep -q "class FfiOwnerAccessHandle" "${UNIFFI_OUT_DIR}/uniffi/atago_owner_ffi/atago_owner_ffi.kt" || \
   ! grep -q "class FfiOwnerOnboardingHandle" "${UNIFFI_OUT_DIR}/uniffi/atago_owner_ffi/atago_owner_ffi.kt"; then
  echo "ERROR: Generated Kotlin UniFFI bindings are missing FfiOwnerAccessHandle or FfiOwnerOnboardingHandle." >&2
  exit 1
fi

echo "=== Done ==="
