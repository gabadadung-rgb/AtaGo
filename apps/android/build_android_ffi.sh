#!/usr/bin/env bash
# Deterministic CLI build script for Android native `libatago_ffi.so` (`AN-2`).
# Placed in `apps/android/` (NOT frozen `scripts/**`). Output `.so` files in `jniLibs/`
# are gitignored and never committed to the repository.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export ANDROID_HOME="${ANDROID_HOME:-/home/galang/Android/Sdk}"
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_HOME}/ndk/29.0.14206865}"
API_LEVEL="${ANDROID_API_LEVEL:-26}"
PROFILE="${CARGO_PROFILE:-release}"
TARGETS="${ANDROID_TARGETS:-aarch64-linux-android}"
JNILIBS_DIR="${SCRIPT_DIR}/app/src/main/jniLibs"
UNIFFI_OUT_DIR="${SCRIPT_DIR}/app/src/main/java"

if [ ! -d "${NDK_HOME}" ]; then
  echo "ERROR: Android NDK not found at ${NDK_HOME}" >&2
  exit 1
fi

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}"
if [ ! -d "${TOOLCHAIN}" ]; then
  # Fallback to linux-x86_64 on standard WSL/Linux hosts
  TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64"
fi
if [ ! -d "${TOOLCHAIN}" ]; then
  echo "ERROR: NDK LLVM toolchain not found under ${NDK_HOME}" >&2
  exit 1
fi

export PATH="${TOOLCHAIN}/bin:${PATH}"

build_target() {
  local target="$1"
  local abi=""
  local clang_prefix=""
  local cargo_env_key=""
  case "${target}" in
    aarch64-linux-android)
      abi="arm64-v8a"
      clang_prefix="aarch64-linux-android${API_LEVEL}"
      cargo_env_key="AARCH64_LINUX_ANDROID"
      ;;
    x86_64-linux-android)
      abi="x86_64"
      clang_prefix="x86_64-linux-android${API_LEVEL}"
      cargo_env_key="X86_64_LINUX_ANDROID"
      ;;
    *)
      echo "ERROR: Unsupported target '${target}'" >&2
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

  echo "=== Building atago-ffi for ${target} (${abi}) [profile=${PROFILE}, jobs=${CARGO_BUILD_JOBS}] ==="
  export "CC_${target//-/_}=${cc_bin}"
  export "CXX_${target//-/_}=${cxx_bin}"
  export "AR_${target//-/_}=${ar_bin}"
  export "RANLIB_${target//-/_}=${ranlib_bin}"
  export "CARGO_TARGET_${cargo_env_key}_LINKER=${cc_bin}"
  export "CARGO_TARGET_${cargo_env_key}_AR=${ar_bin}"

  local profile_flag=""
  local out_profile_dir="debug"
  if [ "${PROFILE}" = "release" ]; then
    profile_flag="--release"
    out_profile_dir="release"
  fi

  (
    cd "${REPO_ROOT}"
    # Note: set OPENSSL_DIR / OPENSSL_STATIC=1 externally if your target lacks prebuilt OpenSSL.
    cargo build -p atago-ffi --lib --target "${target}" ${profile_flag}
  )

  local so_src="${REPO_ROOT}/target/${target}/${out_profile_dir}/libatago_ffi.so"
  local so_dst_dir="${JNILIBS_DIR}/${abi}"
  mkdir -p "${so_dst_dir}"
  cp "${so_src}" "${so_dst_dir}/libatago_ffi.so"
  echo "Copied ${so_dst_dir}/libatago_ffi.so"
}

for t in ${TARGETS}; do
  build_target "${t}"
done

if command -v uniffi-bindgen >/dev/null 2>&1; then
  FIRST_TARGET="$(echo "${TARGETS}" | awk '{print $1}')"
  OUT_PROFILE_DIR="debug"
  if [ "${PROFILE}" = "release" ]; then
    OUT_PROFILE_DIR="release"
  fi
  LIB_FOR_BINDGEN="${REPO_ROOT}/target/${FIRST_TARGET}/${OUT_PROFILE_DIR}/libatago_ffi.so"
  echo "=== Generating Kotlin UniFFI bindings from ${LIB_FOR_BINDGEN} ==="
  uniffi-bindgen generate --library "${LIB_FOR_BINDGEN}" --language kotlin --out-dir "${UNIFFI_OUT_DIR}"
else
  echo "WARN: 'uniffi-bindgen' binary not found in PATH." >&2
  echo "WARN: Skipping automatic Kotlin binding generation (Cargo.lock is left untouched)." >&2
  echo "WARN: Install uniffi-bindgen matching uniffi 0.33.0 externally to emit uniffi/atago_ffi/*.kt." >&2
fi

echo "=== Done ==="
