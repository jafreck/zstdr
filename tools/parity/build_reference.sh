#!/usr/bin/env bash
set -euo pipefail

# Builds pinned C zstd 1.5.7 reference binaries and the standalone c_ref_driver
# outside the Rust Cargo workspace (zero FFI, zero C deps in Cargo.toml).
#
# Usage:
#   tools/parity/build_reference.sh [--from-source | --system] [--out-dir DIR] [--build-scalar]
#
# Outputs (in OUT_DIR, default target/parity-ref):
#   c_ref_driver-opt     (optimized libzstd 1.5.7 driver)
#   zstd-ref-opt         (zstd 1.5.7 CLI binary)
#   c_ref_driver-scalar  (scalar-only ZSTD_DISABLE_ASM=1 driver, when --from-source --build-scalar)
#   zstd-ref-scalar      (scalar-only zstd 1.5.7 CLI, when --from-source --build-scalar)
#   zstd-1.5.7/          (extracted upstream source tree, when --from-source)
#   reference.env        (shell-sourceable paths and build metadata)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ZSTD_VERSION="1.5.7"
ZSTD_TARBALL_URL="https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/zstd-${ZSTD_VERSION}.tar.gz"
ZSTD_TARBALL_SHA256="eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3"

MODE="auto"
OUT_DIR="${REPO_ROOT}/target/parity-ref"
BUILD_SCALAR=0
CC_BIN="${CC:-cc}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source) MODE="source"; shift ;;
    --system)      MODE="system"; shift ;;
    --build-scalar) BUILD_SCALAR=1; shift ;;
    --out-dir)     OUT_DIR="$2"; shift 2 ;;
    -h|--help)
      sed -n '3,16p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

verify_zstd_cli_version() {
  local bin="$1"
  local ver
  ver="$("${bin}" --version 2>&1 || true)"
  if [[ "${ver}" != *"v${ZSTD_VERSION}"* ]]; then
    echo "ERROR: ${bin} is not zstd v${ZSTD_VERSION} (got: ${ver})" >&2
    return 1
  fi
}

verify_driver_version() {
  local drv="$1"
  local out
  out="$("${drv}" version)"
  if [[ "${out}" != *"\"version_string\":\"${ZSTD_VERSION}\""* ]]; then
    echo "ERROR: ${drv} is not libzstd ${ZSTD_VERSION} (got: ${out})" >&2
    return 1
  fi
}

detect_system_libzstd() {
  local inc="" lib="" cli=""
  if command -v zstd >/dev/null 2>&1; then
    cli="$(command -v zstd)"
  fi
  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libzstd; then
    local pv
    pv="$(pkg-config --modversion libzstd)"
    if [[ "${pv}" == "${ZSTD_VERSION}" ]]; then
      inc="$(pkg-config --variable=includedir libzstd)"
      lib="$(pkg-config --variable=libdir libzstd)"
    fi
  fi
  if [[ -z "${inc}" && -d "/opt/homebrew/opt/zstd/include" ]]; then
    inc="/opt/homebrew/opt/zstd/include"
    lib="/opt/homebrew/opt/zstd/lib"
    cli="/opt/homebrew/bin/zstd"
  fi
  if [[ -n "${inc}" && -f "${lib}/libzstd.a" && -n "${cli}" ]] && verify_zstd_cli_version "${cli}" 2>/dev/null; then
    echo "${cli}|${inc}|${lib}"
    return 0
  fi
  return 1
}

build_from_system() {
  local info cli inc lib
  info="$(detect_system_libzstd)" || {
    echo "ERROR: system zstd ${ZSTD_VERSION} + static libzstd.a not found. Re-run with --from-source." >&2
    exit 1
  }
  IFS='|' read -r cli inc lib <<< "${info}"

  cp -f "${cli}" "${OUT_DIR}/zstd-ref-opt"
  chmod +x "${OUT_DIR}/zstd-ref-opt"

  "${CC_BIN}" -O3 -Wall -Wextra -Werror \
    -I"${inc}" \
    "${SCRIPT_DIR}/c_ref_driver.c" \
    "${lib}/libzstd.a" -lpthread \
    -o "${OUT_DIR}/c_ref_driver-opt"

  verify_zstd_cli_version "${OUT_DIR}/zstd-ref-opt"
  verify_driver_version "${OUT_DIR}/c_ref_driver-opt"

  cat > "${OUT_DIR}/reference.env" <<EOF
ZSTD_REF_MODE=system
ZSTD_REF_VERSION=${ZSTD_VERSION}
ZSTD_REF_BIN=${OUT_DIR}/zstd-ref-opt
ZSTD_REF_DRIVER=${OUT_DIR}/c_ref_driver-opt
ZSTD_REF_CFLAGS="-O3 (system libzstd ${ZSTD_VERSION})"
ZSTD_REF_SCALAR_BIN=
ZSTD_REF_SCALAR_DRIVER=
ZSTD_REF_SOURCE_DIR=
EOF
  echo "Built system reference (${ZSTD_VERSION}) in ${OUT_DIR}"
}

build_from_source() {
  local tarball="${OUT_DIR}/zstd-${ZSTD_VERSION}.tar.gz"
  local src_dir="${OUT_DIR}/zstd-${ZSTD_VERSION}"
  local jobs
  jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

  if [[ ! -f "${tarball}" ]]; then
    echo "Downloading zstd ${ZSTD_VERSION} tarball..."
    curl -fsSL "${ZSTD_TARBALL_URL}" -o "${tarball}.tmp"
    mv "${tarball}.tmp" "${tarball}"
  fi

  local actual_sha
  actual_sha="$(sha256_file "${tarball}")"
  if [[ "${actual_sha}" != "${ZSTD_TARBALL_SHA256}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${tarball}: expected ${ZSTD_TARBALL_SHA256}, got ${actual_sha}" >&2
    exit 1
  fi

  if [[ ! -f "${src_dir}/lib/Makefile" || ! -f "${src_dir}/programs/Makefile" ]]; then
    rm -rf "${src_dir}"
    tar -xzf "${tarball}" -C "${OUT_DIR}"
  fi

  # 1. Optimized default build
  if [[ ! -x "${OUT_DIR}/zstd-ref-opt" || ! -x "${OUT_DIR}/c_ref_driver-opt" ]]; then
    local build_opt="${OUT_DIR}/build-opt"
    rm -rf "${build_opt}"
    cp -R "${src_dir}" "${build_opt}"
    make -C "${build_opt}/lib" -j"${jobs}" CC="${CC_BIN}" MOREFLAGS="-O3 -DZSTD_MULTITHREAD" libzstd.a >/dev/null
    make -C "${build_opt}/programs" -j"${jobs}" CC="${CC_BIN}" MOREFLAGS="-O3" HAVE_ZLIB=0 HAVE_LZMA=0 HAVE_LZ4=0 zstd >/dev/null
    cp -f "${build_opt}/programs/zstd" "${OUT_DIR}/zstd-ref-opt"
    "${CC_BIN}" -O3 -Wall -Wextra -Werror \
      -I"${build_opt}/lib" \
      "${SCRIPT_DIR}/c_ref_driver.c" \
      "${build_opt}/lib/libzstd.a" -lpthread \
      -o "${OUT_DIR}/c_ref_driver-opt"
    rm -rf "${build_opt}"
  fi
  verify_zstd_cli_version "${OUT_DIR}/zstd-ref-opt"
  verify_driver_version "${OUT_DIR}/c_ref_driver-opt"

  local scalar_bin=""
  local scalar_drv=""
  # 2. Optional scalar-only build (disables ASM/BMI2/SIMD huffman/decode assembly)
  if [[ "${BUILD_SCALAR}" -eq 1 ]]; then
    if [[ ! -x "${OUT_DIR}/zstd-ref-scalar" || ! -x "${OUT_DIR}/c_ref_driver-scalar" ]]; then
      local build_scalar="${OUT_DIR}/build-scalar"
      rm -rf "${build_scalar}"
      cp -R "${src_dir}" "${build_scalar}"
      local scalar_flags="-O3 -DZSTD_MULTITHREAD -DZSTD_DISABLE_ASM=1 -DDYNAMIC_BMI2=0"
      make -C "${build_scalar}/lib" -j"${jobs}" CC="${CC_BIN}" MOREFLAGS="${scalar_flags}" ZSTD_NO_ASM=1 libzstd.a >/dev/null
      make -C "${build_scalar}/programs" -j"${jobs}" CC="${CC_BIN}" MOREFLAGS="${scalar_flags}" ZSTD_NO_ASM=1 HAVE_ZLIB=0 HAVE_LZMA=0 HAVE_LZ4=0 zstd >/dev/null
      cp -f "${build_scalar}/programs/zstd" "${OUT_DIR}/zstd-ref-scalar"
      "${CC_BIN}" -O3 -Wall -Wextra -Werror \
        -I"${build_scalar}/lib" \
        "${SCRIPT_DIR}/c_ref_driver.c" \
        "${build_scalar}/lib/libzstd.a" -lpthread \
        -o "${OUT_DIR}/c_ref_driver-scalar"
      rm -rf "${build_scalar}"
    fi
    verify_zstd_cli_version "${OUT_DIR}/zstd-ref-scalar"
    verify_driver_version "${OUT_DIR}/c_ref_driver-scalar"
    scalar_bin="${OUT_DIR}/zstd-ref-scalar"
    scalar_drv="${OUT_DIR}/c_ref_driver-scalar"
  fi

  cat > "${OUT_DIR}/reference.env" <<EOF
ZSTD_REF_MODE=source
ZSTD_REF_VERSION=${ZSTD_VERSION}
ZSTD_REF_TARBALL_SHA256=${ZSTD_TARBALL_SHA256}
ZSTD_REF_BIN=${OUT_DIR}/zstd-ref-opt
ZSTD_REF_DRIVER=${OUT_DIR}/c_ref_driver-opt
ZSTD_REF_CFLAGS="-O3 (upstream zstd ${ZSTD_VERSION} source)"
ZSTD_REF_SCALAR_BIN=${scalar_bin}
ZSTD_REF_SCALAR_DRIVER=${scalar_drv}
ZSTD_REF_SCALAR_CFLAGS="-O3 -DZSTD_DISABLE_ASM=1 -DDYNAMIC_BMI2=0"
ZSTD_REF_SOURCE_DIR=${src_dir}
EOF
  echo "Built pinned source reference (${ZSTD_VERSION}, sha256=${ZSTD_TARBALL_SHA256}) in ${OUT_DIR}"
}

if [[ "${MODE}" == "system" ]]; then
  build_from_system
elif [[ "${MODE}" == "source" ]]; then
  build_from_source
else
  if detect_system_libzstd >/dev/null 2>&1 && [[ "${BUILD_SCALAR}" -eq 0 ]]; then
    build_from_system
  else
    build_from_source
  fi
fi
