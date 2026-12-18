#!/usr/bin/env bash
# Usage: tests/run_shm_soak.sh [duration_seconds]
# Env: CYBER_BUILD_DIR (default: <repo>/build), CXX (default: g++),
#      CYBER_GLOG_WRITE_LEN_TYPE or CPPFLAGS/CXXFLAGS for glog ABI overrides.
# Example: CYBER_BUILD_DIR=./build bash tests/run_shm_soak.sh 2
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BUILD_DIR=${CYBER_BUILD_DIR:-"$ROOT_DIR/build"}
DURATION=${1:-5}
CXX=${CXX:-g++}

if [[ ! -d "$BUILD_DIR" ]]; then
  echo "error: build directory not found: $BUILD_DIR" >&2
  echo "hint: set CYBER_BUILD_DIR to the CyberRT build tree" >&2
  exit 1
fi
if [[ ! -d "$BUILD_DIR/generated" ]]; then
  echo "error: generated headers not found: $BUILD_DIR/generated" >&2
  echo "hint: configure/build CyberRT in $BUILD_DIR or set CYBER_BUILD_DIR" >&2
  exit 1
fi
LIB_DIR=$BUILD_DIR
if [[ ! -e "$BUILD_DIR/libcyber.so" && -e "$BUILD_DIR/lib/libcyber.so" ]]; then
  LIB_DIR=$BUILD_DIR/lib
fi
if [[ ! -e "$LIB_DIR/libcyber.so" ]]; then
  echo "error: libcyber.so not found in $BUILD_DIR" >&2
  echo "hint: build CyberRT first or set CYBER_BUILD_DIR" >&2
  exit 1
fi

GLOG_TYPE=${CYBER_GLOG_WRITE_LEN_TYPE:-}
if [[ -z "$GLOG_TYPE" && "${CPPFLAGS:-} ${CXXFLAGS:-}" =~ -DCYBER_GLOG_WRITE_LEN_TYPE=([A-Za-z0-9_]+) ]]; then
  GLOG_TYPE=${BASH_REMATCH[1]}
fi
if [[ -z "$GLOG_TYPE" && -f "$BUILD_DIR/CMakeCache.txt" ]]; then
  if grep -Eiq '^CYBER_GLOG_WRITE_USES_SIZE_T:[^=]*=(1|on|true|yes)$' "$BUILD_DIR/CMakeCache.txt"; then
    GLOG_TYPE=size_t
  else
    GLOG_TYPE=int
  fi
fi
GLOG_TYPE=${GLOG_TYPE:-int}

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/shm_soak.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT

# shellcheck disable=SC2086
"$CXX" -std=c++20 -O2 -pthread \
  -DCYBER_GLOG_WRITE_LEN_TYPE="$GLOG_TYPE" \
  ${CPPFLAGS:-} ${CXXFLAGS:-} \
  -I"$ROOT_DIR" -I"$BUILD_DIR/generated" \
  -isystem /usr/include/eigen3 \
  "$ROOT_DIR/tests/shm_soak.cc" \
  -L"$LIB_DIR" -Wl,-rpath,"$LIB_DIR" \
  -lcyber -o "$TMP_DIR/shm_soak"

"$TMP_DIR/shm_soak" "$DURATION"
