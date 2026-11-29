#!/usr/bin/env bash
# Build an arm64 semantic test; optionally execute it on the specified adb device.
set -euo pipefail
NDK="${1:?usage: roundtrip.sh <ndk> <host> [adb serial]}"
HOST="${2:?host required}"
SERIAL="${3:-}"
EXT=""; case "$HOST" in windows-*) EXT=.exe ;; esac
CLANG="$NDK/toolchains/llvm/prebuilt/$HOST/bin/clang$EXT"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(mktemp -d)"
REMOTE="/data/local/tmp/ndkp-vmp-$(basename "$OUT")"
cleanup() {
  rm -rf "$OUT"
  if [[ -n "$SERIAL" ]]; then
    MSYS_NO_PATHCONV=1 adb -s "$SERIAL" shell rm -f "$REMOTE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
check_vmp_ir() {
  local ir="$1" mode="$2" name
  shift 2
  if [[ "$mode" == plain ]]; then
    if grep -Eq '^@gv_code_seg_|!ndkp\.vmp\.protected' "$ir"; then
      echo "[FAIL] no-flags compile produced VMP output: $ir" >&2
      return 1
    fi
  else
    for name in "$@"; do
      if ! grep -Eq "^@gv_code_seg_${name}[[:space:]]*=" "$ir"; then
        echo "[FAIL] $mode: selected function $name has no VMP bytecode: $ir" >&2
        return 1
      fi
    done
  fi
}
COMMON=(--target=aarch64-linux-android21 -O2 -fno-vectorize -fno-slp-vectorize)
"$CLANG" "${COMMON[@]}" -DREFERENCE -c "$DIR/concurrent.c" -o "$OUT/reference.o"
"$CLANG" "${COMMON[@]}" -c "$DIR/concurrent_driver.c" -o "$OUT/driver.o"
FUNCTIONS=(compute recurse callback_roundtrip)
for mode in plain vmp selfcheck selfcheck-entry; do
  FLAGS=()
  if [[ "$mode" != plain ]]; then
    FLAGS=(-mllvm -irobf-vmp -mllvm "-irobf-vm_functions=$(IFS=';'; echo "${FUNCTIONS[*]}")")
  fi
  if [[ "$mode" == selfcheck* ]]; then FLAGS+=(-mllvm -irobf-selfcheck); fi
  if [[ "$mode" == selfcheck-entry ]]; then FLAGS+=(-mllvm -irobf-selfcheck-entry); fi
  "$CLANG" "${COMMON[@]}" "${FLAGS[@]}" -S -emit-llvm "$DIR/concurrent.c" -o "$OUT/vmp.ll"
  check_vmp_ir "$OUT/vmp.ll" "$mode" "${FUNCTIONS[@]}"
  "$CLANG" "${COMMON[@]}" -c "$OUT/vmp.ll" -o "$OUT/vmp.o"
  # The interpreter calls libc++ exception helpers even when the input is C.
  "$CLANG" --driver-mode=g++ -static-libstdc++ "${COMMON[@]}" \
    "$OUT/driver.o" "$OUT/reference.o" "$OUT/vmp.o" -o "$OUT/test"
  if [[ -n "$SERIAL" ]]; then
    LOCAL_EXE="$OUT/test"
    if command -v cygpath >/dev/null 2>&1; then LOCAL_EXE="$(cygpath -m "$LOCAL_EXE")"; fi
    MSYS_NO_PATHCONV=1 adb -s "$SERIAL" push "$LOCAL_EXE" "$REMOTE" >/dev/null
    MSYS_NO_PATHCONV=1 adb -s "$SERIAL" shell chmod 700 "$REMOTE"
    MSYS_NO_PATHCONV=1 adb -s "$SERIAL" shell timeout 120 "$REMOTE"
    echo "[ok] $mode: eight threads, recursion, VM/native/VM callbacks"
  else
    echo "[ok] $mode: arm64 compile/link (device execution requires adb serial)"
  fi
done

# 全局地址槽：普通全局、窄整数、常量 GEP、多个指针及 TLS 的独立语义对照。
FUNCTIONS=(global_roundtrip global_tls indexed_records pick_callback callback_identity)
for opt in O0 O2; do
  "$CLANG" "${COMMON[@]}" -"$opt" -DREFERENCE -c "$DIR/global_slots.c" -o "$OUT/global-reference.o"
  "$CLANG" "${COMMON[@]}" -"$opt" -c "$DIR/global_slots_driver.c" -o "$OUT/global-driver.o"
  for mode in plain vmp selfcheck selfcheck-entry; do
    FLAGS=()
    if [[ "$mode" != plain ]]; then
      FLAGS=(-mllvm -irobf-vmp -mllvm "-irobf-vm_functions=$(IFS=';'; echo "${FUNCTIONS[*]}")")
    fi
    if [[ "$mode" == selfcheck* ]]; then FLAGS+=(-mllvm -irobf-selfcheck); fi
    if [[ "$mode" == selfcheck-entry ]]; then FLAGS+=(-mllvm -irobf-selfcheck-entry); fi
    "$CLANG" "${COMMON[@]}" -"$opt" "${FLAGS[@]}" -S -emit-llvm "$DIR/global_slots.c" -o "$OUT/global.ll"
    check_vmp_ir "$OUT/global.ll" "$mode" "${FUNCTIONS[@]}"
    "$CLANG" "${COMMON[@]}" -"$opt" -c "$OUT/global.ll" -o "$OUT/global.o"
    "$CLANG" --driver-mode=g++ -static-libstdc++ "${COMMON[@]}" \
      "$OUT/global-driver.o" "$OUT/global-reference.o" "$OUT/global.o" -o "$OUT/global-test"
    if [[ -n "$SERIAL" ]]; then
      LOCAL_EXE="$OUT/global-test"
      if command -v cygpath >/dev/null 2>&1; then LOCAL_EXE="$(cygpath -m "$LOCAL_EXE")"; fi
      MSYS_NO_PATHCONV=1 adb -s "$SERIAL" push "$LOCAL_EXE" "$REMOTE" >/dev/null
      MSYS_NO_PATHCONV=1 adb -s "$SERIAL" shell chmod 700 "$REMOTE"
      MSYS_NO_PATHCONV=1 adb -s "$SERIAL" shell timeout 30 "$REMOTE"
      echo "[ok] global slots $opt/$mode: globals, two pointers, GEP, eight TLS threads"
    else
      echo "[ok] global slots $opt/$mode: arm64 compile/link only"
    fi
  done
done
