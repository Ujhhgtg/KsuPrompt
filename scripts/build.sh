#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"

PROFILE="release"
VERSION=""
VERSION_CODE=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --debug)
            PROFILE="debug"
            shift
            ;;
        --release)
            PROFILE="release"
            shift
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --version-code)
            VERSION_CODE="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--release|--debug] [--version <ver>] [--version-code <code>]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

if [ -z "$VERSION" ]; then
    VERSION="$(awk -F= '$1=="version"{print $2}' "$ROOT_DIR/module/module.prop")"
fi
if [ -z "$VERSION_CODE" ]; then
    VERSION_CODE="$(awk -F= '$1=="versionCode"{print $2}' "$ROOT_DIR/module/module.prop")"
fi

# Resolve Android SDK & NDK portably (local dev & GitHub Actions).
ANDROID_SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
if [ ! -d "$ANDROID_SDK" ]; then
    echo "Android SDK not found (checked ANDROID_HOME, ANDROID_SDK_ROOT, \$HOME/android-sdk)" >&2
    exit 1
fi
export ANDROID_HOME="$ANDROID_SDK"

NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
    NDK_DIR="$(python3 - "$ANDROID_SDK/ndk" <<'PY'
import os, sys
root = sys.argv[1]
if os.path.isdir(root):
    dirs = [os.path.join(root, d) for d in os.listdir(root) if os.path.isdir(os.path.join(root, d))]
    if dirs:
        dirs.sort()
        print(dirs[-1])
PY
)"
fi
if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
    echo "Android NDK not found (checked ANDROID_NDK_HOME, ANDROID_NDK_LATEST_HOME, \$ANDROID_HOME/ndk)" >&2
    exit 1
fi

TOOLCHAIN_BIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN_BIN/aarch64-linux-android31-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$TOOLCHAIN_BIN/llvm-ar"

if [ ! -x "$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" ]; then
    echo "NDK linker not executable: $CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" >&2
    exit 1
fi

STAGE_DIR="$DIST_DIR/stage-$PROFILE"
OUT_ZIP="$DIST_DIR/ksuprompt-${VERSION}-${PROFILE}-arm64.zip"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bpf" "$STAGE_DIR/bin" "$STAGE_DIR/zygisk"

echo "==> [1/5] Compiling eBPF probe (observe.bpf.o)"
clang -target bpf -O2 -Wall -Werror \
    -c "$ROOT_DIR/crates/ksuprompt-ebpf/bpf/observe.bpf.c" \
    -o "$STAGE_DIR/bpf/observe.bpf.o"

echo "==> [2/5] Cross-compiling Rust binaries and Zygisk module ($PROFILE, aarch64-linux-android)"
cd "$ROOT_DIR"
CARGO_ARGS=(build --target aarch64-linux-android -p ksuprompt-supervisor -p ksuprompt-authorize -p ksuprompt-zygisk)
if [ "$PROFILE" = "release" ]; then
    CARGO_ARGS+=(--release)
fi
cargo "${CARGO_ARGS[@]}"

TARGET_OUT="$ROOT_DIR/target/aarch64-linux-android/$PROFILE"
cp "$TARGET_OUT/ksupromptd" "$STAGE_DIR/bin/ksupromptd"
cp "$TARGET_OUT/ksuprompt-authorize" "$STAGE_DIR/bin/ksuprompt-authorize"
cp "$TARGET_OUT/libksuprompt_zygisk.so" "$STAGE_DIR/zygisk/arm64-v8a.so"

echo "==> [3/5] Building Kotlin app_process host (host.dex, $PROFILE) via Gradle"
cd "$ROOT_DIR/host"
GRADLE_DEBUG_FLAG="false"
[ "$PROFILE" = "debug" ] && GRADLE_DEBUG_FLAG="true"
gradle :app:buildDex -PksupromptDebug="$GRADLE_DEBUG_FLAG" --no-daemon
cp "$ROOT_DIR/host/app/build/dex/host.dex" "$STAGE_DIR/host.dex"

echo "==> [4/5] Staging module files and generating SHA-256 checksums"
cp "$ROOT_DIR/module/module.prop" "$STAGE_DIR/"
cp "$ROOT_DIR/module/customize.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/verify.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/emulated-soft-reboot.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/post-fs-data.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/late-load.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/service.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/action.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/host-launcher.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/uninstall.sh" "$STAGE_DIR/"
cp "$ROOT_DIR/module/sepolicy.rule" "$STAGE_DIR/"

# Stamp version & versionCode into staged module.prop
python3 - "$STAGE_DIR/module.prop" "$VERSION" "$VERSION_CODE" <<'PY'
import sys
path, ver, code = sys.argv[1], sys.argv[2], sys.argv[3]
lines = []
with open(path, "r", encoding="utf-8") as f:
    for line in f:
        if line.startswith("version="):
            lines.append(f"version={ver}\n")
        elif line.startswith("versionCode="):
            lines.append(f"versionCode={code}\n")
        else:
            lines.append(line)
with open(path, "w", encoding="utf-8") as f:
    f.writelines(lines)
PY

chmod 0755 \
    "$STAGE_DIR/bin/ksupromptd" \
    "$STAGE_DIR/bin/ksuprompt-authorize" \
    "$STAGE_DIR/customize.sh" \
    "$STAGE_DIR/verify.sh" \
    "$STAGE_DIR/emulated-soft-reboot.sh" \
    "$STAGE_DIR/post-fs-data.sh" \
    "$STAGE_DIR/late-load.sh" \
    "$STAGE_DIR/service.sh" \
    "$STAGE_DIR/action.sh" \
    "$STAGE_DIR/host-launcher.sh" \
    "$STAGE_DIR/uninstall.sh"

# Build canonical file inventory and per-file SHA-256 sidecars portably with Python
python3 - "$STAGE_DIR" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
files = []
for dirpath, _, filenames in os.walk(root):
    for fn in filenames:
        if fn == "files.list" or fn.endswith(".sha256"):
            continue
        rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
        files.append(rel)
files.sort()

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

list_path = os.path.join(root, "files.list")
with open(list_path, "w", encoding="utf-8", newline="\n") as f:
    for rel in files:
        f.write(rel + "\n")
        with open(os.path.join(root, rel + ".sha256"), "w", encoding="utf-8", newline="\n") as hf:
            hf.write(sha256_file(os.path.join(root, rel)) + "\n")

with open(list_path + ".sha256", "w", encoding="utf-8", newline="\n") as hf:
    hf.write(sha256_file(list_path) + "\n")
PY

echo "==> [5/5] Packaging KernelSU/Zygisk module ZIP"
rm -f "$OUT_ZIP" "${OUT_ZIP}.sha256"
(cd "$STAGE_DIR" && zip -r9 "$OUT_ZIP" .)
(cd "$DIST_DIR" && sha256sum "$(basename "$OUT_ZIP")" > "$(basename "${OUT_ZIP}.sha256")")

echo "==> Done: $OUT_ZIP"
ls -lh "$OUT_ZIP" "${OUT_ZIP}.sha256"
cat "${OUT_ZIP}.sha256"
