#!/system/bin/sh
# KernelSU invokes this stage BEFORE stopping Android during an emulated soft reboot
# (shared 5-second timeout across all modules). We also reuse it from post-fs-data.sh,
# late-load.sh, service.sh, and uninstall.sh so repeated soft reboots and module updates
# always release old daemons, locks, eBPF probes, sockets, and private mount namespaces.

MODDIR="${0%/*}"
DATA_DIR="/data/adb/ksuprompt"

stop_by_lock() {
    lockfile="$1"
    [ -f "$lockfile" ] || return 0

    # Try fuser first (identifies the exact process holding the open lock descriptor even
    # after app_process renames argv[0]), with PID-in-lockfile fallback for minimal toybox.
    if command -v fuser >/dev/null 2>&1; then
        fuser -k -TERM "$lockfile" 2>/dev/null || true
    fi

    pid="$(cat "$lockfile" 2>/dev/null | head -n 1)"
    case "$pid" in
        ''|*[!0-9]*) pid="" ;;
    esac
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
    fi
}

is_lock_held() {
    lockfile="$1"
    [ -f "$lockfile" ] || return 1
    if command -v fuser >/dev/null 2>&1; then
        fuser -s "$lockfile" 2>/dev/null && return 0
    fi
    pid="$(cat "$lockfile" 2>/dev/null | head -n 1)"
    case "$pid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    kill -0 "$pid" 2>/dev/null
}

force_kill_by_lock() {
    lockfile="$1"
    [ -f "$lockfile" ] || return 0
    if command -v fuser >/dev/null 2>&1; then
        fuser -k -KILL "$lockfile" 2>/dev/null || true
    fi
    pid="$(cat "$lockfile" 2>/dev/null | head -n 1)"
    case "$pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    kill -KILL "$pid" 2>/dev/null || true
}

SUP_LOCK="$DATA_DIR/supervisor.lock"
HOST_LOCK="$DATA_DIR/host.lock"

# Signal supervisor first so it cancels active notifications and asks host to shut down,
# then signal host directly as well in case IPC is already down.
stop_by_lock "$SUP_LOCK"
stop_by_lock "$HOST_LOCK"

# Keep graceful shutdown within 1s because KernelSU shares a 5s deadline across modules.
attempt=0
while is_lock_held "$SUP_LOCK" || is_lock_held "$HOST_LOCK"; do
    if [ "$attempt" -ge 10 ]; then
        force_kill_by_lock "$SUP_LOCK"
        force_kill_by_lock "$HOST_LOCK"
        break
    fi
    sleep 0.1
    attempt=$((attempt + 1))
done

rm -f "$DATA_DIR/runtime_token" "$DATA_DIR/runtime_token.tmp"
rm -rf "$MODDIR/.resource-cache"
exit 0
