#!/system/bin/sh
MODDIR="${0%/*}"
DATA_DIR="/data/adb/ksuprompt"

mkdir -p "$DATA_DIR"
chmod 0700 "$DATA_DIR"

# Guarantee clean slate even if service.sh is replayed directly or after late-load / soft reboot.
sh "$MODDIR/emulated-soft-reboot.sh"

# Start root supervisor daemon (acquires supervisor.lock exclusively).
"$MODDIR/bin/ksupromptd" \
    --data-dir "$DATA_DIR" \
    --bpf "$MODDIR/bpf/observe.bpf.o" \
    --authorize "$MODDIR/bin/ksuprompt-authorize" \
    >>"$DATA_DIR/supervisor.log" 2>&1 &

# Launch Kotlin app_process notification host inside an isolated mount namespace
# (matching Vector2's unshare + rslave + /data/resource-cache isolation).
unshare -m /system/bin/sh -c '
    mount -o rslave none / || exit 1
    exec "$0" "$@"
' "$MODDIR/host-launcher.sh" >>"$DATA_DIR/host.log" 2>&1 &
