#!/system/bin/sh
# Runs during `ksud late-load` before `service.sh`.
# Clean any stale state from an earlier run so `service.sh` starts cleanly right away.
MODDIR="${0%/*}"
exec sh "$MODDIR/emulated-soft-reboot.sh"
