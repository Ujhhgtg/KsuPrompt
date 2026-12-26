#!/system/bin/sh
MODDIR="${0%/*}"
DATA_DIR="/data/adb/ksuprompt"

sh "$MODDIR/emulated-soft-reboot.sh"
rm -rf "$DATA_DIR"
