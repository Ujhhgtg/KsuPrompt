#!/system/bin/sh
SKIPUNZIP=1

if [ "$ARCH" != "arm64" ]; then
    abort "! KsuPrompt only supports arm64 devices (detected: $ARCH)"
fi

KP_VERIFY_DIR="$TMPDIR/.ksuprompt_verify"
rm -rf "$KP_VERIFY_DIR"
mkdir -p "$KP_VERIFY_DIR" || abort "! Failed to create temporary verify directory"

unzip -o "$ZIPFILE" "verify.sh" "verify.sh.sha256" -d "$KP_VERIFY_DIR" >/dev/null 2>&1 ||
    abort "! Failed to extract verify.sh"
[ -f "$KP_VERIFY_DIR/verify.sh" ] && [ -f "$KP_VERIFY_DIR/verify.sh.sha256" ] ||
    abort "! Missing verify.sh or verify.sh.sha256"
read -r verify_sh_hash < "$KP_VERIFY_DIR/verify.sh.sha256"
verify_sh_hash="${verify_sh_hash%% *}"
(cd "$KP_VERIFY_DIR" && printf '%s  verify.sh\n' "$verify_sh_hash" | sha256sum -c - >/dev/null 2>&1) ||
    abort "! Failed to verify verify.sh"

. "$KP_VERIFY_DIR/verify.sh"

kp_verify_package

VERSION="$(grep_prop version "$MODPATH/module.prop")"
ui_print "- Installing KsuPrompt ${VERSION:-$MODVER}"
ui_print "- Preserving settings and ignore list under /data/adb/ksuprompt"

mkdir -p /data/adb/ksuprompt
chmod 0700 /data/adb/ksuprompt

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/ksupromptd" 0 0 0755
set_perm "$MODPATH/bin/ksuprompt-authorize" 0 0 0755
set_perm "$MODPATH/host-launcher.sh" 0 0 0755
set_perm "$MODPATH/emulated-soft-reboot.sh" 0 0 0755
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/late-load.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/zygisk/arm64-v8a.so" 0 0 0644

rm -rf "$KP_VERIFY_DIR"
ui_print "- Note: KsuPrompt requires a Zygisk implementation (ZygiskNext / ReZygisk / NeoZygisk / YukiZygisk)"
