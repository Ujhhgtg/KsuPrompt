#!/system/bin/sh
MODDIR="${0%/*}"
DATA_DIR="/data/adb/ksuprompt"

# Shadow /data/resource-cache with an empty directory inside our isolated mount namespace
# so ActivityThread.systemMain() cannot pollute global framework idmaps.
EMPTY_CACHE="$MODDIR/.resource-cache"
rm -rf "$EMPTY_CACHE"
mkdir -p "$EMPTY_CACHE"
if [ -d "/data/resource-cache" ]; then
    mount -o bind "$EMPTY_CACHE" /data/resource-cache 2>/dev/null
fi

# Wait for Zygote socket
wait_count=0
while [ ! -S "/dev/socket/zygote" ] && [ "$wait_count" -lt 150 ]; do
    sleep 0.1
    wait_count=$((wait_count + 1))
done

# Wait briefly for ksupromptd to write runtime_token
wait_count=0
while [ ! -f "$DATA_DIR/runtime_token" ] && [ "$wait_count" -lt 50 ]; do
    sleep 0.1
    wait_count=$((wait_count + 1))
done

APP_PROCESS="/system/bin/app_process64"
[ -x "$APP_PROCESS" ] || APP_PROCESS="/system/bin/app_process"

exec "$APP_PROCESS" \
    "-Djava.class.path=$MODDIR/host.dex" \
    /system/bin \
    --nice-name=ksuprompt-host \
    dev.ujhhgtg.ksuprompt.host.Main \
    --token-file "$DATA_DIR/runtime_token" \
    --lock-file "$DATA_DIR/host.lock"
