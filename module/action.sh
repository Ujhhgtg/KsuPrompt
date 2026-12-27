#!/system/bin/sh
lock=/data/adb/ksuprompt/supervisor.lock
if [ -r "$lock" ]; then
    read -r pid < "$lock"
    case "$pid" in
        ''|*[!0-9]*) ;;
        *)
            if [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = ksupromptd ] && kill -USR1 "$pid"; then
                exit 0
            fi ;;
    esac
fi
echo "KsuPrompt is not running. Check /data/adb/ksuprompt/supervisor.log" >&2
exit 1
