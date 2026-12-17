#!/bin/zsh
set -euo pipefail
package_directory="${0:A:h}"
source "$package_directory/lib/common.zsh"
if /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" >/dev/null 2>&1; then
    service_state=$(/bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null | /usr/bin/awk '$1 == "state" && $2 == "=" && !seen++ { print $3 }')
    print -r -- "macOS 后台服务状态为 ${service_state:-unknown}。"
else
    print -r -- '后台服务未加载。'
fi
if [[ ! -x "$GUARD_DIRECTORY/claude-proxy-guard" || ! -f "$GUARD_DIRECTORY/settings.json" ]]; then
    print -u2 '尚未安装。请使用 ./安装.command --check 检查本地配置。'
    exit 1
fi
report=$("$GUARD_DIRECTORY/claude-proxy-guard" --config "$GUARD_DIRECTORY/settings.json" --status)
print -r -- "$report"
field() { print -r -- "$report" | /usr/bin/plutil -extract "$1" raw -o - - 2>/dev/null || true; }
print -r -- "当前判断：$(field explanation)（$(field decision)）"
if [[ "$(field actionMode)" == alert-only ]]; then
    print -r -- '当前为仅提醒模式：保护失效时只发送通知，不会退出 Claude。'
fi
print -r -- 'connectivityEnabled=false 表示远端节点检查已暂停。'
print -r -- '上方 JSON 为即时检查。守护进程根据持续复核结果判断，实际决定请看日志。'
log_file="$GUARD_DIRECTORY/guard.log"
if [[ -f "$log_file" ]]; then
    print -r -- "日志：$log_file，最近 10 行如下。"
    /usr/bin/tail -n 10 "$log_file"
else
    print -r -- "日志尚未生成：$log_file"
fi
