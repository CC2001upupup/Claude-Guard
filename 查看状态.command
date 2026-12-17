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
if [[ -x "$GUARD_DIRECTORY/claude-proxy-guard" && -f "$GUARD_DIRECTORY/settings.json" ]]; then
    "$GUARD_DIRECTORY/claude-proxy-guard" --config "$GUARD_DIRECTORY/settings.json" --status
else
    print -u2 '尚未安装。请使用 ./安装.command --check 检查本地配置。'
    exit 1
fi
print -r -- 'connectivityEnabled=false 表示远端节点检查已暂停。'
print -r -- '上方 JSON 为即时检查。接口卡顿时，守护进程根据持续复核结果判断，实际决定请看 stdout.log。'
