#!/bin/zsh
set -euo pipefail
package_directory="${0:A:h}"
source "$package_directory/lib/common.zsh"

service_loaded=0
if /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" >/dev/null 2>&1; then
    service_loaded=1
fi
if [[ ! -e "$GUARD_AGENT" && ! -L "$GUARD_AGENT" && ! -e "$GUARD_DIRECTORY" && ! -L "$GUARD_DIRECTORY" ]] && (( !service_loaded )); then
    print -r -- '没有找到 Claude-Guard 安装。'
    exit 0
fi
recognized=0
if [[ -L "$GUARD_DIRECTORY" || -L "$GUARD_AGENT" ]]; then
    print -u2 '现有路径或后台配置与本工具不符，未删除任何文件。'
    exit 1
fi
if [[ -e "$GUARD_AGENT" ]]; then
    guard_agent_is_ours && recognized=1
elif [[ -f "$GUARD_DIRECTORY/VERSION" && "$(/bin/cat "$GUARD_DIRECTORY/VERSION")" == (Claude-Guard|'Claude TUN Guard')' '* ]]; then
    recognized=1
elif (( service_loaded )) && guard_loaded_service_is_ours; then
    recognized=1
fi
if (( !recognized )); then
    print -u2 -r -- "无法确认残留文件属于本工具，未删除：$GUARD_DIRECTORY"
    exit 1
fi
if (( service_loaded )); then
    guard_loaded_service_is_ours || { print -u2 '同名后台服务指向其他程序，未停止或删除。'; exit 1; }
    /bin/launchctl bootout "$GUARD_DOMAIN/$GUARD_LABEL"
fi
retired=$(guard_retire_installation)
print -r -- 'Claude 与 Clash Verge 的联动已取消；后台服务和登录自启动已移除。'
print -r -- "原来的程序、设置和日志已移到：$retired"
print -r -- '确认不再需要后，可自行删除该文件夹。'
