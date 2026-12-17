#!/bin/zsh
set -euo pipefail
umask 077
package_directory="${0:A:h}"
source "$package_directory/lib/common.zsh"

if [[ "${1:-}" != '' && "${1:-}" != '--check' ]]; then
    print -r -- '用法：双击安装；或在终端加 --check，仅检查，不安装。'
    exit 1
fi

print -r -- "$(/bin/cat "$package_directory/VERSION")"
print -r -- '保护失效时 Guard 会关闭 Claude Desktop。安装前请保存工作。'
[[ -f "$package_directory/settings.json" ]] || { print -u2 '请先复制 settings.example.json 为 settings.json，并填写本机节点名称。'; exit 1; }
if /usr/bin/grep -q 'REPLACE_WITH_' "$package_directory/settings.json"; then
    print -u2 '请在 settings.json 中填写实际节点名，并删除未使用的占位符。'
    exit 1
fi
[[ "$(/usr/bin/uname -s)" == Darwin ]] || { print -u2 '仅适用于 macOS。'; exit 1; }
system_version=$(/usr/bin/sw_vers -productVersion)
machine_arch=$(/usr/bin/uname -m)
minimum_version=12
if [[ "$machine_arch" == x86_64 ]]; then
    minimum_version=14
elif [[ "$machine_arch" != arm64 ]]; then
    print -u2 -r -- "不支持的处理器架构：$machine_arch"
    exit 1
fi
(( ${system_version%%.*} >= minimum_version )) || { print -u2 -r -- "此架构需要 macOS $minimum_version 或更新版本。"; exit 1; }

temporary_directory=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/claude-tun-guard.XXXXXXXX")
installation_started=0
installation_completed=0
cleanup() {
    local exit_code=$?
    if (( installation_started && !installation_completed )); then
        /bin/launchctl bootout "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null || true
        /bin/rm -f "$GUARD_AGENT"
        /bin/rm -f "$GUARD_DIRECTORY/claude-proxy-guard" "$GUARD_DIRECTORY/ClaudeProxyGuard.swift" "$GUARD_DIRECTORY/settings.json" "$GUARD_DIRECTORY/stdout.log" "$GUARD_DIRECTORY/stderr.log" "$GUARD_DIRECTORY/VERSION"
        /bin/rmdir "$GUARD_DIRECTORY" 2>/dev/null || true
        print -u2 '安装未完成，已撤销本次新建的后台服务和文件。'
    fi
    /bin/rm -rf "$temporary_directory"
    return "$exit_code"
}
trap cleanup EXIT

guard_build "$package_directory" "$temporary_directory/claude-proxy-guard"
guard_prepare_settings "$package_directory/settings.json" "$temporary_directory/settings.json"
"$temporary_directory/claude-proxy-guard" --config "$temporary_directory/settings.json" --status > "$temporary_directory/status.json"
current_decision=$(/usr/bin/plutil -extract decision raw -o - "$temporary_directory/status.json")
pin_status=$(/usr/bin/plutil -extract pinnedCheck raw -o - "$temporary_directory/status.json" 2>/dev/null || true)
if [[ "$current_decision" != protected || "$pin_status" != ok ]]; then
    print -u2 -r -- "当前检查未通过：$current_decision"
    print -u2 '请检查 Clash Verge 的规则模式、TUN、专用入口、策略组和节点名称。'
    exit 1
fi
guard_write_agent "$temporary_directory/agent.plist" "$GUARD_DIRECTORY"

if [[ "${1:-}" == '--check' ]]; then
    print -r -- '检查通过：程序可运行、TUN 有效、后台配置有效。本次未安装，也未退出任何应用。'
    exit 0
fi

if [[ -e "$GUARD_DIRECTORY" || -L "$GUARD_DIRECTORY" || -e "$GUARD_AGENT" || -L "$GUARD_AGENT" ]] || /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" >/dev/null 2>&1; then
    print -u2 '安装目录或同名服务已经存在，请先核对并备份。'
    exit 1
fi

/bin/mkdir -p "$HOME/Library/LaunchAgents"
/bin/mkdir -m 700 "$GUARD_DIRECTORY"
installation_started=1
/bin/cp "$temporary_directory/claude-proxy-guard" "$GUARD_DIRECTORY/claude-proxy-guard"
/bin/cp "$temporary_directory/settings.json" "$GUARD_DIRECTORY/settings.json"
/bin/cp "$package_directory/src/ClaudeProxyGuard.swift" "$GUARD_DIRECTORY/ClaudeProxyGuard.swift"
/bin/cp "$temporary_directory/agent.plist" "$GUARD_AGENT"
/bin/cp "$package_directory/VERSION" "$GUARD_DIRECTORY/VERSION"
: > "$GUARD_DIRECTORY/stdout.log"
: > "$GUARD_DIRECTORY/stderr.log"
/bin/chmod 700 "$GUARD_DIRECTORY/claude-proxy-guard"
/bin/chmod 600 "$GUARD_AGENT" "$GUARD_DIRECTORY/settings.json" "$GUARD_DIRECTORY/ClaudeProxyGuard.swift" "$GUARD_DIRECTORY/VERSION" "$GUARD_DIRECTORY/stdout.log" "$GUARD_DIRECTORY/stderr.log"
/bin/launchctl bootstrap "$GUARD_DOMAIN" "$GUARD_AGENT"
service_running=0
for attempt in {1..90}; do
    if /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null | /usr/bin/grep 'state = running' >/dev/null; then
        service_running=1
        break
    fi
    /bin/sleep 1
done
(( service_running )) || { print -u2 '后台服务未能运行。'; exit 1; }
installation_completed=1
print -r -- '安装成功：后台监测已启用，重新登录 Mac 后会自动运行。'
print -r -- 'TUN 未生效时，已运行或随后启动的 Claude 都会被强制退出。'
print -r -- '退出 Clash、关闭 TUN 或切换到直连模式会触发保护。'
print -r -- '要取消联动，请运行同目录的 卸载.command。'
