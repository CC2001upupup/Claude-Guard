#!/bin/zsh
set -euo pipefail
umask 077
package_directory="${0:A:h}"
source "$package_directory/lib/common.zsh"

check_only=0
upgrade=0
reset_settings=0
for argument in "$@"; do
    case "$argument" in
        --check) check_only=1 ;;
        --upgrade) upgrade=1 ;;
        --reset-settings) reset_settings=1 ;;
        *)
            print -u2 -r -- "未知参数：$argument"
            print -u2 -r -- '用法：./安装.command [--check] [--upgrade [--reset-settings]]'
            print -u2 -r -- '  不带参数          首次安装（也可以双击运行）'
            print -u2 -r -- '  --check           只构建和检查，不安装；可与 --upgrade 同用'
            print -u2 -r -- '  --upgrade         升级现有安装，保留设置和日志'
            print -u2 -r -- '  --reset-settings  升级时改用本目录的 settings.json'
            exit 1
            ;;
    esac
done
if (( reset_settings && !upgrade )); then
    print -u2 '--reset-settings 只能与 --upgrade 同用。'
    exit 1
fi

print -r -- "$(/bin/cat "$package_directory/VERSION")"
print -r -- '请先保存工作。强制模式会在保护失效时退出已启用的 Claude 进程。'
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

service_loaded=0
if /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" >/dev/null 2>&1; then
    service_loaded=1
fi
managed_files=(claude-proxy-guard settings.json VERSION ClaudeProxyGuard.swift)

if (( upgrade )); then
    # 只升级能确认属于本工具的安装，且任何一处都不能是符号链接。
    if [[ ! -d "$GUARD_DIRECTORY" || -L "$GUARD_DIRECTORY" ]] || ! guard_agent_is_ours; then
        print -u2 '没有找到可升级的 Claude-Guard 安装。首次安装请不带参数运行。'
        exit 1
    fi
    for name in $managed_files settings.json.bak guard.log; do
        if [[ -L "$GUARD_DIRECTORY/$name" ]]; then
            print -u2 -r -- "安装目录中的 $name 是符号链接，未做任何更改。"
            exit 1
        fi
    done
    if [[ ! -f "$GUARD_DIRECTORY/claude-proxy-guard" || ! -f "$GUARD_DIRECTORY/settings.json" ]]; then
        print -u2 '现有安装不完整，请先运行 卸载.command，再重新安装。'
        exit 1
    fi
    if (( service_loaded )) && ! guard_loaded_service_is_ours; then
        print -u2 '同名后台服务指向其他程序，未做任何更改。'
        exit 1
    fi
elif (( !check_only )); then
    if [[ -e "$GUARD_DIRECTORY" || -L "$GUARD_DIRECTORY" || -e "$GUARD_AGENT" || -L "$GUARD_AGENT" ]] || (( service_loaded )); then
        print -u2 '安装目录或同名服务已经存在。升级请运行 ./安装.command --upgrade。'
        exit 1
    fi
fi

settings_source="$package_directory/settings.json"
if (( upgrade && !reset_settings )); then
    settings_source="$GUARD_DIRECTORY/settings.json"
fi
[[ -f "$settings_source" ]] || { print -u2 '请先复制 settings.example.json 为 settings.json，并填写本机节点名称。'; exit 1; }
if /usr/bin/grep -q 'REPLACE_WITH_' "$settings_source"; then
    print -u2 '请在 settings.json 中填写实际节点名，并删除未使用的占位符。'
    exit 1
fi

temporary_directory=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/claude-guard.XXXXXXXX")
change_started=0
change_completed=0

# 先写到同目录的临时名再改名，避免留下写了一半的文件。
place() {
    local source="$1" name="$2" mode="$3"
    /bin/cp "$source" "$GUARD_DIRECTORY/$name.new" &&
        /bin/chmod "$mode" "$GUARD_DIRECTORY/$name.new" &&
        /bin/mv -f "$GUARD_DIRECTORY/$name.new" "$GUARD_DIRECTORY/$name"
}

restart_service() {
    if /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" >/dev/null 2>&1; then
        /bin/launchctl kickstart -k "$GUARD_DOMAIN/$GUARD_LABEL"
    else
        /bin/launchctl bootstrap "$GUARD_DOMAIN" "$GUARD_AGENT"
    fi
}

cleanup() {
    local exit_code=$?
    if (( change_started && !change_completed )); then
        if (( upgrade )); then
            for name in $managed_files; do
                if [[ -f "$temporary_directory/previous/$name" ]]; then
                    place "$temporary_directory/previous/$name" "$name" 600 ||
                        print -u2 -r -- "未能还原 $name，请检查 $GUARD_DIRECTORY"
                fi
            done
            /bin/chmod 700 "$GUARD_DIRECTORY/claude-proxy-guard"
            restart_service 2>/dev/null || true
            print -u2 '升级未完成，已还原原来的程序和设置。请运行 查看状态.command 确认服务状态。'
        else
            /bin/launchctl bootout "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null || true
            retired=$(guard_retire_installation) || true
            print -u2 -r -- "安装未完成，已停用本次新建的后台服务，文件移到：$retired"
        fi
    fi
    /bin/rm -rf "$temporary_directory"
    return "$exit_code"
}
trap cleanup EXIT

new_binary="$temporary_directory/claude-proxy-guard"
guard_build "$package_directory" "$new_binary"
"$new_binary" --config "$settings_source" --validate-config
# 保留已有设置，只补充新版本增加的选项。
"$new_binary" --config "$settings_source" --print-merged-settings > "$temporary_directory/merged.json"
guard_prepare_settings "$temporary_directory/merged.json" "$temporary_directory/settings.json"
print -r -- "本次配置来源为 $settings_source"
action_mode=$(/usr/bin/plutil -extract action.mode raw -o - "$temporary_directory/settings.json")
cli_enabled=$(/usr/bin/plutil -extract targets.cli.enabled raw -o - "$temporary_directory/settings.json")
print -r -- '----------------------------------------'
if [[ "$action_mode" == alert-only ]]; then
    print -r -- '【注意】生效模式：alert-only（仅提醒）'
    print -r -- '保护失效时只发通知，不会退出 Claude，流量可能继续泄漏。'
    print -r -- '这是配置文件中的明确设置，已保留。要自动退出，请把 action.mode 改为 enforce。'
else
    print -r -- "生效模式：$action_mode（自动退出，默认）"
    print -r -- '检测到直连风险，或持续无法核验时，立即退出 Claude。其他故障按配置倒计时。'
    print -r -- '检测和退出需要时间，不能保证零泄漏。只想接收提醒，请把 action.mode 改为 alert-only。'
fi
print -r -- "Claude Code 监测：$cli_enabled"
print -r -- '----------------------------------------'
guard_require_protected "$new_binary" "$temporary_directory/settings.json" "$temporary_directory/status.json"
guard_write_agent "$temporary_directory/agent.plist" "$GUARD_DIRECTORY"

if (( check_only )); then
    print -r -- '检查通过：程序可运行、代理配置符合要求、后台配置有效。本次未安装，也未退出任何应用。'
    exit 0
fi

if (( upgrade )); then
    /bin/mkdir "$temporary_directory/previous"
    for name in $managed_files; do
        if [[ -f "$GUARD_DIRECTORY/$name" ]]; then
            /bin/cp -p "$GUARD_DIRECTORY/$name" "$temporary_directory/previous/$name"
        fi
    done
    change_started=1
    place "$temporary_directory/previous/settings.json" settings.json.bak 600
    place "$new_binary" claude-proxy-guard 700
    place "$temporary_directory/settings.json" settings.json 600
    place "$package_directory/VERSION" VERSION 600
    # 1.x 安装的源码副本已不再使用，随临时目录清理。
    if [[ -f "$GUARD_DIRECTORY/ClaudeProxyGuard.swift" ]]; then
        /bin/mv -f "$GUARD_DIRECTORY/ClaudeProxyGuard.swift" "$temporary_directory/previous/"
    fi
    restart_service
    guard_wait_running 30 || { print -u2 '新版本未能运行。'; exit 1; }
    change_completed=1
    print -r -- '升级成功：设置和日志已保留，后台服务已重启。'
    print -r -- "升级前的设置备份在 $GUARD_DIRECTORY/settings.json.bak"
    exit 0
fi

/bin/mkdir -p "$HOME/Library/LaunchAgents"
/bin/mkdir -m 700 "$GUARD_DIRECTORY"
change_started=1
place "$new_binary" claude-proxy-guard 700
place "$temporary_directory/settings.json" settings.json 600
place "$package_directory/VERSION" VERSION 600
/bin/cp "$temporary_directory/agent.plist" "$GUARD_AGENT"
/bin/chmod 600 "$GUARD_AGENT"
/bin/launchctl bootstrap "$GUARD_DOMAIN" "$GUARD_AGENT"
guard_wait_running 90 || { print -u2 '后台服务未能运行。'; exit 1; }
change_completed=1
print -r -- '安装成功：后台监测已启用，重新登录 Mac 后会自动运行。'
print -r -- '要取消联动，请运行同目录的 卸载.command。'
