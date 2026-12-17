GUARD_LABEL='local.claude-proxy-guard'
GUARD_DIRECTORY="$HOME/Library/Application Support/ClaudeProxyGuard"
GUARD_AGENT="$HOME/Library/LaunchAgents/$GUARD_LABEL.plist"
GUARD_DOMAIN="gui/$(/usr/bin/id -u)"

# 停用安装：把整个安装目录和启动项移到带日期的文件夹，不直接删除任何文件。
guard_retire_installation() {
    local base retired suffix=0
    base="${GUARD_DIRECTORY}-已停用-$(/bin/date +%Y%m%d-%H%M%S)"
    retired="$base"
    while [[ -e "$retired" || -L "$retired" ]]; do
        suffix=$((suffix + 1))
        retired="$base-$suffix"
    done
    if [[ -d "$GUARD_DIRECTORY" && ! -L "$GUARD_DIRECTORY" ]]; then
        /bin/mv "$GUARD_DIRECTORY" "$retired" || return 1
    else
        /bin/mkdir -m 700 "$retired" || return 1
    fi
    if [[ -f "$GUARD_AGENT" && ! -L "$GUARD_AGENT" ]]; then
        /bin/mv "$GUARD_AGENT" "$retired/" || return 1
    fi
    print -r -- "$retired"
}

guard_build() {
    local project="$1" output="$2" build_directory="${2:h}/build" built_version
    /usr/bin/xcrun swift build -c release --package-path "$project" --scratch-path "$build_directory" \
        --product claude-proxy-guard || return 1
    /bin/cp "$build_directory/release/claude-proxy-guard" "$output" || return 1
    /usr/bin/codesign --force --sign - --identifier "$GUARD_LABEL" "$output" || return 1
    /usr/bin/codesign --verify --strict "$output" || return 1
    built_version=$("$output" --version) || return 1
    [[ "$built_version" == "$(/bin/cat "$project/VERSION")" ]] || {
        print -u2 '源码版本与 VERSION 文件不匹配。'
        return 1
    }
    "$output" --self-test || return 1
}

# 用新程序对实时代理状态做一次只读检查。
guard_require_protected() {
    local binary="$1" settings="$2" report="$3" decision pin detail binding warning offline selection
    "$binary" --config "$settings" --status > "$report" || return 1
    decision=$(/usr/bin/plutil -extract decision raw -o - "$report") || return 1
    pin=$(/usr/bin/plutil -extract pinnedCheck raw -o - "$report" 2>/dev/null) || pin=''
    binding=$(/usr/bin/plutil -extract listenerCheck raw -o - "$report" 2>/dev/null) || binding=''
    warning=$(/usr/bin/plutil -extract warning raw -o - "$report" 2>/dev/null) || warning=''
    offline=$(/usr/bin/plutil -extract offlineReason raw -o - "$report" 2>/dev/null) || offline=''
    selection=$(/usr/bin/plutil -extract pinnedSelection raw -o - "$report" 2>/dev/null) || selection=''
    if [[ -z "$warning" && -z "$offline" && -n "$selection" && "$selection" != (REJECT|not-verified) ]]; then
        if [[ "$decision" == protected && "$pin" == ok && "$binding" == verified ]]; then
            print -r -- '专用入口已由现有连接核验。'
            return 0
        fi
        # 没有连接时不主动探测，只能确认静态配置，不能说入口已核验。
        if [[ "$decision" == configured-awaiting-connection && "$pin" == awaiting-connection && "$binding" == awaiting-connection ]]; then
            print -r -- '专用入口待连接核验：节点、规则、TUN 和端口归属均已通过，但还没有连接能证实入口绑定。'
            print -r -- 'Claude Code 首次经专用端口联网时，Guard 会自动核验。绑定不符会按当前动作模式处理。'
            return 0
        fi
    fi
    detail=$(/usr/bin/plutil -extract verificationDetail raw -o - "$report" 2>/dev/null) || detail=''
    # 其他检查都通过、只是节点不可用时，explanation 会写“检查通过”，所以单独说明原因。
    # 还有其他故障时走下面的完整提示，避免掩盖。
    [[ -z "$warning" && "$decision" == (configured-awaiting-connection|protected-offline) ]] && case "$offline" in
        selector-reject)
            print -u2 '当前检查未通过：专用组选中了 REJECT，Claude 的流量会被全部拦下。请先在 Clash Verge 中选择节点。'
            return 1 ;;
        node-reported-offline)
            print -u2 -r -- "当前检查未通过：Clash 报告节点 ${selection} 离线。请换一个节点，或等它恢复后重试。"
            return 1 ;;
    esac
    print -u2 -r -- "当前检查未通过：$(/usr/bin/plutil -extract explanation raw -o - "$report")（$decision${pin:+，$pin}${detail:+，$detail}）"
    print -u2 -r -- "专用入口核验结果为 ${binding:-未知}${warning:+，告警为 $warning}。"
    [[ "$offline" == selector-reject ]] && print -u2 '专用组当前选中 REJECT，请先在 Clash Verge 中选择节点。'
    [[ "$detail" == listener:outdated-clash-script ]] && print -u2 '生效规则仍来自旧版 Clash 脚本，请先换成本目录的 Claude-Clash/clash-verge.js。'
    print -u2 '请检查 Clash Verge 的规则模式、TUN、专用入口、策略组、节点名称和分流规则。请使用配套的新版 Clash 脚本。'
    return 1
}

guard_is_running() {
    /bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null | /usr/bin/grep 'state = running' >/dev/null
}

guard_wait_running() {
    local attempt
    for attempt in {1..$1}; do
        if guard_is_running; then
            # 启动后立即崩溃的程序也会短暂显示 running，稍等再确认一次。
            /bin/sleep 2
            guard_is_running && return 0
        fi
        /bin/sleep 1
    done
    return 1
}

guard_write_agent() {
    local destination="$1"
    local directory="$2"
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict/></plist>' > "$destination"
    /usr/bin/plutil -insert Label -string "$GUARD_LABEL" "$destination"
    /usr/bin/plutil -insert ProgramArguments -json '[]' "$destination"
    /usr/bin/plutil -insert ProgramArguments.0 -string "$directory/claude-proxy-guard" "$destination"
    /usr/bin/plutil -insert ProgramArguments.1 -string '--config' "$destination"
    /usr/bin/plutil -insert ProgramArguments.2 -string "$directory/settings.json" "$destination"
    /usr/bin/plutil -insert RunAtLoad -bool true "$destination"
    /usr/bin/plutil -insert KeepAlive -bool true "$destination"
    /usr/bin/plutil -insert ThrottleInterval -integer 3 "$destination"
    /usr/bin/plutil -insert ProcessType -string Background "$destination"
    /usr/bin/plutil -insert LimitLoadToSessionType -string Aqua "$destination"
    /usr/bin/plutil -insert StandardOutPath -string "$directory/stdout.log" "$destination"
    /usr/bin/plutil -insert StandardErrorPath -string "$directory/stderr.log" "$destination"
    /usr/bin/plutil -insert Umask -integer 63 "$destination"
    /usr/bin/plutil -lint -s "$destination"
}

guard_agent_is_ours() {
    [[ -f "$GUARD_AGENT" && ! -L "$GUARD_AGENT" ]] || return 1
    local actual_label actual_binary
    actual_label=$(/usr/bin/plutil -extract Label raw -o - "$GUARD_AGENT") || return 1
    actual_binary=$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - "$GUARD_AGENT") || return 1
    [[ "$actual_label" == "$GUARD_LABEL" && "$actual_binary" == "$GUARD_DIRECTORY/claude-proxy-guard" ]]
}

guard_loaded_service_is_ours() {
    local line
    while IFS= read -r line; do
        if [[ "$line" == *'program = '* ]]; then
            [[ "${line#*program = }" == "$GUARD_DIRECTORY/claude-proxy-guard" ]]
            return $?
        fi
    done < <(/bin/launchctl print "$GUARD_DOMAIN/$GUARD_LABEL" 2>/dev/null)
    return 1
}


guard_prepare_settings() {
    local input_file="$1" output_file="$2" socket_path user_temp candidate
    /bin/cp "$input_file" "$output_file" || return 1
    socket_path=$(/usr/bin/plutil -extract socketPath raw -o - "$output_file") || return 1
    if [[ "$socket_path" == auto ]]; then
        user_temp=$(/usr/bin/getconf DARWIN_USER_TEMP_DIR) || return 1
        for candidate in "/var/run/clash-verge-service/users/$(/usr/bin/id -u)/verge-mihomo.sock" \
                         "${user_temp%/}/verge-mihomo.sock" \
                         '/tmp/verge/verge-mihomo.sock'; do
            if [[ -S "$candidate" ]]; then
                /usr/bin/plutil -replace socketPath -string "$candidate" "$output_file"
                return $?
            fi
        done
        print -u2 '未找到 Clash Verge 本地接口。请启动 Clash Verge，或在包内 settings.json 指定实际 socketPath。'
        return 1
    fi
}
