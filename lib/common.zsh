GUARD_LABEL='local.claude-proxy-guard'
GUARD_DIRECTORY="$HOME/Library/Application Support/ClaudeProxyGuard"
GUARD_AGENT="$HOME/Library/LaunchAgents/$GUARD_LABEL.plist"
GUARD_DOMAIN="gui/$(/usr/bin/id -u)"

guard_build() {
    local project="$1" output="$2" built_version
    /usr/bin/xcrun swiftc -O "$project/src/ClaudeProxyGuard.swift" -o "$output" || return 1
    /usr/bin/codesign --force --sign - --identifier "$GUARD_LABEL" "$output" || return 1
    /usr/bin/codesign --verify --strict "$output" || return 1
    built_version=$("$output" --version) || return 1
    [[ "$built_version" == "$(/bin/cat "$project/VERSION")" ]] || {
        print -u2 '源码版本与 VERSION 文件不匹配。'
        return 1
    }
    "$output" --self-test || return 1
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
