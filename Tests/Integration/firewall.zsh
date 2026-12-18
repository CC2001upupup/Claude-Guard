#!/bin/zsh
# 用替身命令检查防火墙脚本的流程。不需要管理员权限，不碰真实 PF。
# 这里通过不代表 macOS 的 PF 真的能拦住流量，那要靠 Tests/Firewall/p2-0.zsh 实测。
set -euo pipefail
(( EUID != 0 )) || { print -u2 '请不要用 root 运行离线测试。'; exit 1; }
root="${0:A:h:h:h}"
tool="$root/firewall/claude-guard-firewall"
work=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/claude-guard-fw-test.XXXXXXXX")
trap '/bin/rm -rf "$work"' EXIT
export CLAUDE_GUARD_FW_TEST="$work"
mkdir -p "$work/var/run" "$work/Library/LaunchDaemons" "$work/Library/Application Support"

cat > "$work/pfctl" <<'S'
#!/bin/zsh
d="${0:A:h}"
print -r -- "$*" >> "$d/calls"
[[ ! -e "$d/fail-load" || "$*" != '-a com.apple/900.claude-guard -f '* ]] || exit 1
case "$*" in
    '-n '*) /sbin/pfctl "$@" ;;
    '-a com.apple/900.claude-guard -f '*) cp "${@[-1]}" "$d/loaded" ;;
    '-a com.apple/900.claude-guard -s rules'|'-a com.apple/900.claude-guard -v -s rules') [[ ! -e "$d/loaded" ]] || grep '^block' "$d/loaded" ;;
    '-a com.apple/900.claude-guard -F rules') rm -f "$d/loaded" ;;
    '-a com.apple/900.claude-guard -t claude_guard -T kill') ;;
    '-E') [[ ! -e "$d/fail-enable" ]] || exit 1; touch "$d/enabled"; print -u2 'pf enabled'; print -u2 'Token : 12345' ;;
    '-X 12345') rm -f "$d/enabled" ;;
    '-k 0.0.0.0/0 -k 160.79.104.0/23'|'-k ::/0 -k 2607:6bc0::/48'|'-k 0.0.0.0/0 -k 192.0.2.10'|'-k ::/0 -k 2001:db8::10') [[ ! -e "$d/fail-states" ]] ;;
    '-s info') [[ -e "$d/enabled" ]] && print 'Status: Enabled for 0 days' || print 'Status: Disabled' ;;
    *) print -u2 "意外的 pfctl 调用：$*"; print -r -- "$*" >> "$d/unexpected"; exit 9 ;;
esac
S
cat > "$work/netstat" <<'S'
#!/bin/zsh
cat "${0:A:h}/connections"
S
cat > "$work/ifconfig" <<'S'
#!/bin/zsh
print 'lo0: flags=8049<UP,LOOPBACK> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en1: flags=8863<UP,BROADCAST> mtu 1500
\tinet6 2001:db8::1 prefixlen 64 autoconf secured
\tinet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255
utun5: flags=8051<UP,POINTOPOINT> mtu 9000
\tinet 172.19.0.1 --> 172.19.0.1 netmask 0xfffffffc
\tinet6 fdfe:dcba:9876::1 prefixlen 126'
S
cat > "$work/launchctl" <<'S'
#!/bin/zsh
d="${0:A:h}"
case "$1" in
    bootstrap) [[ ! -e "$d/fail-bootstrap" ]] || exit 5; touch "$d/service" ;;
    bootout) rm -f "$d/service" ;;
    print) [[ -e "$d/service" ]] ;;
esac
S
chmod +x "$work/pfctl" "$work/ifconfig" "$work/netstat" "$work/launchctl"
# 经 TUN 的连接和代理节点连接都是正常情况。
clean='tcp4 0 0 198.18.0.1.5000 160.79.104.10.443 ESTABLISHED
tcp4 0 0 192.168.1.2.5001 203.0.113.9.443 ESTABLISHED
tcp4 0 0 172.19.0.1.5005 160.79.104.10.443 ESTABLISHED
tcp6 0 0 fdfe:dcba:9876::1.5006 2607:6bc0::10.443 ESTABLISHED
tcp6 0 0 ::1.5007 2607:6bc0::10.443 ESTABLISHED
tcp4 0 0 192.168.1.2.5002 160.79.106.10.443 ESTABLISHED'
print -r -- "$clean" > "$work/connections"

count=0
expect() { count=$((count + 1)); if ! eval "$2"; then print -u2 "失败：$1"; exit 1; fi; }
refuse() { count=$((count + 1)); if "$tool" "${@:2}" >/dev/null 2>&1; then print -u2 "失败：$1"; exit 1; fi; }
gone='[[ ! -e "$work/loaded" && ! -e "$work/enabled" && ! -s "$work/var/run/claude-guard-firewall.token" ]]'

"$tool" rules > "$work/rules"
/sbin/pfctl -nvf "$work/rules" > "$work/parsed" 2>/dev/null
expect '规则能解析，且只有 block' '[[ $(grep -c "^block" "$work/parsed") == $(grep -vc "^table\|^$" "$work/parsed") ]]'
expect '不涉及 utun 和 lo0' '! grep -qE "utun|lo0" "$work/parsed"'
expect '覆盖 en1 与后插的 en31' 'grep -q "on en1 " "$work/parsed" && grep -q "on en31 " "$work/parsed"'
expect '只有两个网段' 'grep -q "{ 160.79.104.0/23 2607:6bc0::/48 }" "$work/parsed"'

expect 'check 不装载' '"$tool" check >/dev/null && [[ ! -e "$work/loaded" ]]'
for line in 'tcp4 0 0 192.168.1.2.5003 160.79.105.10.443 ESTABLISHED' 'tcp6 0 0 2001:db8::1.5004 2607:6bc0::10.443 ESTABLISHED' \
            'tcp4 0 0 172.19.0.9.5008 160.79.104.10.443 ESTABLISHED'; do
    print -r -- "$clean"$'\n'"$line" > "$work/connections"
    refuse '有直连时 check 要失败' check
    refuse '有直连时拒绝装载' on
    expect '拒绝后没有残留' "$gone"
done
print -r -- "$clean" > "$work/connections"

"$tool" on >/dev/null
expect '装载后状态正常' '"$tool" status >/dev/null'
"$tool" on >/dev/null; "$tool" ensure
expect '重复装载只取一次令牌' '[[ $(grep -c "^-E" "$work/calls") == 1 ]]'
rm "$work/loaded"; "$tool" ensure
expect '规则被清掉后能补回' '"$tool" status >/dev/null'
expect '只清除发往 Claude 网段的旧状态' '[[ $(grep "^-k" "$work/calls" | sort -u | wc -l) -eq 2 ]]'
refuse '正式规则生效时不能进测试模式' test 192.0.2.10
expect '拒绝测试后正式规则还在' 'grep -q "160.79.104.0/23" "$work/loaded" && "$tool" status >/dev/null'
for command in ensure on; do
    # 其他程序用 pfctl -d 停用了 PF，令牌文件还在。
    rm "$work/enabled"; : > "$work/calls"; "$tool" "$command" >/dev/null
    expect "PF 被外部停用后，$command 一次就能恢复" '"$tool" status >/dev/null && [[ $(grep -c "^-E" "$work/calls") == 1 ]] && grep -qx -- "-X 12345" "$work/calls"'
done
"$tool" off >/dev/null; "$tool" off >/dev/null
expect '撤销干净，可重复执行' "$gone"
refuse '撤销后 status 报未生效' status

touch "$work/fail-enable"; refuse 'PF 启用失败要报错' on; rm "$work/fail-enable"
expect '启用失败后没有残留' "$gone"
touch "$work/fail-load"; refuse '装载失败要报错' on; rm "$work/fail-load"
expect '装载失败后没有残留' "$gone"

touch "$work/fail-states"
expect '旧状态清不掉时保留规则并提醒' '[[ "$("$tool" on 2>&1)" == *没能清除* ]] && "$tool" status >/dev/null'
rm "$work/fail-states"; "$tool" off >/dev/null

refuse '测试地址不能是网段' test 0.0.0.0/0
refuse '测试地址不能注入规则' test '1.1.1.1 } pass all'
refuse '测试需要地址' test
"$tool" test 192.0.2.10 2001:db8::10 >/dev/null
expect '测试规则不含 Claude 网段' 'grep -q "192.0.2.10" "$work/loaded" && ! grep -q "160.79" "$work/loaded"'
"$tool" off >/dev/null

directory="$work/Library/Application Support/ClaudeGuardFirewall"
daemon="$work/Library/LaunchDaemons/local.claude-guard.firewall.plist"
"$tool" install >/dev/null
expect '安装完整' '[[ -x "$directory/claude-guard-firewall" && -e "$work/service" ]] && /usr/bin/plutil -lint -s "$daemon" && "$tool" status >/dev/null'
refuse '不重复安装' install
refuse '安装后不能进测试模式' test 192.0.2.10
"$tool" uninstall >/dev/null
expect '卸载干净' "$gone"' && [[ ! -e "$directory" && ! -e "$daemon" && ! -e "$work/service" ]]'
touch "$work/fail-bootstrap"; refuse '服务启动失败要报错' install
expect '安装失败后全部撤销' "$gone"' && [[ ! -e "$directory" && ! -e "$daemon" ]]'
expect '没有全局清理类调用' '[[ ! -e "$work/unexpected" ]]'
print -r -- "防火墙离线测试通过：$count 项。"
