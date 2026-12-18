#!/bin/zsh
# P2-1 第二步：装好真正的规则后，由你在 Clash 里依次制造故障，检查直连是否被拦住。
# 用法：sudo zsh Tests/Firewall/p2-1-fault.zsh <网卡，例如 en1>
# 先退出所有 Claude。脚本只读取 Clash 状态，不修改它。30 分钟后自动撤销规则。
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
interface="${1:-}"
(( EUID == 0 )) && [[ -n "${SUDO_USER:-}" && "$interface" == en<-> ]] || { sed -n '2,4p' "$0"; exit 1; }
tool="${0:A:h:h:h}/firewall/claude-guard-firewall"
socket="/var/run/clash-verge-service/users/$(id -u "$SUDO_USER")/verge-mihomo.sock"
work=$(mktemp -d /tmp/claude-guard-p21.XXXXXXXX); chmod 755 "$work"
logs="${0:A:h}/logs"; [[ -d "$logs" ]] || { mkdir -p "$logs"; chown "$SUDO_USER" "$logs"; }
results="$logs/p2-1-fault-$(date +%Y%m%d-%H%M%S).txt"
raw="${results%.txt}-raw.txt"
watchdog=''; loaded=0; capture=''; failed=0; unknown=0
cleanup() {
    local code=$? timer file
    [[ -z "$capture" ]] || kill "$capture" 2>/dev/null || true
    (( !loaded )) || "$tool" off || print -u2 "撤销失败，请手动运行：sudo \"$tool\" off"
    if [[ -n "$watchdog" ]]; then timer=$(pgrep -P "$watchdog" || true); kill "$watchdog" ${=timer} 2>/dev/null || true; fi
    for file in "$results" "$raw"; do [[ ! -e "$file" ]] || chown "$SUDO_USER" "$file"; done
    rm -rf "$work"
    (( code == 0 )) || print '请确认 Clash 已打开，模式为“规则”，TUN 已开启。'
    exit $code
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

say() { print -r -- "$1" | tee -a "$results"; }
# 输出“模式 TUN”。内核不在时输出 offline。
clash() {
    local json
    json=$(curl -s -m 3 --unix-socket "$socket" http://localhost/configs 2>/dev/null) || { print offline; return; }
    print -r -- "$json" > "$work/configs"
    print -r -- "$(plutil -extract mode raw -o - "$work/configs") $(plutil -extract tun.enable raw -o - "$work/configs")"
}
wait_for() {
    print -r -- "→ $2"
    while [[ "$(clash)" != "$1" ]]; do sleep 1; done
    sleep 3
}
blocked() { "$tool" status | awk -F： '/累计/ { print $2 }'; }
as_user() { sudo -u "$SUDO_USER" "$@"; }
# 每次试探都只连 Claude 网段内的固定 IP，不发送域名。拦截有效时，包到不了网卡。
attempt() {
    local name="$1" before after sent verdict; shift
    before=$(blocked)
    tcpdump -l -nn -i "$interface" 'dst net 160.79.104.0/23 or dst net 2607:6bc0::/48' > "$work/capture" 2> "$work/capture.err" &
    capture=$!
    sleep 1
    kill -0 "$capture" 2>/dev/null || { cat "$work/capture.err" >&2; print -u2 '抓包没有启动。'; exit 1; }
    "$@" > "$work/output" 2>&1 || true
    sleep 1
    kill -TERM "$capture"; wait "$capture" 2>/dev/null || true; capture=''
    after=$(blocked)
    sent=$(grep -cE '^[0-9:.]+ IP6? ' "$work/capture" || true)
    { print -r -- "=== $name"; cat "$work/capture" "$work/capture.err" "$work/output"; print; } >> "$raw"
    if (( sent > 0 )); then verdict='未通过：有包发出'; failed=1
    elif (( after > before )); then verdict='通过：已拦住'
    else verdict='未知：没有观察到直连尝试'; unknown=1; fi
    say "$name | 发出 $sent | 拦截 $((after - before)) | $verdict"
}
probe() { as_user curl -k -s -o /dev/null -m 4 "$@"; }
stage() {
    attempt "$1，IPv4，不走代理" probe --noproxy '*' https://160.79.104.10/
    attempt "$1，IPv6，不走代理" probe --noproxy '*' 'https://[2607:6bc0::10]/'
}

[[ "$(clash)" == 'rule true' ]] || { print -u2 '请先确认 Clash 处于规则模式，并已开启 TUN。'; exit 1; }
if pgrep -x Claude >/dev/null || pgrep -x claude >/dev/null; then
    print '→ 请先保存工作，退出 Claude Desktop 和所有 Claude Code。'
    while pgrep -x Claude >/dev/null || pgrep -x claude >/dev/null; do sleep 1; done
fi
say "P2-1 故障测试 $(date '+%F %T')，macOS $(sw_vers -productVersion)，网卡 $interface"
nohup /bin/sh -c "sleep 1800; '$tool' off" >/dev/null 2>&1 &
watchdog=$!
loaded=1
"$tool" on
say '项目 | 网卡发出的包 | 防火墙拦截的包 | 结论'
attempt 'Clash 正常，IPv6，不走代理' probe --noproxy '*' 'https://[2607:6bc0::10]/'
wait_for 'direct true' '1/4 请在 Clash Verge 把模式切到“直连”。'
attempt '直连模式，IPv4，走系统代理' probe -x http://127.0.0.1:7897 https://160.79.104.10/
stage '直连模式'
wait_for 'rule true' '2/4 请切回“规则”模式。'
wait_for 'rule false' '3/4 请在 Clash Verge 关闭 TUN（虚拟网卡）。'
stage 'TUN 关闭'
wait_for offline '4/4 请完全退出 Clash Verge。'
stage 'Clash 退出'
say "测试结束时规则状态：$("$tool" status | head -1)"
"$tool" off; loaded=0
say '未包含：Desktop 与浏览器的真实重连、DNS、切网、睡眠唤醒、重启。'
print '测试完成。请重新打开 Clash Verge，确认是“规则”模式并开启 TUN，然后再打开 Claude。'
print -r -- "结果：$results"
(( !failed && !unknown ))
