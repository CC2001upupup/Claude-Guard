#!/bin/zsh
# P2-1 第一步：Clash 正常时短时间装载真正的规则，确认日常使用不受影响。
# 用法：sudo zsh Tests/Firewall/p2-1-normal.zsh [分钟，默认 5]
# 不模拟故障，也不主动直连 Claude。结束、中断或超时都会撤销规则。
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
minutes="${1:-5}"
(( EUID == 0 )) && [[ -n "${SUDO_USER:-}" && "$minutes" == <1-30> ]] || { sed -n '2,4p' "$0"; exit 1; }
tool="${0:A:h:h:h}/firewall/claude-guard-firewall"
anchor='com.apple/900.claude-guard'
logs="${0:A:h}/logs"; [[ -d "$logs" ]] || { mkdir -p "$logs"; chown "$SUDO_USER" "$logs"; }
results="$logs/p2-1-$(date +%Y%m%d-%H%M%S).txt"
watchdog=''; failed=0; loaded=0
cleanup() {
    local code=$? timer
    (( !loaded )) || "$tool" off || print -u2 "撤销失败，请手动运行：sudo \"$tool\" off"
    if [[ -n "$watchdog" ]]; then timer=$(pgrep -P "$watchdog" || true); kill "$watchdog" ${=timer} 2>/dev/null || true; fi
    [[ ! -e "$results" ]] || chown "$SUDO_USER" "$results"
    exit $code
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

say() { print -r -- "$1" | tee -a "$results"; }
check() { if "${@:2}" >/dev/null 2>&1; then say "通过 | $1"; else say "未通过 | $1"; failed=1; fi; }
# 经 Clash 的系统代理访问，收到任何 HTTP 状态码都算连通。
proxied() { [[ "$(sudo -u "$SUDO_USER" curl -s -o /dev/null -m 15 -x http://127.0.0.1:7897 -w '%{http_code}' "$1")" == <100-599> ]]; }
direct6() { sudo -u "$SUDO_USER" curl -6 -s -o /dev/null -m 10 --noproxy '*' https://mirrors.tuna.tsinghua.edu.cn/; }
in_table() { pfctl -a "$anchor" -t claude_guard -T test "$1"; }
not_in_table() { ! in_table "$1"; }
everyday() {
    check "$1：经代理访问 claude.ai" proxied https://claude.ai/
    check "$1：经代理访问 api.anthropic.com" proxied https://api.anthropic.com/
    check "$1：其他网站的 IPv6 直连" direct6
}

say "P2-1 正常状态 $(date '+%F %T')，macOS $(sw_vers -productVersion)，$minutes 分钟"
everyday '装载前'
(( !failed )) || { say '装载前就有项目不通，未装载规则。'; exit 1; }
nohup /bin/sh -c "sleep $((minutes * 60 + 120)); '$tool' off" >/dev/null 2>&1 &
watchdog=$!
loaded=1
"$tool" on
# 只查规则表，不向这些地址发包。
for address in 160.79.104.10 2607:6bc0::10; do check "拦截表包含 $address" in_table "$address"; done
for address in 1.1.1.1 2402:f000:1:400::2; do check "拦截表不含 $address" not_in_table "$address"; done
everyday '装载后'
print "规则已生效，$minutes 分钟后自动撤销。请照常使用 Claude、浏览器、SSH、Tailscale 等，留意有没有异常。"
for (( second = 0; second < minutes * 60; second += 5 )); do
    "$tool" status >/dev/null || { say "未通过 | 规则在第 $second 秒失效"; failed=1; break; }
    sleep 5
done
everyday '撤销前'
say "$("$tool" status | tail -1)"
"$tool" off; loaded=0
everyday '撤销后'
say '未包含：Clash 退出、TUN 关闭、直连模式、切网、睡眠唤醒、重启。'
print -r -- "结果：$results"
(( !failed ))
