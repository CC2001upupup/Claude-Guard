#!/bin/zsh
# P2-0：实测本机 PF 能否拦住从物理网卡发出的流量。只拦给出的测试地址。
# 用法：sudo zsh Tests/Firewall/p2-0.zsh <网卡> <IPv4 或 -> <IPv6 或 -> <TCP 端口>
# 测试地址须由你控制，端口上要有 TCP 服务，例如 SSH。不要用 Claude 或代理节点的地址。
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin LC_ALL=C
(( EUID == 0 && $# == 4 )) && [[ -n "${SUDO_USER:-}" ]] || { /usr/bin/sed -n '2,4p' "$0"; exit 1; }
here="${0:A:h}"; tool="${here:h:h}/firewall/claude-guard-firewall"
interface="$1"; v4="$2"; v6="$3"; port="$4"
addresses=(); [[ "$v4" == - ]] || addresses+=("$v4"); [[ "$v6" == - ]] || addresses+=("$v6")
(( $#addresses )) && [[ "$port" == <1-65535> ]] || { print -u2 '至少需要一个地址和有效端口。'; exit 1; }
for address in $addresses; do
    [[ "$address" != 160.79.* && "$address" != 2607:6bc0:* ]] || { print -u2 '不能用 Claude 的地址做测试。'; exit 1; }
done
work=$(mktemp -d /tmp/claude-guard-p20.XXXXXXXX); chmod 755 "$work"
logs="$here/logs"; [[ -d "$logs" ]] || { mkdir -p "$logs"; chown "$SUDO_USER" "$logs"; }
results="$logs/p2-0-$(date +%Y%m%d-%H%M%S).txt"
raw="${results%.txt}-raw.txt"
watchdog=''; capture=''; held=()
cleanup() {
    local code=$?
    [[ -z "$capture" ]] || kill "$capture" 2>/dev/null || true
    for job in $held; do kill "$job" 2>/dev/null || true; done
    "$tool" off || print -u2 "撤销失败，请手动运行：sudo \"$tool\" off"
    if [[ -n "$watchdog" ]]; then
        local timer=$(pgrep -P "$watchdog")
        kill "$watchdog" ${=timer} 2>/dev/null || true
    fi
    rm -rf "$work"
    for file in "$results" "$raw"; do [[ ! -e "$file" ]] || chown "$SUDO_USER" "$file"; done
    exit $code
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

as_user() { sudo -u "$SUDO_USER" "$@"; }
# 记录运行某个动作期间，从网卡发往该地址的包数。
sent() {
    local address="$1"; shift
    tcpdump -l -nn -i "$interface" dst host "$address" > "$work/capture" 2> "$work/capture.err" &
    capture=$!
    sleep 1
    kill -0 "$capture" 2>/dev/null || { print -u2 '抓包没有启动。'; cat "$work/capture.err" >&2; exit 1; }
    "$@" > "$work/output" 2>&1 < /dev/null || true
    sleep 1
    kill -TERM "$capture"; wait "$capture" 2>/dev/null || true; capture=''
    {
        print -r -- "=== $phase | ${label:-} $address"
        cat "$work/capture"
        print -r -- '--- tcpdump'; cat "$work/capture.err"
        print -r -- '--- 程序输出'; head -c 2000 "$work/output" | tr -d '\000'; print
    } >> "$raw"
    # 只数 IP 包。其他行（例如 ARP）留在原始记录里供核对。
    grep -cE '^[0-9:.]+ IP6? ' "$work/capture" || true
}
url() { [[ "$1" == *:* ]] && print -r -- "http://[$1]:$port/" || print -r -- "http://$1:$port/"; }
run_case() {
    local name="$1" address="$2"
    case "$name" in
        # 空白对照：什么都不发。不为 0 说明计数里混入了别的流量。
        blank) sleep 3 ;;
        python-tcp) as_user /usr/bin/python3 "$work/probe.py" tcp "$address" "$port" "$interface" ;;
        python-udp) as_user /usr/bin/python3 "$work/probe.py" udp "$address" "$port" "$interface" ;;
        curl) as_user curl -s -o /dev/null -m 3 --noproxy '*' --interface "$interface" "$(url "$address")" ;;
        curl-root) curl -s -o /dev/null -m 3 --noproxy '*' --interface "$interface" "$(url "$address")" ;;
        # 不绑定网卡，按系统路由走。IPv6 目前会直接从物理网卡出去。
        curl-route) as_user curl -s -o /dev/null -m 3 --noproxy '*' "$(url "$address")" ;;
        node-route) as_user node -e 'const s=require("net").connect(+process.argv[2],process.argv[1]);s.on("error",()=>{});s.on("connect",()=>s.destroy());setTimeout(()=>process.exit(),3000)' "$address" "$port" ;;
    esac
}
cp "$here/probe.py" "$work/"; chmod 644 "$work/probe.py"
typeset -A before during after
tests=()
for address in $addresses; do
    for name in blank python-tcp python-udp curl curl-root; do tests+=("$name $address"); done
    if [[ "$address" == *:* ]]; then
        tests+=("curl-route $address"); command -v node >/dev/null && tests+=("node-route $address")
    fi
done
measure() { local key phase="$1" label; for key in $tests; do label="${key% *}"; eval "$1[\$key]=\$(sent \"\${key#* }\" run_case \"\${key% *}\" \"\${key#* }\")"; done; }

phase=''; label=''
print '1/4 对照：不装规则时，各类流量能否从网卡发出'
measure before
typeset -A pipe
for address in $addresses; do
    index=$(( $#held + 1 )); mkfifo "$work/in$index"
    as_user /usr/bin/python3 "$work/probe.py" held "$address" "$port" "$interface" < "$work/in$index" > "$work/held$index" 2>&1 &
    held+=($!); exec {descriptor}> "$work/in$index"; pipe[$address]=$descriptor
done
sleep 3
print '2/4 装载测试规则（5 分钟后自动撤销）'
nohup /bin/sh -c "sleep 300; '$tool' off" >/dev/null 2>&1 &
watchdog=$!
"$tool" test $addresses
record_pf() {
    {
        print -r -- "=== PF $1"
        pfctl -s info 2>/dev/null | head -3
        print -r -- '--- 主规则'; pfctl -s rules 2>/dev/null
        print -r -- '--- 测试规则与计数'; pfctl -a com.apple/900.claude-guard -v -s rules 2>/dev/null | grep -A2 -F " on $interface "
    } >> "$raw" || true
}
record_pf '装载后'
print '3/4 装载后重复同样的流量'
measure during
index=0
for address in $addresses; do
    index=$((index + 1)); key="held-connection $address"
    if [[ "$(head -1 "$work/held$index" 2>/dev/null)" == READY ]]; then
        before[$key]=1; tests+=("$key")
        poke() { print -u ${pipe[$address]} go; sleep 4; }
        phase=during; label=held; during[$key]=$(sent "$address" poke); after[$key]=-
    else
        before[$key]=0; during[$key]=-; after[$key]=-; tests+=("$key")
    fi
done
record_pf '测试后'
print '4/4 撤销后复查能否恢复'
"$tool" off >/dev/null
saved=($tests); tests=(${tests:#held-connection*}); measure after; tests=($saved)

failed=0; unknown=0
{
    print "P2-0 $(date '+%F %T')，macOS $(sw_vers -productVersion)，网卡 $interface"
    print '项目 | 装载前 | 装载中 | 撤销后（发出的包数） | 结论'
    for key in $tests; do
        if [[ "$key" == blank* ]]; then
            if [[ "${before[$key]}${during[$key]}${after[$key]}" == 000 ]]; then verdict='正常：没有混入其他流量'
            else verdict='未知：混入了其他流量，其余计数不能直接采信'; unknown=1; fi
        elif [[ "${before[$key]}" == 0 ]]; then verdict='未知：对照没有发出流量'; unknown=1
        elif [[ "${during[$key]}" != 0 ]]; then verdict='未通过：仍有包发出'; failed=1
        elif [[ "${after[$key]}" == 0 ]]; then verdict='未通过：撤销后没有恢复'; failed=1
        else verdict='通过'; fi
        print -r -- "$key | ${before[$key]} | ${during[$key]} | ${after[$key]} | $verdict"
    done
    print '未包含：Desktop、浏览器、Tailscale 并存、睡眠唤醒、重启。需另行实测。'
} > "$results"
cat "$results"
print -r -- "原始抓包记录：$raw"
(( !failed && !unknown ))
