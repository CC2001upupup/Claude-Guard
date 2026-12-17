#!/bin/zsh
set -euo pipefail
source "${0:A:h:h:h}/lib/common.zsh"
temporary=$(/usr/bin/mktemp -d)
trap '/bin/rm -f "$temporary/report.json"; /bin/rmdir "$temporary"' EXIT
cases=0
fake_status() { print -r -- "$mock"; }
check() {
    local mock="$1" result=blocked
    cases=$((cases + 1))
    print -r -- "$mock" | /usr/bin/plutil -convert json -o /dev/null - || { print -u2 "Invalid test data: $mock"; return 1; }
    if guard_require_protected fake_status unused "$temporary/report.json" >/dev/null 2>&1; then
        result=passed
    fi
    [[ "$result" == "$2" ]] || { print -u2 "Unexpected $result for $mock"; return 1; }
}
ok='"pinnedCheck":"ok","listenerCheck":"verified","pinnedSelection":"main"'
waiting='"pinnedCheck":"awaiting-connection","listenerCheck":"awaiting-connection","pinnedSelection":"main"'
check "{\"decision\":\"protected\",$ok}" passed
check "{\"decision\":\"configured-awaiting-connection\",$waiting}" passed
check "{\"decision\":\"protected\",$waiting}" blocked
check "{\"decision\":\"configured-awaiting-connection\",$waiting,\"warning\":\"udp-bypasses-pinned-group\"}" blocked
check "{\"decision\":\"configured-awaiting-connection\",${waiting/main/REJECT},\"offlineReason\":\"selector-reject\"}" blocked
check "{\"decision\":\"configured-awaiting-connection\",$waiting,\"offlineReason\":\"node-reported-offline\"}" blocked
check '{"decision":"configured-awaiting-connection","pinnedCheck":"awaiting-connection","listenerCheck":"awaiting-connection"}' blocked
check '{"decision":"pinned-listener-binding-invalid","pinnedCheck":"pinned-listener-binding-invalid","listenerCheck":"mismatch","pinnedSelection":"main","verificationDetail":"listener:outdated-clash-script"}' blocked
check '{"decision":"protected","pinnedCheck":"ok","pinnedSelection":"main"}' blocked
check "{\"decision\":\"protected\",${ok/verified/direct}}" blocked
check "{\"decision\":\"protected\",$ok,\"warning\":\"udp-bypasses-pinned-group\"}" blocked
check "{\"decision\":\"protected-offline\",$ok}" blocked
check "{\"decision\":\"protected\",${ok/\"ok\"/\"pinned-proxy-unverified\"}}" blocked

# 提示不能一边说没通过、一边说检查通过；也不能用 REJECT 掩盖其他故障。
message() { local mock="$1"; guard_require_protected fake_status unused "$temporary/report.json" 2>&1 || true; }
passed_text='"explanation":"配置检查通过，专用入口待首次连接核验"'
says() {
    local text="$(message "$1")"
    cases=$((cases + 1))
    [[ "$text" == *"$2"* && "$text" != *"$3"* ]] || { print -u2 "Unexpected message: $text"; return 1; }
}
says "{\"decision\":\"configured-awaiting-connection\",${waiting/main/REJECT},\"offlineReason\":\"selector-reject\",$passed_text}" '选中了 REJECT' '检查通过'
says "{\"decision\":\"configured-awaiting-connection\",$waiting,\"offlineReason\":\"node-reported-offline\",$passed_text}" '节点 main 离线' '检查通过'
says "{\"decision\":\"pinned-rules-invalid\",${waiting/main/REJECT},\"offlineReason\":\"selector-reject\",\"explanation\":\"分流规则不符\"}" '分流规则不符' '检查通过'
print "PASS installer preflight ($cases cases)"
