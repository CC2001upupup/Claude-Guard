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
print "PASS installer preflight ($cases cases)"
