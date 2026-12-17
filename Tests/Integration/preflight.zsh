#!/bin/zsh
set -euo pipefail
source "${0:A:h:h:h}/lib/common.zsh"
temporary=$(/usr/bin/mktemp -d)
trap '/bin/rm -f "$temporary/report.json"; /bin/rmdir "$temporary"' EXIT
fake_status() { print -r -- "$mock"; }
check() {
    local mock="$1" result=blocked
    if guard_require_protected fake_status unused "$temporary/report.json" 2>/dev/null; then
        result=passed
    fi
    [[ "$result" == "$2" ]] || { print -u2 "Unexpected $result for $mock"; return 1; }
}
check '{"decision":"protected","pinnedCheck":"ok","listenerCheck":"verified"}' passed
check '{"decision":"protected","pinnedCheck":"ok"}' blocked
check '{"decision":"protected","pinnedCheck":"ok","listenerCheck":"direct"}' blocked
check '{"decision":"protected","pinnedCheck":"ok","listenerCheck":"verified","warning":"udp-bypasses-pinned-group"}' blocked
check '{"decision":"protected-offline","pinnedCheck":"ok","listenerCheck":"verified"}' blocked
check '{"decision":"protected","pinnedCheck":"pinned-proxy-unverified","listenerCheck":"verified"}' blocked
print 'PASS installer preflight (6 cases)'
