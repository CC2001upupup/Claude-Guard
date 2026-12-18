# Claude-Protect Engineering Rules

## Safety Red Lines

1. **Never touch the live host environment during development or automated tests.**
   - Do not modify or reload the user's running Clash Verge controller, real subscription config, running Claude processes, or active host PF firewall.
   - Run Mihomo integration tests only against isolated `/tmp` instances, loopback targets, and temporary sockets.
   - Before running any live `sudo` / PF / TUN test (`Tests/Firewall/p2-*.zsh`), explain impact and rollback (`sudo firewall/claude-guard-firewall off`) and get explicit confirmation.
2. **Never use `SIGSTOP`.**
   - Process termination may only use `NSRunningApplication.forceTerminate()`, `SIGTERM`, and `SIGKILL`.
3. **Report protection boundaries honestly.**
   - Distinguish clearly between pre-blocked paths, passively verified connections, awaiting-connection states, unknown states, and monitor/quit-after-detection paths. Never claim unverified or uncovered paths are protected.
4. **Never commit personal configs or secrets.**
   - Keep `settings.json`, `*.local.js`, `.private/`, and firewall capture logs (`Tests/Firewall/logs/`) out of git.

## Repository Layout

- `Sources/GuardCore/` & `Sources/claude-proxy-guard/`: SwiftPM guard daemon and CLI (`GuardCore` library + executable).
- `Claude-Clash/`: Clash Verge extension script (`clash-verge.js`), prompts, and Node tests (`test/rules.test.cjs`).
- `firewall/`: Experimental narrow PF firewall (`claude-guard-firewall`, `README.md`) — kept decoupled from `安装.command` until live verification completes.
- `lib/common.zsh`, `安装.command`, `卸载.command`, `查看状态.command`: macOS install/upgrade/uninstall/status scripts.
- `Tests/GuardCoreTests/`: Swift Testing unit tests and fixtures.
- `Tests/Integration/`: Offline/isolated integration tests (`preflight.zsh`, `firewall.zsh`, `mihomo.py`).
- `Tests/Firewall/`: Manual live PF verification scripts (outputs go to `Tests/Firewall/logs/`).

## Workflow & Verification

- Keep changes small, focused, and atomic; avoid mixing refactors with new behavior in one commit.
- Before committing, run the relevant checks (matching `.github/workflows/ci.yml`):
  - `swift test`
  - `node --test Claude-Clash/test/rules.test.cjs` (when Node.js is available)
  - `zsh Tests/Integration/preflight.zsh`
  - `zsh Tests/Integration/firewall.zsh`
  - `for file in lib/common.zsh *.command firewall/claude-guard-firewall Tests/Firewall/*.zsh; do zsh -n "$file"; done`
  - `python3 Tests/Integration/mihomo.py /path/to/mihomo` (when changing routing/listener verification)
