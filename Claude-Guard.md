# Claude-Guard

> [返回 Claude-Protect](README.md) · [配套 Clash 规则](Claude-Clash/README.md) · [完整配置提示词](Claude-Clash/prompts/full.md)

macOS 上的 Claude 代理守护程序，适用于 Clash Verge Rev / Mihomo。当前版本为 **2.0.0**。

Clash 和 Guard 各自承担一部分工作。

1. **Clash 模板**在规则模式下将 Claude 的公网流量送到专用组。手选组以 `REJECT` 为首项，丢失已选节点后等待手动选择。
2. **Guard** 持续核对入口、节点和规则。新配置默认只提醒。启用 `enforce` 后，已确认的直连风险立即触发退出，普通故障先倒计时。

## 保护范围

| 对象 | 强制模式下的处理 |
| --- | --- |
| Claude Desktop | 强制退出 |
| Claude Code（终端版，以及桌面版内置的 Claude Code） | 先发 `SIGTERM`，3 秒后仍在运行则 `SIGKILL` |
| 浏览器中的 Claude 网站 | **只发通知**，不关闭浏览器 |

### 做不到的事

- **检查之间有空窗。** Guard 每秒轮询，专用端口的归属默认每秒复核。内核进程事件可用时，Guard 会在内核退出后触发复查，也会响应网络接口变化。检查、重试和倒计时都需要时间。这段时间里，流量可能已经离开专用路径。
- **Guard 无法在系统层拦截数据包。** 专用入口依赖规则模式。切换到直连或全局模式、关闭 TUN、退出 Clash 或移除规则，均可能使流量在 Guard 响应前绕过专用组。仅提醒模式下进程会持续运行。
- 浏览器只能提醒。Mihomo 没有提供某条连接的进程路径时，Guard 认不出它来自哪个浏览器，也就不会提醒。
- 被中断的请求不保证能自动续跑。

## 准备

- macOS 12 或更新版本（Intel 需要 macOS 14），并安装 Xcode Command Line Tools。程序在本机编译和签名。
- Clash Verge Rev 使用规则模式，开启 TUN 和自动路由。

## 第一步：配置 Clash

按 [Clash 规则说明](Claude-Clash/README.md) 使用 [`Claude-Clash/clash-verge.js`](Claude-Clash/clash-verge.js)。它会新增 `CLAUDE_PROXY_OR_BLOCK` 策略组、专用入口、分流规则和 DNS 设置，并保留订阅原有的规则。

脚本加载后，`CLAUDE_PROXY_OR_BLOCK` 会出现在 Clash Verge 的「代理」页，请在那里选中你的节点。它与原有的代理组并列，Claude 走专用组，其他程序照旧。

## 第二步：安装 Guard

```sh
cp -n settings.example.json settings.json
```

把 `pinnedProxy.allowedNodes` 改为与 Clash 脚本相同的节点名称，并删除未使用的占位符。然后运行预检，它只构建和检查，不安装，也不退出任何应用：

```sh
./安装.command --check
```

通过后保存当前工作，再安装：

```sh
./安装.command
./查看状态.command
```

新装默认 `action.mode=alert-only`。确认监测结果后，如需自动退出，请修改安装目录的 `settings.json`，将 `action.mode` 设为 `enforce`。切换模式会清空原倒计时，切回仅提醒会取消尚未发送的 `SIGKILL`。

程序安装在 `~/Library/Application Support/ClaudeProxyGuard/`，启动项为 `~/Library/LaunchAgents/local.claude-proxy-guard.plist`。为兼容旧版本，这两个名称没有改变。

## 升级

先保存工作并关闭 Claude，备份现有设置。将本机节点和端口填入新版 Clash 脚本，替换旧模板并手动选好节点，再进行预检。旧版直接设置 `listeners[].proxy` 的入口无法通过新版校验。

```sh
./安装.command --upgrade --check
./安装.command --upgrade
```

脚本确认现有安装属于本工具，并且新版本通过检查之后，才会替换程序并重启服务。日志和设置会保留，新增选项写入默认值，原设置备份为 `settings.json.bak`。升级失败时自动还原。

- `--upgrade --check`：只检查能否升级，不做更改。
- `--upgrade --reset-settings`：改用仓库目录中的 `settings.json`。

默认升级读取 `~/Library/Application Support/ClaudeProxyGuard/settings.json`。1.2.0 的 `nodeType` 会保留，缺省动作模式补为 `alert-only`，已有显式模式保持不变。预检会打印配置来源、生效模式和 CLI 开关。若预检显示 `enforce` 且你希望先观察，请先在上述已安装文件中调整模式再预检。

## 失效时怎么处理

| 情况 | 强制模式下的处理 |
| --- | --- |
| Clash 退出、内核停止、直连或全局模式、TUN 关闭、入口或规则指向 `DIRECT`、UDP 跳过禁用组后落入直连 | 立即退出并通知 |
| 专用端口丢失、策略组成员不符、规则指向其他代理 | 通知并倒计时 10 秒，期间持续复查，恢复则取消 |
| 控制接口超时，或规则无法判断 | 先复核至少 30 秒且 3 轮，仍失败再倒计时 |
| 节点离线，或专用组选中 `REJECT` | 不退出。流量仍锁定在专用组，等待恢复 |

倒计时用完后，在保护重新通过检查之前再次打开 Claude，会直接退出，不再倒计时。

### 仅提醒模式

把 `action.mode` 设为 `alert-only` 后，Guard 只发送通知，不会退出任何程序。失效持续时，每隔 `reminderSeconds` 秒再提醒一次。

通知由系统自带的 `osascript` 发送，在「系统设置 → 通知」中可能显示为「脚本编辑器」。收不到通知时，请检查那里的权限。

### 规则如何核对

Guard 先核对专用端口的监听进程和前三条入口规则，再对本机临时回环端口发一次 HTTP CONNECT，不携带业务数据。正确配置会在内核内命中 `REJECT-DROP`。Guard 用 `/connections` 核对源端口、目标端口、入口名和实际规则。入口强制直连会触发风险，缺少运行证据会进入复核。`listenerCheck=verified` 表示该项通过。详见 [Mihomo 路由实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/tunnel/tunnel.go#L299-L307)。

Guard 按顺序检查 HTTPS、UDP 和进程规则，区分精确域名、更具体的后缀与其余子域名。只覆盖主域和 `api.` 无法通过。无法排除的关键词、通配符和正则会进入复核。专用组或节点不支持 UDP 时，Guard 跳过该出口继续检查，确认后续规则拒绝流量。明确直连优先于端口丢失等普通故障。

即时检查会模拟常见浏览器及已观察到的进程路径。守护程序还会核对实际连接的出口链。`browsersOutsidePin` 列出无法确认走专用组的浏览器。浏览器连接异常只提醒，不能据此退出其他 Claude 工作。

`RULE-SET`、`GEOSITE`、公网 `IP-CIDR` 等规则的内容无法从接口得知。如果它们排在 Claude 规则前面，并且目标既不是专用组也不是 `REJECT`，Guard 会视为无法核验。把 Claude 规则放到最前面即可，模板已经这样做。

## 配置参考

修改已安装的 `settings.json` 后，Guard 会在约 1 秒内自动重新加载，也可以向进程发送 `SIGHUP`。新文件无效时继续使用原配置，并发送通知。`pinnedProxy` 为必填项。缺少、写错字段名或设为 `null` 都会被拒绝。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `policy` | `tun` | `tun` 要求 TUN 有效；另有 `system`、`either` |
| `socketPath` | `auto` | Mihomo 控制套接字的绝对路径，或自动查找 |
| `protectedDomains` | 见下 | 受保护域名，含所有子域名；填写后整体替换默认列表 |
| `pinnedProxy.port` | 必填 | 专用入口端口，必须只监听 `127.0.0.1` |
| `pinnedProxy.group` | 必填 | 专用策略组名称 |
| `pinnedProxy.allowedNodes` | 必填 | 允许的节点名称 |
| `pinnedProxy.allowedNodeTypes` | `["Vless"]` | 还可用 `Trojan`、`Hysteria2`、`Vmess`、`Shadowsocks`、`Tuic` 等 |
| `pinnedProxy.allowedGroupTypes` | `["Selector"]` | 还可用 `URLTest`、`Fallback`。手动组首项必须是 `REJECT` |
| `pinnedProxy.allowDialerProxy` | `false` | 是否允许节点使用上游 `dialer-proxy` |
| `action.mode` | `alert-only` | `enforce` 或 `alert-only` |
| `action.countdownSeconds` | `10` | 非紧急失效的倒计时，0–120 |
| `action.notifications` | `true` | 是否发送系统通知 |
| `action.reminderSeconds` | `60` | 仅提醒模式和浏览器提醒的重复间隔 |
| `action.cliKillGraceSeconds` | `3` | Claude Code 从 `SIGTERM` 到 `SIGKILL` 的等待时间 |
| `targets.desktop.enabled` | `true` | 保护 Claude Desktop |
| `targets.cli.enabled` | `true` | 保护 Claude Code |
| `targets.cli.pathPatterns` | 内置 | 可执行文件路径，`*` 可跨目录；每项必须包含 `claude` |
| `targets.cli.nodeScriptMarkers` | 内置 | 匹配 Node 或 Bun 入口脚本的路径后缀，忽略预加载参数和内联代码 |
| `targets.browsers.enabled` | `true` | 浏览器提醒 |
| `targets.browsers.pathPatterns` | 内置 | 视为浏览器的程序路径 |
| `thresholds.recheckSeconds` / `recheckPolls` | `30` / `3` | 无法核验时的复核时长和次数 |
| `thresholds.coreGraceSeconds` | `45` | 控制接口无响应时的最长等待 |
| `thresholds.listenerRecheckSeconds` | `1` | 专用端口归属的复核间隔，1–60 |
| `log.maxBytes` / `log.keepFiles` | `5242880` / `3` | 单个日志大小和保留的旧日志数量 |
| `connectivity.enabled` | `true`（示例为 `false`） | 是否主动访问公网，探测节点连通性 |

默认保护的域名为 `claude.ai`、`claude.com`、`anthropic.com`、`anthropic.ai`、`claudeusercontent.com`、`claudemcpcontent.com`、`claudemcpclient.com`、`claude.app`、`claude.dev` 和 `clau.de`。示例配置没有写出这份列表，这样升级时能自动获得新增域名。修改列表时，请同步修改 Clash 脚本中的 `CLAUDE_DOMAINS`。

## 查看状态和日志

`./查看状态.command` 显示一次即时检查的结果和最近的日志。`verificationDetail` 指出没有通过的检查，例如 `rule#12:GeoSite host=claude.ai tcp` 表示第 12 条规则（从 0 开始计数）。

日志为安装目录中的 `guard.log`，使用本地时间，超过 5 MB 自动轮换。`stdout.log` 和 `stderr.log` 只用于记录程序崩溃等异常输出。

## 卸载

```sh
./卸载.command
```

后台服务和启动项会被移除。程序、设置和日志移到同级的 `ClaudeProxyGuard-已停用-日期` 文件夹，确认不需要后可自行删除。

## 开发

```sh
swift build -c release
swift test
node --test Claude-Clash/test/rules.test.cjs
zsh Tests/Integration/preflight.zsh
python3 Tests/Integration/mihomo.py
```

最后一项需要 Python 3 和本机 Mihomo。可将内核可执行文件路径作为参数传入。测试使用独立临时目录、回环节点和控制套接字，关闭测试内核的 TUN、DNS，在判断层模拟 TUN 有效。

Swift 测试只需 Command Line Tools，Clash 脚本测试需要 Node.js 18 或更新版本。`.build/release/claude-proxy-guard --config settings.json --dry-run` 会持续监测，但只输出将要执行的动作。
