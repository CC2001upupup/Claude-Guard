# Claude-Guard

> [返回 Claude-Protect](README.md) · [配套 Clash 规则](Claude-Clash/README.md) · [完整配置提示词](Claude-Clash/prompts/full.md)

macOS 上的 Claude 代理守护程序，适用于 Clash Verge Rev / Mihomo。当前版本为 **2.0.0**。

Clash 和 Guard 各自承担一部分工作。

1. **Clash 模板**在规则模式下将 Claude 的公网流量送到专用组。手选组以 `REJECT` 为首项，丢失已选节点后等待手动选择。
2. **Guard** 持续核对入口、节点和规则。默认模式为 `enforce`，发现直连风险或持续无法核验时立即退出 Claude，其他故障先倒计时。可改为只提醒。

两条路径的保护程度不同。

| 路径 | 谁在用 | 保护方式 |
| --- | --- | --- |
| 专用入口 `127.0.0.1:17897` | 按示例配置的 Claude Code | Clash 把入口**直接绑定**到专用组，不经过规则表。切到直连、全局模式或规则丢失时，仍走专用组 |
| TUN 和普通代理端口 | Claude Desktop、浏览器、未走专用入口的程序 | 依赖规则模式和分流规则。Guard **只能监测并在事后退出**，不能事先拦截 |

## 保护范围

| 对象 | 强制模式下的处理 |
| --- | --- |
| Claude Desktop | 强制退出 |
| Claude Code（终端版，以及桌面版内置的 Claude Code） | 先发 `SIGTERM`，3 秒后仍在运行则 `SIGKILL` |
| 浏览器中的 Claude 网站 | **只发通知**，不关闭浏览器 |

### 做不到的事

- **检查之间有空窗。** Guard 每秒轮询，专用端口的归属默认每秒复核。内核退出、路由或网络接口变化会提前触发检查。检查、重试和倒计时都需要时间。这段时间里，流量可能已经离开专用路径。
- **Guard 无法在系统层拦截数据包。** 切到直连或全局模式、关闭 TUN、退出 Clash 或移除规则时，Claude Desktop 和浏览器的流量可能在 Guard 响应前绕过专用组。仅提醒模式下进程会持续运行。
- **入口核验是被动的。** Guard 不主动发探测请求，只看客户端自己建立的连接。同一内核进程若只改了专用入口的绑定，控制接口看不出变化，Guard 要等下一次连接才能发现，那次连接可能已经泄漏。在两次检查之间建立并关闭的短连接也可能漏看。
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

还没有程序用过专用入口时，预检会显示**待连接核验**并放行。它表示节点、规则、TUN 和端口归属都已通过，但入口绑定还没有连接能证实。这不等于已保护。

通过后保存当前工作，再安装：

```sh
./安装.command
./查看状态.command
```

默认 `action.mode=enforce`，会自动退出 Claude。只想接收提醒，请把安装目录 `settings.json` 的 `action.mode` 改为 `alert-only`。切换模式会清空原倒计时，切回仅提醒会取消尚未发送的 `SIGKILL`。

程序安装在 `~/Library/Application Support/ClaudeProxyGuard/`，启动项为 `~/Library/LaunchAgents/local.claude-proxy-guard.plist`。为兼容旧版本，这两个名称没有改变。

## 升级

先保存工作并关闭 Claude，备份现有设置。将本机节点和端口填入新版 Clash 脚本，替换旧模板并手动选好节点，再进行预检。专用入口须由新脚本直接绑定策略组（`listeners[].proxy`）。仍使用 `IN-NAME` 入口规则的旧脚本无法通过预检。

```sh
./安装.command --upgrade --check
./安装.command --upgrade
```

脚本确认现有安装属于本工具，并且新版本通过检查之后，才会替换程序并重启服务。日志和设置会保留，新增选项写入默认值，原设置备份为 `settings.json.bak`。升级失败时自动还原。

- `--upgrade --check`：只检查能否升级，不做更改。
- `--upgrade --reset-settings`：改用仓库目录中的 `settings.json`。

默认升级读取 `~/Library/Application Support/ClaudeProxyGuard/settings.json`。1.2.0 的 `nodeType` 会保留，缺省动作模式补为 `enforce`，与 1.2.0 一样会自动退出。已明确写成 `alert-only` 的设置会保留，预检会醒目提示。

## 失效时怎么处理

| 情况 | 强制模式下的处理 |
| --- | --- |
| Clash 退出、内核停止、直连或全局模式、TUN 关闭、入口或规则指向 `DIRECT`、UDP 跳过禁用组后落入直连 | 立即退出并通知 |
| 专用端口丢失、入口绑定到其他出口、策略组成员不符、规则指向其他代理 | 通知并倒计时 10 秒，期间持续复查，恢复则取消 |
| 核验无法完成，或规则无法判断 | 复核至少 30 秒且 3 轮，仍无法核验就立即退出 |
| 控制接口持续无响应 | 最多等待 45 秒，然后立即退出 |
| 还没有连接用过专用入口 | 待连接核验，不退出，也不显示为已保护 |
| 节点离线，或专用组选中 `REJECT` | 不退出。此前核验过绑定时显示 `protected-offline`，否则保持待连接核验 |

倒计时用完后，在保护重新通过检查之前再次打开 Claude，会直接退出，不再倒计时。

### 仅提醒模式

把 `action.mode` 设为 `alert-only` 后，Guard 只发送通知，不会退出任何程序。失效持续时，每隔 `reminderSeconds` 秒再提醒一次。

通知由系统自带的 `osascript` 发送，在「系统设置 → 通知」中可能显示为「脚本编辑器」。收不到通知时，请检查那里的权限。

### 规则如何核对

Guard 先核对专用端口由当前内核监听，且没有其他程序占用。随后在 `/connections` 中查看经专用入口建立的连接。内核标明该连接由入口直接绑定到专用组，并且出口就是当前选中的节点，才算核验通过。仅靠普通规则、子规则或全局模式碰巧走到同一节点，不算通过。出口为直连时立即处置，出口为其他节点时按故障处理，备用节点也不例外。

重载配置、切换模式或换节点后，旧证据失效，需要新连接重新核验。详见 [Mihomo 路由实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/tunnel/tunnel.go#L299-L307)。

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
| `action.mode` | `enforce` | `enforce` 或 `alert-only` |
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
| `thresholds.coreGraceSeconds` | `45` | 控制接口无响应时的最长等待，超时即退出 |
| `thresholds.listenerRecheckSeconds` | `1` | 专用端口归属的复核间隔，1–60 |
| `log.maxBytes` / `log.keepFiles` | `5242880` / `3` | 单个日志大小和保留的旧日志数量 |
| `connectivity.enabled` | `true`（示例为 `false`） | 是否主动访问公网，探测节点连通性 |

默认保护的域名为 `claude.ai`、`claude.com`、`anthropic.com`、`anthropic.ai`、`claudeusercontent.com`、`claudemcpcontent.com`、`claudemcpclient.com`、`claude.app`、`claude.dev` 和 `clau.de`。示例配置没有写出这份列表，这样升级时能自动获得新增域名。修改列表时，请同步修改 Clash 脚本中的 `CLAUDE_DOMAINS`。

## 查看状态和日志

`./查看状态.command` 显示一次即时检查的结果和最近的日志。`verificationDetail` 指出没有通过的检查，例如 `rule#12:GeoSite host=claude.ai tcp` 表示第 12 条规则（从 0 开始计数）。

入口和系统路径分开显示，请不要只看 `decision`。

| 字段 | 内容 |
| --- | --- |
| `pinnedPortStatus` | 专用端口归属，以及入口绑定状态 `binding` 和最近观察时间 |
| `systemPathStatus` | TUN、系统代理和分流规则。`monitored-only-no-preblock` 表示只监测，不能事先拦截 |
| `browserStatus` | 正在访问 Claude 的浏览器，只提醒 |
| `actionPolicy` | 当前模式、倒计时和 Claude Code 宽限时间 |

`binding` 为 `verified-by-connection` 时，表示最近一次观察到的连接绑定正确。`awaiting-connection` 表示待连接核验，`mismatch` 表示绑定不符，`direct` 表示直连，`unavailable` 表示本次无法检查。这条命令只看当前连接，空闲时通常显示待连接核验。后台守护的观察记录在日志中。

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

最后一项需要 Python 3、Node.js 18 或更新版本，以及本机 Mihomo。可将内核可执行文件路径作为参数传入。测试使用独立临时目录、控制套接字和三个回环接收端（主节点、备用节点、直连目标），关闭测试内核的 TUN、DNS，在判断层模拟 TUN 有效。

Swift 测试只需 Command Line Tools，Clash 脚本测试需要 Node.js 18 或更新版本。`.build/release/claude-proxy-guard --config settings.json --dry-run` 会持续监测，但只输出将要执行的动作。
