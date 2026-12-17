# Claude-Guard

macOS 上的 Claude 代理守护程序，适用于 Clash Verge Rev / Mihomo。当前版本为 **2.0.0**。

它分两层工作：

1. **Clash 模板**决定流量怎么走：Claude 的进程和域名只能进入专用策略组，节点不可用时断网，而不是直连。
2. **Guard** 持续核对这条路径是否仍然有效。失效时先通知并倒计时，仍未恢复就退出 Claude。

## 保护范围

| 对象 | 保护失效时 |
| --- | --- |
| Claude Desktop | 强制退出 |
| Claude Code（终端版，以及桌面版内置的 Claude Code） | 先发 `SIGTERM`，3 秒后仍在运行则 `SIGKILL` |
| 浏览器中的 Claude 网站 | **只发通知**，不关闭浏览器 |

### 做不到的事

- **检查之间有空窗。** Guard 每秒检查一次，专用端口的归属默认每 10 秒复核一次，倒计时期间 Claude 也仍在运行。这段时间里，流量可能已经离开专用路径。
- **Guard 不是防火墙。** 它不拦截数据包，没有使用 pf。真正阻止直连的是 Clash 模板和 TUN；TUN 关闭或 Clash 退出后，Claude 在被退出前可能短暂直连。
- 浏览器只能提醒。Mihomo 没有提供某条连接的进程路径时，Guard 认不出它来自哪个浏览器，也就不会提醒。
- 被中断的请求不保证能自动续跑。

## 准备

- macOS 12 或更新版本（Intel 需要 macOS 14），并安装 Xcode Command Line Tools。程序在本机编译和签名。
- Clash Verge Rev 使用规则模式，开启 TUN 和自动路由。

## 第一步：应用 Clash 模板

Clash Verge Rev 请使用 [`clash/claude-guard-script.js`](clash/claude-guard-script.js)：

1. 复制文件全文，把 `NODES` 改成你的实际节点名称。
2. 在「订阅」页右键「全局扩展脚本」，选择编辑文件，粘贴并保存。已有自己的脚本时，把 `claudeGuard(config)` 合并进去，并让它最后执行。
3. 在「设置」的 TUN 选项中确认已开启 TUN、自动路由、严格路由，DNS 劫持为 `any:53`。这些选项由图形界面控制，脚本写入的值会被覆盖，所以模板没有设置它们。
4. 在「代理」页确认出现 `CLAUDE_PROXY_OR_BLOCK`，并选中你的节点。

脚本会加入以下内容，不删除订阅原有的规则：

| 内容 | 作用 |
| --- | --- |
| 监听 `127.0.0.1:17897` | 专用入口，流量不经过规则，直接进入专用组 |
| `CLAUDE_PROXY_OR_BLOCK` 策略组 | 只含指定节点和 `REJECT`；节点名都对不上时只剩 `REJECT` |
| 局域网直连规则 | 让 Claude 仍能访问本地 MCP 等服务 |
| 拦截 Claude 域名的 UDP 443 | 禁用 QUIC。节点不支持 UDP 时，Mihomo 会跳过专用组继续匹配后面的规则，可能造成直连 |
| 进程路径规则 | Claude Desktop、辅助进程和 Claude Code 的全部流量进入专用组 |
| 域名规则 | 覆盖浏览器，以及未识别出进程的连接 |
| DNS | 使用 fake-ip，Claude 域名经专用组查询，避免 DNS 泄漏 |

模板在 Mihomo 1.19.33 上校验通过。

> 请不要把 YAML 模板粘贴到新版 Verge 的「扩展配置」。它会整体替换列表，覆盖订阅的策略组和规则，也不再支持 `prepend-rules`。[`clash/claude-guard-override.yaml`](clash/claude-guard-override.yaml) 供直接维护 Mihomo 配置的用户手动合并。

通过 npm 安装的 Claude Code 以 `node` 进程运行。模板没有为 `node` 添加进程规则，以免影响其他 Node 程序；它访问 Claude 域名的流量仍由域名规则保护。

## 第二步：安装 Guard

```sh
cp -n settings.example.json settings.json
```

把 `pinnedProxy.allowedNodes` 改为与模板相同的节点名称，并删除未使用的占位符。然后运行预检，它只构建和检查，不安装，也不退出任何应用：

```sh
./安装.command --check
```

通过后保存当前工作，再安装：

```sh
./安装.command
./查看状态.command
```

第一次使用建议把 `action.mode` 设为 `alert-only`，观察几天没有误报后再改回 `enforce`。

程序安装在 `~/Library/Application Support/ClaudeProxyGuard/`，启动项为 `~/Library/LaunchAgents/local.claude-proxy-guard.plist`。为兼容旧版本，这两个名称没有改变。

## 升级

```sh
./安装.command --upgrade
```

脚本确认现有安装属于本工具，并且新版本通过检查之后，才会替换程序并重启服务。日志和设置会保留，新增选项写入默认值，原设置备份为 `settings.json.bak`。升级失败时自动还原。

- `--upgrade --check`：只检查能否升级，不做更改。
- `--upgrade --reset-settings`：改用仓库目录中的 `settings.json`。

从 1.2.0 升级时，旧的 `settings.json` 可以直接使用。

## 失效时怎么处理

| 情况 | 处理 |
| --- | --- |
| Clash 退出、内核停止、直连或全局模式、TUN 关闭、专用组或规则指向 `DIRECT` | 立即退出并通知 |
| 专用端口丢失、策略组成员不符、规则指向其他代理 | 通知并倒计时 10 秒，期间持续复查，恢复则取消 |
| 控制接口超时，或规则无法判断 | 先复核至少 30 秒且 3 轮，仍失败再倒计时 |
| 节点离线，或专用组选中 `REJECT` | 不退出。流量仍锁定在专用组，等待恢复 |

倒计时用完后，在保护重新通过检查之前再次打开 Claude，会直接退出，不再倒计时。

### 仅提醒模式

把 `action.mode` 设为 `alert-only` 后，Guard 只发送通知，不会退出任何程序。失效持续时，每隔 `reminderSeconds` 秒再提醒一次。

通知由系统自带的 `osascript` 发送，在「系统设置 → 通知」中可能显示为「脚本编辑器」。收不到通知时，请检查那里的权限。

### 规则如何核对

Guard 读取 Mihomo 当前生效的规则，按先后顺序模拟匹配。每个受保护域名及其子域名，都必须先命中专用组。其他无关规则排在前面不会触发退出。

`RULE-SET`、`GEOSITE`、公网 `IP-CIDR` 等规则的内容无法从接口得知。如果它们排在 Claude 规则前面，并且目标既不是专用组也不是 `REJECT`，Guard 会视为无法核验。把 Claude 规则放到最前面即可，模板已经这样做。

## 配置参考

修改已安装的 `settings.json` 后，Guard 会在约 1 秒内自动重新加载，也可以向进程发送 `SIGHUP`。新文件无效时继续使用原配置，并发送通知。除 `pinnedProxy` 外都可省略。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `policy` | `tun` | `tun` 要求 TUN 有效；另有 `system`、`either` |
| `socketPath` | `auto` | Mihomo 控制套接字的绝对路径，或自动查找 |
| `protectedDomains` | 见下 | 受保护域名，含所有子域名；填写后整体替换默认列表 |
| `pinnedProxy.port` | 必填 | 专用入口端口，必须只监听 `127.0.0.1` |
| `pinnedProxy.group` | 必填 | 专用策略组名称 |
| `pinnedProxy.allowedNodes` | 必填 | 允许的节点名称 |
| `pinnedProxy.allowedNodeTypes` | `["Vless"]` | 还可用 `Trojan`、`Hysteria2`、`Vmess`、`Shadowsocks`、`Tuic` 等 |
| `pinnedProxy.allowedGroupTypes` | `["Selector"]` | 还可用 `URLTest`、`Fallback`。手动组必须包含 `REJECT` |
| `pinnedProxy.allowDialerProxy` | `false` | 是否允许节点使用上游 `dialer-proxy` |
| `action.mode` | `enforce` | `enforce` 或 `alert-only` |
| `action.countdownSeconds` | `10` | 非紧急失效的倒计时，0–120 |
| `action.notifications` | `true` | 是否发送系统通知 |
| `action.reminderSeconds` | `60` | 仅提醒模式和浏览器提醒的重复间隔 |
| `action.cliKillGraceSeconds` | `3` | Claude Code 从 `SIGTERM` 到 `SIGKILL` 的等待时间 |
| `targets.desktop.enabled` | `true` | 保护 Claude Desktop |
| `targets.cli.enabled` | `true` | 保护 Claude Code |
| `targets.cli.pathPatterns` | 内置 | 可执行文件路径，`*` 可跨目录；每项必须包含 `claude` |
| `targets.cli.nodeScriptMarkers` | 内置 | 识别 npm 版 Claude Code 的脚本路径片段 |
| `targets.browsers.enabled` | `true` | 浏览器提醒 |
| `targets.browsers.pathPatterns` | 内置 | 视为浏览器的程序路径 |
| `thresholds.recheckSeconds` / `recheckPolls` | `30` / `3` | 无法核验时的复核时长和次数 |
| `thresholds.coreGraceSeconds` | `45` | 控制接口无响应时的最长等待 |
| `thresholds.listenerRecheckSeconds` | `10` | 专用端口归属的复核间隔，1–60 |
| `log.maxBytes` / `log.keepFiles` | `5242880` / `3` | 单个日志大小和保留的旧日志数量 |
| `connectivity.enabled` | `true`（示例为 `false`） | 是否主动访问公网，探测节点连通性 |

默认保护的域名为 `claude.ai`、`claude.com`、`anthropic.com`、`anthropic.ai`、`claudeusercontent.com`、`claudemcpcontent.com` 和 `claudemcpclient.com`。修改列表时，请同步修改 Clash 模板中的 `DOMAINS`。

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
```

测试使用 Swift Testing，只安装 Command Line Tools 即可运行。`.build/release/claude-proxy-guard --config settings.json --dry-run` 会持续监测，但只输出将要执行的动作。
