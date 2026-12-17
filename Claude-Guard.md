# Claude-Guard

[返回 Claude-Protect](README.md) · [配套 Clash 规则](Claude-Clash/README.md) · [完整配置提示词](Claude-Clash/prompts/full.md)

macOS 上的 Claude Desktop 守护程序。它通过本机 Unix 套接字检查 Clash Verge Rev、Mihomo、TUN 和 Claude 专用策略组。当前版本为 **1.2.0**。

当专用策略仍可核验、但节点离线或选中 `REJECT` 时，Guard 保留 Claude Desktop 进程，继续检查本机状态。网络恢复后由 Claude 自行重连。Guard 监控进程与代理状态，无法代替系统出站防火墙，也无法保证被中断的模型请求自动续跑。

## 准备

- 在 macOS 图形界面登录账户中使用，需安装 Xcode Command Line Tools。安装脚本在本机用 Swift 编译并签名。
- 启动 Clash Verge Rev，选择规则模式，开启 TUN 和自动路由。
- 准备只监听回环地址的专用代理入口。示例使用 `127.0.0.1:17897`，绑定 `CLAUDE_PROXY_OR_BLOCK`。Guard 读取已有配置，Clash 的入口和分流规则需另行配置。
- 专用组类型为手动选择，包含 `REJECT`，其他成员只允许在配置中列出的 VLESS 实体节点。节点不得设置上游 `dialer-proxy`。
- 当前版本要求生效规则的前七项均为指向专用组的 `DOMAIN-SUFFIX`，顺序不限。域名为 `claude.ai`、`claude.com`、`anthropic.com`、`anthropic.ai`、`claudeusercontent.com`、`claudemcpcontent.com` 和 `claudemcpclient.com`。

## 首次安装

在仓库根目录运行以下命令。

```sh
cp -n settings.example.json settings.json
```

将 `settings.json` 的 `pinnedProxy.allowedNodes` 替换为本机实际节点名称，删除用不到的占位符。端口和组名须与 Clash 一致。`socketPath` 设为 `auto` 时，安装脚本自动查找当前用户的 Mihomo 套接字。示例关闭了公网主动探测。

先运行预检。脚本会编译源码、运行内置自测、检查实时策略和校验启动项，随后清理临时目录。

```sh
./安装.command --check
```

预检通过后，保存当前工作，再运行安装和状态查询。已有同名安装时，脚本会停止以免覆盖。

```sh
./安装.command
./查看状态.command
```

安装目录为 `~/Library/Application Support/ClaudeProxyGuard/`，登录启动项为 `~/Library/LaunchAgents/local.claude-proxy-guard.plist`。

## 运行与排查

| 状态 | 行为 |
| --- | --- |
| `protected` | 本次本地检查通过 |
| `protected-offline` | 专用策略仍可验证，保留进程并等待恢复 |
| `pinned-proxy-rechecking` | 暂时无法核验专用代理，持续复核，成功后清零 |
| `proxy-core-checking` | 控制接口暂时无响应，根据内核、TUN 设备与路由继续判断 |

代理总表不可用时，Guard 会尝试逐项读取策略组和成员。专用策略连续无法核验至少 30 秒且达到 3 轮检查，或确认直连模式、TUN 关闭、专用入口丢失、节点或规则异常时，Guard 可强制退出 Claude Desktop。运行长任务时请留意此行为。

查看 `stdout.log` 的 `State=`、`Verification` 和 `Force quitting` 记录，时间以 UTC 显示。`--status` 提供一次即时采样。运行时的连续复核结果以日志为准。

守护对象为 Claude Desktop。独立终端进程、外部浏览器和其他应用的网络策略需分别管理。

## 卸载

如需保留个人设置或日志，请先自行备份。运行 `./卸载.command` 可移除当前用户的 Guard 服务、程序、配置和日志。仓库忽略本机 `settings.json`、日志和备份。
