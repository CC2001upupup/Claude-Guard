# Claude-Protect

在另一台 Mac 上配置 Claude Desktop 和本地 Code。项目包含旧环境清理提示词、Clash Verge Rev 分流规则和 Claude-Guard 2.0.0。网络波动时，只要 Guard 仍能核验安全策略，就保留桌面进程等待恢复。

**[复制完整提示词](Claude-Clash/prompts/full.md)** · **[Guard 使用说明](Claude-Guard.md)**

## 选择入口

| 你要做什么 | 直接打开 |
| --- | --- |
| 换电脑，清理旧环境并配置整套保护 | [一键复制完整提示词](Claude-Clash/prompts/full.md) |
| 只清理 Claude 登录、缓存和旧代理残留 | [环境清理提示词](Claude-Clash/prompts/cleanup.md) |
| 已有可用订阅，只配置 Clash 与 Guard | [Clash 完整提示词](Claude-Clash/prompts/clash.md) |
| 手工配置分流或检查实际规则 | [规则说明](Claude-Clash/README.md) · [扩展脚本](Claude-Clash/clash-verge.js) |
| 配置 Claude Code 的命令沙箱 | [可合并的设置示例](Claude-Clash/claude-code.settings.example.json) |
| 安装、检查或卸载 Guard | [Guard 使用说明](Claude-Guard.md) · [设置模板](settings.example.json) |

## 在另一台电脑上使用

1. 下载本仓库（`VERSION` 应为 `Claude-Guard 2.0.0`，v1.2.0 发布包是旧版），在目标电脑上用 Codex 打开项目目录。进入对应提示词页面，复制整段代码块。新电脑可跳过清理。
2. 确认要保留的订阅和旧环境清理范围。清理提示词先识别现有客户端，按应用和服务的实际归属列出候选项，兼顾学校 VPN、SSH 和其他现用服务。确认前保留会话和凭据。
3. 根据本机订阅确定节点全名。普通终端跟随本机混合端口，Claude Code 示例使用专用入口 `127.0.0.1:17897`。Clash 和 Guard 使用同一组节点名称及端口。
4. 先更新配套的 Clash 脚本，手动选择可信节点，在仓库根目录运行 `./安装.command --check`。已安装时改用 `./安装.command --upgrade --check`，核对配置来源和动作模式。预检通过后再去掉 `--check` 安装或升级。安装器在本机编译 Swift 源码，需要 Xcode Command Line Tools。

## 使用范围

Clash 负责按规则转发或拒绝连接，Claude Code 沙箱约束其覆盖的本地命令，Guard 默认在保护失效或持续无法核验时退出 Claude Desktop 和 Claude Code，可改为仅提醒。浏览器始终只提醒。专用入口直接绑定专用组，Clash 切到直连或全局模式时，使用该入口的 Claude Code 仍走专用组。Desktop 和浏览器不经过该入口，此时可能直连，直到 Guard 退出 Desktop 或你关闭网页。独立的 Chrome、MATLAB、远端 SSH 主机和部分 MCP 工具有各自的网络路径。Guard 的检查存在时间差，不能提供系统级的零泄漏保证。

个人节点名、订阅、真实配置和备份应只保存在本机。仓库提供的脚本默认节点名单为空，首次配置前专用组只能选择 `REJECT`。
