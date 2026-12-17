# 窄防火墙（实验中，尚未实测）

只拦**从物理网卡直连 Anthropic 自有网段**的流量（`160.79.104.0/23`、`2607:6bc0::/48`）。正常代理时，物理网卡上只有发往代理节点的连接，所以预期不影响日常使用。

目前只通过了语法检查和离线流程测试，没有在真实系统上装载过。它没有接入 `安装.command`。

## 预期能拦住

- Clash 退出或 TUN 消失后，Claude 直连上述网段
- Clash 被切到直连模式，由内核代发到上述网段
- 程序绕过代理，经 IPv6 直连上述网段

## 不覆盖

- DNS 查询
- 第三方托管的主机，例如 `downloads.claude.ai`、`a-cdn.anthropic.com`、`s-cdn.anthropic.com`
- 经其他 VPN 隧道离开的流量
- 全局模式下选错代理节点
- Anthropic 今后换用的其他地址。网段写死在脚本里，目前没有自动的漂移提醒

## 影响

规则对整台 Mac 生效，包括其他账户和系统服务。它们也不能从物理网卡直连这些地址。代理节点若在网段内会连不上，脚本只能根据当前连接发现这种冲突。

## 命令

```bash
firewall/claude-guard-firewall check
```

`check` 和 `rules` 不需要管理员权限，也不装载规则。`on`、`off`、`status`、`test`、`install`、`uninstall` 需要 `sudo`。

## 回滚

```bash
sudo firewall/claude-guard-firewall off
```

`off` 只清除自己的锚点并归还自己的 PF 令牌。不清空全局连接状态，也不停用其他程序正在使用的 PF。没有运行 `install` 时，重启也会清除规则。已经安装的，改用 `uninstall`。

## P2-0 实测

```bash
sudo zsh Tests/Firewall/p2-0.zsh en1 <测试机 IPv4> <测试机 IPv6> <端口>
```

测试机要由你控制，并在该端口提供 TCP 服务，例如 SSH。没有某一种地址时填 `-`。测试期间只拦这台测试机，不拦 Claude。脚本结束、中断或装载满 5 分钟后都会撤销规则。

结论以网卡抓包为准。装载前能发出、装载后一个包都没有、撤销后恢复，才算通过。对照本身没有发出流量时记为“未知”。

脚本不包含 Desktop、浏览器、Tailscale 并存、睡眠唤醒、`/etc/pf.conf` 重载和重启，这些要另行实测。P2-0 不通过就停止，只保留阶段一。
