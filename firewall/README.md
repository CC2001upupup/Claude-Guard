# 窄防火墙（实验中）

只拦**从物理网卡直连 Anthropic 自有网段**的流量（`160.79.104.0/23`、`2607:6bc0::/48`）。正常代理时，物理网卡上只有发往代理节点的连接，所以预期不影响日常使用。

手动装载的规则已在一台 Mac 上实测（见文末），还没有试装为开机服务。它没有接入 `安装.command`，需要自己运行下面的命令。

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

## 实测记录

**2026-12-17，macOS 15.8.3，Wi-Fi（en1），IPv4。** 目标是一台内网服务器的 22 端口。

- 第二次运行全部通过：Python TCP、Python UDP、curl、root 身份的 curl、装载前已建立的连接，装载后发出的 IP 包均为 0。空白对照为 0，新发起的四类流量撤销后恢复。PF 记录拦截 5 个包。
- 第一次运行每项都多记 1 个，因此报未通过。第二次的原始记录显示，`tcpdump` 的输出末尾有一个空行，第一版脚本按行数计数，把它算了进去。

同日的 IPv6 测试也全部通过，目标是一个公共镜像站的 443 端口，多测了一项不绑定网卡、按系统路由走的 curl。PF 记录拦截 6 个包。装载前，这个 curl 在 Clash 开着 TUN、`ipv6: false` 时直接从 en1 连通，证明 Clash 关闭 IPv6 不会阻止系统直连 IPv6。

除 IPv4 测过两次外，每项只测了一次。Desktop、浏览器、Tailscale 并存、睡眠唤醒、规则重载和重启尚未测试。

**2026-12-17，真正的 Claude 网段，Clash 正常，5 分钟。** 经代理访问 `claude.ai` 和 `api.anthropic.com`、其他网站的 IPv6 直连，在装载前后都正常。拦截计数为 0。

**2026-12-17，真正的 Claude 网段，故障测试。** 八项全部通过，en1 上发往该网段的包均为 0，且每项都有防火墙拦截计数：Clash 正常时的 IPv6 直连；直连模式下经系统代理的 IPv4、不走代理的 IPv4 和 IPv6；TUN 关闭和 Clash 退出后的 IPv4 和 IPv6。重跑用 `sudo zsh Tests/Firewall/p2-1-fault.zsh en1`，需要先退出 Claude。

流量由 curl 发出，每项只测了一次。未测：Desktop 与浏览器的真实重连、故障瞬间的已有代理连接、DNS、切网、睡眠唤醒、`/etc/pf.conf` 重载、重启，以及真实安装和卸载。
