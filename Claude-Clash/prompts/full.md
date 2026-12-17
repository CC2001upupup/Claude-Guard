# 完整提示词 · 清理、Clash 与 Guard

适合换电脑或整套迁移。点下方代码块右上角的复制按钮，把全文交给目标电脑上的 Codex。

```text
请在目标电脑上完成 Claude 本地环境清理、旧代理迁移、Clash 专用分流和 Claude-Guard 联动。
以保留现有长任务、禁止 Claude 直连为优先。请执行并验收，不要只给出操作建议。
配套项目 Claude-Protect，Guard 版本为 2.0.0，优先读取随包文件。
https://github.com/CC2001upupup/Claude-Protect
尚无本地副本时，先从项目仓库取得原始文件并审阅。VERSION 文件应为“Claude-Guard 2.0.0”，
v1.2.0 发布页的旧包不适用于本提示词。不要把用户数据提交到仓库。

先执行第一部分。已有可用环境时，列明哪些清理项没有必要，等我确认清理范围。新电脑没有旧数据时直接进入第二部分。
若必须等我确认删除或网络切换，等待期间可继续在临时目录准备规则和离线测试。所有不可逆操作都要明确告知影响。

第一部分　清理旧环境

请在这台目标电脑上清理旧的 Claude 本地环境和旧网络代理残留，
为 Clash Verge Rev 与 Claude-Guard 2.0.0 做准备。
只处理当前用户明确授权、能确认归属的内容。不要假设旧客户端的品牌、数量、端口、安装路径或订阅名称。
即使电脑从未安装过旧 VPN，也应能完成其余步骤。

第 1 至 11 步只读盘点并拟定方案。第 12 步完成备份和确认后，才执行相应的清理操作。

一、先只读检查并保护现有工作
1. 确认系统、当前登录用户、Shell、实际主目录、浏览器及配置文件、Clash 的活动订阅和已安装的 Guard 版本。
识别要保留的当前代理。若无法区分正在使用与准备淘汰的客户端，先列出脱敏后的候选项，等我指定。
2. 核对 Claude Desktop、Code 会话、相关 IDE、远程任务、SSH、Python 和 MATLAB 是否在执行工作。
不要启动或登录 Claude，不要用真实 Claude 请求测试。若有长任务，继续只读盘点，把会中断任务的操作暂缓，
明确说明影响。
3. 在本地给出清单，逐项列出位置、归属证据、准备执行的动作、可能丢失的内容和恢复办法。仅显示凭据的名称或存在性。
日志、聊天内容、Cookie 值、密钥、完整订阅 URL、代理服务器地址与身份标识不得出现在报告或 Git 提交中。

二、识别旧网络环境
4. 从已安装应用、系统 VPN 配置、网络扩展、代理设置、登录项和后台服务反查来源。
核对应用标识、签名或发布者、可执行路径、服务配置和监听进程。
旧环境可能来自多个代理客户端、系统原生 VPN、浏览器扩展、PAC、手工脚本或终端代理。
只有名字相似或端口相同不足以判定归属。
5. 按网络服务记录 HTTP、HTTPS、SOCKS、PAC、自动发现、绕过列表、DNS、静态路由与活动虚拟网卡。
检查浏览器代理扩展、实际使用的 Shell 启动文件（如 .zshenv、.zshrc、.bashrc 或 PowerShell 配置）、
当前会话与用户级环境变量，以及 Git、包管理器和 IDE 的单独代理设置。
变量包括大小写的 HTTP_PROXY、HTTPS_PROXY、ALL_PROXY、NO_PROXY。
检查是否有开机后或新开终端时重新写回旧代理的脚本。
6. 标明需要保留的校园网认证、学校或单位 VPN、受管配置、证书、科研服务器路由、SSH 隧道、虚拟机和其他程序正在使用的服务。
虚拟接口名如 utun、通用端口号、HTTP 代理变量本身都不能作为删除依据。
不要批量重置网络、清空所有 DNS、路由、证书或防火墙规则。
7. 对确认淘汰的客户端，先记录原值和卸载方法。规划使用系统或客户端自带的停用、卸载方式，
列出该客户端独占的失效启动项、孤立配置及重复代理设置。若未找到残留，记录“未发现”并跳过。保持当前可用的联网通道，
切换期间避免让 Claude 进程发出请求。

三、按实际安装方式盘点 Claude 本地数据
8. 逐个检查用过的浏览器配置。
站点数据范围为 claude.ai、claude.com、anthropic.com、anthropic.ai、claudeusercontent.com、claudemcpcontent.com、claudemcpclient.com、claude.app、claude.dev、clau.de 及其子域名。
盘点这些站点的 Cookie、缓存、Local Storage、IndexedDB、Service Worker、站点授权和相关扩展授权。
优先用浏览器提供的按站点清理功能，保留其他网站登录、书签和浏览器配置。对可能同步到其他设备的数据另行说明。
9. 针对 Claude Desktop，
根据实际应用标识和安装渠道核对应用、独占容器、Application Support、缓存、偏好、日志、更新器、内置浏览器数据和系统凭据存储。
macOS 结合实际安装位置检查 ~/Library/Application Support/Claude、用户及系统的应用目录，
并核对钥匙串中明确属于旧登录的条目。
Windows 检查 %APPDATA% 下对应的应用数据、实际安装包和凭据管理器。区分仅清理登录、重置应用数据和卸载程序三种影响。
10. 针对 Claude Code，核对原生安装、包管理器、IDE 扩展、Desktop 内置组件及所有命令路径。
检查 CLAUDE_CONFIG_DIR、用户目录下的 .claude 和 .claude.json、系统凭据存储、旧授权、环境变量、历史会话、插件、MCP、hooks、配置备份和缓存。
Desktop 内置组件按宿主管理。卸载独立 CLI 时只用匹配其安装来源的方法。不要输出 Token 值。
11. 用户编写的 CLAUDE.md、项目内 .claude、源码、未提交改动、科研数据、团队配置、自定义技能和 MCP 配置要先辨别用途。
明确保护 Claude-Guard、Clash 现用订阅、专用入口与安全规则。
不得按 claude、proxy、vpn 等关键词递归删除整个目录。仅处理本机数据。
涉及云端撤销授权、账户删除或其他设备的操作另行询问。

四、备份、执行和验收
12. 给我一次可核对的分项清单。将可恢复的设置备份到只有当前用户可读、位于仓库与同步目录之外的本地目录，
记录原路径、权限和校验值。尽量避免复制可复用的凭据。对卸载、移除登录、删除会话历史、删除凭据或任何无法恢复的内容，
说明影响并等我明确确认，再逐项执行。其他只读检查可继续完成。
13. 确认后按清单执行，先处理旧客户端自动写回，再处理残留。某项归属有疑问就保留并标注。
需要管理员权限时说明具体对象和用途，禁止为了清理改变无关程序设置。不要自动清空废纸篓或删除备份。
14. 用本地检查核实旧服务、失效端口、重复代理、凭据状态和站点存储。
核对新开 Shell 的代理来源以及学校网络和现用 Clash 的必要设置。
不要为验证而主动访问 Claude、切换真实 Wi-Fi、关闭 TUN 或终止任何运行中的任务。
重启后才能确认的项目标为待验证。
15. 最后汇总已清理、已保留、仍待确认、验证结果、备份位置和逐项回滚方法。若本次只要求清理，到这里结束。
若本次同时要求配置 Clash，清理完成或已确认跳过后再进入配置阶段。

第二部分　配置 Clash 并联动 Claude-Guard

请根据这台电脑实际安装的 Clash Verge Rev、Mihomo、Claude Desktop 和本地 Claude Code，
完成 Claude 专用分流，并与 Claude-Guard 2.0.0 对接。
目标是让 Claude 相关公网请求经过本机指定的代理节点，节点不可用时请求失败，禁止回退直连。
校园网断开或 Wi-Fi 切换时，只要本地安全条件仍可核验，就保留进程等待恢复。保留其他软件的正常工作流。
请实际配置并验证。

配套文件
- 在项目内找到 Claude-Clash/clash-verge.js、Claude-Clash/claude-code.settings.example.json 和根目录的 settings.example.json。
规则模板入口为 applyClaudeProtection(config)。以下全部要求同时作为离线实施规范。
- Guard 2.0.0 使用 macOS 的 AppKit、TUN 和 LaunchAgent。
先确认系统与实际内核版本。其他系统只实施核验过的适用项，明确标注缺少的 Guard 能力。
不得在 Windows 上照搬 macOS 路径、进程名或启动项。

一、准备
1. 先只读记录活动订阅、原始配置、全局与订阅级脚本的执行顺序、合并后的运行配置、系统代理、混合端口、TUN、DNS、Shell 环境和已安装的 Guard。
只看必要元数据。日志或报告中隐藏节点地址、订阅链接、账户、Token 和密钥。
2. 检查 Claude、SSH、MATLAB、Python 和其他长任务。避免中断现有作业。
若当前步骤会重载网络或令 Guard 关闭正在工作的 Claude，先在独立目录生成并验证候选配置，
待有安全切换窗口再应用。绝不通过关闭保护来测试。
3. 在仓库外建立仅当前用户可读的本地备份。
保存要修改的配置、扩展脚本、Shell 片段、Guard 设置和启动项的原始文件、权限与校验值。记录回滚步骤。
保留已有自定义分流和可用的网络连接。

二、识别本机专用出口
4. 读取这台电脑当前订阅和实际代理列表。以我明确指定的节点为准。若订阅采用“相同名称前缀-数字编号-主/备”的格式，
可按 ^(.+)-([0-9]+)-(主|备)$ 寻找同前缀、同编号的一对候选，结合当前订阅和已有白名单核对。
绝不硬编码其他电脑的编号、代理品牌、用户名或节点名。
5. 默认只接受已确认的 VLESS 实体节点，节点名精确匹配。
确需使用其他协议时先征得我同意，再同步修改脚本的 CLAUDE_NODE_TYPES 和 Guard 的 allowedNodeTypes。
禁止嵌套策略组、代理链、dialer-proxy、DIRECT、PASS 和未知出口。
多个候选、同名冲突、只有未展开的 provider、无法辨认或协议不兼容时，先用仅 REJECT 的候选配置，
报告原因并等我指定。没有可信节点时，保持 Claude 关闭，不能把只剩 REJECT 的状态报告成可用。
订阅刷新后不得自动采纳陌生节点。
6. 创建手选组 CLAUDE_PROXY_OR_BLOCK，成员只有经确认且仍存在的节点与 REJECT，
组上设置 disable-udp: true。首项必须为 REJECT，后面列出已确认的候选节点。允许的节点全部消失时只保留 REJECT。
首次加载、已选节点被移除或保存的选择失效时停在 REJECT，等用户手动选择。不要在主节点失效时自动切换到其他出口。显式保留用户选择的 REJECT。确认选定节点确实属于白名单。
7. 普通系统代理使用本机实际的 mixed-port。
Claude 专用入口优先用空闲的 127.0.0.1:17897，类型 mixed，
名称 claude-pinned-local，设置 proxy: CLAUDE_PROXY_OR_BLOCK 直接绑定专用组，不设置 rule，
udp 为 false。检查是否被其他进程占用。若换端口，
Clash、Claude Code 和 Guard 三处必须同步。不要对局域网开放专用入口。

三、写入持久化 Clash 规则
8. 使用 Clash Verge Rev 的持久化扩展脚本，把保护逻辑放到最后一个能影响最终规则顺序的位置。
保留原 main 函数的有效逻辑，将其输出交给 applyClaudeProtection 并返回结果。
避免重复 main、重复监听器和重复组。禁止只修改每次重载都会被覆盖的运行 YAML。
将实际合格节点名填到仓库外或被 Git 忽略的 clash-verge.local.js 本机脚本副本的 CLAUDE_NODE_NAMES，
默认空数组只能拒绝。查明同名已有设置归属后再合并。
9. 启用 Rule 模式、TUN、自动路由和严格路由，确保进程查找为 always。
核对系统 DNS 与 Mihomo 的 DNS 接管以及必要的域名识别，
检查路由排除、代理例外、PAC、浏览器安全 DNS、WebRTC、QUIC 和 IPv6 是否存在绕行路径。
涉及全机 IPv6、UDP、STUN 或防火墙策略的变更需先说明影响，优先把限制限定到 Claude。
10. 最终规则必须以以下十条域名规则开头。它们约束从系统代理和 TUN 进入的 Desktop 与浏览器流量，
仅在规则模式下有效。专用入口直接绑定专用组，不经过规则表。旧模板留下的 IN-NAME,claude-pinned-local 规则应删除。
Guard 不主动探测入口，只在客户端自己的连接中核对绑定。
每个受保护域名及其子域名都要优先命中专用组。前置不透明规则可能使核验失败。

DOMAIN-SUFFIX,claude.ai,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claude.com,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,anthropic.com,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,anthropic.ai,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claudeusercontent.com,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claudemcpcontent.com,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claudemcpclient.com,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claude.app,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,claude.dev,CLAUDE_PROXY_OR_BLOCK
DOMAIN-SUFFIX,clau.de,CLAUDE_PROXY_OR_BLOCK

11. 紧跟上述规则，
为十个后缀分别加 AND,((NETWORK,udp),(DOMAIN-SUFFIX,对应域名)),REJECT。
专用组禁用 UDP 后，请求可能向下继续匹配，这一段负责拦住它。
再按本机真实 Desktop、Helper、Renderer、GPU、Plugin 进程和实际应用路径分流。
每个进程或路径先拒绝 UDP，其余流量送入专用组。覆盖系统与用户应用目录、Desktop 内置 Code，
以及终端安装的 Claude Code（~/.local 下的原生安装和 Homebrew）的实际路径。npm 版以 node 运行，由域名规则覆盖。
进程规则之前保留仅对 Claude 进程生效的局域网直连例外，供本地 MCP 等服务使用。
放在原有通用 DIRECT、GEOIP、PROXY 和 MATCH 之前。
禁止把系统所有 curl、Python、Node、Chrome、MATLAB 一概改走专用组。
12. 将 enhanced-mode 设为 fake-ip，并确保 proxy-server-nameserver 不依赖专用组。为十个域名及其子域名配置 nameserver-policy，
使用 +.域名 对应 https://1.1.1.1/dns-query#CLAUDE_PROXY_OR_BLOCK。
保留无关 DNS 规则，排查精确子域名、组合键、hosts、后置覆盖和其他解析器造成的冲突。
核对专用入口由当前 Mihomo 内核监听，检查整份生效配置，而非只检查脚本文本。

四、系统、终端与 Claude Code
13. 按本机实际混合端口启用系统代理，
核对普通终端的 HTTP_PROXY、HTTPS_PROXY、ALL_PROXY、NO_PROXY 及小写版本。
使用 HTTP(S) 代理的普通工具指向本机混合端口，按需给支持 SOCKS 的工具使用 socks5h。
保留学校、局域网、SSH 和科研任务必要例外，移除会绕开 Claude 分流的例外。
14. 将 claude-code.settings.example.json 的相关键逐项合并到当前用户 Claude Code 设置中，
保留模型、插件、权限和其他原有配置。
检查 CLAUDE_CONFIG_DIR、受管设置、项目级覆盖和 Desktop 启动方式。
Claude Code 的 HTTP_PROXY、HTTPS_PROXY 和小写变量均使用 http://127.0.0.1:专用端口。
ALL_PROXY 与小写版本可供支持 SOCKS 的子进程使用。NO_PROXY 仅保留必要回环地址。
15. 启用 sandbox.enabled 与 sandbox.failIfUnavailable，
关闭 allowUnsandboxedCommands、enableWeakerNetworkIsolation、network.allowLocalBinding 和 network.allowAllUnixSockets。
将 network.httpProxyPort、network.socksProxyPort 同时指向专用端口。
检查 excludedCommands、hooks、MCP、IDE 和外部应用的边界。自定义代理会接管相关流量过滤，
需检查代理侧访问范围。若 Shell 启动文件会强制改回普通端口，
只在收到 CLAUDE_CODE_PINNED_PROXY=1 的 Code 子环境中优先保留专用代理。
普通终端用原配置。不要以 CLAUDE.md 代替网络限制。

五、与 Guard 联动
16. 使用配套的 Guard 2.0.0。它保护 Desktop 和 Claude Code，对浏览器只发通知。在仓库根目录执行 Guard 预检和安装。
新装时将 Guard 的 settings.example.json 复制为本机 settings.json。已有配置时逐项合并，
policy=tun、socketPath=auto、connectivity.enabled=false，
pinnedProxy 的 port、group、allowedNodes 和 allowedNodeTypes 与实际配置逐项对应，
VLESS 节点写 ["Vless"]。action.mode 默认为 enforce，保护失效或持续无法核验时会退出 Claude。
安装前提醒我保存工作。只有我明确要求时才改为 alert-only。先核对旧版本和安装目录。
已有 Guard（含 1.2.0）时，先同步新版 Clash 脚本。升级默认读取 ~/Library/Application Support/ClaudeProxyGuard/settings.json。
缺少 action.mode 时补为 enforce，已有明确模式会保留。核对已安装配置和预检显示的模式及 CLI 开关。
执行 ./安装.command --upgrade --check 预检，通过后去掉 --check 升级，原设置和日志会保留。
禁止盲目卸载、覆盖或同时启动两份正式服务。
17. 新装前运行 ./安装.command --check，核实 TUN、分流规则、监听进程和真实选中节点，
预检通过且无告警后，运行 ./安装.command 完成安装。还没有连接用过专用入口时，预检会显示待连接核验并放行，
这只说明静态配置和端口归属通过，不能报告为已保护。
用 ./查看状态.command 检查 pinnedPortStatus、systemPathStatus、browserStatus、actionPolicy、pinnedSelection 与 tun。
listenerCheck=verified 表示最近一次观察到的连接绑定正确，awaiting-connection 表示待连接核验。
节点离线或选中 REJECT，且此前核验过入口时，protected-offline 表示保留进程等待。
核验不完整时保留 Guard 的复查与退出逻辑。不能因校园网波动就禁用安全检查，
也不能把 Offline 字样当作禁止直连的证明。

六、离线验收和回滚
18. 使用虚构节点、回环服务、隔离配置和禁止公网访问的替身。
禁止打开或登录真实 Claude、以 Claude 站点进行直连测试、关闭真实 Clash/TUN、切换真实 Wi-Fi 或停止现有任务。
可在项目根目录运行 node --test Claude-Clash/test/rules.test.cjs，
并对生成的临时配置用匹配版本的 Mihomo -t 检查。实际运行状态只通过本地只读接口核对。
真实订阅、凭据、用户路径及日志不进入公开文件。
19. 验证十条域名规则、UDP 后续拒绝、进程路径、局域网例外、十项 DNS、端口归属、普通终端和 Code 子进程分离。
测试订阅重载两次不重复、主节点消失时不自动切到备用、候选全部消失只剩 REJECT、未知节点和直连不能混入。
用模拟代理验证 curl 和 Python 在拒绝 HTTPS 隧道和端口关闭时请求失败，直连测试端收到零次请求。
20. 用替身连续计算，模拟离线超过 30 秒后恢复，确认进程号与计算结果连续。
模拟控制接口短暂失效、允许节点恢复、组内混入 DIRECT、专用端口消失、TUN 关闭和规则错误，
核对 Guard 日志。区分已验证的本地保护、未验证的真实应用路径和外部程序的独立联网行为。
不能承诺所有情况下零泄漏或长请求必然续跑。
21. 最后给出脱敏的变更清单、实际端口、节点识别依据、测试结果、未通过项目、备份和逐项回滚方法。若配置冲突或验证失败，
在安全条件下恢复到上一份已核验配置，无法保证安全时保持受影响的 Claude 入口停用并明确告知原因。
```

[规则与验收说明](../README.md) · [项目首页](../../README.md)
