// Claude-Guard 模板：Clash Verge Rev「全局扩展脚本」
// 用法：订阅页 → 右键「全局扩展脚本」→ 编辑文件 → 粘贴全文 → 修改 NODES → 保存。
// 如已有自己的脚本，请把 claudeGuard(config) 合并进去，并让它最后执行。

// 改成本机实际节点名，须与 settings.json 的 pinnedProxy.allowedNodes 一致。
const NODES = ["REPLACE_WITH_PRIMARY_NODE", "REPLACE_WITH_BACKUP_NODE"];

const GROUP = "CLAUDE_PROXY_OR_BLOCK";
const PORT = 17897;

// 须与 settings.json 的 protectedDomains 一致（未填写时即为此默认列表）。
const DOMAINS = [
  "claude.ai",
  "claude.com",
  "anthropic.com",
  "anthropic.ai",
  "claudeusercontent.com",
  "claudemcpcontent.com",
  "claudemcpclient.com",
];

// 局域网地址直连，避免 Claude 访问本地 MCP 服务时被送进代理。
const LAN = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"];

// Claude 桌面版（含所有辅助进程）和 Claude Code 命令行版。
// 原生安装的可执行文件以版本号命名，所以按路径匹配，而不是按进程名。
const PROCESS_PATHS = [
  "^/Applications/Claude\\.app/",
  "/\\.local/share/claude/versions/",
  "/\\.local/bin/claude$",
  "^/(opt/homebrew|usr/local)/(bin/claude$|Caskroom/claude-code)",
  "/Library/Application Support/Claude/claude-code",
];

function claudeGuard(config) {
  const list = (value) => (Array.isArray(value) ? value : []);

  // 专用组：只放订阅中确实存在的节点。一个都找不到时只剩 REJECT，即断网而不是直连。
  const existing = list(config.proxies).map((proxy) => proxy.name);
  const members = NODES.filter((name) => existing.includes(name));
  config["proxy-groups"] = [
    { name: GROUP, type: "select", proxies: members.concat("REJECT") },
  ].concat(list(config["proxy-groups"]).filter((group) => group.name !== GROUP));

  // 专用入口：只监听回环地址，进入的流量不经过规则，直接交给专用组。
  config.listeners = [
    { name: "claude-guard-in", type: "mixed", listen: "127.0.0.1", port: PORT, udp: true, proxy: GROUP },
  ].concat(list(config.listeners).filter((item) => item.name !== "claude-guard-in" && item.port !== PORT));

  // 顺序重要：局域网 → 拦截 QUIC → 按进程 → 按域名 → 订阅自带规则。
  config.rules = []
    .concat(LAN.map((cidr) => `IP-CIDR,${cidr},DIRECT,no-resolve`))
    .concat(DOMAINS.map((domain) => `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${domain})),REJECT`))
    .concat(PROCESS_PATHS.map((path) => `PROCESS-PATH-REGEX,${path},${GROUP}`))
    .concat(DOMAINS.map((domain) => `DOMAIN-SUFFIX,${domain},${GROUP}`))
    .concat(list(config.rules));
  config["find-process-mode"] = "always";

  // DNS：Claude 域名经专用组查询，不交给本地运营商 DNS。
  const dns = config.dns || {};
  dns.enable = true;
  dns["enhanced-mode"] = "fake-ip";
  if (!list(dns.nameserver).length) dns.nameserver = ["https://223.5.5.5/dns-query"];
  // 节点自身的域名必须能在代理可用之前解析。
  if (!list(dns["proxy-server-nameserver"]).length) dns["proxy-server-nameserver"] = ["https://223.5.5.5/dns-query"];
  const policy = {};
  DOMAINS.forEach((domain) => {
    policy["+." + domain] = [`https://1.1.1.1/dns-query#${GROUP}`, `https://8.8.8.8/dns-query#${GROUP}`];
  });
  dns["nameserver-policy"] = Object.assign({}, dns["nameserver-policy"], policy);
  config.dns = dns;

  return config;
}

function main(config, profileName) {
  return claudeGuard(config);
}
