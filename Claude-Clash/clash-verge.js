// Clash Verge Rev 扩展脚本，配套 Claude-Guard 2.0.0。
// 只在本机副本填写节点全名。名单为空或找不到合格节点时，专用组只剩 REJECT。
var CLAUDE_NODE_NAMES = [];
// 允许的节点协议，小写。增加协议时同步修改 settings.json 的 pinnedProxy.allowedNodeTypes。
var CLAUDE_NODE_TYPES = ["vless"];
var CLAUDE_PORT = 17897;
var CLAUDE_GROUP = "CLAUDE_PROXY_OR_BLOCK";
var CLAUDE_LISTENER = "claude-pinned-local";
var CLAUDE_BOOTSTRAP_DNS = "https://223.5.5.5/dns-query";
var CLAUDE_DOMAINS = [
  "claude.ai", "claude.com", "anthropic.com", "anthropic.ai",
  "claudeusercontent.com", "claudemcpcontent.com", "claudemcpclient.com",
  "claude.app", "claude.dev", "clau.de"
];
// Claude 进程访问这些地址时直连，本地 MCP 等服务才能使用。不影响其他程序。
var CLAUDE_LAN = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"];
// Desktop、内置 Claude Code 和终端安装的 Claude Code。
// 原生安装的程序以版本号命名，只能按路径识别。npm 版以 node 运行，由域名规则覆盖。
var CLAUDE_PROCESSES = [
  "PROCESS-NAME,Claude",
  "PROCESS-NAME,Claude Helper",
  "PROCESS-NAME,Claude Helper (Renderer)",
  "PROCESS-NAME,Claude Helper (GPU)",
  "PROCESS-NAME,Claude Helper (Plugin)",
  "PROCESS-PATH-REGEX,^/Applications/Claude[.]app/.*",
  "PROCESS-PATH-REGEX,^/Users/[^/]+/Applications/Claude[.]app/.*",
  "PROCESS-PATH-REGEX,^/Users/[^/]+/Library/Application Support/Claude/claude-code[^/]*/.*/claude$",
  "PROCESS-PATH-REGEX,^/Users/[^/]+/[.]local/share/claude/versions/.*",
  "PROCESS-PATH-REGEX,^/Users/[^/]+/[.]local/bin/claude$",
  "PROCESS-PATH-REGEX,^/(opt/homebrew|usr/local)/bin/claude$",
  "PROCESS-PATH-REGEX,^/(opt/homebrew|usr/local)/Caskroom/claude-code.*/claude$"
];

function claudeEligibleNodes(proxies, groups) {
  return CLAUDE_NODE_NAMES.filter(function (name, index, names) {
    if (typeof name !== "string" || !name || names.indexOf(name) !== index) return false;
    if (/^(DIRECT|REJECT|REJECT-DROP|PASS|COMPATIBLE|GLOBAL|MATCH)$/i.test(name)) return false;
    if (name === CLAUDE_GROUP || /^REPLACE_WITH_/.test(name)) return false;
    if (groups.some(function (group) { return group.name === name; })) return false;
    var matches = proxies.filter(function (node) { return node.name === name; });
    if (matches.length !== 1) return false;
    var node = matches[0];
    return CLAUDE_NODE_TYPES.indexOf(String(node.type).toLowerCase()) >= 0 && !node["dialer-proxy"];
  });
}

function claudeRules() {
  // Guard 用一次无载荷的回环 CONNECT 核对入口名称和规则。不要添加 proxy 覆盖分流。
  var inbound = "IN-NAME," + CLAUDE_LISTENER;
  var rules = [
    "AND,((" + inbound + "),(IP-CIDR,127.0.0.1/32,no-resolve)),REJECT-DROP",
    inbound + "," + CLAUDE_GROUP,
    inbound + ",REJECT"
  ];
  CLAUDE_DOMAINS.forEach(function (domain) {
    rules.push("DOMAIN-SUFFIX," + domain + "," + CLAUDE_GROUP);
  });

  // 策略组禁用 UDP。Mihomo 在节点不支持 UDP 时可继续向下匹配。
  // 再次命中相同域名即拒绝，避免落入订阅的 DIRECT 或 MATCH。
  CLAUDE_DOMAINS.forEach(function (domain) {
    rules.push("AND,((NETWORK,udp),(DOMAIN-SUFFIX," + domain + ")),REJECT");
  });

  // 局域网例外只对 Claude 进程生效，须排在下面的进程规则之前。
  function any(items) {
    return "(OR,(" + items.map(function (item) { return "(" + item + ")"; }).join(",") + "))";
  }
  rules.push("AND,(" + any(CLAUDE_PROCESSES) + "," + any(CLAUDE_LAN.map(function (range) {
    return "IP-CIDR," + range + ",no-resolve";
  })) + "),DIRECT");

  CLAUDE_PROCESSES.forEach(function (target) {
    rules.push("AND,((NETWORK,udp),(" + target + ")),REJECT");
    rules.push(target + "," + CLAUDE_GROUP);
  });
  return rules;
}

function applyClaudeProtection(config) {
  var proxies = config.proxies || [];
  var groups = config["proxy-groups"] || [];
  var listeners = config.listeners || [];
  var rules = config.rules || [];
  if (![proxies, groups, listeners, rules].every(Array.isArray)) {
    throw new Error("请先核对订阅结构，代理、组、监听器与规则都应为列表。");
  }
  if (typeof CLAUDE_PORT !== "number" || CLAUDE_PORT % 1 !== 0 || CLAUDE_PORT < 1 || CLAUDE_PORT > 65535) {
    throw new Error("CLAUDE_PORT 应为 1 到 65535 之间的整数。");
  }
  if (proxies.some(function (node) { return node.name === CLAUDE_GROUP; })) {
    throw new Error("已有同名节点，请先解决与 Claude 专用组的名称冲突。");
  }
  var ports = ["port", "socks-port", "mixed-port", "redir-port", "tproxy-port"];
  var otherListeners = listeners.filter(function (item) { return item.name !== CLAUDE_LISTENER; });
  if (ports.some(function (key) { return Number(config[key]) === CLAUDE_PORT; }) ||
      otherListeners.some(function (item) { return Number(item.port) === CLAUDE_PORT; })) {
    throw new Error("专用端口有冲突，请同步调整 Clash、Claude Code 和 Guard 三处端口。");
  }

  var nodes = claudeEligibleNodes(proxies, groups);
  var selector = {
    name: CLAUDE_GROUP,
    type: "select",
    "disable-udp": true,
    // 订阅刷新时若原选择丢失，手选组退回首项，必须等用户重新选择。
    proxies: ["REJECT"].concat(nodes)
  };
  config["proxy-groups"] = [selector].concat(groups.filter(function (group) {
    return group.name !== CLAUDE_GROUP;
  }));
  config.listeners = otherListeners.concat([{
    name: CLAUDE_LISTENER, type: "mixed", listen: "127.0.0.1",
    port: CLAUDE_PORT, udp: false
  }]);

  var first = claudeRules();
  config.rules = first.concat(rules.filter(function (rule) { return first.indexOf(rule) < 0; }));
  config.mode = "rule";
  config["find-process-mode"] = "always";

  var dns = config.dns || {};
  var policy = dns["nameserver-policy"] || {};
  var resolver = "https://1.1.1.1/dns-query#" + CLAUDE_GROUP;
  CLAUDE_DOMAINS.forEach(function (domain) {
    policy["+." + domain] = [resolver];
  });
  dns.enable = true;
  dns["enhanced-mode"] = "fake-ip";
  // 节点自身的域名要在代理可用之前解析，不能依赖专用组。已有设置保持不变。
  ["nameserver", "proxy-server-nameserver"].forEach(function (key) {
    if (!Array.isArray(dns[key]) || !dns[key].length) dns[key] = [CLAUDE_BOOTSTRAP_DNS];
  });
  dns["nameserver-policy"] = policy;
  config.dns = dns;
  return config;
}

function main(config, profileName) {
  return applyClaudeProtection(config);
}
