// Clash Verge Rev 扩展脚本，配套 Claude-Guard 1.2.0。
// 只在本机副本填写节点全名。名单为空或找不到合格节点时，专用组只剩 REJECT。
var CLAUDE_NODE_NAMES = [];
var CLAUDE_PORT = 17897;
var CLAUDE_GROUP = "CLAUDE_PROXY_OR_BLOCK";
var CLAUDE_LISTENER = "claude-pinned-local";
var CLAUDE_DOMAINS = [
  "claude.ai", "claude.com", "anthropic.com", "anthropic.ai",
  "claudeusercontent.com", "claudemcpcontent.com", "claudemcpclient.com"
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
    return String(node.type).toLowerCase() === "vless" && !node["dialer-proxy"];
  });
}

function claudeRules() {
  // Guard 校验前七条的类型、后缀和出口。首条通用规则只能排在本段之后。
  var rules = CLAUDE_DOMAINS.map(function (domain) {
    return "DOMAIN-SUFFIX," + domain + "," + CLAUDE_GROUP;
  });

  // 策略组禁用 UDP。Mihomo 在节点不支持 UDP 时可继续向下匹配。
  // 再次命中相同域名即拒绝，避免落入订阅的 DIRECT 或 MATCH。
  CLAUDE_DOMAINS.forEach(function (domain) {
    rules.push("AND,((NETWORK,udp),(DOMAIN-SUFFIX," + domain + ")),REJECT");
  });

  var targets = [
    "PROCESS-NAME,Claude",
    "PROCESS-NAME,Claude Helper",
    "PROCESS-NAME,Claude Helper (Renderer)",
    "PROCESS-NAME,Claude Helper (GPU)",
    "PROCESS-NAME,Claude Helper (Plugin)",
    "PROCESS-PATH-REGEX,^/Applications/Claude[.]app/.*",
    "PROCESS-PATH-REGEX,^/Users/[^/]+/Applications/Claude[.]app/.*",
    "PROCESS-PATH-REGEX,^/Users/[^/]+/Library/Application Support/Claude/claude-code(-fixed)?/.*/claude[.]app/Contents/MacOS/claude$"
  ];
  targets.forEach(function (target) {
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
    proxies: nodes.concat(["REJECT"])
  };
  config["proxy-groups"] = [selector].concat(groups.filter(function (group) {
    return group.name !== CLAUDE_GROUP;
  }));
  config.listeners = otherListeners.concat([{
    name: CLAUDE_LISTENER, type: "mixed", listen: "127.0.0.1",
    port: CLAUDE_PORT, proxy: CLAUDE_GROUP, udp: false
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
  dns["nameserver-policy"] = policy;
  config.dns = dns;
  return config;
}

function main(config, profileName) {
  return applyClaudeProtection(config);
}
