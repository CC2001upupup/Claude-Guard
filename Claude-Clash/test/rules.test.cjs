// Run with node --test Claude-Clash/test/rules.test.cjs. All inputs are synthetic.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '..', 'clash-verge.js'), 'utf8');
const domains = [
  'claude.ai', 'claude.com', 'anthropic.com', 'anthropic.ai',
  'claudeusercontent.com', 'claudemcpcontent.com', 'claudemcpclient.com',
  'claude.app', 'claude.dev', 'clau.de'
];
const group = 'CLAUDE_PROXY_OR_BLOCK';
function apply(input, names, types) {
  const context = vm.createContext({});
  vm.runInContext(source, context);
  if (names) context.CLAUDE_NODE_NAMES = names;
  if (types) context.CLAUDE_NODE_TYPES = types;
  return JSON.parse(JSON.stringify(context.main(input, 'local fixture')));
}
function fixture() {
  return {
    'mixed-port': 7897,
    proxies: [{name: 'A', type: 'vless'}, {name: 'B', type: 'vless'}],
    'proxy-groups': [{name: 'normal', type: 'select', proxies: ['DIRECT']}],
    rules: ['DOMAIN-SUFFIX,claude.ai,DIRECT', 'MATCH,normal'],
    listeners: [{name: 'ordinary', type: 'mixed', port: 7898}],
    dns: {'nameserver-policy': {'+.example.test': ['127.0.0.1']}}
  };
}

test('An empty or missing allowlist can only reject', () => {
  for (const names of [undefined, [], ['missing']]) {
    assert.deepEqual(apply(fixture(), names)['proxy-groups'][0].proxies, ['REJECT']);
  }
});
test('Only pinned, unambiguous VLESS leaves may be selected', () => {
  const f = fixture();
  f.proxies.push({name:'C',type:'direct'}, {name:'D',type:'vless','dialer-proxy':'normal'},
    {name:'A',type:'vless'}, {name:'normal',type:'vless'}, {name:'DIRECT',type:'vless'});
  const out = apply(f, ['A','B','B','C','D','normal','DIRECT']);
  assert.deepEqual(out['proxy-groups'][0].proxies, ['REJECT','B']);
});
test('Guard sees every domain rule ahead of any previous policy', () => {
  const out = apply(fixture(), ['A','B']);
  assert.deepEqual(out.rules.slice(0,domains.length),domains.map(d => 'DOMAIN-SUFFIX,'+d+','+group));
  assert.equal(out['proxy-groups'][0]['disable-udp'], true);
  assert.equal(out['proxy-groups'][0].type, 'select');
  assert.deepEqual(out['proxy-groups'][0].proxies,['REJECT','A','B']);
  assert.equal(out.mode, 'rule');
  assert.equal(out['find-process-mode'], 'always');
  assert.equal(out.listeners[1].type,'mixed');
  assert.equal(out.listeners[1].proxy,group);
  assert.equal(out.listeners[1].listen,'127.0.0.1');
  assert.equal(out.listeners[1].port,17897);
  assert.equal(out.listeners[1].udp,false);
  domains.forEach((domain,i) => {
    assert.equal(out.rules[domains.length+i],'AND,((NETWORK,udp),(DOMAIN-SUFFIX,'+domain+')),REJECT');
    assert.deepEqual(out.dns['nameserver-policy']['+.'+domain], ['https://1.1.1.1/dns-query#'+group]);
  });
  assert.equal(out.rules.at(-1),'MATCH,normal');
  assert.ok(out.rules.includes('PROCESS-NAME,Claude,'+group));
  assert.ok(!out.rules.some(r => /PROCESS-NAME,(python|curl|Chrome|MATLAB|node),/i.test(r)));
});
test('Refreshing the same subscription keeps unrelated settings and no duplicates', () => {
  const out=apply(fixture(),['A','B']);
  assert.deepEqual(apply(structuredClone(out),['A','B']),out);
  assert.deepEqual(out.listeners[0],fixture().listeners[0]);
  assert.deepEqual(out['proxy-groups'][1],fixture()['proxy-groups'][0]);
  assert.deepEqual(out.dns['nameserver-policy']['+.example.test'],['127.0.0.1']);
  out.proxies=[];
  assert.deepEqual(apply(out,['A','B'])['proxy-groups'][0].proxies,['REJECT']);
});
test('The listener keeps its binding and rules from the previous template are dropped', () => {
  const f = fixture();
  f.listeners.push({name:'claude-pinned-local', type:'mixed', listen:'0.0.0.0', port:1, udp:true, proxy:'DIRECT'});
  f.rules.unshift('AND,((IN-NAME,claude-pinned-local),(IP-CIDR,127.0.0.1/32,no-resolve)),REJECT-DROP',
    'IN-NAME,claude-pinned-local,'+group, 'IN-NAME,claude-pinned-local,REJECT', 'IN-NAME,other,DIRECT');
  const out = apply(f, ['A']);
  assert.deepEqual(out.listeners.filter(l => l.name === 'claude-pinned-local'), [
    {name:'claude-pinned-local', type:'mixed', listen:'127.0.0.1', port:17897, udp:false, proxy:group}
  ]);
  assert.ok(!out.rules.some(r => r.includes('claude-pinned-local')));
  assert.ok(out.rules.includes('IN-NAME,other,DIRECT'));
});
test('A missing primary never promotes a backup to the default selection', () => {
  const input = fixture();
  input.proxies.shift();
  assert.deepEqual(apply(input, ['A', 'B'])['proxy-groups'][0].proxies, ['REJECT','B']);
});
test('A port collision is reported before changing any rules', () => {
  const f=fixture();
  f['mixed-port']=17897;
  assert.throws(() => apply(f,['A']),/端口/);
  assert.deepEqual(f.rules, fixture().rules);
});
test('Terminal installs of Claude Code use the pinned group and never UDP', () => {
  const rules = apply(fixture(),['A']).rules;
  const matches = file => rules.filter(r => r.startsWith('PROCESS-PATH-REGEX,') && r.endsWith(','+group))
    .some(r => new RegExp(r.split(',')[1]).test(file));
  for (const file of ['/Users/me/.local/share/claude/versions/2.1.0', '/Users/me/.local/bin/claude',
    '/opt/homebrew/bin/claude', '/usr/local/bin/claude', '/opt/homebrew/Caskroom/claude-code/2.1.0/claude',
    '/Users/me/Library/Application Support/Claude/claude-code/2.1.0/claude.app/Contents/MacOS/claude',
    '/Users/me/Library/Application Support/Claude/claude-code-fixed/a/claude.app/Contents/MacOS/claude']) {
    assert.ok(matches(file), file);
  }
  for (const file of ['/opt/homebrew/bin/node', '/usr/bin/curl', '/Users/me/claude-notes/server', '/opt/homebrew/bin/claude-other']) {
    assert.ok(!matches(file), file);
  }
  rules.forEach((rule, i) => {
    if (/^PROCESS-/.test(rule) && rule.endsWith(','+group)) {
      assert.equal(rules[i-1], 'AND,((NETWORK,udp),('+rule.slice(0, -group.length-1)+')),REJECT');
    }
  });
});
test('The LAN exception applies to Claude processes only and precedes their rules', () => {
  const rules = apply(fixture(),['A']).rules;
  const lan = rules.filter(r => r.includes('IP-CIDR') && r.endsWith(',DIRECT'));
  assert.equal(lan.length, 1);
  assert.ok(lan[0].startsWith('AND,((OR,((PROCESS-NAME,Claude),') && lan[0].endsWith(',DIRECT'));
  assert.ok(lan[0].includes('(IP-CIDR,192.168.0.0/16,no-resolve)'));
  assert.ok(rules.indexOf(lan[0]) < rules.findIndex(r => r.includes('PROCESS-') && !r.includes('IP-CIDR')));
});
test('DNS uses fake-ip and keeps existing resolvers', () => {
  let dns = apply(fixture(),['A']).dns;
  assert.equal(dns['enhanced-mode'], 'fake-ip');
  assert.deepEqual(dns['proxy-server-nameserver'], ['https://223.5.5.5/dns-query']);
  const f = fixture();
  f.dns = {'enhanced-mode': 'redir-host', nameserver: ['10.0.0.1'], 'proxy-server-nameserver': ['10.0.0.2']};
  dns = apply(f,['A']).dns;
  assert.equal(dns['enhanced-mode'], 'fake-ip');
  assert.deepEqual(dns.nameserver, ['10.0.0.1']);
  assert.deepEqual(dns['proxy-server-nameserver'], ['10.0.0.2']);
});
test('Other protocols need an explicit opt-in', () => {
  const f = fixture();
  f.proxies.push({name:'T',type:'trojan'});
  assert.deepEqual(apply(f,['T'])['proxy-groups'][0].proxies, ['REJECT']);
  assert.deepEqual(apply(f,['T'],['vless','trojan'])['proxy-groups'][0].proxies, ['REJECT','T']);
});
