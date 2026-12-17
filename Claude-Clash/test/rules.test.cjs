// Run with node --test test/rules.test.cjs. All inputs are synthetic.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '..', 'clash-verge.js'), 'utf8');
const domains = [
  'claude.ai', 'claude.com', 'anthropic.com', 'anthropic.ai',
  'claudeusercontent.com', 'claudemcpcontent.com', 'claudemcpclient.com'
];
const group = 'CLAUDE_PROXY_OR_BLOCK';
function apply(input, names) {
  const context = vm.createContext({});
  vm.runInContext(source, context);
  if (names) context.CLAUDE_NODE_NAMES = names;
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
  assert.deepEqual(out['proxy-groups'][0].proxies, ['B','REJECT']);
});
test('Guard sees the seven required rules ahead of any previous policy', () => {
  const out = apply(fixture(), ['A','B']);
  assert.deepEqual(out.rules.slice(0,7),domains.map(d => 'DOMAIN-SUFFIX,'+d+','+group));
  assert.equal(out['proxy-groups'][0]['disable-udp'], true);
  assert.equal(out['proxy-groups'][0].type, 'select');
  assert.deepEqual(out['proxy-groups'][0].proxies,['A','B','REJECT']);
  assert.equal(out.mode, 'rule');
  assert.equal(out['find-process-mode'], 'always');
  assert.equal(out.listeners[1].proxy,group);
  assert.equal(out.listeners[1].listen,'127.0.0.1');
  assert.equal(out.listeners[1].port,17897);
  assert.equal(out.listeners[1].udp,false);
  domains.forEach((domain,i) => {
    assert.equal(out.rules[7+i],'AND,((NETWORK,udp),(DOMAIN-SUFFIX,'+domain+')),REJECT');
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
test('A port collision is reported before changing any rules', () => {
  const f=fixture();
  f['mixed-port']=17897;
  assert.throws(() => apply(f,['A']),/端口/);
  assert.deepEqual(f.rules, fixture().rules);
});
