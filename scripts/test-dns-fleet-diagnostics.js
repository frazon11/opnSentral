const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Node {
  constructor(tag = 'div') {
    this.tag = tag;
    this.children = [];
    this.textContent = '';
    this.className = '';
    this.dataset = {};
    this.tBodies = [];
    this.disabled = false;
  }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = [...items]; }
  querySelectorAll() { return []; }
  setAttribute(name, value) { this[name] = value; }
}

const root = new Node('div');
root.dataset = {
  view: 'overview',
  csrf: 'test',
  firewalls: JSON.stringify([
    {id: 1, name: 'ReportingUnavailable'},
    {id: 2, name: 'ConnectionFailed'},
    {id: 3, name: 'Healthy'},
  ]),
  catalog: '{}',
};
const table = new Node('table');
table.tBodies = [new Node('tbody')];
const elements = {
  'dns-protection': root,
  'dns-fleet': table,
  'dns-refresh': new Node('button'),
  'dns-message': new Node('div'),
};

const document = {
  getElementById(id) { return elements[id] || null; },
  createElement(tag) { return new Node(tag); },
};

const calls = [];
const fetch = async (_url, options) => {
  const id = Number(options.body.get('firewall_id'));
  calls.push(id);
  if (id === 2) {
    return {ok:false, json:async()=>({ok:false,error:'Operation timed out after 15002 milliseconds'})};
  }
  const reporting = id === 1;
  return {ok:true, json:async()=>({ok:true,data:{
    enabled: reporting ? 8 : 5,
    service:'running',
    protection: reporting ? 'Configured · runtime unknown' : 'Lists loaded · client test required',
    totals: reporting ? null : {size:638627,total:100,blocked:10,resolved:90},
    reportError: reporting ? 'Unbound reporting data unavailable.' : null,
    policies:{}, categories:{}
  }})};
};

const script = fs.readFileSync('app/assets/dns-protection.js','utf8');
vm.runInNewContext(script, {
  document,
  fetch,
  URLSearchParams,
  sessionStorage:{},
  location:{search:''},
  console,
});
async function waitForRows() {
  for (let i=0; i<100 && table.tBodies[0].children.length !== 3; i++)
    await new Promise(resolve=>setImmediate(resolve));
  for (let i=0; i<20; i++) await new Promise(resolve=>setImmediate(resolve));
}
(async()=>{
  await waitForRows();
  assert.deepEqual(calls.sort(),[1,2,3], 'all three firewalls must be queried');
  const rows = table.tBodies[0].children;
  assert.equal(rows.length,3);
  assert.ok(rows.every(r=>r.children.length===5),'five columns must render');
  const first = rows[0].children;
  assert.match(first[1].children[0].textContent,/runtime unknown/);
  assert.match(first[4].textContent,/Reporting API error: Unbound reporting data unavailable/);
  assert.equal(first[2].textContent,'8');
  const second=rows[1].children;
  assert.equal(second[1].children[0].textContent,'Inventory request failed');
  assert.match(second[4].textContent,/Connection \/ API error: Operation timed out after 15002 milliseconds/);
  assert.equal(second[2].textContent,'—');
  const third=rows[2].children;
  assert.match(third[4].textContent,/Reporting available/);
  assert.equal(third[3].textContent,'638627');
  console.log('PASS: DNS fleet shows backend reporting errors, connection errors and healthy results independently.');
})().catch(err=>{console.error(err);process.exitCode=1;});
