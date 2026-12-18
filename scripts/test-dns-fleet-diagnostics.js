const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Node {
  constructor(tag='div'){
    this.tag=tag;this.children=[];this.textContent='';this.className='';
    this.dataset={};this.tBodies=[];this.disabled=false;this.value='';this.title='';
  }
  append(...items){this.children.push(...items);}
  replaceChildren(...items){this.children=[...items];}
  querySelectorAll(){return [];}
  setAttribute(name,value){this[name]=value;}
}
const root=new Node('div');
root.dataset={view:'overview',csrf:'ci',
  firewalls:JSON.stringify([{id:1,name:'NoReporting'},{id:2,name:'Offline'},{id:3,name:'Available'}]),
  catalog:'{}'};
const table=new Node('table');table.tBodies=[new Node('tbody')];
const elements={
  'dns-protection':root,
  'dns-fleet':table,
  'dns-refresh':new Node('button'),
  'dns-message':new Node('div'),
  'dns-fleet-test':new Node('button'),
  'dns-fleet-test-domain':new Node('input'),
  'dns-fleet-test-source':new Node('input'),
};
const document={
  getElementById(id){return elements[id]||null;},
  createElement(tag){return new Node(tag);}
};
const calls=[];
const fetch=async (_url,options)=>{
  const id=Number(options.body.get('firewall_id'));
  const action=options.body.get('action');
  const req=JSON.parse(options.body.get('request'));
  calls.push({id,action,req});
  if(id===2) return {ok:false,json:async()=>({ok:false,error:'Operation timed out after 15002 milliseconds'})};
  if(action==='test'){
    assert.equal(req.domain,'blocked.example');
    assert.equal(req.source,'');
    return {ok:true,json:async()=>({ok:true,data:{rows:[{
      domain:req.domain, status:'OK', action:id===1?'Block':'Pass', ...(id===1?{bl:'hageszi',category:'Blocklists'}:{})
    }]}})};
  }
  assert.equal(action,'inventory');
  assert.equal(req.include_reporting,false,'Fleet must not request reporting counters');
  return {ok:true,json:async()=>({ok:true,data:{
    enabled:id===1?8:5,service:'running',
    protection:'Unbound running · DNSBL configured · blocking not tested',
    totals:null,reportError:null,policies:{},categories:{}
  }})};
};
vm.runInNewContext(fs.readFileSync('app/assets/dns-protection.js','utf8'),{
  document,fetch,URLSearchParams,sessionStorage:{},location:{search:''},console,
});
async function settled(){
  for(let i=0;i<50;i++)await new Promise(resolve=>setImmediate(resolve));
}
(async()=>{
  await settled();
  let rows=table.tBodies[0].children;
  assert.equal(rows.length,3);
  assert.ok(rows.every(r=>r.children.length===5),'five columns');
  assert.match(rows[0].children[1].children[0].textContent,/blocking not tested/);
  assert.equal(rows[0].children[3].children[0].textContent,'Not tested');
  assert.match(rows[0].children[4].textContent,/not proven/);
  assert.equal(rows[1].children[1].children[0].textContent,'Inventory request failed');
  assert.match(rows[1].children[4].textContent,/Operation timed out/);
  assert.equal(rows[2].children[3].children[0].textContent,'Not tested');
  assert.equal(calls.filter(c=>c.action==='inventory').length,3);
  elements['dns-fleet-test-domain'].value='blocked.example';
  assert.equal(typeof elements['dns-fleet-test'].onclick,'function','tester button wired');
  elements['dns-fleet-test'].onclick();
  await settled();
  rows=table.tBodies[0].children;
  assert.equal(rows[0].children[3].children[0].textContent,'Block');
  assert.match(rows[0].children[4].textContent,/Blocklist: hageszi/);
  assert.equal(rows[1].children[3].children[0].textContent,'API test failed');
  assert.match(rows[1].children[4].textContent,/Operation timed out/);
  assert.equal(rows[2].children[3].children[0].textContent,'Pass');
  assert.match(rows[2].children[4].textContent,/No DNSBL policy match/);
  assert.equal(calls.filter(c=>c.action==='test').length,3);
  assert.ok(!calls.some(c=>c.req?.include_reporting===true),'No stats requested by fleet');
  console.log('PASS: Fleet state never claims loaded lists from stats; explicit DNSBL tests distinguish Block/Pass/API error.');
})().catch(err=>{console.error(err);process.exitCode=1;});
