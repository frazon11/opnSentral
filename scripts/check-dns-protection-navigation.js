'use strict';
// Exercise actual server-rendered view IDs with a minimal DOM and stubbed API responses.
// No browser, login credentials, or network connections are required.
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {readFileSync}=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const fixtures=JSON.parse(execFileSync('php',[path.join(__dirname,'check-dns-protection-navigation.php'),'--fixtures'],{encoding:'utf8'}));
const source=readFileSync(path.join(__dirname,'../app/assets/dns-protection.js'),'utf8');
class Node {
    constructor(tag='div'){this.tag=tag;this.children=[];this.dataset={};this.textContent='';this.value='';this.checked=false;this.disabled=false;}
    append(...children){for(const node of children){this.children.push(node);if(this.tag==='select'&&this.children.length===1)this.value=node.value;}}
    replaceChildren(...children){this.textContent='';this.children=[];this.append(...children);}
    setAttribute(){}
    querySelectorAll(){return [];}
    scrollIntoView(){}
}
const expectedCalls={overview:['inventory','inventory'],reporting:['inventory','inventory'],blocklists:['inventory','inventory'],general:['servers'],forward:['servers'],dot:['servers'],cron:['schedule'],tester:[]};
async function run(view,fixture){
    const nodes=new Map(fixture.ids.map(id=>[id,new Node(id==='dns-firewall'?'select':'div')]));
    for(const id of ['dns-fleet','dns-catalog','dns-reporting'])if(nodes.has(id)){nodes.get(id).tHead=new Node();nodes.get(id).tBodies=[new Node()];}
    const root=nodes.get('dns-protection');root.dataset={view,csrf:'fixture',firewalls:JSON.stringify(fixture.firewalls),catalog:JSON.stringify(fixture.catalog)};
    const calls=[],storage=new Map([['opnsentral-dns-protection-firewall','2']]);
    const inventory={service:'running',protection:'Lists loaded',enabled:1,totals:{size:100,total:200,resolved:150,blocked:50},policies:{},categories:{}};
    const servers={unbound_enabled:true,cacheflush:true,reporting:true,system_nameservers:false,forward:[{enabled:'1',domain:'local.test',server:'192.0.2.1',port:53}],dot:[{enabled:'1',server:'9.9.9.9',port:853,verify:'dns.quad9.net'}]};
    const context={document:{getElementById:id=>nodes.get(id)||null,createElement:tag=>new Node(tag),createTextNode:text=>text,querySelectorAll:()=>[]},
        location:{search:''},sessionStorage:{getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v)},
        Option:class extends Node{constructor(name,value){super('option');this.textContent=name;this.value=value;}},URLSearchParams,console,
        confirm:()=>true,fetch:async(url,{body})=>{assert.equal(url,'/dns_protection_action.php');const action=body.get('action');calls.push(action);
            let data;if(action==='inventory')data=inventory;else if(action==='servers')data={servers};else if(action==='schedule')data={schedule:{}};else throw Error('Unexpected API action '+action);
            return {ok:true,json:async()=>({ok:true,data})};}};
    vm.runInNewContext(source,context,{filename:'dns-protection.js'});
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual(calls,expectedCalls[view],view+' API routing');
    assert.equal(nodes.get('dns-message').textContent,'',view+' initialization error');
    assert.equal(nodes.get('dns-refresh').disabled,false,view+' stuck busy');
    if(nodes.has('dns-firewall'))assert.equal(nodes.get('dns-firewall').value,'2',view+' selected firewall not retained');
    if(view==='reporting'){const row=nodes.get('dns-reporting').tBodies[0].children[0];assert.equal(row.children[4].textContent,'25.00%');}
    if(view==='blocklists'){assert.ok(typeof nodes.get('dns-catalog-preview').onclick==='function');assert.equal(nodes.get('dns-targets').children.length,2);}
    if(view==='tester')assert.ok(typeof nodes.get('dns-test').onclick==='function');
    if(view==='cron')assert.ok(typeof nodes.get('dns-schedule-preview').onclick==='function');
}
(async()=>{for(const [view,fixture] of Object.entries(fixtures))await run(view,fixture);console.log('DNS Protection per-view UI initialization passed.');})().catch(error=>{console.error(error);process.exitCode=1;});
