const fs=require('node:fs');
const vm=require('node:vm');
const assert=require('node:assert/strict');

const php=fs.readFileSync('app/intrusion_detection.php','utf8');
const match=php.match(/<script>\s*([\s\S]*?)<\/script>/);
assert.ok(match,'Inline IDS script missing');
const script=match[1]
  .replace(/<\\?=\\s*json_encode\\(\\$view\\)\\s*\\?>/g,JSON.stringify('policies'))
  .replace(/<\\?=[\\s\\S]*?\\?>/g,JSON.stringify('ci-csrf'));
new vm.Script(script);

class Element{
  constructor(){this.listeners={};this.innerHTML='';this.value='';this.hidden=false;this.disabled=false;this.classList={add(){},remove(){}};}
  set textContent(value){this._text=String(value);this.innerHTML=String(value).replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));}
  get textContent(){return this._text||'';}
  addEventListener(name,fn){this.listeners[name]=fn;}
  querySelector(){return null;}
  querySelectorAll(){return [];}
}
const elements=Object.fromEntries(['ids-content','ids-summary','ids-error','ids-refresh','ids-search'].map(id=>[id,new Element()]));
const document={getElementById(id){return elements[id]||null;},createElement(){return new Element();}};
const response={ok:true,firewalls:[{ok:true,name:'BrandtR',rows:[
  {uuid:'very-long-uuid',description:'Drop high-confidence ET threats',enabled:'1',action:'drop',new_action:'alert',prio:'10','%rulesets':'botcc.rules, compromised.rules, emerging-scan.rules',rulesets:'id-a,id-b,id-c'},
  {uuid:'another-uuid',description:'<img src=x onerror=alert(1)>',enabled:'0',action:'drop',new_action:'drop',prio:'0','%rulesets':''}
]}],title:'Policies'};
let used=false;
const fetch=async()=>{used=true;return {ok:true,text:async()=>JSON.stringify(response)}};
vm.runInNewContext(script,{document,fetch,window:{location:{href:'https://example.test/'}},URL,console});
(async()=>{
  for(let i=0;i<20;i++)await new Promise(r=>setImmediate(r));
  assert.ok(used,'Did not load IDS');
  const html=elements['ids-content'].innerHTML;
  assert.match(html,/class="management-table ids-policy-overview"/);
  assert.match(html,/<th>Firewall<\/th>/);
  assert.match(html,/<th>Policy<\/th>/);
  assert.match(html,/<th>Rulesets<\/th>/);
  assert.match(html,/<th>Details<\/th>/);
  assert.ok(!html.includes('<th>%rulesets</th>'),'Raw technical columns should be hidden from primary grid');
  assert.match(html,/3 rulesets/);
  assert.match(html,/<details class="ids-policy-details">/);
  assert.match(html,/very-long-uuid/);
  assert.match(html,/botcc.rules, compromised.rules, emerging-scan.rules/);
  assert.match(html,/&lt;img src=x onerror=alert\(1\)&gt;/,'Description must be HTML escaped');
  assert.ok(!html.includes('<img src=x'),'Unsafe markup inserted');
  assert.match(html,/>disabled<\/span>/);
  assert.match(html,/>enabled<\/span>/);
  console.log('PASS: compact IDS policies rendering, detail preservation and escaping');
})().catch(err=>{console.error(err);process.exitCode=1;});
