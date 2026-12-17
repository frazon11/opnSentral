(() => {
    'use strict';
    const $=id=>document.getElementById(id);
    const root=$('dns-protection'); if (!root) return;
    const firewalls=JSON.parse(root.dataset.firewalls).map(f=>({...f,id:Number(f.id)}));
    const catalog=JSON.parse(root.dataset.catalog);
    const states=new Map(), checks=new Map();
    let busy=false, plans=[], detailGeneration=0, editUuid=null;
    const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
    const td=(tr,text,cls)=>{const n=el('td',text,cls);tr.append(n);return n;};
    const enabled=v=>v===true||v===1||v==='1';
    function list(value){if(value===null||value===undefined)return [];if(Array.isArray(value))return value.map(String);if(typeof value==='object')return Object.keys(value).filter(k=>value[k]&&value[k].selected);return String(value).split(',').map(s=>s.trim()).filter(Boolean);}
    const display=v=>list(v).join('\n')||'—';
    const selectedFirewalls=()=>firewalls.filter(f=>checks.get(f.id)?.checked);
    const selectedId=()=>Number($('dns-firewall').value);
    const selectedPolicies=()=>[...document.querySelectorAll('.dns-policy-select:checked')].map(n=>n.value);
    function msg(message,error=false){$('dns-message').textContent=message;$('dns-message').className=error?'dns-state bad':'';}
    function stateLabel(value,cls){return el('span',value,'dns-state '+cls);}
    function setBusy(value){busy=value;root.querySelectorAll('button').forEach(b=>b.disabled=value);$('dns-refresh').disabled=value;$('dns-apply').disabled=value||!plans.some(p=>p.data?.changes.length);}
    async function api(id,action,request={}){
        const body=new URLSearchParams({csrf:root.dataset.csrf,firewall_id:String(id),action,request:JSON.stringify(request)});
        const response=await fetch('/dns_protection_action.php',{method:'POST',credentials:'same-origin',body,cache:'no-store'});
        const data=await response.json();if(!response.ok||!data.ok)throw new Error(data.error||'Request failed.');return data.data;
    }
    function renderFleet(){
        const tbody=$('dns-fleet').tBodies[0];tbody.replaceChildren();
        for(const f of firewalls){
            const tr=el('tr');const check=checks.get(f.id);td(tr).append(check);
            const link=el('button',f.name,'dns-link');link.type='button';link.onclick=()=>{$('dns-firewall').value=String(f.id);showFirewall();};td(tr).append(link);
            const s=states.get(f.id);let label='Loading…',cls='warn';
            if(s?.error){label=s.error;cls='bad';}else if(s){label=s.protection;cls=s.service==='running'&&s.totals&&Number(s.totals.size)>0&&s.enabled>0?'good':'warn';}
            td(tr).append(stateLabel(label,cls));td(tr,s?.enabled??'—');td(tr,s?.totals?.size??'—');td(tr,s?.totals?.total??'—');td(tr,s?.totals?.blocked??'—');tbody.append(tr);
        }
        if(!firewalls.length){const tr=el('tr');const cell=td(tr,'No managed firewalls.');cell.colSpan=7;tbody.append(tr);}
        renderCatalog();
    }
    const categoryChecks=new Map();
    function renderCatalog(){
        const table=$('dns-catalog');const head=el('tr');head.append(el('th','Deploy'),el('th','Category / source'));for(const f of firewalls)head.append(el('th',f.name));table.tHead.replaceChildren(head);const tbody=table.tBodies[0];tbody.replaceChildren();
        for(const [key,item] of Object.entries(catalog)){
            const tr=el('tr');const check=categoryChecks.get(key);td(tr).append(check);const name=td(tr,item.label,'dns-cell-long');name.append(el('br'),el('code',item.url));
            for(const f of firewalls){const s=states.get(f.id), c=s?.categories?.[key];const cell=td(tr);const label=!c?'Unknown':!c.matches.length?'Not configured':c.enabled===0?'Disabled':c.enabled===c.matches.length?'Enabled':'Mixed';cell.append(stateLabel(label,label==='Enabled'?'good':'warn'));if(c?.matches.length){cell.title=c.matches.map(uuid=>s.policies[uuid].description||uuid).join('\n');}}
            tbody.append(tr);
        }
    }
    function renderPolicies(){
        const id=selectedId(), state=states.get(id), mount=$('dns-policy-content');mount.replaceChildren();
        $('dns-edit-details').hidden=true;editUuid=null;
        if(!state||state.error){mount.append(el('p',state?.error||'Configuration not yet loaded.','muted'));return;}
        const wrap=el('div',undefined,'dns-scroll');const table=el('table',undefined,'dns-table');const head=el('thead');const tr=el('tr');const all=el('input');all.type='checkbox';all.setAttribute('aria-label','Select all policies');all.onchange=()=>mount.querySelectorAll('.dns-policy-select').forEach(c=>c.checked=all.checked);const first=el('th');first.append(all);tr.append(first);for(const n of ['State','Description','URLs / built-in lists','Source networks','Allowlist domains','Return'])tr.append(el('th',n));head.append(tr);table.append(head);const body=el('tbody');
        for(const [uuid,p] of Object.entries(state.policies)){
            const row=el('tr'), check=el('input');check.type='checkbox';check.value=uuid;check.className='dns-policy-select';check.setAttribute('aria-label','Select '+(p.description||uuid));td(row).append(check);td(row).append(stateLabel(enabled(p.enabled)?'Enabled':'Disabled',enabled(p.enabled)?'good':'warn'));td(row,p.description||uuid,'dns-cell-long');td(row,[...list(p.lists),...list(p.type)].join('\n')||'—','dns-cell-long');td(row,display(p.source_nets)==='—'?'All clients':display(p.source_nets),'dns-cell-long');td(row,display(p.allowlists),'dns-cell-long');td(row,enabled(p.nxdomain)?'NXDOMAIN':p.address||'Default');body.append(row);
        }
        if(!Object.keys(state.policies).length){const row=el('tr');const cell=td(row,'No blocklist policies configured.');cell.colSpan=7;body.append(row);}
        table.append(body);wrap.append(table);mount.append(wrap);
    }
    function renderDetails(data){
        const mount=$('dns-details');mount.replaceChildren();
        if(data.servers){const s=data.servers;mount.append(el('p',`Unbound enabled: ${s.unbound_enabled?'Yes':'No'} · System nameservers: ${s.system_nameservers?'Yes':'No'} · Flush cache on reload: ${s.cacheflush?'Yes':'No'} · Reporting: ${s.reporting?'Yes':'No'}`));const table=el('table',undefined,'dns-table');const row=el('tr');for(const name of ['Type','Enabled','Domain','Server','Port','Verify CN'])row.append(el('th',name));const head=el('thead');head.append(row);table.append(head);const body=el('tbody');for(const type of ['forward','dot'])for(const x of Object.values(s[type])){const r=el('tr');for(const v of [type==='dot'?'DoT':'Forward',enabled(x.enabled)?'Yes':'No',x.domain||'All domains',x.server??'—',x.port??'—',x.verify??'—'])td(r,v);body.append(r);}if(!body.children.length){const r=el('tr');td(r,'No custom forwards.').colSpan=6;body.append(r);}table.append(body);mount.append(table);}else mount.append(el('p',data.servers_error||'DNS server configuration unavailable.','dns-state warn'));
        if(data.schedule){const jobs=Object.values(data.schedule);mount.append(el('h3','DNSBL update schedule'));if(!jobs.length)mount.append(el('p','No configured DNSBL update job.'));for(const job of jobs)mount.append(el('p',`${enabled(job.enabled)?'Enabled':'Disabled'} · ${job.minutes} ${job.hours} ${job.days} ${job.months} ${job.weekdays} · ${job.description||'Update Unbound DNSBLs'}`));}else mount.append(el('p',data.schedule_error||'Schedule unavailable.','dns-state warn'));
    }
    async function details(){const id=selectedId(),generation=++detailGeneration;$('dns-details').textContent='Loading…';if(!id){$('dns-details').textContent='No firewall selected.';return;}try{const data=await api(id,'details');if(generation===detailGeneration)renderDetails(data);}catch(e){if(generation===detailGeneration)$('dns-details').textContent=e.message;}}
    function showFirewall(){renderPolicies();details();$('dns-test-result').replaceChildren();}
    async function refresh(){
        const queue=firewalls.slice();states.clear();renderFleet();renderPolicies();
        await Promise.all(Array.from({length:Math.min(3,queue.length)},async()=>{while(queue.length){const f=queue.shift();try{states.set(f.id,await api(f.id,'inventory'));}catch(e){states.set(f.id,{error:e.message});}renderFleet();if(f.id===selectedId())renderPolicies();}}));
        await details();
    }
    async function withBusy(fn){if(busy)return;setBusy(true);try{await fn();}catch(e){msg(e.message,true);}finally{setBusy(false);}}
    function currentTarget(){const f=firewalls.find(f=>f.id===selectedId());if(!f)throw Error('Select a firewall.');return [f];}
    function targets(){const f=selectedFirewalls();if(!f.length)throw Error('Select at least one firewall in Fleet overview.');return f;}
    function policyTargets(){const ids=selectedPolicies();if(!ids.length)throw Error('Select at least one policy.');return ids;}
    function renderPlans(){const mount=$('dns-preview-content');mount.replaceChildren();for(const p of plans){const section=el('div',undefined,'dns-plan');section.append(el('h3',p.firewall.name));if(p.error)section.append(el('p',p.error,'dns-state bad'));else{for(const note of p.data.notes)section.append(el('p',note,'muted'));if(!p.data.changes.length)section.append(el('p','No changes required.'));for(const change of p.data.changes){section.append(el('p',`${change.kind.toUpperCase()} ${change.before?.description||change.after.description||change.uuid||''}`));const delta={};for(const [k,v] of Object.entries(change.after))delta[k]={before:change.before?.[k]??null,after:v};section.append(el('pre',JSON.stringify(delta,null,2)));}}mount.append(section);}$('dns-preview').hidden=false;$('dns-apply').disabled=busy||!plans.some(p=>p.data?.changes.length);$('dns-preview').scrollIntoView({block:'start'});}
    async function preview(fws,request){plans=[];msg('Preparing preview; no changes have been made.');for(const firewall of fws){try{plans.push({firewall,data:await api(firewall.id,'preview',request)});}catch(e){plans.push({firewall,error:e.message});}}renderPlans();msg('Preview ready. Review changes before applying.');}
    function previewClick(id,fn){$(id).onclick=()=>withBusy(async()=>{const [fws,request]=fn();await preview(fws,request);});}
    for(const f of firewalls){const check=el('input');check.type='checkbox';check.setAttribute('aria-label','Select '+f.name);checks.set(f.id,check);$('dns-firewall').append(new Option(f.name,String(f.id)));}
    for(const [key,item] of Object.entries(catalog)){const check=el('input');check.type='checkbox';check.checked=item.default;check.setAttribute('aria-label','Deploy '+item.label);categoryChecks.set(key,check);}
    $('dns-all').onchange=()=>checks.forEach(c=>c.checked=$('dns-all').checked);
    $('dns-firewall').onchange=showFirewall;$('dns-refresh').onclick=()=>withBusy(refresh);$('dns-details-refresh').onclick=()=>withBusy(details);
    previewClick('dns-catalog-preview',()=>[targets(),{operation:'catalog',categories:[...categoryChecks].filter(([,c])=>c.checked).map(([k])=>k),networks:$('dns-catalog-networks').value}]);
    previewClick('dns-schedule-preview',()=>[targets(),{operation:'schedule'}]);
    previewClick('dns-quad9',()=>[currentTarget(),{operation:'quad9'}]);
    previewClick('dns-runtime',()=>[currentTarget(),{operation:'runtime'}]);
    previewClick('dns-enable',()=>[currentTarget(),{operation:'toggle',enabled:'1',targets:policyTargets()}]);
    previewClick('dns-disable',()=>[currentTarget(),{operation:'toggle',enabled:'0',targets:policyTargets()}]);
    previewClick('dns-custom-preview',()=>[currentTarget(),{operation:'custom',description:$('dns-custom-name').value,urls:$('dns-custom-urls').value,networks:$('dns-custom-networks').value}]);
    $('dns-edit').onclick=()=>{try{const ids=policyTargets();if(ids.length!==1)throw Error('Select exactly one policy.');editUuid=ids[0];const p=states.get(selectedId()).policies[editUuid];$('dns-edit-name').value=p.description||'';$('dns-edit-networks').value=list(p.source_nets).join('\n');$('dns-edit-details').hidden=false;$('dns-edit-details').open=true;}catch(e){msg(e.message,true);}};
    previewClick('dns-edit-preview',()=>[currentTarget(),{operation:'edit',targets:[editUuid],description:$('dns-edit-name').value,networks:$('dns-edit-networks').value}]);
    previewClick('dns-exception-add',()=>[currentTarget(),{operation:'exception',targets:policyTargets(),domain:$('dns-exception').value}]);
    previewClick('dns-exception-remove',()=>[currentTarget(),{operation:'remove_exception',targets:policyTargets(),domain:$('dns-exception').value}]);
    previewClick('dns-exception-fleet',()=>[targets(),{operation:'exception',all:true,domain:$('dns-exception').value}]);
    $('dns-reload').onclick=()=>withBusy(async()=>{const [f]=currentTarget();if(!confirm(`Update blocklists on ${f.name} now?`))return;const r=await api(f.id,'reload');msg(r.message);await refresh();});
    $('dns-test').onclick=()=>withBusy(async()=>{const [f]=currentTarget();const mount=$('dns-test-result');mount.replaceChildren(el('p','Testing…'));try{const data=await api(f.id,'test',{domain:$('dns-test-domain').value,source:$('dns-test-source').value});mount.replaceChildren();for(const row of data.rows){mount.append(el('h3',`${row.domain}: ${row.action||row.status||'Unknown'}`),el('pre',JSON.stringify(row,null,2)));}}catch(e){mount.replaceChildren(el('p',e.message,'dns-state bad'));}});
    $('dns-cancel').onclick=()=>{plans=[];$('dns-preview').hidden=true;msg('Preview cancelled.');};
    $('dns-apply').onclick=()=>withBusy(async()=>{const applicable=plans.filter(p=>p.data?.changes.length);if(!applicable.length)return;if(!confirm(`Apply reviewed changes to ${applicable.length} firewall(s)?`))return;const outcomes=[];let failed=false;for(const p of applicable){try{const r=await api(p.firewall.id,'apply',{token:p.data.token});outcomes.push(`${p.firewall.name}: ${r.message}`);}catch(e){failed=true;outcomes.push(`${p.firewall.name}: ${e.message}`);}msg(outcomes.join('\n'),failed);}plans=[];$('dns-preview').hidden=true;await refresh();});
    withBusy(refresh);
})();
