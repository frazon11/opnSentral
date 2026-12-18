(() => {
    'use strict';
    const $=id=>document.getElementById(id);
    const root=$('dns-protection'); if (!root) return;
    const view=root.dataset.view;
    const bind=(id,fn)=>{const node=$(id);if(node)node.onclick=fn;};
    const storageKey='opnsentral-dns-protection-firewall';
    const firewalls=JSON.parse(root.dataset.firewalls).map(f=>({...f,id:Number(f.id)}));
    const catalog=JSON.parse(root.dataset.catalog);
    const states=new Map(), checks=new Map(), fleetTests=new Map();
    let busy=false, plans=[], detailGeneration=0, editUuid=null;
    const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
    const td=(tr,text,cls)=>{const n=el('td',text,cls);tr.append(n);return n;};
    const enabled=v=>v===true||v===1||v==='1';
    function list(value){if(value===null||value===undefined)return [];if(Array.isArray(value))return value.map(String);if(typeof value==='object')return Object.keys(value).filter(k=>value[k]&&value[k].selected);return String(value).split(',').map(s=>s.trim()).filter(Boolean);}
    const display=v=>list(v).join('\n')||'—';
    const selectedFirewalls=()=>firewalls.filter(f=>checks.get(f.id)?.checked);
    const selectedId=()=>Number($('dns-firewall')?.value||0);
    const selectedPolicies=()=>[...document.querySelectorAll('.dns-policy-select:checked')].map(n=>n.value);
    function msg(message,error=false){$('dns-message').textContent=message;$('dns-message').className=error?'dns-state bad':'';}
    function stateLabel(value,cls){return el('span',value,'dns-state '+cls);}
    function setBusy(value){busy=value;root.querySelectorAll('button').forEach(b=>b.disabled=value);$('dns-refresh').disabled=value;if($('dns-firewall'))$('dns-firewall').disabled=value;if($('dns-apply'))$('dns-apply').disabled=value||!plans.some(p=>p.data?.changes.length);}
    async function api(id,action,request={}){
        const body=new URLSearchParams({csrf:root.dataset.csrf,firewall_id:String(id),action,request:JSON.stringify(request)});
        const response=await fetch('/dns_protection_action.php',{method:'POST',credentials:'same-origin',body,cache:'no-store'});
        const data=await response.json();if(!response.ok||!data.ok)throw new Error(data.error||'Request failed.');return data.data;
    }
    function firewallLink(f){
        const link=el('a',f.name,'dns-link');link.href='/dns_protection.php?view=blocklists&firewall_id='+encodeURIComponent(f.id);return link;
    }
    function renderFleet(){
        const table=$('dns-fleet');if(!table)return;
        const tbody=table.tBodies[0];tbody.replaceChildren();
        for(const f of firewalls){
            const tr=el('tr');td(tr).append(firewallLink(f));
            const s=states.get(f.id);let label='Loading…',cls='warn';
            let diagnostic='—',diagnosticClass='muted';
            if(s?.error){
                label='Inventory request failed';cls='bad';
                diagnostic='Connection / API error: '+String(s.error);diagnosticClass='dns-diagnostic bad';
            }else if(s){
                label=s.protection;
                cls=s.service==='running'&&s.enabled>0?'warn':s.service==='running'?'warn':'bad';
                diagnostic='Runtime blocklist loading and client enforcement not proven';
                diagnosticClass='dns-diagnostic warn';
            }
            td(tr).append(stateLabel(label,cls));
            td(tr,s?.enabled??'—');
            const result=fleetTests.get(f.id);
            const testCell=td(tr);
            if(result){
                testCell.append(stateLabel(result.label,result.kind));
                if(result.details)testCell.append(el('div',result.details,'dns-test-detail'));
            }else{
                testCell.append(stateLabel('Not tested','warn'));
            }
            td(tr,result ? result.diagnostic : diagnostic,
                result ? 'dns-diagnostic '+result.kind : diagnosticClass);
            tbody.append(tr);
        }
        if(!firewalls.length){const tr=el('tr');td(tr,'No managed firewalls.').colSpan=5;tbody.append(tr);}
    }
    function evaluateFleetTest(data){
        const rows=data?.rows;
        if(!Array.isArray(rows)||rows.length!==1){
            return {label:'Invalid API response',kind:'bad',
                details:'Expected one DNSBL test result for the specified domain.',
                diagnostic:'OPNsense tester did not return exactly one result.'};
        }
        const row=rows[0]||{};
        const action=String(row.action??'').trim();
        const status=String(row.status??'').trim();
        const domain=String(row.domain??'').trim();
        if(status.toLowerCase()!=='ok'){
            return {label:'Test error',kind:'bad',details:domain,
                diagnostic:'OPNsense tester status: '+(status||'missing')};
        }
        const policyInfo=[];
        if(row.bl)policyInfo.push('Blocklist: '+String(row.bl));
        if(row.category)policyInfo.push('Category: '+String(row.category));
        if(row.description)policyInfo.push('Policy: '+String(row.description));
        const matched=policyInfo.join(' · ');
        if(action.toLowerCase()==='block'){
            return {label:'Block',kind:'good',details:domain,
                diagnostic:matched || 'Block reported by OPNsense DNSBL tester'};
        }
        if(action.toLowerCase()==='pass'){
            return {label:'Pass',kind:'warn',details:domain,
                diagnostic:'No DNSBL policy match for this domain and source IP.'};
        }
        return {label:'Unknown response',kind:'bad',details:domain,
            diagnostic:'Unexpected OPNsense action: '+(action||'missing')};
    }
    async function testFleetPolicies(){
        const domain=$('dns-fleet-test-domain')?.value?.trim()||'';
        const source=$('dns-fleet-test-source')?.value?.trim()||'';
        if(!domain)throw Error('Enter a known test domain.');
        fleetTests.clear();
        for(const f of firewalls)fleetTests.set(f.id,{label:'Testing…',kind:'warn',details:domain,
                diagnostic:'Awaiting OPNsense response'});
        renderFleet();
        const queue=firewalls.slice();
        await Promise.all(Array.from({length:Math.min(3,queue.length)},async()=>{
            while(queue.length){
                const fw=queue.shift();
                try{
                    const result=await api(fw.id,'test',{domain,source});
                    fleetTests.set(fw.id,evaluateFleetTest(result));
                }catch(e){
                    fleetTests.set(fw.id,{label:'API test failed',kind:'bad',
                        details:domain,diagnostic:String(e.message||e)});
                }
                renderFleet();
            }
        }));
    }
    function renderReporting(){
        const table=$('dns-reporting');if(!table)return;
        const body=table.tBodies[0];body.replaceChildren();
        for(const f of firewalls){
            const tr=el('tr');td(tr,f.name);
            const s=states.get(f.id),t=s?.totals;
            const total=Number(t?.total),blocked=Number(t?.blocked);
            const ratio=t&&Number.isFinite(total)&&Number.isFinite(blocked)&&total>0?(100*blocked/total).toFixed(2)+'%':'—';
            for(const metric of [t?.total,t?.resolved,t?.blocked,ratio,t?.size])td(tr,metric??'—');
            const error=s?.error||s?.reportError;td(tr).append(stateLabel(error||(!s?'Loading…':t?'Available':'Unavailable'),error?'bad':t?'good':'warn'));
            body.append(tr);
        }
        if(!firewalls.length){const tr=el('tr');td(tr,'No managed firewalls.').colSpan=7;body.append(tr);}
    }
    const categoryChecks=new Map();
    function renderCatalog(){
        const table=$('dns-catalog');if(!table)return;const head=el('tr');head.append(el('th','Deploy'),el('th','Category / source'));for(const f of firewalls)head.append(el('th',f.name));table.tHead.replaceChildren(head);const tbody=table.tBodies[0];tbody.replaceChildren();
        for(const [key,item] of Object.entries(catalog)){
            const tr=el('tr');const check=categoryChecks.get(key);td(tr).append(check);const name=td(tr,item.label,'dns-cell-long');name.append(el('br'),el('code',item.url));
            for(const f of firewalls){const s=states.get(f.id), c=s?.categories?.[key];const cell=td(tr);const label=!c?'Unknown':!c.matches.length?'Not configured':c.enabled===0?'Disabled':c.enabled===c.matches.length?'Enabled':'Mixed';cell.append(stateLabel(label,label==='Enabled'?'good':'warn'));if(c?.matches.length){cell.title=c.matches.map(uuid=>s.policies[uuid].description||uuid).join('\n');}}
            tbody.append(tr);
        }
    }
    function renderPolicies(){
        const id=selectedId(), state=states.get(id), mount=$('dns-policy-content');if(!mount)return;mount.replaceChildren();
        $('dns-edit-details').hidden=true;editUuid=null;
        if(!state||state.error){mount.append(el('p',state?.error||'Configuration not yet loaded.','muted'));return;}
        const wrap=el('div',undefined,'dns-scroll');const table=el('table',undefined,'dns-table');const head=el('thead');const tr=el('tr');const all=el('input');all.type='checkbox';all.setAttribute('aria-label','Select all policies');all.onchange=()=>mount.querySelectorAll('.dns-policy-select').forEach(c=>c.checked=all.checked);const first=el('th');first.append(all);tr.append(first);for(const n of ['State','Description','URLs / built-in lists','Source networks','Allowlist domains','Return'])tr.append(el('th',n));head.append(tr);table.append(head);const body=el('tbody');
        for(const [uuid,p] of Object.entries(state.policies)){
            const row=el('tr'), check=el('input');check.type='checkbox';check.value=uuid;check.className='dns-policy-select';check.setAttribute('aria-label','Select '+(p.description||uuid));td(row).append(check);td(row).append(stateLabel(enabled(p.enabled)?'Enabled':'Disabled',enabled(p.enabled)?'good':'warn'));td(row,p.description||uuid,'dns-cell-long');td(row,[...list(p.lists),...list(p.type)].join('\n')||'—','dns-cell-long');td(row,display(p.source_nets)==='—'?'All clients':display(p.source_nets),'dns-cell-long');td(row,display(p.allowlists),'dns-cell-long');td(row,enabled(p.nxdomain)?'NXDOMAIN':p.address||'Default');body.append(row);
        }
        if(!Object.keys(state.policies).length){const row=el('tr');const cell=td(row,'No blocklist policies configured.');cell.colSpan=7;body.append(row);}
        table.append(body);wrap.append(table);mount.append(wrap);
    }
    function infoTable(mount,headings,rows,emptyMessage){
        const wrap=el('div',undefined,'dns-scroll');const table=el('table',undefined,'dns-table');
        const head=el('thead'),header=el('tr');for(const heading of headings)header.append(el('th',heading));head.append(header);table.append(head);
        const body=el('tbody');for(const row of rows){const tr=el('tr');for(const value of row)td(tr,value??'—');body.append(tr);}
        if(!rows.length){const tr=el('tr');td(tr,emptyMessage).colSpan=headings.length;body.append(tr);}
        table.append(body);wrap.append(table);mount.append(wrap);
    }
    function renderDetails(data){
        const mount=$('dns-details');if(!mount)return;mount.replaceChildren();
        if(view==='cron'){
            const jobs=Object.values(data.schedule||{});
            infoTable(mount,['Enabled','Minutes','Hours','Days of month','Months','Days of week','Description'],jobs.map(j=>[enabled(j.enabled)?'Yes':'No',j.minutes,j.hours,j.days,j.months,j.weekdays,j.description||'Update Unbound DNSBLs']),'No configured DNSBL update job.');
            return;
        }
        const s=data.servers;if(!s){mount.append(el('p','DNS configuration unavailable.','dns-state warn'));return;}
        if(view==='general'){
            infoTable(mount,['Setting','State'],[
                ['Enable Unbound',s.unbound_enabled?'Yes':'No'],
                ['Flush DNS Cache during reload',s.cacheflush?'Yes':'No'],
                ['Reporting',s.reporting?'Enabled':'Disabled']
            ],'Settings unavailable.');return;
        }
        mount.append(el('p',`Use System Nameservers: ${s.system_nameservers?'Yes':'No'}`));
        const rows=Object.values(s[view]||{}).map(x=>[enabled(x.enabled)?'Yes':'No',x.domain||'All domains',x.server??'—',x.port??'—',...(view==='dot'?[x.verify??'—']:[]),x.description??'—']);
        infoTable(mount,['Enabled','Domain','Server IP','Server Port',...(view==='dot'?['Verify CN']:[]),'Description'],rows,view==='dot'?'No DNS over TLS entries.':'No custom forwards.');
    }
    async function details(){
        const mount=$('dns-details');if(!mount)return;
        const id=selectedId(),generation=++detailGeneration;mount.textContent='Loading…';
        if(!id){mount.textContent='No firewall selected.';return;}
        try{const data=await api(id,view==='cron'?'schedule':'servers');if(generation===detailGeneration)renderDetails(data);}catch(e){if(generation===detailGeneration)mount.textContent=e.message;}
    }
    function rememberFirewall(){if(selectedId())try{sessionStorage.setItem(storageKey,String(selectedId()));}catch(e){/* Selection still works without storage. */}}
    function showFirewall(){rememberFirewall();renderPolicies();details();$('dns-test-result')?.replaceChildren();}
    function renderInventory(){renderFleet();renderCatalog();renderReporting();}
    async function refresh(){
        if(!['overview','reporting','blocklists'].includes(view)){await details();return;}
        const queue=firewalls.slice();states.clear();fleetTests.clear();renderInventory();renderPolicies();
        await Promise.all(Array.from({length:Math.min(3,queue.length)},async()=>{while(queue.length){const f=queue.shift();try{states.set(f.id,await api(f.id,'inventory',{include_reporting:view==='reporting'}));}catch(e){states.set(f.id,{error:e.message});}renderInventory();if(f.id===selectedId())renderPolicies();}}));
    }
    async function withBusy(fn){if(busy)return;setBusy(true);try{await fn();}catch(e){msg(e.message,true);}finally{setBusy(false);}}
    function currentTarget(){const f=firewalls.find(f=>f.id===selectedId());if(!f)throw Error('Select a firewall.');return [f];}
    function targets(){const f=selectedFirewalls();if(!f.length)throw Error('Select at least one firewall in Deployment targets.');return f;}
    function policyTargets(){const ids=selectedPolicies();if(!ids.length)throw Error('Select at least one policy.');return ids;}
    function renderPlans(){const mount=$('dns-preview-content');mount.replaceChildren();for(const p of plans){const section=el('div',undefined,'dns-plan');section.append(el('h3',p.firewall.name));if(p.error)section.append(el('p',p.error,'dns-state bad'));else{for(const note of p.data.notes)section.append(el('p',note,'muted'));if(!p.data.changes.length)section.append(el('p','No changes required.'));for(const change of p.data.changes){section.append(el('p',`${change.kind.toUpperCase()} ${change.before?.description||change.after.description||change.uuid||''}`));const delta={};for(const [k,v] of Object.entries(change.after))delta[k]={before:change.before?.[k]??null,after:v};section.append(el('pre',JSON.stringify(delta,null,2)));}}mount.append(section);}$('dns-preview').hidden=false;$('dns-apply').disabled=busy||!plans.some(p=>p.data?.changes.length);$('dns-preview').scrollIntoView({block:'start'});}
    async function preview(fws,request){plans=[];msg('Preparing preview; no changes have been made.');for(const firewall of fws){try{plans.push({firewall,data:await api(firewall.id,'preview',request)});}catch(e){plans.push({firewall,error:e.message});}}renderPlans();msg('Preview ready. Review changes before applying.');}
    function previewClick(id,fn){bind(id,()=>withBusy(async()=>{const [fws,request]=fn();await preview(fws,request);}));}
    const selector=$('dns-firewall'),targetMount=$('dns-targets');
    for(const f of firewalls){
        if(selector)selector.append(new Option(f.name,String(f.id)));
        if(targetMount){const check=el('input');check.type='checkbox';check.setAttribute('aria-label','Select '+f.name);checks.set(f.id,check);const label=el('label',undefined,'dns-target');label.append(check,document.createTextNode(f.name));targetMount.append(label);}
    }
    if(selector){
        let requested=new URLSearchParams(location.search).get('firewall_id');
        if(!requested)try{requested=sessionStorage.getItem(storageKey);}catch(e){/* optional */}
        if(firewalls.some(f=>String(f.id)===requested))selector.value=requested;
        rememberFirewall();selector.onchange=showFirewall;
    }
    if($('dns-catalog'))for(const [key,item] of Object.entries(catalog)){const check=el('input');check.type='checkbox';check.checked=item.default;check.setAttribute('aria-label','Deploy '+item.label);categoryChecks.set(key,check);}
    if($('dns-all'))$('dns-all').onchange=()=>checks.forEach(c=>c.checked=$('dns-all').checked);
    bind('dns-refresh',()=>withBusy(refresh));
    bind('dns-fleet-test',()=>withBusy(testFleetPolicies));
    previewClick('dns-catalog-preview',()=>[targets(),{operation:'catalog',categories:[...categoryChecks].filter(([,c])=>c.checked).map(([k])=>k),networks:$('dns-catalog-networks').value}]);
    previewClick('dns-schedule-preview',()=>[targets(),{operation:'schedule'}]);
    previewClick('dns-quad9',()=>[currentTarget(),{operation:'quad9'}]);
    previewClick('dns-runtime',()=>[currentTarget(),{operation:'runtime'}]);
    previewClick('dns-enable',()=>[currentTarget(),{operation:'toggle',enabled:'1',targets:policyTargets()}]);
    previewClick('dns-disable',()=>[currentTarget(),{operation:'toggle',enabled:'0',targets:policyTargets()}]);
    previewClick('dns-custom-preview',()=>[currentTarget(),{operation:'custom',description:$('dns-custom-name').value,urls:$('dns-custom-urls').value,networks:$('dns-custom-networks').value}]);
    bind('dns-edit',()=>{try{const ids=policyTargets();if(ids.length!==1)throw Error('Select exactly one policy.');editUuid=ids[0];const p=states.get(selectedId()).policies[editUuid];$('dns-edit-name').value=p.description||'';$('dns-edit-networks').value=list(p.source_nets).join('\n');$('dns-edit-details').hidden=false;$('dns-edit-details').open=true;}catch(e){msg(e.message,true);}});
    previewClick('dns-edit-preview',()=>[currentTarget(),{operation:'edit',targets:[editUuid],description:$('dns-edit-name').value,networks:$('dns-edit-networks').value}]);
    previewClick('dns-exception-add',()=>[currentTarget(),{operation:'exception',targets:policyTargets(),domain:$('dns-exception').value}]);
    previewClick('dns-exception-remove',()=>[currentTarget(),{operation:'remove_exception',targets:policyTargets(),domain:$('dns-exception').value}]);
    previewClick('dns-exception-fleet',()=>[targets(),{operation:'exception',all:true,domain:$('dns-exception').value}]);
    bind('dns-reload',()=>withBusy(async()=>{const [f]=currentTarget();if(!confirm(`Update blocklists on ${f.name} now?`))return;const r=await api(f.id,'reload');msg(r.message);await refresh();}));
    bind('dns-test',()=>withBusy(async()=>{const [f]=currentTarget();const mount=$('dns-test-result');mount.replaceChildren(el('p','Testing…'));try{const data=await api(f.id,'test',{domain:$('dns-test-domain').value,source:$('dns-test-source').value});mount.replaceChildren();for(const row of data.rows){mount.append(el('h3',`${row.domain}: ${row.action||row.status||'Unknown'}`),el('pre',JSON.stringify(row,null,2)));}}catch(e){mount.replaceChildren(el('p',e.message,'dns-state bad'));}}));
    bind('dns-cancel',()=>{plans=[];$('dns-preview').hidden=true;msg('Preview cancelled.');});
    bind('dns-apply',()=>withBusy(async()=>{const applicable=plans.filter(p=>p.data?.changes.length);if(!applicable.length)return;if(!confirm(`Apply reviewed changes to ${applicable.length} firewall(s)?`))return;const outcomes=[];let failed=false;for(const p of applicable){try{const r=await api(p.firewall.id,'apply',{token:p.data.token});outcomes.push(`${p.firewall.name}: ${r.message}`);}catch(e){failed=true;outcomes.push(`${p.firewall.name}: ${e.message}`);}msg(outcomes.join('\n'),failed);}plans=[];$('dns-preview').hidden=true;await refresh();}));
    withBusy(refresh);
})();
