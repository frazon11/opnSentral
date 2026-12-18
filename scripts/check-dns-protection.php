<?php

declare(strict_types=1);
require_once dirname(__DIR__).'/app/inc/dns_protection.php';
function check(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }
function fails(callable $fn,string $message): void { try {$fn();} catch (RuntimeException $e) {return;} throw new RuntimeException($message); }
const ID='00000000-0000-0000-0000-000000000001';
final class DnsMock {
    public array $policies=[];
    public array $calls=[];
    public array $jobs=[];
    public array $dot=[];
    public array $forward=[];
    public array $general=['enabled'=>'1','stats'=>'0','cacheflush'=>'0'];
    public string $system='0';
    public int $backups=0;
    public int $size=0;
    public string $status='running';
    public bool $reject=false;
    public function api(string $path,string $method='GET',?array $body=null,int $timeout=15): array {
        $this->calls[]=[$path,$method,$body];
        if ($path==='unbound/overview/get_policies') return $this->policies;
        if ($path==='unbound/service/status') return ['status'=>$this->status];
        if ($path==='unbound/overview/totals/10') return ['total'=>100,'blocked'=>['total'=>9],'resolved'=>['total'=>91],'blocklist_size'=>$this->size];
        if ($path==='unbound/settings/get') return ['unbound'=>['general'=>$this->general,'forwarding'=>['enabled'=>$this->system]]];
        if (in_array($path,['unbound/settings/search_dot','unbound/settings/search_forward','cron/settings/search_jobs'],true)) {
            $records=match($path){'unbound/settings/search_dot'=>$this->dot,'unbound/settings/search_forward'=>$this->forward,default=>$this->jobs};
            $rows=[];foreach ($records as $uuid=>$record) $rows[]=['uuid'=>$uuid]+$record;
            return ['rows'=>$rows,'total'=>count($rows)];
        }
        if ($path==='cron/settings/get_job') return ['job'=>['command'=>['unbound dnsbl'=>['selected'=>0,'value'=>'Update Unbound DNSBLs']]]];
        if (str_starts_with($path,'cron/settings/get_job/')) return ['job'=>$this->jobs[basename($path)]];
        check($method==='POST' && $this->backups>0,'Configuration write without pre-change backup');
        if ($this->reject) return ['result'=>'failed','validations'=>['error'=>'fixture']];
        if ($path==='unbound/settings/add_dnsbl') {
            $uuid=sprintf('00000000-0000-0000-0000-%012d',100+count($this->policies));
            $this->policies[$uuid]=$body['blocklist']+['type'=>'','blocklists'=>'','wildcards'=>'','address'=>'','cache_ttl'=>'72000'];
            return ['result'=>'saved','uuid'=>$uuid];
        }
        if (str_starts_with($path,'unbound/settings/set_dnsbl/')) {$uuid=basename($path);$this->policies[$uuid]=array_replace($this->policies[$uuid],$body['blocklist']);return ['result'=>'saved'];}
        if ($path==='unbound/service/dnsbl') return ['status'=>'OK'];
        if ($path==='cron/settings/add_job') {$this->jobs[ID]=$body['job'];return ['result'=>'saved','uuid'=>ID];}
        if ($path==='cron/service/reconfigure' || $path==='unbound/service/reconfigure') return ['status'=>'OK'];
        if ($path==='unbound/settings/add_dot') {$this->dot[sprintf('00000000-0000-0000-0000-%012d',200+count($this->dot))]=$body['dot'];return ['result'=>'saved'];}
        if ($path==='unbound/settings/set') {$this->general=array_replace($this->general,$body['unbound']['general']);return ['result'=>'saved'];}
        throw new RuntimeException('Unexpected API route: '.$path);
    }
    public function backup(): void {$this->backups++;}
}
$mock=new DnsMock(); $api=$mock->api(...); $backup=$mock->backup(...);
$catalog=dns_protection_catalog();
$mock->policies[ID]=['enabled'=>'1','description'=>'Existing grouped policy','lists'=>implode(',',[$catalog['pro']['url'],$catalog['threats']['url'],$catalog['doh']['url']]),'type'=>'','source_nets'=>'','allowlists'=>'existing.example','blocklists'=>'blocked.example','wildcards'=>'','nxdomain'=>'1','address'=>'','cache_ttl'=>'72000'];
$existing=$mock->policies[ID];
$plan=dns_protection_plan(dns_protection_policies($api),['operation'=>'catalog','categories'=>['pro','threats','doh','nsfw']]);
check(count($plan['changes'])===1,'Existing grouped URLs must not be duplicated');
check($plan['changes'][0]['after']['allowlists']==='existing.example','Matching-scope exception must survive new category');
check($plan['changes'][0]['after']['lists']===$catalog['nsfw']['url'],'Correct category URL');
check($mock->backups===0,'Preview must not write or back up');
$result=dns_protection_apply($api,$plan,$backup);
check($result['saved']===1 && $mock->policies[ID]===$existing,'Existing grouped policy must remain untouched');
check($mock->backups===1,'Exactly one pre-change backup');
check(!dns_protection_plan(dns_protection_policies($api),['operation'=>'catalog','categories'=>['pro','nsfw']])['changes'],'Idempotent repeated deployment');
$plan=dns_protection_plan(dns_protection_policies($api),['operation'=>'exception','targets'=>[ID],'domain'=>'Example.COM.']);
dns_protection_apply($api,$plan,$backup);
check($mock->policies[ID]['allowlists']==='existing.example,example.com','Append domain without replacing exception');
check($mock->policies[ID]['blocklists']==='blocked.example','Do not change unrelated fields');
$plan=dns_protection_plan(dns_protection_policies($api),['operation'=>'remove_exception','targets'=>[ID],'domain'=>'example.com']);
dns_protection_apply($api,$plan,$backup);
check($mock->policies[ID]['allowlists']==='existing.example','Remove only chosen domain');
$stale=dns_protection_plan(dns_protection_policies($api),['operation'=>'toggle','targets'=>[ID],'enabled'=>'0']);
$mock->policies[ID]['description']='Local edit';$count=$mock->backups;
fails(fn()=>dns_protection_apply($api,$stale,$backup),'Stale preview accepted');check($mock->backups===$count,'Backup must not run for stale plan');
$plan=dns_protection_plan(dns_protection_policies($api),['operation'=>'toggle','targets'=>[ID],'enabled'=>'0']);
dns_protection_apply($api,$plan,$backup);
check($mock->policies[ID]['enabled']==='0' && $mock->status==='running','Toggle DNSBL only, not Unbound');
// The earlier catalog test created a second enabled policy. Disable both for
// the no-policy-state assertion, then restore their original configuration.
$stateBeforeInventory=$mock->policies;
foreach ($mock->policies as &$policy) $policy['enabled']='0';
unset($policy);
$priorCalls=count($mock->calls);
$inventory=dns_protection_inventory($api);
check(str_contains($inventory['protection'],'no enabled DNSBL policies'),'No enabled policies should be explicit');
check($inventory['totals']===null,'No reporting values without explicit request');
check(!in_array('unbound/overview/totals/10',array_column(array_slice($mock->calls,$priorCalls),0),true),
    'Normal inventory must NOT request potentially misleading reporting counters');
$mock->policies=$stateBeforeInventory;
$mock->size=1234;
$inventory=dns_protection_inventory($api);
check(str_contains($inventory['protection'],'blocking not tested'),'Service and configured policies do not prove DNS blocking');
$mock->size=0;
check(str_contains(dns_protection_inventory($api)['protection'],'blocking not tested'),
    'Reporting/list size must not change protection status');
$reported=dns_protection_inventory($api,true);
check($reported['totals']['size']===0,'Explicit Reporting view can request optional reporting data');
check(str_contains($reported['protection'],'blocking not tested'),'Reporting may not confer a verified status');
fails(fn()=>dns_protection_urls($catalog['pro']['url'].' '.$catalog['doh']['url']),'Reject multiple space-separated URLs');
check(count(dns_protection_urls($catalog['pro']['url']."\n".$catalog['doh']['url']))===2,'Accept individual URL entries');
fails(fn()=>dns_protection_domain('https://example.com/path'),'Reject URL exception');
fails(fn()=>dns_protection_networks('192.168.10.5/24'),'Reject source network with host bits');
check(dns_protection_networks("192.168.10.0/24\n2001:db8::/32")===['192.168.10.0/24','2001:db8::/32'],'Valid IPv4/IPv6 source networks');
check(dns_protection_matches([ID=>['lists'=>'','type'=>'hgz003']],$catalog['pro'])===[ID],'Detect built-in HaGeZi equivalent');
check(dns_protection_matches([ID=>['lists'=>'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.txt']],$catalog['pro'])===[ID],'Detect known mirror equivalent');
$plan=dns_protection_schedule_plan($api);check($plan['changes'][0]['after']['minutes']==='20'&&$plan['changes'][0]['after']['hours']==='1','Correct daily schedule');
dns_protection_apply_schedule($api,$plan,$backup);check(!dns_protection_schedule_plan($api)['changes'],'No duplicate cron job');
$mock->forward[ID]=['enabled'=>'1','domain'=>'internal.example','server'=>'192.168.1.1','port'=>'53'];$local=$mock->forward;
$plan=dns_protection_quad9_plan($api);check(count($plan['changes'])===2,'Two verified Quad9 servers');
dns_protection_apply_quad9($api,$plan,$backup);check($mock->forward===$local,'Preserve domain-specific forwards');check(!dns_protection_quad9_plan($api)['changes'],'Quad9 idempotence');
$mock->system='1';fails(fn()=>dns_protection_quad9_plan($api),'Refuse system nameserver conflict');$mock->system='0';
$mock->forward[ID]['domain']='';fails(fn()=>dns_protection_quad9_plan($api),'Refuse global forwarding conflict');
$plan=dns_protection_runtime_plan($api);dns_protection_apply_runtime($api,$plan,$backup);check($mock->general['stats']==='1'&&$mock->general['cacheflush']==='1','Enable reporting and cache flush explicitly');
$plan=dns_protection_plan(dns_protection_policies($api),['operation'=>'toggle','targets'=>[ID],'enabled'=>'1']);$mock->reject=true;
fails(fn()=>dns_protection_apply($api,$plan,$backup),'API rejection not detected');
foreach ($mock->calls as [$path]) check(!str_contains($path,'firewall/')&&!str_contains($path,'service/stop'),'No firewall rule or service-stop writes');
echo "DNS Protection fixture checks passed.\n";
