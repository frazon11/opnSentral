<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/app/inc/ids_default.php';

function check_ids_default(bool $condition,string $message): void {
    if (!$condition) throw new RuntimeException($message);
}
class IdsDefaultMock {
    public array $general;
    public array $sets=[];
    public array $policies=[];
    public array $cron=[];
    public array $writes=[];
    public int $backups=0;
    public bool $running=false;
    public string $cronId='00000000-0000-0000-0000-000000000001';
    public function __construct() {
        $this->general=['enabled'=>'0','mode'=>'pcap','interfaces'=>'wan','promisc'=>'1','homenet'=>'192.168.1.0/24','UpdateCron'=>'','AlertLogrotate'=>'W0D23','AlertSaveLogs'=>'4'];
        $i=10;
        foreach (array_merge(IDS_DEFAULT_ON,IDS_DEFAULT_OFF) as $name) {
            $this->sets[$name]=['description'=>'ET open/'.$name,'filename'=>$name.'.rules','enabled'=>in_array($name,IDS_DEFAULT_OFF,true)?'1':'0','modified_local'=>null,'uuid'=>sprintf('00000000-0000-0000-0000-%012d',$i++)];
        }
    }
    private function options(array $labels,string $selected): array {
        $options=[];
        foreach ($labels as $key=>$label) $options[$key]=['value'=>$label,'selected'=>in_array((string)$key,explode(',',$selected),true)?1:0];
        return $options;
    }
    private function renderPolicy(array $data): array {
        $labels=[];
        foreach ($this->sets as $row) if ($row['enabled']==='1') $labels[$row['uuid']]=$row['filename'];
        $data['rulesets']=$this->options($labels,$data['rulesets'] ?? '');
        $data['action']=$this->options(['alert'=>'Alert','drop'=>'Drop','disable'=>'Disabled'],$data['action'] ?? '');
        $data['content']=$this->options(['signature_severity.Critical'=>'Critical','signature_severity.Major'=>'Major'],$data['content'] ?? '');
        $data['new_action']=$this->options(['alert'=>'Alert','drop'=>'Drop'],$data['new_action'] ?? 'alert');
        return $data;
    }
    public function api(string $path,string $method='GET',?array $body=null,int $timeout=20): array {
        if ($path==='ids/settings/get') {
            $g=$this->general;
            $g['mode']=$this->options(['pcap'=>'PCAP','netmap'=>'Netmap','divert'=>'Divert'],$g['mode']);
            $g['interfaces']=$this->options(['wan'=>'WAN','lan'=>'LAN'],$g['interfaces']);
            $g['UpdateCron']=$this->options([''=>'None']+($this->cron?[$this->cronId=>'ids rule updates']:[]),$g['UpdateCron']);
            $g['AlertLogrotate']=$this->options(['D0'=>'Daily','W0D23'=>'Weekly'],$g['AlertLogrotate']);
            return ['ids'=>['general'=>$g]];
        }
        if ($path==='ids/settings/list_rulesets') return ['rows'=>array_values($this->sets),'total'=>count($this->sets)];
        if ($path==='ids/settings/search_policy') return ['rows'=>array_values($this->policies),'total'=>count($this->policies)];
        if ($path==='ids/settings/get_policy') return ['policy'=>$this->renderPolicy([])];
        if (str_starts_with($path,'ids/settings/get_policy/')) return ['policy'=>$this->renderPolicy($this->policies[basename($path)])];
        if ($path==='ids/service/status') return ['status'=>$this->running?'running':'disabled'];
        if ($path==='cron/settings/get_job/'.$this->cronId) {
            $job=$this->cron;
            $job['command']=$this->options(['ids update'=>'Update and reload intrusion detection rules'],$job['command']);
            return ['job'=>$job];
        }
        if ($path==='ids/settings/search_installed_rules') {
            check_ids_default(($body['status'] ?? '')==='enabled' && ($body['matched_policy'] ?? '')==='IDS_Baseline' && ($body['action'] ?? '')==='alert','Use native Suricata rule cache filters.');
            return ['rows'=>[['sid'=>'123','enabled'=>'1','action'=>'alert','matched_policy'=>'IDS_Baseline']],'total'=>1];
        }
        check_ids_default($this->backups>0,'Write must follow backup!');
        $this->writes[]=$path;
        if ($path==='ids/settings/set') {$this->general=array_replace($this->general,$body['ids']['general']);return ['result'=>'saved'];}
        if ($path==='ids/service/reconfigure') {
            if (!$this->cron) {
                $this->cron=['origin'=>'IDS','enabled'=>'0','command'=>'ids update','parameters'=>'','description'=>'ids rule updates','minutes'=>'0','hours'=>'0','days'=>'*','months'=>'*','weekdays'=>'*'];
                $this->general['UpdateCron']=$this->cronId;
            }
            $this->running=$this->general['enabled']==='1';
            return ['status'=>'OK'];
        }
        if (str_starts_with($path,'ids/settings/toggle_ruleset/')) {
            [, , ,$files,$value]=explode('/',$path);
            foreach ($this->sets as &$row) if (in_array($row['filename'],explode(',',$files),true)) $row['enabled']=$value;
            return ['status'=>$value];
        }
        if ($path==='ids/service/update_rules') {
            foreach ($this->sets as &$row) if ($row['enabled']==='1') $row['modified_local']='2026/12/06 04:15';
            return ['status'=>'OK'];
        }
        if ($path==='ids/settings/add_policy') {
            $uuid=sprintf('00000000-0000-0000-0000-%012d',100+count($this->policies));
            $this->policies[$uuid]=$body['policy']+['uuid'=>$uuid];
            return ['result'=>'saved','uuid'=>$uuid];
        }
        if (str_starts_with($path,'ids/settings/set_policy/')) {
            $uuid=basename($path);
            $this->policies[$uuid]=$body['policy']+['uuid'=>$uuid];
            return ['result'=>'saved'];
        }
        if (str_starts_with($path,'ids/settings/toggle_policy/')) {
            $uuid=explode('/',$path)[3];
            $this->policies[$uuid]['enabled']='0';
            return ['result'=>'Disabled','changed'=>true];
        }
        if ($path==='cron/settings/set_job/'.$this->cronId) {
            $this->cron=array_replace($this->cron,$body['job']);
            return ['result'=>'saved'];
        }
        if ($path==='cron/service/reconfigure') return ['status'=>'ok'];
        throw new RuntimeException('Unexpected API call: '.$path);
    }
}
$m=new IdsDefaultMock();
$api=$m->api(...);
$backup=static function()use($m){$m->backups++;};
check_ids_default(count(IDS_DEFAULT_ON)===39 && count(IDS_DEFAULT_OFF)===17,'Expected agreed Rulesets.');
check_ids_default(ids_default_status($api)['state']==='not_configured','Initial status.');
check_ids_default(ids_default_apply($api,true,$backup)['state']==='enabled','Enable default.');
check_ids_default(count($m->policies)===3 && $m->cron['hours']==='4' && $m->cron['minutes']==='15','Policies and schedule.');
check_ids_default($m->general['mode']==='pcap' && $m->general['interfaces']==='lan','Alert only, LAN.');
check_ids_default(ids_default_apply($api,true,$backup)['state']==='enabled' && count($m->policies)===3,'Reapply must not duplicate policies.');
$m->cron['hours']='5';
check_ids_default(ids_default_status($api)['state']==='partial','Drift detected.');
check_ids_default(ids_default_apply($api,false,$backup)['state']==='disabled' && !$m->running && $m->cron['enabled']==='0','Disable default.');
check_ids_default(count($m->policies)===3 && $m->sets['botcc']['enabled']==='1','Definitions and downloads retained.');
check_ids_default(ids_default_apply($api,true,$backup)['state']==='enabled','Re-enable.');
$missing=new IdsDefaultMock();
unset($missing->sets['botcc']);
try {ids_default_apply($missing->api(...),true,static function(){}); throw new LogicException('Expected missing ruleset error.');}
catch (RuntimeException $e) {check_ids_default(str_contains($e->getMessage(),'Required ET Open'),'Missing preflight failure.');}
check_ids_default(!$missing->writes,'Missing rules must not mutate.');
$divert=new IdsDefaultMock(); $divert->general['mode']='divert';
try {ids_default_apply($divert->api(...),true,static function(){}); throw new LogicException('Expected divert refusal.');}
catch (RuntimeException $e) {check_ids_default(str_contains($e->getMessage(),'Divert IPS'),'Divert preflight.');}
check_ids_default(!$divert->writes,'Divert must not mutate.');
echo "IDS default profile mocked API checks passed.\n";
