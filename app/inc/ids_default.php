<?php

declare(strict_types=1);

/**
 * Managed, alert-only IDS profile. The OPNsense API contract was checked
 * against the upstream IDS/Cron controllers and models (core 028b95d).
 * All reads/writes are scoped to one firewall. No SSH or raw XML changes.
 */
const IDS_DEFAULT_ON = [
    'botcc','botcc.portgrouped','compromised','drop','dshield',
    'emerging-adware_pup','emerging-attack_response','emerging-coinminer',
    'emerging-current_events','emerging-dns','emerging-dos','emerging-exploit',
    'emerging-exploit_kit','emerging-ftp','emerging-icmp','emerging-imap',
    'emerging-malware','emerging-misc','emerging-mobile_malware','emerging-netbios',
    'emerging-phishing','emerging-pop3','emerging-remote_access','emerging-rpc',
    'emerging-scan','emerging-shellcode','emerging-smtp','emerging-snmp',
    'emerging-sql','emerging-ta_abused_services','emerging-telnet','emerging-tftp',
    'emerging-user_agents','emerging-voip','emerging-web_client','emerging-web_server',
    'emerging-web_specific_apps','emerging-worm','threatview_CS_c2',
];
const IDS_DEFAULT_OFF = [
    'ciarmy','emerging-activex','emerging-chat','emerging-deleted','emerging-dyn_dns',
    'emerging-file_sharing','emerging-games','emerging-hunting','emerging-icmp_info',
    'emerging-inappropriate','emerging-info','emerging-ja3','emerging-p2p',
    'emerging-policy','emerging-retired','emerging-scada','tor',
];
const IDS_DEFAULT_POLICY_NAMES = ['IDS_Baseline','IPS_Malware_C2','IPS_Critical'];
const IDS_DEFAULT_HOME = '192.168.0.0/16,10.0.0.0/8,172.16.0.0/12';
const IDS_DEFAULT_CRON = 'IDS - Daily Ruleset Update';

function ids_default_values(mixed $value): array
{
    if (!is_array($value)) {
        return array_values(array_filter(array_map('trim', explode(',', (string)$value)), static fn($v)=>$v!==''));
    }
    if (array_is_list($value) && count(array_filter($value,'is_string'))===count($value)) return array_values(array_filter($value,static fn($v)=>$v!==''));
    $selected=[];
    foreach ($value as $key=>$option) {
        if ((string)$key!=='' && is_array($option) && in_array($option['selected'] ?? null,[1,'1',true],true)) $selected[]=(string)$key;
    }
    return $selected;
}

function ids_default_equal(mixed $actual, string $desired): bool
{
    $a=ids_default_values($actual);
    $b=ids_default_values($desired);
    sort($a); sort($b);
    return $a===$b;
}

function ids_default_grid(callable $api, string $path): array
{
    $rows=[]; $page=1;
    do {
        $response=$api($path,'POST',['current'=>$page,'rowCount'=>250,'searchPhrase'=>'']);
        if (!isset($response['rows']) || !is_array($response['rows'])) throw new RuntimeException('Invalid inventory response: '.$path);
        $batch=$response['rows'];
        $rows=array_merge($rows,$batch);
        $total=(int)($response['total'] ?? count($rows));
        if (count($rows)<$total && !$batch) throw new RuntimeException('Incomplete inventory: '.$path);
        if (++$page>100) throw new RuntimeException('Inventory too large: '.$path);
    } while (count($rows)<$total);
    return $rows;
}

function ids_default_general(callable $api): array
{
    $general=$api('ids/settings/get')['ids']['general'] ?? null;
    if (!is_array($general) || !array_key_exists('enabled',$general)) throw new RuntimeException('Invalid IDS settings response.');
    return $general;
}

function ids_default_rulesets(callable $api): array
{
    $mapped=[];
    foreach (ids_default_grid($api,'ids/settings/list_rulesets') as $row) {
        $description=(string)($row['description'] ?? '');
        if (!str_starts_with($description,'ET open/')) continue;
        $short=substr($description,8);
        if (!in_array($short,array_merge(IDS_DEFAULT_ON,IDS_DEFAULT_OFF),true)) continue;
        if (isset($mapped[$short]) || !preg_match('/^[a-zA-Z0-9._-]+$/D',(string)($row['filename'] ?? '')) ||
            !in_array((string)($row['enabled'] ?? ''),['0','1'],true)) {
            throw new RuntimeException('Ambiguous or invalid ruleset: '.$description);
        }
        $mapped[$short]=$row;
    }
    return $mapped;
}

function ids_default_policies(callable $api): array
{
    $found=[];
    foreach (ids_default_grid($api,'ids/settings/search_policy') as $row) {
        $name=(string)($row['description'] ?? '');
        if (!in_array($name,IDS_DEFAULT_POLICY_NAMES,true)) continue;
        if (isset($found[$name])) throw new RuntimeException('Duplicate managed policy: '.$name);
        $uuid=ids_default_uuid($row['uuid'] ?? '');
        $policy=$api('ids/settings/get_policy/'.$uuid)['policy'] ?? null;
        if (!is_array($policy) || ($policy['description'] ?? '')!==$name) throw new RuntimeException('Could not read policy '.$name);
        $found[$name]=['uuid'=>$uuid,'policy'=>$policy];
    }
    return $found;
}

function ids_default_uuid(mixed $uuid): string
{
    if (!is_string($uuid) || !preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iD',$uuid)) {
        throw new RuntimeException('Invalid OPNsense record UUID.');
    }
    return $uuid;
}

function ids_default_cron(callable $api, array $general): ?array
{
    $selected=ids_default_values($general['UpdateCron'] ?? '');
    if (!$selected) return null;
    if (count($selected)!==1) throw new RuntimeException('Ambiguous IDS update schedule.');
    $uuid=ids_default_uuid($selected[0]);
    $job=$api('cron/settings/get_job/'.$uuid)['job'] ?? null;
    if (!is_array($job) || !ids_default_equal($job['command'] ?? '', 'ids update') ||
        ($job['origin'] ?? '')!=='IDS') throw new RuntimeException('IDS schedule is not the native IDS update job.');
    return ['uuid'=>$uuid,'job'=>$job];
}

function ids_default_schedule_payload(bool $enabled): array
{
    return ['enabled'=>$enabled?'1':'0','minutes'=>'15','hours'=>'4','days'=>'*','months'=>'*',
        'weekdays'=>'*','command'=>'ids update','parameters'=>'','description'=>IDS_DEFAULT_CRON];
}

function ids_default_check(array $actual,array $desired): bool
{
    foreach ($desired as $key=>$value) {
        if (!array_key_exists($key,$actual) || !ids_default_equal($actual[$key],(string)$value)) return false;
    }
    return true;
}

function ids_default_general_payload(array $general): array
{
    if (!isset($general['interfaces']['lan'])) throw new RuntimeException('The logical LAN interface is not available.');
    $result=['enabled'=>'1','mode'=>'pcap','interfaces'=>'lan','promisc'=>'0','homenet'=>IDS_DEFAULT_HOME,
        'AlertLogrotate'=>'D0','AlertSaveLogs'=>'14'];
    // Keep existing external logging and hardware-dependent matcher settings.
    return $result;
}

function ids_default_policy_payloads(array $blank,array $rulesets): array
{
    $options=$blank['rulesets'] ?? null;
    if (!is_array($options)) throw new RuntimeException('Ruleset relations unavailable in the IDS policy model.');
    $ids=[]; $baseline=[];
    foreach (IDS_DEFAULT_ON as $name) {
        $filename=$rulesets[$name]['filename'] ?? '';
        $matching=[];
        foreach ($options as $uuid=>$option) {
            if (is_array($option) && ($option['value'] ?? null)===$filename) $matching[]=ids_default_uuid($uuid);
        }
        if (count($matching)!==1) throw new RuntimeException('Missing or ambiguous policy relation: '.$name);
        $ids[$name]=$matching[0];
        $baseline[]=$matching[0];
    }
    // Include other already-enabled feeds in the baseline, without enabling or disabling them.
    foreach ($options as $uuid=>$option) {
        if ((string)$uuid!=='' && is_array($option) && ($option['value'] ?? '')!=='') $baseline[]=ids_default_uuid($uuid);
    }
    $all=implode(',',array_unique($baseline));
    $critical=[];
    foreach (($blank['content'] ?? []) as $key=>$option) {
        if (strcasecmp((string)$key,'signature_severity.Critical')===0) $critical[]=$key;
    }
    if (count($critical)!==1) throw new RuntimeException('Critical severity metadata is not available in the downloaded rules.');
    return [
        'IDS_Baseline'=>['enabled'=>'1','prio'=>'100','description'=>'IDS_Baseline','rulesets'=>$all,'action'=>'alert,drop','content'=>'','new_action'=>'alert'],
        'IPS_Malware_C2'=>['enabled'=>'0','prio'=>'10','description'=>'IPS_Malware_C2',
            'rulesets'=>implode(',',[$ids['botcc'],$ids['botcc.portgrouped'],$ids['threatview_CS_c2']]),
            'action'=>'alert','content'=>'','new_action'=>'drop'],
        'IPS_Critical'=>['enabled'=>'0','prio'=>'20','description'=>'IPS_Critical','rulesets'=>$all,
            'action'=>'alert','content'=>$critical[0],'new_action'=>'drop'],
    ];
}

function ids_default_write(callable $api,string $path,array $body=[],string $key='result',array $allowed=['saved'],int $timeout=90): void
{
    $response=$api($path,'POST',$body,$timeout);
    $value=strtolower(trim((string)($response[$key] ?? '')));
    if (!in_array($value,$allowed,true) || !empty($response['validations']) || !empty($response['error'])) {
        throw new RuntimeException('OPNsense did not confirm '.$path.': '.json_encode($response,JSON_UNESCAPED_SLASHES));
    }
}

function ids_default_status(callable $api,?array $general=null): array
{
    $general=$general ?? ids_default_general($api);
    $policies=ids_default_policies($api);
    if (!$policies) return ['state'=>'not_configured','detail'=>'No matching default policies are configured.','can_disable'=>false];
    $cron=ids_default_cron($api,$general);
    if (!ids_default_equal($general['enabled'],'1') &&
        isset($policies['IDS_Baseline']) && count(array_filter($policies,static fn($p)=>ids_default_equal($p['policy']['enabled'] ?? '', '0')))===count($policies) &&
        $cron && ids_default_equal($cron['job']['enabled'] ?? '', '0') && ($api('ids/service/status')['status'] ?? '')==='disabled') {
        return ['state'=>'disabled','detail'=>'IDS and its update schedule are disabled. Configuration retained.','can_disable'=>false];
    }
    $sets=ids_default_rulesets($api);
    $complete=true;
    foreach (IDS_DEFAULT_ON as $name) {
        if (($sets[$name]['enabled'] ?? '')!='1' || empty($sets[$name]['modified_local'])) $complete=false;
    }
    foreach (IDS_DEFAULT_OFF as $name) if (($sets[$name]['enabled'] ?? '0')!='0') $complete=false;
    try {
        $desired=ids_default_policy_payloads($api('ids/settings/get_policy')['policy'] ?? [],$sets);
        foreach ($desired as $name=>$payload) if (!ids_default_check($policies[$name]['policy'] ?? [],$payload)) $complete=false;
        if (!ids_default_check($general,ids_default_general_payload($general))) $complete=false;
    } catch (RuntimeException $e) { $complete=false; }
    if (!$cron || !ids_default_check($cron['job'],ids_default_schedule_payload(true))) $complete=false;
    if (($api('ids/service/status')['status'] ?? '')!=='running') $complete=false;
    if ($complete) {
        $rules=$api('ids/settings/search_installed_rules','POST',['current'=>1,'rowCount'=>1,'searchPhrase'=>'','status'=>'enabled','matched_policy'=>'IDS_Baseline','action'=>'alert']);
        if (empty($rules['rows'])) $complete=false;
    }
    return ['state'=>$complete?'enabled':'partial','detail'=>$complete?'Default settings verified; service running.':'Settings differ from the default, or installation is incomplete.','can_disable'=>true];
}

function ids_default_apply(callable $api, bool $enabled, callable $backup): array
{
    $general=ids_default_general($api);
    // Stopping or changing a divert listener can disrupt firewall traffic.
    if (ids_default_equal($general['mode'] ?? '','divert')) throw new RuntimeException('Refusing to change Divert IPS: existing firewall rules may depend on its listener.');
    $policies=ids_default_policies($api);
    $cron=ids_default_cron($api,$general);
    if (!$enabled && !$policies) throw new RuntimeException('No default profile is installed; unrelated IDS settings were left untouched.');
    $sets=$enabled?ids_default_rulesets($api):[];
    if ($enabled) {
        $desiredGeneral=ids_default_general_payload($general);
        $missing=array_diff(IDS_DEFAULT_ON,array_keys($sets));
        if ($missing) throw new RuntimeException('Required ET Open rulesets unavailable: '.implode(', ',$missing));
    }
    $backup();
    if ($enabled) {
        // Configure the non-blocking mode before touching rules or policies.
        ids_default_write($api,'ids/settings/set',['ids'=>['general'=>$desiredGeneral]]);
        ids_default_write($api,'ids/service/reconfigure',[],'status',['ok']);
        $general=ids_default_general($api);
        if (!ids_default_check($general,$desiredGeneral)) throw new RuntimeException('IDS settings read-back failed.');
        // Native reconfigure creates a linked IDS cron job if absent.
        $cron=ids_default_cron($api,$general);
        if (!$cron) throw new RuntimeException('OPNsense did not create its native IDS schedule.');
        foreach ([1=>IDS_DEFAULT_ON,0=>IDS_DEFAULT_OFF] as $state=>$names) {
            $files=[];
            foreach ($names as $name) if (isset($sets[$name]) && (string)$sets[$name]['enabled']!==(string)$state) $files[]=$sets[$name]['filename'];
            if ($files) ids_default_write($api,'ids/settings/toggle_ruleset/'.implode(',',$files).'/'.$state,[],'status',[(string)$state]);
        }
        // Download first: policy metadata is derived from installed signatures.
        ids_default_write($api,'ids/service/update_rules',[],'status',['ok'],300);
        $sets=ids_default_rulesets($api);
        foreach (IDS_DEFAULT_ON as $name) {
            if (($sets[$name]['enabled'] ?? '')!='1' || empty($sets[$name]['modified_local'])) throw new RuntimeException('Ruleset not downloaded: '.$name);
        }
        $desired=ids_default_policy_payloads($api('ids/settings/get_policy')['policy'] ?? [],$sets);
        foreach ($desired as $name=>$payload) {
            $path=isset($policies[$name])?'ids/settings/set_policy/'.$policies[$name]['uuid']:'ids/settings/add_policy';
            ids_default_write($api,$path,['policy'=>$payload]);
        }
        ids_default_write($api,'ids/service/reconfigure',[],'status',['ok']);
        ids_default_write($api,'ids/service/update_rules',[],'status',['ok'],300);
    } else {
        // Keep downloaded rules and policy definitions for the next enable.
        foreach ($policies as $record) {
            if (!ids_default_equal($record['policy']['enabled'] ?? '', '0')) {
                ids_default_write($api,'ids/settings/toggle_policy/'.$record['uuid'].'/0',[],'result',['disabled']);
            }
        }
        ids_default_write($api,'ids/settings/set',['ids'=>['general'=>['enabled'=>'0']]]);
        ids_default_write($api,'ids/service/reconfigure',[],'status',['ok']);
        $cron=ids_default_cron($api,ids_default_general($api));
    }
    if (!$cron) throw new RuntimeException('Native IDS schedule unavailable.');
    $schedule=$enabled?ids_default_schedule_payload(true):['enabled'=>'0','command'=>'ids update','parameters'=>(string)($cron['job']['parameters'] ?? '')];
    ids_default_write($api,'cron/settings/set_job/'.$cron['uuid'],['job'=>$schedule]);
    ids_default_write($api,'cron/service/reconfigure',[],'status',['ok']);
    $status=ids_default_status($api);
    if ($status['state']!==($enabled?'enabled':'disabled')) throw new RuntimeException('Default profile read-back verification failed: '.$status['detail']);
    return $status;
}
