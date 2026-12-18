<?php

declare(strict_types=1);
require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/opnsense.php';
require_once __DIR__.'/inc/backups.php';
require_once __DIR__.'/inc/dns_protection.php';
require_login();
require_csrf();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

try {
    if ($_SERVER['REQUEST_METHOD']!=='POST') throw new RuntimeException('POST required.');
    $id=filter_var($_POST['firewall_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
    if (!$id) throw new RuntimeException('Select a firewall.');
    $firewall=firewall_by_id($id);
    $action=(string)($_POST['action']??'');
    $request=json_decode((string)($_POST['request']??'{}'),true,32,JSON_THROW_ON_ERROR);
    if (!is_array($request)) throw new RuntimeException('Invalid request.');
    $api=static function(string $path,string $method='GET',?array $body=null,int $timeout=15) use ($firewall): array {
        // Unlike opn_request(), raw requests do not create an unrelated firewall category.
        if ($method==='POST' && !str_contains($path,'/search_') && $path!=='unbound/diagnostics/test_blocklist') require_configuration_unlocked();
        return opn_raw_request($firewall,$path,$method,$body,$timeout);
    };
    if ($action==='apply') {
        require_configuration_unlocked();
        $token=(string)($request['token']??'');
        $stored=$_SESSION['dns_protection_previews'][$token]??null;
        if (!is_array($stored) || $stored['id']!==$id || $stored['expires']<time()) throw new RuntimeException('Preview expired or invalid.');
        unset($_SESSION['dns_protection_previews'][$token]);
    }
    session_write_close();
    set_time_limit(300);
    if ($action==='inventory') $result=dns_protection_inventory($api, ($request['include_reporting']??false)===true);
    elseif ($action==='servers') $result=['servers'=>dns_protection_servers($api)];
    elseif ($action==='schedule') $result=['schedule'=>dns_protection_schedule($api)];
    elseif ($action==='details') {
        $result=[];
        try { $result['servers']=dns_protection_servers($api); } catch (Throwable $e) { $result['servers_error']=$e->getMessage(); }
        try { $result['schedule']=dns_protection_schedule($api); } catch (Throwable $e) { $result['schedule_error']=$e->getMessage(); }
    } elseif ($action==='test') {
        $domain=dns_protection_domain((string)($request['domain']??''));
        $source=trim((string)($request['source']??''));
        if ($source!=='' && !filter_var($source,FILTER_VALIDATE_IP)) throw new RuntimeException('Source must be a client IP address.');
        $rows=$api('unbound/diagnostics/test_blocklist','POST',['domain'=>$domain,'src'=>$source]);
        if (!array_is_list($rows) || !$rows || !isset($rows[0]['domain'])) throw new RuntimeException('Blocklist tester returned no result.');
        $result=['rows'=>$rows];
    } elseif ($action==='preview') {
        require_configuration_unlocked();
        $op=(string)($request['operation']??'');
        if ($op==='schedule') $plan=dns_protection_schedule_plan($api);
        elseif ($op==='quad9') $plan=dns_protection_quad9_plan($api);
        elseif ($op==='runtime') $plan=dns_protection_runtime_plan($api);
        else {
            $policies=dns_protection_policies($api);
            if ($op==='exception' && ($request['all']??false)===true) $request['targets']=array_keys($policies);
            $plan=dns_protection_plan($policies,$request);
        }
        $token=bin2hex(random_bytes(24));
        start_session_secure();
        $previews=$_SESSION['dns_protection_previews']??[];
        $previews=array_filter($previews,static fn($p)=>($p['expires']??0)>=time());
        $previews=array_slice($previews,-100,null,true);
        $previews[$token]=['id'=>$id,'expires'=>time()+600,'plan'=>$plan];
        $_SESSION['dns_protection_previews']=$previews;
        session_write_close();
        $result=['token'=>$token,'changes'=>$plan['changes'],'notes'=>$plan['notes']];
    } elseif ($action==='apply' || $action==='reload') {
        require_configuration_unlocked();
        $lock=fopen(DATA_DIR.'/dns-protection-'.$id.'.lock','c');
        if (!$lock || !flock($lock,LOCK_EX|LOCK_NB)) throw new RuntimeException('Another DNS Protection operation is running.');
        try {
            if ($action==='reload') {
                $response=$api('unbound/service/dnsbl','POST',[],180);
                if (strtoupper(trim((string)($response['status']??'')))!=='OK') throw new RuntimeException('DNSBL reload not acknowledged: '.json_encode($response));
                $result=['message'=>'DNSBL update acknowledged; verify list size and test DNS.'];
            } else {
                $plan=$stored['plan'];
                $backup=static fn()=>backup_before_change($firewall,'dns-protection-'.bin2hex(random_bytes(4)));
                $scope=$plan['scope']??'dnsbl';
                $result=match($scope) {
                    'schedule'=>dns_protection_apply_schedule($api,$plan,$backup),
                    'quad9'=>dns_protection_apply_quad9($api,$plan,$backup),
                    'runtime'=>dns_protection_apply_runtime($api,$plan,$backup),
                    default=>dns_protection_apply($api,$plan,$backup),
                };
            }
        } finally { flock($lock,LOCK_UN); fclose($lock); }
    } else throw new RuntimeException('Unknown DNS Protection action.');
    echo json_encode(['ok'=>true,'data'=>$result],JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);
} catch (Throwable $e) {
    http_response_code(400);
    echo json_encode(['ok'=>false,'error'=>$e->getMessage()],JSON_INVALID_UTF8_SUBSTITUTE);
}
