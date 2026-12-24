<?php
declare(strict_types=1);
require __DIR__.'/../app/inc/remote_user_credentials.php';
function verify(bool $condition,string $message): void {
    if (!$condition) throw new RuntimeException($message);
}
function reject(callable $fn,string $message): void {
    try {$fn();}catch(RuntimeException $e){return;}
    throw new RuntimeException($message);
}
const USER_UUID='00000000-0000-0000-0000-000000000001';
$state=['name'=>'operator','scope'=>'user','disabled'=>'0','apikeys'=>[]];
$writes=[];$backups=0;
$api=function(string $path,string $method='GET',?array $payload=null) use (&$state,&$writes): array {
    if ($path==='auth/user/search') {
        $needle=(string)($payload['searchPhrase']??'');
        return ['rows'=>$needle===$state['name']?[['uuid'=>USER_UUID,'name'=>$state['name'],'scope'=>$state['scope']]]:[], 'total'=>$needle===$state['name']?1:0];
    }
    if ($path==='auth/user/get/'.USER_UUID) return ['user'=>$state];
    if ($path==='auth/user/set/'.USER_UUID) {
        verify($method==='POST','Incorrect write method');
        verify(array_keys($payload??[])===['user'],'Unexpected write envelope');
        $patch=$payload['user'];
        verify(array_keys($patch)===['name']||array_keys($patch)===['name','password'],
            'Unexpected/privileged account fields changed');
        $writes[]=['fields'=>array_keys($patch),'name'=>$patch['name']];
        $state['name']=$patch['name'];
        return ['result'=>'saved'];
    }
    throw new RuntimeException('Unexpected endpoint: '.$path);
};
$backup=function()use(&$backups): void {$backups++;};
verify(remote_user_current($api,'operator')['name']==='operator','Account read failed');
reject(fn()=>remote_user_update($api,$backup,'operator',USER_UUID,'operator','',''),'No-change allowed');
verify($backups===0,'No-change must not back up');
reject(fn()=>remote_user_update($api,$backup,'operator',USER_UUID,'operator','short','short'),'Weak password allowed');
reject(fn()=>remote_user_update($api,$backup,'operator',USER_UUID,'operator','a sufficiently long password','mismatch'),'Bad confirmation allowed');
reject(fn()=>remote_user_update($api,$backup,'operator','00000000-0000-0000-0000-000000000099','operator','longsecurepassword','longsecurepassword'),'Stale UUID allowed');
verify($backups===0,'Rejected operations must not trigger backups');
$r=remote_user_update($api,$backup,'operator',USER_UUID,'new.operator','Secure Password 12345','Secure Password 12345');
verify($r['renamed']&&$r['password_update_accepted'],'Expected both credential changes');
verify($backups===1&&count($writes)===1,'Exactly one backup/write expected');
verify($state['name']==='new.operator','Username not updated');
verify($writes[0]['fields']===['name','password'],'Password not in narrowly scoped patch');
verify(!isset($r['password'])&&!isset($writes[0]['password']),'Password leaked into results');
$state['scope']='system';
reject(fn()=>remote_user_update($api,$backup,'new.operator',USER_UUID,'other.name','',''),'System user rename allowed');
verify($backups===1,'Rejected system rename must not back up');
$state['scope']='';
reject(fn()=>remote_user_update($api,$backup,'new.operator',USER_UUID,'other.name','',''),'Unconfirmed scope rename allowed');
$state['scope']='user';
unset($state['apikeys']);
reject(fn()=>remote_user_update($api,$backup,'new.operator',USER_UUID,'other.name','',''),'Unknown API key state rename allowed');
$state['apikeys']=['key-placeholder'];
reject(fn()=>remote_user_update($api,$backup,'new.operator',USER_UUID,'other.name','',''),'API key user rename allowed');
$state['apikeys']=[];
$r=remote_user_update($api,$backup,'new.operator',USER_UUID,'new.operator','Secure Password 67890','Secure Password 67890');
verify(!$r['renamed']&&$r['password_update_accepted']&&$backups===2,'Password-only update failed');
echo "PASS: exact OPNsense user selection, narrow patch, backup, readback, password handling and lockout guards.\n";
