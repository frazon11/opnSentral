<?php
declare(strict_types=1);
require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/opnsense.php';
require_once __DIR__.'/inc/backups.php';
require_once __DIR__.'/inc/remote_user_credentials.php';
require_login();
require_csrf();
if ($_SERVER['REQUEST_METHOD']!=='POST') {http_response_code(405);exit('POST required.');}

$id=filter_var($_POST['firewall_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
$username=trim((string)($_POST['user']??''));
$target=$username;
$error='';
try {
    require_configuration_unlocked(false);
    if (!$id || $username==='') throw new RuntimeException('An exact remote account must be selected.');
    if (!hash_equals($username,trim((string)($_POST['confirm_username']??'')))) {
        throw new RuntimeException('Current username confirmation does not match.');
    }
    $firewall=firewall_by_id((int)$id);
    $api=static fn(string $path,string $method='GET',?array $payload=null): array=>
        opn_raw_request($firewall,$path,$method,$payload,20);
    $saved=remote_user_update(
        $api,
        static fn(): array=>backup_before_change($firewall,'remote-user-credentials'),
        $username,
        (string)($_POST['uuid']??''),
        trim((string)($_POST['new_username']??'')),
        (string)($_POST['new_password']??''),
        (string)($_POST['confirm_password']??'')
    );
    $target=$saved['name'];
    $_SESSION['remote_user_credentials_result']=[
        'ok'=>true,
        'message'=>'OPNsense accepted the requested account update and the resulting username was read back. A changed password cannot be verified without a separate login; confirm access before ending your current firewall session.'
    ];
} catch (Throwable $e) {
    $_SESSION['remote_user_credentials_result']=['ok'=>false,'message'=>$e->getMessage()];
}
header('Location: /system_access_credentials.php?'.http_build_query(['firewall_id'=>(int)$id,'user'=>$target]),true,303);
exit;
