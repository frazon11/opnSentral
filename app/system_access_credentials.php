<?php
declare(strict_types=1);
require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/opnsense.php';
require_once __DIR__.'/inc/remote_user_credentials.php';
require_login();

$id=filter_var($_GET['firewall_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
$username=trim((string)($_GET['user']??''));
if (!$id || $username==='') {header('Location: /system_access_users.php');exit;}
$firewall=firewall_by_id((int)$id);
$readError='';
$account=null;
try {
    $api=static fn(string $path,string $method='GET',?array $payload=null): array=>
        opn_raw_request($firewall,$path,$method,$payload,20);
    $account=remote_user_current($api,$username);
} catch (Throwable $e) {$readError=$e->getMessage();}
$flash=$_SESSION['remote_user_credentials_result']??null;
unset($_SESSION['remote_user_credentials_result']);
require __DIR__.'/inc/header.php';
?>
<style>
.remote-credentials-card{max-width:760px}
.remote-credentials-card label{display:block;margin:12px 0}
.remote-credentials-card input{width:100%;max-width:550px}
.remote-credentials-target{border:1px solid var(--border);border-radius:8px;padding:12px;margin:12px 0}
</style>
<div class="page-title"><div><h1>System → Access → User Credentials</h1>
<p>Change the username and/or password of one existing local account on one selected OPNsense firewall.</p></div>
<a class="button secondary" href="/system_access_users.php">Back to users</a></div>
<div class="card remote-credentials-card">
  <h2>Selected account</h2>
  <div class="remote-credentials-target"><strong><?=h((string)$firewall['name'])?></strong>
    <p>Current username: <strong><?=h($username)?></strong></p>
    <?php if ($account): ?><p>Account type: <?=h($account['scope'] ?: 'Not reported')?></p><?php endif; ?>
  </div>
  <?php if (is_array($flash)): ?>
    <div class="alert <?=!empty($flash['ok'])?'success':'error'?>"><?=h((string)($flash['message']??''))?></div>
  <?php endif; ?>
  <?php if ($readError!==''): ?>
    <div class="alert error">Account cannot be edited: <?=h($readError)?></div>
  <?php elseif ($account): ?>
    <div class="alert warningbox">This operation changes remote OPNsense login credentials. It does not update opnSentral's own login. Existing group memberships, privileges, MFA, SSH keys, API keys and other user fields are not intentionally modified. A mandatory configuration backup is created before saving. Changing a username may affect references to that username; system-account renames and renames of API-key accounts are blocked.</div>
    <form method="post" action="/system_access_credentials_action.php" autocomplete="off">
      <input type="hidden" name="csrf" value="<?=h(csrf_token())?>">
      <input type="hidden" name="firewall_id" value="<?=(int)$id?>">
      <input type="hidden" name="user" value="<?=h($username)?>">
      <input type="hidden" name="uuid" value="<?=h($account['uuid'])?>">
      <label>New username
        <input name="new_username" value="<?=h($username)?>" maxlength="32" required <?=($account['scope']!=='user'||$account['api_keys_present'])?'readonly':''?>>
      </label>
      <?php if ($account['scope']!=='user'): ?><p class="muted">System and unconfirmed-scope users cannot be renamed.</p>
      <?php elseif ($account['api_keys_present']): ?><p class="muted">Renaming is disabled because this account has API keys.</p><?php endif; ?>
      <label>New password (leave blank to keep current password)
        <input name="new_password" type="password" minlength="12" maxlength="1024" autocomplete="new-password">
      </label>
      <label>Repeat new password
        <input name="confirm_password" type="password" maxlength="1024" autocomplete="new-password">
      </label>
      <label>Confirm existing username by typing <strong><?=h($username)?></strong>
        <input name="confirm_username" required autocomplete="off">
      </label>
      <button class="button" type="submit">Save credentials on <?=h((string)$firewall['name'])?></button>
    </form>
  <?php endif; ?>
</div>
<?php require __DIR__.'/inc/footer.php'; ?>
