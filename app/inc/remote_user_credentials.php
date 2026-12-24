<?php
declare(strict_types=1);

/**
 * OPNsense 26.7 Auth/User API. Strictly one named local account per operation.
 * Never return passwords, OTP seeds, API secrets, or SSH keys to UI.
 */
function remote_user_uuid(string $uuid): string
{
    if (!preg_match('/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iD', $uuid)) {
        throw new RuntimeException('Invalid remote user identifier.');
    }
    return $uuid;
}

function remote_user_find(callable $api, string $username): array
{
    if ($username === '' || strlen($username) > 320) {
        throw new RuntimeException('Invalid selected username.');
    }
    $result = $api('auth/user/search', 'POST', [
        'current'=>1, 'rowCount'=>1000, 'searchPhrase'=>$username,
    ]);
    if (!isset($result['rows']) || !is_array($result['rows'])) {
        throw new RuntimeException('OPNsense user search is unavailable or access denied.');
    }
    if ((int)($result['total']??count($result['rows'])) > count($result['rows'])) {
        throw new RuntimeException('Incomplete OPNsense user search; account not changed.');
    }
    $matches = [];
    foreach ($result['rows'] as $entry) {
        if (!is_array($entry)) continue;
        if ((string)($entry['name']??'') !== $username) continue;
        $matches[] = ['uuid'=>remote_user_uuid((string)($entry['uuid']??'')),
            'name'=>$username, 'scope'=>(string)($entry['scope']??'')];
    }
    if (count($matches) !== 1) {
        throw new RuntimeException('Selected account not found uniquely on this firewall.');
    }
    return $matches[0];
}

function remote_user_current(callable $api, string $username): array
{
    $match = remote_user_find($api, $username);
    $response = $api('auth/user/get/'.$match['uuid'], 'GET');
    if (!is_array($response['user']??null) || (string)($response['user']['name']??'')!==$username) {
        throw new RuntimeException('Remote user read-back did not match selected account.');
    }
    $user=$response['user'];
    return [
        'uuid'=>$match['uuid'],
        'name'=>$username,
        'scope'=>(string)($user['scope']??$match['scope']),
        'disabled'=>in_array((string)($user['disabled']??'0'),['1','true'],true),
        'api_keys_present'=>!array_key_exists('apikeys',$user) || !empty($user['apikeys']),
    ];
}

function remote_user_validate_username(string $name, bool $hasShell = false): void
{
    // Conservative subset of UsernameField on OPNsense stable/26.7.
    if (!preg_match($hasShell?'/^[a-z0-9._-]{1,32}$/iD':'/^[a-z0-9._-]{1,32}$/iD',$name)) {
        throw new RuntimeException('Username must contain 1–32 letters, digits, dot, underscore or hyphen.');
    }
}

function remote_user_update(
    callable $api,
    callable $backup,
    string $selectedName,
    string $uuid,
    string $newName,
    string $password,
    string $confirmation
): array {
    $old=remote_user_current($api,$selectedName);
    if (!hash_equals($old['uuid'],remote_user_uuid($uuid))) {
        throw new RuntimeException('The selected remote account changed. Refresh before editing.');
    }
    $rename=$newName!==$selectedName;
    $passwordChange=$password!=='';
    if (!$rename && !$passwordChange) throw new RuntimeException('No username or password change was provided.');
    if ($rename) {
        remote_user_validate_username($newName);
        if ($old['scope']!=='user') throw new RuntimeException('Only confirmed user-scope accounts may be renamed (system/unknown scope is protected).');
        if ($old['api_keys_present']) throw new RuntimeException('Renaming an account with API keys is blocked to protect existing integrations.');
        try {
            remote_user_find($api,$newName);
            throw new RuntimeException('The new username already exists on this firewall.');
        } catch (RuntimeException $e) {
            if ($e->getMessage()!=='Selected account not found uniquely on this firewall.') throw $e;
        }
    }
    if ($passwordChange) {
        if (strlen($password)<12 || strlen($password)>1024)
            throw new RuntimeException('Password must contain 12–1024 characters.');
        if (!hash_equals($password,$confirmation))
            throw new RuntimeException('Password confirmation does not match.');
    }
    $backup();
    // Narrow patch only. Never echo the password or expose the response payload.
    $patch=['name'=>$newName];
    if ($passwordChange) $patch['password']=$password;
    $saved=$api('auth/user/set/'.$uuid,'POST',['user'=>$patch]);
    unset($patch,$password,$confirmation);
    if (!in_array(strtolower((string)($saved['result']??'')),['saved','ok'],true)) {
        throw new RuntimeException('OPNsense did not acknowledge the account update. Check the firewall and pre-change backup.');
    }
    // Read back identity and scope only; password hashes cannot verify password login.
    try {
        $current=$api('auth/user/get/'.$uuid,'GET');
        if ((string)($current['user']['name']??'')!==$newName) {
            throw new RuntimeException('Updated username not confirmed.');
        }
    } catch (Throwable $e) {
        throw new RuntimeException('OPNsense accepted the update, but user identity verification failed. Check the firewall before another change.');
    }
    return ['name'=>$newName,'renamed'=>$rename,'password_update_accepted'=>$passwordChange];
}
