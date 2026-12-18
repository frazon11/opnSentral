<?php

declare(strict_types=1);

/** DNSBL catalog: each item is a separate URL, serialized as OPNsense CSV. */
function dns_protection_catalog(): array
{
    $mirror = 'https://hagezi-mirror.dnsbunker.org/wildcard/';
    $cdn = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/';
    return [
        'pro' => ['label'=>'Advertising, tracking and malicious domains', 'url'=>$mirror.'pro.txt', 'types'=>['hgz003'], 'default'=>true],
        'threats' => ['label'=>'Threat intelligence (Medium): malware, phishing and scams', 'url'=>$mirror.'tif.medium.txt', 'types'=>['hgz012'], 'default'=>true],
        'doh' => ['label'=>'Encrypted DNS bypass', 'url'=>$cdn.'doh.txt', 'types'=>[], 'default'=>true],
        'gambling' => ['label'=>'Gambling (Mini)', 'url'=>$cdn.'gambling.mini.txt', 'types'=>['hgz021'], 'default'=>false],
        'piracy' => ['label'=>'Anti-piracy', 'url'=>$cdn.'anti.piracy.txt', 'types'=>['hgz018'], 'default'=>false],
        'nsfw' => ['label'=>'Adult content (NSFW)', 'url'=>$cdn.'nsfw.txt', 'types'=>[], 'default'=>false],
        'social' => ['label'=>'Social networks', 'url'=>$cdn.'social.txt', 'types'=>['hgz022'], 'default'=>false],
        'bypass' => ['label'=>'DNS / VPN / Tor / proxy bypass (restrictive)', 'url'=>$cdn.'doh-vpn-proxy-bypass.txt', 'types'=>['hgz014'], 'default'=>false],
        'dyndns' => ['label'=>'Dynamic DNS (may disrupt remote access)', 'url'=>$cdn.'dyndns.txt', 'types'=>['hgz016'], 'default'=>false],
    ];
}

function dns_protection_list(mixed $value): array
{
    if (is_array($value)) {
        $parts = [];
        foreach ($value as $key=>$item) {
            if (is_array($item) && !empty($item['selected'])) $parts[] = (string)$key;
            elseif (is_scalar($item) && is_int($key)) $parts[] = (string)$item;
        }
    } else {
        $parts = explode(',', (string)$value);
    }
    return array_values(array_unique(array_filter(array_map('trim', $parts), static fn($v)=>$v!=='')));
}

function dns_protection_enabled(mixed $value): bool
{
    return in_array($value, [true, 1, '1'], true);
}

function dns_protection_uuid(string $uuid): string
{
    if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD', $uuid)) {
        throw new RuntimeException('Invalid policy identifier.');
    }
    return $uuid;
}

/** Canonicalize only known HaGeZi wildcard mirrors, never arbitrary URLs. */
function dns_protection_url_key(string $url): string
{
    if (preg_match('~^https://(?:hagezi-mirror\\.dnsbunker\\.org/|cdn\\.jsdelivr\\.net/gh/hagezi/dns-blocklists@(?:latest|main)/|raw\\.githubusercontent\\.com/hagezi/dns-blocklists/(?:main|refs/heads/main)/)wildcard/([a-z0-9.-]+\\.txt)$~iD', $url, $m)) {
        return 'hagezi:'.strtolower($m[1]);
    }
    return $url;
}

function dns_protection_urls(string $input): array
{
    // Newline separated or comma separated, NOT whitespace separated.
    $urls = array_values(array_unique(array_filter(array_map('trim', preg_split('/[\r\n,]+/', $input) ?: []), static fn($v)=>$v!=='')));
    foreach ($urls as $url) {
        if (preg_match('/\s/', $url) || !str_starts_with($url, 'https://') || filter_var($url, FILTER_VALIDATE_URL) === false) {
            throw new RuntimeException('Enter one valid HTTPS blocklist URL per line.');
        }
        $host = parse_url($url, PHP_URL_HOST);
        if (!$host || parse_url($url, PHP_URL_USER) !== null || parse_url($url, PHP_URL_PASS) !== null) {
            throw new RuntimeException('Blocklist URLs must not contain credentials.');
        }
    }
    return $urls;
}

function dns_protection_domain(string $value): string
{
    $domain = strtolower(rtrim(trim($value), '.'));
    if (strlen($domain)>253 || !str_contains($domain, '.') || filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false || filter_var($domain, FILTER_VALIDATE_IP)) {
        throw new RuntimeException('Enter a DNS domain, not a URL, IP address or wildcard (use ASCII/Punycode).');
    }
    return $domain;
}

function dns_protection_networks(string $value): array
{
    $nets = array_values(array_unique(array_filter(array_map('trim', preg_split('/[\r\n,]+/', $value) ?: []), static fn($v)=>$v!=='')));
    foreach ($nets as $net) {
        $parts = explode('/', $net);
        $ip = filter_var($parts[0], FILTER_VALIDATE_IP);
        if (!$ip || count($parts)>2) throw new RuntimeException('Invalid source network: '.$net);
        if (count($parts)===2) {
            $bytes=inet_pton($ip); $bits=strlen($bytes)*8;
            if (!ctype_digit($parts[1]) || (int)$parts[1]>$bits) throw new RuntimeException('Invalid prefix: '.$net);
            for ($i=(int)$parts[1];$i<$bits;$i++) {
                if (ord($bytes[intdiv($i,8)]) & (1 << (7-($i%8)))) throw new RuntimeException('Source network has host bits set: '.$net);
            }
        }
    }
    return $nets;
}

/** Overview controller returns the raw UUID-keyed configuration, not display labels. */
function dns_protection_policies(callable $api): array
{
    $rows = $api('unbound/overview/get_policies');
    foreach ($rows as $uuid=>$row) {
        dns_protection_uuid((string)$uuid);
        if (!is_array($row) || !array_key_exists('enabled',$row) || !array_key_exists('lists',$row) || !array_key_exists('allowlists',$row)) {
            throw new RuntimeException('Unsupported Unbound blocklist response; nothing will be changed.');
        }
    }
    ksort($rows);
    return $rows;
}

function dns_protection_matches(array $policies, array $item): array
{
    $matches=[];
    foreach ($policies as $uuid=>$policy) {
        $keys = array_map('dns_protection_url_key', dns_protection_list($policy['lists']??''));
        $types = dns_protection_list($policy['type']??'');
        if (in_array(dns_protection_url_key($item['url']), $keys, true) || array_intersect($types, $item['types'])) $matches[]=$uuid;
    }
    return $matches;
}

function dns_protection_inventory(callable $api, bool $includeReporting = false): array
{
    $policies=dns_protection_policies($api);
    $status=$api('unbound/service/status');
    // Reporting counters are OPTIONAL diagnostics, not DNSBL runtime evidence.
    // The fleet overview never queries reporting or derives blocklist state from it.
    $totals=null; $reportError=null;
    if ($includeReporting) {
        try {
            $report=$api('unbound/overview/totals/10');
            if (!isset($report['total'],$report['blocklist_size'],$report['blocked']['total'],$report['resolved']['total'])) {
                throw new RuntimeException('Unbound reporting data unavailable.');
            }
            $totals=['total'=>$report['total'],'size'=>$report['blocklist_size'],'blocked'=>$report['blocked']['total'],'resolved'=>$report['resolved']['total']];
        } catch (Throwable $e) { $reportError=$e->getMessage(); }
    }
    $categories=[];
    foreach (dns_protection_catalog() as $key=>$item) {
        $matches=dns_protection_matches($policies,$item);
        $categories[$key]=['matches'=>$matches,'enabled'=>count(array_filter($matches,static fn($uuid)=>dns_protection_enabled($policies[$uuid]['enabled'])))];
    }
    $enabled=count(array_filter($policies,static fn($row)=>dns_protection_enabled($row['enabled'])));
    $service=(string)($status['status']??'unknown');
    // Service + saved configuration are known. Loaded lists and actual
    // DNSBL behaviour are NOT proven until a deliberate domain test.
    $protection=$service!=='running'?'Unbound: '.$service
        : ($enabled===0?'Unbound running · no enabled DNSBL policies'
        : 'Unbound running · DNSBL configured · blocking not tested');
    return compact('policies','categories','enabled','service','protection','totals','reportError');
}

/** No writes: immutable plan based on the observed configuration. */
function dns_protection_plan(array $policies, array $request): array
{
    $action=(string)($request['operation']??''); $changes=[]; $notes=[];
    $newPolicy=static function(string $description, array $urls, array $networks, array $allowlists=[]): array {
        return ['enabled'=>'1','description'=>$description,'lists'=>implode(',',$urls),'source_nets'=>implode(',',$networks),'allowlists'=>implode(',',$allowlists),'nxdomain'=>'1'];
    };
    if ($action==='catalog') {
        $selected=$request['categories']??[];
        if (!is_array($selected) || !$selected) throw new RuntimeException('Select at least one category.');
        $catalog=dns_protection_catalog();
        $networks=dns_protection_networks((string)($request['networks']??''));
        foreach (array_unique($selected) as $key) {
            if (!is_string($key) || !isset($catalog[$key])) throw new RuntimeException('Unknown category.');
            $item=$catalog[$key]; $matches=dns_protection_matches($policies,$item);
            if ($matches) {
                $notes[]=$item['label'].': already configured; existing policy, scope, exceptions and state preserved.';
                continue;
            }
            // Avoid silently shadowing previously configured exceptions. New policies inherit existing
            // allowlist entries from all-client and identical-scope policies; existing policies remain unmodified. Do NOT propagate
            // exceptions from unrelated client scopes automatically.
            $exceptions=[];
            foreach ($policies as $row) {
                if (!dns_protection_enabled($row['enabled'])) continue;
                $scope=dns_protection_list($row['source_nets']??'');
                $a=$scope;$b=$networks;sort($a);sort($b);
                if ($scope!==[] && $a!==$b) {
                    if (dns_protection_list($row['allowlists']??'')) $notes[]='A differently scoped policy has exceptions; review them before adding '.$item['label'].'. They are not automatically broadened.';
                    continue;
                }
                $exceptions=array_merge($exceptions,dns_protection_list($row['allowlists']??''));
            }
            $description='opnSentral DNS · '.$item['label'];
            $changes[]=['kind'=>'add','before'=>null,'after'=>$newPolicy($description,[$item['url']],$networks,array_values(array_unique($exceptions)))];
        }
    } elseif ($action==='custom') {
        $description=trim((string)($request['description']??''));
        if ($description==='' || strlen($description)>255) throw new RuntimeException('Enter a description (max. 255 bytes).');
        $urls=dns_protection_urls((string)($request['urls']??''));
        if (!$urls) throw new RuntimeException('At least one URL is required.');
        $existing=[];
        foreach ($policies as $row) foreach (dns_protection_list($row['lists']??'') as $url) $existing[]=dns_protection_url_key($url);
        foreach ($urls as $url) if (in_array(dns_protection_url_key($url),$existing,true)) throw new RuntimeException('URL is already configured: '.$url);
        $changes[]=['kind'=>'add','before'=>null,'after'=>$newPolicy($description,$urls,dns_protection_networks((string)($request['networks']??'')))];
    } elseif (in_array($action,['toggle','exception','remove_exception','edit'],true)) {
        $targets=$request['targets']??[];
        if (!is_array($targets) || !$targets) {
            if ($action==='exception' && ($request['all']??false)===true && !$policies) return ['snapshot'=>hash('sha256',json_encode($policies,JSON_THROW_ON_ERROR)), 'changes'=>[], 'notes'=>['No policies exist on this firewall.']];
            throw new RuntimeException('Select at least one policy.');
        }
        foreach (array_unique($targets) as $uuid) {
            $uuid=dns_protection_uuid((string)$uuid);
            if (!isset($policies[$uuid])) throw new RuntimeException('Policy disappeared; refresh first.');
            $before=$policies[$uuid]; $patch=[];
            if ($action==='toggle') {
                $enabled=$request['enabled']??null;
                if (!in_array($enabled,['0','1'],true)) throw new RuntimeException('Invalid enabled state.');
                if (dns_protection_enabled($before['enabled'])===($enabled==='1')) continue;
                $patch=['enabled'=>$enabled];
            } elseif ($action==='edit') {
                if (count($targets)!==1) throw new RuntimeException('Edit exactly one policy.');
                $description=trim((string)($request['description']??''));
                if ($description==='' || strlen($description)>255) throw new RuntimeException('Enter a description (max. 255 bytes).');
                $patch=['description'=>$description,'source_nets'=>implode(',',dns_protection_networks((string)($request['networks']??'')))];
                // Existing URL entries and built-in lists are untouched by this edit.
            } else {
                $domain=dns_protection_domain((string)($request['domain']??''));
                $old=dns_protection_list($before['allowlists']);
                $new=$action==='exception'?array_unique(array_merge($old,[$domain])):array_filter($old,static fn($v)=>strcasecmp($v,$domain)!==0);
                $new=array_values($new);
                if ($new===$old) continue;
                $patch=['allowlists'=>implode(',',$new)];
            }
            $changes[]=['kind'=>'set','uuid'=>$uuid,'before'=>$before,'after'=>$patch];
        }
    } else throw new RuntimeException('Unsupported DNS Protection action.');
    return ['snapshot'=>hash('sha256',json_encode($policies,JSON_THROW_ON_ERROR)), 'changes'=>$changes,'notes'=>$notes];
}

function dns_protection_saved(array $response): void
{
    if (($response['result']??null)!=='saved' || !empty($response['validations'])) {
        throw new RuntimeException('OPNsense rejected the configuration: '.json_encode($response,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR));
    }
}

function dns_protection_apply(callable $api, array $plan, callable $backup): array
{
    $current=dns_protection_policies($api);
    if (!hash_equals($plan['snapshot'], hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)))) throw new RuntimeException('Configuration changed after preview; create a new preview.');
    if (!$plan['changes']) return ['saved'=>0,'message'=>'No changes required.'];
    $backup();
    if (!hash_equals($plan['snapshot'],hash('sha256',json_encode(dns_protection_policies($api),JSON_THROW_ON_ERROR)))) throw new RuntimeException('Configuration changed during backup; create a new preview.');
    $saved=0;
    try {
        foreach ($plan['changes'] as $change) {
            $path=$change['kind']==='add'?'unbound/settings/add_dnsbl':'unbound/settings/set_dnsbl/'.dns_protection_uuid($change['uuid']);
            $response=$api($path,'POST',['blocklist'=>$change['after']]);
            dns_protection_saved($response);
            $saved++;
            $uuid=$change['kind']==='add'?dns_protection_uuid((string)($response['uuid']??'')):$change['uuid'];
            $actual=dns_protection_policies($api)[$uuid]??null;
            if (!is_array($actual)) throw new RuntimeException('Saved policy could not be read back.');
            foreach ($change['after'] as $field=>$value) {
                if (in_array($field,['lists','allowlists','source_nets'],true)) {
                    $expected=dns_protection_list($value);$observed=dns_protection_list($actual[$field]??'');sort($expected);sort($observed);
                    if ($expected!==$observed) throw new RuntimeException('Read-back mismatch: '.$field);
                } elseif ((string)($actual[$field]??'')!==$value) throw new RuntimeException('Read-back mismatch: '.$field);
            }
        }
        $reload=$api('unbound/service/dnsbl','POST',[],180);
        // A successful configd invocation does not prove downloads or per-client enforcement.
        if (strtoupper(trim((string)($reload['status']??'')))!=='OK') throw new RuntimeException('DNSBL reload response: '.json_encode($reload,JSON_THROW_ON_ERROR));
    } catch (Throwable $e) {
        throw new RuntimeException($saved.' policy changes acknowledged before error. Configuration may be partially saved; inspect live state and the pre-change backup. '.$e->getMessage());
    }
    return ['saved'=>$saved,'message'=>'Configuration saved and DNSBL reload acknowledged. Verify downloads and client DNS separately.'];
}

function dns_protection_grid(callable $api, string $path): array
{
    $result=$api($path,'POST',['current'=>1,'rowCount'=>-1,'searchPhrase'=>'']);
    if (!isset($result['rows'],$result['total']) || !is_array($result['rows']) || (int)$result['total']!==count($result['rows'])) throw new RuntimeException('Incomplete API inventory: '.$path);
    $rows=[];
    foreach ($result['rows'] as $row) {
        $uuid=dns_protection_uuid((string)($row['uuid']??''));
        $rows[$uuid]=$row;
    }
    ksort($rows);
    return $rows;
}

function dns_protection_schedule(callable $api): array
{
    $jobs=[];
    foreach (dns_protection_grid($api,'cron/settings/search_jobs') as $uuid=>$row) {
        $job=$api('cron/settings/get_job/'.$uuid)['job']??null;
        if (!is_array($job) || !array_key_exists('command',$job)) throw new RuntimeException('Cannot inspect cron command.');
        if (in_array('unbound dnsbl',dns_protection_list($job['command']),true)) {
            $job['command']='unbound dnsbl'; $jobs[$uuid]=$job;
        }
    }
    return $jobs;
}

function dns_protection_servers(callable $api): array
{
    $settings=$api('unbound/settings/get')['unbound']??null;
    if (!is_array($settings) || !isset($settings['forwarding']['enabled'],$settings['general']['enabled'])) throw new RuntimeException('Unbound settings unavailable.');
    return [
        'system_nameservers'=>dns_protection_enabled($settings['forwarding']['enabled']),
        'unbound_enabled'=>dns_protection_enabled($settings['general']['enabled']),
        'cacheflush'=>dns_protection_enabled($settings['general']['cacheflush']??false),
        'reporting'=>dns_protection_enabled($settings['general']['stats']??false),
        'forward'=>dns_protection_grid($api,'unbound/settings/search_forward'),
        'dot'=>dns_protection_grid($api,'unbound/settings/search_dot'),
    ];
}

function dns_protection_schedule_plan(callable $api): array
{
    $current=dns_protection_schedule($api);
    $changes=[]; $notes=[];
    if ($current) $notes[]='A DNSBL update job already exists. Its schedule and enabled state will not be overwritten.';
    else {
        $template=$api('cron/settings/get_job')['job']??[];
        if (!isset($template['command']['unbound dnsbl'])) throw new RuntimeException('This firewall does not advertise Update Unbound DNSBLs.');
        $changes[]=['kind'=>'cron','before'=>null,'after'=>['enabled'=>'1','origin'=>'cron','minutes'=>'20','hours'=>'1','days'=>'*','months'=>'*','weekdays'=>'*','who'=>'root','command'=>'unbound dnsbl','parameters'=>'','description'=>'Update DNS Protection Blocklists']];
    }
    return ['snapshot'=>hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)), 'changes'=>$changes,'notes'=>$notes,'scope'=>'schedule'];
}

function dns_protection_apply_schedule(callable $api,array $plan,callable $backup): array
{
    $current=dns_protection_schedule($api);
    if (!hash_equals($plan['snapshot'],hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)))) throw new RuntimeException('Cron jobs changed after preview; create a new preview.');
    if (!$plan['changes']) return ['saved'=>0,'message'=>'No changes required.'];
    $backup();
    dns_protection_saved($api('cron/settings/add_job','POST',['job'=>$plan['changes'][0]['after']]));
    $response=$api('cron/service/reconfigure','POST',[]);
    if (strtolower(trim((string)($response['status']??'')))!=='ok') throw new RuntimeException('Update job saved, but cron reconfigure was not acknowledged. Inspect the live job and backup.');
    return ['saved'=>1,'message'=>'Daily 01:20 DNSBL update job saved; cron reconfigure acknowledged.'];
}

function dns_protection_quad9_plan(callable $api): array
{
    $current=dns_protection_servers($api); $changes=[]; $notes=[];
    if (!$current['unbound_enabled']) throw new RuntimeException('Unbound is disabled; enable it deliberately outside this operation.');
    if ($current['system_nameservers']) throw new RuntimeException('System nameservers are enabled. Existing global DNS routing is preserved.');
    $existing=[];
    foreach (['forward','dot'] as $type) foreach ($current[$type] as $row) {
        $domain=trim((string)($row['domain']??''));
        if ($domain!=='' && $domain!=='.') continue;
        if ($type!=='dot' || !in_array((string)($row['server']??''),['9.9.9.9','149.112.112.112'],true) || (string)($row['port']??'')!=='853' || (string)($row['verify']??'')!=='dns.quad9.net' || !dns_protection_enabled($row['enabled']??false)) {
            throw new RuntimeException('Existing catch-all DNS forwarding/DoT configuration differs. No automatic replacement.');
        }
        $existing[]=(string)$row['server'];
    }
    foreach (['9.9.9.9','149.112.112.112'] as $server) {
        if (in_array($server,$existing,true)) continue;
        $changes[]=['kind'=>'dot','before'=>null,'after'=>['enabled'=>'1','domain'=>'','server'=>$server,'port'=>'853','verify'=>'dns.quad9.net','description'=>'opnSentral DNS · Quad9']];
    }
    $notes[]='Domain-specific forwards are preserved. Applying changes restarts Unbound and may briefly interrupt DNS.';
    return ['snapshot'=>hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)), 'changes'=>$changes,'notes'=>$notes,'scope'=>'quad9'];
}

function dns_protection_apply_quad9(callable $api,array $plan,callable $backup): array
{
    $current=dns_protection_servers($api);
    if (!hash_equals($plan['snapshot'],hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)))) throw new RuntimeException('DNS servers changed after preview; create a new preview.');
    if (!$plan['changes']) return ['saved'=>0,'message'=>'No changes required.'];
    $backup(); $saved=0;
    try {
        foreach ($plan['changes'] as $change) {
            dns_protection_saved($api('unbound/settings/add_dot','POST',['dot'=>$change['after']])); $saved++;
        }
        $response=$api('unbound/service/reconfigure','POST',[],120);
        if (strtolower(trim((string)($response['status']??'')))!=='ok') throw new RuntimeException('Unbound reconfigure not acknowledged.');
    } catch (Throwable $e) { throw new RuntimeException($saved.' DoT entries acknowledged before error. Inspect live state and backup. '.$e->getMessage()); }
    return ['saved'=>$saved,'message'=>'Quad9 configuration saved; Unbound reconfigure acknowledged. Confirm DoT with proto.on.quad9.net from a client.'];
}

function dns_protection_runtime_settings(callable $api): array
{
    $settings=$api('unbound/settings/get')['unbound']['general']??null;
    if (!is_array($settings) || !isset($settings['enabled'],$settings['stats'],$settings['cacheflush'])) throw new RuntimeException('This Unbound version does not expose the required general settings.');
    return array_intersect_key($settings,array_flip(['enabled','stats','cacheflush']));
}

function dns_protection_runtime_plan(callable $api): array
{
    $current=dns_protection_runtime_settings($api);
    if (!dns_protection_enabled($current['enabled'])) throw new RuntimeException('Unbound is disabled; it will not be enabled automatically.');
    $patch=[];foreach (['stats','cacheflush'] as $field) if (!dns_protection_enabled($current[$field])) $patch[$field]='1';
    return ['snapshot'=>hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)), 'changes'=>$patch?[['kind'=>'general','before'=>$current,'after'=>$patch]]:[], 'notes'=>['Enables DNS reporting and flush DNS cache during reload. Applying restarts Unbound and may briefly interrupt DNS.'], 'scope'=>'runtime'];
}

function dns_protection_apply_runtime(callable $api,array $plan,callable $backup): array
{
    $current=dns_protection_runtime_settings($api);
    if (!hash_equals($plan['snapshot'],hash('sha256',json_encode($current,JSON_THROW_ON_ERROR)))) throw new RuntimeException('Unbound settings changed after preview; create a new preview.');
    if (!$plan['changes']) return ['saved'=>0,'message'=>'No changes required.'];
    $backup();
    dns_protection_saved($api('unbound/settings/set','POST',['unbound'=>['general'=>$plan['changes'][0]['after']]]));
    $response=$api('unbound/service/reconfigure','POST',[],120);
    if (strtolower(trim((string)($response['status']??'')))!=='ok') throw new RuntimeException('General settings saved, but Unbound reconfigure was not acknowledged. Inspect live state and backup.');
    return ['saved'=>1,'message'=>'DNS reporting/cache settings saved; Unbound reconfigure acknowledged.'];
}
