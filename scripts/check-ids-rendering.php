<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$path = $root . '/app/intrusion_detection.php';
$content = file_get_contents($path);
$data = file_get_contents($root . '/app/intrusion_detection_data.php');
$action = file_get_contents($root . '/app/intrusion_detection_action.php');
if (!is_string($content) || !is_string($data) || !is_string($action)) {
    fwrite(STDERR, "Could not read IDS page.\n");
    exit(1);
}

$required = [
    "function isDocumentationColumn(column)",
    "function isDocumentationUrlColumn(column)",
    "function safeHttpUrl(value)",
    "function renderCell(column,value)",
    "if(hasDocumentationUrl&&isDocumentationColumn(key)) return;",
    "return '<a href=\"'+esc(url)+'\" target=\"_blank\" rel=\"noopener noreferrer\">Open documentation</a>';",
    "columns.map(c=>'<td>'+renderCell(c,row[c])+'</td>')",
    "function renderAdministration(data,firewalls)",
    "Default IDS profile",
    "action:'set_default_profile'",
    "Reapply default",
    "class=\"button secondary ids-state-action\"",
    "action:'set_enabled'",
    "action','set_settings'",
    "class=\"button secondary ids-edit-action\"",
    "class=\"ids-edit-interfaces\"",
    "class=\"ids-edit-homenet\"",
    "class=\"ids-edit-profile\"",
    "__lan_network or comma-separated IP/CIDR networks",
    "opt.selected===true",
    "/intrusion_detection_action.php",
];

foreach ($required as $needle) {
    if (!str_contains($content, $needle)) {
        fwrite(STDERR, "IDS rendering regression: missing contract: {$needle}\n");
        exit(1);
    }
}

$forbidden = [
    "columns.map(c=>'<td>'+esc(display(row[c]))+'</td>')",
];

$contracts = [
    [$data, "'ids_enabled'=>null", 'IDS data must expose normalized enabled state.'],
    [$data, "'ids_mode'=>'',", 'IDS data must expose normalized mode.'],
    [$data, "'ids_promisc'=>null", 'IDS data must expose promiscuous-mode state.'],
    [$data, "'ids_homenet'=>'',", 'IDS data must expose home networks.'],
    [$data, "'ids_detection_profile'=>'',", 'IDS data must expose detection profile.'],
    [$data, "function ids_interface_options", 'IDS data must derive logical interface choices from the IDS model.'],
    [$data, 'ids_interface_options($general[\'interfaces\'] ?? [])', 'IDS data must use IDS model interface options instead of physical device names.'],
    [$action, "require_configuration_unlocked();", 'IDS write action must require configuration unlock.'],
    [$action, "backup_before_change(", 'IDS state change must create a backup.'],
    [$action, "'ids/settings/set'", 'IDS action must use the official IDS settings endpoint.'],
    [$action, "'ids/service/reconfigure'", 'IDS action must reconfigure IDS after a change.'],
    [$action, "'ids/settings/get'", 'IDS action must verify state after applying.'],
    [$action, "['pcap','netmap','divert']", 'IDS action must restrict mode to OPNsense supported modes.'],
    [$action, 'ids_action_interface_keys($general[\'interfaces\'] ?? [])', 'IDS action must validate against logical IDS interface choices.'],
    [$action, "preg_match('/^__[A-Za-z0-9_]+$/',\$part)===1", 'IDS action must accept OPNsense HOME_NET macros such as __lan_network.'],
    [$action, "ids_action_normalize_homenet", 'IDS action must validate home networks.'],
    [$action, '\'detect\'=>[\'Profile\'=>$profile]', 'IDS action must write detection profile through the official model.'],
    [$action, "Verification failed: OPNsense did not confirm the requested IDS settings.", 'IDS settings changes must use read-back verification.'],
];

foreach ($contracts as [$source,$needle,$message]) {
    if (!str_contains($source,$needle)) {
        fwrite(STDERR, "IDS rendering regression: {$message}\n");
        exit(1);
    }
}

if (str_contains($action, "'interfaces'=>\$interfaces")) {
    fwrite(STDERR, "IDS rendering regression: InterfaceField Multiple must not be sent as a JSON array.\n");
    exit(1);
}

if (str_contains($content, "columnFilters[enabledColumn]='enabled'")) {
    fwrite(STDERR, "IDS rendering regression: administration must not hide disabled firewalls by default.\n");
    exit(1);
}

foreach ($forbidden as $needle) {
    if (str_contains($content, $needle)) {
        fwrite(STDERR, "IDS rendering regression: raw generic cell renderer returned.\n");
        exit(1);
    }
}

fwrite(STDOUT, "IDS rendering checks passed.\n");

require __DIR__ . "/check-ids-default.php";
