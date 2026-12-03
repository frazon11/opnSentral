<?php
declare(strict_types=1);

/** Read-only, allowlisted parsing of the legacy OPNsense ntpd configuration. */
function network_time_text(SimpleXMLElement $parent, string $key): string
{
    return isset($parent->{$key}) ? trim((string)$parent->{$key}) : '';
}

function network_time_list(string $value, string $separator = '/\\s+/'): array
{
    return array_values(array_unique(array_filter(
        preg_split($separator, trim($value)) ?: [],
        static fn(string $item): bool => $item !== ''
    )));
}

function network_time_flag(SimpleXMLElement $parent, string $key): bool
{
    // OPNsense stores a mix of presence and explicit 1/0 flags.
    if (!isset($parent->{$key})) return false;
    $value = strtolower(trim((string)$parent->{$key}));
    return !in_array($value, ['0','false','no','off'], true);
}

function network_time_parse(string $xmlString): array
{
    $previous = libxml_use_internal_errors(true);
    try {
        $xml = simplexml_load_string($xmlString, SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);
    } finally {
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
    }
    if (!$xml instanceof SimpleXMLElement || strcasecmp($xml->getName(), 'opnsense') !== 0) {
        throw new RuntimeException('Invalid OPNsense configuration XML.');
    }
    $ntpd = $xml->ntpd;
    $system = $xml->system;
    if (!$ntpd instanceof SimpleXMLElement || !$system instanceof SimpleXMLElement) {
        throw new RuntimeException('NTP or system configuration is missing.');
    }
    $timeServers = network_time_list(network_time_text($system, 'timeservers'));
    $prefer = network_time_list(network_time_text($ntpd, 'prefer'));
    $iburst = network_time_list(network_time_text($ntpd, 'iburst'));
    $pool = network_time_list(network_time_text($ntpd, 'ispool'));
    $noselect = network_time_list(network_time_text($ntpd, 'noselect'));
    $servers = [];
    foreach ($timeServers as $host) {
        $servers[] = [
            'host' => $host,
            'prefer' => in_array($host, $prefer, true),
            'pool' => in_array($host, $pool, true) || str_ends_with($host, '.pool.ntp.org'),
            'iburst' => in_array($host, $iburst, true),
            'do_not_use' => in_array($host, $noselect, true),
        ];
    }
    $flags = [
        'clientmode' => 'Client mode (quit after synchronisation)',
        'statsgraph' => 'NTP graphs',
        'logpeer' => 'Peer syslog messages',
        'logsys' => 'System syslog messages',
        'clockstats' => 'Reference clock statistics',
        'loopstats' => 'Clock discipline statistics',
        'peerstats' => 'Peer statistics',
        'kod' => "Kiss-o'-death packets",
        'limited' => 'Rate limiting',
        'nomodify' => 'Deny run-time modifications',
        'query' => 'Allow ntpq/ntpdc queries',
        'noserve' => 'Disable service except queries',
        'nopeer' => 'Deny peer association',
        'notrap' => 'Deny control-message traps',
    ];
    // These five keys are inverted in OPNsense's legacy NTP form:
    // a checked UI option corresponds to an absent stored flag.
    $inverted = ['kod','limited','nomodify','nopeer','notrap'];
    $options = [];
    foreach ($flags as $key => $label) {
        $stored = network_time_flag($ntpd, $key);
        $options[] = ['name'=>$label,
            'value'=>in_array($key,$inverted,true) ? !$stored : $stored];
    }
    $interfaces = network_time_list(network_time_text($ntpd, 'interface'), '/\\s*,\\s*/');
    return [
        'timezone' => network_time_text($system, 'timezone') ?: 'Not explicitly configured',
        'ntp_configured' => count($servers) > 0,
        'servers' => $servers,
        'interfaces' => $interfaces,
        'orphan' => network_time_text($ntpd, 'orphan'),
        'maxclock' => network_time_text($ntpd, 'maxclock'),
        'options' => $options,
        'custom_options_present' => network_time_text($ntpd, 'custom_options') !== '',
        'leap_file_present' => network_time_text($ntpd, 'leapsec') !== '',
    ];
}
