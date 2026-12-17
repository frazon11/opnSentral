<?php

declare(strict_types=1);

/** Group existing DNS Protection features using the corresponding native OPNsense menus. */
function dns_protection_menu(): array
{
    return [
        'DNS Protection'=>['overview'=>'Overview'],
        'Unbound DNS'=>[
            'general'=>'General',
            'blocklists'=>'Blocklists',
            'forward'=>'Query Forwarding',
            'dot'=>'DNS over TLS',
        ],
        'System / Settings'=>['cron'=>'Cron'],
        'Reporting'=>['reporting'=>'Unbound DNS'],
    ];
}

function dns_protection_view(mixed $requested): string
{
    if (!is_string($requested)) return 'overview';
    if ($requested==='tester') return $requested; // Native tab within Blocklists.
    foreach (dns_protection_menu() as $items) if (isset($items[$requested])) return $requested;
    return 'overview';
}

function dns_protection_menu_active(string $current, string $item): bool
{
    return $current===$item || ($current==='tester' && $item==='blocklists');
}

function dns_protection_view_title(string $view): string
{
    if ($view==='tester') return 'Blocklists: Tester';
    foreach (dns_protection_menu() as $group=>$items) if (isset($items[$view])) return $group.': '.$items[$view];
    return 'DNS Protection: Overview';
}
