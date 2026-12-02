<?php
declare(strict_types=1);

$page = (string) file_get_contents(dirname(__DIR__) . '/app/wireguard_overview.php');

$checks = [
    ["function normalizedConnection(connection)", 'WireGuard overview must normalize connection direction.'],
    ["toLowerCase() === 'kryszon'", 'Kryszon must be treated as the primary firewall.'],
    ["function sortedConnections(connections)", 'WireGuard overview must sort managed connections.'],
    ["aPrimary - bPrimary", 'Kryszon connections must sort before all other pairs.'],
    ['class="wg-link-line"', 'WireGuard overview must show a simple visual link between firewalls.'],
    ['class="button secondary wg-state-action"', 'WireGuard state must be an actionable button in the compact row.'],
    ['>${escapeHtml(connection.status)}</button>', 'WireGuard state button must display enabled/disabled/partial directly.'],
    ['>Details ▸</button>', 'Details control must be visually obvious as a button.'],
    ["const actionHint = enable ? 'Click to enable' : 'Click to disable';", 'Action hint must explain what clicking the button does.'],
    ["const isPartial = connection.status === 'partial';", 'Partial state must be identified.'],
    ["left.firewall_name + ': ' + (leftEnabled ? 'enabled' : 'disabled')", 'Partial state tooltip must identify the left firewall status.'],
    ["right.firewall_name + ': ' + (rightEnabled ? 'enabled' : 'disabled')", 'Partial state tooltip must identify the right firewall status.'],
    ['class="wg-partial-detail"', 'Partial state must be visible without hovering.'],
    ['title="${escapeHtml(tooltip)}"', 'Action tooltip must be rendered on state button.'],
    ['aria-label="${escapeHtml(tooltip)}"', 'Screen reader label must describe state action.'],
    ['button.textContent = expanded ? \'Details ▸\' : \'Hide details ▾\';', 'Details button must expose its expanded state.'],
    ["connections.length + ' existing managed tunnel'", 'Summary must describe only existing managed tunnels.'],
    ["data.connections.filter(function(connection)", 'Overview must filter out non-existing/incomplete tunnel records.'],
    ["String(connection.local.client_uuid || '') !== ''", 'Existing tunnel filter must require the local managed peer.'],
    ["String(connection.remote.client_uuid || '') !== ''", 'Existing tunnel filter must require the remote managed peer.'],
];

foreach ($checks as [$needle,$message]) {
    if (!str_contains($page, $needle)) {
        fwrite(STDERR, "WireGuard overview check failed: {$message}\n");
        exit(1);
    }
}

foreach (['connectionStateClass','enabledCount + \' / \' + totalCount','class="wg-link-status"','Enable both sides</button>','Disable both sides</button>'] as $forbidden) {
    if (str_contains($page, $forbidden)) {
        fwrite(STDERR, "WireGuard overview check failed: old color/count summary remains: {$forbidden}\n");
        exit(1);
    }
}

fwrite(STDOUT, "WireGuard overview checks passed.\n");
