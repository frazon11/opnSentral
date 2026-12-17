<?php

declare(strict_types=1);
require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/dns_protection.php';
require_login();
$firewalls=db()->query('SELECT id,name FROM firewalls ORDER BY name,id')->fetchAll();
require __DIR__.'/inc/header.php';
?>
<div class="page-title management-page-title"><div><h1>DNS Protection</h1><p>Unbound DNS filtering across managed OPNsense firewalls.</p></div><button type="button" class="button secondary" id="dns-refresh">Refresh</button></div>
<link rel="stylesheet" href="/assets/dns-protection.css?v=1">
<div id="dns-protection" data-csrf="<?= h(csrf_token()) ?>" data-firewalls="<?= h(json_encode($firewalls,JSON_THROW_ON_ERROR)) ?>" data-catalog="<?= h(json_encode(dns_protection_catalog(),JSON_THROW_ON_ERROR)) ?>">
    <div id="dns-message" role="status" aria-live="polite"></div>
    <section class="card management-card dns-card">
        <h2>Fleet overview</h2>
        <p class="muted">Select firewalls for deployment. Click a firewall name to inspect its actual configuration. A loaded list is not proof of client enforcement.</p>
        <div class="dns-scroll"><table class="dns-table" id="dns-fleet"><thead><tr><th><input type="checkbox" id="dns-all" aria-label="Select all firewalls"></th><th>Firewall</th><th>Protection status</th><th>Policies enabled</th><th>List size</th><th>Queries</th><th>Blocked</th></tr></thead><tbody></tbody></table></div>
    </section>
    <section class="card management-card dns-card">
        <h2>Protection policies</h2>
        <p class="muted">Select categories to deploy to the selected firewalls. Existing matching lists are preserved, including disabled ones, source networks and exceptions. No duplicate policies are created for matching sources.</p>
        <div class="dns-scroll"><table class="dns-table" id="dns-catalog"><thead></thead><tbody></tbody></table></div>
        <label class="dns-label">Source networks for new policies (one address or CIDR per line; empty = all clients)<textarea id="dns-catalog-networks" rows="2" placeholder="192.168.10.0/24"></textarea></label>
        <div class="dns-actions"><button type="button" class="button" id="dns-catalog-preview">Preview deployment</button><button type="button" class="button secondary" id="dns-schedule-preview">Preview daily update at 01:20</button></div>
    </section>
    <section class="card management-card dns-card">
        <div class="dns-section-header"><h2>Firewall configuration</h2><label>Firewall <select id="dns-firewall" aria-label="Firewall"></select></label></div>
        <div id="dns-policy-content"><p class="muted">Select a firewall.</p></div>
        <div class="dns-actions"><button type="button" class="button secondary" id="dns-enable">Preview enable selected policies</button><button type="button" class="button secondary" id="dns-disable">Preview disable selected policies</button><button type="button" class="button secondary" id="dns-edit">Edit selected policy</button><button type="button" class="button secondary" id="dns-reload">Update blocklists now</button></div>
        <p class="muted">Disabling policies does not disable the Unbound DNS service. A policy containing multiple lists is enabled or disabled as a whole.</p>
        <details id="dns-custom-details"><summary>Add custom blocklist</summary><label class="dns-label">Description<input id="dns-custom-name" maxlength="255"></label><label class="dns-label">HTTPS URLs (one per line)<textarea id="dns-custom-urls" rows="3"></textarea></label><label class="dns-label">Source networks (empty = all clients)<textarea id="dns-custom-networks" rows="2"></textarea></label><button type="button" class="button" id="dns-custom-preview">Preview new policy</button></details>
        <details id="dns-edit-details" hidden><summary>Edit existing policy</summary><label class="dns-label">Description<input id="dns-edit-name" maxlength="255"></label><label class="dns-label">Source networks (empty = all clients)<textarea id="dns-edit-networks" rows="2"></textarea></label><button type="button" class="button" id="dns-edit-preview">Preview policy edit</button></details>
    </section>
    <section class="card management-card dns-card">
        <h2>Exceptions</h2>
        <p class="muted">Allowlist a domain in selected policies on the current firewall, or all existing policies on the selected firewalls. Existing entries are retained. Enter a domain, not a URL path.</p>
        <label class="dns-label">Domain<input id="dns-exception" placeholder="example.com"></label>
        <div class="dns-actions"><button type="button" class="button" id="dns-exception-add">Preview add exception</button><button type="button" class="button secondary" id="dns-exception-remove">Preview remove exception</button><button type="button" class="button secondary" id="dns-exception-fleet">Preview add to selected firewalls</button></div>
    </section>
    <section class="card management-card dns-card">
        <h2>DNS servers and update schedule</h2><p class="muted">Inspect the selected firewall. Quad9 changes are optional and are refused when a conflicting global DNS configuration exists.</p>
        <div id="dns-details"><p class="muted">Select a firewall.</p></div>
        <div class="dns-actions"><button type="button" class="button secondary" id="dns-quad9">Preview Quad9 DNS over TLS</button><button type="button" class="button secondary" id="dns-runtime">Preview reporting and cache flush</button><button type="button" class="button secondary" id="dns-details-refresh">Refresh DNS servers and schedule</button></div>
    </section>
    <section class="card management-card dns-card">
        <h2>Diagnostics</h2><p class="muted">OPNsense's blocklist tester evaluates a policy for a domain and optional client IP. It does not send an actual client DNS query or check its cache.</p>
        <div class="dns-inputs"><label class="dns-label">Domain<input id="dns-test-domain" placeholder="dns.google"></label><label class="dns-label">Client IP (optional)<input id="dns-test-source" placeholder="192.168.10.25"></label><button type="button" class="button" id="dns-test">Test blocklist</button></div>
        <div id="dns-test-result" aria-live="polite"></div>
        <p>From a Windows client, test the actual resolver and Quad9 transport:</p><pre>Resolve-DnsName -Name dns.google -DnsOnly
Resolve-DnsName -Name proto.on.quad9.net -Type TXT -DnsOnly</pre>
        <p class="muted">Use a domain known to be blocked by the applicable policy. Quad9 returns <code>dot</code> when queried using DNS over TLS. DNSBL filtering does not prevent every DNS bypass; no firewall rules are changed by this module.</p>
    </section>
    <section class="card management-card dns-card" id="dns-preview" hidden>
        <h2>Review changes</h2><p>Review every target and its exact changes. Applying writes a configuration backup first. Existing firewall rules, DHCP and domain-specific DNS forwarding are not modified.</p>
        <div id="dns-preview-content"></div><div class="dns-actions"><button type="button" class="button" id="dns-apply" disabled>Apply reviewed changes</button><button type="button" class="button secondary" id="dns-cancel">Cancel</button></div>
    </section>
</div>
<script src="/assets/dns-protection.js?v=1" defer></script>
<?php require __DIR__.'/inc/footer.php'; ?>
