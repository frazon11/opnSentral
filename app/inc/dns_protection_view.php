<?php
/** $view is validated by dns_protection_view(); $firewalls contains id/name only. */
$showFirewall=!in_array($view,['overview','reporting'],true);
$bulkTargets=in_array($view,['blocklists','cron'],true);
?>
<div class="page-title management-page-title"><div><h1><?= h(dns_protection_view_title($view)) ?></h1><p>Unbound DNS protection across managed OPNsense firewalls.</p></div><div class="dns-toolbar"><?php if ($showFirewall): ?><label>Firewall <select id="dns-firewall" aria-label="Firewall"></select></label><?php endif; ?><button type="button" class="button secondary" id="dns-refresh">Refresh</button></div></div>
<link rel="stylesheet" href="/assets/dns-protection.css?v=5">
<div id="dns-protection" data-view="<?= h($view) ?>" data-csrf="<?= h(csrf_token()) ?>" data-firewalls="<?= h(json_encode($firewalls,JSON_THROW_ON_ERROR)) ?>" data-catalog="<?= h(json_encode(dns_protection_catalog(),JSON_THROW_ON_ERROR)) ?>">
    <div id="dns-message" role="status" aria-live="polite"></div>
    <?php if (in_array($view,['blocklists','tester'],true)): ?>
        <nav class="dns-tabs" aria-label="Blocklists views">
            <a href="/dns_protection.php?view=blocklists" <?= $view==='blocklists'?'aria-current="page"':'' ?>>Blocklists</a>
            <a href="/dns_protection.php?view=tester" <?= $view==='tester'?'aria-current="page"':'' ?>>Tester</a>
        </nav>
    <?php endif; ?>
    <?php if ($view==='overview'): ?>
        <section class="card management-card dns-card">
            <h2>Fleet overview</h2>
            <p class="muted">Configuration status comes from the running Unbound service and saved policies. It does not prove DNS blocking or client DNS routing. Reporting counters are not used to determine protection status.</p>
            <div class="dns-scroll"><table class="dns-table" id="dns-fleet"><thead><tr><th>Firewall</th><th>Verified configuration</th><th>Policies enabled</th><th>DNSBL test result</th><th>Details / reason</th></tr></thead><tbody></tbody></table></div>
            <div class="dns-actions">
              <label class="dns-label" for="dns-fleet-test-domain">Test domain (must be known to occur in an active blocklist for a meaningful Block test)
                <input id="dns-fleet-test-domain" type="text" inputmode="url" autocomplete="off" placeholder="blocked.example">
              </label>
              <label class="dns-label" for="dns-fleet-test-source">Source client IP (optional; must be meaningful for each firewall)
                <input id="dns-fleet-test-source" type="text" inputmode="decimal" autocomplete="off" placeholder="192.0.2.10">
              </label>
              <button type="button" class="button secondary" id="dns-fleet-test">Check DNSBL policy on all firewalls</button>
            </div>
            <p class="muted">The OPNsense DNSBL tester returns Block or Pass for the exact domain and source IP. Pass does not prove DNSBL is disabled; it can simply mean the domain is not listed. Leaving source IP empty uses OPNsense's default test source (127.0.0.1). This is read-only and does <strong>not</strong> verify DNS answers received by actual clients, list download success, or clients' DNS routing. Results are not retained between page loads.</p>
        </section>
    <?php elseif ($view==='reporting'): ?>
        <section class="card management-card dns-card">
            <h2>Overview</h2>
            <p class="muted">Unbound reporting totals returned by each firewall. Unavailable reporting data is not treated as zero.</p>
            <div class="dns-scroll"><table class="dns-table" id="dns-reporting"><thead><tr><th>Firewall</th><th>Total</th><th>Resolved</th><th>Blocked</th><th>Blocked (%)</th><th>Size of blocklist</th><th>Status</th></tr></thead><tbody></tbody></table></div>
        </section>
    <?php endif; ?>
    <?php if ($bulkTargets): ?>
        <section class="card management-card dns-card">
            <h2>Deployment targets</h2>
            <p class="muted">Select the firewalls for bulk <?= $view==='cron'?'schedule changes':'policy deployment or exceptions' ?>. The firewall selector above controls individual actions.</p>
            <fieldset class="dns-target-fieldset"><legend class="dns-sr-only">Target firewalls</legend><label class="dns-target"><input type="checkbox" id="dns-all"> Select all</label><div id="dns-targets"></div></fieldset>
        </section>
    <?php endif; ?>
    <?php if ($view==='blocklists'): ?>
        <section class="card management-card dns-card">
            <h2>Protection policies</h2>
            <p class="muted">Select categories to deploy to the selected firewalls. Existing matching lists are preserved, including disabled ones, source networks and exceptions. No duplicate policies are created for matching sources.</p>
            <div class="dns-scroll"><table class="dns-table" id="dns-catalog"><thead></thead><tbody></tbody></table></div>
            <label class="dns-label">Source networks for new policies (one address or CIDR per line; empty = all clients)<textarea id="dns-catalog-networks" rows="2" placeholder="192.168.10.0/24"></textarea></label>
            <div class="dns-actions"><button type="button" class="button" id="dns-catalog-preview">Preview deployment</button></div>
        </section>
        <section class="card management-card dns-card">
            <h2>Blocklists</h2>
            <div id="dns-policy-content"><p class="muted">Select a firewall.</p></div>
            <div class="dns-actions"><button type="button" class="button secondary" id="dns-enable">Preview enable selected policies</button><button type="button" class="button secondary" id="dns-disable">Preview disable selected policies</button><button type="button" class="button secondary" id="dns-edit">Edit selected policy</button><button type="button" class="button secondary" id="dns-reload">Update blocklists now</button></div>
            <p class="muted">Disabling policies does not disable the Unbound DNS service. A policy containing multiple lists is enabled or disabled as a whole.</p>
            <details id="dns-custom-details"><summary>Add custom blocklist</summary><label class="dns-label">Description<input id="dns-custom-name" maxlength="255"></label><label class="dns-label">HTTPS URLs (one per line)<textarea id="dns-custom-urls" rows="3"></textarea></label><label class="dns-label">Source networks (empty = all clients)<textarea id="dns-custom-networks" rows="2"></textarea></label><button type="button" class="button" id="dns-custom-preview">Preview new policy</button></details>
            <details id="dns-edit-details" hidden><summary>Edit existing policy</summary><label class="dns-label">Description<input id="dns-edit-name" maxlength="255"></label><label class="dns-label">Source networks (empty = all clients)<textarea id="dns-edit-networks" rows="2"></textarea></label><button type="button" class="button" id="dns-edit-preview">Preview policy edit</button></details>
        </section>
        <section class="card management-card dns-card">
            <h2>Allowlist Domains</h2>
            <p class="muted">Allowlist a domain in selected policies on the current firewall, or all existing policies on the selected firewalls. Existing entries are retained. Enter a domain, not a URL path.</p>
            <label class="dns-label">Domain<input id="dns-exception" placeholder="example.com"></label>
            <div class="dns-actions"><button type="button" class="button" id="dns-exception-add">Preview add exception</button><button type="button" class="button secondary" id="dns-exception-remove">Preview remove exception</button><button type="button" class="button secondary" id="dns-exception-fleet">Preview add to selected firewalls</button></div>
        </section>
    <?php elseif ($view==='tester'): ?>
        <section class="card management-card dns-card">
            <h2>Tester</h2><p class="muted">OPNsense's blocklist tester evaluates a policy for a domain and optional client IP. It does not send an actual client DNS query or check its cache.</p>
            <div class="dns-inputs"><label class="dns-label">Domain<input id="dns-test-domain" placeholder="dns.google"></label><label class="dns-label">Client IP (optional)<input id="dns-test-source" placeholder="192.168.10.25"></label><button type="button" class="button" id="dns-test">Test blocklist</button></div>
            <div id="dns-test-result" aria-live="polite"></div>
            <p>From a Windows client, test the actual resolver and Quad9 transport:</p><pre>Resolve-DnsName -Name dns.google -DnsOnly
Resolve-DnsName -Name proto.on.quad9.net -Type TXT -DnsOnly</pre>
            <p class="muted">Use a domain known to be blocked by the applicable policy. Quad9 returns <code>dot</code> when queried using DNS over TLS. DNSBL filtering does not prevent every DNS bypass; no firewall rules are changed by this module.</p>
        </section>
    <?php elseif ($view==='general'): ?>
        <section class="card management-card dns-card">
            <h2>General</h2>
            <div id="dns-details"><p class="muted">Select a firewall.</p></div>
            <div class="dns-actions"><button type="button" class="button secondary" id="dns-runtime">Preview reporting and cache flush</button></div>
        </section>
    <?php elseif ($view==='forward' || $view==='dot'): ?>
        <section class="card management-card dns-card">
            <h2><?= $view==='forward'?'Query Forwarding':'DNS over TLS' ?></h2>
            <div id="dns-details"><p class="muted">Select a firewall.</p></div>
            <?php if ($view==='dot'): ?>
                <p class="muted">Quad9 changes are optional and are refused when a conflicting global DNS configuration exists.</p>
                <div class="dns-actions"><button type="button" class="button secondary" id="dns-quad9">Preview Quad9 DNS over TLS</button></div>
            <?php endif; ?>
        </section>
    <?php elseif ($view==='cron'): ?>
        <section class="card management-card dns-card">
            <h2>DNSBL update jobs</h2>
            <p class="muted">Existing Update Unbound DNSBLs jobs are preserved. The default update job runs daily at 01:20 in the firewall's local time.</p>
            <div id="dns-details"><p class="muted">Select a firewall.</p></div>
            <div class="dns-actions"><button type="button" class="button" id="dns-schedule-preview">Preview daily update at 01:20</button></div>
        </section>
    <?php endif; ?>
    <?php if (in_array($view,['blocklists','general','dot','cron'],true)): ?>
        <section class="card management-card dns-card" id="dns-preview" hidden>
            <h2>Review changes</h2><p>Review every target and its exact changes. Applying writes a configuration backup first. Existing firewall rules, DHCP and domain-specific DNS forwarding are not modified.</p>
            <div id="dns-preview-content"></div><div class="dns-actions"><button type="button" class="button" id="dns-apply" disabled>Apply reviewed changes</button><button type="button" class="button secondary" id="dns-cancel">Cancel</button></div>
        </section>
    <?php endif; ?>
</div>
<script src="/assets/dns-protection.js?v=5" defer></script>
