# DNS Protection

Open **Security → DNS Protection → Overview**. The module uses the native OPNsense API and the existing opnSentral API credentials, not SSH or an agent. The API contracts were checked against OPNsense `stable/26.1` and `stable/26.7` source; live appliance compatibility must still be verified before production rollout.

## Navigation

Security contains the fleet Overview and focused views grouped by the equivalent native OPNsense menus:

- **DNS Protection → Overview**: fleet protection status.
- **Unbound DNS → General**: Unbound status, reporting and cache-flush settings.
- **Unbound DNS → Blocklists**: catalog, policies, Allowlist Domains and the Tester tab.
- **Unbound DNS → Query Forwarding**: existing custom forwarding entries.
- **Unbound DNS → DNS over TLS**: existing TLS entries and optional Quad9 setup.
- **System / Settings → Cron**: existing DNSBL jobs and the default daily update scheduler.
- **Reporting → Unbound DNS**: per-firewall query, resolved, blocked and blocklist-size totals.

Each menu opens its own view. The individually selected firewall is retained when changing views in the same browser tab; bulk deployment targets must be selected independently. Only existing DNS Protection capabilities are represented, not all native OPNsense configuration fields.

## Deployment

1. Open **Security → Unbound DNS → Blocklists** and refresh the fleet inventory. API errors are shown per firewall, not as disabled protection.
2. Select the destination firewalls and desired catalog categories. Multi PRO, Threat Intelligence Medium and encrypted DNS bypass are preselected; gambling, piracy, NSFW, social, VPN/Tor/proxy bypass and DDNS are opt-in. The DDNS and VPN categories can affect legitimate remote access.
3. Set source networks (blank applies to all clients) and click **Preview deployment**. Existing identical HaGeZi sources or equivalent built-in lists are detected, including grouped, disabled or source-scoped policies, and never automatically overwritten. Existing enabled policies with all-client scope or an identical network scope contribute their allowlist entries to new catalog policies. The preview shows those inherited exceptions.
4. Review the exact changes; apply. The session-bound preview expires after 10 minutes, is single-use, and is tied to the firewall and configuration snapshot. Changes require a successful existing opnSentral pre-change backup. A per-firewall lock prevents concurrent writes from this module. There is no cross-firewall transaction; an API failure is reported per firewall. External edits can occur outside that lock, so inspect any partial failure and use the pre-change backup as appropriate.
5. Optionally open **Security → System / Settings → Cron**, select targets and click **Preview daily update at 01:20** (firewall local time). Existing DNSBL cron jobs are preserved rather than duplicated or rescheduled.

Individual policy actions preserve unrelated fields: toggle existing policies explicitly; edit description/source networks; add a custom HTTPS URL list (one URL per line). Exceptions are domains rather than URL paths and can be added/removed in selected policies or added to all existing policies on selected firewalls. Grouped legacy configurations remain grouped. Disabling DNSBL policies never stops Unbound or disables other services.

## DNS transport and runtime

The selected firewall is inspected in the separate General, Query Forwarding, DNS over TLS and Cron views. Optional Quad9 setup adds `9.9.9.9` and `149.112.112.112` on TCP 853 with certificate hostname `dns.quad9.net`; conflicting catch-all forwarders, disabled/mismatched Quad9 entries or system nameservers prevent deployment. Domain-specific forwarders are left intact. The optional runtime-settings preview enables reporting and cache flush. Both operations explicitly warn about an Unbound service reconfigure and possible short DNS interruption.

## Verification

The fleet Overview uses the service status and loaded blocklist size; Reporting → Unbound DNS shows the reporting totals separately. A successful API response is not proof that each remote list downloaded or that clients are using Unbound. `Lists loaded · client test required` is deliberately not labelled Active. The OPNsense DNSBL tester checks domain/source-IP policy evaluation, not a client's cache or DNS traffic. From a real Windows client, test a blocked and a permitted domain and `Resolve-DnsName -Name proto.on.quad9.net -Type TXT -DnsOnly` (expected `dot` for Quad9 DoT). Keep the last known working DNS route and verify business-critical/AD names before wider deployment.

This module does not automatically change firewall rules, DHCP DNS advertisements, AD forwarding or the firewall's API/network access. DNS filtering is not a complete anti-spam or anti-bypass solution. Automatic rule enforcement, centrally persisted exception expirations and a direct client-side DNS probe are not included.

## Sources

- [OPNsense Unbound guide](https://docs.opnsense.org/manual/unbound.html)
- [OPNsense Unbound API](https://docs.opnsense.org/development/api/core/unbound.html)
- [Unbound API controllers, stable/26.7](https://github.com/opnsense/core/tree/stable/26.7/src/opnsense/mvc/app/controllers/OPNsense/Unbound/Api)
- [Cron API](https://docs.opnsense.org/development/api/core/cron.html)
- [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists)
- [Quad9 service addresses and TLS names](https://docs.quad9.net/services/)

Fixture tests: `php scripts/check-dns-protection.php`. Navigation and rendering: `php scripts/check-dns-protection-navigation.php` and `node scripts/check-dns-protection-navigation.js`. JavaScript syntax: `node --check app/assets/dns-protection.js`. These tests do not contact production firewalls.
