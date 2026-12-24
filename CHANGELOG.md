# Changelog

All notable changes to opnSentral are documented here.

Historical releases remain summarized here and in published GitHub releases. The active Git history intentionally starts from the cleaned repository baseline.

## Unreleased

## 0.6.21.132

- Added **System → Access → Users → Edit credentials** for changing the username and/or password of one existing local OPNsense account on one selected firewall using the OPNsense 26.7 `auth/user/search`, `auth/user/get/{uuid}` and `auth/user/set/{uuid}` APIs.
- Remote user changes require exact account identity confirmation, a successful pre-change backup, and remote user read-back. Blocks account rename when system scope, API keys, or either condition cannot be reliably determined. Password change is explicitly acknowledged but is not claimed to be login-tested.
- No changes to other user fields, MFA, memberships, privileges or SSH keys are requested. Existing broad user-write endpoint remains blocked. Tests cover read/edit validation, one-account scoping, backups, rejected changes, and password handling.
- No remote account credentials are changed during deployment; explicit form submission is required.


## 0.6.21.131

- Reworked Intrusion Detection → Policies into a compact, filtered fleet overview showing Firewall, Policy, Enabled, Action, New action, Priority and Ruleset count.
- Long UUID/ruleset arrays and all original technical API fields are preserved per policy under expandable **View details**, rather than occupying full table columns or producing extremely tall rows.
- Preserved per-column and global searching, the policy editor, and the original non-policy IDS views; HTML-escape values in both summaries and detail fields.
- Added and passed a Node.js renderer regression test using long rulesets/UUIDs and malicious-looking description, alongside existing IDS PHP regression checks.


## 0.6.21.130

- DNS Protection Fleet Overview now shows the actual `Block`/`Pass` result from each firewall's Unbound DNSBL tester for the chosen domain, with relevant blocklist/category metadata where supplied.
- Full API errors and timeouts are visible in each firewall row instead of being hidden in tooltips. Unexpected tester responses are flagged rather than treated as policy passes.
- Clarified that `Pass` for a domain such as `adac.de` does not prove that the configured blocklists are nonfunctional, and that omitting source IP uses OPNsense's default test source (`127.0.0.1`).
- Verified with the DNS Protection JavaScript rendering regression tests. DNS client enforcement is not claimed or inferred from this policy test.


## 0.6.21.129

- Corrected DNS Protection Fleet Overview: Unbound reporting totals and reported blocklist size are no longer used as evidence that DNSBL lists are loaded or effective.
- Fleet status now distinguishes a running Unbound service and saved enabled DNSBL policies from **blocking not tested**. Fleet inventory no longer requests potentially misleading reporting counters; the dedicated Reporting page continues to show explicitly requested reporting data separately.
- Added a read-only fleet-wide DNSBL domain test with an administrator-entered domain and optional source IP, calling OPNsense's `unbound/diagnostics/test_blocklist`. Displays Block/Drop policy match, no Block/Drop match, and per-firewall API errors separately. A DNSBL policy match does not establish client DNS routing or real-world DNS enforcement.
- Added PHP regression tests and DOM-rendered JavaScript tests for the three test outcomes, and refreshed CSS/JS cache versions.


## 0.6.21.128

- Fixed a mixed-cache DNS Protection Fleet Overview where a newly added Diagnostics column could remain empty because the browser continued using the previous JavaScript asset.
- Increased the versioned DNS Protection CSS and JavaScript asset URLs so clients load the updated fleet renderer after redeployment.
- Added regression coverage for the asset version alongside the existing DNS fleet diagnostic rendering tests. No firewall or DNS configuration is modified.


## 0.6.21.127

- DNS Protection Fleet Overview now shows the actual per-firewall Unbound reporting API error in a dedicated Diagnostics column, rather than only `Configured · runtime unknown`.
- Inventory connection/API failures (including timeouts) are distinguished from reporting failures after successful policy inventory; healthy responses display `Reporting available`.
- No DNS configuration changes. Added executable JavaScript DOM tests for unavailable reporting, connection timeout, and successful list-size reporting.


## 0.6.21.126

- Add centralized Unbound DNS Protection under Security, with separate General, Blocklists/Tester, Query Forwarding, DNS over TLS, Cron and Reporting views.
- Add HaGeZi category deployment, existing-policy detection, per-policy toggles, allowlist management, and optional Quad9 and DNSBL scheduling.
- Require reviewed previews and pre-change backups for configuration changes; no automatic firewall configuration changes on installation.
- DNS Protection API fixtures, navigation tests, full regression checks and isolated container startup/login checks passed for the release candidate. Live OPNsense API validation remains outstanding.

## 0.6.21.125

- Update the security feature contract for the explicitly allowlisted default IDS profile action.

## 0.6.21.124

- Verify installed IDS default signatures through the native rule-cache status, action and matched_policy filters.

## 0.6.21.123

- Services → Intrusion Detection → Administration: per-firewall **Enable default**, **Disable default** and **Reapply default** controls with read-back status.
- Default is LAN-only PCAP IDS, RFC1918 HOME_NET, daily log rotation, 14 retained logs, the agreed 39 ET Open categories enabled and 17 disabled.
- Creates or updates IDS_Baseline (alert, priority 100), IPS_Malware_C2 and IPS_Critical (drop, priorities 10 and 20, disabled initially). Updates the linked native IDS cron job to 04:15 daily using `ids update`.
- Disable stops IDS and disables the three named policies and linked update job, retaining rules and definitions. Other feed selections and external logging/matcher settings are preserved. Refuses Divert IPS changes because firewall rules may depend on its listener.
- Uses automatic pre-change backup, verified OPNsense IDS/Cron API models and explicit read-back, with mocked API regression checks. Not validated on a live firewall.

## 0.6.21.122

- Added Services → Network Time → General / Service Settings for each managed OPNsense firewall, displaying saved NTP upstream servers, prefer/pool/iburst/noselect, interfaces, timezone and service flags.
- Added safe reporting for client mode, orphan/maxclock, logging, statistics and access restrictions; custom options and leap-second file contents stay hidden.
- Added direct native OPNsense NTP editing link. This page is **read-only**: no direct NTP write API was verified; opnSentral's existing general-settings write endpoint is disabled.
- Passed PHP XML parsing regression tests and an authenticated Docker-to-mocked-OPNsense end-to-end rendering test.


## 0.6.21.121

- Managed WireGuard overview now explains the status button action on hover: **Click to enable** / **Click to disable**, applying to both managed peers.
- When a tunnel is partially enabled, the overview displays which firewall's WireGuard peer is enabled or disabled, both inline and in the tooltip.
- Added accessible button labels and automated PHP/JavaScript rendering regression tests for enabled, disabled and both partial-state combinations.
- Peer status indicates configured enabled/disabled state, not a confirmed live WireGuard handshake.


## 0.6.21.120

- Added **Create new alias** for missing `GeoIP_allow`, `GeoIP_block`, and `GeoIP_TempAllow` directly from Firewall → GeoIP Settings.
- Opens the existing genuine create-only alias form with the exact alias name, GeoIP type, and target OPNsense preselected; country codes are entered by the administrator.
- Reuses the established `firewall/alias/add_item` creation operation, backup, reconfigure and post-create verification, without copying from another firewall or overwriting an existing alias.
- Passed PHP and JS checks and authenticated disposable-container tests of the new creation link and form defaults.


## 0.6.21.119

- Added an explicit audit of the requested GeoIP traffic rules: LAN net to GeoIP_block (block), WAN GeoIP_block to Any (block), WAN GeoIP_allow to Any (pass), and WAN GeoIP_TempAllow to Any (pass).
- Checks interfaces, directions, alias references, action and enabled state; shows configured/disabled/missing/unknown against each expected rule.
- Does not automatically create or change firewall rules. WAN allow-before-block precedence and effective firewall enforcement are not asserted as verified.
- Passed PHP/JS and authenticated disposable Docker/mock OPNsense regression tests.


## 0.6.21.118

- Restrict Firewall → GeoIP Settings policy inventory to exactly `GeoIP_allow`, `GeoIP_block`, and `GeoIP_TempAllow`, with clear missing-alias indications.
- Display only firewall rules that reference these three aliases, even if an alias definition is missing; retain existing per-firewall alias editor links.
- Verify exact alias selection and related-rule visibility through authenticated disposable-container CI tests.


## 0.6.21.117

- Extended Firewall → GeoIP Settings with per-firewall GeoIP and Block/Allow/Exception alias inventory, configured country/content values, and links into opnSentral's existing alias editor.
- Added inspection of configured firewall rules referencing those aliases via the OPNsense filter API, with legacy XML fallback, rule action, enabled state, interface, direction, protocol, sequence and source/destination inversion.
- Added visible warnings when rule inventories are unavailable or truncated. Configured rule references do not prove active packet blocking; firewall rule editing is not part of this release.
- Tested with offline alias/rule fixtures and an authenticated disposable Docker instance against a mocked OPNsense API.


## 0.6.21.116

- Added administrator TOTP multi-factor authentication with local QR enrollment and manual setup key.
- Added one-time recovery codes, TOTP replay prevention and a temporary invalid-code lockout.
- Disabled interactive `ADMIN_API_KEY` login while MFA is enabled; managed OPNsense API and agent credentials are unaffected.
- Added session-wide MFA enforcement, invalidating previous sessions when MFA is enabled or disabled.
- Added isolated Docker CI tests for RFC 6238, full HTTP login flow, recovery, QR rendering and API-key bypass prevention.
- Added `docs/mfa.md` with enrollment, recovery and security information.


## 0.6.21.115

- Fixed individual Collapse/Expand buttons in the Troubleshooting menu tree. JSON node keys are now safely encoded as HTML data attributes and decoded by the click handler.


## 0.6.21.114

- Troubleshooting comparison displays a nested OPNsense-style navigation hierarchy with independent Collapse/Expand at each level.
- Compares OpenVPN MVC instance settings using the existing OPNsense instance API rather than relying on legacy XML OpenVPN entries.
- Reports OpenVPN comparison failures visibly instead of implying that missing instance information means an equal configuration.


## 0.6.21.113

- Added independent Collapse/Expand controls for OPNsense configuration sections in Troubleshooting comparisons.
- Added Expand all and Collapse all actions, with per-section setting and difference counts.
- Preserved the existing All/Different and search filters; section visibility resets on a new comparison.


- Clarified Docker platform support in the README, including Raspberry Pi 4/5 with a 64-bit OS.
- Removed low-level implementation details from the README feature list.
- Consolidated and cleaned the changelog so future changes are tracked here instead of as repeated README or release notes.

## 0.6.21.13

- Reclassified sidebar entries according to whether they represent native OPNsense configuration areas or opnSentral fleet/application functions.
- Moved Services to `System → Diagnostics → Services` to match the native OPNsense location.
- Moved Backups and Troubleshooting to the `opnSentral` section because these pages provide fleet-wide opnSentral functionality rather than native single-firewall OPNsense pages.
- Renamed the opnSentral Settings menu entry to `Application Settings` to distinguish it from `System → Settings` and `Firewall → Settings` on managed OPNsense systems.
- Removed the obsolete standalone Services and Diagnostics sidebar groups while preserving all existing page URLs.

## 0.6.21.12

- Restructured the opnSentral sidebar around the native OPNsense hierarchy instead of the previous Firewalls / Actions grouping.
- Grouped Users and Groups under `System → Access`, Backups under `System → Configuration`, and General/Administration under `System → Settings`.
- Grouped Aliases, Categories and Advanced settings under `Firewall`.
- Kept OpenVPN and WireGuard under `VPN`, Services under `Services`, and Troubleshooting under `Diagnostics`.
- Added a dedicated `opnSentral` section for application-specific functions that have no direct OPNsense equivalent: Add Firewall, Agents, Settings and Notifications.
- Preserved the existing page URLs so bookmarks and direct links remain valid.

## 0.6.21.11

- Added controlled editing for existing `System → Access → Users` entries.
- Added editable Disabled, Login shell, Group membership and direct Privileges fields while preserving passwords, OTP seeds, authorized keys and API keys.
- Added per-firewall target selection so one user's selected settings can be deployed to one or multiple firewalls where that user already exists.
- Added pre-change configuration backups and per-firewall queued/running/success/failure deployment results for user changes.
- Added agent 0.1.3 with the strictly allow-listed `set_access_user` job using OPNsense local-user and group synchronization functions.
- Prevented opnSentral from disabling UID 0.
- Reconciled user group membership from group member UID lists so Access inventory does not depend only on user-side group fields.

## 0.6.21.10

- Added `System → Access → Users` as a fleet-wide local-user inventory and comparison view.
- Added `System → Access → Groups` as a fleet-wide local-group, membership and privilege comparison view.
- Added presence/missing status per managed firewall so account and group drift is immediately visible.
- Displays non-secret account metadata such as description, UID/GID, disabled state, group membership, assigned privileges and whether password/OTP authentication is configured.
- Password hashes and OTP seeds are never displayed.
- Kept Users/Groups read-only in this first Access release so the parsed configuration model can be verified before enabling authentication-critical central writes.

## 0.6.21.9

- Added one-time SSH bootstrap deployment for managed firewalls with no opnSentral agent.
- Added password and private-key SSH authentication for bootstrap without storing the supplied credential.
- Added persistent SSH host-key tracking in opnSentral data so later host-key changes are detected.
- Added agent deployment status for every managed firewall, including Missing, Current, Update available, Online and Stale states.
- Added agent 0.1.2 with a strictly allow-listed, SHA-256-verified self-update job for future outbound agent upgrades.
- Preserved the existing agent identity and secret during SSH recovery/update so an upgrade does not create duplicate agent registrations.
- Added an installer recovery/update mode that rebuilds the service while keeping `/usr/local/etc/opnsentral-agent.json` intact.
- Added `openssh-client` and `sshpass` to the opnSentral image for one-time SSH bootstrap operations.
- Kept the existing manual one-line registration command as a fallback when SSH from opnSentral cannot reach the remote firewall.

## 0.6.21.8

- Added a side-by-side `System → Settings → Administration` fleet matrix with settings as rows and managed firewalls as columns.
- Added per-firewall checkboxes plus an `All` checkbox on each row for supported Web GUI boolean settings.
- Added write support for Disable HTTP redirect rule, HSTS, WebGUI access logging, DNS rebind-check disablement, HTTP_REFERER enforcement disablement and Quiet login.
- Added opnSentral agent 0.1.1 with a strictly allow-listed Administration-settings job; arbitrary configuration paths and shell commands are not exposed.
- Added an automatic pre-change OPNsense configuration backup for every firewall before its Administration job is queued.
- Added queued, running, successful and failed deployment feedback per target firewall.
- Kept direct-API-only firewalls readable in the matrix while requiring an associated agent 0.1.1 or newer for Administration writes.
- Kept the detailed single-firewall Administration page accessible from each firewall column.

## 0.6.21.7

- Added a read-only `System → Settings → General` view for managed OPNsense firewalls.
- Added hostname, domain, time zone, language, theme, IPv4 preference, DNS servers, DNS search domains, WAN DNS override, local DNS nameserver usage and default gateway switching visibility.
- Restructured navigation to expose `System → Settings → General` and `System → Settings → Administration` alongside `Firewall → Settings → Advanced`.
- Updated the Administration page-local settings tree to include General and the correct System → Settings hierarchy.

## 0.6.21.6

- Added explicit visual deployment results for alias and category distribution.
- Successful targets now show a green `Successfully deployed` badge and failed targets show `Deployment failed`.
- Added an overall deployment summary showing successful, failed, or partially successful target counts.
- Kept the original per-firewall deployment message visible for detailed feedback.

## 0.6.21.5

- Added explicit Rename actions for existing aliases and categories in their inventory overview pages.
- Added a choice to rename only the selected firewall copy or all matching copies across managed firewalls.
- Added duplicate-name validation and pre-change configuration backups before remote renames.
- Kept central alias/category definitions synchronized when all matching copies are renamed successfully.
- When the configured managed category is renamed across all matching firewalls, its opnSentral managed-category setting is updated as well.

## 0.6.21.4

- Reorganized Settings into clear Interface, OPNsense, Application, and Data & privacy sections.
- Grouped related cards together instead of presenting one long mixed settings grid.
- Moved Presentation Mode into a normal top-level card instead of a nested panel.
- Moved OPNsense network settings into the OPNsense section beside the managed-category settings.
- Kept telemetry endpoint details hidden from the Settings UI.

## 0.6.21.3

- Changed the telemetry server default host port from 4455 to standard HTTPS port 443.
- Updated the normal opnSentral telemetry client endpoint to `https://opnsentral.kryszon.info/api.php` without an explicit non-standard port.
- Updated the telemetry-server environment example to use port 443.

## 0.6.21.2

- Compacted Settings cards for Interface & access, OPNsense managed category and OPNsense network connections so they no longer consume a full-width row unnecessarily.
- Simplified the Presentation Mode section to a single-column panel.
- Removed the telemetry receiver endpoint URL from the Settings UI and reduced telemetry status to Last sent and Status.
- Removed stale Configuration Lock/Unlock markup from Settings now that 0.6.21 no longer uses a separate read-only mode.

## 0.6.21.1

- Added short-lived, single-use registration tokens for outbound OPNsense agents.
- Added a one-command remote OPNsense installer generated from the Agents page.
- Added per-agent HMAC-SHA256 authentication with timestamp and nonce replay protection, including compatibility with the earlier agent header names.
- Added authenticated heartbeat/reporting plus an outbound job queue and result channel.
- Added initial allow-listed remote jobs for inventory and system status; arbitrary remote command execution is not exposed.
- Added five-minute job leases so abandoned running jobs can be re-queued automatically.
- Added OPNsense rc(8) service installation using `/etc/rc.conf.d/opnsentral_agent`.

## 0.6.20.19

- Added the running telemetry server version to the private telemetry dashboard.
- Passed the application version into the telemetry image at build time so the dashboard shows the actual image version.
- Changed the Docker image workflow to read `OPNSENTRAL_VERSION` once and reuse it for image tags instead of maintaining separate hard-coded image versions.
- Stopped publishing `opnsentral-telemetry` to Docker Hub; future telemetry images are published to GHCR only.

## 0.6.20.18

- Made the telemetry dashboard developer-only and disabled by default.
- Added `TELEMETRY_DASHBOARD_ENABLED`; when disabled the dashboard root returns HTTP 404 while `/api.php` remains available for anonymous telemetry ingestion.
- Kept Basic Auth mandatory when the developer dashboard is explicitly enabled.
- Removed the hard-coded public telemetry write token from the main opnSentral compose and environment template.
- Made `TELEMETRY_WRITE_TOKEN` optional on both the client and receiver instead of treating a repository-embedded value as a secret.
- Updated telemetry receiver documentation to distinguish the public ingest endpoint from the private developer dashboard.

## 0.6.20.17

- Removed the duplicate `telemetry-server/env.example`; `.env.example` is now the single telemetry environment template.
- Added an immediate telemetry send on every opnSentral container start, including the first start after container creation, while preserving the existing telemetry opt-in.
- Moved startup telemetry out of the browser path so no login or page load is required for the startup send.
- Made the sidebar version read directly from `OPNSENTRAL_VERSION` and removed the independent footer JavaScript version override.
- Cleaned remaining active `opnCentral` branding from the root Dockerfile, image labels, PHP upload config and entrypoint naming.

## 0.6.20.16

- Fixed telemetry authentication handling behind Apache/reverse-proxy setups by accepting the standard Authorization header through multiple PHP/Apache server-header paths.
- Updated telemetry client version reporting and User-Agent naming from the old `opnCentral` identifiers to `opnSentral` / `OPNSENTRAL_VERSION`.
- Fixed the GitHub release workflow after the version constant was renamed from `OPNCENTRAL_VERSION` to `OPNSENTRAL_VERSION`.

## 0.6.20.15

- Fixed telemetry startup on Synology/Portainer bind mounts where SQLite failed with `unable to open database file`.
- Added a telemetry entrypoint that creates `/var/www/data` and restores `www-data` ownership and write permissions at container startup.
- Kept Apache running through the official PHP image entrypoint after the permission initialization.

## 0.6.20.14

- Changed the telemetry server default web port to `4455`.
- Added the shared telemetry write-token default to both the telemetry receiver stack and the main opnSentral stack.
- Added the default telemetry client endpoint `https://opnsentral.kryszon.info:4455/api.php` to the main compose and environment template.
- Updated telemetry environment templates to match the new port and token defaults.
- Documented the difference between direct public HTTPS on port 4455 and reverse-proxy HTTPS on the standard port 443.

## 0.6.20.13

- Reworked the telemetry Docker deployment for Synology and Portainer Git-repository stacks.
- Removed the telemetry compose `build:` step and switched deployment to the published `opnsentral-telemetry` image.
- Added AMD64 and ARM64 telemetry image publishing to the existing Docker CI workflow.
- Replaced the relative telemetry `./data` bind mount with the standard `BASE_PATH` host path used by opnSentral.
- Aligned telemetry stack variables with the main stack: `BASE_PATH`, `WEB_PORT`, `IMAGE_VERSION` and `TZ`.
- Updated both telemetry environment templates for Synology/File Station and Portainer use.
- Replaced active telemetry branding and authentication text from `opnCentral` to `opnSentral`.
- Renamed active update-check constants from `OPNCENTRAL_*` to `OPNSENTRAL_*`.
- Rewrote telemetry deployment documentation with a Portainer Git-repository example.

## 0.6.20.12

- Removed remaining hard-coded `opnCentral` wording from the alias distribution page.
- Alias distribution now displays the configured managed-category name from Settings.
- Updated missing-category errors, takeover guidance and confirmation text to use the configured managed-category name.
- Added `GeoIP` directly to the server-rendered alias type list as well as the existing GeoIP guidance.

## 0.6.20.11

- Added the missing `GeoIP` alias type to the central alias editor.
- GeoIP aliases use the OPNsense alias type value `geoip`.
- Added country-code guidance for GeoIP alias content, using ISO country codes such as `BE`, `DE` and `NL`.

## 0.6.20.10

- Structurally moved Configuration Lock/Unlock out of the top bar and into Settings → Interface & access.
- Structurally moved Presentation Mode out of the top bar and into Settings → Interface & access.
- Removed the temporary DOM-relocation helper used in 0.6.20.9.
- Kept the support link independent in the top bar instead of coupling it to Lock/Unlock.
- Moved configuration-access behavior into a dedicated JavaScript module.
- Moved Presentation Mode runtime behavior into a dedicated JavaScript module while keeping its state browser-persistent.
- Locked write controls now point users to the Settings access section.

## 0.6.20.9

- Added the first Settings-oriented Interface & access layout for Configuration Lock/Unlock and Presentation Mode.
- Made firmware audit output collapsible per firewall for a cleaner overview.

## 0.6.20.8

- Added a persistent Settings option to disable IPv6 for OPNsense connections and force IPv4.
- Applied the IPv4-only setting consistently to normal API calls, parallel requests and backup connections.
- Added the OPNsense network connection settings panel.

## 0.6.20.7

- Added selectable firmware audits instead of a single generic Run Audit action.
- Added Security, Health, Connectivity and Cleanup audits plus Upgrade Log access.
- Added live audit-status polling and visible audit output per firewall.
- Stored the most recent audit output in the browser so it remains available after reopening the Firmware Status page.
- Updated firmware management and audit handling for the current OPNsense API endpoints.

## 0.6.20.6

- Added System firmware status management with update checks and firmware actions.
- Added central plug-in and firmware navigation.
- Added GeoIP settings integration.
- Improved sidebar and menu organization around System, Firmware and Configuration functions.

## 0.6.11.1 and earlier

This period contains the original opnCentral/opnSentral feature build-out and many iterative fixes. Major capabilities introduced during that work include:

- Multi-firewall OPNsense management.
- Dashboard and firewall status views.
- Alias and category inventory and management.
- Configuration backup history and automatic pre-change backups.
- WireGuard management and site-to-site VPN creation.
- OpenVPN management and Roadwarrior server creation.
- Services and agent management.
- IDS/IPS ruleset and policy management.
- Plug-in and firmware operations.
- Troubleshooting and configuration comparison views.
- Configuration read-only lock and protected write operations.
- Presentation Mode for anonymized screenshots and demonstrations.
- Managed OPNsense category support.
- Self-backup and restore.
- Telemetry and update-check infrastructure.
- Multi-architecture Docker publishing.

For exact historical behavior, use the release summaries above and published GitHub releases.
