# Default IDS profile

Open Services → Intrusion Detection → Administration in opnSentral. Each
firewall has its own profile status and controls. Configuration must be
unlocked for writes. Enable default creates a pre-change backup before
configuring the firewall; no other firewall is modified.

- PCAP live mode (IDS), logical LAN, promiscuous mode off.
- RFC1918 HOME_NET, daily log rotation, retain 14 logs.
- The 39 enabled and 17 disabled ET Open categories are defined in
  `app/inc/ids_default.php`. Required enabled categories must be available.
  Other existing feed selections (including abuse.ch), tokens, external
  logging and the hardware-dependent pattern matcher are left unchanged.
- IDS_Baseline: priority 100, Alert/Drop → Alert, enabled.
- IPS_Malware_C2: priority 10, Alert → Drop for botcc, botcc.portgrouped
  and threatview_CS_c2, disabled.
- IPS_Critical: priority 20, Alert → Drop for Critical signature severity,
  disabled. Ruleset UUIDs and the metadata key are discovered from the
  actual policy model after downloading.
- Download/update is performed before policy creation and again afterwards.
- The OPNsense-linked IDS cron job is set to daily 04:15, command
  Update and reload intrusion detection rules (`ids update`), no parameters.

Disable default turns off IDS, the three named policies and the linked
cron job. It retains the downloaded rules and policy definitions; it
does not restore the previous IDS settings. Reapply default restores the
profile, including the initial alert-only mode. Existing policies bearing
the three names are updated in place. Unrelated policies are not changed.

The feature refuses to change a Divert IPS configuration because a
firewall rule may depend on its divert listener. It does not change
hardware offloading or firewall rules and does not switch to Netmap IPS.
A failed multi-step API operation can leave partial changes; the UI
reports failure, refreshes actual state and retains the pre-change backup.

API contract checked against OPNsense upstream core 028b95d and
https://docs.opnsense.org/manual/ips.html. Mock regression tests do not
establish real hardware or firmware compatibility.
