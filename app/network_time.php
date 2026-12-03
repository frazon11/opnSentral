<?php
declare(strict_types=1);

require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/opnsense.php';
require_once __DIR__.'/inc/network_time.php';
require_login();

$firewalls = db()->query('SELECT id,name,base_url,api_key_enc,api_secret_enc,verify_tls FROM firewalls ORDER BY name')->fetchAll();
$chosen = (int)($_GET['firewall_id'] ?? 0);
if ($chosen <= 0 && $firewalls !== []) $chosen = (int)$firewalls[0]['id'];
$current = null;
foreach ($firewalls as $fw) {
    if ((int)$fw['id'] === $chosen) {
        $current = $fw;
        break;
    }
}
$config = null;
$problem = '';
if ($current !== null) {
    try {
        $raw = opn_download($current, 'core/backup/download/this');
        $config = network_time_parse($raw);
    } catch (Throwable $e) {
        $problem = $e->getMessage();
    }
}

require __DIR__.'/inc/header.php';
?>
<div class="page-title">
  <div>
    <h1>Services → Network Time → General</h1>
    <p>Inspect the NTP general and service settings on a selected managed OPNsense firewall.</p>
  </div>
</div>
<section class="card">
  <form method="get" action="/network_time.php" style="display:flex;align-items:end;gap:14px;flex-wrap:wrap">
    <label for="ntp-firewall">OPNsense
      <select id="ntp-firewall" name="firewall_id" required>
        <?php foreach($firewalls as $fw): ?>
        <option value="<?= (int)$fw['id'] ?>" <?= (int)$fw['id']===$chosen?'selected':'' ?>><?= h((string)$fw['name']) ?></option>
        <?php endforeach; ?>
      </select>
    </label>
    <button type="submit" class="button secondary">View settings</button>
    <?php if ($current !== null): ?>
      <a class="button secondary" href="<?= h(rtrim((string)$current['base_url'],'/').'/services_ntpd.php') ?>" target="_blank" rel="noopener noreferrer">Edit in OPNsense</a>
    <?php endif; ?>
  </form>
  <p class="muted">Read-only inventory. The current OPNsense NTP configuration is managed through its native legacy form; opnSentral does not provide a verified API-backed NTP write operation.</p>
</section>
<?php if ($problem !== ''): ?>
<div class="alert error">Unable to read NTP configuration: <?=h($problem)?></div>
<?php elseif ($config !== null): ?>
<section class="card">
  <h2>General Settings</h2>
  <div class="table-scroll"><table class="management-table">
    <tbody>
      <tr><th>System time zone</th><td><?= h($config['timezone']) ?></td></tr>
      <tr><th>Configured time servers</th><td><?= count($config['servers']) ?></td></tr>
      <tr><th>NTP configured</th><td><?= $config['ntp_configured']?'Yes':'No time servers configured — NTP disabled' ?></td></tr>
      <tr><th>Listen / outgoing interfaces</th><td><?= h($config['interfaces'] ? implode(', ',$config['interfaces']) : 'All interfaces (default)') ?></td></tr>
    </tbody>
  </table></div>
  <h3>Time servers</h3>
  <div class="table-scroll"><table class="management-table">
    <thead><tr><th>Network / host</th><th>Prefer</th><th>Pool</th><th>Iburst</th><th>Do not use</th></tr></thead>
    <tbody>
    <?php foreach ($config['servers'] as $entry): ?>
      <tr><td><?=h($entry['host'])?></td>
      <?php foreach (['prefer','pool','iburst','do_not_use'] as $flag): ?>
        <td><?= $entry[$flag]?'Yes':'No' ?></td>
      <?php endforeach; ?>
      </tr>
    <?php endforeach; ?>
    <?php if (!$config['servers']): ?><tr><td colspan="5">No upstream NTP servers configured.</td></tr><?php endif; ?>
    </tbody>
  </table></div>
</section>
<section class="card">
  <h2>Service Settings</h2>
  <div class="table-scroll"><table class="management-table">
    <tbody>
      <tr><th>Orphan mode (stratum)</th><td><?=h($config['orphan']!==''?$config['orphan']:'Default')?></td></tr>
      <tr><th>Maxclock</th><td><?=h($config['maxclock']!==''?$config['maxclock']:'Default')?></td></tr>
      <?php foreach ($config['options'] as $option): ?>
        <tr><th><?=h($option['name'])?></th><td><?= $option['value']?'Enabled':'Disabled / not set' ?></td></tr>
      <?php endforeach; ?>
      <tr><th>Custom NTP options</th><td><?= $config['custom_options_present']?'Present (contents hidden)':'Not configured' ?></td></tr>
      <tr><th>Leap-second file</th><td><?= $config['leap_file_present']?'Present (contents hidden)':'Not configured' ?></td></tr>
    </tbody>
  </table></div>
  <p class="muted">Values reflect the saved OPNsense configuration, not the live NTP service status, peer reachability or clock synchronisation.</p>
</section>
<?php endif; ?>
<?php require __DIR__.'/inc/footer.php'; ?>
