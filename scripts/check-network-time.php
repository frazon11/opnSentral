<?php
declare(strict_types=1);
require __DIR__.'/../app/inc/network_time.php';

function check_ntp(bool $value,string $label): void {
    if (!$value) throw new RuntimeException($label);
}
$fixture = <<<'XML'
<opnsense><system>
  <timezone>Europe/Brussels</timezone>
  <timeservers>0.opnsense.pool.ntp.org 192.0.2.123</timeservers>
</system><ntpd>
  <interface>lan,wan</interface>
  <prefer>192.0.2.123</prefer><iburst>192.0.2.123</iburst>
  <noselect>0.opnsense.pool.ntp.org</noselect>
  <orphan>12</orphan><maxclock>11</maxclock>
  <statsgraph>1</statsgraph><logpeer>1</logpeer>
  <kod>1</kod><nomodify>1</nomodify>
  <query>1</query><custom_options>logfile /tmp/ntp.log</custom_options>
</ntpd></opnsense>
XML;
$p=network_time_parse($fixture);
check_ntp($p['timezone']==='Europe/Brussels','Timezone mismatch');
check_ntp(count($p['servers'])===2,'Time server count');
check_ntp($p['servers'][0]['pool'],'Automatic pool classification');
check_ntp($p['servers'][0]['do_not_use'],'Noselect missing');
check_ntp($p['servers'][1]['prefer']&&$p['servers'][1]['iburst'],'Prefer/iburst missing');
check_ntp($p['interfaces']===['lan','wan'],'Interface parsing');
check_ntp($p['orphan']==='12'&&$p['maxclock']==='11','Orphan/maxclock parsing');
$opts=[];
foreach($p['options'] as $entry)$opts[$entry['name']]=$entry['value'];
check_ntp($opts['NTP graphs']===true,'Statsgraph');
check_ntp($opts["Kiss-o'-death packets"]===false,'Inverted kod flag');
check_ntp($opts['Deny run-time modifications']===false,'Inverted nomodify flag');
check_ntp($opts['Rate limiting']===true,'Absent inverse flag should display checked');
check_ntp($opts['Allow ntpq/ntpdc queries']===true,'Query flag');
check_ntp($p['custom_options_present']===true,'Custom options detection');
check_ntp(!array_key_exists('custom_options',$p),'Custom options must not be exposed');
$empty=network_time_parse('<opnsense><system/><ntpd/></opnsense>');
check_ntp(!$empty['ntp_configured'],'NTP without servers must be disabled');
check_ntp($empty['interfaces']===[],'Default wildcard interface');
foreach(['<anything/>','<opnsense><system/></opnsense>','not xml'] as $invalid) {
    try { network_time_parse($invalid); throw new RuntimeException('Invalid config accepted'); }
    catch (RuntimeException $e) {check_ntp($e->getMessage()!=='Invalid config accepted','Invalid config accepted');}
}
echo "PASS: NTP general, service settings, inversion, omissions and invalid XML\n";
