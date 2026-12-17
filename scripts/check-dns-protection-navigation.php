<?php

declare(strict_types=1);
require_once dirname(__DIR__).'/app/inc/dns_protection.php';
require_once dirname(__DIR__).'/app/inc/dns_protection_navigation.php';

// Render the templates without a login session, database or live firewall connection.
function h(string $value): string {return htmlspecialchars($value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function csrf_token(): string {return 'fixture-token';}
function expect(bool $condition,string $message): void {if (!$condition) throw new RuntimeException($message);}

$expected=[
    'overview'=>['dns-fleet'],
    'general'=>['dns-details','dns-runtime'],
    'blocklists'=>['dns-catalog','dns-catalog-preview','dns-targets','dns-policy-content','dns-enable','dns-disable','dns-edit','dns-reload','dns-custom-preview','dns-exception-add','dns-exception-remove','dns-exception-fleet'],
    'tester'=>['dns-test','dns-test-domain','dns-test-source','dns-test-result'],
    'forward'=>['dns-details'],
    'dot'=>['dns-details','dns-quad9'],
    'cron'=>['dns-details','dns-targets','dns-schedule-preview'],
    'reporting'=>['dns-reporting'],
];
$menu=dns_protection_menu();
expect(array_keys($menu)===['DNS Protection','Unbound DNS','System / Settings','Reporting'],'Native menu groups changed');
expect(array_keys($menu['Unbound DNS'])===['general','blocklists','forward','dot'],'Incorrect Unbound menu order');
expect($menu['System / Settings']===['cron'=>'Cron'] && $menu['Reporting']===['reporting'=>'Unbound DNS'],'Incorrect Cron or Reporting menu');
foreach ([null,[],['view'=>'dot'],'invalid','../../etc/passwd',''] as $bad) expect(dns_protection_view($bad)==='overview','Invalid URL view must default to overview');
expect(dns_protection_menu_active('tester','blocklists') && !dns_protection_menu_active('tester','general'),'Tester must activate Blocklists sidebar link');
$firewalls=[['id'=>1,'name'=>'Kryszon'],['id'=>2,'name'=>'Other']];
$fixtures=[];
foreach ($expected as $view=>$required) {
    expect(dns_protection_view($view)===$view,'Missing view '.$view);
    ob_start();require dirname(__DIR__).'/app/inc/dns_protection_view.php';$html=ob_get_clean();
    preg_match_all('/\bid="([^"]+)"/',$html,$matches);$ids=$matches[1];
    expect(count($ids)===count(array_unique($ids)),'Duplicate IDs on '.$view);
    foreach (array_merge(['dns-protection','dns-message','dns-refresh'],$required) as $id) expect(in_array($id,$ids,true),$view.' missing '.$id);
    foreach ($expected as $other=>$otherIds) if ($other!==$view) foreach (array_diff($otherIds,$required) as $id) expect(!in_array($id,$ids,true),$view.' incorrectly renders '.$other.' control '.$id);
    $write=in_array($view,['blocklists','general','dot','cron'],true);
    expect(in_array('dns-preview',$ids,true)===$write,'Incorrect preview visibility in '.$view);
    expect(in_array('dns-firewall',$ids,true)===!in_array($view,['overview','reporting'],true),'Unexpected selector on '.$view);
    expect(str_contains($html,'data-view="'.$view.'"'),'Wrong data-view attribute');
    if (in_array($view,['blocklists','tester'],true)) expect(str_contains($html,'?view=blocklists') && str_contains($html,'?view=tester'),'Missing native blocklists tabs');
    else expect(!str_contains($html,'class="dns-tabs"'),'Unexpected tabs on '.$view);
    $fixtures[$view]=['ids'=>$ids,'firewalls'=>$firewalls,'catalog'=>dns_protection_catalog()];
}
if (($argv[1]??'')==='--fixtures') echo json_encode($fixtures,JSON_THROW_ON_ERROR);
else echo "DNS Protection menu and isolated view checks passed.\n";
