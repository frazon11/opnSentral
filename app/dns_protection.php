<?php

declare(strict_types=1);
require_once __DIR__.'/inc/config.php';
require_once __DIR__.'/inc/dns_protection.php';
require_once __DIR__.'/inc/dns_protection_navigation.php';
$view=dns_protection_view($_GET['view']??null);
require_login();
$firewalls=db()->query('SELECT id,name FROM firewalls ORDER BY name,id')->fetchAll();
require __DIR__.'/inc/header.php';
?>
<?php require __DIR__.'/inc/dns_protection_view.php'; ?>
<?php require __DIR__.'/inc/footer.php'; ?>
