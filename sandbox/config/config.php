<?php

// Runs after the sandbox's config.php.
$config['database.dsn'] = 'mysql:host=mariadb;dbname=mfa';
$config['database.username'] = 'mfa';
$config['database.password'] = 'mfapass';

if (!isset($config['authproc.idp']) || !is_array($config['authproc.idp'])) {
    $config['authproc.idp'] = [];
}
$config['authproc.idp'][80] = [
    'class' => 'ucomfa:MfaFilter',
];
