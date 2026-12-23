<?php

// Runs after the sandbox's config.php.
$config['language.available'] = ['en', 'es'];
$config['language.default'] = 'en';
$config['database.dsn'] = 'mysql:host=mariadb;dbname=mfa';
$config['database.username'] = 'mfa';
$config['database.password'] = 'mfapass';

if (!isset($config['authproc.idp']) || !is_array($config['authproc.idp'])) {
    $config['authproc.idp'] = [];
}
$config['authproc.idp'][80] = [
    'class' => 'ucomfa:MfaFilter',
];
// The portal must apply methods.restrict without getting the attribute
$config['authproc.idp'][90] = [
    'class' => 'core:PHP',
    'code' => 'unset($attributes["mfaGroup"]);',
];
