#!/usr/bin/env php
<?php

/**
 * Creates or upgrades the ucomfa tables, so that the account of SimpleSAMLphp needs no CREATE or ALTER.
 *
 * Usage: bin/migrate.php [--username=ADMIN]   (password in UCOMFA_DB_PASSWORD, or asked for)
 */

declare(strict_types=1);

use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;

// In the modules/ directory of SimpleSAMLphp, or in a checkout of the module
$autoloaders = [dirname(__DIR__, 3) . '/src/_autoload.php', dirname(__DIR__) . '/vendor/autoload.php'];
foreach ($autoloaders as $autoloader) {
    if (is_file($autoloader)) {
        require_once $autoloader;
        break;
    }
}
if (!class_exists(SchemaMigrator::class)) {
    fwrite(STDERR, "Cannot find the autoloader of SimpleSAMLphp\n");
    exit(1);
}

// getopt() ignores unknown options: the password would be exposed for nothing
if (preg_grep('/^--?p/', array_slice((array) $_SERVER['argv'], 1)) !== []) {
    fwrite(STDERR, "The password is not accepted as an argument, where ps and the shell history expose it:\n"
        . "use UCOMFA_DB_PASSWORD or the prompt, and change it if it was real\n");
    exit(1);
}

try {
    $config = Configuration::getInstance();
    $options = getopt('', ['username:']);
    $username = $options['username'] ?? null;
    if (is_string($username)) {
        $password = getenv('UCOMFA_DB_PASSWORD');
        if (!is_string($password)) {
            fwrite(STDOUT, "Password for {$username}: ");
            shell_exec('stty -echo 2>/dev/null');
            $password = rtrim((string) fgets(STDIN), "\r\n");
            shell_exec('stty echo 2>/dev/null');
            fwrite(STDOUT, "\n");
        }
        $config = Configuration::loadFromArray(
            ['database.username' => $username, 'database.password' => $password] + $config->toArray(),
        );
    }

    $from = (new SchemaMigrator(MfaServiceFactory::connection($config)))->migrate(Database::getInstance($config));
    fwrite(STDOUT, $from < SchemaMigrator::VERSION
        ? sprintf("Schema migrated from version %d to %d\n", $from, SchemaMigrator::VERSION)
        : sprintf("Schema already at version %d\n", $from));
} catch (Throwable $e) {
    fwrite(STDERR, 'Migration failed: ' . $e->getMessage() . "\n");
    exit(1);
}
