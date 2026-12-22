<?php

/**
 * One of the parallel requests of ConcurrencyTest: concurrent-worker.php START TASK PREFIX [CODE]
 */

declare(strict_types=1);

use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Test\Module\ucomfa\Repository\ConcurrencyTest;

require_once dirname(__DIR__, 3) . '/vendor/autoload.php';

[, $start, $task, $prefix] = $argv;
$config = ConcurrencyTest::configuration((string) getenv('UCOMFA_TEST_DSN'), $prefix);
$db = Database::getInstance($config);
$services = new MfaServiceFactory(new MfaConfig(rpId: 'localhost', allowedOrigins: ['http://localhost']), $db, sspConfig: $config);

$wait = (float) $start - microtime(true);
if ($wait > 0) {
    usleep((int) ($wait * 1_000_000));
}
try {
    echo match ($task) {
        'migrate' => $services->repository->hasAnyMethod('alice') ? 'enrolled' : 'ok',
        default => $services->recoveryCodes->verifyAndConsume('alice', $argv[4]) ? 'accepted' : 'refused',
    };
} catch (Throwable $e) {
    echo $e->getMessage();
}
