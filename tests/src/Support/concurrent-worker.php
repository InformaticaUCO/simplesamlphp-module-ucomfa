<?php

/**
 * One of the parallel requests of ConcurrencyTest: START, TASK, PREFIX and CODE come in the environment
 */

declare(strict_types=1);

use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Test\Module\ucomfa\Repository\ConcurrencyTest;

require_once dirname(__DIR__, 3) . '/vendor/autoload.php';

$config = ConcurrencyTest::configuration((string) getenv('UCOMFA_TEST_DSN'), (string) getenv('PREFIX'));
$db = Database::getInstance($config);
$mfaConfig = new MfaConfig(
    rpId: 'localhost',
    allowedOrigins: ['http://localhost'],
    encryptionKey: base64_encode(str_repeat('k', 32)),
);
$services = new MfaServiceFactory($mfaConfig, $db, sspConfig: $config);

$wait = (float) getenv('START') - microtime(true);
if ($wait > 0) {
    usleep((int) ($wait * 1_000_000));
}
try {
    echo match (getenv('TASK')) {
        'migrate' => $services->repository->hasAnyMethod('alice') ? 'enrolled' : 'ok',
        default => $services->recoveryCodes->verifyAndConsume('alice', (string) getenv('CODE')) ? 'accepted' : 'refused',
    };
} catch (Throwable $e) {
    echo $e->getMessage();
}
