<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Repository;

use PDO;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Module\ucomfa\Service\RecoveryCodeService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\NullLoggingHandler;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Component\Process\Process;

use function array_count_values;
use function array_fill;
use function array_map;
use function bin2hex;
use function dirname;
use function getenv;
use function is_string;
use function microtime;
use function random_bytes;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

use const PHP_BINARY;

/**
 * Real parallel requests, on SQLite or on the server in UCOMFA_TEST_DSN, UCOMFA_TEST_USERNAME and UCOMFA_TEST_PASSWORD.
 */
final class ConcurrencyTest extends MfaTestCase
{
    private const int REQUESTS = 6;


    private string $dsn;

    private string $prefix;

    private ?string $file = null;


    protected function setUp(): void
    {
        parent::setUp();
        $dsn = getenv('UCOMFA_TEST_DSN');
        if (!is_string($dsn) || $dsn === '') {
            $this->file = (string) tempnam(sys_get_temp_dir(), 'ucomfa_db_');
            $dsn = 'sqlite:' . $this->file;
        }
        $this->dsn = $dsn;
        $this->prefix = 't' . bin2hex(random_bytes(4)) . '_';
    }


    protected function tearDown(): void
    {
        if ($this->file !== null) {
            @unlink($this->file);
        }
        parent::tearDown();
    }


    public static function configuration(string $dsn, string $prefix): Configuration
    {
        $config = Configuration::loadFromArray([
            'secretsalt' => 'test-secret-salt',
            'logging.handler' => NullLoggingHandler::class,
            'database.dsn' => $dsn,
            'database.username' => getenv('UCOMFA_TEST_USERNAME') ?: null,
            'database.password' => getenv('UCOMFA_TEST_PASSWORD') ?: null,
            'database.persistent' => false,
            'database.prefix' => $prefix,
        ], '[ARRAY]', 'simplesaml');
        Configuration::setPreLoadedConfig($config, 'config.php');

        return $config;
    }


    public function testTheFirstRequestsMigrateAtTheSameTime(): void
    {
        for ($round = 0; $round < 3; $round++) {
            $this->prefix = 't' . bin2hex(random_bytes(4)) . '_';

            $this->assertSame(array_fill(0, self::REQUESTS, 'ok'), $this->inParallel('migrate'));

            $config = self::configuration($this->dsn, $this->prefix);
            $db = Database::getInstance($config);
            $table = $db->applyPrefix('mfa_schema_version');
            $versions = $db->readPrimary("SELECT version FROM {$table}")->fetchAll(PDO::FETCH_COLUMN);
            $this->assertSame([SchemaMigrator::VERSION], array_map('intval', $versions));
            $this->assertNotNull($this->createServices(sspConfig: $config)->rateLimits->attempt('alice'));
        }
    }


    public function testTheFirstRequestsAfterAnUpgradeMigrateAtTheSameTime(): void
    {
        for ($round = 0; $round < 3; $round++) {
            $this->prefix = 't' . bin2hex(random_bytes(4)) . '_';
            $db = Database::getInstance(self::configuration($this->dsn, $this->prefix));
            self::createVersion1($db);
            $devices = $db->applyPrefix('mfa_trusted_devices');
            $db->write(
                "INSERT INTO {$devices} (uid, token_hash, device_label, expires_at, created_at)"
                . " VALUES ('alice', 'hash', 'Firefox on Linux', '2100-01-01 00:00:00', '2026-01-01 00:00:00')",
            );

            $this->assertSame(array_fill(0, self::REQUESTS, 'ok'), $this->inParallel('migrate'));

            $table = $db->applyPrefix('mfa_schema_version');
            $versions = $db->readPrimary("SELECT version FROM {$table}")->fetchAll(PDO::FETCH_COLUMN);
            $this->assertSame([SchemaMigrator::VERSION], array_map('intval', $versions));
            $rows = $db->readPrimary("SELECT uid, device_label, method FROM {$devices}")->fetchAll(PDO::FETCH_ASSOC);
            $this->assertSame([['uid' => 'alice', 'device_label' => 'Firefox on Linux', 'method' => null]], $rows);
        }
    }


    public function testARecoveryCodeIsAcceptedOnlyOnce(): void
    {
        $services = $this->createServices(sspConfig: self::configuration($this->dsn, $this->prefix));
        // Slow to verify, so that every request reads the code before the first one deletes it
        $codes = new RecoveryCodeService($services->repository, new NativePasswordHasher(cost: 12));
        foreach ($codes->generateForUser('alice', 3) as $code) {
            $this->assertEquals(
                ['accepted' => 1, 'refused' => self::REQUESTS - 1],
                array_count_values($this->inParallel('recover', $code)),
            );
        }
    }


    private static function createVersion1(Database $db): void
    {
        foreach (SchemaMigrator::statementsForDriver($db->getDriver(), $db->applyPrefix(...)) as $sql) {
            $db->write($sql);
        }
        $db->write('INSERT INTO ' . $db->applyPrefix('mfa_schema_version') . ' (version) VALUES (1)');
    }


    /**
     * @return list<string> What each request answers
     */
    private function inParallel(string $task, string $code = ''): array
    {
        $start = (string) (microtime(true) + 0.7);
        $worker = dirname(__DIR__) . '/Support/concurrent-worker.php';
        $processes = [];
        for ($i = 0; $i < self::REQUESTS; $i++) {
            $process = new Process([PHP_BINARY, $worker], env: [
                'UCOMFA_TEST_DSN' => $this->dsn,
                'START' => $start,
                'TASK' => $task,
                'PREFIX' => $this->prefix,
                'CODE' => $code,
            ]);
            $process->start();
            $processes[] = $process;
        }

        return array_map(static function (Process $process): string {
            $process->wait();

            return $process->getOutput() . $process->getErrorOutput();
        }, $processes);
    }
}
