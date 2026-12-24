<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Repository;

use Exception;
use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\RateLimitService;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

use function array_fill;
use function array_filter;
use function array_map;
use function array_values;
use function implode;
use function preg_match;
use function preg_match_all;
use function str_contains;
use function str_repeat;
use function str_starts_with;
use function trim;

final class SchemaMigratorTest extends MfaTestCase
{
    public function testMysqlComparesKeysByteByByteAndStoresUtcDatesAsDatetime(): void
    {
        $tables = self::createTables('mysql');
        $this->assertCount(5, $tables);
        foreach ($tables as $sql) {
            $this->assertStringContainsString('COLLATE=utf8mb4_bin', $sql);
            $this->assertStringNotContainsString('_ci', $sql);
            // TIMESTAMP converts to and from the time zone of the session, and PHP writes UTC
            $this->assertDoesNotMatchRegularExpression('/\bTIMESTAMP\b/', $sql);
        }
        $this->assertSame(9, preg_match_all('/_at DATETIME\b/', implode("\n", $tables)));
    }


    public function testPgsqlKeepsTimestampsWithoutTimeZone(): void
    {
        $joined = implode("\n", self::createTables('pgsql'));

        $this->assertSame(9, preg_match_all('/_at TIMESTAMP NOT NULL|_at TIMESTAMP NULL/', $joined));
        $this->assertStringNotContainsString('TIME ZONE', $joined);
        $this->assertStringNotContainsString('TIMESTAMPTZ', $joined);
    }


    public function testDatesAreOnlyWrittenByPhpInUtcAndAuditReasonsAreText(): void
    {
        foreach (['mysql', 'pgsql', 'sqlite'] as $driver) {
            $joined = implode("\n", self::createTables($driver));
            $this->assertStringNotContainsString('CURRENT_TIMESTAMP', $joined, $driver);
            $this->assertSame(1, preg_match('/\breason TEXT NULL\b/', $joined), $driver);
            $this->assertSame(1, preg_match(
                '/CREATE TABLE IF NOT EXISTS mfa_schema_version \(version INTEGER NOT NULL PRIMARY KEY\)/',
                implode("\n", SchemaMigrator::statementsForDriver($driver, static fn (string $t): string => $t)),
            ), $driver);
        }
    }


    public function testEveryUidColumnHoldsTheLongestAcceptedUid(): void
    {
        $uid = str_repeat('a', 128);
        $this->assertSame($uid, (new MfaConfig())->extractUid(['uid' => [$uid]]));
        foreach (['mysql', 'pgsql', 'sqlite'] as $driver) {
            preg_match_all('/\b\w*uid VARCHAR\((\d+)\)/', implode("\n", self::createTables($driver)), $matches);
            $this->assertSame(array_fill(0, 6, '128'), $matches[1], $driver);
        }
    }


    public function testTheAuditLogIsIndexedByDateForThePurgeAndTheAdminPanel(): void
    {
        foreach (['mysql', 'pgsql', 'sqlite'] as $driver) {
            $joined = implode("\n", SchemaMigrator::statementsForDriver($driver, static fn (string $t): string => $t));
            $this->assertMatchesRegularExpression('/INDEX .*audit_created.* \(created_at\)/', $joined, $driver);
        }
    }


    public function testMigratesAnEmptyDatabaseIncludingTheRateLimiterTables(): void
    {
        $sspConfig = $this->loadSspConfig('en', 'uco_');
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();

        $db = Database::getInstance($sspConfig);
        $this->assertSame([
            'uco_mfa_audit_log',
            'uco_mfa_rate_limit_cache',
            'uco_mfa_rate_limit_locks',
            'uco_mfa_recovery_codes',
            'uco_mfa_schema_version',
            'uco_mfa_totp',
            'uco_mfa_trusted_devices',
            'uco_mfa_webauthn_credentials',
        ], self::tables($db));
        $this->assertSame([2], self::versions($db));
    }


    public function testAnUpToDateSchemaIsOnlyReadInLaterRequests(): void
    {
        $sspConfig = $this->loadSspConfig();
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
        $db = Database::getInstance($sspConfig);
        $db->write('DROP TABLE mfa_totp');

        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();

        $this->assertNotContains('mfa_totp', self::tables($db));
        $this->assertSame([2], self::versions($db));
    }


    public function testAnOutdatedSchemaIsMigratedOnTheNextRequest(): void
    {
        $sspConfig = $this->loadSspConfig();
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
        $db = Database::getInstance($sspConfig);
        $db->write('DROP TABLE mfa_totp');
        $db->write('DROP TABLE IF EXISTS mfa_rate_limit_locks');
        $db->write('CREATE TABLE IF NOT EXISTS mfa_schema_version (version INTEGER NOT NULL)');
        $db->write('DELETE FROM mfa_schema_version');
        $db->write('INSERT INTO mfa_schema_version (version) VALUES (0)');

        $repository = $this->createServices(sspConfig: $sspConfig)->repository;
        $repository->saveTotp('alice', 'enc', 1700000000);

        $this->assertNotNull($repository->getTotp('alice'));
        $this->assertContains('mfa_rate_limit_locks', self::tables($db));
        $this->assertSame([2], self::versions($db));
    }


    public function testAnUpgradeStoppedBeforeRecordingItsVersionIsFinishedOnTheNextRequest(): void
    {
        $sspConfig = $this->loadSspConfig();
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
        $db = Database::getInstance($sspConfig);
        $db->write('UPDATE mfa_schema_version SET version = 1');

        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();

        $this->assertSame([2], self::versions($db));
    }


    public function testASlowerRequestDoesNotTakeTheVersionBack(): void
    {
        $sspConfig = $this->loadSspConfig();
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
        $db = Database::getInstance($sspConfig);
        // What a request that found an empty database leaves if another one finishes first
        $db->write('INSERT INTO mfa_schema_version (version) VALUES (1)');
        $this->assertSame(2, SchemaMigrator::currentVersion($db));
        $db->write('DELETE FROM mfa_schema_version WHERE version = 2');

        $this->assertSame(1, (new SchemaMigrator(MfaServiceFactory::connection($sspConfig)))->migrate($db));
        $this->assertSame([2], self::versions($db));
    }


    public function testAFailedUpgradeIsNotRecorded(): void
    {
        $sspConfig = $this->loadSspConfig();
        $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
        $db = Database::getInstance($sspConfig);
        $db->write('DROP TABLE mfa_trusted_devices');
        $db->write('UPDATE mfa_schema_version SET version = 1');

        try {
            $this->createServices(sspConfig: $sspConfig)->repository->queryAuditLog();
            $this->fail('The upgrade must fail');
        } catch (Exception $e) {
            $this->assertStringContainsString('no such table', $e->getMessage());
        }
        $this->assertSame([1], self::versions($db));
    }


    public function testAnEmptyVersionTableMeansNoSchema(): void
    {
        $sspConfig = $this->loadSspConfig();
        $db = Database::getInstance($sspConfig);
        $db->write('CREATE TABLE mfa_schema_version (version INTEGER NOT NULL)');

        $migrator = new SchemaMigrator(MfaServiceFactory::connection($sspConfig));

        $this->assertSame(0, $migrator->migrate($db));
        $this->assertContains('mfa_totp', self::tables($db));
        $this->assertSame(2, $migrator->migrate($db));
    }


    public function testAPrefixThatBreaksTheSqlRefusesTheLogin(): void
    {
        foreach (['uco-', 'a b', 'x;', "o'", 'o"', 'o`'] as $prefix) {
            $services = $this->createServices(sspConfig: $this->loadSspConfig('en', $prefix));
            $config = [];
            $filter = new MfaFilter($config, null);
            $filter->setTestDoubles($services, Session::getSessionFromRequest(), new Request(), static fn () => null);
            $state = ['Attributes' => ['uid' => ['alice']]];
            $error = null;
            $log = $this->captureLog(static function () use ($filter, $state, &$error): void {
                try {
                    $filter->process($state);
                } catch (Exception $error) {
                }
            });

            $this->assertInstanceOf(SamlError::class, $error, $prefix);
            $this->assertStringContainsString('Database error', $log, $prefix);
        }
    }


    public function testTheRateLimiterTablesAreLeftAloneWhenTheyAlreadyExist(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        RateLimitService::cacheAdapter(MfaServiceFactory::connection($sspConfig), 'mfa_rate_limit_cache')->createTable();

        $services->repository->queryAuditLog();

        $db = Database::getInstance($sspConfig);
        $this->assertSame([2], self::versions($db));
        $this->assertContains('mfa_rate_limit_cache', self::tables($db));
    }


    /**
     * @return list<string>
     */
    private static function createTables(string $driver): array
    {
        return array_values(array_filter(
            SchemaMigrator::statementsForDriver($driver, static fn (string $t): string => $t),
            static fn (string $sql): bool => str_starts_with(trim($sql), 'CREATE TABLE')
                && !str_contains($sql, 'mfa_schema_version'),
        ));
    }


    /**
     * @return array<mixed>
     */
    private static function tables(Database $db): array
    {
        return $db->readPrimary(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%mfa_%' ORDER BY name",
        )->fetchAll(PDO::FETCH_COLUMN);
    }


    /**
     * @return list<int>
     */
    private static function versions(Database $db): array
    {
        $table = $db->applyPrefix('mfa_schema_version');
        try {
            $versions = $db->readPrimary("SELECT version FROM {$table}")->fetchAll(PDO::FETCH_COLUMN);
        } catch (Exception) {
            return [];
        }

        return array_values(array_map('intval', $versions));
    }
}
