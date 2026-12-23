<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use PDO;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function array_column;
use function base64_encode;
use function time;
use function ucomfa_hook_cron;

final class PurgeServiceTest extends MfaTestCase
{
    private const int NOW = 1700000000;

    private const int DAY = 86400;


    private Configuration $sspConfig;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
    }


    public function testPurgesExpiredRowsAndKeepsCurrentOnes(): void
    {
        $services = $this->services(auditRetentionDays: 30);
        $this->seed($services);

        $summary = $services->purge()->runCron('daily', self::NOW);

        $this->assertSame(['valid'], $this->deviceHashes());
        $this->assertSame(['recent', 'at-cutoff'], $this->auditActions($services));
        $this->assertSame(['ucomfa:live'], $this->cacheIds());
        $this->assertSame('ucomfa: removed 2 expired trusted devices and 1 audit entries older than 30 days', $summary);
    }


    public function testDifferentTagDoesNothing(): void
    {
        $services = $this->services(cronTag: 'hourly');
        $this->seed($services);

        $this->assertNull($services->purge()->runCron('daily', self::NOW));

        $this->assertCount(3, $this->deviceHashes());
        $this->assertCount(3, $this->auditActions($services));
        $this->assertCount(2, $this->cacheIds());
    }


    public function testDisabledRetentionKeepsTheAuditButPurgesTheRest(): void
    {
        $services = $this->services(auditRetentionDays: 0);
        $this->seed($services);

        $summary = $services->purge()->runCron('daily', self::NOW);

        $this->assertSame(['recent', 'at-cutoff', 'old'], $this->auditActions($services));
        $this->assertSame(['valid'], $this->deviceHashes());
        $this->assertSame(['ucomfa:live'], $this->cacheIds());
        $this->assertSame('ucomfa: removed 2 expired trusted devices; audit retention disabled', $summary);
    }


    public function testRunsOnADatabaseWithoutTheSchemaYet(): void
    {
        $summary = $this->services()->purge()->runCron('daily', self::NOW);

        $this->assertSame(
            'ucomfa: removed 0 expired trusted devices and 0 audit entries older than 365 days',
            $summary,
        );
    }


    public function testOneDayRetentionStillPurgesTheAudit(): void
    {
        $services = $this->services(auditRetentionDays: 1);
        $services->repository->audit('alice', 'alice', 'old', null, null, self::NOW - 2 * self::DAY);

        $services->purge()->runCron('daily', self::NOW);

        $this->assertSame([], $this->auditActions($services));
    }


    public function testCronHookReportsTheSummaryOnlyForItsTag(): void
    {
        require_once __DIR__ . '/../../../hooks/hook_cron.php';
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => base64_encode('0123456789abcdef0123456789abcdef'),
            'cron_tag' => 'nightly',
        ], '[ARRAY]'), 'module_ucomfa.php');
        $this->services()->repository->insertTrustedDevice('alice', 'gone', null, null, time() - 1, MfaMethod::Totp);

        $summary = [];
        $croninfo = ['summary' => &$summary, 'tag' => 'daily'];
        ucomfa_hook_cron($croninfo);
        $this->assertSame([], $summary);
        $this->assertSame(['gone'], $this->deviceHashes());

        $croninfo['tag'] = 'nightly';
        ucomfa_hook_cron($croninfo);
        $this->assertSame(
            ['ucomfa: removed 1 expired trusted devices and 0 audit entries older than 365 days'],
            $summary,
        );
        $this->assertSame([], $this->deviceHashes());
    }


    private function services(string $cronTag = 'daily', int $auditRetentionDays = 365): MfaServiceFactory
    {
        return new MfaServiceFactory(
            new MfaConfig(
                rpId: 'localhost',
                allowedOrigins: ['http://localhost'],
                encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
                cronTag: $cronTag,
                auditRetentionDays: $auditRetentionDays,
            ),
            Database::getInstance($this->sspConfig),
            sspConfig: $this->sspConfig,
        );
    }


    private function seed(MfaServiceFactory $services): void
    {
        $repo = $services->repository;
        $repo->insertTrustedDevice(
            'alice',
            'expired',
            null,
            null,
            self::NOW - 1,
            MfaMethod::Totp,
            self::NOW - 40 * self::DAY,
        );
        $repo->insertTrustedDevice(
            'alice',
            'at-now',
            null,
            null,
            self::NOW,
            MfaMethod::Totp,
            self::NOW - 30 * self::DAY,
        );
        $repo->insertTrustedDevice(
            'bob',
            'valid',
            null,
            null,
            self::NOW + 1,
            MfaMethod::Totp,
            self::NOW - 29 * self::DAY,
        );

        $repo->audit('alice', 'alice', 'old', null, null, self::NOW - 30 * self::DAY - 1);
        $repo->audit('alice', 'alice', 'at-cutoff', null, null, self::NOW - 30 * self::DAY);
        $repo->audit('bob', 'bob', 'recent', null, null, self::NOW - self::DAY);

        $db = Database::getInstance($this->sspConfig);
        $cache = $db->applyPrefix('mfa_rate_limit_cache');
        foreach (['ucomfa:stale' => time() - 3600, 'ucomfa:live' => time()] as $id => $storedAt) {
            $db->write(
                "INSERT INTO {$cache} (item_id, item_data, item_lifetime, item_time)
                 VALUES (:id, :data, :lifetime, :time)",
                [
                    'id' => $id,
                    'data' => 'x',
                    'lifetime' => [900, PDO::PARAM_INT],
                    'time' => [$storedAt, PDO::PARAM_INT],
                ],
            );
        }
    }


    /**
     * @return list<string>
     */
    private function deviceHashes(): array
    {
        $db = Database::getInstance($this->sspConfig);
        $rows = $db->readPrimary('SELECT token_hash FROM ' . $db->applyPrefix('mfa_trusted_devices') . ' ORDER BY id')
            ->fetchAll(PDO::FETCH_COLUMN);

        /** @var list<string> $rows */
        return $rows;
    }


    /**
     * @return list<string>
     */
    private function auditActions(MfaServiceFactory $services): array
    {
        return array_column($services->repository->queryAuditLog(), 'action');
    }


    /**
     * @return list<string>
     */
    private function cacheIds(): array
    {
        $db = Database::getInstance($this->sspConfig);
        $table = $db->applyPrefix('mfa_rate_limit_cache');
        $rows = $db->readPrimary("SELECT item_id FROM {$table} ORDER BY item_id")->fetchAll(PDO::FETCH_COLUMN);

        /** @var list<string> $rows */
        return $rows;
    }
}
