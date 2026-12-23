<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use PDO;
use PDOException;
use ReflectionProperty;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\RateLimitService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Bridge\PhpUnit\ClockMock;

use function array_map;

final class RateLimitServiceSecurityTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    protected function setUp(): void
    {
        parent::setUp();
        ClockMock::withClockMock(self::NOW);
    }


    protected function tearDown(): void
    {
        ClockMock::withClockMock(false);
        parent::tearDown();
    }


    public function testFailuresOfOneUserDoNotBlockAnother(): void
    {
        $rl = $this->rateLimits();

        $this->exhaust($rl, 'alice', 5);

        $this->assertNull($rl->attempt('alice'));
        $this->assertNotNull($rl->attempt('bob'));
    }


    public function testUsersAreComparedExactly(): void
    {
        $rl = $this->rateLimits();

        $this->exhaust($rl, 'alice', 5);

        $this->assertNotNull($rl->attempt('Alice'));
        $this->assertNotNull($rl->attempt('alice '));
    }


    public function testAttemptsOutsideTheWindowDoNotAccumulate(): void
    {
        $rl = $this->rateLimits();

        $this->exhaust($rl, 'alice', 4);
        $this->exhaust($rl, 'bob', 4);
        ClockMock::sleep(899);
        $this->assertSame(0, $rl->attempt('alice')?->getRemainingTokens());
        ClockMock::sleep(2);
        $this->assertSame(4, $rl->attempt('bob')?->getRemainingTokens());
    }


    public function testWindowsComeFromConfiguration(): void
    {
        $rl = $this->rateLimits([['max_attempts' => 3, 'window_sec' => 60]]);

        $this->assertNull($this->exhaust($rl, 'alice', 2));
        $this->assertSame(self::NOW + 60, $this->exhaust($rl, 'alice', 1));
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(61);
        $this->assertNotNull($rl->attempt('alice'));
    }


    public function testLongerWindowsCapTheAttemptsAcrossShortOnes(): void
    {
        $rl = $this->rateLimits();

        // 5 every 15 minutes, 10 every hour, 20 every day
        $this->assertSame(self::NOW + 900, $this->exhaust($rl, 'alice', 5));
        ClockMock::sleep(901);
        $this->assertSame(self::NOW + 3600, $this->exhaust($rl, 'alice', 5));
        ClockMock::sleep(900);
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(1800);
        $this->assertSame(self::NOW + 3601 + 900, $this->exhaust($rl, 'alice', 5));
        ClockMock::sleep(901);
        $this->assertSame(self::NOW + 86400, $this->exhaust($rl, 'alice', 5));
        ClockMock::sleep(3600);
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(86400 - 3600 - 4502 - 1);
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(3);
        $this->assertNotNull($rl->attempt('alice'));
    }


    public function testRefusedAttemptsAreNotChargedToTheLongerWindows(): void
    {
        $rl = $this->rateLimits();
        $this->exhaust($rl, 'alice', 5);

        for ($i = 0; $i < 30; $i++) {
            $this->assertNull($rl->attempt('alice'));
        }

        ClockMock::sleep(901);
        $this->assertSame(self::NOW + 3600, $this->exhaust($rl, 'alice', 5));
    }


    public function testResetForgetsEveryWindowOfTheUser(): void
    {
        $rl = $this->rateLimits();
        $this->exhaust($rl, 'alice', 5);
        ClockMock::sleep(901);
        $this->exhaust($rl, 'alice', 4);

        $rl->reset('alice');

        $this->assertSame(self::NOW + 901 + 900, $this->exhaust($rl, 'alice', 5));
    }


    public function testTwoInstancesOnTheSameDatabaseShareTheBudget(): void
    {
        $sspConfig = $this->loadSspConfig();
        $first = $this->rateLimits(sspConfig: $sspConfig);
        $second = $this->rateLimits(sspConfig: $sspConfig);

        $accepted = [];
        for ($i = 0; $i < 4; $i++) {
            foreach ([$first, $second] as $rl) {
                $accepted[] = $rl->attempt('alice') !== null;
            }
        }

        $this->assertSame([true, true, true, true, true, false, false, false], $accepted);
    }


    public function testEveryWindowKeepsItsOwnCount(): void
    {
        // The last two read the same, 2160, without a separator
        foreach ([[[2, 60], [2, 120]], [[2, 60], [3, 60]], [[2, 160], [21, 60]]] as $windows) {
            $rl = $this->rateLimits(array_map(
                static fn (array $w): array => ['max_attempts' => $w[0], 'window_sec' => $w[1]],
                $windows,
            ));

            $this->assertSame(1, $rl->attempt('alice')?->getRemainingTokens());
            $this->assertSame(0, $rl->attempt('alice')?->getRemainingTokens());
        }
    }


    public function testCountsLiveInPrefixedTablesOfTheModuleDatabase(): void
    {
        $sspConfig = $this->loadSspConfig('en', 'uco_');
        $this->rateLimits(sspConfig: $sspConfig)->attempt('alice');

        $tables = Database::getInstance($sspConfig)
            ->read("SELECT name FROM sqlite_master WHERE name LIKE 'uco_mfa_rate_limit_%' ORDER BY name")
            ->fetchAll(PDO::FETCH_COLUMN);
        $this->assertSame(['uco_mfa_rate_limit_cache', 'uco_mfa_rate_limit_locks'], $tables);
    }


    public function testAnUnusableTableIsReportedWithItsCause(): void
    {
        $sspConfig = $this->loadSspConfig();
        $rl = $this->rateLimits(sspConfig: $sspConfig);
        Database::getInstance($sspConfig)->write('ALTER TABLE mfa_rate_limit_cache RENAME COLUMN item_data TO gone');

        try {
            $rl->attempt('alice');
            $this->fail('Expected RuntimeException');
        } catch (RuntimeException $e) {
            $this->assertSame('ucomfa: the rate limiter cannot use its table', $e->getMessage());
            $this->assertInstanceOf(PDOException::class, $e->getPrevious());
        }
    }


    public function testTheCredentialsOfTheDatabaseAreUsed(): void
    {
        $connection = ['dsn' => 'sqlite::memory:', 'username' => 'mfa', 'password' => 'secret', 'options' => [1 => 2]];

        $cache = RateLimitService::cacheAdapter($connection, 'cache');

        foreach ([$cache, RateLimitService::lockStore($connection, 'locks')] as $store) {
            $used = [];
            foreach (['username', 'password', 'connectionOptions'] as $property) {
                $used[] = (new ReflectionProperty($store, $property))->getValue($store);
            }
            $this->assertSame(['mfa', 'secret', [1 => 2]], $used);
        }
    }


    private function exhaust(RateLimitService $rl, string $uid, int $attempts): ?int
    {
        $until = null;
        for ($i = 1; $i <= $attempts; $i++) {
            $attempt = $rl->attempt($uid);
            $this->assertNotNull($attempt, 'attempt ' . $i);
            $until = $attempt->getRemainingTokens() === 0 ? $attempt->getRetryAfter()->getTimestamp() : null;
        }

        return $until;
    }


    /**
     * @param list<array<string, int>> $rateLimit
     */
    private function rateLimits(array $rateLimit = [], ?Configuration $sspConfig = null): RateLimitService
    {
        $config = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'rate_limit' => $rateLimit,
        ], '[ARRAY]'));
        $sspConfig ??= $this->loadSspConfig();

        $services = new MfaServiceFactory($config, Database::getInstance($sspConfig));
        $services->repository->hasAnyMethod('alice');

        return $services->rateLimits;
    }
}
