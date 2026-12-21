<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Model\RateLimitState;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class RateLimitServiceSecurityTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    public function testBucketKeysAreIsolatedPerScopeAndUser(): void
    {
        $rl = $this->createServices()->rateLimits;

        $base = $rl->bucketKey('verify', 'alice', '198.51.100.5');
        $this->assertStringStartsWith('verify:', $base);
        $this->assertSame($base, $rl->bucketKey('verify', 'alice', '198.51.100.5'));
        $this->assertNotSame($base, $rl->bucketKey('reauth', 'alice', '198.51.100.5'));
        $this->assertNotSame($base, $rl->bucketKey('verify', 'bob', '198.51.100.5'));
        $this->assertNotSame(
            $rl->bucketKey('verify', 'ab', 'c'),
            $rl->bucketKey('verify', 'a', 'bc'),
        );
        $this->assertNotSame($rl->bucketKey('verify', 'alice', 'x'), $rl->bucketKey('verify', 'x', 'alice'));
        $this->assertNotSame($rl->bucketKey('verify', 'a', 'b'), $rl->bucketKey('verifya', '', 'b'));
    }


    public function testFailuresOfOneBucketDoNotBlockAnother(): void
    {
        $rl = $this->createServices()->rateLimits;
        $victim = $rl->bucketKey('verify', 'alice', '198.51.100.5');
        $other = $rl->bucketKey('verify', 'bob', '198.51.100.5');

        for ($i = 0; $i < 5; $i++) {
            $rl->recordFailure($victim, self::NOW);
        }

        $this->assertTrue($rl->isBlocked($victim, self::NOW + 1));
        $this->assertFalse($rl->isBlocked($other, self::NOW + 1));
    }


    public function testLockExpiresExactlyWhenWindowEnds(): void
    {
        $rl = $this->createServices()->rateLimits;
        $key = $rl->bucketKey('verify', 'alice', '198.51.100.5');

        for ($i = 0; $i < 5; $i++) {
            $rl->recordFailure($key, self::NOW);
        }

        $this->assertTrue($rl->isBlocked($key, self::NOW + 899));
        $this->assertFalse($rl->isBlocked($key, self::NOW + 900));
    }


    public function testFailuresOutsideTheWindowDoNotAccumulate(): void
    {
        $rl = $this->createServices()->rateLimits;

        $inside = $rl->bucketKey('verify', 'alice', null);
        for ($i = 0; $i < 4; $i++) {
            $rl->recordFailure($inside, self::NOW);
        }
        $this->assertTrue($rl->recordFailure($inside, self::NOW + 899));

        $outside = $rl->bucketKey('verify', 'bob', null);
        for ($i = 0; $i < 4; $i++) {
            $rl->recordFailure($outside, self::NOW);
        }
        $this->assertFalse($rl->recordFailure($outside, self::NOW + 900));
    }


    public function testExpiredUnlockedWindowIsPurgedOnlyOnceTheWindowHasElapsed(): void
    {
        $services = $this->createServices();
        $rl = $services->rateLimits;
        $key = $rl->bucketKey('verify', 'alice', null);
        $rl->recordFailure($key, self::NOW);

        $this->assertFalse($rl->isBlocked($key, self::NOW + 899));
        $this->assertNotNull($services->repository->getRateLimit($key));

        $this->assertFalse($rl->isBlocked($key, self::NOW + 900));
        $this->assertNull($services->repository->getRateLimit($key));
    }


    public function testThresholdAndWindowComeFromConfiguration(): void
    {
        $config = new MfaConfig(
            rpId: 'localhost',
            encryptionKey: 'x',
            rateLimitMaxAttempts: 3,
            rateLimitWindowSec: 60,
        );
        $rl = $this->createServices($config)->rateLimits;
        $key = $rl->bucketKey('verify', 'alice', null);

        $this->assertFalse($rl->recordFailure($key, self::NOW));
        $this->assertFalse($rl->recordFailure($key, self::NOW + 1));
        $this->assertTrue($rl->recordFailure($key, self::NOW + 2));
        $this->assertTrue($rl->isBlocked($key, self::NOW + 61));
        $this->assertFalse($rl->isBlocked($key, self::NOW + 62));
    }


    public function testFailureInsideActiveLockKeepsBucketLocked(): void
    {
        $services = $this->createServices();
        $rl = $services->rateLimits;
        $key = $rl->bucketKey('verify', 'alice', null);
        $services->repository->saveRateLimit(new RateLimitState($key, 5, self::NOW, self::NOW + 900));

        $this->assertTrue($rl->recordFailure($key, self::NOW + 10));
        $this->assertTrue($rl->isBlocked($key, self::NOW + 11));
    }
}
