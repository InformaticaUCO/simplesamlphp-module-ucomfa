<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class RateLimitServiceTest extends MfaTestCase
{
    public function testLocksAfterMaxAttemptsAndUnlocksAfterWindow(): void
    {
        $services = $this->createServices();
        $key = $services->rateLimits->bucketKey('verify', 'alice', '198.51.100.5');
        $now = 1700000000;

        for ($i = 1; $i <= 4; $i++) {
            $this->assertFalse($services->rateLimits->recordFailure($key, $now + $i));
            $this->assertFalse($services->rateLimits->isBlocked($key, $now + $i));
        }

        // 5th attempt triggers lock
        $this->assertTrue($services->rateLimits->recordFailure($key, $now + 5));
        $this->assertTrue($services->rateLimits->isBlocked($key, $now + 10));

        // Still locked before window expires, unlocked after 900s
        $this->assertTrue($services->rateLimits->isBlocked($key, $now + 800));
        $this->assertFalse($services->rateLimits->isBlocked($key, $now + 1000));

        // Reset clears bucket
        $services->rateLimits->recordFailure($key, $now + 1100);
        $services->rateLimits->reset($key);
        $this->assertNull($services->repository->getRateLimit($key));
    }
}
