<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

// A3: buckets are keyed by sha256(uid|ip), so rotating source IPs resets the budget for the same uid.
final class RateLimitUidCapTest extends MfaTestCase
{
    public function testSameUserSharesTheBudgetAcrossSourceAddresses(): void
    {
        $rl = $this->createServices()->rateLimits;
        $now = 1700000000;

        for ($i = 0; $i < 5; $i++) {
            $key = $rl->bucketKey('verify', 'alice', '198.51.100.' . $i);
            $rl->recordFailure($key, $now);
        }

        $fresh = $rl->bucketKey('verify', 'alice', '203.0.113.77');
        $this->assertTrue(
            $rl->isBlocked($fresh, $now + 1),
            'Five failures for the same uid from different IPs must lock the uid',
        );
    }
}
