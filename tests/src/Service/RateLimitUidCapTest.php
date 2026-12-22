<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

// A3: buckets were keyed by sha256(uid|ip), so rotating source IPs reset the budget for the same uid.
final class RateLimitUidCapTest extends MfaTestCase
{
    public function testSameUserSharesTheBudgetAcrossSourceAddresses(): void
    {
        $services = $this->createServices();
        $services->repository->hasAnyMethod('alice');
        $rl = $services->rateLimits;

        for ($i = 0; $i < 5; $i++) {
            $this->assertNotNull($rl->attempt('alice'));
        }

        $this->assertNull($rl->attempt('alice'), 'Five failures for the same uid must lock the uid');
    }
}
