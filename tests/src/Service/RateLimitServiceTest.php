<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Bridge\PhpUnit\ClockMock;

final class RateLimitServiceTest extends MfaTestCase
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


    public function testLocksAfterMaxAttemptsAndUnlocksAfterTheWindow(): void
    {
        $services = $this->createServices();
        $services->repository->hasAnyMethod('alice');
        $rl = $services->rateLimits;

        for ($i = 1; $i <= 4; $i++) {
            $this->assertSame(5 - $i, $rl->attempt('alice')?->getRemainingTokens(), 'attempt ' . $i);
        }

        // The 5th attempt is the last one: if it fails, the user is locked until the window ends
        $last = $rl->attempt('alice');
        $this->assertNotNull($last);
        $this->assertSame(0, $last->getRemainingTokens());
        $this->assertSame(self::NOW + 900, $last->getRetryAfter()->getTimestamp());
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(899);
        $this->assertNull($rl->attempt('alice'));
        ClockMock::sleep(2);
        $this->assertNotNull($rl->attempt('alice'));

        // A success resets the user
        $rl->reset('alice');
        for ($i = 1; $i <= 5; $i++) {
            $this->assertNotNull($rl->attempt('alice'), 'after reset ' . $i);
        }
        $this->assertNull($rl->attempt('alice'));
    }
}
