<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\ucomfa\Service\RateLimitLockStore;
use Symfony\Bridge\PhpUnit\ClockMock;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;

final class RateLimitLockStoreTest extends TestCase
{
    private const int NOW = 1700000000;


    protected function setUp(): void
    {
        ClockMock::withClockMock(self::NOW);
    }


    protected function tearDown(): void
    {
        ClockMock::withClockMock(false);
    }


    public function testWaitsForALockThatIsReleasedInTime(): void
    {
        $attempts = 0;
        $inner = $this->createStub(PersistingStoreInterface::class);
        $inner->method('save')->willReturnCallback(static function () use (&$attempts): void {
            if (++$attempts < 4) {
                throw new LockConflictedException();
            }
        });

        (new RateLimitLockStore($inner))->waitAndSave(new Key('alice'));

        $this->assertSame(4, $attempts);
        $this->assertEqualsWithDelta(self::NOW + 0.3, ClockMock::microtime(true), 0.05);
    }


    public function testGivesUpOnALockThatIsNeverFree(): void
    {
        $inner = new InMemoryStore();
        (new LockFactory($inner))->createLock('alice', autoRelease: false)->acquire();
        $lock = (new LockFactory(new RateLimitLockStore($inner)))->createLock('alice');

        try {
            $lock->acquire(true);
            $this->fail('The lock was acquired twice');
        } catch (LockConflictedException $e) {
            $this->assertSame(
                'no lock for the rate limiter in 5 s, its table may reject writes',
                $e->getMessage(),
            );
            $this->assertInstanceOf(LockConflictedException::class, $e->getPrevious());
        }
        $this->assertEqualsWithDelta(self::NOW + 5, ClockMock::microtime(true), 0.15);
    }


    public function testReleasesTheLock(): void
    {
        $inner = new InMemoryStore();
        $lock = (new LockFactory(new RateLimitLockStore($inner)))->createLock('alice');

        $lock->acquire(true);
        $this->assertTrue($lock->isAcquired());
        $this->assertFalse((new LockFactory($inner))->createLock('alice')->acquire());

        $lock->release();
        $this->assertTrue((new LockFactory($inner))->createLock('alice')->acquire());
    }


    public function testRenewsTheLock(): void
    {
        $key = new Key('alice');
        $inner = $this->createMock(PersistingStoreInterface::class);
        $inner->expects($this->once())->method('putOffExpiration')->with($key, 300.0);

        (new RateLimitLockStore($inner))->putOffExpiration($key, 300.0);
    }
}
