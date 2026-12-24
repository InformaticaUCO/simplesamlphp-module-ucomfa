<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use Symfony\Component\Lock\BlockingStoreInterface;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\PersistingStoreInterface;

/**
 * Limits the wait for a lock: PdoStore takes any failed INSERT for a lock in use, and Lock retries without end.
 */
final class RateLimitLockStore implements BlockingStoreInterface
{
    private const int MAX_WAIT_SEC = 5;

    private const int RETRY_USEC = 100_000;


    public function __construct(private readonly PersistingStoreInterface $store)
    {
    }


    public function waitAndSave(Key $key): void
    {
        $deadline = hrtime(true) + self::MAX_WAIT_SEC * 1_000_000_000;
        while (true) {
            try {
                $this->store->save($key);

                return;
            } catch (LockConflictedException $e) {
                if (hrtime(true) >= $deadline) {
                    throw new LockConflictedException(
                        'no lock for the rate limiter in ' . self::MAX_WAIT_SEC . ' s, its table may reject writes',
                        previous: $e,
                    );
                }
                usleep(self::RETRY_USEC);
            }
        }
    }


    public function save(Key $key): void
    {
        $this->store->save($key);
    }


    public function delete(Key $key): void
    {
        $this->store->delete($key);
    }


    public function exists(Key $key): bool
    {
        return $this->store->exists($key);
    }


    public function putOffExpiration(Key $key, float $ttl): void
    {
        $this->store->putOffExpiration($key, $ttl);
    }
}
