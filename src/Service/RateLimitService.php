<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Model\RateLimitState;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;

use function hash;
use function time;

/**
 * Per-user/IP brute-force protection for verification challenges.
 */
final class RateLimitService
{
    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
    ) {
    }


    public function bucketKey(string $scope, string $uid, ?string $ipAddress): string
    {
        return $scope . ':' . hash('sha256', $uid . '|' . ($ipAddress ?? 'unknown'));
    }


    public function isBlocked(string $bucketKey, ?int $now = null): bool
    {
        $current = $now ?? time();
        $state = $this->repository->getRateLimit($bucketKey);
        if ($state === null) {
            return false;
        }

        if ($state->lockedUntil !== null && $state->lockedUntil > $current) {
            return true;
        }

        if ($current - $state->windowStartedAt >= $this->config->rateLimitWindowSec) {
            $this->repository->deleteRateLimit($bucketKey);
            return false;
        }

        return false;
    }


    /**
     * Records a failed attempt and returns true if the bucket is now locked.
     */
    public function recordFailure(string $bucketKey, ?int $now = null): bool
    {
        $current = $now ?? time();
        $state = $this->repository->getRateLimit($bucketKey);

        if ($state === null || ($current - $state->windowStartedAt >= $this->config->rateLimitWindowSec)) {
            $attempts = 1;
            $windowStart = $current;
        } else {
            $attempts = $state->attempts + 1;
            $windowStart = $state->windowStartedAt;
        }

        $locked = $attempts >= $this->config->rateLimitMaxAttempts;
        $lockedUntil = $locked ? $current + $this->config->rateLimitWindowSec : null;

        $this->repository->saveRateLimit(new RateLimitState(
            bucketKey: $bucketKey,
            attempts: $attempts,
            windowStartedAt: $windowStart,
            lockedUntil: $lockedUntil,
        ));

        return $locked;
    }


    public function reset(string $bucketKey): void
    {
        $this->repository->deleteRateLimit($bucketKey);
    }
}
