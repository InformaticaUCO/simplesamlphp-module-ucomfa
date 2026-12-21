<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Brute-force rate-limit state for a bucket key.
 */
final readonly class RateLimitState
{
    public function __construct(
        public string $bucketKey,
        public int $attempts,
        public int $windowStartedAt,
        public ?int $lockedUntil,
    ) {
    }
}
