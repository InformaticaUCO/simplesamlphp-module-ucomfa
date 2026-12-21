<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Stored trusted browser device record.
 */
final readonly class TrustedDevice
{
    public function __construct(
        public int $id,
        public string $uid,
        public string $tokenHash,
        public ?string $deviceLabel,
        public ?string $ipAddress,
        public string $expiresAt,
        public ?string $lastUsedAt,
        public string $createdAt,
    ) {
    }
}
