<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Stored encrypted TOTP configuration for a user.
 */
final readonly class TotpRecord
{
    public function __construct(
        public string $uid,
        public string $secretEncrypted,
        public ?int $lastTimestep,
        public ?string $lastUsedAt,
        public string $createdAt,
        public string $updatedAt,
    ) {
    }
}
