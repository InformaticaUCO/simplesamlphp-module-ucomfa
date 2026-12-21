<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Stored single-use recovery code hash.
 */
final readonly class RecoveryCodeRecord
{
    public function __construct(
        public int $id,
        public string $uid,
        public string $codeHash,
        public ?string $usedAt,
        public string $createdAt,
    ) {
    }
}
