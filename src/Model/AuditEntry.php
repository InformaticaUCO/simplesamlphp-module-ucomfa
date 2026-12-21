<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Audit log event entry.
 */
final readonly class AuditEntry
{
    public function __construct(
        public int $id,
        public string $actorUid,
        public string $targetUid,
        public string $action,
        public ?string $reason,
        public ?string $ipAddress,
        public string $createdAt,
    ) {
    }
}
