<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\Repository\MfaRepository;

/**
 * Records security-relevant MFA lifecycle and verification events.
 */
final class AuditService
{
    public function __construct(
        private readonly MfaRepository $repository,
    ) {
    }


    public function log(
        string $actorUid,
        string $targetUid,
        string $action,
        ?string $reason = null,
        ?string $ipAddress = null,
        ?int $now = null,
    ): void {
        $this->repository->insertAuditLog($actorUid, $targetUid, $action, $reason, $ipAddress, $now);
    }
}
