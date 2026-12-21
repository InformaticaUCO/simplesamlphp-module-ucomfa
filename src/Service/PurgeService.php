<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;

use function sprintf;
use function time;

/**
 * Periodic cleanup run by the cron module: expired trusted devices, old audit entries and the rate-limit cache.
 */
final class PurgeService
{
    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
        private readonly RateLimitService $rateLimits,
    ) {
    }


    /**
     * @return string|null Summary for the cron report; null when $tag is not the configured one
     */
    public function runCron(string $tag, ?int $now = null): ?string
    {
        if ($tag !== $this->config->cronTag) {
            return null;
        }

        $current = $now ?? time();
        $devices = $this->repository->deleteExpiredTrustedDevices($current);
        $this->rateLimits->pruneCache();

        $days = $this->config->auditRetentionDays;
        if ($days <= 0) {
            return sprintf('ucomfa: removed %d expired trusted devices; audit retention disabled', $devices);
        }
        $audit = $this->repository->deleteAuditLogBefore($current - $days * 86400);

        return sprintf(
            'ucomfa: removed %d expired trusted devices and %d audit entries older than %d days',
            $devices,
            $audit,
            $days,
        );
    }
}
