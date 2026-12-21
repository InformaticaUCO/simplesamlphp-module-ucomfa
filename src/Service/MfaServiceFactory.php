<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Session;

/**
 * Convenience container building ucomfa services from configuration and SSP globals.
 */
final class MfaServiceFactory
{
    public readonly MfaConfig $config;

    public readonly MfaRepository $repository;

    public readonly TotpService $totp;

    public readonly WebAuthnService $webAuthn;

    public readonly RecoveryCodeService $recoveryCodes;

    public readonly TrustedDeviceService $trustedDevices;

    public readonly RateLimitService $rateLimits;

    public readonly AuditService $audit;

    public readonly NotifierInterface $notifier;


    public function __construct(
        ?MfaConfig $config = null,
        ?Database $database = null,
        ?NotifierInterface $notifier = null,
    ) {
        $this->config = $config ?? MfaConfig::fromConfiguration();
        $db = $database ?? Database::getInstance();
        $this->repository = new MfaRepository($db);
        $this->totp = new TotpService($this->config);
        $this->webAuthn = new WebAuthnService($this->config);
        $this->recoveryCodes = new RecoveryCodeService($this->repository);
        $this->trustedDevices = new TrustedDeviceService($this->config, $this->repository);
        $this->rateLimits = new RateLimitService($this->config, $this->repository);
        $this->audit = new AuditService($this->repository);
        $this->notifier = $notifier ?? ($this->config->notificationsEnabled
            ? new MailNotifier($this->config)
            : new NullNotifier());
    }


    public function csrf(Session $session): CsrfService
    {
        return new CsrfService($session);
    }


    public function reauth(Session $session): ReauthService
    {
        return new ReauthService($this->config, $session);
    }


    public function sessionMark(Session $session): SessionMarkService
    {
        return new SessionMarkService($this->config, $session);
    }
}
