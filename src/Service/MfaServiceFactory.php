<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use Exception;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Metadata\MetaDataStorageHandler;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Session;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

use function is_string;
use function sprintf;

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

    public readonly NotifierInterface $notifier;


    /**
     * @param \SimpleSAML\Configuration|null $sspConfig Configuration that $database comes from
     */
    public function __construct(
        ?MfaConfig $config = null,
        ?Database $database = null,
        ?NotifierInterface $notifier = null,
        ?Configuration $sspConfig = null,
        ?PasswordHasherInterface $hasher = null,
    ) {
        $this->config = $config ?? MfaConfig::fromConfiguration();
        $sspConfig ??= Configuration::getInstance();
        $db = $database ?? Database::getInstance($sspConfig);
        $connection = self::connection($sspConfig);
        $this->repository = new MfaRepository($db, new SchemaMigrator($connection));
        $this->totp = new TotpService($this->config);
        $this->webAuthn = new WebAuthnService($this->config);
        $this->recoveryCodes = new RecoveryCodeService(
            $this->repository,
            // The defaults of PHP: without them, Symfony sets a higher cost
            $hasher ?? new NativePasswordHasher(cost: PASSWORD_BCRYPT_DEFAULT_COST, algorithm: PASSWORD_DEFAULT),
        );
        $this->trustedDevices = new TrustedDeviceService($this->config, $this->repository);
        $this->notifier = $notifier ?? new MailNotifier($this->config);
        $this->rateLimits = new RateLimitService(
            $this->config,
            $connection,
            $db->applyPrefix('mfa_rate_limit_cache'),
            $db->applyPrefix('mfa_rate_limit_locks'),
            $this->repository,
            $this->notifier,
        );
    }


    /**
     * The primary database of SimpleSAMLphp, for the libraries that open their own connection to it.
     *
     * @return array{dsn: string, username: ?string, password: ?string, options: array<mixed>}
     */
    public static function connection(Configuration $sspConfig): array
    {
        return [
            'dsn' => $sspConfig->getString('database.dsn'),
            'username' => $sspConfig->getOptionalString('database.username', null),
            'password' => $sspConfig->getOptionalString('database.password', null),
            'options' => $sspConfig->getOptionalArray('database.driver_options', []),
        ];
    }


    public function purge(): PurgeService
    {
        return new PurgeService($this->config, $this->repository, $this->rateLimits);
    }


    public function csrf(Session $session): CsrfService
    {
        return new CsrfService($session);
    }


    public function reauth(Session $session): ReauthService
    {
        return new ReauthService($this->config, $this->repository, $session);
    }


    public function sessionMark(Session $session): SessionMarkService
    {
        return new SessionMarkService($this->config, $this->repository, $session);
    }


    public function portalMethods(Session $session): PortalMethodsService
    {
        return new PortalMethodsService($this->config, $this->repository, $session);
    }


    public function loginEnrollment(Session $session): LoginEnrollmentService
    {
        return new LoginEnrollmentService(
            $this->config,
            $this->repository,
            $this->recoveryCodes,
            $this->sessionMark($session),
            $this->reauth($session),
        );
    }


    /**
     * Login of the portal, its API and self-recovery without a pending login.
     */
    public function portalAuth(Session $session): Simple
    {
        return new Simple($this->portalAuthSource(), null, $session);
    }


    /**
     * The configured auth_source, if it is a saml:SP signing in through this IdP. Only such a login runs
     * MfaFilter, so any other source would let the first factor alone manage the MFA methods.
     */
    public function portalAuthSource(): string
    {
        $authSource = $this->config->authSource;
        $sourceConfig = Configuration::getConfig('authsources.php')->getOptionalArray($authSource, null);
        if (($sourceConfig[0] ?? null) !== 'saml:SP' || ($sourceConfig['idp'] ?? null) !== $this->hostedIdpEntityId()) {
            throw new ConfigurationError(sprintf(
                'ucomfa auth_source "%s" must be a saml:SP AuthSource whose idp is this IdP',
                $authSource,
            ), 'module_ucomfa.php');
        }

        return $authSource;
    }


    private function hostedIdpEntityId(): string
    {
        try {
            $hosted = MetaDataStorageHandler::getMetadataHandler()->getMetaDataCurrent('saml20-idp-hosted');
            $entityId = $hosted['entityid'];
        } catch (Exception) {
            $entityId = null;
        }
        if (!is_string($entityId)) {
            throw new ConfigurationError('ucomfa needs the hosted IdP (saml20-idp-hosted) of this SimpleSAMLphp');
        }

        return $entityId;
    }
}
