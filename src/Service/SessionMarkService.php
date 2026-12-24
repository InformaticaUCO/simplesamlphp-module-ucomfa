<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Session;

use function array_key_exists;
use function array_keys;
use function is_array;
use function is_int;
use function is_string;
use function time;

/**
 * Remembers in the session that a user passed MFA, bound to the IdP authentication (AuthSource and AuthnInstant)
 * and to the methods and trusted devices the user had. A later password change ends it, and so does no longer
 * allowing the method verified.
 */
final class SessionMarkService
{
    /** For the external sources in skip_auth_sources: the module does not know which method they used */
    private const string EXTERNAL = 'external';


    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
        private readonly Session $session,
    ) {
    }


    /**
     * Marks $uid as verified for the authentication behind $state; does nothing if $state cannot be bound to one.
     * Call it after trusting the device, or revoking the device will not end the mark.
     *
     * @param array<mixed> $state An IdP authproc state.
     * @param \SimpleSAML\Module\ucomfa\MfaMethod|null $verified Null for an external source.
     */
    public function record(array $state, string $uid, ?MfaMethod $verified, ?int $now = null): void
    {
        $binding = $this->binding($state);
        if ($binding === null) {
            return;
        }

        $verifiedAt = $now ?? time();
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, $uid, $binding + [
            'method' => $verified->value ?? self::EXTERNAL,
            'verifiedAt' => $verifiedAt,
            'expires' => $verifiedAt + $this->config->sessionMfaLifetime,
            'methods' => $this->repository->methodIds($uid),
            'devices' => $this->repository->trustedDeviceIds($uid, $now),
        ], $this->config->sessionMfaLifetime);
        LogoutHandlers::registerOnce($this->session, $binding['authority'], self::class);
    }


    /**
     * @param array<mixed> $state An IdP authproc state.
     */
    public function isSatisfiedBy(array $state, string $uid, ?int $now = null): bool
    {
        if (!empty($state['ForceAuthn'])) {
            return false;
        }
        $binding = $this->binding($state);
        $mark = $this->session->getData(MfaFilter::SESSION_MFA_TYPE, $uid);
        if (
            $binding === null
            || !is_array($mark)
            || !is_int($mark['expires'] ?? null)
            || !is_int($mark['verifiedAt'] ?? null)
        ) {
            return false;
        }
        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $passwordChangedAt = $this->config->passwordChangedAt($attributes);

        return ($mark['authority'] ?? null) === $binding['authority']
            && ($mark['authnInstant'] ?? null) === $binding['authnInstant']
            && ($passwordChangedAt === null || $passwordChangedAt <= $mark['verifiedAt'])
            && ($now ?? time()) < $mark['expires']
            && $this->isMethodAccepted($mark['method'] ?? null, $uid, $state)
            && $this->repository->stillHasMethods($uid, $mark['methods'] ?? null)
            && $this->repository->stillTrustsDevices($uid, $mark['devices'] ?? null, $now);
    }


    /**
     * @param array<mixed> $state
     */
    private function isMethodAccepted(mixed $method, string $uid, array $state): bool
    {
        if ($method === self::EXTERNAL) {
            return !$this->config->isPhrRequired($state);
        }
        $allowed = $this->config->methodsForLogin($state);

        // hasMethod(): a recovery code must not skip the change to an allowed method
        return $allowed->allowsValue($method) && $this->repository->hasMethod($uid, $allowed);
    }


    /**
     * Records in $state the authentication it belongs to, unless it already holds one.
     *
     * @param array<mixed> $state
     */
    public function bindState(array &$state): void
    {
        $binding = $this->binding($state);
        if ($binding !== null && !array_key_exists(MfaFilter::STATE_AUTHENTICATION, $state)) {
            $state[MfaFilter::STATE_AUTHENTICATION] = $binding;
        }
    }


    /**
     * Whether $state was bound to the authentication that is still active in the session.
     *
     * @param array<mixed> $state
     */
    public function isCurrent(array $state): bool
    {
        return isset($state[MfaFilter::STATE_AUTHENTICATION]) && $this->binding($state) !== null;
    }


    /**
     * Sets the login time that SSP only puts in $state on SSO; without it the assertion says "now".
     *
     * @param array<mixed> $state
     */
    public function restoreAuthnInstant(array &$state): void
    {
        $binding = $this->binding($state);
        if ($binding !== null) {
            $state['AuthnInstant'] ??= $binding['authnInstant'];
        }
    }


    /**
     * Whether a Passkey alone, without a password, opened the authentication behind $state.
     *
     * @param array<mixed> $state
     */
    public function isPasswordless(array $state): bool
    {
        return Passkey::completedLogin($state, $this->session);
    }


    /**
     * Logs out of the passwordless login behind $state, so that the next request shows the login page.
     *
     * @param array<mixed> $state
     */
    public function endPasswordless(array $state): void
    {
        $binding = $this->binding($state);
        if ($binding !== null && Passkey::completedSessionOf($binding['authority'], $this->session)) {
            $this->session->doLogout($binding['authority']);
        }
    }


    public function clear(string $uid): void
    {
        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, $uid);
    }


    /**
     * Session logout handler: it is not told which AuthSource logs out, so it drops every mark.
     */
    public static function onLogout(): void
    {
        $session = Session::getSessionFromRequest();
        foreach (array_keys($session->getDataOfType(MfaFilter::SESSION_MFA_TYPE)) as $uid) {
            $session->deleteData(MfaFilter::SESSION_MFA_TYPE, (string) $uid);
        }
    }


    /**
     * @param array<mixed> $state
     * @return array{authority: string, authnInstant: int}|null
     */
    private function binding(array $state): ?array
    {
        $authority = is_array($state['Source'] ?? null) ? ($state['Source']['auth'] ?? null) : null;
        if (!is_string($authority) || !$this->session->isValid($authority)) {
            return null;
        }
        $authnInstant = $this->session->getAuthData($authority, 'AuthnInstant');
        if (!is_int($authnInstant)) {
            return null;
        }
        $binding = ['authority' => $authority, 'authnInstant' => $authnInstant];
        $bound = $state[MfaFilter::STATE_AUTHENTICATION] ?? $binding;

        return $bound === $binding ? $binding : null;
    }
}
