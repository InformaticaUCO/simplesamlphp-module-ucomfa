<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Auth\State;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;

use function array_key_exists;
use function array_keys;
use function is_array;
use function is_int;
use function is_string;
use function time;

/**
 * Remembers in the session that a user passed MFA, bound to the IdP authentication (AuthSource and AuthnInstant).
 */
final class SessionMarkService
{
    public function __construct(
        private readonly MfaConfig $config,
        private readonly Session $session,
    ) {
    }


    /**
     * Marks $uid as verified for the authentication behind $state; does nothing if $state cannot be bound to one.
     *
     * @param array<mixed> $state An IdP authproc state.
     */
    public function record(array $state, string $uid, ?int $now = null): void
    {
        $binding = $this->binding($state);
        if ($binding === null) {
            return;
        }

        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, $uid, $binding + [
            'expires' => ($now ?? time()) + $this->config->sessionMfaLifetime,
        ], $this->config->sessionMfaLifetime);
        $this->session->registerLogoutHandler($binding['authority'], self::class, 'onLogout');
    }


    /**
     * Marks the pending IdP login of $uid that was waiting for enrollment, referenced by the portal's return state.
     */
    public function recordEnrollment(string $uid, mixed $returnStateId): void
    {
        if (!is_string($returnStateId) || $returnStateId === '') {
            return;
        }
        $state = State::loadState($returnStateId, MfaFilter::STAGE_VERIFY, true);
        if ($state === null || empty($state[MfaFilter::STATE_ENROLLMENT_REQUIRED])) {
            return;
        }
        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        if ($this->config->extractFirstAttribute($attributes, $this->config->uidAttribute) === $uid) {
            $this->record($state, $uid);
        }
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
        if ($binding === null || !is_array($mark) || !is_int($mark['expires'] ?? null)) {
            return false;
        }

        return ($mark['authority'] ?? null) === $binding['authority']
            && ($mark['authnInstant'] ?? null) === $binding['authnInstant']
            && ($now ?? time()) < $mark['expires'];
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
