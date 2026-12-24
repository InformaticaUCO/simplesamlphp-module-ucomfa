<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Session;

use function array_keys;
use function is_array;
use function is_string;

/**
 * Keeps in the session the methods that MfaFilter allows to a user: the SP of the portal may not get the attributes
 * that decide them.
 */
final class PortalMethodsService
{
    private const string DATA_TYPE = 'ucomfa:allowed_methods';

    /** Whether the last login had no password. The logout of the IdP keeps it, as the portal may stay open. */
    private const string PASSWORDLESS_TYPE = 'ucomfa:passwordless';


    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
        private readonly Session $session,
    ) {
    }


    /**
     * @param array<mixed> $state An IdP authproc state.
     */
    public function record(array $state, string $uid): void
    {
        $this->session->setData(
            self::DATA_TYPE,
            $uid,
            $this->config->methodsForUser($state)->values(),
            Session::DATA_TIMEOUT_SESSION_END,
        );
        $authority = is_array($state['Source'] ?? null) ? ($state['Source']['auth'] ?? null) : null;
        $this->session->setData(
            self::PASSWORDLESS_TYPE,
            $uid,
            Passkey::completedLogin($state, $this->session),
            Session::DATA_TIMEOUT_SESSION_END,
        );
        if (is_string($authority) && $this->session->isValid($authority)) {
            LogoutHandlers::registerOnce($this->session, $authority, self::class);
        }
    }


    /**
     * The methods that $uid may register and re-authenticate with, or null if only a new login can tell. A login
     * without a password does not let the user register the first one.
     */
    public function find(string $uid): ?AllowedMethods
    {
        if ($this->isPasswordless($uid) && !$this->repository->hasAnyMethod($uid)) {
            return null;
        }
        $global = $this->config->methods->global;
        $recorded = $this->session->getData(self::DATA_TYPE, $uid);
        if (is_array($recorded)) {
            return $global->restrictedTo($recorded);
        }

        return $this->config->methods->hasRestrictions() ? null : $global;
    }


    /**
     * As find(), but none if only a new login can tell.
     */
    public function allowed(string $uid): AllowedMethods
    {
        return $this->find($uid) ?? new AllowedMethods();
    }


    /**
     * Whether $uid may keep a method just stored. Checked afterwards: a reset may come at any moment before.
     *
     * @param list<string> $before The methodIds() that the user had.
     */
    public function mayKeepNew(string $uid, array $before): bool
    {
        return !$this->isPasswordless($uid)
            || ($before !== [] && $this->repository->stillHasMethods($uid, $before));
    }


    private function isPasswordless(string $uid): bool
    {
        return $this->session->getData(self::PASSWORDLESS_TYPE, $uid) === true;
    }


    public function clear(string $uid): void
    {
        $this->session->deleteData(self::DATA_TYPE, $uid);
    }


    /**
     * Session logout handler: it is not told which AuthSource logs out, so it forgets every user.
     */
    public static function onLogout(): void
    {
        $session = Session::getSessionFromRequest();
        foreach (array_keys($session->getDataOfType(self::DATA_TYPE)) as $uid) {
            $session->deleteData(self::DATA_TYPE, (string) $uid);
        }
    }
}
