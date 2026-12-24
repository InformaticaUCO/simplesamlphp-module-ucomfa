<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaConfig;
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


    public function __construct(
        private readonly MfaConfig $config,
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
            $this->config->methodsForLogin($state)->values(),
            Session::DATA_TIMEOUT_SESSION_END,
        );
        $authority = is_array($state['Source'] ?? null) ? ($state['Source']['auth'] ?? null) : null;
        if (is_string($authority) && $this->session->isValid($authority)) {
            LogoutHandlers::registerOnce($this->session, $authority, self::class);
        }
    }


    /**
     * The methods that $uid may register and re-authenticate with, or null if only a new login can tell.
     */
    public function find(string $uid): ?AllowedMethods
    {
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
