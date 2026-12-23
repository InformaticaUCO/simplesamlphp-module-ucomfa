<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Session;

use function in_array;
use function is_array;

final class LogoutHandlers
{
    /**
     * Makes the logout of $authority, or its next login, call onLogout() of $class. SimpleSAMLphp would add it again,
     * and to the stored session, on every SSO.
     *
     * @param class-string $class
     */
    public static function registerOnce(Session $session, string $authority, string $class): void
    {
        $registered = $session->getAuthData($authority, 'LogoutHandlers');
        if (!is_array($registered) || !in_array([$class, 'onLogout'], $registered, true)) {
            $session->registerLogoutHandler($authority, $class, 'onLogout');
        }
    }
}
