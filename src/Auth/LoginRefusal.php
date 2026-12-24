<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth;

use PDOException;
use SimpleSAML\Logger;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use Symfony\Component\Lock\Exception\LockConflictedException;
use Throwable;

use function str_starts_with;

/**
 * The SAML errors for a login that ends without the second factor.
 */
final class LoginRefusal
{
    /**
     * @param array<mixed> $state
     * @param string $message The SP receives it.
     */
    public static function error(array $state, MfaConfig $config, string $message): SamlError
    {
        $subStatus = $config->requestedContext($state) !== null
            ? Constants::STATUS_NO_AUTHN_CONTEXT
            : Constants::STATUS_AUTHN_FAILED;

        return new SamlError(Constants::STATUS_RESPONDER, $subStatus, $message);
    }


    /**
     * @param array<mixed> $state
     */
    public static function onNoMethodLeft(string $uid, array $state, MfaConfig $config): SamlError
    {
        if ($config->isPhrRequired($state)) {
            Logger::warning(
                'ucomfa: login refused, the service requires a Passkey and "methods" does not allow it to "'
                . $uid . '"',
            );

            return self::phishingResistantMfaNotReached($state, $config);
        }
        Logger::error('ucomfa: login refused, no method is left for "' . $uid . '": check methods.restrict');

        return self::error($state, $config, 'No second factor is allowed for this user');
    }


    /**
     * @param array<mixed> $state
     */
    public static function phishingResistantMfaNotReached(array $state, MfaConfig $config): SamlError
    {
        return self::error($state, $config, 'Phishing-resistant MFA is not available for this user');
    }


    /**
     * @param array<mixed> $state
     */
    public static function onMethodNotAllowed(string $uid, array $state, MfaConfig $config): SamlError
    {
        Logger::warning('ucomfa: login refused, "' . $uid . '" signed in with a Passkey, which is not allowed');

        return self::error($state, $config, 'The second factor used is not allowed for this user');
    }


    /**
     * The Passkey is all that vouches for a login without a password.
     *
     * @param array<mixed> $state
     */
    public static function onPasskeyRemoved(string $uid, array $state, MfaConfig $config): SamlError
    {
        Logger::warning('ucomfa: login refused, "' . $uid . '" signed in with a Passkey that was removed');

        return self::error($state, $config, 'The Passkey of this session is no longer valid');
    }


    /**
     * @param array<mixed> $state
     */
    public static function onVerifiedMethodRemoved(string $uid, array $state, MfaConfig $config): SamlError
    {
        Logger::warning('ucomfa: login refused, the method that "' . $uid . '" verified was removed');

        return self::error($state, $config, 'The second factor verified is no longer valid');
    }


    /**
     * Logs $e and returns the error for the SP, which does not tell the cause; null if $e is not a database failure.
     *
     * @param array<mixed> $state
     */
    public static function onDatabaseFailure(Throwable $e, array $state, MfaConfig $config): ?SamlError
    {
        $cause = self::databaseError($e);
        if ($cause === null) {
            return null;
        }
        Logger::error('ucomfa: login refused, the database is unavailable: ' . $cause->getMessage());

        return self::error($state, $config, 'The second factor cannot be checked now');
    }


    /** The error of the database in $e or in its causes: the rate limiter and its locks wrap it. */
    private static function databaseError(Throwable $e): ?Throwable
    {
        for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
            // SimpleSAML\Database throws a plain Exception with this prefix
            if (
                $cause instanceof PDOException
                || $cause instanceof LockConflictedException
                || str_starts_with($cause->getMessage(), 'Database error: ')
            ) {
                return $cause;
            }
        }

        return null;
    }
}
