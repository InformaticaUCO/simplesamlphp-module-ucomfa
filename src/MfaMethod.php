<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa;

/**
 * The second factors, with the names used in the configuration, the session and the database.
 */
enum MfaMethod: string
{
    case Passkey = 'passkey';

    case Totp = 'totp';

    /** Never enough alone: they only stand in for another method */
    case RecoveryCodes = 'recovery_codes';
}
