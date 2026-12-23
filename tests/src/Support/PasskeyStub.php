<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;

/** Records the logouts it gets. */
final class PasskeyStub extends Passkey
{
    public static int $logouts = 0;


    /**
     * @param array<mixed> &$state
     */
    public function logout(array &$state): void
    {
        self::$logouts++;
    }
}
