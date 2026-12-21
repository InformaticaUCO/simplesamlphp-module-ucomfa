<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

/**
 * Sends security alert notifications to users when MFA configuration changes or is used for recovery.
 */
interface NotifierInterface
{
    public function notify(string $recipientEmail, string $uid, string $eventCode, string $detail = ''): void;
}
