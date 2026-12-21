<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

/**
 * No-op notifier used when email notifications are disabled or in unit tests.
 */
final class NullNotifier implements NotifierInterface
{
    public function notify(string $recipientEmail, string $uid, string $eventCode, string $detail = ''): void
    {
    }
}
