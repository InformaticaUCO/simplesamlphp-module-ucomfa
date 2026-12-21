<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use SimpleSAML\Module\ucomfa\Service\NotifierInterface;

final class RecordingNotifier implements NotifierInterface
{
    /** @var list<array{recipient: string, uid: string, event: string, detail: string}> */
    public array $sent = [];


    public function notify(string $recipientEmail, string $uid, string $eventCode, string $detail = ''): void
    {
        $this->sent[] = ['recipient' => $recipientEmail, 'uid' => $uid, 'event' => $eventCode, 'detail' => $detail];
    }
}
