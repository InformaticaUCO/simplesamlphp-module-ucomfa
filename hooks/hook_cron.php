<?php

declare(strict_types=1);

use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;

/**
 * Runs the ucomfa purge when the cron module fires the configured cron_tag.
 *
 * @param array{summary: list<string>, tag: string} $croninfo
 */
function ucomfa_hook_cron(array &$croninfo): void
{
    $summary = (new MfaServiceFactory())->purge()->runCron($croninfo['tag']);
    if ($summary !== null) {
        $croninfo['summary'][] = $summary;
    }
}
