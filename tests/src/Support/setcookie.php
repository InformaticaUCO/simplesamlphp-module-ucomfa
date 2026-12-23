<?php

declare(strict_types=1);

namespace SimpleSAML\Utils;

use SimpleSAML\Test\Module\ucomfa\Support\SentCookies;

/**
 * Hides PHP's setcookie() from Utils\HTTP, as the CLI keeps no headers to look at.
 *
 * @param array<string, mixed> $options
 */
function setcookie(string $name, string $value, array $options): bool
{
    SentCookies::$cookies[] = ['name' => $name, 'value' => $value] + $options;

    return SentCookies::$accepted;
}
