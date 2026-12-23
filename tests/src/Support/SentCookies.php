<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

/** Cookies set through setcookie.php. */
final class SentCookies
{
    /** @var list<array<string, mixed>> */
    public static array $cookies = [];

    public static bool $accepted = true;
}
