<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use Error;

/** Stands for the exit after a redirect; an Error, so that no catch (Exception) in SSP swallows it. */
final class Redirected extends Error
{
    public function __construct(public readonly string $url)
    {
        parent::__construct('Redirected');
    }
}
