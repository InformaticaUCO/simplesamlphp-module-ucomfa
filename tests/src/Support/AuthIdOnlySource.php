<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use SimpleSAML\Auth\Source;

/** Tells which key holds its id, but not the stage of its states. */
final class AuthIdOnlySource extends Source
{
    public const string AUTHID = 'test:AuthId';


    /**
     * @param array<mixed> &$state
     */
    public function authenticate(array &$state): void
    {
    }
}
