<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use Error;

/** Stands for the exit after a SAML message is sent; an Error, so that no catch (Exception) in SSP swallows it. */
final class SamlMessageSent extends Error
{
    public function __construct(public readonly string $xml)
    {
        parent::__construct('SAML message sent');
    }
}
