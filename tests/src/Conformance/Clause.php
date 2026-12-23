<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Conformance;

use Attribute;

/**
 * The clause a test checks and its status, as a row of the table in docs/threat-model.md.
 */
#[Attribute(Attribute::TARGET_METHOD)]
final readonly class Clause
{
    public function __construct(
        public string $section,
        public string $requirement,
        public string $status,
    ) {
    }
}
