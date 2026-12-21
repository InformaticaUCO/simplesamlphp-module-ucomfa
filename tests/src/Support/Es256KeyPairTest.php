<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use PHPUnit\Framework\TestCase;

use function strlen;

final class Es256KeyPairTest extends TestCase
{
    public function testCoseKeyAlwaysCarriesFullLengthCoordinates(): void
    {
        // About 1 in 128 keys has a coordinate with a leading zero byte
        for ($i = 0; $i < 400; $i++) {
            $this->assertSame(77, strlen(Es256KeyPair::generate()->cose));
        }
    }
}
