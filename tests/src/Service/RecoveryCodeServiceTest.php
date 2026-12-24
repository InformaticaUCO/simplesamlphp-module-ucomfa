<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function str_replace;
use function strtolower;

final class RecoveryCodeServiceTest extends MfaTestCase
{
    public function testGeneratesTenSingleUseCodesAndPreventsReuse(): void
    {
        $services = $this->createServices();
        $codes = $services->recoveryCodes->ensureOnFirstMethod('alice', AllowedMethods::all());

        $this->assertNotNull($codes);
        $this->assertCount(10, $codes);
        $repeated = 0;
        foreach ($codes as $code) {
            $this->assertMatchesRegularExpression('/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/D', $code);
            $repeated += $code[3] === $code[5] ? 1 : 0;
        }
        $this->assertLessThan(10, $repeated, 'Both halves share a character of the random string');
        $this->assertSame(10, $services->repository->countRecoveryCodes('alice'));

        // Calling ensureOnFirstMethod again does not overwrite existing codes
        $this->assertNull($services->recoveryCodes->ensureOnFirstMethod('alice', AllowedMethods::all()));

        // Normalized case/hyphen tolerance
        $first = strtolower(str_replace('-', '', $codes[0]));
        $this->assertTrue($services->recoveryCodes->verifyAndConsume('alice', $first));
        $this->assertSame(9, $services->repository->countRecoveryCodes('alice'));

        // Cannot reuse consumed code
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', $codes[0]));
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', 'INVALID-CODE'));
    }
}
