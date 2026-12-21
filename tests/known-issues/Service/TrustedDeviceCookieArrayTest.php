<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

/** A non-scalar trust cookie must be treated as absent; must fail against the current src. */
final class TrustedDeviceCookieArrayTest extends MfaTestCase
{
    public function testArrayCookieIsTreatedAsAbsent(): void
    {
        $services = $this->createServices();
        $request = new Request(cookies: ['SSP_MFA_TRUST' => ['x']]);

        $this->assertNull($services->trustedDevices->validateAndRotate('alice', $request));
    }
}
