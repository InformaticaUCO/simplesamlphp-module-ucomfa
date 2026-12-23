<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

/** A non-scalar trust cookie is treated as absent instead of aborting the login. */
final class TrustedDeviceCookieArrayTest extends MfaTestCase
{
    public function testArrayCookieIsTreatedAsAbsent(): void
    {
        $services = $this->createServices();
        $request = new Request(cookies: ['SSP_MFA_TRUST' => ['x']]);

        $this->assertNull($services->trustedDevices->validateAndRotate('alice', $request, AllowedMethods::all()));
    }
}
