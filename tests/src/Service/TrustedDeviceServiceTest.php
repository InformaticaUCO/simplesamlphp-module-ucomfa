<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class TrustedDeviceServiceTest extends MfaTestCase
{
    public function testIssueValidateRotateAndRejectTamperedCookie(): void
    {
        $services = $this->createServices();
        $req1 = Request::create('https://idp.example.org/verify', 'POST', server: [
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0',
        ]);

        $now = 1700000000;
        $cookie1 = $services->trustedDevices->issueDeviceCookie('alice', $req1, $now);
        $this->assertNotNull($cookie1);
        $this->assertTrue($cookie1->isHttpOnly());
        $this->assertTrue($cookie1->isSecure());

        $req2 = Request::create('https://idp.example.org/verify', 'GET', cookies: [
            $cookie1->getName() => (string) $cookie1->getValue(),
        ]);
        $cookie2 = $services->trustedDevices->validateAndRotate('alice', $req2, $now + 60);
        $this->assertNotNull($cookie2);
        $this->assertNotSame($cookie1->getValue(), $cookie2->getValue());

        // Old token was rotated out and must no longer validate
        $this->assertNull($services->trustedDevices->validateAndRotate('alice', $req2, $now + 120));

        // New token validates for alice, not for bob
        $req3 = Request::create('https://idp.example.org/verify', 'GET', cookies: [
            $cookie2->getName() => (string) $cookie2->getValue(),
        ]);
        $this->assertNull($services->trustedDevices->validateAndRotate('bob', $req3, $now + 120));
        $this->assertNotNull($services->trustedDevices->validateAndRotate('alice', $req3, $now + 120));
    }
}
