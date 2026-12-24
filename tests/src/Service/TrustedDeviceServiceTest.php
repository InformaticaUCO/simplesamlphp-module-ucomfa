<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

use function base64_encode;

final class TrustedDeviceServiceTest extends MfaTestCase
{
    public function testIssueValidateRotateAndRejectTamperedCookie(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $req1 = Request::create('https://idp.example.org/verify', 'POST', server: [
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0',
        ]);

        $now = 1700000000;
        $cookie1 = $services->trustedDevices->issueDeviceCookie('alice', $req1, MfaMethod::Totp, $now);
        $this->assertNotNull($cookie1);
        $this->assertTrue($cookie1->isHttpOnly());
        $this->assertTrue($cookie1->isSecure());

        $req2 = Request::create('https://idp.example.org/verify', 'GET', cookies: [
            $cookie1->getName() => (string) $cookie1->getValue(),
        ]);
        $cookie2 = $services->trustedDevices->validateAndRotate('alice', $req2, AllowedMethods::all(), $now + 60);
        $this->assertNotNull($cookie2);
        $this->assertNotSame($cookie1->getValue(), $cookie2->getValue());

        // Old token was rotated out and must no longer validate
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            $req2,
            AllowedMethods::all(),
            $now + 120,
        ));

        // New token validates for alice, not for bob
        $req3 = Request::create('https://idp.example.org/verify', 'GET', cookies: [
            $cookie2->getName() => (string) $cookie2->getValue(),
        ]);
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'bob',
            $req3,
            AllowedMethods::all(),
            $now + 120,
        ));
        $this->assertNotNull($services->trustedDevices->validateAndRotate(
            'alice',
            $req3,
            AllowedMethods::all(),
            $now + 120,
        ));
    }


    public function testIssuingADeviceCookieIsAudited(): void
    {
        $services = $this->createServices();
        $request = Request::create('https://idp.example.org/verify', 'POST', server: [
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0',
        ]);

        $services->trustedDevices->issueDeviceCookie('alice', $request, MfaMethod::Totp, 1700000000);

        $audit = $services->repository->queryAuditLog('alice');
        $this->assertCount(1, $audit);
        $this->assertSame('alice', $audit[0]->actorUid);
        $this->assertSame('trusted_device_added', $audit[0]->action);
        $this->assertSame('Firefox on Linux', $audit[0]->reason);
        $this->assertSame('192.0.2.10', $audit[0]->ipAddress);
        $this->assertSame('2023-11-14 22:13:20', $audit[0]->createdAt);
    }


    public function testNoDeviceCookieAndNoAuditWhenTrustedDevicesAreDisabled(): void
    {
        $services = $this->createServices(new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
            trustedDeviceEnabled: false,
        ));

        $this->assertNull($services->trustedDevices->issueDeviceCookie(
            'alice',
            Request::create('/verify'),
            MfaMethod::Totp,
        ));
        $this->assertSame([], $services->repository->queryAuditLog('alice'));
    }
}
