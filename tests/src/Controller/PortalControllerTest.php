<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function json_decode;
use function json_encode;
use function preg_match;

final class PortalControllerTest extends MfaTestCase
{
    public function testTotpEnrollmentGeneratesRecoveryCodesAndAllowsRevokeWithinReauthWindow(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn([
            'uid' => ['alice'],
            'displayName' => ['Alice Example'],
            'mail' => ['alice@example.org'],
        ]);

        $controller = new PortalController($sspConfig, $services, $session, $auth);

        // Open TOTP setup page
        $setupPage = $controller->totpSetup(new Request());
        $this->assertInstanceOf(Template::class, $setupPage);
        $html = $setupPage->getContents();
        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $cm);
        preg_match('/<code[^>]*>([A-Z2-7]+)<\/code>/', $html, $sm);
        $token = $cm[1] ?? self::fail('Missing CSRF token');
        $secret = $sm[1] ?? self::fail('Missing TOTP secret');

        // Submit valid 6-digit code
        $code = TOTP::createFromSecret($secret)->now();
        $postResp = $controller->totpSetup(Request::create('/totp/setup', 'POST', [
            'csrf_token' => $token,
            'code' => $code,
        ]));
        $this->assertSame(Response::HTTP_FOUND, $postResp->getStatusCode());
        $this->assertNotNull($services->repository->getTotp('alice'));
        $this->assertSame(10, $services->repository->countRecoveryCodes('alice'));

        // Viewing recovery codes page displays the 10 freshly generated codes and copy/download/print controls
        $codesResp = $controller->recoveryCodes(new Request(query: ['initial' => '1']));
        $this->assertInstanceOf(Template::class, $codesResp);
        $codesHtml = $codesResp->getContents();
        $this->assertStringContainsString('MFA activated!', $codesHtml);
        $this->assertStringContainsString('ucomfa-copy-codes', $codesHtml);
        $this->assertStringContainsString('ucomfa-download-codes', $codesHtml);
        $this->assertStringContainsString('ucomfa-print-codes', $codesHtml);

        // Revoke all succeeds while reauth is recent
        $revokeResp = $controller->revoke(
            Request::create('/revoke/all', 'POST', ['csrf_token' => $token]),
            'all',
        );
        $this->assertSame(Response::HTTP_FOUND, $revokeResp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
    }


    public function testRevokeBlockedWhenReauthExpired(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();
        $services->repository->saveTotp('alice', 'enc');

        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);

        $controller = new PortalController($sspConfig, $services, $session, $auth);
        $indexResp = $controller->index(new Request());
        $this->assertInstanceOf(Template::class, $indexResp);
        $indexHtml = $indexResp->getContents();
        $logoutForm = '<form method="post" action="' . Module::getModuleURL('ucomfa/logout') . '"';
        $this->assertStringContainsString($logoutForm, $indexHtml);
        $this->assertStringContainsString('Log out', $indexHtml);
        preg_match('/name="csrf_token" value="([^"]+)"/', $indexHtml, $cm);
        $token = $cm[1] ?? self::fail('Missing CSRF token');

        $resp = $controller->revoke(
            Request::create('/revoke/all', 'POST', ['csrf_token' => $token]),
            'all',
        );
        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    public function testLogoutClearsMfaSessionAndCallsAuthLogout(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $auth = $this->createMock(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $auth->expects($this->once())->method('logout');

        $services->reauth($session)->markVerified('alice', MfaMethod::Totp);
        $controller = new PortalController($sspConfig, $services, $session, $auth);
        $resp = $controller->logout(Request::create('/logout', 'POST', [
            'csrf_token' => $services->csrf($session)->token('portal'),
        ]));

        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertFalse($services->reauth($session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    public function testTotpAndRecoveryCodesJsonFlow(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn([
            'uid' => ['alice'],
            'displayName' => ['Alice Example'],
            'mail' => ['alice@example.org'],
        ]);

        $controller = new PortalController($sspConfig, $services, $session, $auth);

        // GET /totp/setup with Accept: application/json
        $getResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        ));
        $this->assertSame(Response::HTTP_OK, $getResp->getStatusCode());
        $getData = $this->decodeJsonResponse($getResp);
        $this->assertIsString($getData['qrSvg'] ?? null);
        $this->assertStringContainsString('<svg', $getData['qrSvg']);
        $secret = $getData['secret'] ?? null;
        $token = $getData['csrfToken'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);
        $this->assertIsString($token);
        $this->assertNotSame('', $token);

        // POST /totp/setup with Accept: application/json
        $code = TOTP::createFromSecret($secret)->now();
        $body = (string) json_encode(['_csrf' => $token, 'code' => $code], JSON_THROW_ON_ERROR);
        $postResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: $body,
        ));
        $this->assertSame(Response::HTTP_OK, $postResp->getStatusCode());
        $postData = $this->decodeJsonResponse($postResp);
        $this->assertSame('ok', $postData['status'] ?? null);
        $this->assertIsArray($postData['recoveryCodes'] ?? null);
        $this->assertCount(10, $postData['recoveryCodes']);
        $this->assertIsString($postData['redirectUrl'] ?? null);
        $this->assertStringContainsString('/ucomfa/', $postData['redirectUrl']);

        // POST /recovery-codes with Accept: application/json succeeds within reauth window
        $regenResp = $controller->recoveryCodes(Request::create(
            '/recovery-codes',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
            ],
        ));
        $this->assertSame(Response::HTTP_OK, $regenResp->getStatusCode());
        $regenData = $this->decodeJsonResponse($regenResp);
        $this->assertSame('ok', $regenData['status'] ?? null);
        $this->assertIsArray($regenData['codes'] ?? null);
        $this->assertCount(10, $regenData['codes']);
        $this->assertSame(10, $regenData['unusedCount'] ?? null);

        // POST /recovery-codes returns 403 JSON once reauth expires/is cleared
        $services->reauth($session)->clear('alice');
        $expiredResp = $controller->recoveryCodes(Request::create(
            '/recovery-codes',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
            ],
        ));
        $this->assertSame(Response::HTTP_FORBIDDEN, $expiredResp->getStatusCode());
        $expiredData = $this->decodeJsonResponse($expiredResp);
        $this->assertIsString($expiredData['error'] ?? null);
        $this->assertNotSame('', $expiredData['error']);
    }


    public function testReturnStateIdIsIgnoredAndTotpJsonRedirectsToThePortal(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn([
            'uid' => ['alice'],
            'displayName' => ['Alice Example'],
        ]);

        $controller = new PortalController($sspConfig, $services, $session, $auth);
        $indexResp = $controller->index(new Request(query: ['returnStateId' => 'st99']));
        $this->assertInstanceOf(Template::class, $indexResp);
        $this->assertSame([], $session->getDataOfType('ucomfa:return_state_id'));
        $this->assertStringNotContainsString('st99', $indexResp->getContents());

        $getResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        ));
        $getData = $this->decodeJsonResponse($getResp);
        $secret = $getData['secret'] ?? null;
        $token = $getData['csrfToken'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);
        $this->assertIsString($token);
        $this->assertNotSame('', $token);

        $code = TOTP::createFromSecret($secret)->now();
        $body = (string) json_encode(['_csrf' => $token, 'code' => $code], JSON_THROW_ON_ERROR);
        $postResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: $body,
        ));
        $this->assertSame(Response::HTTP_OK, $postResp->getStatusCode());
        $postData = $this->decodeJsonResponse($postResp);
        $this->assertIsString($postData['redirectUrl'] ?? null);
        $this->assertStringNotContainsString('verify', $postData['redirectUrl']);
        $this->assertStringEndsWith('/ucomfa/', $postData['redirectUrl']);
    }


    public function testTotpSetupRegeneratesSecretOnEveryGet(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn([
            'uid' => ['alice'],
            'displayName' => ['Alice Example'],
            'mail' => ['alice@example.org'],
        ]);

        $controller = new PortalController($sspConfig, $services, $session, $auth);

        $firstResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        ));
        $firstData = $this->decodeJsonResponse($firstResp);
        $firstSecret = $firstData['secret'] ?? null;
        $this->assertIsString($firstSecret);
        $this->assertNotSame('', $firstSecret);

        $secondResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        ));
        $secondData = $this->decodeJsonResponse($secondResp);
        $secondSecret = $secondData['secret'] ?? null;
        $token = $secondData['csrfToken'] ?? null;
        $this->assertIsString($secondSecret);
        $this->assertNotSame('', $secondSecret);
        $this->assertNotSame($firstSecret, $secondSecret);
        $this->assertIsString($token);

        // Old secret from first GET must be rejected
        $oldCode = TOTP::createFromSecret($firstSecret)->now();
        $oldResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['_csrf' => $token, 'code' => $oldCode], JSON_THROW_ON_ERROR),
        ));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $oldResp->getStatusCode());

        // Latest secret from second GET succeeds
        $newCode = TOTP::createFromSecret($secondSecret)->now();
        $newResp = $controller->totpSetup(Request::create(
            '/totp/setup',
            'POST',
            server: [
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['_csrf' => $token, 'code' => $newCode], JSON_THROW_ON_ERROR),
        ));
        $this->assertSame(Response::HTTP_OK, $newResp->getStatusCode());
    }


    /**
     * @return array<string, mixed>
     */
    private function decodeJsonResponse(Response $response): array
    {
        $this->assertInstanceOf(JsonResponse::class, $response);
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);
        /** @var array<string, mixed> $decoded */

        return $decoded;
    }
}
