<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function is_array;
use function is_string;
use function json_decode;
use function json_encode;

/** Correct behaviour for known issue A1 (portal side); must fail against the current src. */
final class PortalTotpSetupKnownIssuesTest extends MfaTestCase
{
    public function testA1TotpSetupWithoutRecentReauthMustNotReplaceExistingTotp(): void
    {
        $services = $this->createServices();
        $session = Session::getSessionFromRequest();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new PortalController($this->loadSspConfig(), $services, $session, $auth);

        $oldSecret = $services->totp->generateSecret();
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($oldSecret));

        $start = $controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        ));
        $decoded = json_decode((string) $start->getContent(), true);
        $newSecret = is_array($decoded) && is_string($decoded['secret'] ?? null) ? $decoded['secret'] : '';
        $code = $newSecret !== '' ? TOTP::createFromSecret($newSecret)->now() : '000000';

        $response = $controller->totpSetup(Request::create('/totp/setup', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $services->csrf($session)->token('portal'),
        ], content: (string) json_encode(['code' => $code])));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $stored = $services->repository->getTotp('alice');
        $this->assertNotNull($stored);
        $this->assertSame($oldSecret, $services->totp->decryptSecret($stored->secretEncrypted));
    }
}
