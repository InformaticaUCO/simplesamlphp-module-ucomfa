<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use ParagonIE\ConstantTime\Base64UrlSafe;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAttestation;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function json_decode;
use function json_encode;

final class WebAuthnApiControllerTest extends MfaTestCase
{
    public function testReauthOptionsChecksAuthPasskeysAndStoresChallenge(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();
        $token = $services->csrf($session)->token('portal');

        // 1. Unauthenticated -> 401
        $unauth = $this->createStub(Simple::class);
        $unauth->method('isAuthenticated')->willReturn(false);
        $unauthController = new WebAuthnApiController($services, $session, $unauth);

        $unauthResp = $unauthController->reauthOptions(Request::create(
            '/api/reauth/webauthn-options',
            'POST',
            server: ['HTTP_X_CSRF_TOKEN' => $token],
        ));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $unauthResp->getStatusCode());

        // 2. Authenticated without Passkeys -> 400
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new WebAuthnApiController($services, $session, $auth);

        $noPkResp = $controller->reauthOptions(Request::create(
            '/api/reauth/webauthn-options',
            'POST',
            server: ['HTTP_X_CSRF_TOKEN' => $token],
        ));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noPkResp->getStatusCode());

        // 3. Authenticated with Passkey -> 200 JSON and challenge stored in session
        $rawCredId = 'cred-alice-12345';
        $record = CredentialRecord::create(
            publicKeyCredentialId: $rawCredId,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: 'pk-bytes',
            userHandle: 'alice',
            counter: 0,
        );
        $services->repository->insertWebAuthnCredential(
            uid: 'alice',
            credentialId: Base64UrlSafe::encodeUnpadded($rawCredId),
            publicKeyRecord: $services->webAuthn->serializeCredentialRecord($record),
            signCount: 0,
            aaguid: '00000000-0000-0000-0000-000000000000',
            transports: 'internal',
            backupEligible: true,
            backupState: false,
            label: 'Test Passkey',
        );

        $okResp = $controller->reauthOptions(Request::create(
            '/api/reauth/webauthn-options',
            'POST',
            server: ['HTTP_X_CSRF_TOKEN' => $token],
        ));
        $this->assertSame(Response::HTTP_OK, $okResp->getStatusCode());
        $data = $this->decodeJsonResponse($okResp);
        $this->assertIsString($data['challenge'] ?? null);
        $this->assertNotSame('', $data['challenge']);
        $this->assertSame('localhost', $data['rpId'] ?? null);
        $this->assertIsArray($data['allowCredentials'] ?? null);
        $this->assertCount(1, $data['allowCredentials']);

        $storedOptions = $session->getData('ucomfa:webauthn_options', 'reauth:alice');
        $this->assertIsString($storedOptions);
        $this->assertNotSame('', $storedOptions);
    }


    public function testReauthVerifyRejectsInvalidCsrfAndExpiredChallenge(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();
        $token = $services->csrf($session)->token('portal');

        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new WebAuthnApiController($services, $session, $auth);

        $csrfResp = $controller->reauthVerify(Request::create(
            '/api/reauth/webauthn-verify',
            'POST',
            server: ['HTTP_X_CSRF_TOKEN' => 'wrong-token'],
        ));
        $this->assertSame(Response::HTTP_FORBIDDEN, $csrfResp->getStatusCode());

        $expiredResp = $controller->reauthVerify(Request::create(
            '/api/reauth/webauthn-verify',
            'POST',
            server: [
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['credential' => ['id' => 'abc']], JSON_THROW_ON_ERROR),
        ));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $expiredResp->getStatusCode());
        $expiredData = $this->decodeJsonResponse($expiredResp);
        $this->assertIsString($expiredData['error'] ?? null);
    }


    public function testReauthTotpVerifySuccessAndRateLimitLockout(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();
        $token = $services->csrf($session)->token('portal');

        // 1. Valid TOTP code marks reauth verified
        $aliceSecret = $services->totp->generateSecret();
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($aliceSecret));

        $aliceAuth = $this->createStub(Simple::class);
        $aliceAuth->method('isAuthenticated')->willReturn(true);
        $aliceAuth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $aliceController = new WebAuthnApiController($services, $session, $aliceAuth);

        $validCode = TOTP::createFromSecret($aliceSecret)->now();
        $okResp = $aliceController->reauthTotpVerify(Request::create(
            '/api/reauth/totp-verify',
            'POST',
            server: [
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['code' => $validCode], JSON_THROW_ON_ERROR),
        ));
        $this->assertSame(Response::HTTP_OK, $okResp->getStatusCode());
        $this->assertSame(['status' => 'ok'], $this->decodeJsonResponse($okResp));
        $this->assertTrue($services->reauth($session)->isRecentlyVerified('alice'));

        // 2. Wrong codes return 401 and lock out with 429 once the shortest window is used up
        $bobSecret = $services->totp->generateSecret();
        $services->repository->saveTotp('bob', $services->totp->encryptSecret($bobSecret));

        $bobAuth = $this->createStub(Simple::class);
        $bobAuth->method('isAuthenticated')->willReturn(true);
        $bobAuth->method('getAttributes')->willReturn(['uid' => ['bob']]);
        $bobController = new WebAuthnApiController($services, $session, $bobAuth);

        $maxAttempts = 5;
        for ($i = 0; $i < $maxAttempts; $i++) {
            $badResp = $bobController->reauthTotpVerify(Request::create(
                '/api/reauth/totp-verify',
                'POST',
                server: [
                    'HTTP_X_CSRF_TOKEN' => $token,
                    'CONTENT_TYPE' => 'application/json',
                ],
                content: (string) json_encode(['code' => '000000'], JSON_THROW_ON_ERROR),
            ));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $badResp->getStatusCode());
        }

        $bobValidCode = TOTP::createFromSecret($bobSecret)->now();
        $lockedResp = $bobController->reauthTotpVerify(Request::create(
            '/api/reauth/totp-verify',
            'POST',
            server: [
                'HTTP_X_CSRF_TOKEN' => $token,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['code' => $bobValidCode], JSON_THROW_ON_ERROR),
        ));
        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $lockedResp->getStatusCode());
        $this->assertFalse($services->reauth($session)->isRecentlyVerified('bob'));
    }


    public function testPasskeyWithoutLabelIsNamedAfterTheUserAgent(): void
    {
        $services = $this->createServices(sspConfig: $this->loadSspConfig());
        $session = Session::getSessionFromRequest();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new WebAuthnApiController($services, $session, $auth);
        $request = static fn (array $body): Request => Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $services->csrf($session)->token('portal'),
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0 Safari/537.36',
        ], content: (string) json_encode($body));
        $options = $this->decodeJsonResponse($controller->registerOptions($request([])));

        $controller->registerVerify($request([
            'label' => '',
            'credential' => PasskeyAttestation::credential($options, 'cred-ua', Es256KeyPair::generate()),
        ]));

        $this->assertSame('Chrome on Linux', $services->repository->listWebAuthnCredentials('alice')[0]->label);
    }


    public function testPasswordlessOptionsLoadsInlineUserPassBaseState(): void
    {
        $sspConfig = $this->loadSspConfig();
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => []],
        ]), 'authsources.php');
        $services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'inline_passkey_sources' => ['userpass' => 'passkey'],
        ])), $sspConfig);
        $session = Session::getSessionFromRequest();

        $state = ['Attributes' => [], UserPassBase::AUTHID => 'userpass'];
        $authStateId = State::saveState($state, UserPassBase::STAGEID);
        $csrfToken = $services->csrf($session)->token(PasskeyLoginController::CSRF_SCOPE);

        $controller = new WebAuthnApiController($services, $session);
        $resp = $controller->passwordlessOptions(Request::create(
            '/api/webauthn/passwordless-options',
            'POST',
            server: [
                'HTTP_X_CSRF_TOKEN' => $csrfToken,
                'CONTENT_TYPE' => 'application/json',
            ],
            content: (string) json_encode(['authStateId' => $authStateId], JSON_THROW_ON_ERROR),
        ));

        $this->assertSame(Response::HTTP_OK, $resp->getStatusCode());
        $data = $this->decodeJsonResponse($resp);
        $this->assertIsString($data['challenge'] ?? null);
        $this->assertNotSame('', $data['challenge']);
        $this->assertSame('localhost', $data['rpId'] ?? null);
    }


    /**
     * @return array<string, mixed>
     */
    private function decodeJsonResponse(JsonResponse $response): array
    {
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);
        /** @var array<string, mixed> $decoded */

        return $decoded;
    }
}
