<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use ParagonIE\ConstantTime\Base64UrlSafe;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\NoState;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function base64_encode;
use function hash;
use function json_decode;
use function json_encode;
use function openssl_sign;
use function pack;
use function str_repeat;
use function strlen;

use const OPENSSL_ALGO_SHA256;

final class WebAuthnApiControllerSessionMarkTest extends MfaTestCase
{
    private const string RAW_ID = 'cred-alice';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private WebAuthnApiController $controller;

    /** @var list<array<string, mixed>> */
    private array $resumed = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => base64_encode('0123456789abcdef0123456789abcdef'),
            'password_changed_attribute' => 'pwdChanged',
        ])), $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $this->controller = new WebAuthnApiController($this->services, $this->session, $auth);
        $this->resumed = [];
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);
    }


    public function testPasskeyVerificationCompletesTheLoginOnceAndMarksTheAuthentication(): void
    {
        $key = $this->storeCredential();
        $stateId = $this->saveIdpState();

        $response = $this->authVerify($stateId, $key);

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $this->assertTrue(State::loadState($stateId, MfaFilter::STAGE_VERIFY)[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertNotChallenged(['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]]);

        $verify = $this->verifyController();
        $this->assertSame('RESUMED', $verify->index(new Request(query: ['StateId' => $stateId]))->getContent());
        $this->expectException(NoState::class);
        try {
            $verify->index(new Request(query: ['StateId' => $stateId]));
        } finally {
            $this->assertCount(1, $this->resumed);
        }
    }


    public function testPasskeyStillVerifiesAfterAPasswordChange(): void
    {
        $key = $this->storeCredential();
        $state = [
            'Attributes' => ['uid' => ['alice'], 'pwdChanged' => ['1700000001']],
            'Source' => ['auth' => self::IDP_AUTH],
        ];
        $marks = $this->services->sessionMark($this->session);
        $marks->record($state, 'alice', 1700000000);
        $this->assertFalse($marks->isSatisfiedBy($state, 'alice', 1700000000));

        $this->loginSession($this->session, self::IDP_AUTH, 1700000002);
        $response = $this->authVerify(State::saveState($state, MfaFilter::STAGE_VERIFY), $key);

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $this->assertNotChallenged($state);
    }


    public function testCompletedStateIsNotResumedAfterLogout(): void
    {
        $key = $this->storeCredential();
        $stateId = $this->saveIdpState();
        $this->assertSame(Response::HTTP_OK, $this->authVerify($stateId, $key)->getStatusCode());
        $this->session->doLogout(self::IDP_AUTH);

        $this->expectException(NoState::class);
        try {
            $this->verifyController()->index(new Request(query: ['StateId' => $stateId]));
        } finally {
            $this->assertSame([], $this->resumed);
            $this->assertNull(State::loadState($stateId, MfaFilter::STAGE_VERIFY, true));
        }
    }


    public function testCompletedStateIsNotResumedInALaterAuthentication(): void
    {
        $key = $this->storeCredential();
        $stateId = $this->saveIdpState();
        $this->assertSame(Response::HTTP_OK, $this->authVerify($stateId, $key)->getStatusCode());
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $this->expectException(NoState::class);
        try {
            $this->verifyController()->index(new Request(query: ['StateId' => $stateId]));
        } finally {
            $this->assertSame([], $this->resumed);
        }
    }


    public function testPasskeyVerificationMarkIsDeletedOnLogout(): void
    {
        $key = $this->storeCredential();
        $this->assertSame(Response::HTTP_OK, $this->authVerify($this->saveIdpState(), $key)->getStatusCode());
        $this->assertNotSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));

        $this->session->doLogout(self::IDP_AUTH);

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testRevokingTheDeviceRememberedWithAPasskeyEndsTheMark(): void
    {
        $key = $this->storeCredential();
        $response = $this->authVerify($this->saveIdpState(), $key, ['rememberDevice' => true]);
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $marks = $this->services->sessionMark($this->session);
        $state = ['Source' => ['auth' => self::IDP_AUTH]];
        $this->assertTrue($marks->isSatisfiedBy($state, 'alice'));

        $this->assertSame(1, $this->services->repository->deleteAllTrustedDevices('alice'));

        $this->assertFalse($marks->isSatisfiedBy($state, 'alice'));
    }


    public function testRegisteringAPasskeyWithoutPendingLoginDoesNotMarkTheSession(): void
    {
        $response = $this->registerPasskey();

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testTheFirstPasskeyReplacesLeftoverRecoveryCodesAndTrustedDevices(): void
    {
        $old = $this->services->recoveryCodes->generateForUser('alice');
        $this->services->repository->insertTrustedDevice('alice', 'da1', null, null, 4102444800);

        $data = $this->json($this->registerPasskey());

        $this->assertIsArray($data['recoveryCodes'] ?? null);
        $this->assertCount(10, $data['recoveryCodes']);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertFalse($this->services->recoveryCodes->verifyAndConsume('alice', $old[0]));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice'));
    }


    public function testAPasskeyAsASecondMethodKeepsTheRecoveryCodesAndTrustedDevices(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $this->services->repository->insertTrustedDevice('alice', 'da1', null, null, 4102444800);
        $this->services->reauth($this->session)->markVerified('alice');

        $data = $this->json($this->registerPasskey());

        $this->assertSame('ok', $data['status'] ?? null);
        $this->assertNull($data['recoveryCodes']);
        $this->assertTrue($this->services->recoveryCodes->verifyAndConsume('alice', $codes[0]));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('alice'));
    }


    public function testRegisteringAPasskeyInThePortalNeverCompletesAPendingLogin(): void
    {
        $stateId = $this->saveIdpState([MfaFilter::STATE_ENROLLMENT_REQUIRED => true]);
        // Left over by the portal's former returnStateId hand-off
        $this->session->setData('ucomfa:return_state_id', 'alice', $stateId, 900);

        $this->assertSame(Response::HTTP_OK, $this->registerPasskey()->getStatusCode());

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $response = $this->verifyController()->index(new Request(query: ['StateId' => $stateId]));
        $this->assertInstanceOf(Template::class, $response);
        $this->assertSame([], $this->resumed);
    }


    public function testPasskeyLoginClearsTheFailedCodeAttempts(): void
    {
        $key = $this->storeCredential();
        $this->failTotpReauth(4);

        $this->assertSame(Response::HTTP_OK, $this->authVerify($this->saveIdpState(), $key)->getStatusCode());

        $this->failTotpReauth(4);
    }


    public function testPasskeyReauthClearsTheFailedCodeAttempts(): void
    {
        $key = $this->storeCredential();
        $this->failTotpReauth(4);

        $this->controller->reauthOptions($this->request('portal'));
        $options = $this->session->getData('ucomfa:webauthn_options', 'reauth:alice');
        $this->assertIsString($options);
        $response = $this->controller->reauthVerify($this->request('portal', [
            'credential' => $this->assertion($options, $key),
        ]));
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());

        $this->failTotpReauth(4);
    }


    private function failTotpReauth(int $times): void
    {
        if ($this->services->repository->getTotp('alice') === null) {
            $secret = $this->services->totp->generateSecret();
            $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($secret));
        }
        for ($i = 1; $i <= $times; $i++) {
            $response = $this->controller->reauthTotpVerify($this->request('portal', ['code' => '000000']));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode(), 'failure ' . $i);
        }
    }


    /**
     * @param array<string, mixed> $extra
     */
    private function saveIdpState(array $extra = []): string
    {
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]] + $extra;

        return State::saveState($state, MfaFilter::STAGE_VERIFY);
    }


    /**
     * @param array<string, mixed> $extra
     */
    private function authVerify(string $stateId, Es256KeyPair $key, array $extra = []): Response
    {
        $this->controller->authOptions($this->request('verify', ['stateId' => $stateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'auth:' . $stateId);
        $this->assertIsString($options);

        return $this->controller->authVerify($this->request('verify', [
            'stateId' => $stateId,
            'credential' => $this->assertion($options, $key),
        ] + $extra));
    }


    private function registerPasskey(): Response
    {
        $options = $this->json($this->controller->registerOptions($this->request('portal')));
        $this->assertIsString($options['challenge'] ?? null);
        $key = Es256KeyPair::generate();
        $clientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $options['challenge'],
            'origin' => 'http://localhost',
        ]);
        $userPresentVerifiedAndAttested = 0x45;
        $authData = hash('sha256', 'localhost', true) . pack('C', $userPresentVerifiedAndAttested) . pack('N', 0)
            . str_repeat("\0", 16) . pack('n', strlen(self::RAW_ID)) . self::RAW_ID . $key->cose;
        // CBOR map {"fmt": "none", "attStmt": {}, "authData": <bytes>}
        $attestation = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" . pack('C', strlen($authData)) . $authData;
        $b64 = static fn (string $v): string => Base64UrlSafe::encodeUnpadded($v);

        return $this->controller->registerVerify($this->request('portal', [
            'label' => 'Laptop',
            'credential' => [
                'id' => $b64(self::RAW_ID),
                'rawId' => $b64(self::RAW_ID),
                'type' => 'public-key',
                'response' => ['clientDataJSON' => $b64($clientData), 'attestationObject' => $b64($attestation)],
            ],
        ]));
    }


    /**
     * @param array<string, mixed> $state
     */
    private function assertNotChallenged(array $state): void
    {
        $redirects = [];
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirects): void {
                $redirects[] = $url;
            },
        );
        $filter->process($state);

        $this->assertSame([], $redirects);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
    }


    private function verifyController(): VerifyController
    {
        return new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            resumeHandler: function (array $s): Response {
                $this->resumed[] = $s;

                return new Response('RESUMED');
            },
        );
    }


    /**
     * @param array<string, mixed> $body
     */
    private function request(string $scope, array $body = []): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token($scope),
        ], content: (string) json_encode($body));
    }


    /**
     * @return array<mixed>
     */
    private function json(Response $response): array
    {
        $this->assertInstanceOf(JsonResponse::class, $response);
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);

        return $decoded;
    }


    private function storeCredential(): Es256KeyPair
    {
        $key = Es256KeyPair::generate();
        $record = CredentialRecord::create(
            publicKeyCredentialId: self::RAW_ID,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: $key->cose,
            userHandle: 'alice',
            counter: 0,
        );
        $this->services->repository->insertWebAuthnCredential(
            uid: 'alice',
            credentialId: Base64UrlSafe::encodeUnpadded(self::RAW_ID),
            publicKeyRecord: $this->services->webAuthn->serializeCredentialRecord($record),
            label: 'k',
        );

        return $key;
    }


    /**
     * @return array<string, mixed>
     */
    private function assertion(string $optionsJson, Es256KeyPair $key): array
    {
        $options = json_decode($optionsJson, true);
        $this->assertIsArray($options);
        $clientData = (string) json_encode([
            'type' => 'webauthn.get',
            'challenge' => $options['challenge'],
            'origin' => 'http://localhost',
        ]);
        $userPresentAndVerified = 0x05;
        $authData = hash('sha256', 'localhost', true) . pack('C', $userPresentAndVerified) . pack('N', 1);
        $signature = '';
        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $key->private, OPENSSL_ALGO_SHA256);
        $b64 = static fn (string $v): string => Base64UrlSafe::encodeUnpadded($v);

        return [
            'id' => $b64(self::RAW_ID),
            'rawId' => $b64(self::RAW_ID),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $b64($clientData),
                'authenticatorData' => $b64($authData),
                'signature' => $b64($signature),
                'userHandle' => $b64('alice'),
            ],
        ];
    }
}
