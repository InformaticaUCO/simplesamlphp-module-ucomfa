<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use ParagonIE\ConstantTime\Base64UrlSafe;
use RuntimeException;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\NoState;
use SimpleSAML\Logger;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\UserPassStub;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;
use Throwable;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function hash;
use function implode;
use function json_decode;
use function json_encode;
use function openssl_sign;
use function pack;

use const OPENSSL_ALGO_SHA256;

/** Inline passkey login must only finish UserPassBase logins explicitly bound to a Passkey AuthSource. */
final class WebAuthnApiControllerInlineBindingTest extends MfaTestCase
{
    private const string COMPLETED = 'login completed';

    private const string RAW_ID = 'cred-alice-inline';

    private const array REAL_ATTRS = ['uid' => ['alice'], 'eduPersonAffiliation' => ['member']];

    private const array FORGED_ATTRS = ['uid' => ['alice'], 'role' => ['forged']];


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private WebAuthnApiController $controller;

    private Es256KeyPair $key;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'admin' => ['core:AdminPassword'],
            'userpass' => [UserPassStub::class],
            'bound' => ['ucomfa:Passkey', 'static_users' => ['alice' => self::REAL_ATTRS]],
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['alice' => self::FORGED_ATTRS]],
            'evil' => ['ucomfa:Passkey', 'static_users' => ['alice' => self::FORGED_ATTRS]],
        ]), 'authsources.php');

        $mfaConfig = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'inline_passkey_sources' => ['userpass' => 'bound', 'admin' => 'bound'],
        ]));
        $this->services = $this->createServices($mfaConfig, $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->controller = new WebAuthnApiController($this->services, $this->session);
        $this->key = $this->storeCredential();
    }


    public function testC1PasswordlessOptionsRejectsBoundUserPassStateOfAnAdminLogin(): void
    {
        foreach (['admin', 'login-admin'] as $adminId) {
            $state = ['Attributes' => [], '\SimpleSAML\Auth\Source.id' => $adminId, UserPassBase::AUTHID => 'userpass'];
            $authStateId = State::saveState($state, UserPassBase::STAGEID);

            $response = $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));

            $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode(), $adminId);
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
        }
    }


    public function testPasswordlessOptionsAcceptsBoundUserPassStateOfAnotherLogin(): void
    {
        $state = ['Attributes' => [], '\SimpleSAML\Auth\Source.id' => 'multi', UserPassBase::AUTHID => 'userpass'];
        $authStateId = State::saveState($state, UserPassBase::STAGEID);

        $response = $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
    }


    public function testMissingBindingIsLoggedWithTheAuthSourceIdOnly(): void
    {
        $noAuthId = ['Attributes' => []];
        $noAuthIdStateId = State::saveState($noAuthId, UserPassBase::STAGEID);
        Logger::setCaptureLog();
        Logger::clearCapturedLog();
        try {
            $this->controller->passwordlessOptions($this->request(['authStateId' => $noAuthIdStateId]));
            $withoutSource = implode("\n", Logger::getCapturedLog());
            $response = $this->controller->passwordlessOptions(
                $this->request(['authStateId' => $this->inlineState('other-userpass')]),
            );
            $log = implode("\n", Logger::getCapturedLog());
        } finally {
            Logger::setCaptureLog(false);
            Logger::clearCapturedLog();
        }

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $this->assertStringContainsString('no inline_passkey_sources binding for AuthSource "other-userpass"', $log);
        $this->assertStringNotContainsString('alice', $log);
        $this->assertStringNotContainsString('binding', $withoutSource);
    }


    public function testPasswordlessOptionsRejectsAdminAndUnassociatedUserPassStates(): void
    {
        foreach (['admin', 'other-userpass'] as $authId) {
            $authStateId = $this->inlineState($authId);

            $response = $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));

            $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode(), $authId);
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
        }
    }


    public function testPasswordlessOptionsAcceptsAssociatedUserPassState(): void
    {
        $authStateId = $this->inlineState('userpass');

        $response = $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
    }


    public function testPasswordlessVerifyRejectsAdminAndUnassociatedStatesEvenWithAValidPasskey(): void
    {
        foreach (['admin', 'other-userpass'] as $authId) {
            $authStateId = $this->inlineState($authId);
            $options = $this->services->webAuthn->createAuthenticationOptionsJson();
            $this->session->setData('ucomfa:webauthn_options', 'pwdless:' . $authStateId, $options, 300);

            $response = $this->controller->passwordlessVerify($this->request([
                'authStateId' => $authStateId,
                'credential' => $this->assertion($options, 1),
                'source' => 'bound',
            ]));

            $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode(), $authId);
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
            $state = State::loadState($authStateId, UserPassBase::STAGEID);
            $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_UID, $state);
        }
        $this->assertSame([], $this->services->repository->queryAuditLog());
        $this->assertSame(0, $this->storedCounter());
    }


    public function testPasswordlessRejectsStatesWithoutAUsableBinding(): void
    {
        $cases = [
            'no UserPass AuthSource' => [['core:AuthSource' => 'admin'], ['admin' => 'bound']],
            'no bindings' => [[UserPassBase::AUTHID => 'userpass'], []],
            'bound to a non-Passkey source' => [[UserPassBase::AUTHID => 'userpass'], ['userpass' => 'admin']],
            'bound to a missing source' => [[UserPassBase::AUTHID => 'userpass'], ['userpass' => 'missing']],
        ];
        foreach ($cases as $case => [$state, $inline]) {
            $this->services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
                'rp_id' => 'localhost',
                'allowed_origins' => ['http://localhost'],
                'encryption_key' => self::ENCRYPTION_KEY,
                'inline_passkey_sources' => $inline,
            ])), $this->sspConfig);
            $this->controller = new WebAuthnApiController($this->services, $this->session);
            $authStateId = State::saveState($state, UserPassBase::STAGEID);
            $options = $this->services->webAuthn->createAuthenticationOptionsJson();
            $this->session->setData('ucomfa:webauthn_options', 'pwdless:' . $authStateId, $options, 300);

            $responses = [
                $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId])),
                $this->controller->passwordlessVerify($this->request([
                    'authStateId' => $authStateId,
                    'credential' => $this->assertion($options, 1),
                ])),
            ];

            foreach ($responses as $response) {
                $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode(), $case);
            }
        }
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testPasswordlessVerifyUsesTheConfiguredPasskeyAndIgnoresThePayloadSource(): void
    {
        $state = ['Attributes' => [], UserPassBase::AUTHID => 'userpass', Passkey::AUTHID_KEY => 'evil'];
        $authStateId = State::saveState($state, UserPassBase::STAGEID);
        $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId);
        $this->assertIsString($options);

        $response = $this->controller->passwordlessVerify($this->request([
            'authStateId' => $authStateId,
            'credential' => $this->assertion($options, 1),
            'source' => 'evil',
        ]));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $data = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($data);
        $this->assertIsString($data['redirectUrl'] ?? null);
        $this->assertStringContainsString('ucomfa/passkey/login', $data['redirectUrl']);
        $this->assertStringContainsString('complete=1', $data['redirectUrl']);
        $state = State::loadState($authStateId, Passkey::STAGE_LOGIN);
        $this->assertSame('alice', $state[PasskeyLoginController::STATE_VERIFIED_UID] ?? null);
        $this->assertSame(self::REAL_ATTRS, $state[PasskeyLoginController::STATE_VERIFIED_ATTRS] ?? null);
        $this->assertSame('bound', $state[Passkey::AUTHID_KEY] ?? null);
        $this->assertSame(1, $this->storedCounter());
    }


    public function testPasswordlessVerifyOfPasskeyLoginStateUsesTheAuthSourceThatStartedIt(): void
    {
        $state = ['Attributes' => [], Passkey::AUTHID_KEY => 'bound'];
        $authStateId = State::saveState($state, Passkey::STAGE_LOGIN);
        $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId);
        $this->assertIsString($options);

        $response = $this->controller->passwordlessVerify($this->request([
            'authStateId' => $authStateId,
            'credential' => $this->assertion($options, 1),
            'source' => 'evil',
        ]));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $data = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($data);
        $this->assertIsString($data['redirectUrl'] ?? null);
        $this->assertStringContainsString('ucomfa/passkey/login', $data['redirectUrl']);
        $saved = State::loadState($authStateId, Passkey::STAGE_LOGIN);
        $this->assertSame(self::REAL_ATTRS, $saved[PasskeyLoginController::STATE_VERIFIED_ATTRS] ?? null);
    }


    public function testAVerifiedPasskeyLoginNoLongerAcceptsAPassword(): void
    {
        $authStateId = $this->inlineState('userpass');
        $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId);
        $this->assertIsString($options);
        $response = $this->controller->passwordlessVerify($this->request([
            'authStateId' => $authStateId,
            'credential' => $this->assertion($options, 1),
        ]));
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());

        $this->assertSame(
            "Wrong stage in state. Was '" . Passkey::STAGE_LOGIN . "', should be '" . UserPassBase::STAGEID . "'.",
            self::passwordLogin($authStateId),
        );

        $page = new PasskeyLoginController($this->sspConfig, $this->services, $this->session);
        $complete = new Request(query: ['AuthState' => $authStateId, 'complete' => '1']);
        try {
            $page->index($complete)->sendContent();
            self::fail('The login was not completed');
        } catch (RuntimeException $e) {
            $this->assertSame(self::COMPLETED, $e->getMessage());
        }
        $this->assertSame('NOSTATE', self::passwordLogin($authStateId));
        $this->expectException(NoState::class);
        $page->index($complete);
    }


    public function testACompletedPasswordLoginNoLongerAcceptsAPasskey(): void
    {
        $authStateId = $this->inlineState('userpass');
        $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId);
        $this->assertIsString($options);

        $this->assertSame(self::COMPLETED, self::passwordLogin($authStateId));

        $responses = [
            $this->controller->passwordlessVerify($this->request([
                'authStateId' => $authStateId,
                'credential' => $this->assertion($options, 1),
            ])),
            $this->controller->passwordlessOptions($this->request(['authStateId' => $authStateId])),
        ];
        foreach ($responses as $response) {
            $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        }
        $this->assertSame(0, $this->storedCounter());
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    /**
     * What SimpleSAMLphp answers to the right password for a pending login.
     */
    private static function passwordLogin(string $authStateId): string
    {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.1';
        try {
            UserPassBase::handleLogin($authStateId, 'alice', 'secret');

            return 'returned';
        } catch (Throwable $e) {
            return $e->getMessage();
        }
    }


    public static function loginCompleted(): never
    {
        throw new RuntimeException(self::COMPLETED);
    }


    private function inlineState(string $userPassAuthId): string
    {
        $state = [
            'Attributes' => [],
            UserPassBase::AUTHID => $userPassAuthId,
            'LoginCompletedHandler' => [self::class, 'loginCompleted'],
        ];

        return State::saveState($state, UserPassBase::STAGEID);
    }


    /**
     * @param array<string, mixed> $body
     */
    private function request(array $body): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token(PasskeyLoginController::CSRF_SCOPE),
        ], content: (string) json_encode($body));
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


    private function storedCounter(): int
    {
        $stored = $this->services->repository->listWebAuthnCredentials('alice')[0];

        return $this->services->webAuthn->deserializeCredentialRecord($stored->publicKeyRecord)->counter;
    }


    /**
     * @return array<string, mixed>
     */
    private function assertion(string $optionsJson, int $counter): array
    {
        $options = json_decode($optionsJson, true);
        $this->assertIsArray($options);
        $clientData = (string) json_encode([
            'type' => 'webauthn.get',
            'challenge' => $options['challenge'],
            'origin' => 'http://localhost',
        ]);
        $userPresentAndVerified = 0x05;
        $authData = hash('sha256', 'localhost', true) . pack('C', $userPresentAndVerified) . pack('N', $counter);
        $signature = '';
        $signed = $authData . hash('sha256', $clientData, true);
        openssl_sign($signed, $signature, $this->key->private, OPENSSL_ALGO_SHA256);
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
