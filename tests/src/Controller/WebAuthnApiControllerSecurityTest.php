<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Logger;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NotifierInterface;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function array_fill;
use function array_map;
use function hash;
use function implode;
use function json_decode;
use function json_encode;
use function pack;
use function preg_match_all;

final class WebAuthnApiControllerSecurityTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private WebAuthnApiController $controller;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->session = Session::getSessionFromRequest();
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(),
            Database::getInstance($this->sspConfig),
            new class implements NotifierInterface {
                public function notify(string $recipientEmail, string $uid, string $code, string $detail = ''): void
                {
                }
            },
            hasher: self::fastHasher(),
        );
        $this->controller = $this->controllerFor('alice');
    }


    private function controllerFor(?string $uid, bool $authenticated = true): WebAuthnApiController
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn($authenticated);
        $auth->method('getAttributes')->willReturn($uid === null ? [] : ['uid' => [$uid]]);

        return new WebAuthnApiController($this->services, $this->session, $auth);
    }


    private function token(string $scope): string
    {
        return $this->services->csrf($this->session)->token($scope);
    }


    /**
     * @param array<string, mixed> $body
     */
    private function request(string $scope, array $body = [], bool $csrf = true, string $ip = '192.0.2.1'): Request
    {
        $server = ['CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => $ip];
        if ($csrf) {
            $server['HTTP_X_CSRF_TOKEN'] = $this->token($scope);
        }

        return Request::create('/api', 'POST', server: $server, content: (string) json_encode($body));
    }


    /**
     * @return array<mixed>
     */
    private function data(Response $response): array
    {
        $this->assertInstanceOf(JsonResponse::class, $response);
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);

        return $decoded;
    }


    private function storeCredential(string $uid, string $rawId): void
    {
        $record = CredentialRecord::create(
            publicKeyCredentialId: $rawId,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: 'pk-bytes',
            userHandle: $uid,
            counter: 0,
        );
        $this->services->repository->insertWebAuthnCredential(
            uid: $uid,
            credentialId: Base64UrlSafe::encodeUnpadded($rawId),
            publicKeyRecord: $this->services->webAuthn->serializeCredentialRecord($record),
            label: 'k',
        );
    }


    /**
     * @return array<string, mixed>
     */
    private function assertionFor(string $rawId): array
    {
        $b64 = static fn (string $v): string => Base64UrlSafe::encodeUnpadded($v);

        // Well-formed, so that the rejection comes from the module and not from the parser
        $authenticatorData = hash('sha256', 'localhost', true) . "\x05" . pack('N', 1);
        $clientData = '{"type":"webauthn.get","challenge":"AAAA","origin":"https://localhost"}';

        return [
            'id' => $b64($rawId),
            'rawId' => $b64($rawId),
            'type' => 'public-key',
            'response' => [
                'authenticatorData' => $b64($authenticatorData),
                'clientDataJSON' => $b64($clientData),
                'signature' => $b64('sig'),
                'userHandle' => $b64('alice'),
            ],
        ];
    }


    private function storeChallenge(string $key, WebAuthnApiController $by): string
    {
        $options = $this->services->webAuthn->createAuthenticationOptionsJson();
        $this->session->setData('ucomfa:webauthn_options', $key, $options, 300);

        return $options;
    }


    private function loginState(string $uid = 'alice'): string
    {
        $state = ['Attributes' => ['uid' => [$uid]]];

        return State::saveState($state, MfaFilter::STAGE_VERIFY);
    }


    /**
     * @return array<string, array{string}>
     */
    public static function portalEndpoints(): array
    {
        return [
            'registerOptions' => ['registerOptions'],
            'registerVerify' => ['registerVerify'],
            'reauthOptions' => ['reauthOptions'],
            'reauthVerify' => ['reauthVerify'],
            'reauthTotpVerify' => ['reauthTotpVerify'],
        ];
    }


    #[DataProvider('portalEndpoints')]
    public function testPortalEndpointsRequireCsrfAuthenticationAndUid(string $endpoint): void
    {
        $this->storeCredential('alice', 'cred-a');
        $this->services->repository->saveTotp('alice', 'enc');

        $noCsrf = $this->controller->$endpoint($this->request('portal', csrf: false));
        $this->assertSame(Response::HTTP_FORBIDDEN, $noCsrf->getStatusCode());

        $wrongScope = $this->controller->$endpoint($this->request('verify'));
        $this->assertSame(Response::HTTP_FORBIDDEN, $wrongScope->getStatusCode());

        $anonymous = $this->controllerFor('alice', authenticated: false)->$endpoint($this->request('portal'));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $anonymous->getStatusCode());

        $noUid = $this->controllerFor(null)->$endpoint($this->request('portal'));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noUid->getStatusCode());

        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reauth:alice'));
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reg:alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testRegisterOptionsExcludeExistingCredentialsAndBindChallengeToUser(): void
    {
        $this->storeCredential('alice', 'cred-a');
        $this->services->reauth($this->session)->markVerified('alice');

        $data = $this->data($this->controller->registerOptions($this->request('portal')));

        $this->assertSame('alice', $this->arr($data['user'])['name']);
        $this->assertCount(1, $this->arr($data['excludeCredentials']));
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'reg:alice'));
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reg:bob'));
    }


    public function testRegisterVerifyNeedsFreshChallengeAndConsumesItEvenOnFailure(): void
    {
        $expired = $this->controller->registerVerify($this->request('portal', ['credential' => ['id' => 'x']]));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $expired->getStatusCode());

        $this->controller->registerOptions($this->request('portal'));
        $noPayload = $this->controller->registerVerify($this->request('portal', ['label' => 'x']));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noPayload->getStatusCode());
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reg:alice'));

        $this->controller->registerOptions($this->request('portal'));
        $forged = $this->controller->registerVerify($this->request('portal', ['credential' => ['id' => 'x']]));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $forged->getStatusCode());
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reg:alice'));

        $this->assertCount(0, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testAuthOptionsRequireVerifyCsrfKnownStateAndEnrolledPasskeys(): void
    {
        $stateId = $this->loginState();

        $this->assertSame(
            Response::HTTP_FORBIDDEN,
            $this->controller->authOptions($this->request('portal', ['stateId' => $stateId]))->getStatusCode(),
        );
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->authOptions($this->request('verify', ['stateId' => '']))->getStatusCode(),
        );
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->authOptions($this->request('verify', ['stateId' => 'unknown']))->getStatusCode(),
        );
        $empty = ['Attributes' => []];
        $noUid = State::saveState($empty, MfaFilter::STAGE_VERIFY);
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->authOptions($this->request('verify', ['stateId' => $noUid]))->getStatusCode(),
        );
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->authOptions($this->request('verify', ['stateId' => $stateId]))->getStatusCode(),
        );
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'auth:' . $stateId));

        $this->storeCredential('alice', 'cred-a');
        $this->storeCredential('bob', 'cred-b');
        $ok = $this->controller->authOptions($this->request('verify', ['stateId' => $stateId]));
        $this->assertSame(Response::HTTP_OK, $ok->getStatusCode());
        $this->assertCount(1, $this->arr($this->data($ok)['allowCredentials']));
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'auth:' . $stateId));
    }


    public function testAuthVerifyRejectsInvalidRequestsWithoutGrantingMfa(): void
    {
        $this->storeCredential('alice', 'cred-a');
        $this->storeCredential('bob', 'cred-b');
        $stateId = $this->loginState();
        $good = $this->assertionFor('cred-a');
        $bobs = $this->assertionFor('cred-b');
        $unknown = $this->assertionFor('cred-zzz');

        $send = fn (array $body, bool $csrf = true): Response => $this->controller->authVerify(
            $this->request('verify', $body, $csrf),
        );

        $full = ['stateId' => $stateId, 'credential' => $good];
        $this->assertSame(Response::HTTP_FORBIDDEN, $send($full, false)->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $send(['credential' => $good])->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $send(['stateId' => $stateId])->getStatusCode());
        // No challenge issued
        $this->assertSame(Response::HTTP_BAD_REQUEST, $send($full)->getStatusCode());
        // Challenge for an unknown state
        $this->storeChallenge('auth:unknown', $this->controller);
        $unknownState = ['stateId' => 'unknown', 'credential' => $good];
        $this->assertSame(Response::HTTP_BAD_REQUEST, $send($unknownState)->getStatusCode());

        // Someone else's passkey, an unknown one and a forged signature are all refused
        foreach ([$bobs, $unknown, $good] as $credential) {
            $this->storeChallenge('auth:' . $stateId, $this->controller);
            $response = $send(['stateId' => $stateId, 'credential' => $credential, 'rememberDevice' => true]);
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
            $this->assertEmpty($response->headers->getCookies());
            // The challenge is single-use
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'auth:' . $stateId));
        }


        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
        $state = State::loadState($stateId, MfaFilter::STAGE_VERIFY);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testPasswordlessEndpointsRequireTheirCsrfScopeAndAKnownLoginState(): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => []],
        ]), 'authsources.php');
        $this->services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'inline_passkey_sources' => ['userpass' => 'passkey'],
        ])), $this->sspConfig);
        $this->controller = $this->controllerFor('alice');
        $empty = ['Attributes' => [], UserPassBase::AUTHID => 'userpass'];
        $authStateId = State::saveState($empty, UserPassBase::STAGEID);
        $scope = PasskeyLoginController::CSRF_SCOPE;

        $this->assertSame(
            Response::HTTP_FORBIDDEN,
            $this->controller->passwordlessOptions($this->request('portal', ['authStateId' => $authStateId]))
                ->getStatusCode(),
        );
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->passwordlessOptions($this->request($scope, ['authStateId' => '']))->getStatusCode(),
        );
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->passwordlessOptions($this->request($scope, ['authStateId' => 'nope']))
                ->getStatusCode(),
        );
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:nope'));

        $verify = fn (array $body, bool $csrf = true): Response => $this->controller->passwordlessVerify(
            $this->request($scope, $body, $csrf),
        );
        $credential = $this->assertionFor('cred-a');
        $this->storeCredential('alice', 'cred-a');

        $full = ['authStateId' => $authStateId, 'credential' => $credential];
        $this->assertSame(Response::HTTP_FORBIDDEN, $verify($full, false)->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $verify(['credential' => $credential])->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $verify(['authStateId' => $authStateId])->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $verify($full)->getStatusCode());

        // Unknown credential and forged assertion are refused and burn the challenge
        foreach (['cred-zzz', 'cred-a'] as $rawId) {
            $this->storeChallenge('pwdless:' . $authStateId, $this->controller);
            $response = $verify(['authStateId' => $authStateId, 'credential' => $this->assertionFor($rawId)]);
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
        }
        $this->assertSame([], $this->services->repository->queryAuditLog());
        $state = State::loadState($authStateId, UserPassBase::STAGEID);
        $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_UID, $state);
    }


    public function testReauthVerifyBurnsChallengeAndRefusesForeignOrForgedPasskeys(): void
    {
        $this->storeCredential('alice', 'cred-a');
        $this->storeCredential('bob', 'cred-b');

        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->reauthVerify($this->request('portal', ['credential' => $this->assertionFor('cred-a')]))
                ->getStatusCode(),
        );

        $this->controller->reauthOptions($this->request('portal'));
        $this->assertSame(
            Response::HTTP_BAD_REQUEST,
            $this->controller->reauthVerify($this->request('portal', []))->getStatusCode(),
        );
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reauth:alice'));

        foreach (['cred-b', 'cred-zzz', 'cred-a'] as $rawId) {
            $this->controller->reauthOptions($this->request('portal'));
            $response = $this->controller->reauthVerify(
                $this->request('portal', ['credential' => $this->assertionFor($rawId)]),
            );
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
            if ($rawId !== 'cred-a') {
                $this->assertStringContainsString('Passkey not recognized', (string) $response->getContent());
            }
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reauth:alice'));
        }
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testInternalPasskeyErrorsAreLoggedAndNotDisclosed(): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => []],
        ]), 'authsources.php');
        $this->storeCredential('alice', 'cred-a');
        $this->services->reauth($this->session)->markVerified('alice');
        $authState = [Passkey::AUTHID_KEY => 'passkey'];
        $authStateId = State::saveState($authState, Passkey::STAGE_LOGIN);
        Logger::setCaptureLog();
        Logger::clearCapturedLog();
        try {
            $this->controller->registerOptions($this->request('portal'));
            $registration = $this->controller->registerVerify(
                $this->request('portal', ['credential' => ['id' => 'x']]),
            );
            $this->controller->reauthOptions($this->request('portal'));
            $reauth = $this->controller->reauthVerify(
                $this->request('portal', ['credential' => $this->assertionFor('cred-a')]),
            );
            $this->storeChallenge('pwdless:' . $authStateId, $this->controller);
            $passwordless = $this->controller->passwordlessVerify($this->request(
                PasskeyLoginController::CSRF_SCOPE,
                ['authStateId' => $authStateId, 'credential' => $this->assertionFor('cred-a')],
            ));
            $log = implode("\n", Logger::getCapturedLog());
        } finally {
            Logger::setCaptureLog(false);
            Logger::clearCapturedLog();
        }

        $this->assertSame(Response::HTTP_BAD_REQUEST, $registration->getStatusCode());
        $this->assertSame(['error' => 'Passkey registration failed'], $this->data($registration));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $reauth->getStatusCode());
        $this->assertSame(['error' => 'Passkey verification failed'], $this->data($reauth));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $passwordless->getStatusCode());
        $this->assertSame(['error' => 'Passkey verification failed'], $this->data($passwordless));
        $this->assertMatchesRegularExpression('/ucomfa: Passkey registration failed: \S/', $log);
        $this->assertSame(2, preg_match_all('/ucomfa: Passkey verification failed: \S/', $log));
    }


    public function testReauthChallengeOfOneUserIsNotUsableByAnother(): void
    {
        $this->storeCredential('alice', 'cred-a');
        $this->storeCredential('bob', 'cred-b');
        $this->controllerFor('bob')->reauthOptions($this->request('portal'));

        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reauth:alice'));
        $response = $this->controller->reauthVerify(
            $this->request('portal', ['credential' => $this->assertionFor('cred-a')]),
        );

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'reauth:bob'));
    }


    /**
     * @return array<mixed>
     */
    private function arr(mixed $value): array
    {
        $this->assertIsArray($value);

        return $value;
    }


    /**
     * @return non-empty-string
     */
    private function totpController(string $secretUser = 'alice'): string
    {
        $secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp($secretUser, $this->services->totp->encryptSecret($secret));

        return $secret;
    }


    public function testReauthTotpRequiresEnrolledTotpAndBindsToTheCaller(): void
    {
        $bobSecret = $this->totpController('bob');

        $response = $this->controller->reauthTotpVerify(
            $this->request('portal', ['code' => TOTP::createFromSecret($bobSecret)->now()]),
        );

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $this->assertSame(['error' => 'TOTP is not configured'], $this->data($response));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
    }


    public function testReauthTotpCodeCannotBeReplayedAndIsAudited(): void
    {
        $secret = $this->totpController();
        $code = TOTP::createFromSecret($secret)->now();

        $first = $this->controller->reauthTotpVerify($this->request('portal', ['code' => " $code "]));
        $this->services->reauth($this->session)->clear('alice');
        $replay = $this->controller->reauthTotpVerify($this->request('portal', ['code' => $code]));

        $this->assertSame(Response::HTTP_OK, $first->getStatusCode());
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $replay->getStatusCode());
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
        $this->assertNotNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $entries = $this->services->repository->queryAuditLog();
        // The replay is a failure, audited since A3
        $this->assertSame(['mfa_failed', 'mfa_reauth'], array_map(static fn ($e): string => $e->action, $entries));
        $this->assertSame('reauth:totp', $entries[0]->reason);
        $this->assertSame('totp', $entries[1]->reason);
        $this->assertSame('192.0.2.1', $entries[1]->ipAddress);
    }


    public function testReauthTotpLocksOnTheFifthFailureNotBefore(): void
    {
        $secret = $this->totpController();
        $bad = fn (): Response => $this->controller->reauthTotpVerify($this->request('portal', ['code' => '000000']));

        for ($i = 1; $i <= 4; $i++) {
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $bad()->getStatusCode(), 'attempt ' . $i);
        }
        // Every failure is audited now (A3), not only the lockout
        $this->assertSame(['mfa_failed', 'mfa_failed', 'mfa_failed', 'mfa_failed'], array_map(
            static fn ($e): string => $e->action,
            $this->services->repository->queryAuditLog(),
        ));

        // Four failures do not block a valid code, and success clears the counter
        $valid = ['code' => TOTP::createFromSecret($secret)->now()];
        $ok = $this->controller->reauthTotpVerify($this->request('portal', $valid));
        $this->assertSame(Response::HTTP_OK, $ok->getStatusCode());
        $this->services->reauth($this->session)->clear('alice');

        for ($i = 1; $i <= 4; $i++) {
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $bad()->getStatusCode());
        }
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $bad()->getStatusCode());
        $expected = ['mfa_locked', ...array_fill(0, 5, 'mfa_failed'), 'mfa_reauth', ...array_fill(0, 4, 'mfa_failed')];
        $this->assertSame($expected, array_map(
            static fn ($e): string => $e->action,
            $this->services->repository->queryAuditLog(),
        ));

        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $bad()->getStatusCode());
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
    }


    public function testReauthTotpLockoutIsPerUser(): void
    {
        $this->totpController();
        for ($i = 0; $i < 5; $i++) {
            $this->controller->reauthTotpVerify($this->request('portal', ['code' => '000000']));
        }

        $sameIp = $this->controller->reauthTotpVerify($this->request('portal', ['code' => '000000']));
        $this->totpController('bob');
        $otherUser = $this->controllerFor('bob')->reauthTotpVerify($this->request('portal', ['code' => '000000']));

        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $sameIp->getStatusCode());
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $otherUser->getStatusCode());
    }


    public function testPasswordlessOptionsAcceptsPasskeyLoginStateAndBindsChallengeToIt(): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => []],
        ]), 'authsources.php');
        $state = ['Attributes' => [], Passkey::AUTHID_KEY => 'passkey'];
        $authStateId = State::saveState($state, Passkey::STAGE_LOGIN);
        $scope = PasskeyLoginController::CSRF_SCOPE;

        $response = $this->controller->passwordlessOptions($this->request($scope, ['authStateId' => $authStateId]));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertSame([], $this->data($response)['allowCredentials'] ?? []);
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authStateId));
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:other'));
    }
}
