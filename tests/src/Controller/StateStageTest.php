<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\LoginController;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\SelfRecoveryController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\UserPassStub;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

use function array_diff;
use function json_encode;

/**
 * Every endpoint that loads a state only takes those of its own flow, even if they hold the data of all of them.
 */
final class StateStageTest extends MfaTestCase
{
    private const array STAGES = [
        MfaFilter::STAGE_VERIFY,
        Passkey::STAGE_LOGIN,
        Login::STAGE_LOGIN,
        UserPassBase::STAGEID,
        MultiAuth::STAGEID,
        State::EXCEPTION_STAGE,
    ];


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['alice' => ['uid' => ['alice']]]],
            'login' => ['ucomfa:Login', 'password_source' => 'userpass', 'passkey_source' => 'passkey'],
            'userpass' => [UserPassStub::class],
        ]), 'authsources.php');
        $this->services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'enforcement' => ['mode' => 'required'],
            'self_recovery' => ['enabled' => true, 'auth_sources' => ['eid', 'eid2']],
        ])), $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session);
    }


    /**
     * @return array<string, array{0: string, 1: list<string>, 2: string}> Endpoint, its stages, and its answer to them
     */
    public static function endpoints(): array
    {
        $verify = [MfaFilter::STAGE_VERIFY];
        $passwordless = [Passkey::STAGE_LOGIN, Login::STAGE_LOGIN];

        return [
            '/verify' => ['verify', $verify, '200'],
            '/self-recovery' => ['self-recovery', $verify, '200'],
            'auth-options' => ['auth-options', $verify, '400 {"error":"No Passkeys enrolled"}'],
            'auth-verify' => ['auth-verify', $verify, '401 {"error":"Passkey not recognized"}'],
            'register-options' => ['register-options', $verify, '200'],
            'register-verify' => ['register-verify', $verify, '400 {"error":"Passkey registration failed"}'],
            'passwordless-options' => ['passwordless-options', $passwordless, '200'],
            'passwordless-verify' => ['passwordless-verify', $passwordless, '401 {"error":"Passkey not recognized"}'],
            '/passkey/login' => ['passkey-login', [Passkey::STAGE_LOGIN], '200'],
            '/login' => ['login', [Login::STAGE_LOGIN], '200'],
        ];
    }


    /**
     * @param list<string> $accepted
     */
    #[DataProvider('endpoints')]
    public function testOnlyTheStagesOfItsFlowAreAccepted(string $endpoint, array $accepted, string $answer): void
    {
        foreach ($accepted as $stage) {
            $this->assertSame($answer, $this->outcome($endpoint, $this->state($stage)), $stage);
        }

        foreach (array_diff(self::STAGES, $accepted) as $stage) {
            $stateId = $this->state($stage);
            $before = $this->session->getData('\SimpleSAML\Auth\State', $stateId);

            $this->assertContains($this->outcome($endpoint, $stateId), [
                "Wrong stage in state. Was '{$stage}', should be '{$accepted[0]}'.",
                '400 {"error":"Authentication state expired"}',
                '400 {"error":"Passkey login challenge expired"}',
            ], $stage);
            $this->assertSame($before, $this->session->getData('\SimpleSAML\Auth\State', $stateId), $stage);
        }
        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    /**
     * A state with what every flow looks for, and a pending ceremony in each of them.
     */
    private function state(string $stage): string
    {
        $state = [
            'Attributes' => ['uid' => ['alice']],
            'Source' => ['auth' => self::IDP_AUTH],
            MfaFilter::STATE_ENROLLMENT_REQUIRED => true,
            Passkey::AUTHID_KEY => 'passkey',
            Login::AUTHID_KEY => 'login',
            UserPassBase::AUTHID => 'userpass',
            MultiAuth::AUTHID => 'multi',
            MultiAuth::SOURCESID => ['passkey' => []],
        ];
        $this->services->sessionMark($this->session)->bindState($state);
        $stateId = State::saveState($state, $stage);
        $assertion = $this->services->webAuthn->createAuthenticationOptionsJson();
        $creation = $this->services->webAuthn->createRegistrationOptionsJson('alice', 'alice', []);
        foreach (['auth:' => $assertion, 'pwdless:' => $assertion, 'enroll:' => $creation] as $flow => $options) {
            $this->session->setData('ucomfa:webauthn_options', $flow . $stateId, $options, 300);
        }

        return $stateId;
    }


    private function outcome(string $endpoint, string $stateId): string
    {
        try {
            $response = $this->call($endpoint, $stateId);
        } catch (Throwable $e) {
            return $e->getMessage();
        }
        $status = $response->getStatusCode();

        return $status === Response::HTTP_OK ? '200' : $status . ' ' . $response->getContent();
    }


    private function call(string $endpoint, string $stateId): Response
    {
        $api = new WebAuthnApiController($this->services, $this->session);
        $login = new PasskeyLoginController($this->sspConfig, $this->services, $this->session);
        $page = new LoginController($this->sspConfig, $this->session);
        $verify = new VerifyController($this->sspConfig, $this->services, $this->session);
        $recovery = new SelfRecoveryController($this->sspConfig, $this->services, $this->session);
        $credential = ['id' => 'unknown'];

        return match ($endpoint) {
            'verify' => $verify->index(new Request(query: ['StateId' => $stateId])),
            'self-recovery' => $recovery->index(new Request(query: ['StateId' => $stateId])),
            'auth-options' => $api->authOptions($this->json('verify', ['stateId' => $stateId])),
            'auth-verify' => $api->authVerify(
                $this->json('verify', ['stateId' => $stateId, 'credential' => $credential]),
            ),
            'register-options' => $api->registerOptions($this->json('verify', ['stateId' => $stateId])),
            'register-verify' => $api->registerVerify(
                $this->json('verify', ['stateId' => $stateId, 'credential' => $credential]),
            ),
            'passwordless-options' => $api->passwordlessOptions(
                $this->json(PasskeyLoginController::CSRF_SCOPE, ['authStateId' => $stateId]),
            ),
            'passwordless-verify' => $api->passwordlessVerify($this->json(
                PasskeyLoginController::CSRF_SCOPE,
                ['authStateId' => $stateId, 'credential' => $credential],
            )),
            'passkey-login' => $login->index(new Request(query: ['AuthState' => $stateId])),
            default => $page->index(new Request(query: ['AuthState' => $stateId])),
        };
    }


    /**
     * @param array<string, mixed> $body
     */
    private function json(string $csrfScope, array $body): Request
    {
        return Request::create('/api', 'POST', server: [
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token($csrfScope),
        ], content: (string) json_encode($body));
    }
}
