<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Configuration;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_column;

final class VerifyControllerSecurityTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private RecordingNotifier $notifier;

    private Session $session;

    /** @var non-empty-string */
    private string $secret;

    /** @var list<array<string, mixed>> */
    private array $resumed = [];

    /** @var array<string, mixed> */
    private array $state = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->notifier = new RecordingNotifier();
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(),
            \SimpleSAML\Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        $this->session = Session::getSessionFromRequest();
        $this->secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->resumed = [];
        $this->state = [
            'Attributes' => ['uid' => ['alice'], 'mail' => ['alice@example.org']],
            'Source' => ['auth' => self::IDP_AUTH],
        ];
        $this->loginSession($this->session);
    }


    public function testTotpCodeCannotBeReplayedAfterSuccessfulLogin(): void
    {
        $controller = $this->controller();
        $code = TOTP::createFromSecret($this->secret)->now();

        $first = $controller->index($this->post(['method' => 'totp', 'code' => $code]));
        $this->assertSame('RESUMED', $first->getContent());

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $replay = $controller->index($this->post(['method' => 'totp', 'code' => $code]));

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $replay->getStatusCode());
        $this->assertCount(1, $this->resumed);
        $this->assertNotNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testSuccessfulTotpLoginMarksSessionAndReauthAndAuditsWithoutNotifying(): void
    {
        $controller = $this->controller();
        $code = TOTP::createFromSecret($this->secret)->now();

        $resp = $controller->index($this->post(['method' => 'totp', 'code' => $code]));

        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertTrue($this->services->sessionMark($this->session)->isSatisfiedBy($this->state, 'alice'));
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(['mfa_verified'], array_column($this->services->repository->queryAuditLog('alice'), 'action'));
        $this->assertSame('totp', $this->services->repository->queryAuditLog('alice')[0]->reason);
        $this->assertSame([], $this->notifier->sent);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $this->resumed[0]['saml:AuthnContextClassRef']);
    }


    public function testRecoveryCodeLoginIsSingleUseAuditedAndNotified(): void
    {
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $controller = $this->controller();

        $first = $controller->index($this->post(['method' => 'recovery', 'code' => $codes[0]]));
        $this->assertSame('RESUMED', $first->getContent());
        $this->assertSame(9, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame(
            ['recovery_code_used'],
            array_column($this->services->repository->queryAuditLog('alice'), 'action'),
        );
        $this->assertSame(
            [['recipient' => 'alice@example.org', 'uid' => 'alice', 'event' => 'recovery_code_used', 'detail' => '']],
            $this->notifier->sent,
        );

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $second = $controller->index($this->post(['method' => 'recovery', 'code' => $codes[0]]));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $second->getStatusCode());
        $this->assertCount(1, $this->resumed);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testInvalidCsrfTokenIsRejectedWithoutChangingState(): void
    {
        $controller = $this->controller();
        $code = TOTP::createFromSecret($this->secret)->now();
        $this->csrfToken($controller);

        foreach ([['csrf_token' => 'forged'], []] as $extra) {
            $resp = $controller->index(Request::create('/verify', 'POST', [
                'StateId' => 'st',
                'method' => 'totp',
                'code' => $code,
            ] + $extra));
            $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        }

        $this->assertSame([], $this->resumed);
        $this->assertNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    public function testCsrfFailureDoesNotCountTowardsRateLimit(): void
    {
        $controller = $this->controller();
        $this->csrfToken($controller);

        for ($i = 0; $i < 6; $i++) {
            $controller->index(Request::create('/verify', 'POST', [
                'StateId' => 'st',
                'method' => 'totp',
                'code' => '000000',
                'csrf_token' => 'forged',
            ]));
        }

        $resp = $controller->index($this->post(['method' => 'totp', 'code' => TOTP::createFromSecret($this->secret)->now()]));
        $this->assertSame('RESUMED', $resp->getContent());
    }


    public function testFifthFailureLocksAndEveryFailureIsAudited(): void
    {
        $controller = $this->controller();
        $token = $this->csrfToken($controller);

        for ($i = 1; $i <= 4; $i++) {
            $resp = $controller->index($this->post(['method' => 'totp', 'code' => '000000'], $token));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        }
        // Every failure is audited now (A3), not only the lockout
        $this->assertSame(
            ['mfa_failed', 'mfa_failed', 'mfa_failed', 'mfa_failed'],
            array_column($this->services->repository->queryAuditLog('alice'), 'action'),
        );

        $fifth = $controller->index($this->post(['method' => 'totp', 'code' => '000000'], $token));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $fifth->getStatusCode());
        $this->assertSame(
            ['mfa_locked', 'mfa_failed', 'mfa_failed', 'mfa_failed', 'mfa_failed', 'mfa_failed'],
            array_column($this->services->repository->queryAuditLog('alice'), 'action'),
        );
        $this->assertSame(['mfa_locked'], array_column($this->notifier->sent, 'event'));

        $locked = $controller->index($this->post(
            ['method' => 'totp', 'code' => TOTP::createFromSecret($this->secret)->now()],
            $token,
        ));
        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $locked->getStatusCode());
        $this->assertSame([], $this->resumed);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testFourthAttemptStillAcceptsValidCodeAndSuccessResetsFailureCounter(): void
    {
        $controller = $this->controller();
        $token = $this->csrfToken($controller);

        for ($i = 0; $i < 4; $i++) {
            $controller->index($this->post(['method' => 'totp', 'code' => '000000'], $token));
        }
        $code = TOTP::createFromSecret($this->secret)->now();
        $ok = $controller->index($this->post(
            ['method' => 'totp', 'code' => $code],
            $token,
        ));
        $this->assertSame('RESUMED', $ok->getContent());

        // Counter was reset: four more failures must not lock the account
        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        for ($i = 0; $i < 4; $i++) {
            $resp = $controller->index($this->post(['method' => 'totp', 'code' => '000000'], $token));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        }
        // A fifth attempt is still verified: the replayed code gets 401, not 429
        $resp = $controller->index($this->post(
            ['method' => 'totp', 'code' => $code],
            $token,
        ));
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        $this->assertCount(1, $this->resumed);
    }


    public function testFailedAttemptDoesNotMarkSessionOrReauth(): void
    {
        $controller = $this->controller();

        $resp = $controller->index($this->post(['method' => 'totp', 'code' => '000000']));

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame([], $this->notifier->sent);
    }


    public function testMethodsAreNotInterchangeable(): void
    {
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $controller = $this->controller();
        $totpCode = TOTP::createFromSecret($this->secret)->now();

        $cases = [
            ['method' => 'totp', 'code' => $codes[0]],
            ['method' => 'recovery', 'code' => $totpCode],
            ['method' => 'bogus', 'code' => $codes[0]],
            ['method' => 'bogus', 'code' => $totpCode],
        ];
        foreach ($cases as $fields) {
            $resp = $controller->index($this->post($fields));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        }

        $this->assertSame([], $this->resumed);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testTotpMethodWithoutEnrolledTotpIsRejectedWithoutError(): void
    {
        $this->services->repository->deleteTotp('alice');
        $this->services->repository->insertWebAuthnCredential('alice', 'cred-1', '{}', 'Key');
        $controller = $this->controller();

        $resp = $controller->index($this->post(['method' => 'totp', 'code' => '123456']));

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        $this->assertSame([], $this->resumed);
    }


    public function testMethodDefaultsToTotpAndIsTrimmed(): void
    {
        $controller = $this->controller();
        $codes = $this->services->recoveryCodes->generateForUser('alice');

        $viaRecovery = $controller->index($this->post(['method' => ' recovery ', 'code' => $codes[0]]));
        $this->assertSame('RESUMED', $viaRecovery->getContent());

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $default = $controller->index($this->post(['code' => TOTP::createFromSecret($this->secret)->now()]));
        $this->assertSame('RESUMED', $default->getContent());
    }


    public function testRememberDeviceIssuesTrustedCookieOnlyWhenRequested(): void
    {
        $controller = $this->controller();
        $code = TOTP::createFromSecret($this->secret)->now();

        $plain = $controller->index($this->post(['method' => 'totp', 'code' => $code]));
        $this->assertSame([], $plain->headers->getCookies());
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice'));

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $remembered = $controller->index($this->post(['method' => 'totp', 'code' => $code, 'remember_device' => '1']));
        $this->assertCount(1, $remembered->headers->getCookies());
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('alice'));
    }


    public function testMissingOrEmptyStateIdIsABadRequest(): void
    {
        $controller = $this->controller();

        foreach ([new Request(), new Request(query: ['StateId' => ''])] as $request) {
            try {
                $controller->index($request);
                self::fail('Expected BadRequest');
            } catch (BadRequest) {
                $this->addToAssertionCount(1);
            }
        }
    }


    public function testStateIdIsAcceptedFromPostBody(): void
    {
        $controller = $this->controller();
        $token = $this->csrfToken($controller);

        $resp = $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'from-body',
            'csrf_token' => $token,
            'method' => 'totp',
            'code' => TOTP::createFromSecret($this->secret)->now(),
        ]));

        $this->assertSame('RESUMED', $resp->getContent());
    }


    public function testUserWithoutMethodsIsResumedWithoutMark(): void
    {
        $this->state = ['Attributes' => ['uid' => ['bob']], 'Source' => ['auth' => self::IDP_AUTH]];
        $controller = $this->controller();

        $resp = $controller->index(new Request(query: ['StateId' => 'st']));

        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'bob'));
    }


    public function testRequiredPolicyWithoutMethodsForcesEnrollmentInsteadOfResuming(): void
    {
        $services = new MfaServiceFactory(
            $this->defaultMfaConfig(MfaConfig::MODE_REQUIRED),
            \SimpleSAML\Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        $this->state = ['Attributes' => ['uid' => ['bob']], 'Source' => ['auth' => self::IDP_AUTH]];
        $controller = $this->controller($services);

        $resp = $controller->index(new Request(query: ['StateId' => 'st']));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertSame([], $this->resumed);
        $this->assertStringNotContainsString('returnStateId', $resp->getContents());
    }


    public function testRequiredPolicyWithoutMethodsCannotBypassWithPost(): void
    {
        $services = new MfaServiceFactory(
            $this->defaultMfaConfig(MfaConfig::MODE_REQUIRED),
            \SimpleSAML\Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        $this->state = ['Attributes' => ['uid' => ['bob']], 'Source' => ['auth' => self::IDP_AUTH]];
        $controller = $this->controller($services);
        $token = $this->csrfToken($controller);

        $resp = $controller->index($this->post(['method' => 'recovery', 'code' => 'AAAA-BBBB'], $token));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertSame([], $this->resumed);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'bob'));
    }


    public function testVerifiedSessionResumesWithRefedsMfa(): void
    {
        $this->services->sessionMark($this->session)->record($this->state, 'alice', MfaMethod::Totp);
        $controller = $this->controller();

        $resp = $controller->index(new Request(query: ['StateId' => 'st']));

        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $this->resumed[0]['saml:AuthnContextClassRef']);
    }


    public function testNotVerifiedSessionFlagOfAnotherUserDoesNotResume(): void
    {
        $this->services->sessionMark($this->session)->record($this->state, 'mallory', MfaMethod::Totp);
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', false);
        $controller = $this->controller();

        $resp = $controller->index(new Request(query: ['StateId' => 'st']));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertSame([], $this->resumed);
    }


    public function testSelfRecoveryLinkOnlyShownWhenEnabledWithSources(): void
    {
        $cases = [
            'enabled with sources' => [true, ['eid'], true],
            'enabled without sources' => [true, [], false],
            'disabled with sources' => [false, ['eid'], false],
        ];
        foreach ($cases as [$enabled, $sources, $expected]) {
            $services = new MfaServiceFactory(
                $this->defaultMfaConfig(selfRecoveryEnabled: $enabled, selfRecoveryAuthSources: $sources),
                \SimpleSAML\Database::getInstance($this->sspConfig),
                $this->notifier,
                hasher: self::fastHasher(),
            );
            $resp = $this->controller($services)->index(new Request(query: ['StateId' => 'st7']));
            $this->assertInstanceOf(Template::class, $resp);
            $this->assertSame($expected, str_contains($resp->getContents(), 'self-recovery?StateId=st7'));
        }
    }


    private function controller(?MfaServiceFactory $services = null): VerifyController
    {
        return new VerifyController(
            sspConfig: $this->sspConfig,
            services: $services ?? $this->services,
            session: $this->session,
            stateLoader: fn (string $id): array => $this->state,
            resumeHandler: function (array $s): Response {
                $this->resumed[] = $s;

                return new Response('RESUMED');
            },
        );
    }


    private function csrfToken(VerifyController $controller): string
    {
        $controller->index(new Request(query: ['StateId' => 'st']));

        return $this->services->csrf($this->session)->token('verify');
    }


    /**
     * @param array<string, string> $fields
     */
    private function post(array $fields, ?string $token = null): Request
    {
        return Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $token ?? $this->services->csrf($this->session)->token('verify'),
        ] + $fields);
    }
}
