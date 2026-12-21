<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function json_decode;
use function json_encode;

/** Enrolling in the portal only completes the pending IdP login of the same user that was waiting for enrollment. */
final class PortalEnrollmentMarkTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private PortalController $portal;

    /** @var list<array<string, mixed>> */
    private array $resumed = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(sspConfig: $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->resumed = [];
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);

        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice'], 'mail' => ['alice@example.org']]);
        $this->portal = new PortalController($this->sspConfig, $this->services, $this->session, $auth);
    }


    public function testEnrollmentCompletesThePendingLoginThatRequiredIt(): void
    {
        $stateId = $this->pendingState('alice', enrollmentRequired: true);

        $redirect = $this->enrollTotp();

        $this->assertStringContainsString('verify?StateId=', $redirect);
        $this->assertSame('RESUMED', $this->verify()->index(new Request(query: ['StateId' => $stateId]))->getContent());
    }


    public function testEnrollmentDoesNotCompleteAPendingLoginOfAPreviousAuthentication(): void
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
        $state = $this->idpState('alice') + [
            'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT]],
        ];
        $filter->process($state);
        $this->assertCount(1, $redirects);
        \parse_str((string) \parse_url($redirects[0], \PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);
        $this->session->setData(PortalController::SESSION_RETURN_STATE_ID, 'alice', $query['StateId'], 900);
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $this->enrollTotp();

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testEnrollmentWithoutPendingLoginDoesNotMarkTheSession(): void
    {
        $this->enrollTotp();

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertChallenged($this->idpState('alice'));
    }


    public function testEnrollmentDoesNotCompleteAPendingLoginThatDidNotRequireIt(): void
    {
        $stateId = $this->pendingState('alice', enrollmentRequired: false);

        $this->enrollTotp();

        $this->assertInstanceOf(Template::class, $this->verify()->index(new Request(query: ['StateId' => $stateId])));
        $this->assertSame([], $this->resumed);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testEnrollmentDoesNotCompleteThePendingLoginOfAnotherUser(): void
    {
        $this->services->repository->saveTotp('bob', $this->services->totp->encryptSecret(
            $this->services->totp->generateSecret(),
        ));
        $stateId = $this->pendingState('bob', enrollmentRequired: true);
        $this->session->setData(PortalController::SESSION_RETURN_STATE_ID, 'alice', $stateId, 900);

        $this->enrollTotp();

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertChallenged($this->idpState('alice'));
    }


    private function pendingState(string $uid, bool $enrollmentRequired): string
    {
        $state = $this->idpState($uid) + [MfaFilter::STATE_ENROLLMENT_REQUIRED => $enrollmentRequired];
        $stateId = State::saveState($state, MfaFilter::STAGE_VERIFY);
        $this->session->setData(PortalController::SESSION_RETURN_STATE_ID, $uid, $stateId, 900);

        return $stateId;
    }


    /**
     * @return array<string, mixed>
     */
    private function idpState(string $uid): array
    {
        return ['Attributes' => ['uid' => [$uid]], 'Source' => ['auth' => self::IDP_AUTH]];
    }


    private function enrollTotp(): string
    {
        $setup = $this->json($this->portal->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        )));
        $secret = $setup['secret'] ?? null;
        $this->assertIsString($setup['csrfToken'] ?? null);
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        $done = $this->json($this->portal->totpSetup(Request::create('/totp/setup', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $setup['csrfToken'],
        ], content: (string) json_encode(['code' => TOTP::createFromSecret($secret)->now()]))));
        $this->assertSame('ok', $done['status'] ?? null);
        $this->assertIsString($done['redirectUrl'] ?? null);

        return $done['redirectUrl'];
    }


    /**
     * @param array<string, mixed> $state
     */
    private function assertChallenged(array $state): void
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

        $this->assertCount(1, $redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
    }


    private function verify(): VerifyController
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
     * @return array<mixed>
     */
    private function json(Response $response): array
    {
        $this->assertInstanceOf(JsonResponse::class, $response);
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);

        return $decoded;
    }
}
