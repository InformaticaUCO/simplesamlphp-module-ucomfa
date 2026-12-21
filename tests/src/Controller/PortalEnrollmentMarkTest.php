<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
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

/** Enrolling in the portal never completes a pending IdP login: that happens in /verify, within the login. */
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


    // The first factor is enrolled in /verify now; the portal no longer resumes logins (it used to via returnStateId)
    public function testPortalEnrollmentNeverCompletesAPendingLogin(): void
    {
        $stateId = $this->pendingLogin();
        $this->portal->index(new Request(query: ['returnStateId' => $stateId]));

        $redirect = $this->enrollTotp();

        $this->assertStringNotContainsString('verify', $redirect);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertInstanceOf(Template::class, $this->verify()->index(new Request(query: ['StateId' => $stateId])));
        $this->assertSame([], $this->resumed);
    }


    public function testEnrollmentWithoutPendingLoginDoesNotMarkTheSession(): void
    {
        $this->enrollTotp();

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertChallenged($this->idpState('alice'));
    }


    private function pendingLogin(): string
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

        return $query['StateId'];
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
