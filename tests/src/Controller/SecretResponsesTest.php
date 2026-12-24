<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAttestation;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function json_decode;
use function json_encode;

/** B4: responses carrying a TOTP secret or recovery codes are not cached, and the codes are handed out once. */
final class SecretResponsesTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private PortalController $portal;

    private WebAuthnApiController $api;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(),
            Database::getInstance($this->sspConfig),
            hasher: self::fastHasher(),
        );
        $this->session = Session::getSessionFromRequest();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice'], 'mail' => ['alice@example.org']]);
        $this->portal = new PortalController($this->sspConfig, $this->services, $this->session, $auth);
        $this->api = new WebAuthnApiController($this->services, $this->session, $auth);
    }


    public function testTotpSetupPageIsNotStored(): void
    {
        $page = $this->portal->totpSetup(new Request());

        $this->assertInstanceOf(Template::class, $page);
        $this->assertNoStore($page);

        $retry = $this->portal->totpSetup($this->totpPost(['code' => '000000'], json: false));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $retry->getStatusCode());
        $this->assertNoStore($retry);
    }


    public function testTotpSetupJsonWithTheSecretAndTheCodesIsNotStored(): void
    {
        $start = $this->portal->totpSetup(
            Request::create('/totp/setup', 'GET', server: ['HTTP_ACCEPT' => 'application/json']),
        );
        $this->assertNoStore($start);
        $secret = $this->json($start)['secret'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        $done = $this->portal->totpSetup($this->totpPost(['code' => TOTP::createFromSecret($secret)->now()]));

        $this->assertIsArray($this->json($done)['recoveryCodes'] ?? null);
        $this->assertNoStore($done);
    }


    public function testRecoveryCodesPageAndRegeneratedCodesAreNotStored(): void
    {
        $this->session->setData(PortalController::SESSION_FRESH_CODES, 'alice', ['AAAA-BBBB']);

        $this->assertNoStore($this->portal->recoveryCodes(new Request()));

        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp);
        $regenerated = $this->portal->recoveryCodes($this->totpPost([]));
        $this->assertIsArray($this->json($regenerated)['codes'] ?? null);
        $this->assertNoStore($regenerated);
    }


    public function testFirstPasskeyHandsTheCodesOutOnceInTheResponse(): void
    {
        $options = $this->json($this->api->registerOptions($this->apiRequest()));

        $response = $this->api->registerVerify($this->apiRequest([
            'label' => 'Laptop',
            'credential' => PasskeyAttestation::credential($options, 'cred-alice', Es256KeyPair::generate()),
        ]));

        $data = $this->json($response);
        $this->assertIsArray($data['recoveryCodes'] ?? null);
        $this->assertCount(10, $data['recoveryCodes']);
        $this->assertNull($this->session->getData(PortalController::SESSION_FRESH_CODES, 'alice'));
        $this->assertSame(Module::getModuleURL('ucomfa/'), $data['redirectUrl'] ?? null);
        $this->assertNoStore($response);
    }


    private function assertNoStore(Response $response): void
    {
        $this->assertTrue(
            $response->headers->hasCacheControlDirective('no-store'),
            (string) $response->headers->get('Cache-Control'),
        );
    }


    /**
     * @param array<string, mixed> $body
     */
    private function totpPost(array $body, bool $json = true): Request
    {
        $token = $this->services->csrf($this->session)->token('portal');
        if (!$json) {
            return Request::create('/totp/setup', 'POST', $body + ['csrf_token' => $token]);
        }

        return Request::create('/totp/setup', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $token,
        ], content: (string) json_encode($body));
    }


    /**
     * @param array<string, mixed> $body
     */
    private function apiRequest(array $body = []): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token('portal'),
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
}
