<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAttestation;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_column;
use function array_map;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function time;

/** A1: adding or replacing a factor next to an existing one needs a recent MFA verification, which it never extends. */
final class FactorChangeReauthTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private RecordingNotifier $notifier;

    private Session $session;

    private PortalController $portal;

    private WebAuthnApiController $api;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->notifier = new RecordingNotifier();
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(),
            Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        $this->session = Session::getSessionFromRequest();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice'], 'mail' => ['alice@example.org']]);
        $this->portal = new PortalController($this->sspConfig, $this->services, $this->session, $auth);
        $this->api = new WebAuthnApiController($this->services, $this->session, $auth);
    }


    public function testRegisterOptionsWithExistingTotpRequiresRecentReauth(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->api->registerOptions($this->apiRequest());

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertIsString($this->json($response)['error'] ?? null);
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'reg:alice'));
    }


    public function testRegisterVerifyWithExistingMethodRequiresRecentReauth(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp);
        $options = $this->json($this->api->registerOptions($this->apiRequest()));
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp, time() - 601);

        $response = $this->api->registerVerify($this->apiRequest([
            'label' => 'Rogue key',
            'credential' => PasskeyAttestation::credential($options, 'cred-rogue', Es256KeyPair::generate()),
        ]));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertCount(0, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame([], $this->notifier->sent);
    }


    public function testTotpSetupPageWithExistingMethodRequiresRecentReauth(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->portal->totpSetup($this->totpStart());

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertIsString($this->json($response)['error'] ?? null);
        $this->assertNull($this->session->getData('ucomfa:pending_totp', 'alice'));
    }


    public function testTotpSetupHtmlPageWithExistingMethodRequiresRecentReauth(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->portal->totpSetup(Request::create('/totp/setup', 'GET'));

        $this->assertInstanceOf(Template::class, $response);
        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertSame('error', $this->arr($response->data['flash'] ?? null)['type'] ?? null);
        $this->assertNull($this->session->getData('ucomfa:pending_totp', 'alice'));
    }


    public function testTotpSetupWithoutRecentReauthMustNotReplaceExistingTotp(): void
    {
        $oldSecret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($oldSecret));

        $decoded = json_decode((string) $this->portal->totpSetup($this->totpStart())->getContent(), true);
        $newSecret = is_array($decoded) && is_string($decoded['secret'] ?? null) ? $decoded['secret'] : '';
        $code = $newSecret !== '' ? TOTP::createFromSecret($newSecret)->now() : '000000';
        $response = $this->portal->totpSetup($this->totpFinish($code));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $stored = $this->services->repository->getTotp('alice');
        $this->assertNotNull($stored);
        $this->assertSame($oldSecret, $this->services->totp->decryptSecret($stored->secretEncrypted));
    }


    public function testReplacingTotpIsNotifiedAndDoesNotExtendTheReauthWindow(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $verifiedAt = time() - 500;
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp, $verifiedAt);

        $start = $this->json($this->portal->totpSetup($this->totpStart()));
        $this->assertIsString($start['secret'] ?? null);
        $this->assertNotSame('', $start['secret']);
        $code = TOTP::createFromSecret($start['secret'])->now();
        $done = $this->json($this->portal->totpSetup($this->totpFinish($code)));

        $this->assertSame('ok', $done['status'] ?? null);
        $this->assertSame($verifiedAt, $this->reauthTime());
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertSame(['totp_replaced'], array_column($this->notifier->sent, 'event'));
        $this->assertSame(['totp_replaced'], $this->auditActions());
    }


    public function testAddingAPasskeyNextToTotpDoesNotExtendTheReauthWindow(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $verifiedAt = time() - 500;
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp, $verifiedAt);

        $response = $this->registerPasskey();

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame($verifiedAt, $this->reauthTime());
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertSame(['passkey_added'], array_column($this->notifier->sent, 'event'));
    }


    public function testFirstMethodNeedsNoReauthAndStartsTheReauthWindow(): void
    {
        $response = $this->registerPasskey();

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());
        $data = $this->json($response);
        $this->assertSame('ok', $data['status'] ?? null);
        $this->assertIsString($data['redirectUrl'] ?? null);
        $this->assertStringNotContainsString('recovery-codes', $data['redirectUrl']);
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(['passkey_added'], array_column($this->notifier->sent, 'event'));
    }


    public function testFirstTotpIsNotifiedAsEnabled(): void
    {
        $start = $this->json($this->portal->totpSetup($this->totpStart()));
        $this->assertIsString($start['secret'] ?? null);
        $this->assertNotSame('', $start['secret']);

        $this->json($this->portal->totpSetup($this->totpFinish(TOTP::createFromSecret($start['secret'])->now())));

        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(['totp_enabled'], array_column($this->notifier->sent, 'event'));
    }


    private function reauthTime(): mixed
    {
        return $this->arr($this->session->getData('ucomfa:reauth', 'alice'))['verifiedAt'] ?? null;
    }


    private function registerPasskey(): JsonResponse
    {
        $options = $this->json($this->api->registerOptions($this->apiRequest()));

        return $this->api->registerVerify($this->apiRequest([
            'label' => 'Laptop',
            'credential' => PasskeyAttestation::credential($options, 'cred-alice', Es256KeyPair::generate()),
        ]));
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


    private function totpStart(): Request
    {
        return Request::create('/totp/setup', 'GET', server: ['HTTP_ACCEPT' => 'application/json']);
    }


    private function totpFinish(string $code): Request
    {
        return Request::create('/totp/setup', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token('portal'),
        ], content: (string) json_encode(['code' => $code]));
    }


    /**
     * @return list<string>
     */
    private function auditActions(): array
    {
        return array_map(static fn ($e): string => $e->action, $this->services->repository->queryAuditLog());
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
