<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\NoState;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAttestation;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_column;
use function array_map;
use function base64_encode;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

/** The first factor is enrolled inside the login that requires it, authenticated by that login's StateId. */
final class VerifyEnrollmentTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private RecordingNotifier $notifier;

    private Session $session;

    /** @var list<array<string, mixed>> */
    private array $resumed = [];

    private Es256KeyPair $key;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->notifier = new RecordingNotifier();
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(MfaConfig::MODE_REQUIRED),
            Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        $this->session = Session::getSessionFromRequest();
        $this->resumed = [];
        $this->key = Es256KeyPair::generate();
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);
    }


    public function testEnrollmentPageOffersBothFactorsWithinTheLogin(): void
    {
        $stateId = $this->pendingLogin();

        $page = $this->verify()->index($this->get($stateId));

        $this->assertInstanceOf(Template::class, $page);
        $this->assertSame(Response::HTTP_OK, $page->getStatusCode());
        $this->assertTrue($page->data['enrollmentAllowed'] ?? null);
        $secret = $page->data['totpSecret'] ?? null;
        $this->assertIsString($secret);
        $totp = $this->services->totp;
        $qrSvg = $totp->renderQrCodeSvg($totp->getProvisioningUri($secret, 'alice@example.org'));
        $this->assertSame('data:image/svg+xml;base64,' . base64_encode($qrSvg), $page->data['totpQrDataUri'] ?? null);
        $html = $page->getContents();
        $this->assertStringContainsString('value="enroll_totp"', $html);
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $html);
        $this->assertStringContainsString('data:image/svg+xml;base64,', $html);
        $this->assertStringNotContainsString('returnStateId', $html);
        $this->assertSame([], $this->resumed);
    }


    public function testTotpEnrollmentShowsRecoveryCodesOnceAndThenCompletesTheLogin(): void
    {
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);

        $posted = $this->verify()->index($this->enrollTotp($stateId, TOTP::createFromSecret($secret)->now()));

        $this->assertInstanceOf(RedirectResponse::class, $posted);
        $this->assertStringContainsString('verify?StateId=', $posted->getTargetUrl());
        $this->assertNotNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertSame([], $this->session->getDataOfType('ucomfa:verify_pending_totp'));
        $done = $this->verify()->index($this->get($stateId));
        $this->assertSame([], $this->resumed);
        $this->assertInstanceOf(Template::class, $done);
        $this->assertIsString($done->data['continueUrl'] ?? null);
        $this->assertStringContainsString('StateId=' . \urlencode($stateId), $done->data['continueUrl']);
        $codes = $done->data['enrolledCodes'] ?? null;
        $this->assertIsArray($codes);
        $this->assertCount(10, $codes);
        $this->assertIsString($codes[0]);
        $this->assertTrue($this->services->recoveryCodes->verifyAndConsume('alice', $codes[0]));

        $this->assertSame('RESUMED', $this->verify()->index($this->get($stateId))->getContent());
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $this->resumed[0]['saml:AuthnContextClassRef'] ?? null);
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertNotChallenged();
        $this->assertSame(['totp_enabled'], array_column($this->notifier->sent, 'event'));
        $this->assertSame('alice@example.org', $this->notifier->sent[0]['recipient']);
        $this->assertSame(['totp_enabled'], $this->auditActions());
    }


    public function testEnrollmentSecretAndCodesPagesAreNotStored(): void
    {
        $stateId = $this->pendingLogin();
        $page = $this->verify()->index($this->get($stateId));
        $this->assertTrue($page->headers->hasCacheControlDirective('no-store'));

        $secret = $this->pendingSecret($stateId);
        $this->verify()->index($this->enrollTotp($stateId, TOTP::createFromSecret($secret)->now()));
        $codesPage = $this->verify()->index($this->get($stateId));

        $this->assertInstanceOf(Template::class, $codesPage);
        $this->assertIsArray($codesPage->data['enrolledCodes'] ?? null);
        $this->assertTrue($codesPage->headers->hasCacheControlDirective('no-store'));
    }


    public function testTotpEnrollmentRejectsAWrongCode(): void
    {
        $stateId = $this->pendingLogin();
        $this->pendingSecret($stateId);

        $response = $this->verify()->index($this->enrollTotp($stateId, '000000'));

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testOnlyTheEnrollmentFormEnrollsATotp(): void
    {
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);

        $response = $this->verify()->index(Request::create('/verify', 'POST', [
            'StateId' => $stateId,
            'method' => 'totp',
            'code' => TOTP::createFromSecret($secret)->now(),
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
        ]));

        $this->assertInstanceOf(Template::class, $response);
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
    }


    public function testTotpEnrollmentNeedsTheVerifyCsrfToken(): void
    {
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);

        $response = $this->verify()->index(Request::create('/verify', 'POST', [
            'StateId' => $stateId,
            'method' => 'enroll_totp',
            'code' => TOTP::createFromSecret($secret)->now(),
            'csrf_token' => $this->services->csrf($this->session)->token('portal'),
        ]));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
    }


    public function testTotpEnrollmentIsRefusedOnceTheUserHasAMethod(): void
    {
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);
        $existing = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($existing));

        $this->verify()->index($this->enrollTotp($stateId, TOTP::createFromSecret($secret)->now()));

        $stored = $this->services->repository->getTotp('alice');
        $this->assertNotNull($stored);
        $this->assertSame($existing, $this->services->totp->decryptSecret($stored->secretEncrypted));
        $this->assertSame([], $this->resumed);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testEnrollmentIsRefusedForAStateThatDidNotRequireIt(): void
    {
        $state = $this->idpState();
        $this->services->sessionMark($this->session)->bindState($state);
        $stateId = State::saveState($state, MfaFilter::STAGE_VERIFY);

        $page = $this->verify()->index($this->get($stateId));
        $this->assertInstanceOf(Template::class, $page);
        $this->assertSame(Response::HTTP_OK, $page->getStatusCode());
        $this->assertFalse($page->data['enrollmentAllowed'] ?? null);
        $this->assertStringNotContainsString('value="enroll_totp"', $page->getContents());

        $posted = $this->verify()->index($this->enrollTotp($stateId, '123456'));
        $this->assertSame(Response::HTTP_FORBIDDEN, $posted->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));

        $this->assertRefused($this->passkeyOptions($stateId));
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'enroll:' . $stateId));
    }


    public function testRefusedEnrollmentOffersToStartTheLoginAgain(): void
    {
        $restartUrl = 'http://localhost/simplesaml/saml2/idp/SSOService.php?spentityid=sp&RelayState=x';
        $state = $this->idpState() + [State::RESTART => $restartUrl];
        $this->services->sessionMark($this->session)->bindState($state);
        $stateId = State::saveState($state, MfaFilter::STAGE_VERIFY);

        $page = $this->verify()->index($this->get($stateId));

        $this->assertInstanceOf(Template::class, $page);
        $this->assertSame($restartUrl, $page->data['restartUrl'] ?? null);
        $this->assertStringContainsString('href="' . \htmlspecialchars($restartUrl) . '"', $page->getContents());
    }


    public function testEnrollmentIsRefusedForTheLoginOfAPreviousAuthentication(): void
    {
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        try {
            $this->verify()->index($this->enrollTotp($stateId, TOTP::createFromSecret($secret)->now()));
            $this->fail('A state of a previous authentication must not be usable');
        } catch (NoState) {
        }

        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testPasskeyEnrollmentUsesTheUserOfTheLoginWhichThePasskeyThenCompletes(): void
    {
        $stateId = $this->pendingLogin();

        $decoded = $this->grantedOptions($stateId);
        $this->assertSame('alice', $this->arr($decoded['user'] ?? null)['name'] ?? null);
        $this->assertSame('Alice Example', $this->arr($decoded['user'] ?? null)['displayName'] ?? null);
        $this->assertIsString($this->session->getData('ucomfa:webauthn_options', 'enroll:' . $stateId));

        $done = $this->json($this->passkeyVerify($stateId, $decoded));

        $this->assertSame('ok', $done['status'] ?? null);
        $this->assertIsString($done['redirectUrl'] ?? null);
        $this->assertStringContainsString('verify?StateId=', $done['redirectUrl']);
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $codesPage = $this->verify()->index($this->get($stateId));
        $this->assertInstanceOf(Template::class, $codesPage);
        $this->assertIsArray($codesPage->data['enrolledCodes'] ?? null);
        $this->assertInstanceOf(Template::class, $this->verify()->index($this->get($stateId)));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));

        $options = (string) $this->api()->authOptions($this->apiRequest(['stateId' => $stateId]))->getContent();
        $used = $this->api()->authVerify($this->apiRequest([
            'stateId' => $stateId,
            'credential' => PasskeyAssertion::credential($options, 'alice', 'cred-alice', $this->key),
        ]));
        $this->assertSame(Response::HTTP_OK, $used->getStatusCode(), (string) $used->getContent());
        $this->assertSame('RESUMED', $this->verify()->index($this->get($stateId))->getContent());
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertNotChallenged();
        $this->assertSame(['passkey_added'], array_column($this->notifier->sent, 'event'));
        $this->assertSame('alice@example.org', $this->notifier->sent[0]['recipient']);
        $this->assertEqualsCanonicalizing(['passkey_added', 'mfa_verified'], $this->auditActions());
    }


    public function testTotpEnrollmentInvalidatesLeftoverCodesAndTrustedDevices(): void
    {
        [$oldCodes, $oldDevice] = $this->seedLeftovers();
        $stateId = $this->pendingLogin();
        $secret = $this->pendingSecret($stateId);

        $this->verify()->index($this->enrollTotp($stateId, TOTP::createFromSecret($secret)->now()));

        $this->assertLeftoversAreUseless($stateId, $oldCodes, $oldDevice);
    }


    public function testPasskeyEnrollmentInvalidatesLeftoverCodesAndTrustedDevices(): void
    {
        [$oldCodes, $oldDevice] = $this->seedLeftovers();
        $stateId = $this->pendingLogin();

        $response = $this->passkeyVerify($stateId, $this->grantedOptions($stateId));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertLeftoversAreUseless($stateId, $oldCodes, $oldDevice);
    }


    public function testPasskeyEnrollmentNeedsTheVerifyCsrfToken(): void
    {
        $stateId = $this->pendingLogin();

        $response = $this->api()->registerOptions($this->apiRequest(['stateId' => $stateId], 'portal'));

        $this->assertRefused($response);
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'enroll:' . $stateId));
    }


    public function testPasskeyEnrollmentIsRefusedWhenTheUserHasAMethod(): void
    {
        $stateId = $this->pendingLogin();
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->passkeyOptions($stateId);

        $this->assertRefused($response);
        $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'enroll:' . $stateId));
    }


    public function testPasskeyEnrollmentNeedsAKnownStateId(): void
    {
        $this->pendingLogin();

        foreach ([42, 'unknown-state'] as $stateId) {
            $this->assertRefused($this->api()->registerOptions($this->apiRequest(['stateId' => $stateId])));
        }
        $this->assertSame([], $this->session->getDataOfType('ucomfa:webauthn_options'));
    }


    public function testPasskeyEnrollmentChecksForExistingMethodsAgainWhenSaving(): void
    {
        $stateId = $this->pendingLogin();
        $options = $this->grantedOptions($stateId);
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->passkeyVerify($stateId, $options);

        $this->assertRefused($response);
        $this->assertCount(0, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testPasskeyEnrollmentIsRefusedForTheLoginOfAPreviousAuthentication(): void
    {
        $stateId = $this->pendingLogin();
        $options = $this->grantedOptions($stateId);
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $response = $this->passkeyVerify($stateId, $options);

        $this->assertRefused($response);
        $this->assertCount(0, $this->services->repository->listWebAuthnCredentials('alice'));
    }


    private function assertRefused(JsonResponse $response): void
    {
        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertIsString($this->json($response)['error'] ?? null);
    }


    /**
     * @return array{list<string>, \Symfony\Component\HttpFoundation\Request} Codes and a request with the cookie
     */
    private function seedLeftovers(): array
    {
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);

        return [$codes, new Request(cookies: [$cookie->getName() => $cookie->getValue()])];
    }


    /**
     * @param list<string> $oldCodes
     */
    private function assertLeftoversAreUseless(string $stateId, array $oldCodes, Request $oldDevice): void
    {
        $page = $this->verify()->index($this->get($stateId));
        $this->assertInstanceOf(Template::class, $page);
        $this->assertCount(10, $this->arr($page->data['enrolledCodes'] ?? null));
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertFalse($this->services->recoveryCodes->verifyAndConsume('alice', $oldCodes[0]));

        // A later login with the old cookie must be challenged
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);
        $this->pendingLogin($oldDevice);
    }


    private function pendingLogin(?Request $request = null): string
    {
        $redirects = [];
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: $request ?? new Request(),
            redirectHandler: static function (string $url) use (&$redirects): void {
                $redirects[] = $url;
            },
        );
        $state = $this->idpState();
        $filter->process($state);
        $this->assertCount(1, $redirects);
        parse_str((string) parse_url($redirects[0], PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);

        return $query['StateId'];
    }


    /**
     * @return non-empty-string
     */
    private function pendingSecret(string $stateId): string
    {
        $page = $this->verify()->index($this->get($stateId));
        $this->assertInstanceOf(Template::class, $page);
        $secret = $page->data['totpSecret'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        return $secret;
    }


    /**
     * @return array<string, mixed>
     */
    private function idpState(): array
    {
        return [
            'Attributes' => ['uid' => ['alice'], 'mail' => ['alice@example.org'], 'displayName' => ['Alice Example']],
            'Source' => ['auth' => self::IDP_AUTH],
        ];
    }


    private function assertNotChallenged(): void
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
        $state = $this->idpState();
        $filter->process($state);

        $this->assertSame([], $redirects);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
    }


    private function get(string $stateId): Request
    {
        return new Request(query: ['StateId' => $stateId]);
    }


    private function enrollTotp(string $stateId, string $code): Request
    {
        return Request::create('/verify', 'POST', [
            'StateId' => $stateId,
            'method' => 'enroll_totp',
            'code' => $code,
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
        ]);
    }


    private function passkeyOptions(string $stateId): JsonResponse
    {
        return $this->api()->registerOptions($this->apiRequest(['stateId' => $stateId]));
    }


    /**
     * @return array<mixed>
     */
    private function grantedOptions(string $stateId): array
    {
        $response = $this->passkeyOptions($stateId);
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode(), (string) $response->getContent());

        return $this->json($response);
    }


    /**
     * @param array<mixed> $options
     */
    private function passkeyVerify(string $stateId, array $options): JsonResponse
    {
        return $this->api()->registerVerify($this->apiRequest([
            'stateId' => $stateId,
            'label' => 'Laptop',
            'credential' => PasskeyAttestation::credential($options, 'cred-alice', $this->key),
        ]));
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


    private function api(): WebAuthnApiController
    {
        $portal = $this->createStub(Simple::class);
        $portal->method('isAuthenticated')->willReturn(false);

        return new WebAuthnApiController($this->services, $this->session, $portal);
    }


    /**
     * @param array<string, mixed> $body
     */
    private function apiRequest(array $body, string $scope = 'verify'): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token($scope),
        ], content: (string) json_encode($body));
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
