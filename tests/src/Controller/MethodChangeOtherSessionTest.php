<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use ArrayObject;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function json_decode;
use function json_encode;
use function time;

/** Removing or replacing a method, or revoking a trusted device, on the phone ends what the laptop's session remembers of its MFA. */
final class MethodChangeOtherSessionTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $laptop;

    private Session $phone;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->useConfig($this->defaultMfaConfig());
        $this->laptop = Session::getSessionFromRequest();
        $this->loginSession($this->laptop, self::IDP_AUTH, self::NOW);
        $this->phone = clone $this->laptop;
    }


    /**
     * @return array<string, array{string}>
     */
    public static function removals(): array
    {
        return [
            'passkey removed' => ['removePasskey'],
            'totp removed' => ['removeTotp'],
            'totp replaced' => ['replaceTotp'],
            'reset by support, then a new method' => ['resetAndEnrollAgain'],
        ];
    }


    #[DataProvider('removals')]
    public function testLoginOfTheOtherSessionIsChallengedAgain(string $change): void
    {
        $this->seedMethods();
        $this->verify($this->laptop);
        $this->assertFalse($this->isChallenged($this->laptop));

        $this->apply($change);

        $this->assertTrue($this->isChallenged($this->laptop));
    }


    #[DataProvider('removals')]
    public function testPortalOfTheOtherSessionNeedsReauthAgain(string $change): void
    {
        $this->seedMethods();
        $this->verify($this->laptop);
        $this->assertSame(Response::HTTP_OK, $this->startTotpSetup($this->laptop)->getStatusCode());

        $this->apply($change);

        $this->assertSame(Response::HTTP_FORBIDDEN, $this->startTotpSetup($this->laptop)->getStatusCode());
    }


    #[DataProvider('deviceRevocations')]
    public function testRevokingTrustedDevicesEndsTheMarkOfALoginThatRememberedTheDevice(bool $all): void
    {
        $this->loginRememberingTheLaptop();
        $this->assertFalse($this->isChallenged($this->laptop));

        $this->revokeOnPhone('trusted', $all ? '' : $this->deviceId());

        $this->assertTrue($this->isChallenged($this->laptop));
    }


    #[DataProvider('deviceRevocations')]
    public function testRevokedTrustedDeviceNoLongerSkipsTheSecondFactor(bool $all): void
    {
        $this->seedMethods();
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $request = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);

        $this->revokeOnPhone('trusted', $all ? '' : $this->deviceId());

        $this->assertTrue($this->isChallenged($this->laptop, request: $request));
    }


    /**
     * @return array<string, array{bool}>
     */
    public static function deviceRevocations(): array
    {
        return ['one' => [false], 'all' => [true]];
    }


    public function testTrustingOrUsingADeviceKeepsTheMark(): void
    {
        $this->loginRememberingTheLaptop();
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $this->services->trustedDevices->validateAndRotate(
            'alice',
            new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]),
            AllowedMethods::all(),
        );

        $this->assertFalse($this->isChallenged($this->laptop));
    }


    /**
     * @return array<string, array{string}>
     */
    public static function harmlessChanges(): array
    {
        return [
            'passkey added' => ['addPasskey'],
            'passkey used' => ['usePasskey'],
            'totp used' => ['useTotp'],
        ];
    }


    #[DataProvider('harmlessChanges')]
    public function testAddingOrUsingAMethodKeepsTheMarks(string $change): void
    {
        $this->seedMethods();
        $this->verify($this->laptop);

        $this->apply($change);

        $this->assertMarksHold();
    }


    public function testAddingATotpKeepsTheMarks(): void
    {
        $this->addPasskey();
        $this->verify($this->laptop);

        $this->services->repository->saveTotp('alice', 'enc');

        $this->assertMarksHold();
    }


    public function testFirstMethodEnrolledInTheLoginIsNotAskedForOnTheNextSp(): void
    {
        $this->useConfig($this->defaultMfaConfig(MfaConfig::MODE_REQUIRED));
        $this->services->repository->saveTotp('alice', 'enc');

        $this->services->loginEnrollment($this->laptop)->complete($this->idpState(), 'alice', MfaMethod::Totp, null);

        $this->assertMarksHold();
    }


    public function testMarkOfASkippedSourceWithoutMethodsHoldsAlsoOnceOneIsAdded(): void
    {
        $this->useConfig($this->defaultMfaConfig(MfaConfig::MODE_REQUIRED));
        $this->loginSession($this->laptop, 'eid-cert', self::NOW, logoutFirst: false);
        $first = $this->idpState('eid-cert');
        $this->filter($this->laptop, new ArrayObject())->process($first);
        // Without skip_auth_sources only the mark can answer for the login
        $this->useConfig(new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: self::ENCRYPTION_KEY,
            enforcementMode: MfaConfig::MODE_REQUIRED,
        ));

        $this->assertFalse($this->isChallenged($this->laptop, 'eid-cert'));
        $this->addPasskey();
        $this->assertFalse($this->isChallenged($this->laptop, 'eid-cert'));
    }


    public function testMarksWithoutMethodsFromAnOlderVersionAreIgnored(): void
    {
        $this->seedMethods();
        $this->laptop->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', [
            'authority' => self::IDP_AUTH,
            'authnInstant' => self::NOW,
            'verifiedAt' => time(),
            'expires' => time() + 60,
        ]);
        $this->laptop->setData('ucomfa:reauth', 'alice', time());

        $this->assertTrue($this->isChallenged($this->laptop));
        $this->assertSame(Response::HTTP_FORBIDDEN, $this->startTotpSetup($this->laptop)->getStatusCode());
    }


    private function useConfig(MfaConfig $config): void
    {
        $this->services = $this->createServices($config, $this->sspConfig);
    }


    private function seedMethods(): void
    {
        $this->addPasskey();
        $this->services->repository->saveTotp(
            'alice',
            $this->services->totp->encryptSecret($this->services->totp->generateSecret()),
        );
    }


    private function verify(Session $session): void
    {
        $this->services->reauth($session)->markVerified('alice', MfaMethod::Totp);
        $this->services->sessionMark($session)->record($this->idpState(), 'alice', MfaMethod::Totp);
    }


    private function loginRememberingTheLaptop(): void
    {
        $secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($secret));
        $controller = new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->laptop,
            stateLoader: fn (string $id): array => $this->idpState(),
            resumeHandler: static fn (array $s): Response => new Response('RESUMED'),
        );
        $response = $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $this->services->csrf($this->laptop)->token('verify'),
            'method' => 'totp',
            'code' => TOTP::createFromSecret($secret)->now(),
            'remember_device' => '1',
        ]));
        $this->assertSame('RESUMED', $response->getContent());
        $this->assertCount(1, $response->headers->getCookies());
    }


    private function deviceId(): string
    {
        return (string) $this->services->repository->listActiveTrustedDevices('alice')[0]->id;
    }


    private function apply(string $change): void
    {
        match ($change) {
            'removePasskey' => $this->revokeOnPhone('passkey', (string) $this->passkeyId()),
            'removeTotp' => $this->revokeOnPhone('totp'),
            'replaceTotp' => $this->replaceTotpOnPhone(),
            'resetAndEnrollAgain' => $this->resetAndEnrollAgain(),
            'addPasskey' => $this->addPasskey('cred-2'),
            'usePasskey' => $this->services->repository->updateWebAuthnUsage($this->passkeyId(), '{"counter":1}'),
            'useTotp' => $this->assertTrue($this->services->repository->updateTotpTimestep('alice', 1)),
            default => $this->fail($change),
        };
    }


    private function revokeOnPhone(string $type, string $id = ''): void
    {
        $this->verify($this->phone);
        $response = $this->portal($this->phone)->revoke(Request::create('/revoke', 'POST', [
            'csrf_token' => $this->services->csrf($this->phone)->token('portal'),
        ]), $type, $id);
        $this->assertSame(Response::HTTP_FOUND, $response->getStatusCode());
    }


    private function replaceTotpOnPhone(): void
    {
        $this->verify($this->phone);
        $start = json_decode((string) $this->startTotpSetup($this->phone)->getContent(), true);
        $this->assertIsArray($start);
        $secret = $start['secret'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        $response = $this->portal($this->phone)->totpSetup(Request::create('/totp/setup', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->phone)->token('portal'),
        ], content: (string) json_encode(['code' => TOTP::createFromSecret($secret)->now()])));
        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
    }


    private function resetAndEnrollAgain(): void
    {
        $this->services->repository->revokeAllForUser('alice');
        $this->addPasskey('cred-new');
    }


    private function addPasskey(string $credentialId = 'cred-1'): void
    {
        $this->services->repository->insertWebAuthnCredential('alice', $credentialId, '{}', 'key');
    }


    private function passkeyId(): int
    {
        return $this->services->repository->listWebAuthnCredentials('alice')[0]->id;
    }


    private function assertMarksHold(): void
    {
        $this->assertFalse($this->isChallenged($this->laptop));
        $this->assertSame(Response::HTTP_OK, $this->startTotpSetup($this->laptop)->getStatusCode());
    }


    private function isChallenged(
        Session $session,
        string $authSource = self::IDP_AUTH,
        ?Request $request = null,
    ): bool {
        /** @var \ArrayObject<int, string> $redirects */
        $redirects = new ArrayObject();
        $state = $this->idpState($authSource);
        $this->filter($session, $redirects, $request)->process($state);

        return $redirects->count() > 0;
    }


    /**
     * @param \ArrayObject<int, string> $redirects
     */
    private function filter(Session $session, ArrayObject $redirects, ?Request $request = null): MfaFilter
    {
        $config = [];
        $filter = new MfaFilter($config, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $session,
            request: $request ?? new Request(),
            redirectHandler: static function (string $url) use ($redirects): void {
                $redirects[] = $url;
            },
        );

        return $filter;
    }


    private function startTotpSetup(Session $session): Response
    {
        return $this->portal($session)->totpSetup(
            Request::create('/totp/setup', 'GET', server: ['HTTP_ACCEPT' => 'application/json']),
        );
    }


    private function portal(Session $session): PortalController
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);

        return new PortalController($this->sspConfig, $this->services, $session, $auth);
    }


    /**
     * @return array<string, mixed>
     */
    private function idpState(string $authSource = self::IDP_AUTH): array
    {
        return ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => $authSource]];
    }
}
