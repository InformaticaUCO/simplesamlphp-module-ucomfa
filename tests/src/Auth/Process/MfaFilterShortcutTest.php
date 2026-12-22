<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use ArrayObject;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Configuration;
use SimpleSAML\Logger;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function base64_encode;
use function count;
use function implode;
use function time;

/** What the trusted-device cookie and the session mark, which only skip the second factor, may not do. */
final class MfaFilterShortcutTest extends MfaTestCase
{
    private const int LOGIN_TIME = 1700000000;


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var non-empty-string */
    private string $secret;

    /** @var \ArrayObject<int, string> */
    private ArrayObject $redirects;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->useConfig([]);
        $this->session = Session::getSessionFromRequest();
        $this->secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->redirects = new ArrayObject();
        $this->loginSession($this->session, self::IDP_AUTH, self::LOGIN_TIME);
    }


    /**
     * @return array<string, array{array<string, mixed>, list<string>}>
     */
    public static function loginsThatAcceptTheCookie(): array
    {
        return [
            'opt-in' => [[], []],
            'required' => [['enforcement' => ['mode' => 'required']], []],
            'REFEDS requests not honored' => [
                ['enforcement' => ['honor_refeds_mfa' => false]],
                [MfaConfig::REFEDS_MFA_CONTEXT],
            ],
        ];
    }


    /**
     * @param array<string, mixed> $config
     * @param list<string> $contexts
     */
    #[DataProvider('loginsThatAcceptTheCookie')]
    public function testLoginByTrustedDeviceAssertsNothing(array $config, array $contexts): void
    {
        $this->useConfig($config);

        $state = $this->process($this->state($contexts), $this->trustedDevice());

        $this->assertCount(0, $this->redirects);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    public function testRefedsRequestAfterALoginByTrustedDeviceIsChallenged(): void
    {
        $this->process($this->state(), $this->trustedDevice());
        $this->assertCount(0, $this->redirects);

        $this->assertChallenged($this->state([MfaConfig::REFEDS_MFA_CONTEXT]));
    }


    public function testTrustedDeviceDoesNotSatisfyARefedsRequest(): void
    {
        $request = $this->trustedDevice();

        $this->assertChallenged($this->state([MfaConfig::REFEDS_MFA_CONTEXT]), $request);

        $this->assertNotNull($this->services->trustedDevices->validateAndRotate('alice', $request));
    }


    public function testVerifiedSecondFactorIsReusedForARefedsRequest(): void
    {
        $this->verifyWithTotp($this->state());

        $state = $this->process($this->state([MfaConfig::REFEDS_MFA_CONTEXT]));

        $this->assertCount(0, $this->redirects);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
    }


    public function testPasswordChangeEndsTheSessionMarksVerifiedBefore(): void
    {
        $verified = self::LOGIN_TIME + 100;
        $this->useConfig([
            'password_changed_attribute' => 'pwdChanged',
            'session_mfa_lifetime' => 100 * 365 * 86400,
        ]);
        $this->services->sessionMark($this->session)->record($this->state(), 'alice', $verified);

        $this->assertAccepted($this->state(changed: [(string) $verified]));
        $this->assertChallenged($this->state(changed: [(string) ($verified + 1)]));
        // attribute.policy 'merge' of ldap:AttributeAddFromLDAP keeps the value of the login next to the fresh one
        $this->assertChallenged($this->state(changed: ['1600000000', (string) ($verified + 1)]));
    }


    public function testASessionOpenSinceBeforeThePasswordChangeIsChallengedOnlyOnce(): void
    {
        $this->useConfig(['password_changed_attribute' => 'pwdChanged']);
        $state = $this->state(changed: [(string) (self::LOGIN_TIME + 1)]);
        $this->assertChallenged($state);

        $this->verifyWithTotp($state);

        $this->assertAccepted($state);
    }


    public function testPasswordChangeEndsTheTrustedDevicesIssuedBefore(): void
    {
        $issued = self::LOGIN_TIME + 500;
        $this->useConfig([
            'password_changed_attribute' => 'pwdChanged',
            'trusted_device' => ['lifetime_days' => 100 * 365],
        ]);
        $request = $this->trustedDevice($issued);

        $this->assertChallenged($this->state(changed: [(string) ($issued + 1)]), $request);
        $this->assertAccepted($this->state(changed: [(string) $issued]), $request);
    }


    public function testRotatingATrustedDeviceDoesNotMakeItNewerThanThePasswordChange(): void
    {
        $this->useConfig([
            'password_changed_attribute' => 'pwdChanged',
            'trusted_device' => ['lifetime_days' => 100 * 365],
        ]);
        $rotated = $this->services->trustedDevices->validateAndRotate('alice', $this->trustedDevice(self::LOGIN_TIME));
        $this->assertNotNull($rotated);
        $request = new Request(cookies: [$rotated->getName() => (string) $rotated->getValue()]);

        $this->assertChallenged($this->state(changed: [(string) (self::LOGIN_TIME + 1)]), $request);
    }


    public function testPasswordChangeKeepsTheFactors(): void
    {
        $this->useConfig([
            'password_changed_attribute' => 'pwdChanged',
            'trusted_device' => ['lifetime_days' => 100 * 365],
        ]);
        $repository = $this->services->repository;
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $methods = $repository->methodIds('alice');
        $changed = [(string) (self::LOGIN_TIME + 1)];

        $this->assertChallenged($this->state(changed: $changed), $this->trustedDevice(self::LOGIN_TIME));

        $this->assertSame($methods, $repository->methodIds('alice'));
        $this->assertSame(count($codes), $repository->countRecoveryCodes('alice'));

        $this->loginSession($this->session, self::IDP_AUTH, self::LOGIN_TIME + 2);
        $this->verifyWithTotp($this->state(changed: $changed));
        $this->assertAccepted($this->state(changed: $changed));
        $this->assertTrue($this->services->recoveryCodes->verifyAndConsume('alice', $codes[0]));
    }


    /**
     * @return array<string, array{list<string>}>
     */
    public static function missingDates(): array
    {
        return ['missing' => [[]], 'empty' => [['']]];
    }


    /**
     * @param list<string> $changed
     */
    #[DataProvider('missingDates')]
    public function testMissingDateInvalidatesNothingButIsLogged(array $changed): void
    {
        $this->useConfig(['password_changed_attribute' => 'pwdChanged']);
        $this->verifyWithTotp($this->state());

        $log = $this->captureLog(fn () => $this->assertAccepted($this->state(changed: $changed)));
        $this->assertStringContainsString('pwdChanged', $log);

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $request = $this->trustedDevice();
        $log = $this->captureLog(fn () => $this->assertAccepted($this->state(changed: $changed), $request));
        $this->assertStringContainsString('pwdChanged', $log);
    }


    /**
     * @return array<string, array{list<mixed>}>
     */
    public static function malformedDates(): array
    {
        return [
            'GeneralizedTime' => [['20200101000000Z']],
            'negative' => [['-1']],
            'too long for an integer' => [['99999999999999999999']],
            'not a string' => [[1.5]],
            'next to a valid one' => [['1600000000', '20200101000000Z']],
        ];
    }


    /**
     * @param list<mixed> $changed
     */
    #[DataProvider('malformedDates')]
    public function testMalformedDateRefusesTheShortcutsAndIsLogged(array $changed): void
    {
        $this->useConfig(['password_changed_attribute' => 'pwdChanged']);
        $this->verifyWithTotp($this->state());

        $log = $this->captureLog(fn () => $this->assertChallenged($this->state(changed: $changed)));
        $this->assertStringContainsString('pwdChanged', $log);

        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $request = $this->trustedDevice();
        $this->assertChallenged($this->state(changed: $changed), $request);
        // The factors still work
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->verifyWithTotp($this->state(changed: $changed));
    }


    public function testIntegerDateIsAccepted(): void
    {
        $this->useConfig(['password_changed_attribute' => 'pwdChanged']);
        $this->verifyWithTotp($this->state());

        $log = $this->captureLog(fn () => $this->assertAccepted($this->state(changed: [self::LOGIN_TIME])));
        $this->assertStringNotContainsString('ucomfa', $log);
        $this->assertChallenged($this->state(changed: [time() + 60]));
    }


    public function testPasswordChangeIsIgnoredWithoutTheSetting(): void
    {
        $this->verifyWithTotp($this->state());

        $log = $this->captureLog(
            fn () => $this->assertAccepted($this->state(changed: [(string) (self::LOGIN_TIME + 1)])),
        );

        $this->assertStringNotContainsString('ucomfa', $log);
    }


    /**
     * @param array<string, mixed> $extra
     */
    private function useConfig(array $extra): void
    {
        $this->services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray($extra + [
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => base64_encode('0123456789abcdef0123456789abcdef'),
        ])), $this->sspConfig);
    }


    private function trustedDevice(?int $issuedAt = null): Request
    {
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request(), $issuedAt);
        $this->assertNotNull($cookie);

        return new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
    }


    /**
     * @param list<string> $contexts
     * @param list<mixed> $changed
     * @return array<string, mixed>
     */
    private function state(array $contexts = [], array $changed = []): array
    {
        return [
            'Attributes' => ['uid' => ['alice']] + ($changed === [] ? [] : ['pwdChanged' => $changed]),
            'Source' => ['auth' => self::IDP_AUTH],
            'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $contexts, 'Comparison' => 'exact'],
        ];
    }


    /**
     * @param array<string, mixed> $state
     */
    private function assertAccepted(array $state, ?Request $request = null): void
    {
        $state = $this->process($state, $request);

        $this->assertCount(0, $this->redirects);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
    }


    /**
     * @param array<string, mixed> $state
     */
    private function assertChallenged(array $state, ?Request $request = null): void
    {
        $state = $this->process($state, $request);

        $this->assertCount(1, $this->redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    /**
     * @param array<string, mixed> $state
     * @return array<mixed>
     */
    private function process(array $state, ?Request $request = null): array
    {
        $this->redirects = new ArrayObject();
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: $request ?? new Request(),
            redirectHandler: function (string $url): void {
                $this->redirects[] = $url;
            },
        );
        $filter->process($state);

        return $state;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function verifyWithTotp(array $state): void
    {
        $controller = new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            stateLoader: static fn (string $id): array => $state,
            resumeHandler: static fn (array $s): Response => new Response('RESUMED'),
        );
        $response = $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
            'method' => 'totp',
            'code' => TOTP::createFromSecret($this->secret)->now(),
        ]));
        $this->assertSame('RESUMED', $response->getContent());
    }


    /**
     * @param callable(): void $run
     */
    private function captureLog(callable $run): string
    {
        Logger::setCaptureLog();
        Logger::clearCapturedLog();
        try {
            $run();

            return implode("\n", Logger::getCapturedLog());
        } finally {
            Logger::setCaptureLog(false);
            Logger::clearCapturedLog();
        }
    }
}
