<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\TrustedDeviceService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;

use function date_default_timezone_get;
use function date_default_timezone_set;
use function hash;
use function mb_strlen;
use function str_repeat;

final class TrustedDeviceServiceSecurityTest extends MfaTestCase
{
    private const int NOW = 1700000000;

    private const int DAY = 86400;

    private const string LONG_MOZILLA = 'Mozilla/5.0 (Unknown OS) NoKnownBrowser/1.0 more-text-than-fits-in-forty';


    public function testIssuedCookieIsHardenedRandomAndExpiresAfterConfiguredDays(): void
    {
        $services = $this->createServices();
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);

        $this->assertNotNull($cookie);
        $this->assertSame('SSP_MFA_TRUST', $cookie->getName());
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', (string) $cookie->getValue());
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertTrue($cookie->isSecure());
        $this->assertSame('/', $cookie->getPath());
        $this->assertSame(Cookie::SAMESITE_LAX, $cookie->getSameSite());
        $this->assertSame(self::NOW + (30 * self::DAY), $cookie->getExpiresTime());
    }


    public function testOnlyTheHashOfTheTokenIsStoredAndBoundToTheUser(): void
    {
        $services = $this->createServices();
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);
        $this->assertNotNull($cookie);

        $devices = $services->repository->listActiveTrustedDevices('alice', self::NOW);
        $this->assertCount(1, $devices);
        $token = (string) $cookie->getValue();
        $byHash = $services->repository->findValidTrustedDevice('alice', hash('sha256', $token), self::NOW);
        $this->assertSame($devices[0]->id, $byHash?->id);
        $this->assertNull($services->repository->findValidTrustedDevice('alice', $token, self::NOW));
        $this->assertSame('192.0.2.10', $devices[0]->ipAddress);
        $this->assertSame('Firefox on Linux', $devices[0]->deviceLabel);
        $this->assertCount(0, $services->repository->listActiveTrustedDevices('bob', self::NOW));
    }


    public function testADeviceIsOnlyValidWithItsMethodAndAPrimaryOneAllowed(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $validate = function (MfaMethod $verified, AllowedMethods $allowed) use ($services): bool {
            $cookie = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), $verified);
            $request = new Request(cookies: [(string) $cookie?->getName() => (string) $cookie?->getValue()]);

            return $services->trustedDevices->validateAndRotate('alice', $request, $allowed) !== null;
        };

        $this->assertTrue($validate(MfaMethod::RecoveryCodes, AllowedMethods::all()));
        $this->assertTrue($validate(MfaMethod::Totp, new AllowedMethods(MfaMethod::Totp)));
        $this->assertFalse($validate(MfaMethod::RecoveryCodes, new AllowedMethods(MfaMethod::Totp)));
        $this->assertFalse($validate(
            MfaMethod::RecoveryCodes,
            new AllowedMethods(MfaMethod::Passkey, MfaMethod::RecoveryCodes),
        ));
    }


    public function testDeviceExpiresExactlyAtItsExpiryTimestamp(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);
        $this->assertNotNull($cookie);
        $incoming = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $expiry = self::NOW + (30 * self::DAY);

        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            $incoming,
            AllowedMethods::all(),
            $expiry,
        ));
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            $incoming,
            AllowedMethods::all(),
            $expiry + 1,
        ));
        $this->assertNotNull($services->trustedDevices->validateAndRotate(
            'alice',
            $incoming,
            AllowedMethods::all(),
            $expiry - 1,
        ));
    }


    public function testRotationKeepsTheOriginalExpiryAndInvalidatesTheOldToken(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $first = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);
        $this->assertNotNull($first);
        $incoming = new Request(cookies: [$first->getName() => (string) $first->getValue()]);
        $later = self::NOW + (10 * self::DAY);

        $rotated = $services->trustedDevices->validateAndRotate('alice', $incoming, AllowedMethods::all(), $later);

        $this->assertNotNull($rotated);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', (string) $rotated->getValue());
        $this->assertSame(self::NOW + (30 * self::DAY), $rotated->getExpiresTime());
        $this->assertTrue($rotated->isHttpOnly());
        $this->assertSame(Cookie::SAMESITE_LAX, $rotated->getSameSite());
        $this->assertCount(1, $services->repository->listActiveTrustedDevices('alice', $later));
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            $incoming,
            AllowedMethods::all(),
            $later + 1,
        ));

        $expiry = self::NOW + (30 * self::DAY);
        $this->assertCount(1, $services->repository->listActiveTrustedDevices('alice', $expiry - 1));
        $this->assertCount(0, $services->repository->listActiveTrustedDevices('alice', $expiry));
    }


    public function testRotatedCookieExpiryDoesNotDependOnTheServerTimezone(): void
    {
        $timezone = date_default_timezone_get();
        date_default_timezone_set('America/New_York');
        try {
            $services = $this->createServices();
            $services->repository->saveTotp('alice', 'enc');
            $first = $services->trustedDevices->issueDeviceCookie(
                'alice',
                $this->request(),
                MfaMethod::Totp,
                self::NOW,
            );
            $this->assertNotNull($first);
            $incoming = new Request(cookies: [$first->getName() => (string) $first->getValue()]);
            $rotated = $services->trustedDevices->validateAndRotate(
                'alice',
                $incoming,
                AllowedMethods::all(),
                self::NOW + self::DAY,
            );
        } finally {
            date_default_timezone_set($timezone);
        }

        $this->assertSame($first->getExpiresTime(), $rotated?->getExpiresTime());
    }


    public function testMissingEmptyOrUnknownCookieIsRejected(): void
    {
        $services = $this->createServices();
        $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);

        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            new Request(),
            AllowedMethods::all(),
            self::NOW,
        ));
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            new Request(cookies: ['SSP_MFA_TRUST' => '']),
            AllowedMethods::all(),
            self::NOW,
        ));
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            new Request(cookies: ['SSP_MFA_TRUST' => str_repeat('a', 64)]),
            AllowedMethods::all(),
            self::NOW,
        ));
    }


    public function testDisabledFeatureNeitherIssuesNorAcceptsDevices(): void
    {
        $config = new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: self::ENCRYPTION_KEY,
            trustedDeviceEnabled: false,
        );
        $sspConfig = $this->loadSspConfig();
        $enabled = $this->createServices(sspConfig: $sspConfig);
        $cookie = $enabled->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);
        $this->assertNotNull($cookie);

        $services = $this->createServices($config, $sspConfig);
        $this->assertNull($services->trustedDevices->issueDeviceCookie(
            'alice',
            $this->request(),
            MfaMethod::Totp,
            self::NOW,
        ));
        $this->assertCount(1, $services->repository->listActiveTrustedDevices('alice', self::NOW));
        $incoming = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $this->assertNull($services->trustedDevices->validateAndRotate(
            'alice',
            $incoming,
            AllowedMethods::all(),
            self::NOW,
        ));
    }


    public function testLifetimeAndCookieNameComeFromConfiguration(): void
    {
        $config = new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: self::ENCRYPTION_KEY,
            trustedDeviceCookieName: 'CUSTOM_TRUST',
            trustedDeviceLifetimeDays: 7,
        );
        $services = $this->createServices($config);
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', $this->request(), MfaMethod::Totp, self::NOW);

        $this->assertNotNull($cookie);
        $this->assertSame('CUSTOM_TRUST', $cookie->getName());
        $this->assertSame(self::NOW + (7 * self::DAY), $cookie->getExpiresTime());
    }


    public function testClearCookieExpiresTheCookieInThePast(): void
    {
        $services = $this->createServices();
        $cookie = $services->trustedDevices->clearCookie($this->request());

        $this->assertSame('SSP_MFA_TRUST', $cookie->getName());
        $this->assertSame('', (string) $cookie->getValue());
        $this->assertSame(1, $cookie->getExpiresTime());
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertTrue($cookie->isSecure());
        $this->assertSame('/', $cookie->getPath());
        $this->assertSame(Cookie::SAMESITE_LAX, $cookie->getSameSite());
    }


    /**
     * @return array<string, array{0: ?string, 1: ?string}>
     */
    public static function userAgents(): array
    {
        return [
            'null' => [null, null],
            'empty' => ['', null],
            'edge on windows' => ['Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Edg/120.0', 'Edge on Windows'],
            'chrome on linux' => ['Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36', 'Chrome on Linux'],
            'firefox on macos' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0) Firefox/130.0', 'Firefox on macOS'],
            'safari on iphone' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1', 'Safari on iOS'],
            'safari on ipad' => ['Mozilla/5.0 (iPad; CPU OS 17_0) Safari/604.1', 'Safari on iOS'],
            'chrome on android' => ['Mozilla/5.0 (Linux; Android 14) Chrome/120.0', 'Chrome on Android'],
            'unknown browser' => ['curl/8.5.0', 'curl/8.5.0'],
            'unknown browser on windows' => ['CustomApp/1.0 (Windows)', 'CustomApp/1.0 (Windows) on Windows'],
            'long unknown agent truncated' => [str_repeat('x', 100), str_repeat('x', 40)],
            'mozilla fallback' => [self::LONG_MOZILLA, self::LONG_MOZILLA],
        ];
    }


    /**
     */
    #[DataProvider('userAgents')]
    public function testSummarizeUserAgent(?string $userAgent, ?string $expected): void
    {
        $this->assertSame($expected, TrustedDeviceService::summarizeUserAgent($userAgent));
    }


    public function testMozillaFallbackIsTruncatedToOneHundredTwentyCharacters(): void
    {
        $summary = TrustedDeviceService::summarizeUserAgent('Mozilla/5.0 ' . str_repeat('ñ', 200));

        $this->assertSame(120, mb_strlen((string) $summary));
        $this->assertSame('Mozilla/5.0 ' . str_repeat('ñ', 108), $summary);
    }


    public function testSummarizeUserAgentTruncatesByCharactersNotBytes(): void
    {
        $summary = TrustedDeviceService::summarizeUserAgent(str_repeat('ñ', 100));

        $this->assertNotNull($summary);
        $this->assertSame(40, mb_strlen($summary));
        $this->assertSame(str_repeat('ñ', 40), $summary);
    }


    private function request(): Request
    {
        return Request::create('https://idp.example.org/verify', 'POST', server: [
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0',
        ]);
    }
}
