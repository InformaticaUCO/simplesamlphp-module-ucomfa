<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use Symfony\Bridge\PhpUnit\ClockMock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

use function base64_encode;
use function json_encode;
use function str_repeat;

/**
 * Invariant 3 of the threat model: whatever fails in the database or in the encryption, the login is refused.
 */
final class DatabaseFailureTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var non-empty-string */
    private string $secret;

    private bool $resumed = false;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(sspConfig: $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session);
        $this->secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->resumed = false;
    }


    protected function tearDown(): void
    {
        ClockMock::withClockMock(false);
        parent::tearDown();
    }


    /**
     * @return array<string, list<string>> How the login would pass, and what fails
     */
    public static function filterFailures(): array
    {
        return [
            'passkeys unreadable' => ['nothing', 'DROP TABLE mfa_webauthn_credentials'],
            'TOTP unreadable' => ['nothing', 'DROP TABLE mfa_totp'],
            'trusted devices unreadable, with a mark' => ['mark', 'DROP TABLE mfa_trusted_devices'],
            'trusted devices unreadable, with the cookie' => ['cookie', 'DROP TABLE mfa_trusted_devices'],
            'mark of a skipped source not written' => ['skipped source', 'DROP TABLE mfa_webauthn_credentials'],
            'mark of a passkey login not written' => ['passkey login', 'DROP TABLE mfa_webauthn_credentials'],
            'token not rotated' => ['cookie', self::failing('UPDATE', 'mfa_trusted_devices')],
            'read-only, without the schema' => ['nothing', 'DROP TABLE mfa_schema_version', 'PRAGMA query_only = ON'],
        ];
    }


    #[DataProvider('filterFailures')]
    public function testTheFilterNeverLetsALoginThroughOnAFailure(string $shortcut, string ...$failure): void
    {
        $login = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $request = new Request();
        if ($shortcut === 'skipped source') {
            $login['Source'] = ['auth' => 'eid-cert'];
            $this->loginSession($this->session, 'eid-cert');
        } elseif ($shortcut === 'passkey login') {
            $login += [MfaFilter::STATE_COMPLETED => true, MfaFilter::STATE_PASSKEY_UID => 'alice'];
        } elseif ($shortcut === 'mark') {
            $this->services->sessionMark($this->session)->record($login, 'alice', MfaMethod::Totp);
        } elseif ($shortcut === 'cookie') {
            $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', $request, MfaMethod::Totp);
            $request->cookies->set('SSP_MFA_TRUST', $cookie?->getValue());
        }
        $this->breakDatabase(...$failure);

        foreach ([MfaConfig::MODE_OPT_IN, MfaConfig::MODE_REQUIRED] as $mode) {
            $config = [];
            $filter = new MfaFilter($config, null);
            $services = $this->createServices($this->defaultMfaConfig($mode), $this->sspConfig);
            $filter->setTestDoubles($services, $this->session, $request, static fn () => null);
            $state = $login;
            $error = null;
            try {
                $filter->process($state);
            } catch (Throwable $e) {
                $error = $e;
            }

            $this->assertInstanceOf(SamlError::class, $error, $mode);
            $this->assertSame(Constants::STATUS_AUTHN_FAILED, $error->getSubStatus(), $mode);
            $this->assertNull($error->getPrevious(), $mode);
            $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state, $mode);
            if ($shortcut !== 'passkey login') {
                $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state, $mode);
            }
        }
    }


    /** The migration creates the tables of the rate limiter through a connection of their libraries. */
    public function testTheFilterRefusesTheLoginIfTheConnectionOfTheMigrationFails(): void
    {
        $this->breakDatabase('DROP TABLE mfa_schema_version', 'DROP TABLE mfa_rate_limit_cache');
        $unreachable = Configuration::loadFromArray([
            'database.dsn' => self::UNREACHABLE_DSN,
        ] + $this->sspConfig->toArray());
        $config = [];
        $filter = new MfaFilter($config, null);
        $filter->setTestDoubles(new MfaServiceFactory(
            $this->defaultMfaConfig(),
            Database::getInstance($this->sspConfig),
            sspConfig: $unreachable,
        ), $this->session, new Request(), static fn () => null);
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];

        $this->expectException(SamlError::class);
        $this->expectExceptionMessage('AuthnFailed');
        $filter->process($state);
    }


    /**
     * @return array<string, list<string>>
     */
    public static function rateLimiterFailures(): array
    {
        return [
            'counts not written' => [
                self::failing('INSERT', 'mfa_rate_limit_cache'),
                self::failing('UPDATE', 'mfa_rate_limit_cache'),
            ],
            'counts unreadable' => ['ALTER TABLE mfa_rate_limit_cache RENAME COLUMN item_data TO gone'],
            'locks unusable' => ['ALTER TABLE mfa_rate_limit_locks RENAME COLUMN key_token TO gone'],
            'locks not inserted' => [self::failing('INSERT', 'mfa_rate_limit_locks')],
        ];
    }


    #[DataProvider('rateLimiterFailures')]
    public function testNoCodeIsCheckedWithoutCountingTheAttempt(string ...$failure): void
    {
        ClockMock::withClockMock(true);
        $this->breakDatabase(...$failure);
        $code = TOTP::createFromSecret($this->secret)->now();

        $this->assertInstanceOf(SamlError::class, $this->submit('verify', $code));
        $this->assertInstanceOf(Throwable::class, $this->submit('reauth', $code));
        $this->assertNothingVerified();
    }


    /**
     * @return array<string, array{0: string}>
     */
    public static function unusableKeys(): array
    {
        return [
            'missing' => [''],
            '31 bytes' => [base64_encode(str_repeat('k', 31))],
            '33 bytes' => [base64_encode(str_repeat('k', 33))],
        ];
    }


    #[DataProvider('unusableKeys')]
    public function testTheModuleRefusesToRunWithoutAUsableKey(string $key): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('encryption_key');

        $this->createServices(self::configWithKey($key), $this->sspConfig);
    }


    public function testATotpThatCannotBeDecryptedIsAnErrorAndNotAMissingMethod(): void
    {
        $this->services = $this->createServices(
            self::configWithKey(base64_encode(str_repeat('k', 32))),
            $this->sspConfig,
        );

        foreach (['verify', 'reauth'] as $endpoint) {
            $result = $this->submit($endpoint, TOTP::createFromSecret($this->secret)->now());
            $this->assertInstanceOf(Throwable::class, $result, $endpoint);
        }
        $this->assertTrue($this->services->repository->hasAnyMethod('alice'));
        $this->assertNothingVerified();
    }


    private static function configWithKey(string $key): MfaConfig
    {
        return new MfaConfig(rpId: 'localhost', allowedOrigins: ['http://localhost'], encryptionKey: $key);
    }


    private function breakDatabase(string ...$statements): void
    {
        foreach ($statements as $sql) {
            Database::getInstance($this->sspConfig)->write($sql);
        }
    }


    private function assertNothingVerified(): void
    {
        $this->assertFalse($this->resumed);
        $this->assertNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    private function submit(string $endpoint, string $code): Response|Throwable
    {
        try {
            return $endpoint === 'verify' ? $this->verify($code) : $this->reauth($code);
        } catch (Throwable $e) {
            return $e;
        }
    }


    private function verify(string $code): Response
    {
        $controller = new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            stateLoader: static fn (string $id): array => [
                'Attributes' => ['uid' => ['alice']],
                'Source' => ['auth' => self::IDP_AUTH],
            ],
            resumeHandler: function (): Response {
                $this->resumed = true;

                return new Response();
            },
        );

        return $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
            'method' => 'totp',
            'code' => $code,
        ]))->sendContent();
    }


    private function reauth(string $code): Response
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);

        return (new WebAuthnApiController($this->services, $this->session, $auth))->reauthTotpVerify(
            Request::create('/api/reauth/totp-verify', 'POST', server: [
                'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token('portal'),
            ], content: (string) json_encode(['code' => $code])),
        );
    }
}
