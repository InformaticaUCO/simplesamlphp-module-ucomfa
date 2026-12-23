<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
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
            'token not rotated' => ['cookie', self::failing('UPDATE', 'mfa_trusted_devices')],
            'read-only, without the schema' => ['nothing', 'DROP TABLE mfa_schema_version', 'PRAGMA query_only = ON'],
        ];
    }


    #[DataProvider('filterFailures')]
    public function testTheFilterNeverLetsALoginThroughOnAFailure(string $shortcut, string ...$failure): void
    {
        $login = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $request = new Request();
        if ($shortcut === 'mark') {
            $this->services->sessionMark($this->session)->record($login, 'alice');
        } elseif ($shortcut === 'cookie') {
            $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', $request);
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

            $this->assertNotNull($error, $mode);
            $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state, $mode);
            $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state, $mode);
        }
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
        ];
    }


    #[DataProvider('rateLimiterFailures')]
    public function testNoCodeIsCheckedWithoutCountingTheAttempt(string ...$failure): void
    {
        $this->breakDatabase(...$failure);
        $code = TOTP::createFromSecret($this->secret)->now();

        foreach (['verify', 'reauth'] as $endpoint) {
            $this->assertInstanceOf(Throwable::class, $this->submit($endpoint, $code), $endpoint);
        }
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


    private static function failing(string $operation, string $table): string
    {
        return "CREATE TRIGGER fail_{$operation}_{$table} BEFORE {$operation} ON {$table}"
            . " BEGIN SELECT RAISE(ABORT, 'disk full'); END";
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
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice'));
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
        ]));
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
