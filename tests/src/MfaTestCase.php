<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Locale;
use ReflectionProperty;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\Support\NullLoggingHandler;
use SimpleSAML\TestUtils\ClearStateTestCase;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

use function dirname;
use function implode;
use function sys_get_temp_dir;
use function tempnam;
use function time;
use function unlink;

/**
 * Base test case configuring an isolated SSP environment and SQLite database per test.
 */
abstract class MfaTestCase extends ClearStateTestCase
{
    /** base64 of 0123456789abcdef0123456789abcdef */
    protected const string ENCRYPTION_KEY = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

    protected const string IDP_AUTH = 'idp-userpass';

    protected const string UNREACHABLE_DSN = 'sqlite:' . __DIR__ . '/missing-folder/mfa.sqlite';

    protected const string HOSTED_IDP = 'http://localhost/simplesaml/idp';


    private string $defaultLocale = 'en';

    /** @var list<string> */
    private array $tempDbFiles = [];


    protected function setUp(): void
    {
        parent::setUp();
        // SimpleSAMLphp keeps the enabled modules of the previous test
        Module::$module_info = [];
        $this->defaultLocale = Locale::getDefault();
        Locale::setDefault('en');
        $_SERVER['REQUEST_URI'] = '/';
    }


    protected function tearDown(): void
    {
        Locale::setDefault($this->defaultLocale);
        foreach ($this->tempDbFiles as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        $this->tempDbFiles = [];
        parent::tearDown();
    }


    /**
     * Logs the session in with an AuthSource the way Session::doLogin does, without its cookie (headers are sent).
     *
     * @param array<string, list<string>> $attributes
     * @param array<string, mixed> $persistentAuthData
     */
    protected function loginSession(
        Session $session,
        string $authority = self::IDP_AUTH,
        ?int $authnInstant = null,
        bool $logoutFirst = true,
        ?int $expire = null,
        array $attributes = [],
        array $persistentAuthData = [],
    ): void {
        if ($logoutFirst && $session->getAuthState($authority) !== null) {
            $session->doLogout($authority);
        }
        $property = new ReflectionProperty(Session::class, 'authData');
        /** @var array<string, array<string, mixed>> $authData */
        $authData = $property->getValue($session);
        $authData[$authority] = [
            'Authority' => $authority,
            'AuthnInstant' => $authnInstant ?? time(),
            'Expire' => $expire ?? time() + 3600,
            'Attributes' => $attributes,
        ] + $persistentAuthData;
        $property->setValue($session, $authData);
    }


    /**
     * @param array<string, mixed> $extra
     */
    protected function loadSspConfig(string $language = 'en', string $prefix = '', array $extra = []): Configuration
    {
        $dbFile = tempnam(sys_get_temp_dir(), 'ucomfa_db_');
        self::assertIsString($dbFile);
        $this->tempDbFiles[] = $dbFile;

        Configuration::clearInternalState();
        $config = Configuration::loadFromArray($extra + [
            'module.enable' => ['admin' => true, 'ucomfa' => true],
            'language.default' => $language,
            'language.available' => ['en', 'es'],
            'secretsalt' => 'test-secret-salt',
            'logging.handler' => NullLoggingHandler::class,
            'database.dsn' => 'sqlite:' . $dbFile,
            'database.persistent' => false,
            'database.prefix' => $prefix,
            'metadata.sources' => [['type' => 'flatfile', 'directory' => dirname(__DIR__) . '/fixtures/metadata']],
        ], '[ARRAY]', 'simplesaml');
        Configuration::setPreLoadedConfig($config, 'config.php');

        return $config;
    }


    /**
     * AuthSources with the portal's default-sp signing in through the hosted IdP (or through $idp).
     */
    protected function configurePortalAuthSource(?string $idp = self::HOSTED_IDP): void
    {
        $sp = ['saml:SP', 'entityID' => 'http://localhost/sp'];
        if ($idp !== null) {
            $sp['idp'] = $idp;
        }
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'default-sp' => $sp,
            self::IDP_AUTH => ['exampleauth:UserPass', 'alice:secret' => ['uid' => ['alice']]],
        ]), 'authsources.php');
    }


    protected function createServices(?MfaConfig $mfaConfig = null, ?Configuration $sspConfig = null): MfaServiceFactory
    {
        $cfg = $sspConfig ?? $this->loadSspConfig();
        $db = Database::getInstance($cfg);
        $mfa = $mfaConfig ?? $this->defaultMfaConfig();

        return new MfaServiceFactory($mfa, $db, sspConfig: $cfg, hasher: self::fastHasher());
    }


    /** With the default cost of bcrypt, the recovery codes take most of the time of the suite. */
    protected static function fastHasher(): PasswordHasherInterface
    {
        return new NativePasswordHasher(cost: 4);
    }


    /**
     * @param array<string, list<string>> $requiredAttributes
     * @param list<string> $selfRecoveryAuthSources
     * @param array<string, string> $selfRecoveryLabels
     */
    protected function defaultMfaConfig(
        string $enforcementMode = MfaConfig::MODE_OPT_IN,
        array $requiredAttributes = [],
        bool $honorRefedsMfa = true,
        bool $selfRecoveryEnabled = false,
        array $selfRecoveryAuthSources = [],
        array $selfRecoveryLabels = [],
    ): MfaConfig {
        return new MfaConfig(
            organization: 'Test University',
            rpId: 'localhost',
            rpName: 'Test IdP',
            allowedOrigins: ['http://localhost'],
            authSource: 'default-sp',
            enforcementMode: $enforcementMode,
            requiredAttributes: $requiredAttributes,
            honorRefedsMfa: $honorRefedsMfa,
            encryptionKey: self::ENCRYPTION_KEY,
            skipAuthSources: ['passkey', 'eid-cert'],
            trustedDeviceEnabled: true,
            trustedDeviceCookieName: 'SSP_MFA_TRUST',
            trustedDeviceLifetimeDays: 30,
            reauthWindowSec: 600,
            selfRecoveryEnabled: $selfRecoveryEnabled,
            selfRecoveryAuthSources: $selfRecoveryAuthSources,
            selfRecoveryMatchAttribute: 'schacPersonalUniqueID',
            adminAuthSource: 'admin',
            adminAllowedUids: ['admin1'],
            adminAllowedEntitlements: ['urn:mace:example.org:mfa:admin'],
            selfRecoveryLabels: $selfRecoveryLabels,
        );
    }


    /**
     * @param callable(): void $run
     */
    protected function captureLog(callable $run): string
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


    /** SQL (SQLite) that makes every $operation on $table fail from now on. */
    protected static function failing(string $operation, string $table): string
    {
        return "CREATE TRIGGER fail_{$operation}_{$table} BEFORE {$operation} ON {$table}"
            . " BEGIN SELECT RAISE(ABORT, 'disk full'); END";
    }
}
