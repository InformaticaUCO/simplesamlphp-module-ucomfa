<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Locale;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NullNotifier;
use SimpleSAML\Test\Module\ucomfa\Support\NullLoggingHandler;
use SimpleSAML\TestUtils\ClearStateTestCase;

use function base64_encode;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Base test case configuring an isolated SSP environment and SQLite database per test.
 */
abstract class MfaTestCase extends ClearStateTestCase
{
    private string $defaultLocale = 'en';

    /** @var list<string> */
    private array $tempDbFiles = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->defaultLocale = Locale::getDefault();
        Locale::setDefault('en');
        $_SERVER['REQUEST_URI'] = '/';
        SchemaMigrator::resetCache();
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


    protected function loadSspConfig(string $language = 'en', string $prefix = ''): Configuration
    {
        $dbFile = tempnam(sys_get_temp_dir(), 'ucomfa_db_');
        self::assertIsString($dbFile);
        $this->tempDbFiles[] = $dbFile;

        Configuration::clearInternalState();
        $config = Configuration::loadFromArray([
            'module.enable' => ['admin' => true, 'ucomfa' => true],
            'language.default' => $language,
            'language.available' => ['en', 'es'],
            'secretsalt' => 'test-secret-salt',
            'logging.handler' => NullLoggingHandler::class,
            'database.dsn' => 'sqlite:' . $dbFile,
            'database.persistent' => false,
            'database.prefix' => $prefix,
        ], '[ARRAY]', 'simplesaml');
        Configuration::setPreLoadedConfig($config, 'config.php');

        return $config;
    }


    protected function createServices(?MfaConfig $mfaConfig = null, ?Configuration $sspConfig = null): MfaServiceFactory
    {
        $cfg = $sspConfig ?? $this->loadSspConfig();
        $db = Database::getInstance($cfg);
        $mfa = $mfaConfig ?? $this->defaultMfaConfig();

        return new MfaServiceFactory($mfa, $db, new NullNotifier());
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
            encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
            skipAuthSources: ['passkey', 'eid-cert'],
            trustedDeviceEnabled: true,
            trustedDeviceCookieName: 'SSP_MFA_TRUST',
            trustedDeviceLifetimeDays: 30,
            reauthWindowSec: 600,
            rateLimitMaxAttempts: 5,
            rateLimitWindowSec: 900,
            selfRecoveryEnabled: $selfRecoveryEnabled,
            selfRecoveryAuthSources: $selfRecoveryAuthSources,
            selfRecoveryMatchAttribute: 'schacPersonalUniqueID',
            adminAuthSource: 'admin',
            adminAllowedUids: ['admin1'],
            adminAllowedEntitlements: ['urn:mace:example.org:mfa:admin'],
            selfRecoveryLabels: $selfRecoveryLabels,
        );
    }
}
