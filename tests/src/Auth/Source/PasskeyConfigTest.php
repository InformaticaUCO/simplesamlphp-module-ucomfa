<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class PasskeyConfigTest extends MfaTestCase
{
    private const array AUTHPROC = [10 => ['class' => 'core:PHP', 'code' => '']];

    private const string ONE_SOURCE = 'needs either authproc or static_users';

    private const string NO_REQUIRED = 'needs required_attributes with at least one attribute other than "login"';


    protected function setUp(): void
    {
        parent::setUp();
        $this->loadSspConfig();
        Configuration::setPreLoadedConfig(
            Configuration::loadFromArray(['uid_attribute' => 'login']),
            'module_ucomfa.php',
        );
    }


    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('invalidConfigs')]
    public function testAnInvalidConfigurationIsRefused(array $config, string $reason): void
    {
        try {
            self::build($config);
            self::fail('Accepted');
        } catch (ConfigurationError $e) {
            $this->assertStringContainsString($reason, (string) $e->getReason());
            $this->assertStringContainsString('"passkey"', (string) $e->getReason());
            $this->assertSame('authsources.php', $e->getConfFile());
        }
    }


    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidConfigs(): iterable
    {
        $authproc = ['authproc' => self::AUTHPROC];

        yield 'neither' => [[], self::ONE_SOURCE];
        yield 'both' => [
            $authproc + ['required_attributes' => ['mail'], 'static_users' => []],
            self::ONE_SOURCE,
        ];
        yield 'authproc is not a list' => [
            ['authproc' => 'core:PHP', 'required_attributes' => ['mail']],
            'authproc must be an array',
        ];
        yield 'no required_attributes' => [$authproc, self::NO_REQUIRED];
        yield 'empty' => [$authproc + ['required_attributes' => []], self::NO_REQUIRED];
        yield 'only the uid' => [$authproc + ['required_attributes' => ['login']], self::NO_REQUIRED];
        yield 'not an array' => [$authproc + ['required_attributes' => 'mail'], self::NO_REQUIRED];
        yield 'an empty name' => [$authproc + ['required_attributes' => ['mail', '']], self::NO_REQUIRED];
        yield 'attributes with values' => [
            $authproc + ['required_attributes' => ['mail', 'affiliation' => ['staff']]],
            self::NO_REQUIRED,
        ];

        $removed = [
            'connection_string', 'encryption', 'version', 'extension', 'debug', 'options', 'timeout', 'attributes',
            'attributes.binary', 'search.base', 'search.scope', 'search.attributes', 'search.filter',
            'search.username', 'search.password',
        ];
        foreach ($removed as $option) {
            yield 'removed ' . $option => [
                $authproc + ['required_attributes' => ['mail'], $option => null],
                '"' . $option . '" is no longer supported: use an ldap:AttributeAddFromLDAP filter in authproc',
            ];
        }
        yield 'removed with static_users' => [
            ['static_users' => [], 'search.base' => ['ou=people']],
            '"search.base" is no longer supported',
        ];
    }


    public function testAuthprocWithRequiredAttributesAndStaticUsersAreAccepted(): void
    {
        $authproc = self::build(['authproc' => self::AUTHPROC, 'required_attributes' => ['login', 'uid']]);
        $static = self::build(['static_users' => [], 5 => 'numeric key']);

        $this->assertSame(['passkey', 'passkey'], [$authproc->getAuthId(), $static->getAuthId()]);
    }


    /**
     * @param array<mixed> $config
     */
    private static function build(array $config): Passkey
    {
        $info = ['AuthId' => 'passkey'];

        return new Passkey($info, $config);
    }
}
