<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\Exception as SspException;
use SimpleSAML\Module\ucomfa\MfaConfig;

use function array_keys;
use function base64_decode;
use function base64_encode;
use function bin2hex;
use function restore_error_handler;
use function set_error_handler;
use function str_repeat;

final class MfaConfigSecurityTest extends MfaTestCase
{
    public function testSecureDefaultsApplyToBothConstructionPaths(): void
    {
        foreach ([new MfaConfig(), MfaConfig::fromConfiguration(Configuration::loadFromArray([], '[ARRAY]'))] as $c) {
            $this->assertSame(MfaConfig::MODE_OPT_IN, $c->enforcementMode);
            $this->assertTrue($c->honorRefedsMfa);
            $this->assertSame(['passkey'], $c->skipAuthSources);
            $this->assertTrue($c->trustedDeviceEnabled);
            $this->assertSame(30, $c->trustedDeviceLifetimeDays);
            $this->assertSame(600, $c->reauthWindowSec);
            $this->assertSame(5, $c->rateLimits[0]['max_attempts']);
            $this->assertSame(900, $c->rateLimits[0]['window_sec']);
            $this->assertFalse($c->selfRecoveryEnabled);
            $this->assertSame([], $c->selfRecoveryAuthSources);
            $this->assertFalse($c->notificationsEnabled);
            $this->assertSame('admin', $c->adminAuthSource);
            $this->assertSame([], $c->adminAllowedUids);
            $this->assertSame([], $c->adminAllowedEntitlements);
            $this->assertSame('eduPersonEntitlement', $c->adminEntitlementAttribute);
            $this->assertSame(28800, $c->sessionMfaLifetime);
        }
    }


    public function testExplicitValuesOverrideDefaults(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'reauth_window_sec' => 300,
            'session_mfa_lifetime' => 3600,
            'skip_auth_sources' => ['eid', ' passkey ', ''],
            'enforcement' => ['mode' => 'required', 'honor_refeds_mfa' => false],
            'trusted_device' => ['enabled' => false, 'cookie_name' => 'TRUST', 'lifetime_days' => 7],
            'rate_limit' => [['max_attempts' => 3, 'window_sec' => 60]],
            'self_recovery' => ['enabled' => true, 'auth_sources' => ['eid']],
            'notifications' => ['enabled' => true, 'from' => 'a@example.org', 'from_name' => 'IdP'],
        ], '[ARRAY]'));

        $this->assertSame(MfaConfig::MODE_REQUIRED, $c->enforcementMode);
        $this->assertFalse($c->honorRefedsMfa);
        $this->assertSame(['eid', 'passkey'], $c->skipAuthSources);
        $this->assertFalse($c->trustedDeviceEnabled);
        $this->assertSame('TRUST', $c->trustedDeviceCookieName);
        $this->assertSame(7, $c->trustedDeviceLifetimeDays);
        $this->assertSame(300, $c->reauthWindowSec);
        $this->assertSame(3600, $c->sessionMfaLifetime);
        $this->assertSame([['max_attempts' => 3, 'window_sec' => 60]], $c->rateLimits);
        $this->assertTrue($c->selfRecoveryEnabled);
        $this->assertSame(['eid'], $c->selfRecoveryAuthSources);
        $this->assertTrue($c->notificationsEnabled);
        $this->assertSame('a@example.org', $c->notificationsFrom);
        $this->assertSame('IdP', $c->notificationsFromName);
    }


    public function testPurgeSettingsHaveDefaultsAndCanBeOverridden(): void
    {
        foreach ([new MfaConfig(), MfaConfig::fromConfiguration(Configuration::loadFromArray([], '[ARRAY]'))] as $c) {
            $this->assertSame('daily', $c->cronTag);
            $this->assertSame(365, $c->auditRetentionDays);
        }

        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray(
            ['cron_tag' => 'hourly', 'audit_retention_days' => 90],
            '[ARRAY]',
        ));
        $this->assertSame('hourly', $c->cronTag);
        $this->assertSame(90, $c->auditRetentionDays);
    }


    public function testNullOrZeroAuditRetentionDisablesTheAuditPurge(): void
    {
        foreach ([null, 0] as $days) {
            $raw = Configuration::loadFromArray(['audit_retention_days' => $days], '[ARRAY]');
            $this->assertSame(0, MfaConfig::fromConfiguration($raw)->auditRetentionDays);
        }
    }


    public function testNonBooleanOrNonIntegerSettingsFallBackToTheSecureDefault(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'enforcement' => ['honor_refeds_mfa' => 'no'],
            'trusted_device' => ['enabled' => 'no', 'lifetime_days' => '7'],
            'rate_limit' => [['max_attempts' => '100', 'window_sec' => 1.5]],
            'self_recovery' => ['enabled' => 'yes'],
            'notifications' => ['enabled' => 1],
        ], '[ARRAY]'));

        $this->assertTrue($c->honorRefedsMfa);
        $this->assertTrue($c->trustedDeviceEnabled);
        $this->assertSame(30, $c->trustedDeviceLifetimeDays);
        $this->assertSame(5, $c->rateLimits[0]['max_attempts']);
        $this->assertSame(900, $c->rateLimits[0]['window_sec']);
        $this->assertFalse($c->selfRecoveryEnabled);
        $this->assertFalse($c->notificationsEnabled);
    }


    /**
     * @return array<string, array{0: array<string, mixed>}>
     */
    public static function invalidSettings(): array
    {
        return [
            'zero trusted device days' => [['trustedDeviceLifetimeDays' => 0]],
            'negative reauth window' => [['reauthWindowSec' => -1]],
            'zero reauth window' => [['reauthWindowSec' => 0]],
            'no rate limit window' => [['rateLimits' => []]],
            'zero rate limit attempts' => [['rateLimits' => [['max_attempts' => 0, 'window_sec' => 900]]]],
            'zero rate limit window' => [['rateLimits' => [['max_attempts' => 5, 'window_sec' => 0]]]],
            'negative rate limit window' => [['rateLimits' => [['max_attempts' => 5, 'window_sec' => -5]]]],
        ];
    }


    /**
     * @param array{
     *     trustedDeviceLifetimeDays?: int,
     *     reauthWindowSec?: int,
     *     rateLimits?: list<array{max_attempts: int, window_sec: int}>,
     * } $args
     */
    #[DataProvider('invalidSettings')]
    public function testOutOfRangeSettingsAreRejected(array $args): void
    {
        $this->expectException(InvalidArgumentException::class);
        new MfaConfig(...$args);
    }


    public function testRateLimitWindowsHaveDefaultsAndCanBeOverridden(): void
    {
        $defaults = [
            ['max_attempts' => 5, 'window_sec' => 900],
            ['max_attempts' => 10, 'window_sec' => 3600],
            ['max_attempts' => 20, 'window_sec' => 86400],
        ];
        foreach ([new MfaConfig(), MfaConfig::fromConfiguration(Configuration::loadFromArray([], '[ARRAY]'))] as $c) {
            $this->assertSame($defaults, $c->rateLimits);
        }

        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray(['rate_limit' => [
            ['max_attempts' => 1, 'window_sec' => 1],
        ]], '[ARRAY]'));
        $this->assertSame([['max_attempts' => 1, 'window_sec' => 1]], $c->rateLimits);

        foreach (
            [
                'empty' => [],
                'string values' => [['max_attempts' => '5', 'window_sec' => 900]],
                'missing window' => [['max_attempts' => 5]],
                'one bad entry' => [['max_attempts' => 5, 'window_sec' => 900], 'x'],
                'old flat keys' => ['max_attempts' => 3, 'window_sec' => 60],
            ] as $case => $rateLimit
        ) {
            $fallback = MfaConfig::fromConfiguration(Configuration::loadFromArray([
                'rate_limit' => $rateLimit,
            ], '[ARRAY]'));
            $this->assertSame($defaults, $fallback->rateLimits, $case);
        }
    }


    /**
     * @return array<string, array{0: list<array<string, int>>}>
     */
    public static function invalidRateLimitWindows(): array
    {
        return [
            'zero attempts' => [[['max_attempts' => 0, 'window_sec' => 900]]],
            'zero window' => [[['max_attempts' => 5, 'window_sec' => 0]]],
            'negative window after a valid one' => [[
                ['max_attempts' => 5, 'window_sec' => 900],
                ['max_attempts' => 10, 'window_sec' => -1],
            ]],
        ];
    }


    /**
     * @param list<array<string, int>> $windows
     */
    #[DataProvider('invalidRateLimitWindows')]
    public function testOutOfRangeRateLimitWindowsAreRejected(array $windows): void
    {
        $this->expectException(InvalidArgumentException::class);
        MfaConfig::fromConfiguration(Configuration::loadFromArray(['rate_limit' => $windows], '[ARRAY]'));
    }


    public function testLowestAllowedValuesAreAccepted(): void
    {
        $c = new MfaConfig(
            trustedDeviceLifetimeDays: 1,
            reauthWindowSec: 1,
            rateLimits: [['max_attempts' => 1, 'window_sec' => 1]],
            sessionMfaLifetime: 1,
        );

        $this->assertSame(1, $c->sessionMfaLifetime);
        $this->assertSame([['max_attempts' => 1, 'window_sec' => 1]], $c->rateLimits);
        $this->assertSame(1, $c->trustedDeviceLifetimeDays);
    }


    public function testNonPositiveSessionMfaLifetimeIsRejected(): void
    {
        foreach ([0, -1] as $lifetime) {
            try {
                $raw = Configuration::loadFromArray(['session_mfa_lifetime' => $lifetime], '[ARRAY]');
                MfaConfig::fromConfiguration($raw);
                self::fail('Expected session_mfa_lifetime ' . $lifetime . ' to be rejected');
            } catch (InvalidArgumentException $e) {
                $this->assertSame('session_mfa_lifetime must be at least 1', $e->getMessage());
            }
        }
    }


    public function testInvalidEnforcementModeIsNamedInTheError(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid enforcement mode: sometimes');
        new MfaConfig(enforcementMode: 'sometimes');
    }


    public function testConfigValuesAreTrimmed(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => '  idp.example.org ',
            'totp' => ['issuer' => '  My IdP '],
        ], '[ARRAY]'));

        $this->assertSame('idp.example.org', $c->rpId);
        $this->assertSame('My IdP', $c->totpIssuer);
    }


    public function testEncryptionKeyFormatsAreStrictlyValidated(): void
    {
        $raw = '0123456789abcdef0123456789abcdef';

        $this->assertSame($raw, (new MfaConfig(encryptionKey: '  ' . base64_encode($raw) . "\n"))->decodeEncryptionKey());
        $this->assertSame($raw, (new MfaConfig(encryptionKey: 'base64:' . base64_encode($raw)))->decodeEncryptionKey());
        $this->assertSame($raw, (new MfaConfig(encryptionKey: ' ' . bin2hex($raw) . ' '))->decodeEncryptionKey());
        // Unpadded base64 made only of hex digits is still base64
        $unpadded = str_repeat('a', 42) . '0';
        $this->assertSame(
            base64_decode($unpadded, true),
            (new MfaConfig(encryptionKey: $unpadded))->decodeEncryptionKey(),
        );
    }


    /**
     * @return array<string, array{0: string}>
     */
    public static function invalidKeys(): array
    {
        return [
            'empty' => [''],
            'blank' => ['   '],
            'base64 prefix with invalid alphabet' => ['base64:!!!!'],
            'base64 prefix with short key' => ['base64:' . 'QUJD'],
            'hex-length but not hex' => [str_repeat('z', 64) . '!'],
            'too short' => ['short'],
            'too long raw' => [str_repeat('k', 33)],
            'raw 32 characters' => [str_repeat('k', 32)],
            'raw 32 characters that are base64 of 24 bytes' => ['0123456789abcdef0123456789abcdef'],
            'base64 of 31 bytes' => [base64_encode(str_repeat('k', 31))],
        ];
    }


    #[DataProvider('invalidKeys')]
    public function testInvalidEncryptionKeysAreRejected(string $key): void
    {
        $this->expectException(ConfigurationError::class);
        (new MfaConfig(encryptionKey: $key))->decodeEncryptionKey();
    }


    public function testNonHexSixtyFourCharacterKeyIsRejectedWithoutTypeErrors(): void
    {
        set_error_handler(static fn (): bool => true);
        try {
            $this->expectException(ConfigurationError::class);
            (new MfaConfig(encryptionKey: str_repeat('~', 64)))->decodeEncryptionKey();
        } finally {
            restore_error_handler();
        }
    }


    public function testRequiredAttributeRules(): void
    {
        $c = new MfaConfig(requiredAttributes: [
            'affiliation' => ['staff', 'faculty'],
            'anyValue' => [],
        ]);

        $this->assertTrue($c->matchesRequiredAttributes(['affiliation' => ['student', ' staff ']]));
        $this->assertTrue($c->matchesRequiredAttributes(['affiliation' => 'faculty']));
        $this->assertFalse($c->matchesRequiredAttributes(['affiliation' => ['student']]));
        $this->assertFalse($c->matchesRequiredAttributes(['affiliation' => []]));
        $this->assertFalse($c->matchesRequiredAttributes(['affiliation' => ['']]));
        $this->assertFalse($c->matchesRequiredAttributes(['affiliation' => [42, null]]));
        $this->assertFalse($c->matchesRequiredAttributes([]));
        $this->assertTrue($c->matchesRequiredAttributes(['anyValue' => ['whatever']]));
        $this->assertFalse($c->matchesRequiredAttributes(['anyValue' => ['  ']]));
        $this->assertFalse((new MfaConfig())->matchesRequiredAttributes(['affiliation' => ['staff']]));
    }


    public function testRequiredAttributesAreParsedFromConfiguration(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'enforcement' => ['required_attributes' => [
                '' => ['x'],
                7 => ['y'],
                'affiliation' => ['staff', ' ', 5],
                'role' => ['admin'],
            ]],
        ], '[ARRAY]'));

        $this->assertSame(['affiliation' => ['staff'], 'role' => ['admin']], $c->requiredAttributes);
        $this->assertTrue($c->matchesRequiredAttributes(['role' => ['admin']]));
    }


    public function testAdminAuthorization(): void
    {
        $c = new MfaConfig(
            adminAllowedUids: ['alice'],
            adminAllowedEntitlements: ['urn:admin'],
            adminEntitlementAttribute: 'groups',
        );

        $this->assertTrue($c->isAdminAuthorized('alice', []));
        $this->assertFalse($c->isAdminAuthorized('Alice', []));
        $this->assertFalse($c->isAdminAuthorized('', []));
        $this->assertFalse($c->isAdminAuthorized('mallory', []));
        $this->assertTrue($c->isAdminAuthorized('mallory', ['groups' => ['x', 'urn:admin']]));
        $this->assertFalse($c->isAdminAuthorized('mallory', ['eduPersonEntitlement' => ['urn:admin']]));
        $this->assertFalse($c->isAdminAuthorized('mallory', ['groups' => ['urn:admin2']]));
    }


    public function testEmptyUidIsNeverAuthorizedEvenIfListedAndNoRulesMeansNoAccess(): void
    {
        $this->assertFalse((new MfaConfig(adminAllowedUids: ['']))->isAdminAuthorized('', []));
        $this->assertFalse((new MfaConfig())->isAdminAuthorized('alice', ['eduPersonEntitlement' => ['urn:admin']]));
        $this->assertFalse((new MfaConfig(adminAllowedEntitlements: []))->isAdminAuthorized('', []));
    }


    public function testAdminListsAreCleanedWhenParsed(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'admin' => [
                'auth_source' => 'default-sp',
                'allowed_uids' => [' alice ', '', 3],
                'allowed_entitlements' => ['urn:a ', ' '],
                'entitlement_attribute' => 'groups',
            ],
        ], '[ARRAY]'));

        $this->assertSame([0], array_keys($c->adminAllowedUids));
        $this->assertSame(['alice'], $c->adminAllowedUids);
        $this->assertSame(['urn:a'], $c->adminAllowedEntitlements);
        $this->assertSame('groups', $c->adminEntitlementAttribute);
        $this->assertSame('default-sp', $c->adminAuthSource);
    }


    public function testListAndMapParsingKeepsAllValidEntriesAndReindexes(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'allowed_origins' => ['', 'https://a.example', 'https://b.example'],
            'self_recovery' => [
                'auth_sources' => ['', 'eid-a', 'eid-b'],
                'labels' => ['' => 'x', 'eid-d' => 4, 'eid-c' => '  ', 'eid-a' => ' Label A ', 'eid-b' => 'Label B'],
            ],
        ], '[ARRAY]'));

        $this->assertSame(['https://a.example', 'https://b.example'], $c->allowedOrigins);
        $this->assertSame(['eid-a', 'eid-b'], $c->selfRecoveryAuthSources);
        $this->assertSame(['eid-a' => 'Label A', 'eid-b' => 'Label B'], $c->selfRecoveryLabels);
    }


    public function testSelfRecoveryMatchDefaultsToTheGlobalAttributeWithoutPrefixStripping(): void
    {
        $c = new MfaConfig(selfRecoveryMatchAttribute: 'schacPersonalUniqueID');

        $this->assertSame(
            ['user' => 'schacPersonalUniqueID', 'eid' => 'schacPersonalUniqueID', 'strip_prefix' => false],
            $c->resolveSelfRecoveryMatch('any-eid'),
        );
    }


    public function testSelfRecoveryMatchAttributesPerSource(): void
    {
        $c = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'self_recovery' => [
                'match_attribute' => 'globalAttr',
                'match_attributes' => [
                    '' => 'x',
                    5 => 'y',
                    'blank-string' => '  ',
                    'not-valid' => 42,
                    'blank-user' => ['user' => ' ', 'eid' => 'serial'],
                    'blank-eid' => ['user' => 'dni', 'eid' => ' '],
                    'as-string' => ' idNumber ',
                    'as-array' => ['user' => 'dni', 'eid' => 'serialNumber', 'strip_prefix' => true],
                    'defaults' => [],
                    'no-strip' => ['user' => 'dni', 'eid' => 'serial'],
                    'trimmed' => ['user' => ' a ', 'eid' => ' b '],
                ],
            ],
        ], '[ARRAY]'));

        $this->assertSame(
            ['user' => 'idNumber', 'eid' => 'idNumber', 'strip_prefix' => false],
            $c->resolveSelfRecoveryMatch('as-string'),
        );
        $this->assertSame(
            ['user' => 'dni', 'eid' => 'serialNumber', 'strip_prefix' => true],
            $c->resolveSelfRecoveryMatch('as-array'),
        );
        $this->assertSame(
            ['user' => 'globalAttr', 'eid' => 'globalAttr', 'strip_prefix' => false],
            $c->resolveSelfRecoveryMatch('defaults'),
        );
        $this->assertFalse($c->resolveSelfRecoveryMatch('no-strip')['strip_prefix']);
        $this->assertSame(['user' => 'a', 'eid' => 'b', 'strip_prefix' => false], $c->resolveSelfRecoveryMatch('trimmed'));

        foreach (['blank-user', 'blank-eid', 'blank-string', 'not-valid', '', '5'] as $ignored) {
            $this->assertSame(
                ['user' => 'globalAttr', 'eid' => 'globalAttr', 'strip_prefix' => false],
                $c->resolveSelfRecoveryMatch($ignored),
                $ignored,
            );
        }
        $this->assertCount(5, $c->selfRecoveryMatchAttributes);
    }


    public function testAttributeExtractionTrimsAndOnlyTakesStringsAndIntegers(): void
    {
        $c = new MfaConfig();

        $this->assertSame('alice', $c->extractFirstAttribute(['uid' => ['  alice ', 'bob']], 'uid'));
        $this->assertSame('alice', $c->extractFirstAttribute(['uid' => ' alice '], 'uid'));
        $this->assertSame('bob', $c->extractFirstAttribute(['uid' => ['', true, 5.0, 'bob']], 'uid'));
        $this->assertNull($c->extractFirstAttribute(['uid' => ['   ']], 'uid'));
        $this->assertSame('12', $c->extractFirstAttribute(['uid' => 12], 'uid'));
        $this->assertNull($c->extractFirstAttribute([], 'uid'));
        $this->assertSame(['a', 'b'], MfaConfig::extractStringValues([' a ', null, 'b']));
    }


    public function testUidIsTheFirstValueOfTheUidAttributeOrNothing(): void
    {
        $c = new MfaConfig(uidAttribute: 'employeeNumber');

        $this->assertSame('Álice', $c->extractUid(['employeeNumber' => ['  Álice ', 'bob']]));
        $this->assertSame('alice', $c->extractUid(['employeeNumber' => ' alice ']));
        $this->assertNull($c->extractUid(['employeeNumber' => ['', 'bob']]));
        $this->assertNull($c->extractUid(['employeeNumber' => [5, 'bob']]));
        $this->assertNull($c->extractUid(['employeeNumber' => ['   ']]));
        $this->assertNull($c->extractUid(['employeeNumber' => 12]));
        $this->assertNull($c->extractUid(['employeeNumber' => []]));
        $this->assertNull($c->extractUid(['uid' => ['alice']]));
        $this->assertSame('alice', $c->extractUid(['employeeNumber' => [3 => 'alice', 0 => 'bob']]));
    }


    public function testUidThatFitsTheColumnIsAcceptedCountingCharacters(): void
    {
        $c = new MfaConfig();

        foreach (['a', 'ñ'] as $char) {
            $uid = str_repeat($char, 128);
            $this->assertSame($uid, $c->extractUid(['uid' => [" {$uid} "]]));
        }
    }


    #[DataProvider('tooLongUids')]
    public function testUidLongerThanTheColumnIsRefusedWithoutRevealingIt(string $uid): void
    {
        try {
            (new MfaConfig(uidAttribute: 'employeeNumber'))->extractUid(['employeeNumber' => [$uid]]);
            $this->fail('A database that truncates would give it the methods of another user');
        } catch (SspException $e) {
            $this->assertStringContainsString('"employeeNumber" is longer than 128 characters', $e->getMessage());
            $this->assertStringNotContainsString($uid, $e->getMessage());
        }
    }


    /**
     * @return array<string, array{string}>
     */
    public static function tooLongUids(): array
    {
        return ['ascii' => [str_repeat('a', 129)], 'multibyte' => [str_repeat('ñ', 129)]];
    }


    public function testUidThatIsNotUtf8IsRefusedWithoutRevealingIt(): void
    {
        foreach (["jos\xE9", "jos\xC3"] as $uid) {
            try {
                (new MfaConfig(uidAttribute: 'employeeNumber'))->extractUid(['employeeNumber' => [$uid]]);
                $this->fail('A database that replaces the invalid bytes would mix it up with another user');
            } catch (SspException $e) {
                $this->assertStringContainsString('"employeeNumber" is not valid UTF-8', $e->getMessage());
                $this->assertStringNotContainsString('jos', $e->getMessage());
            }
        }
    }
}
