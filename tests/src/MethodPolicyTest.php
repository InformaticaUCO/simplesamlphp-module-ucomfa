<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\MfaConfig;
use stdClass;

final class MethodPolicyTest extends MfaTestCase
{
    private const array ALL = ['passkey', 'totp', 'recovery_codes'];

    private const array ADMIN = ['eduPersonEntitlement' => ['urn:example:idp-admin']];


    public function testEveryMethodIsAllowedByDefault(): void
    {
        $this->assertSame(self::ALL, self::allowed([], self::ADMIN));
        $this->assertSame(self::ALL, self::allowed(['methods' => []], self::ADMIN));
        $this->assertSame(self::ALL, (new MfaConfig())->methodsForLogin(['Attributes' => self::ADMIN])->values());
        $this->assertSame(self::ALL, (new MfaConfig())->methodsForLogin([])->values());
    }


    public function testTheGlobalListAppliesToEveryone(): void
    {
        $this->assertSame(['passkey'], self::allowed(['methods' => ['allowed' => ['passkey']]], []));
        $this->assertSame(
            ['totp', 'recovery_codes'],
            self::allowed(['methods' => ['allowed' => ['recovery_codes', 'totp']]], self::ADMIN),
        );
    }


    public function testARuleOnlyRestrictsTheUsersWithTheAttribute(): void
    {
        $config = ['methods' => ['restrict' => [['attributes' => self::ADMIN, 'allowed' => ['passkey']]]]];

        $this->assertSame(['passkey'], self::allowed($config, self::ADMIN));
        $this->assertSame(['passkey'], self::allowed($config, [
            'eduPersonEntitlement' => ['urn:example:other', ' urn:example:idp-admin '],
        ]));
        $this->assertSame(self::ALL, self::allowed($config, ['eduPersonEntitlement' => ['urn:example:other']]));
        $this->assertSame(self::ALL, self::allowed($config, []));
    }


    public function testARuleMatchesWithAnyOfItsAttributesAndWithoutValuesWithAnyValue(): void
    {
        $config = ['methods' => ['restrict' => [[
            'attributes' => ['role' => ['admin', ' root '], 'privileged' => []],
            'allowed' => ['passkey'],
        ]]]];

        $this->assertSame(['passkey'], self::allowed($config, ['role' => ['root']]));
        $this->assertSame(['passkey'], self::allowed($config, ['privileged' => ['x']]));
        $this->assertSame(self::ALL, self::allowed($config, ['privileged' => [''], 'role' => ['user']]));
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    #[TestWith([['level' => ['5']]])]
    #[TestWith([['level' => []]])]
    public function testARuleAlsoMatchesIntegerValues(array $attributes): void
    {
        $config = ['methods' => ['restrict' => [['attributes' => $attributes, 'allowed' => ['passkey']]]]];

        foreach ([['5'], [5], 5] as $value) {
            $log = $this->captureLog(function () use ($config, $value): void {
                $this->assertSame(['passkey'], self::allowed($config, ['level' => $value]));
            });
            $this->assertSame('', $log);
        }
        $this->assertTrue(MfaConfig::matchesAnyAttribute($attributes, ['level' => [5]]));
    }


    public function testAValueThatCannotMatchIsLogged(): void
    {
        $config = ['methods' => ['restrict' => [
            ['attributes' => ['level' => ['5'], 'role' => ['admin']], 'allowed' => ['passkey']],
        ]]];
        $warning = 'ucomfa: methods.restrict[0] ignores a value of "level" that is not a string or an integer';

        foreach ([true, 5.0, new stdClass()] as $value) {
            $log = $this->captureLog(function () use ($config, $value): void {
                $this->assertSame(self::ALL, self::allowed($config, ['level' => ['4', $value]]));
            });
            $this->assertStringContainsString($warning, $log);
        }

        $log = $this->captureLog(function () use ($config): void {
            self::allowed($config, ['level' => [null, '4'], 'other' => [true]]);
            self::allowed($config, ['level' => [true], 'role' => ['admin']]);
        });
        $this->assertSame('', $log);
    }


    public function testEveryMatchingRuleRemovesMethodsAndNoneAddsThem(): void
    {
        $rules = [
            ['attributes' => ['role' => ['a']], 'allowed' => ['passkey', 'totp']],
            ['attributes' => ['role' => ['b']], 'allowed' => ['totp', 'recovery_codes']],
        ];

        $both = ['role' => ['a', 'b']];
        $this->assertSame(['totp'], self::allowed(['methods' => ['restrict' => $rules]], $both));
        $this->assertSame([], self::allowed(['methods' => ['allowed' => ['passkey'], 'restrict' => $rules]], $both));
        $this->assertSame(
            ['passkey'],
            self::allowed(['methods' => ['allowed' => ['passkey'], 'restrict' => $rules]], ['role' => ['a']]),
        );
    }


    /**
     * @return iterable<string, array{mixed, string}>
     */
    public static function invalidMethods(): iterable
    {
        $rule = ['attributes' => ['role' => ['admin']], 'allowed' => ['passkey']];

        yield 'null' => [null, 'methods must be an array'];
        yield 'a string' => ['passkey', 'methods must be an array'];
        yield 'a plain list' => [['passkey'], 'methods has an unknown option "0"'];
        yield 'unknown option' => [['restrictions' => [$rule]], 'methods has an unknown option "restrictions"'];
        yield 'allowed is a string' => [['allowed' => 'passkey'], 'methods.allowed must be an array'];
        yield 'allowed is null' => [['allowed' => null], 'methods.allowed must be an array'];
        yield 'unknown method' => [['allowed' => ['passkey', 'sms']], 'methods.allowed has an unknown method "sms"'];
        yield 'method as a key' => [['allowed' => ['passkey' => true]], 'methods.allowed has an unknown method'];
        yield 'empty list' => [['allowed' => []], 'methods.allowed needs "passkey" or "totp"'];
        yield 'only recovery codes' => [
            ['allowed' => ['recovery_codes']],
            'methods.allowed needs "passkey" or "totp"',
        ];
        yield 'restrict is null' => [['restrict' => null], 'methods.restrict must be a list of rules'];
        yield 'restrict is a string' => [['restrict' => 'role'], 'methods.restrict must be a list of rules'];
        yield 'restrict is one rule' => [['restrict' => $rule], 'methods.restrict must be a list of rules'];
        yield 'the rule is a string' => [['restrict' => ['role']], 'methods.restrict[0] must be an array'];
        yield 'unknown option in a rule' => [
            ['restrict' => [$rule, $rule + ['allow' => []]]],
            'methods.restrict[1] has an unknown option "allow"',
        ];
        yield 'no attributes' => [
            ['restrict' => [['allowed' => ['passkey']]]],
            'methods.restrict[0].attributes must map attribute names to lists of values',
        ];
        yield 'no allowed' => [
            ['restrict' => [['attributes' => ['role' => ['admin']]]]],
            'methods.restrict[0].allowed must be an array',
        ];
        yield 'unknown method in a rule' => [
            ['restrict' => [['allowed' => ['passkeys']] + $rule]],
            'methods.restrict[0].allowed has an unknown method "passkeys"',
        ];
        yield 'only recovery codes in a rule' => [
            ['restrict' => [['allowed' => ['recovery_codes']] + $rule]],
            'methods.restrict[0].allowed needs "passkey" or "totp"',
        ];
        foreach (
            [
                'empty' => [],
                'a string' => 'role',
                'only names' => ['role'],
                'an empty name' => ['' => ['admin']],
                'a name with spaces' => ['role ' => ['admin']],
                'a string value' => ['role' => 'admin'],
                'a number value' => ['role' => [1]],
                'an empty value' => ['role' => ['admin', ' ']],
            ] as $case => $attributes
        ) {
            yield 'attributes: ' . $case => [
                ['restrict' => [['attributes' => $attributes] + $rule]],
                'methods.restrict[0].attributes must map attribute names to lists of values',
            ];
        }
    }


    #[DataProvider('invalidMethods')]
    public function testAnInvalidSettingIsAConfigurationError(mixed $methods, string $reason): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($reason);
        self::allowed(['methods' => $methods], []);
    }


    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed> $attributes
     * @return list<string>
     */
    private static function allowed(array $config, array $attributes): array
    {
        return MfaConfig::fromConfiguration(Configuration::loadFromArray($config, '[ARRAY]'))
            ->methodsForLogin(['Attributes' => $attributes])
            ->values();
    }
}
