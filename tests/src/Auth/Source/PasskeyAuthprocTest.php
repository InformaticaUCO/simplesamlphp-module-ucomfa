<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Configuration;
use SimpleSAML\Error\Exception;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\LdapDirectoryStub;

use function array_keys;

/** The attributes of a passwordless login come from the filters in authproc, run by SimpleSAMLphp's own chain. */
final class PasskeyAuthprocTest extends MfaTestCase
{
    /** @var array<mixed> */
    public static array $seenState = [];


    protected function setUp(): void
    {
        parent::setUp();
        self::$seenState = [];
        LdapDirectoryStub::reset();
        $this->configure(['core' => true, 'ldap' => true, 'ucomfa' => true]);
    }


    protected function tearDown(): void
    {
        LdapDirectoryStub::reset();
        // SimpleSAMLphp keeps which modules are enabled
        Module::$module_info = [];
        parent::tearDown();
    }


    public function testAttributesComeFromACorePhpFilterWithoutTheLdapModule(): void
    {
        $this->configure(['core' => true, 'ldap' => false, 'ucomfa' => true]);

        $attributes = self::php('$attributes["mail"] = [$attributes["uid"][0] . "@example.org"];')
            ->resolveUserAttributes('alice');

        $this->assertSame(['uid' => ['alice'], 'mail' => ['alice@example.org']], $attributes);
    }


    public function testAttributesComeFromTheLdapSourceOfThePasswordLogin(): void
    {
        LdapDirectoryStub::$entries['(&(uid=alice)(objectClass=person))'] = [
            ['mail' => ['alice@example.org'], 'displayName' => ['Alice'], 'userPassword' => ['hash']],
        ];

        $attributes = self::ldap()->resolveUserAttributes('alice');

        $this->assertSame(
            ['uid' => ['alice'], 'mail' => ['alice@example.org'], 'displayName' => ['Alice']],
            $attributes,
        );
        $this->assertSame([['cn=search', 's3cret']], LdapDirectoryStub::$binds);
        $this->assertSame(['ou=people,dc=example,dc=org'], LdapDirectoryStub::$searches[0]['base']);
    }


    public function testTheUidIsEscapedInTheLdapFilter(): void
    {
        self::ldap()->resolveUserAttributes('*)(uid=*))(|(uid=*');

        $this->assertSame(
            '(&(uid=\2a\29\28uid=\2a\29\29\28|\28uid=\2a)(objectClass=person))',
            LdapDirectoryStub::$searches[0]['filter'],
        );
    }


    public function testAUserThatTheLdapQueryDoesNotFindIsRefused(): void
    {
        LdapDirectoryStub::$entries['(uid=alice)'] = [['mail' => ['alice@example.org']]];

        $log = $this->captureLog(function (): void {
            $this->assertNull(self::ldap()->resolveUserAttributes('alice'));
        });

        $this->assertStringContainsString('"passkey" refused a login: no value for required attribute "mail"', $log);
        $this->assertStringNotContainsString('alice', $log);
    }


    #[DataProvider('missingValues')]
    public function testARequiredAttributeWithoutAValueIsRefused(string $code): void
    {
        $source = self::php('$attributes["cn"] = ["Alice"]; ' . $code, ['cn', 'mail']);

        $this->assertNull($source->resolveUserAttributes('alice'));
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function missingValues(): iterable
    {
        yield 'absent' => [''];
        yield 'empty list' => ['$attributes["mail"] = [];'];
        yield 'empty strings' => ['$attributes["mail"] = ["", ""];'];
        yield 'white space' => ['$attributes["mail"] = [" \t\n"];'];
        yield 'null' => ['$attributes["mail"] = null;'];
        yield 'list of null' => ['$attributes["mail"] = [null];'];
        yield 'other types' => ['$attributes["mail"] = [false, ["a@example.org"], new \stdClass()];'];
        yield 'no attributes at all' => ['$state["Attributes"] = null;'];
    }


    public function testOneNonEmptyValueIsEnough(): void
    {
        $attributes = self::php('$attributes["mail"] = ["", "a@example.org"];')->resolveUserAttributes('alice');

        $this->assertSame(['', 'a@example.org'], $attributes['mail'] ?? null);
    }


    #[DataProvider('uidChanges')]
    public function testTheUidIsAlwaysTheOneOfThePasskey(string $code): void
    {
        $source = self::php('$attributes["mail"] = ["m"]; ' . $code, ['mail', 'uid']);

        $this->assertSame(['alice'], $source->resolveUserAttributes('alice')['uid'] ?? null);
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function uidChanges(): iterable
    {
        yield 'replaced' => ['$attributes["uid"] = ["bob"];'];
        yield 'second value' => ['$attributes["uid"] = ["bob", "alice"];'];
        yield 'removed' => ['unset($attributes["uid"]);'];
        yield 'not a list' => ['$attributes["uid"] = "bob";'];
    }


    public function testTheUidGoesInTheConfiguredAttribute(): void
    {
        Configuration::setPreLoadedConfig(
            Configuration::loadFromArray(['uid_attribute' => 'login']),
            'module_ucomfa.php',
        );

        $attributes = self::php('$attributes["mail"] = $attributes["login"]; $attributes["login"][] = "bob";')
            ->resolveUserAttributes('alice');

        $this->assertSame(['login' => ['alice'], 'mail' => ['alice']], $attributes);
    }


    public function testValuesAreReturnedAsListsOfStrings(): void
    {
        $attributes = self::php(
            '$attributes = ["mail" => "m", 7 => ["numeric name"], "id" => [5 => 12, 9 => "x", 10 => null],'
            . ' "object" => new \stdClass()];',
        )->resolveUserAttributes('alice');

        $this->assertSame(['mail' => ['m'], 'id' => ['12', 'x'], 'object' => [], 'uid' => ['alice']], $attributes);
    }


    public function testFiltersGetAPassiveStateWithNothingElseOfTheLogin(): void
    {
        self::php(self::class . '::$seenState = $state;')->resolveUserAttributes('alice');

        unset(self::$seenState[ProcessingChain::FILTERS_INDEX]);
        $this->assertSame(['Attributes', 'isPassive', 'ReturnCall'], array_keys(self::$seenState));
        $this->assertSame(['uid' => ['alice']], self::$seenState['Attributes']);
        $this->assertTrue(self::$seenState['isPassive']);
    }


    public function testAFilterThatShowsAPageAnywayCannotCompleteTheLoginLater(): void
    {
        self::php(self::class . '::$seenState = $state; $attributes["mail"] = ["m"];')->resolveUserAttributes('alice');

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('A filter of a Passkey AuthSource cannot show a page');
        ProcessingChain::resumeProcessing(self::$seenState);
    }


    /**
     * @param array<string, bool> $modules
     */
    private function configure(array $modules): void
    {
        Module::$module_info = [];
        $this->loadSspConfig(extra: ['module.enable' => $modules]);
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'ldap' => [
                'ldap:Ldap',
                'connection_string' => 'ldaps://ldap.example.org',
                'connector' => LdapDirectoryStub::class,
                'search.enable' => true,
                'search.base' => ['ou=people,dc=example,dc=org'],
                'search.username' => 'cn=search',
                'search.password' => 's3cret',
            ],
        ]), 'authsources.php');
    }


    private static function ldap(): Passkey
    {
        return self::source([
            'class' => 'ldap:AttributeAddFromLDAP',
            'authsource' => 'ldap',
            'search.filter' => '(&(uid=%uid%)(objectClass=person))',
            'attributes' => ['mail', 'displayName'],
        ]);
    }


    /**
     * @param list<string> $required
     */
    private static function php(string $code, array $required = ['mail']): Passkey
    {
        return self::source(['class' => 'core:PHP', 'code' => $code], $required);
    }


    /**
     * @param array<string, mixed> $filter
     * @param list<string> $required
     */
    private static function source(array $filter, array $required = ['mail']): Passkey
    {
        $info = ['AuthId' => 'passkey'];
        $config = ['authproc' => [10 => $filter], 'required_attributes' => $required];

        return new Passkey($info, $config);
    }
}
