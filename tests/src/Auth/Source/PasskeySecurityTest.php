<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use SimpleSAML\Error\Error;
use SimpleSAML\Module\ldap\ConnectorInterface;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\Ldap\Entry;

final class PasskeySecurityTest extends MfaTestCase
{
    /** @var list<array{base: array<mixed>, filter: string, options: array<mixed>, allowMissing: bool}> */
    private array $searches = [];

    /** @var list<array{0: ?string, 1: ?string}> */
    private array $binds = [];


    public function testUsernameIsEscapedSoLdapFilterInjectionIsImpossible(): void
    {
        $source = $this->source(['search.attributes' => ['uid', 'mail']]);

        $source->resolveUserAttributes('*)(uid=*))(|(uid=*');

        $this->assertSame(
            '(|(uid=\2a\29\28uid=\2a\29\29\28|\28uid=\2a)(mail=\2a\29\28uid=\2a\29\29\28|\28uid=\2a))',
            $this->searches[0]['filter'],
        );
    }


    public function testPlainUsernameBuildsOrFilterOverEverySearchAttribute(): void
    {
        $source = $this->source(['search.attributes' => ['uid', '', 'mail']]);

        $source->resolveUserAttributes('alice');

        $this->assertSame('(|(uid=alice)(mail=alice))', $this->searches[0]['filter']);
    }


    public function testDefaultSearchAttributeIsUid(): void
    {
        $this->source([])->resolveUserAttributes('alice');

        $this->assertSame('(|(uid=alice))', $this->searches[0]['filter']);
    }


    public function testConfiguredSearchFilterRestrictsTheMatch(): void
    {
        $filter = '(!(schacuserstatus=PERM_IdpLogin:off))';
        $this->source(['search.filter' => $filter])->resolveUserAttributes('alice');
        $this->source(['search.filter' => ''])->resolveUserAttributes('bob');
        $this->source(['search.filter' => null])->resolveUserAttributes('carol');

        $this->assertSame('(&(|(uid=alice))' . $filter . ')', $this->searches[0]['filter']);
        $this->assertSame('(|(uid=bob))', $this->searches[1]['filter']);
        $this->assertSame('(|(uid=carol))', $this->searches[2]['filter']);
    }


    public function testSearchUsesConfiguredBaseScopeTimeoutAndAttributes(): void
    {
        $this->source([
            'search.scope' => 'one',
            'timeout' => 7,
            'attributes' => ['uid', 'mail'],
        ])->resolveUserAttributes('alice');

        $search = $this->searches[0];
        $this->assertSame(['ou=people,dc=example,dc=org'], $search['base']);
        $this->assertSame(['scope' => 'one', 'timeout' => 7, 'filter' => ['uid', 'mail']], $search['options']);
        $this->assertTrue($search['allowMissing']);
    }


    public function testSearchDefaultsAreSubtreeThreeSecondsAllAttributes(): void
    {
        $this->source([])->resolveUserAttributes('alice');

        $this->assertSame(['scope' => 'sub', 'timeout' => 3, 'filter' => ['*']], $this->searches[0]['options']);
    }


    public function testNonArrayAttributesConfigFallsBackToAllAttributes(): void
    {
        $this->source(['attributes' => 'uid'])->resolveUserAttributes('alice');

        $this->assertSame(['*'], $this->searches[0]['options']['filter']);
    }


    public function testServiceAccountCredentialsAreUsedToBind(): void
    {
        $this->source(['search.username' => 'cn=svc', 'search.password' => 's3cret'])->resolveUserAttributes('alice');

        $this->assertSame([['cn=svc', 's3cret']], $this->binds);
    }


    public function testFailedBindDeniesLoginWithoutSearching(): void
    {
        $connector = $this->createStub(ConnectorInterface::class);
        $connector->method('bind')->willThrowException(new Error('GENERIC'));
        $connector->method('search')->willReturnCallback(function (): Entry {
            $this->fail('Search must not run after a failed bind');
        });
        $source = $this->build(['search.base' => ['ou=p']]);
        $source->setTestDoubles(connector: $connector);

        $this->assertNull($source->resolveUserAttributes('alice'));
    }


    public function testUnknownUserYieldsNull(): void
    {
        $connector = $this->createStub(ConnectorInterface::class);
        $connector->method('search')->willReturn(null);
        $source = $this->build(['search.base' => ['ou=p']]);
        $source->setTestDoubles(connector: $connector);

        $this->assertNull($source->resolveUserAttributes('ghost'));
    }


    public function testBinaryAttributesAreBase64EncodedOnlyWhenListed(): void
    {
        $source = $this->source(['attributes.binary' => ['jpegPhoto', 'absent']], [
            'uid' => ['alice'],
            'jpegPhoto' => ["\x00\x01"],
            'mail' => ["\x02"],
        ]);

        $attrs = $source->resolveUserAttributes('alice');

        $this->assertSame(['AAE='], $attrs['jpegPhoto'] ?? null);
        $this->assertSame(["\x02"], $attrs['mail'] ?? null);
        $this->assertArrayNotHasKey('absent', $attrs);
    }


    public function testStaticUsersAreReindexedAndWrapScalars(): void
    {
        $info = ['AuthId' => 'passkey'];
        $cfg = ['static_users' => ['alice' => [
            0 => 'ignored-numeric-key',
            'uid' => [5 => 'alice', 9 => 'a2'],
            'mail' => 'alice@example.org',
        ]]];
        $source = new Passkey($info, $cfg);

        $this->assertSame(
            ['uid' => ['alice', 'a2'], 'mail' => ['alice@example.org']],
            $source->resolveUserAttributes('alice'),
        );
    }


    /**
     * @param array<string, mixed> $extra
     * @param array<string, list<string>> $entryAttrs
     */
    private function source(array $extra, array $entryAttrs = ['uid' => ['alice']]): Passkey
    {
        $connector = $this->createStub(ConnectorInterface::class);
        $connector->method('bind')->willReturnCallback(function (?string $u, ?string $p): void {
            $this->binds[] = [$u, $p];
        });
        $connector->method('search')->willReturnCallback(
            function (array $base, string $filter, array $options, bool $allowMissing) use ($entryAttrs): Entry {
                $this->searches[] = ['base' => $base, 'filter' => $filter, 'options' => $options, 'allowMissing' => $allowMissing];

                return new Entry('uid=alice,ou=people,dc=example,dc=org', $entryAttrs);
            },
        );
        $source = $this->build($extra + ['search.base' => ['ou=people,dc=example,dc=org']]);
        $source->setTestDoubles(connector: $connector);

        return $source;
    }


    /**
     * @param array<string, mixed> $cfg
     */
    private function build(array $cfg): Passkey
    {
        $this->loadSspConfig();
        $info = ['AuthId' => 'passkey'];
        $cfg += ['connection_string' => 'ldaps://ldap.example.org'];

        return new Passkey($info, $cfg);
    }
}
