<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use BadMethodCallException;
use SimpleSAML\Error;
use SimpleSAML\Module\ldap\Connector\LdapHelpers;
use SimpleSAML\Module\ldap\ConnectorInterface;
use Symfony\Component\Ldap\Adapter\AdapterInterface;
use Symfony\Component\Ldap\Entry;

use function array_map;

/**
 * An LDAP server for the `connector` option of an ldap:Ldap AuthSource. It answers the exact filters it knows.
 */
final class LdapDirectoryStub implements ConnectorInterface
{
    use LdapHelpers;


    /** @var array<string, list<array<string, list<string>>>> Attributes of the entries that match each filter */
    public static array $entries = [];

    public static bool $refuseBind = false;

    /** @var list<array{0: ?string, 1: ?string}> */
    public static array $binds = [];

    /** @var list<array{base: array<mixed>, filter: string}> */
    public static array $searches = [];


    public function __construct(public readonly string $connectionString)
    {
    }


    public static function reset(): void
    {
        self::$entries = [];
        self::$refuseBind = false;
        self::$binds = [];
        self::$searches = [];
    }


    public function bind(?string $username, #[\SensitiveParameter] ?string $password): void
    {
        self::$binds[] = [$username, $password];
        if (self::$refuseBind) {
            throw new Error\Exception('Cannot bind to ' . $this->connectionString);
        }
    }


    public function saslBind(
        ?string $username,
        #[\SensitiveParameter]
        ?string $password,
        ?string $mech,
        ?string $realm,
        ?string $authcId,
        ?string $authzId,
        ?string $props,
    ): void {
        throw new BadMethodCallException();
    }


    public function whoami(): string
    {
        throw new BadMethodCallException();
    }


    /**
     * @param array<mixed> $searchBase
     * @param array<mixed> $options
     */
    public function search(array $searchBase, string $filter, array $options, bool $allowMissing): ?Entry
    {
        throw new BadMethodCallException();
    }


    /**
     * @param array<mixed> $searchBase
     * @param array<mixed> $options
     * @return list<\Symfony\Component\Ldap\Entry>
     */
    public function searchForMultiple(array $searchBase, string $filter, array $options, bool $allowMissing): array
    {
        self::$searches[] = ['base' => $searchBase, 'filter' => $filter];

        return array_map(
            static fn (array $attributes): Entry => new Entry('uid=x,ou=people', $attributes),
            self::$entries[$filter] ?? [],
        );
    }


    public function getAdapter(): AdapterInterface
    {
        throw new BadMethodCallException();
    }
}
