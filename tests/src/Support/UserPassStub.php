<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use SimpleSAML\Module\core\Auth\UserPassBase;

/**
 * Accepts any password. exampleauth:UserPass would need its module enabled, which SimpleSAMLphp caches between tests.
 */
final class UserPassStub extends UserPassBase
{
    /**
     * @return array<string, list<string>>
     */
    protected function login(string $username, #[\SensitiveParameter] string $password): array
    {
        return ['uid' => [$username]];
    }
}
