<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use RuntimeException;
use SimpleSAML\Error;
use SimpleSAML\Module\core\Auth\UserPassBase;

/**
 * A password AuthSource with the password "secret", which records what it is asked for.
 */
final class PasswordStub extends UserPassBase
{
    /** @var list<array{string, string}> */
    public static array $attempts = [];

    /** @var list<string> */
    public static array $logouts = [];


    /**
     * @param array<mixed> $info
     * @param array<mixed> $config
     */
    public function __construct(array $info, array $config)
    {
        parent::__construct($info, $config);
        if (isset($config['forced']) && \is_string($config['forced'])) {
            $this->setForcedUsername($config['forced']);
        }
    }


    public static function reset(): void
    {
        self::$attempts = [];
        self::$logouts = [];
    }


    /**
     * @return array<string, list<string>>
     */
    protected function login(string $username, #[\SensitiveParameter] string $password): array
    {
        self::$attempts[] = [$username, $password];
        if ($password === 'broken') {
            throw new RuntimeException('directory down');
        }
        if ($password === 'expired') {
            throw new PasswordExpired();
        }
        if ($password !== 'secret') {
            throw new Error\Error(Error\ErrorCodes::WRONGUSERPASS);
        }

        return ['uid' => [$username], 'from' => [$this->authId]];
    }


    /**
     * @param array<mixed> &$state
     */
    public function logout(array &$state): void
    {
        self::$logouts[] = $this->authId;
    }
}
