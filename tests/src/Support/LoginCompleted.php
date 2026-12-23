<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use Error;

/** Thrown by the handler of a login once it has finished; an Error, so that no catch (Exception) swallows it. */
final class LoginCompleted extends Error
{
    /**
     * @param array<string, mixed> $state
     */
    public function __construct(public readonly array $state)
    {
        parent::__construct('Login completed');
    }


    /**
     * @param array<string, mixed> $state
     */
    public static function handle(array $state): never
    {
        throw new self($state);
    }
}
