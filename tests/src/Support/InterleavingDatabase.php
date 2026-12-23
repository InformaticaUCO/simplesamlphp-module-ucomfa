<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use Closure;
use PDOStatement;
use ReflectionClass;
use SimpleSAML\Database;

/**
 * Database that runs a hook after its nth read, as if another request wrote at that moment.
 */
final class InterleavingDatabase extends Database
{
    private Database $database;

    private ?Closure $hook = null;

    private int $remaining = 0;


    public static function of(Database $database, int $read, Closure $hook): self
    {
        $self = (new ReflectionClass(self::class))->newInstanceWithoutConstructor();
        $self->database = $database;
        $self->remaining = $read;
        $self->hook = $hook;

        return $self;
    }


    public function hasRun(): bool
    {
        return $this->remaining <= 0;
    }


    public function applyPrefix(string $table): string
    {
        return $this->database->applyPrefix($table);
    }


    public function getDriver(): string
    {
        return $this->database->getDriver();
    }


    /**
     * @param array<mixed> $params
     */
    public function write(string $stmt, array $params = []): int|false
    {
        return $this->database->write($stmt, $params);
    }


    /**
     * @param array<mixed> $params
     */
    public function read(string $stmt, array $params = []): PDOStatement
    {
        return $this->database->read($stmt, $params);
    }


    /**
     * @param array<mixed> $params
     */
    public function readPrimary(string $stmt, array $params = []): PDOStatement
    {
        $result = $this->database->readPrimary($stmt, $params);
        if (--$this->remaining === 0 && $this->hook !== null) {
            ($this->hook)();
        }

        return $result;
    }
}
