<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Repository;

use Exception;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Service\RateLimitService;

use function array_push;
use function is_numeric;
use function preg_match;
use function usleep;

/**
 * Versioned schema of the module for MySQL/MariaDB, PostgreSQL, and SQLite.
 */
final class SchemaMigrator
{
    public const int VERSION = 2;

    private const int WAIT_TENTHS = 30;

    /** A table or the version row; in PostgreSQL, also a type */
    private const string ALREADY_EXISTS = '/already exists|SQLSTATE\[(42S01|23000|42P07|42710|23505)\]/';


    private bool $checked = false;


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     */
    public function __construct(
        private readonly array $connection,
    ) {
    }


    /**
     * Migrates on the first use if the schema is missing or outdated; afterwards, does nothing.
     */
    public function ensureSchema(Database $db): void
    {
        if (!$this->checked && self::currentVersion($db) < self::VERSION) {
            $this->migrate($db);
        }
        $this->checked = true;
    }


    /**
     * @return int The version the schema was at before
     */
    public function migrate(Database $db): int
    {
        $from = self::currentVersion($db);
        $steps = [1 => $this->version1(...), 2 => self::version2(...)];
        try {
            foreach ($steps as $version => $step) {
                if ($from < $version) {
                    $step($db);
                    self::recordVersion($db, $version);
                }
            }
        } catch (Exception $e) {
            // Another request may have created the same table first: it goes on, and this one waits for it
            if (preg_match(self::ALREADY_EXISTS, $e->getMessage()) !== 1 || !self::isMigratedByAnother($db)) {
                throw $e;
            }
        }

        return $from;
    }


    private static function isMigratedByAnother(Database $db): bool
    {
        for ($i = 0; $i < self::WAIT_TENTHS; $i++) {
            if (self::currentVersion($db) >= self::VERSION) {
                return true;
            }
            usleep(100_000);
        }

        return false;
    }


    public static function currentVersion(Database $db): int
    {
        try {
            $version = $db->readPrimary('SELECT MAX(version) FROM ' . $db->applyPrefix('mfa_schema_version'))
                ->fetchColumn();
        } catch (Exception) {
            return 0;
        }

        return is_numeric($version) ? (int) $version : 0;
    }


    private function version1(Database $db): void
    {
        foreach (self::statementsForDriver($db->getDriver(), $db->applyPrefix(...)) as $sql) {
            $db->write($sql);
        }

        $cache = $db->applyPrefix('mfa_rate_limit_cache');
        if (!self::tableExists($db, $cache)) {
            RateLimitService::cacheAdapter($this->connection, $cache)->createTable();
        }
        $locks = $db->applyPrefix('mfa_rate_limit_locks');
        if (!self::tableExists($db, $locks)) {
            RateLimitService::lockStore($this->connection, $locks)->createTable();
        }
    }


    /** Which method was verified when the device was trusted; null in the devices from before. */
    private static function version2(Database $db): void
    {
        $table = $db->applyPrefix('mfa_trusted_devices');
        if (self::tableExists($db, $table, 'method')) {
            return;
        }
        try {
            $db->write("ALTER TABLE {$table} ADD COLUMN method VARCHAR(20) NULL");
        } catch (Exception $e) {
            // Another request may have added it since
            if (!self::tableExists($db, $table, 'method')) {
                throw $e;
            }
        }
    }


    /** @phpstan-impure */
    private static function tableExists(Database $db, string $table, string $withColumn = '1'): bool
    {
        try {
            $db->readPrimary("SELECT {$withColumn} FROM {$table} WHERE 1 = 0");
        } catch (Exception) {
            return false;
        }

        return true;
    }


    private static function recordVersion(Database $db, int $version): void
    {
        $table = $db->applyPrefix('mfa_schema_version');
        $params = ['version' => [$version, PDO::PARAM_INT]];
        try {
            $db->write("INSERT INTO {$table} (version) VALUES (:version)", $params);
        } catch (Exception $e) {
            if (preg_match(self::ALREADY_EXISTS, $e->getMessage()) !== 1) {
                throw $e;
            }
        }
        // Afterwards and only the lower ones: a slower request must not take the version back
        $db->write("DELETE FROM {$table} WHERE version < :version", $params);
    }


    /**
     * @param callable(string): string $p
     * @return list<string>
     */
    public static function statementsForDriver(string $driver, callable $p): array
    {
        [$id, $date, $options] = match ($driver) {
            'mysql' => [
                'BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY',
                'DATETIME',
                ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin',
            ],
            'pgsql' => ['BIGSERIAL PRIMARY KEY', 'TIMESTAMP', ''],
            'sqlite' => ['INTEGER PRIMARY KEY AUTOINCREMENT', 'TEXT', ''],
            default => throw new RuntimeException('Unsupported PDO driver for ucomfa: ' . $driver),
        };
        $tables = [
            'mfa_schema_version' => ['version INTEGER NOT NULL PRIMARY KEY', []],
            'mfa_webauthn_credentials' => ["
                id {$id},
                uid VARCHAR(128) NOT NULL,
                credential_id VARCHAR(512) NOT NULL UNIQUE,
                public_key_record TEXT NOT NULL,
                label VARCHAR(100) NOT NULL,
                last_used_at {$date} NULL,
                created_at {$date} NOT NULL", ['idx_mfa_webauthn_uid' => 'uid']],
            'mfa_totp' => ["
                uid VARCHAR(128) PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep BIGINT NULL,
                last_used_at {$date} NULL,
                created_at {$date} NOT NULL", []],
            'mfa_recovery_codes' => ["
                id {$id},
                uid VARCHAR(128) NOT NULL,
                code_hash VARCHAR(255) NOT NULL,
                created_at {$date} NOT NULL", ['idx_mfa_recovery_uid' => 'uid']],
            'mfa_trusted_devices' => ["
                id {$id},
                uid VARCHAR(128) NOT NULL,
                token_hash CHAR(64) NOT NULL UNIQUE,
                device_label VARCHAR(160) NULL,
                ip_address VARCHAR(45) NULL,
                expires_at {$date} NOT NULL,
                last_used_at {$date} NULL,
                created_at {$date} NOT NULL", ['idx_mfa_trusted_uid_exp' => 'uid, expires_at']],
            'mfa_audit_log' => ["
                id {$id},
                actor_uid VARCHAR(128) NOT NULL,
                target_uid VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                reason TEXT NULL,
                ip_address VARCHAR(45) NULL,
                created_at {$date} NOT NULL", [
                'idx_mfa_audit_target' => 'target_uid, created_at',
                'idx_mfa_audit_actor' => 'actor_uid, created_at',
                'idx_mfa_audit_created' => 'created_at',
            ]],
        ];

        $statements = [];
        foreach ($tables as $table => [$columns, $indexes]) {
            $after = [];
            foreach ($indexes as $index => $on) {
                // MySQL has no CREATE INDEX IF NOT EXISTS; the others have no INDEX inside CREATE TABLE
                if ($driver === 'mysql') {
                    $columns .= ", INDEX {$index} ({$on})";
                } else {
                    $after[] = "CREATE INDEX IF NOT EXISTS {$p($index)} ON {$p($table)} ({$on})";
                }
            }
            $statements[] = "CREATE TABLE IF NOT EXISTS {$p($table)} ({$columns}){$options}";
            array_push($statements, ...$after);
        }

        return $statements;
    }
}
