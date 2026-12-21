<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Repository;

use Exception;
use PDO;
use RuntimeException;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Service\RateLimitService;

use function is_numeric;
use function spl_object_id;

/**
 * Versioned schema of the module for MySQL/MariaDB, PostgreSQL, and SQLite.
 */
final class SchemaMigrator
{
    public const int VERSION = 1;


    /** @var array<int, true> */
    private static array $checkedInstances = [];


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     */
    public function __construct(
        private readonly array $connection,
    ) {
    }


    /**
     * Migrates on the first use in the process if the schema is missing or outdated; afterwards, does nothing.
     */
    public function ensureSchema(Database $db): void
    {
        $id = spl_object_id($db);
        if (isset(self::$checkedInstances[$id])) {
            return;
        }

        if (self::currentVersion($db) < self::VERSION) {
            $this->migrate($db);
        }

        self::$checkedInstances[$id] = true;
    }


    /**
     * @return int The version the schema was at before
     */
    public function migrate(Database $db): int
    {
        $from = self::currentVersion($db);
        $steps = [1 => $this->version1(...)];
        foreach ($steps as $version => $step) {
            if ($from < $version) {
                $step($db);
                self::recordVersion($db, $version);
            }
        }

        return $from;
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


    public static function resetCache(): void
    {
        self::$checkedInstances = [];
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


    private static function tableExists(Database $db, string $table): bool
    {
        try {
            $db->readPrimary("SELECT 1 FROM {$table} WHERE 1 = 0");
        } catch (Exception) {
            return false;
        }

        return true;
    }


    private static function recordVersion(Database $db, int $version): void
    {
        $table = $db->applyPrefix('mfa_schema_version');
        $db->write("DELETE FROM {$table}");
        $db->write("INSERT INTO {$table} (version) VALUES (:version)", ['version' => [$version, PDO::PARAM_INT]]);
    }


    /**
     * @param callable(string): string $prefixer
     * @return list<string>
     */
    public static function statementsForDriver(string $driver, callable $prefixer): array
    {
        return match ($driver) {
            'mysql' => self::mysqlStatements($prefixer),
            'pgsql' => self::pgsqlStatements($prefixer),
            'sqlite' => self::sqliteStatements($prefixer),
            default => throw new RuntimeException('Unsupported PDO driver for ucomfa: ' . $driver),
        };
    }


    /**
     * @param callable(string): string $p
     * @return list<string>
     */
    private static function mysqlStatements(callable $p): array
    {
        $webauthn = $p('mfa_webauthn_credentials');
        $totp = $p('mfa_totp');
        $recovery = $p('mfa_recovery_codes');
        $trusted = $p('mfa_trusted_devices');
        $audit = $p('mfa_audit_log');

        return [
            "CREATE TABLE IF NOT EXISTS {$p('mfa_schema_version')} (version INTEGER NOT NULL) ENGINE=InnoDB",

            "CREATE TABLE IF NOT EXISTS {$webauthn} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                credential_id VARBINARY(512) NOT NULL,
                public_key_record TEXT NOT NULL,
                sign_count INT UNSIGNED NOT NULL DEFAULT 0,
                aaguid CHAR(36) NULL,
                transports VARCHAR(255) NULL,
                backup_eligible SMALLINT NOT NULL DEFAULT 0,
                backup_state SMALLINT NOT NULL DEFAULT 0,
                label VARCHAR(100) NOT NULL,
                last_used_at DATETIME NULL DEFAULT NULL,
                created_at DATETIME NOT NULL,
                UNIQUE KEY uk_credential_id (credential_id(255)),
                INDEX idx_webauthn_uid (uid)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid VARCHAR(128) PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep BIGINT NULL DEFAULT NULL,
                last_used_at DATETIME NULL DEFAULT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                code_hash VARCHAR(255) NOT NULL,
                used_at DATETIME NULL DEFAULT NULL,
                created_at DATETIME NOT NULL,
                INDEX idx_recovery_uid (uid, used_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",

            "CREATE TABLE IF NOT EXISTS {$trusted} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                token_hash CHAR(64) NOT NULL,
                device_label VARCHAR(160) NULL,
                ip_address VARCHAR(45) NULL,
                expires_at DATETIME NOT NULL,
                last_used_at DATETIME NULL DEFAULT NULL,
                created_at DATETIME NOT NULL,
                UNIQUE KEY uk_token_hash (token_hash),
                INDEX idx_trusted_uid_exp (uid, expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",

            "CREATE TABLE IF NOT EXISTS {$audit} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                actor_uid VARCHAR(128) NOT NULL,
                target_uid VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                reason TEXT NULL,
                ip_address VARCHAR(45) NULL,
                created_at DATETIME NOT NULL,
                INDEX idx_audit_target (target_uid, created_at),
                INDEX idx_audit_actor (actor_uid, created_at),
                INDEX idx_audit_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        ];
    }


    /**
     * @param callable(string): string $p
     * @return list<string>
     */
    private static function pgsqlStatements(callable $p): array
    {
        $webauthn = $p('mfa_webauthn_credentials');
        $totp = $p('mfa_totp');
        $recovery = $p('mfa_recovery_codes');
        $trusted = $p('mfa_trusted_devices');
        $audit = $p('mfa_audit_log');

        return [
            "CREATE TABLE IF NOT EXISTS {$p('mfa_schema_version')} (version INTEGER NOT NULL)",

            "CREATE TABLE IF NOT EXISTS {$webauthn} (
                id BIGSERIAL PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                credential_id BYTEA NOT NULL,
                public_key_record TEXT NOT NULL,
                sign_count BIGINT NOT NULL DEFAULT 0,
                aaguid CHAR(36) NULL,
                transports VARCHAR(255) NULL,
                backup_eligible SMALLINT NOT NULL DEFAULT 0,
                backup_state SMALLINT NOT NULL DEFAULT 0,
                label VARCHAR(100) NOT NULL,
                last_used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_credential_id')} ON {$webauthn} (credential_id)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_webauthn_uid')} ON {$webauthn} (uid)",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid VARCHAR(128) PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep BIGINT NULL,
                last_used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL,
                updated_at TIMESTAMP NOT NULL
            )",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id BIGSERIAL PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                code_hash VARCHAR(255) NOT NULL,
                used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_recovery_uid')} ON {$recovery} (uid, used_at)",

            "CREATE TABLE IF NOT EXISTS {$trusted} (
                id BIGSERIAL PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                token_hash CHAR(64) NOT NULL,
                device_label VARCHAR(160) NULL,
                ip_address VARCHAR(45) NULL,
                expires_at TIMESTAMP NOT NULL,
                last_used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_token_hash')} ON {$trusted} (token_hash)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_trusted_uid_exp')} ON {$trusted} (uid, expires_at)",

            "CREATE TABLE IF NOT EXISTS {$audit} (
                id BIGSERIAL PRIMARY KEY,
                actor_uid VARCHAR(128) NOT NULL,
                target_uid VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                reason TEXT NULL,
                ip_address VARCHAR(45) NULL,
                created_at TIMESTAMP NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_target')} ON {$audit} (target_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_actor')} ON {$audit} (actor_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_created')} ON {$audit} (created_at)",
        ];
    }


    /**
     * @param callable(string): string $p
     * @return list<string>
     */
    private static function sqliteStatements(callable $p): array
    {
        $webauthn = $p('mfa_webauthn_credentials');
        $totp = $p('mfa_totp');
        $recovery = $p('mfa_recovery_codes');
        $trusted = $p('mfa_trusted_devices');
        $audit = $p('mfa_audit_log');

        return [
            "CREATE TABLE IF NOT EXISTS {$p('mfa_schema_version')} (version INTEGER NOT NULL)",

            "CREATE TABLE IF NOT EXISTS {$webauthn} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT NOT NULL,
                credential_id BLOB NOT NULL,
                public_key_record TEXT NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                aaguid TEXT NULL,
                transports TEXT NULL,
                backup_eligible INTEGER NOT NULL DEFAULT 0,
                backup_state INTEGER NOT NULL DEFAULT 0,
                label TEXT NOT NULL,
                last_used_at TEXT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_credential_id')} ON {$webauthn} (credential_id)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_webauthn_uid')} ON {$webauthn} (uid)",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid TEXT PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep INTEGER NULL,
                last_used_at TEXT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                used_at TEXT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_recovery_uid')} ON {$recovery} (uid, used_at)",

            "CREATE TABLE IF NOT EXISTS {$trusted} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                device_label TEXT NULL,
                ip_address TEXT NULL,
                expires_at TEXT NOT NULL,
                last_used_at TEXT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_token_hash')} ON {$trusted} (token_hash)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_trusted_uid_exp')} ON {$trusted} (uid, expires_at)",

            "CREATE TABLE IF NOT EXISTS {$audit} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_uid TEXT NOT NULL,
                target_uid TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT NULL,
                ip_address TEXT NULL,
                created_at TEXT NOT NULL
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_target')} ON {$audit} (target_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_actor')} ON {$audit} (actor_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_created')} ON {$audit} (created_at)",
        ];
    }
}
