<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Repository;

use RuntimeException;
use SimpleSAML\Database;

use function spl_object_id;

/**
 * Idempotent DDL schema migrator for MySQL/MariaDB, PostgreSQL, and SQLite.
 */
final class SchemaMigrator
{
    /** @var array<int, true> */
    private static array $migratedInstances = [];


    public function ensureSchema(Database $db): void
    {
        $id = spl_object_id($db);
        if (isset(self::$migratedInstances[$id])) {
            return;
        }

        $driver = $db->getDriver();
        $statements = self::statementsForDriver(
            $driver,
            static fn (string $name): string => $db->applyPrefix($name),
        );

        foreach ($statements as $sql) {
            $db->write($sql);
        }

        self::$migratedInstances[$id] = true;
    }


    public static function resetCache(): void
    {
        self::$migratedInstances = [];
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
        $rate = $p('mfa_rate_limits');

        return [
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
                last_used_at TIMESTAMP NULL DEFAULT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_credential_id (credential_id(255)),
                INDEX idx_webauthn_uid (uid)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid VARCHAR(128) PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep BIGINT NULL DEFAULT NULL,
                last_used_at TIMESTAMP NULL DEFAULT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                code_hash VARCHAR(255) NOT NULL,
                used_at TIMESTAMP NULL DEFAULT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_recovery_uid (uid, used_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            "CREATE TABLE IF NOT EXISTS {$trusted} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                token_hash CHAR(64) NOT NULL,
                device_label VARCHAR(160) NULL,
                ip_address VARCHAR(45) NULL,
                expires_at TIMESTAMP NOT NULL,
                last_used_at TIMESTAMP NULL DEFAULT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_token_hash (token_hash),
                INDEX idx_trusted_uid_exp (uid, expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            "CREATE TABLE IF NOT EXISTS {$audit} (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                actor_uid VARCHAR(128) NOT NULL,
                target_uid VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                reason VARCHAR(255) NULL,
                ip_address VARCHAR(45) NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_audit_target (target_uid, created_at),
                INDEX idx_audit_actor (actor_uid, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

            "CREATE TABLE IF NOT EXISTS {$rate} (
                bucket_key VARCHAR(255) PRIMARY KEY,
                attempts INT NOT NULL DEFAULT 0,
                window_started_at BIGINT NOT NULL,
                locked_until BIGINT NULL DEFAULT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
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
        $rate = $p('mfa_rate_limits');

        return [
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
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_credential_id')} ON {$webauthn} (credential_id)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_webauthn_uid')} ON {$webauthn} (uid)",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid VARCHAR(128) PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep BIGINT NULL,
                last_used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id BIGSERIAL PRIMARY KEY,
                uid VARCHAR(128) NOT NULL,
                code_hash VARCHAR(255) NOT NULL,
                used_at TIMESTAMP NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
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
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_token_hash')} ON {$trusted} (token_hash)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_trusted_uid_exp')} ON {$trusted} (uid, expires_at)",

            "CREATE TABLE IF NOT EXISTS {$audit} (
                id BIGSERIAL PRIMARY KEY,
                actor_uid VARCHAR(128) NOT NULL,
                target_uid VARCHAR(128) NOT NULL,
                action VARCHAR(64) NOT NULL,
                reason VARCHAR(255) NULL,
                ip_address VARCHAR(45) NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_target')} ON {$audit} (target_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_actor')} ON {$audit} (actor_uid, created_at)",

            "CREATE TABLE IF NOT EXISTS {$rate} (
                bucket_key VARCHAR(255) PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                window_started_at BIGINT NOT NULL,
                locked_until BIGINT NULL
            )",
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
        $rate = $p('mfa_rate_limits');

        return [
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
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS {$p('uk_mfa_credential_id')} ON {$webauthn} (credential_id)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_webauthn_uid')} ON {$webauthn} (uid)",

            "CREATE TABLE IF NOT EXISTS {$totp} (
                uid TEXT PRIMARY KEY,
                secret_encrypted TEXT NOT NULL,
                last_timestep INTEGER NULL,
                last_used_at TEXT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",

            "CREATE TABLE IF NOT EXISTS {$recovery} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                used_at TEXT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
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
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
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
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_target')} ON {$audit} (target_uid, created_at)",
            "CREATE INDEX IF NOT EXISTS {$p('idx_mfa_audit_actor')} ON {$audit} (actor_uid, created_at)",

            "CREATE TABLE IF NOT EXISTS {$rate} (
                bucket_key TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                window_started_at INTEGER NOT NULL,
                locked_until INTEGER NULL
            )",
        ];
    }
}
