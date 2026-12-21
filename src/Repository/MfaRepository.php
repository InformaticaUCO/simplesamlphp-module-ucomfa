<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Repository;

use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Model\AuditEntry;
use SimpleSAML\Module\ucomfa\Model\RateLimitState;
use SimpleSAML\Module\ucomfa\Model\RecoveryCodeRecord;
use SimpleSAML\Module\ucomfa\Model\TotpRecord;
use SimpleSAML\Module\ucomfa\Model\TrustedDevice;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;

use function gmdate;
use function implode;
use function is_array;
use function is_int;
use function is_numeric;
use function is_resource;
use function is_string;
use function stream_get_contents;

/**
 * Portable PDO repository backed by SimpleSAML\Database (MySQL/MariaDB, PostgreSQL, SQLite).
 */
final class MfaRepository
{
    public function __construct(
        private readonly Database $db,
        private readonly SchemaMigrator $migrator = new SchemaMigrator(),
    ) {
    }


    public function ensureSchema(): void
    {
        $this->migrator->ensureSchema($this->db);
    }


    public function hasAnyMethod(string $uid): bool
    {
        return $this->countWebAuthnCredentials($uid) > 0 || $this->getTotp($uid) !== null;
    }


    public function countWebAuthnCredentials(string $uid): int
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $stmt = $this->db->readPrimary("SELECT COUNT(*) FROM {$table} WHERE uid = :uid", ['uid' => $uid]);
        $count = $stmt->fetchColumn();

        return is_numeric($count) ? (int) $count : 0;
    }


    /**
     * @return list<\SimpleSAML\Module\ucomfa\Model\WebAuthnCredential>
     */
    public function listWebAuthnCredentials(string $uid): array
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $stmt = $this->db->readPrimary(
            "SELECT id, uid, credential_id, public_key_record, sign_count, aaguid, transports,
                    backup_eligible, backup_state, label, last_used_at, created_at
             FROM {$table}
             WHERE uid = :uid
             ORDER BY created_at DESC, id DESC",
            ['uid' => $uid],
        );

        $rows = [];
        while (is_array($row = $stmt->fetch(PDO::FETCH_ASSOC))) {
            $rows[] = $this->hydrateWebAuthn($row);
        }

        return $rows;
    }


    public function findWebAuthnCredentialById(string $credentialId): ?WebAuthnCredential
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $stmt = $this->db->readPrimary(
            "SELECT id, uid, credential_id, public_key_record, sign_count, aaguid, transports,
                    backup_eligible, backup_state, label, last_used_at, created_at
             FROM {$table}
             WHERE credential_id = :credential_id",
            ['credential_id' => $credentialId],
        );
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $this->hydrateWebAuthn($row) : null;
    }


    public function insertWebAuthnCredential(
        string $uid,
        string $credentialId,
        string $publicKeyRecord,
        int $signCount,
        ?string $aaguid,
        ?string $transports,
        bool $backupEligible,
        bool $backupState,
        string $label,
        ?int $now = null,
    ): void {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "INSERT INTO {$table}
             (uid, credential_id, public_key_record, sign_count, aaguid, transports,
              backup_eligible, backup_state, label, created_at)
             VALUES (:uid, :credential_id, :public_key_record, :sign_count, :aaguid, :transports,
                     :backup_eligible, :backup_state, :label, :created_at)",
            [
                'uid' => $uid,
                'credential_id' => $credentialId,
                'public_key_record' => $publicKeyRecord,
                'sign_count' => [$signCount, PDO::PARAM_INT],
                'aaguid' => $aaguid,
                'transports' => $transports,
                'backup_eligible' => [$backupEligible ? 1 : 0, PDO::PARAM_INT],
                'backup_state' => [$backupState ? 1 : 0, PDO::PARAM_INT],
                'label' => $label,
                'created_at' => $createdAt,
            ],
        );
    }


    public function updateWebAuthnUsage(
        int $id,
        string $publicKeyRecord,
        int $signCount,
        bool $backupState,
        ?int $now = null,
    ): void {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $lastUsedAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "UPDATE {$table}
             SET public_key_record = :public_key_record,
                 sign_count = :sign_count,
                 backup_state = :backup_state,
                 last_used_at = :last_used_at
             WHERE id = :id",
            [
                'public_key_record' => $publicKeyRecord,
                'sign_count' => [$signCount, PDO::PARAM_INT],
                'backup_state' => [$backupState ? 1 : 0, PDO::PARAM_INT],
                'last_used_at' => $lastUsedAt,
                'id' => [$id, PDO::PARAM_INT],
            ],
        );
    }


    public function deleteWebAuthnCredential(int $id, string $uid): bool
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $affected = $this->db->write(
            "DELETE FROM {$table} WHERE id = :id AND uid = :uid",
            [
                'id' => [$id, PDO::PARAM_INT],
                'uid' => $uid,
            ],
        );

        return is_int($affected) && $affected > 0;
    }


    public function deleteAllWebAuthnCredentials(string $uid): int
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_webauthn_credentials');
        $affected = $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return is_int($affected) ? $affected : 0;
    }


    public function getTotp(string $uid): ?TotpRecord
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_totp');
        $stmt = $this->db->readPrimary(
            "SELECT uid, secret_encrypted, last_timestep, last_used_at, created_at, updated_at
             FROM {$table}
             WHERE uid = :uid",
            ['uid' => $uid],
        );
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }

        return new TotpRecord(
            uid: self::str($row['uid']),
            secretEncrypted: self::str($row['secret_encrypted']),
            lastTimestep: $row['last_timestep'] !== null ? (int) self::num($row['last_timestep']) : null,
            lastUsedAt: self::nullableStr($row['last_used_at']),
            createdAt: self::str($row['created_at']),
            updatedAt: self::str($row['updated_at']),
        );
    }


    public function saveTotp(string $uid, string $secretEncrypted, ?int $now = null): void
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_totp');
        $ts = gmdate('Y-m-d H:i:s', $now ?? time());

        if ($this->getTotp($uid) !== null) {
            $this->db->write(
                "UPDATE {$table}
                 SET secret_encrypted = :secret_encrypted,
                     last_timestep = NULL,
                     last_used_at = NULL,
                     updated_at = :updated_at
                 WHERE uid = :uid",
                [
                    'secret_encrypted' => $secretEncrypted,
                    'updated_at' => $ts,
                    'uid' => $uid,
                ],
            );
            return;
        }

        $this->db->write(
            "INSERT INTO {$table} (uid, secret_encrypted, created_at, updated_at)
             VALUES (:uid, :secret_encrypted, :created_at, :updated_at)",
            [
                'uid' => $uid,
                'secret_encrypted' => $secretEncrypted,
                'created_at' => $ts,
                'updated_at' => $ts,
            ],
        );
    }


    public function updateTotpTimestep(string $uid, int $timestep, ?int $now = null): void
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_totp');
        $ts = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "UPDATE {$table}
             SET last_timestep = :last_timestep,
                 last_used_at = :last_used_at,
                 updated_at = :updated_at
             WHERE uid = :uid
               AND (last_timestep IS NULL OR last_timestep < :check_timestep)",
            [
                'last_timestep' => [$timestep, PDO::PARAM_INT],
                'last_used_at' => $ts,
                'updated_at' => $ts,
                'uid' => $uid,
                'check_timestep' => [$timestep, PDO::PARAM_INT],
            ],
        );
    }


    public function deleteTotp(string $uid): bool
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_totp');
        $affected = $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return is_int($affected) && $affected > 0;
    }


    /**
     * @param list<string> $codeHashes
     */
    public function replaceRecoveryCodes(string $uid, array $codeHashes, ?int $now = null): void
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_recovery_codes');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);
        foreach ($codeHashes as $hash) {
            $this->db->write(
                "INSERT INTO {$table} (uid, code_hash, created_at) VALUES (:uid, :code_hash, :created_at)",
                [
                    'uid' => $uid,
                    'code_hash' => $hash,
                    'created_at' => $createdAt,
                ],
            );
        }
    }


    /**
     * @return list<\SimpleSAML\Module\ucomfa\Model\RecoveryCodeRecord>
     */
    public function listUnusedRecoveryCodes(string $uid): array
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_recovery_codes');
        $stmt = $this->db->readPrimary(
            "SELECT id, uid, code_hash, used_at, created_at
             FROM {$table}
             WHERE uid = :uid AND used_at IS NULL
             ORDER BY id ASC",
            ['uid' => $uid],
        );

        $rows = [];
        while (is_array($row = $stmt->fetch(PDO::FETCH_ASSOC))) {
            $rows[] = new RecoveryCodeRecord(
                id: (int) self::num($row['id']),
                uid: self::str($row['uid']),
                codeHash: self::str($row['code_hash']),
                usedAt: self::nullableStr($row['used_at']),
                createdAt: self::str($row['created_at']),
            );
        }

        return $rows;
    }


    public function countUnusedRecoveryCodes(string $uid): int
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_recovery_codes');
        $stmt = $this->db->readPrimary(
            "SELECT COUNT(*) FROM {$table} WHERE uid = :uid AND used_at IS NULL",
            ['uid' => $uid],
        );
        $count = $stmt->fetchColumn();

        return is_numeric($count) ? (int) $count : 0;
    }


    public function markRecoveryCodeUsed(int $id, ?int $now = null): bool
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_recovery_codes');
        $usedAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $affected = $this->db->write(
            "UPDATE {$table} SET used_at = :used_at WHERE id = :id AND used_at IS NULL",
            [
                'used_at' => $usedAt,
                'id' => [$id, PDO::PARAM_INT],
            ],
        );

        return is_int($affected) && $affected > 0;
    }


    public function deleteAllRecoveryCodes(string $uid): int
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_recovery_codes');
        $affected = $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return is_int($affected) ? $affected : 0;
    }


    public function insertTrustedDevice(
        string $uid,
        string $tokenHash,
        ?string $deviceLabel,
        ?string $ipAddress,
        int $expiresAtTimestamp,
        ?int $now = null,
    ): void {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());
        $expiresAt = gmdate('Y-m-d H:i:s', $expiresAtTimestamp);

        $this->db->write(
            "INSERT INTO {$table} (uid, token_hash, device_label, ip_address, expires_at, last_used_at, created_at)
             VALUES (:uid, :token_hash, :device_label, :ip_address, :expires_at, :last_used_at, :created_at)",
            [
                'uid' => $uid,
                'token_hash' => $tokenHash,
                'device_label' => $deviceLabel,
                'ip_address' => $ipAddress,
                'expires_at' => $expiresAt,
                'last_used_at' => $createdAt,
                'created_at' => $createdAt,
            ],
        );
    }


    public function findValidTrustedDevice(string $uid, string $tokenHash, ?int $now = null): ?TrustedDevice
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());

        $stmt = $this->db->readPrimary(
            "SELECT id, uid, token_hash, device_label, ip_address, expires_at, last_used_at, created_at
             FROM {$table}
             WHERE uid = :uid AND token_hash = :token_hash AND expires_at > :now",
            [
                'uid' => $uid,
                'token_hash' => $tokenHash,
                'now' => $nowStr,
            ],
        );
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $this->hydrateTrustedDevice($row) : null;
    }


    public function rotateTrustedDeviceToken(
        int $id,
        string $newTokenHash,
        int $newExpiresAtTimestamp,
        ?string $ipAddress,
        ?int $now = null,
    ): void {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());
        $expiresAt = gmdate('Y-m-d H:i:s', $newExpiresAtTimestamp);

        $this->db->write(
            "UPDATE {$table}
             SET token_hash = :token_hash,
                 expires_at = :expires_at,
                 last_used_at = :last_used_at,
                 ip_address = :ip_address
             WHERE id = :id",
            [
                'token_hash' => $newTokenHash,
                'expires_at' => $expiresAt,
                'last_used_at' => $nowStr,
                'ip_address' => $ipAddress,
                'id' => [$id, PDO::PARAM_INT],
            ],
        );
    }


    /**
     * @return list<\SimpleSAML\Module\ucomfa\Model\TrustedDevice>
     */
    public function listActiveTrustedDevices(string $uid, ?int $now = null): array
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());

        $stmt = $this->db->readPrimary(
            "SELECT id, uid, token_hash, device_label, ip_address, expires_at, last_used_at, created_at
             FROM {$table}
             WHERE uid = :uid AND expires_at > :now
             ORDER BY last_used_at DESC, id DESC",
            [
                'uid' => $uid,
                'now' => $nowStr,
            ],
        );

        $rows = [];
        while (is_array($row = $stmt->fetch(PDO::FETCH_ASSOC))) {
            $rows[] = $this->hydrateTrustedDevice($row);
        }

        return $rows;
    }


    public function deleteTrustedDevice(int $id, string $uid): bool
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $affected = $this->db->write(
            "DELETE FROM {$table} WHERE id = :id AND uid = :uid",
            [
                'id' => [$id, PDO::PARAM_INT],
                'uid' => $uid,
            ],
        );

        return is_int($affected) && $affected > 0;
    }


    public function deleteAllTrustedDevices(string $uid): int
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_trusted_devices');
        $affected = $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return is_int($affected) ? $affected : 0;
    }


    public function insertAuditLog(
        string $actorUid,
        string $targetUid,
        string $action,
        ?string $reason,
        ?string $ipAddress,
        ?int $now = null,
    ): void {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_audit_log');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "INSERT INTO {$table} (actor_uid, target_uid, action, reason, ip_address, created_at)
             VALUES (:actor_uid, :target_uid, :action, :reason, :ip_address, :created_at)",
            [
                'actor_uid' => $actorUid,
                'target_uid' => $targetUid,
                'action' => $action,
                'reason' => $reason,
                'ip_address' => $ipAddress,
                'created_at' => $createdAt,
            ],
        );
    }


    /**
     * @return list<\SimpleSAML\Module\ucomfa\Model\AuditEntry>
     */
    public function queryAuditLog(
        ?string $targetUid = null,
        ?string $actorUid = null,
        ?string $action = null,
        int $limit = 100,
    ): array {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_audit_log');
        $conditions = [];
        $params = [];

        if ($targetUid !== null && $targetUid !== '') {
            $conditions[] = 'target_uid = :target_uid';
            $params['target_uid'] = $targetUid;
        }
        if ($actorUid !== null && $actorUid !== '') {
            $conditions[] = 'actor_uid = :actor_uid';
            $params['actor_uid'] = $actorUid;
        }
        if ($action !== null && $action !== '') {
            $conditions[] = 'action = :action';
            $params['action'] = $action;
        }

        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';
        $safeLimit = $limit > 0 ? $limit : 100;
        $params['limit_rows'] = [$safeLimit, PDO::PARAM_INT];

        $stmt = $this->db->readPrimary(
            "SELECT id, actor_uid, target_uid, action, reason, ip_address, created_at
             FROM {$table}
             {$where}
             ORDER BY created_at DESC, id DESC
             LIMIT :limit_rows",
            $params,
        );

        $rows = [];
        while (is_array($row = $stmt->fetch(PDO::FETCH_ASSOC))) {
            $rows[] = new AuditEntry(
                id: (int) self::num($row['id']),
                actorUid: self::str($row['actor_uid']),
                targetUid: self::str($row['target_uid']),
                action: self::str($row['action']),
                reason: self::nullableStr($row['reason']),
                ipAddress: self::nullableStr($row['ip_address']),
                createdAt: self::str($row['created_at']),
            );
        }

        return $rows;
    }


    public function getRateLimit(string $bucketKey): ?RateLimitState
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_rate_limits');
        $stmt = $this->db->readPrimary(
            "SELECT bucket_key, attempts, window_started_at, locked_until
             FROM {$table}
             WHERE bucket_key = :bucket_key",
            ['bucket_key' => $bucketKey],
        );
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }

        return new RateLimitState(
            bucketKey: self::str($row['bucket_key']),
            attempts: (int) self::num($row['attempts']),
            windowStartedAt: (int) self::num($row['window_started_at']),
            lockedUntil: $row['locked_until'] !== null ? (int) self::num($row['locked_until']) : null,
        );
    }


    public function saveRateLimit(RateLimitState $state): void
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_rate_limits');

        if ($this->getRateLimit($state->bucketKey) !== null) {
            $this->db->write(
                "UPDATE {$table}
                 SET attempts = :attempts,
                     window_started_at = :window_started_at,
                     locked_until = :locked_until
                 WHERE bucket_key = :bucket_key",
                [
                    'attempts' => [$state->attempts, PDO::PARAM_INT],
                    'window_started_at' => [$state->windowStartedAt, PDO::PARAM_INT],
                    'locked_until' => $state->lockedUntil !== null ? [$state->lockedUntil, PDO::PARAM_INT] : null,
                    'bucket_key' => $state->bucketKey,
                ],
            );
            return;
        }

        $this->db->write(
            "INSERT INTO {$table} (bucket_key, attempts, window_started_at, locked_until)
             VALUES (:bucket_key, :attempts, :window_started_at, :locked_until)",
            [
                'bucket_key' => $state->bucketKey,
                'attempts' => [$state->attempts, PDO::PARAM_INT],
                'window_started_at' => [$state->windowStartedAt, PDO::PARAM_INT],
                'locked_until' => $state->lockedUntil !== null ? [$state->lockedUntil, PDO::PARAM_INT] : null,
            ],
        );
    }


    public function deleteRateLimit(string $bucketKey): void
    {
        $this->ensureSchema();
        $table = $this->db->applyPrefix('mfa_rate_limits');
        $this->db->write("DELETE FROM {$table} WHERE bucket_key = :bucket_key", ['bucket_key' => $bucketKey]);
    }


    public function revokeAllForUser(string $uid): void
    {
        $this->deleteAllWebAuthnCredentials($uid);
        $this->deleteTotp($uid);
        $this->deleteAllRecoveryCodes($uid);
        $this->deleteAllTrustedDevices($uid);
    }


    /**
     * @param array<array-key, mixed> $row
     */
    private function hydrateWebAuthn(array $row): WebAuthnCredential
    {
        return new WebAuthnCredential(
            id: (int) self::num($row['id']),
            uid: self::str($row['uid']),
            credentialId: self::blobStr($row['credential_id']),
            publicKeyRecord: self::str($row['public_key_record']),
            signCount: (int) self::num($row['sign_count']),
            aaguid: self::nullableStr($row['aaguid']),
            transports: self::nullableStr($row['transports']),
            backupEligible: ((int) self::num($row['backup_eligible'])) === 1,
            backupState: ((int) self::num($row['backup_state'])) === 1,
            label: self::str($row['label']),
            lastUsedAt: self::nullableStr($row['last_used_at']),
            createdAt: self::str($row['created_at']),
        );
    }


    /**
     * @param array<array-key, mixed> $row
     */
    private function hydrateTrustedDevice(array $row): TrustedDevice
    {
        return new TrustedDevice(
            id: (int) self::num($row['id']),
            uid: self::str($row['uid']),
            tokenHash: self::str($row['token_hash']),
            deviceLabel: self::nullableStr($row['device_label']),
            ipAddress: self::nullableStr($row['ip_address']),
            expiresAt: self::str($row['expires_at']),
            lastUsedAt: self::nullableStr($row['last_used_at']),
            createdAt: self::str($row['created_at']),
        );
    }


    private static function str(mixed $value): string
    {
        return is_string($value) ? $value : (is_int($value) ? (string) $value : '');
    }


    private static function nullableStr(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        $str = self::str($value);

        return $str === '' ? null : $str;
    }


    private static function blobStr(mixed $value): string
    {
        if (is_resource($value)) {
            $contents = stream_get_contents($value);
            return $contents === false ? '' : $contents;
        }

        return self::str($value);
    }


    private static function num(mixed $value): int|float
    {
        return is_numeric($value) ? $value + 0 : 0;
    }
}
