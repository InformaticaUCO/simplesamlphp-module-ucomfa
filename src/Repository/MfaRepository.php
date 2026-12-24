<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Repository;

use PDO;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Model\AuditEntry;
use SimpleSAML\Module\ucomfa\Model\TotpRecord;
use SimpleSAML\Module\ucomfa\Model\TrustedDevice;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;

use function array_map;
use function gmdate;
use function hash;
use function implode;
use function in_array;
use function is_array;
use function is_int;
use function is_numeric;
use function is_string;

/**
 * Portable PDO repository backed by SimpleSAML\Database (MySQL/MariaDB, PostgreSQL, SQLite).
 */
final class MfaRepository
{
    public function __construct(
        private readonly Database $db,
        private readonly SchemaMigrator $migrator,
    ) {
    }


    private function table(string $name): string
    {
        $this->migrator->ensureSchema($this->db);

        return $this->db->applyPrefix($name);
    }


    public function hasAnyMethod(string $uid): bool
    {
        return $this->hasMethod($uid, AllowedMethods::all());
    }


    /**
     * Whether $uid has a Passkey or a TOTP that is in $allowed.
     */
    public function hasMethod(string $uid, AllowedMethods $allowed): bool
    {
        return ($allowed->allows(MfaMethod::Passkey) && $this->listWebAuthnCredentials($uid) !== [])
            || ($allowed->allows(MfaMethod::Totp) && $this->getTotp($uid) !== null);
    }


    /**
     * Ids that change when a method is replaced, but not when it is used.
     *
     * @return list<string>
     */
    public function methodIds(string $uid): array
    {
        $ids = [];
        foreach ($this->listWebAuthnCredentials($uid) as $credential) {
            $ids[] = self::passkeyMethodId($credential);
        }
        $totp = $this->getTotp($uid);
        if ($totp !== null) {
            // Not createdAt: saveTotp() keeps it when it replaces the key
            $ids[] = 'totp:' . hash('sha256', $totp->secretEncrypted);
        }

        return $ids;
    }


    /** The id of $credential in methodIds(). */
    public static function passkeyMethodId(WebAuthnCredential $credential): string
    {
        return 'passkey:' . $credential->id . ':' . $credential->createdAt;
    }


    /**
     * @return list<int>
     */
    public function trustedDeviceIds(string $uid, ?int $now = null): array
    {
        return array_map(
            static fn (TrustedDevice $device): int => $device->id,
            $this->listActiveTrustedDevices($uid, $now),
        );
    }


    /**
     * Whether $uid still has every method in $methodIds, a list from methodIds() kept in the session.
     */
    public function stillHasMethods(string $uid, mixed $methodIds): bool
    {
        return self::containsAll($this->methodIds($uid), $methodIds);
    }


    /**
     * Whether every device in $deviceIds, a list from trustedDeviceIds() kept in the session, is still trusted.
     */
    public function stillTrustsDevices(string $uid, mixed $deviceIds, ?int $now = null): bool
    {
        return self::containsAll($this->trustedDeviceIds($uid, $now), $deviceIds);
    }


    /**
     * @param list<int|string> $current
     */
    private static function containsAll(array $current, mixed $stored): bool
    {
        if (!is_array($stored)) {
            return false;
        }
        foreach ($stored as $id) {
            if (!in_array($id, $current, true)) {
                return false;
            }
        }

        return true;
    }


    /**
     * @return list<\SimpleSAML\Module\ucomfa\Model\WebAuthnCredential>
     */
    public function listWebAuthnCredentials(string $uid): array
    {
        $table = $this->table('mfa_webauthn_credentials');
        $stmt = $this->db->readPrimary(
            "SELECT id, uid, public_key_record, label, last_used_at, created_at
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
        $table = $this->table('mfa_webauthn_credentials');
        $stmt = $this->db->readPrimary(
            "SELECT id, uid, public_key_record, label, last_used_at, created_at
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
        string $label,
        ?int $now = null,
    ): void {
        $this->deleteLeftoversIfNoMethod($uid);
        $table = $this->table('mfa_webauthn_credentials');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "INSERT INTO {$table}
             (uid, credential_id, public_key_record, label, created_at)
             VALUES (:uid, :credential_id, :public_key_record, :label, :created_at)",
            [
                'uid' => $uid,
                'credential_id' => $credentialId,
                'public_key_record' => $publicKeyRecord,
                'label' => $label,
                'created_at' => $createdAt,
            ],
        );
    }


    public function updateWebAuthnUsage(int $id, string $publicKeyRecord, ?int $now = null): void
    {
        $table = $this->table('mfa_webauthn_credentials');
        $lastUsedAt = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "UPDATE {$table}
             SET public_key_record = :public_key_record,
                 last_used_at = :last_used_at
             WHERE id = :id",
            [
                'public_key_record' => $publicKeyRecord,
                'last_used_at' => $lastUsedAt,
                'id' => [$id, PDO::PARAM_INT],
            ],
        );
    }


    public function deleteWebAuthnCredential(int $id, string $uid): bool
    {
        $table = $this->table('mfa_webauthn_credentials');
        $deleted = (int) $this->db->write(
            "DELETE FROM {$table} WHERE id = :id AND uid = :uid",
            [
                'id' => [$id, PDO::PARAM_INT],
                'uid' => $uid,
            ],
        );

        return $this->afterMethodRemoval($uid, $deleted) > 0;
    }


    public function deleteAllWebAuthnCredentials(string $uid): int
    {
        $table = $this->table('mfa_webauthn_credentials');
        $deleted = (int) $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return $this->afterMethodRemoval($uid, $deleted);
    }


    public function getTotp(string $uid): ?TotpRecord
    {
        $table = $this->table('mfa_totp');
        $stmt = $this->db->readPrimary(
            "SELECT secret_encrypted, last_timestep, last_used_at, created_at
             FROM {$table}
             WHERE uid = :uid",
            ['uid' => $uid],
        );
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }

        return new TotpRecord(
            secretEncrypted: self::str($row['secret_encrypted']),
            lastTimestep: $row['last_timestep'] !== null ? (int) self::num($row['last_timestep']) : null,
            lastUsedAt: self::nullableStr($row['last_used_at']),
            createdAt: self::str($row['created_at']),
        );
    }


    /**
     * Whether $uid had a TOTP to replace; otherwise it stores nothing.
     */
    public function replaceTotp(string $uid, string $secretEncrypted): bool
    {
        $this->deleteAllTrustedDevices($uid);

        return (int) $this->db->write(
            "UPDATE {$this->table('mfa_totp')}
             SET secret_encrypted = :secret_encrypted,
                 last_timestep = NULL,
                 last_used_at = NULL
             WHERE uid = :uid",
            [
                'secret_encrypted' => $secretEncrypted,
                'uid' => $uid,
            ],
        ) > 0;
    }


    public function saveTotp(string $uid, string $secretEncrypted, ?int $now = null): void
    {
        $this->deleteLeftoversIfNoMethod($uid);
        $table = $this->table('mfa_totp');
        $ts = gmdate('Y-m-d H:i:s', $now ?? time());

        if ($this->getTotp($uid) !== null) {
            $this->replaceTotp($uid, $secretEncrypted);
            return;
        }

        $this->db->write(
            "INSERT INTO {$table} (uid, secret_encrypted, created_at)
             VALUES (:uid, :secret_encrypted, :created_at)",
            [
                'uid' => $uid,
                'secret_encrypted' => $secretEncrypted,
                'created_at' => $ts,
            ],
        );
    }


    /**
     * Stores the step of an accepted code; false when it, or a later one, was already used.
     */
    public function updateTotpTimestep(string $uid, int $timestep, ?int $now = null): bool
    {
        $table = $this->table('mfa_totp');
        $ts = gmdate('Y-m-d H:i:s', $now ?? time());

        return $this->db->write(
            "UPDATE {$table}
             SET last_timestep = :last_timestep,
                 last_used_at = :last_used_at
             WHERE uid = :uid
               AND (last_timestep IS NULL OR last_timestep < :check_timestep)",
            [
                'last_timestep' => [$timestep, PDO::PARAM_INT],
                'last_used_at' => $ts,
                'uid' => $uid,
                'check_timestep' => [$timestep, PDO::PARAM_INT],
            ],
        ) === 1;
    }


    public function deleteTotp(string $uid): bool
    {
        $table = $this->table('mfa_totp');
        $deleted = (int) $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);

        return $this->afterMethodRemoval($uid, $deleted) > 0;
    }


    /**
     * @param list<string> $codeHashes
     */
    public function replaceRecoveryCodes(string $uid, array $codeHashes, ?int $now = null): void
    {
        $table = $this->table('mfa_recovery_codes');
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
     * @return array<array-key, mixed> Hash of each code, by id
     */
    public function listRecoveryCodes(string $uid): array
    {
        $table = $this->table('mfa_recovery_codes');
        $stmt = $this->db->readPrimary(
            "SELECT id, code_hash FROM {$table} WHERE uid = :uid",
            ['uid' => $uid],
        );

        return $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
    }


    public function countRecoveryCodes(string $uid): int
    {
        $table = $this->table('mfa_recovery_codes');
        $stmt = $this->db->readPrimary(
            "SELECT COUNT(*) FROM {$table} WHERE uid = :uid",
            ['uid' => $uid],
        );
        $count = $stmt->fetchColumn();

        return is_numeric($count) ? (int) $count : 0;
    }


    /**
     * Deletes a code as it is used; false when another request used it first.
     */
    public function consumeRecoveryCode(int $id): bool
    {
        $table = $this->table('mfa_recovery_codes');

        return $this->db->write("DELETE FROM {$table} WHERE id = :id", ['id' => [$id, PDO::PARAM_INT]]) === 1;
    }


    public function deleteAllRecoveryCodes(string $uid): int
    {
        $table = $this->table('mfa_recovery_codes');
        return (int) $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);
    }


    public function insertTrustedDevice(
        string $uid,
        string $tokenHash,
        ?string $deviceLabel,
        ?string $ipAddress,
        int $expiresAtTimestamp,
        MfaMethod $method,
        ?int $now = null,
    ): void {
        $table = $this->table('mfa_trusted_devices');
        $createdAt = gmdate('Y-m-d H:i:s', $now ?? time());
        $expiresAt = gmdate('Y-m-d H:i:s', $expiresAtTimestamp);

        $this->db->write(
            "INSERT INTO {$table}
             (uid, token_hash, device_label, ip_address, expires_at, last_used_at, created_at, method)
             VALUES (:uid, :token_hash, :device_label, :ip_address, :expires_at, :last_used_at, :created_at, :method)",
            [
                'uid' => $uid,
                'token_hash' => $tokenHash,
                'device_label' => $deviceLabel,
                'ip_address' => $ipAddress,
                'expires_at' => $expiresAt,
                'last_used_at' => $createdAt,
                'created_at' => $createdAt,
                'method' => $method->value,
            ],
        );
    }


    public function findValidTrustedDevice(string $uid, string $tokenHash, ?int $now = null): ?TrustedDevice
    {
        $table = $this->table('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());

        $stmt = $this->db->readPrimary(
            "SELECT id, device_label, ip_address, expires_at, created_at, method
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
        ?string $ipAddress,
        ?int $now = null,
    ): void {
        $table = $this->table('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());

        $this->db->write(
            "UPDATE {$table}
             SET token_hash = :token_hash,
                 last_used_at = :last_used_at,
                 ip_address = :ip_address
             WHERE id = :id",
            [
                'token_hash' => $newTokenHash,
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
        $table = $this->table('mfa_trusted_devices');
        $nowStr = gmdate('Y-m-d H:i:s', $now ?? time());

        $stmt = $this->db->readPrimary(
            "SELECT id, device_label, ip_address, expires_at, created_at, method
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
        $table = $this->table('mfa_trusted_devices');
        return $this->db->write(
            "DELETE FROM {$table} WHERE id = :id AND uid = :uid",
            [
                'id' => [$id, PDO::PARAM_INT],
                'uid' => $uid,
            ],
        ) > 0;
    }


    public function deleteAllTrustedDevices(string $uid): int
    {
        $table = $this->table('mfa_trusted_devices');
        return (int) $this->db->write("DELETE FROM {$table} WHERE uid = :uid", ['uid' => $uid]);
    }


    public function deleteExpiredTrustedDevices(int $now): int
    {
        $table = $this->table('mfa_trusted_devices');
        return (int) $this->db->write(
            "DELETE FROM {$table} WHERE expires_at <= :now",
            ['now' => gmdate('Y-m-d H:i:s', $now)],
        );
    }


    public function audit(
        string $actorUid,
        string $targetUid,
        string $action,
        ?string $reason = null,
        ?string $ipAddress = null,
        ?int $now = null,
    ): void {
        $table = $this->table('mfa_audit_log');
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
        $table = $this->table('mfa_audit_log');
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


    public function deleteAuditLogBefore(int $cutoff): int
    {
        $table = $this->table('mfa_audit_log');
        return (int) $this->db->write(
            "DELETE FROM {$table} WHERE created_at < :cutoff",
            ['cutoff' => gmdate('Y-m-d H:i:s', $cutoff)],
        );
    }


    /**
     * Recovery codes and trusted devices only stand in for a method: they go with the last one
     * and must not outlive it into the next first one.
     */
    private function deleteLeftoversIfNoMethod(string $uid): void
    {
        if (!$this->hasAnyMethod($uid)) {
            $this->deleteAllRecoveryCodes($uid);
            $this->deleteAllTrustedDevices($uid);
        }
    }


    /**
     * Trusted devices are not tied to a method: any of them may come from the removed one.
     */
    private function afterMethodRemoval(string $uid, int $deleted): int
    {
        if ($deleted > 0) {
            $this->deleteAllTrustedDevices($uid);
            $this->deleteLeftoversIfNoMethod($uid);
        }

        return $deleted;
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
            publicKeyRecord: self::str($row['public_key_record']),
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
            deviceLabel: self::nullableStr($row['device_label']),
            ipAddress: self::nullableStr($row['ip_address']),
            expiresAt: self::str($row['expires_at']),
            createdAt: self::str($row['created_at']),
            method: self::nullableStr($row['method']),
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


    private static function num(mixed $value): int|float
    {
        return is_numeric($value) ? $value + 0 : 0;
    }
}
