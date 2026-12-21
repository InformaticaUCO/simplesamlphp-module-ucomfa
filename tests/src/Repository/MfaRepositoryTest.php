<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Repository;

use SimpleSAML\Module\ucomfa\Model\RateLimitState;
use SimpleSAML\Module\ucomfa\Repository\SchemaMigrator;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function implode;

final class MfaRepositoryTest extends MfaTestCase
{
    public function testSchemaStatementsSupportMysqlPgsqlAndSqliteWithPrefix(): void
    {
        foreach (['mysql', 'pgsql', 'sqlite'] as $driver) {
            $statements = SchemaMigrator::statementsForDriver(
                $driver,
                static fn (string $t): string => 'ssp_' . $t,
            );
            $joined = implode("\n", $statements);
            $this->assertStringContainsString('ssp_mfa_webauthn_credentials', $joined);
            $this->assertStringContainsString('ssp_mfa_totp', $joined);
            $this->assertStringContainsString('ssp_mfa_recovery_codes', $joined);
            $this->assertStringContainsString('ssp_mfa_trusted_devices', $joined);
            $this->assertStringContainsString('ssp_mfa_audit_log', $joined);
            $this->assertStringContainsString('ssp_mfa_rate_limits', $joined);
        }
    }


    public function testFullCrudLifecycleWithTablePrefix(): void
    {
        $sspConfig = $this->loadSspConfig('en', 'uco_');
        $services = $this->createServices(sspConfig: $sspConfig);
        $repo = $services->repository;

        $this->assertFalse($repo->hasAnyMethod('alice'));

        // WebAuthn CRUD
        $repo->insertWebAuthnCredential(
            uid: 'alice',
            credentialId: 'cred-abc',
            publicKeyRecord: '{"id":"cred-abc"}',
            signCount: 1,
            aaguid: '00000000-0000-0000-0000-000000000000',
            transports: 'internal,hybrid',
            backupEligible: true,
            backupState: true,
            label: 'Alice MacBook',
            now: 1700000000,
        );
        $this->assertTrue($repo->hasAnyMethod('alice'));
        $list = $repo->listWebAuthnCredentials('alice');
        $this->assertCount(1, $list);
        $this->assertSame('Alice MacBook', $list[0]->label);
        $this->assertTrue($list[0]->backupEligible);

        $found = $repo->findWebAuthnCredentialById('cred-abc');
        $this->assertNotNull($found);
        $repo->updateWebAuthnUsage($found->id, '{"id":"cred-abc","c":5}', 5, true, 1700000100);
        $updated = $repo->findWebAuthnCredentialById('cred-abc');
        $this->assertNotNull($updated);
        $this->assertSame(5, $updated->signCount);
        $this->assertNotNull($updated->lastUsedAt);

        // TOTP CRUD
        $repo->saveTotp('alice', 'enc-secret-1', 1700000000);
        $totp = $repo->getTotp('alice');
        $this->assertNotNull($totp);
        $this->assertSame('enc-secret-1', $totp->secretEncrypted);
        $repo->updateTotpTimestep('alice', 56666666, 1700000100);
        $totp2 = $repo->getTotp('alice');
        $this->assertNotNull($totp2);
        $this->assertSame(56666666, $totp2->lastTimestep);

        // Recovery codes
        $repo->replaceRecoveryCodes('alice', ['hash1', 'hash2'], 1700000000);
        $this->assertSame(2, $repo->countUnusedRecoveryCodes('alice'));
        $unused = $repo->listUnusedRecoveryCodes('alice');
        $this->assertTrue($repo->markRecoveryCodeUsed($unused[0]->id, 1700000050));
        $this->assertFalse($repo->markRecoveryCodeUsed($unused[0]->id, 1700000051));
        $this->assertSame(1, $repo->countUnusedRecoveryCodes('alice'));

        // Trusted devices
        $repo->insertTrustedDevice('alice', 'tokhash1', 'Chrome on Linux', '127.0.0.1', 1700100000, 1700000000);
        $dev = $repo->findValidTrustedDevice('alice', 'tokhash1', 1700000010);
        $this->assertNotNull($dev);
        $this->assertNull($repo->findValidTrustedDevice('alice', 'tokhash1', 1700200000));
        $repo->rotateTrustedDeviceToken($dev->id, 'tokhash2', 1700200000, '127.0.0.2', 1700000020);
        $this->assertNull($repo->findValidTrustedDevice('alice', 'tokhash1', 1700000030));
        $this->assertNotNull($repo->findValidTrustedDevice('alice', 'tokhash2', 1700000030));

        // Audit log
        $repo->insertAuditLog('admin1', 'alice', 'admin_reset_totp', 'ID verified', '10.0.0.1', 1700000000);
        $audit = $repo->queryAuditLog(targetUid: 'alice');
        $this->assertCount(1, $audit);
        $this->assertSame('ID verified', $audit[0]->reason);

        // Rate limit
        $repo->saveRateLimit(new RateLimitState('verify:alice', 3, 1700000000, null));
        $rl = $repo->getRateLimit('verify:alice');
        $this->assertNotNull($rl);
        $this->assertSame(3, $rl->attempts);
        $repo->deleteRateLimit('verify:alice');
        $this->assertNull($repo->getRateLimit('verify:alice'));

        // Revoke all
        $repo->revokeAllForUser('alice');
        $this->assertFalse($repo->hasAnyMethod('alice'));
        $this->assertSame(0, $repo->countUnusedRecoveryCodes('alice'));
        $this->assertCount(0, $repo->listActiveTrustedDevices('alice', 1700000030));
    }
}
