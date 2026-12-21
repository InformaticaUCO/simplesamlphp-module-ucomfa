<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Repository;

use SimpleSAML\Module\ucomfa\Model\RateLimitState;
use SimpleSAML\Module\ucomfa\Model\RecoveryCodeRecord;
use SimpleSAML\Module\ucomfa\Model\TotpRecord;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function array_map;
use function gmdate;

final class MfaRepositorySecurityTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    public function testEveryOperationCreatesTheSchemaOnAFreshDatabase(): void
    {
        $this->assertSame(0, $this->freshRepo()->countWebAuthnCredentials('alice'));
        $this->assertSame([], $this->freshRepo()->listWebAuthnCredentials('alice'));
        $this->assertNull($this->freshRepo()->findWebAuthnCredentialById('x'));
        $this->assertFalse($this->freshRepo()->deleteWebAuthnCredential(1, 'alice'));
        $this->assertSame(0, $this->freshRepo()->deleteAllWebAuthnCredentials('alice'));
        $this->assertNull($this->freshRepo()->getTotp('alice'));
        $this->assertFalse($this->freshRepo()->deleteTotp('alice'));
        $this->assertSame(0, $this->freshRepo()->countUnusedRecoveryCodes('alice'));
        $this->assertSame([], $this->freshRepo()->listUnusedRecoveryCodes('alice'));
        $this->assertFalse($this->freshRepo()->markRecoveryCodeUsed(1));
        $this->assertSame(0, $this->freshRepo()->deleteAllRecoveryCodes('alice'));
        $this->assertNull($this->freshRepo()->findValidTrustedDevice('alice', 'h', self::NOW));
        $this->assertSame([], $this->freshRepo()->listActiveTrustedDevices('alice', self::NOW));
        $this->assertFalse($this->freshRepo()->deleteTrustedDevice(1, 'alice'));
        $this->assertSame(0, $this->freshRepo()->deleteAllTrustedDevices('alice'));
        $this->assertSame([], $this->freshRepo()->queryAuditLog());
        $this->assertNull($this->freshRepo()->getRateLimit('k'));

        $this->freshRepo()->saveTotp('alice', 'enc', self::NOW);
        $this->freshRepo()->updateTotpTimestep('alice', 1, self::NOW);
        $this->freshRepo()->replaceRecoveryCodes('alice', ['h'], self::NOW);
        $this->freshRepo()->insertTrustedDevice('alice', 'h', null, null, self::NOW + 10, self::NOW);
        $this->freshRepo()->rotateTrustedDeviceToken(1, 'h2', self::NOW + 10, null, self::NOW);
        $this->freshRepo()->insertAuditLog('a', 'b', 'x', null, null, self::NOW);
        $this->freshRepo()->saveRateLimit(new RateLimitState('k', 1, self::NOW, null));
        $this->freshRepo()->deleteRateLimit('k');
        $this->freshRepo()->insertWebAuthnCredential('a', 'c', 'r', 0, null, null, false, false, 'l', self::NOW);
        $this->freshRepo()->updateWebAuthnUsage(1, 'r', 1, false, self::NOW);
        $this->freshRepo()->revokeAllForUser('alice');
    }


    public function testWebAuthnCredentialsAreScopedToTheirOwnerAndKeepFlags(): void
    {
        $repo = $this->repo();
        $this->addCredential($repo, 'alice', 'cred-a', true, false);
        $this->addCredential($repo, 'alice', 'cred-a2', false, true);
        $this->addCredential($repo, 'bob', 'cred-b', true, true);

        $this->assertSame(2, $repo->countWebAuthnCredentials('alice'));
        $this->assertSame(1, $repo->countWebAuthnCredentials('bob'));
        $this->assertCount(2, $repo->listWebAuthnCredentials('alice'));

        $a = $repo->findWebAuthnCredentialById('cred-a');
        $a2 = $repo->findWebAuthnCredentialById('cred-a2');
        $this->assertNotNull($a);
        $this->assertNotNull($a2);
        $this->assertTrue($a->backupEligible);
        $this->assertFalse($a->backupState);
        $this->assertFalse($a2->backupEligible);
        $this->assertTrue($a2->backupState);
        $this->assertSame('alice', $a->uid);

        $repo->updateWebAuthnUsage($a->id, '{}', 9, false, self::NOW + 5);
        $repo->updateWebAuthnUsage($a2->id, '{}', 9, true, self::NOW + 5);
        $this->assertFalse($this->credential($repo, 'cred-a')->backupState);
        $this->assertTrue($this->credential($repo, 'cred-a2')->backupState);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 5), $this->credential($repo, 'cred-a')->lastUsedAt);
    }


    public function testDeletingACredentialRequiresTheOwningUser(): void
    {
        $repo = $this->repo();
        $this->addCredential($repo, 'alice', 'cred-a', false, false);
        $id = $this->credential($repo, 'cred-a')->id;

        $this->assertFalse($repo->deleteWebAuthnCredential($id, 'bob'));
        $this->assertNotNull($repo->findWebAuthnCredentialById('cred-a'));
        $this->assertTrue($repo->deleteWebAuthnCredential($id, 'alice'));
        $this->assertNull($repo->findWebAuthnCredentialById('cred-a'));
        $this->assertFalse($repo->deleteWebAuthnCredential($id, 'alice'));
    }


    public function testBulkDeletesAreScopedToTheUserAndReturnTheAffectedCount(): void
    {
        $repo = $this->repo();
        $this->addCredential($repo, 'alice', 'c1', false, false);
        $this->addCredential($repo, 'alice', 'c2', false, false);
        $this->addCredential($repo, 'bob', 'c3', false, false);
        $repo->replaceRecoveryCodes('alice', ['h1', 'h2', 'h3'], self::NOW);
        $repo->replaceRecoveryCodes('bob', ['h4'], self::NOW);
        $repo->insertTrustedDevice('alice', 't1', null, null, self::NOW + 100, self::NOW);
        $repo->insertTrustedDevice('alice', 't2', null, null, self::NOW + 100, self::NOW);
        $repo->insertTrustedDevice('bob', 't3', null, null, self::NOW + 100, self::NOW);

        $this->assertSame(2, $repo->deleteAllWebAuthnCredentials('alice'));
        $this->assertSame(3, $repo->deleteAllRecoveryCodes('alice'));
        $this->assertSame(2, $repo->deleteAllTrustedDevices('alice'));

        $this->assertSame(1, $repo->countWebAuthnCredentials('bob'));
        $this->assertSame(1, $repo->countUnusedRecoveryCodes('bob'));
        $this->assertCount(1, $repo->listActiveTrustedDevices('bob', self::NOW));
        $this->assertSame(0, $repo->deleteAllWebAuthnCredentials('alice'));
    }


    public function testRevokeAllForUserLeavesOtherUsersUntouched(): void
    {
        $repo = $this->repo();
        foreach (['alice', 'bob'] as $uid) {
            $this->addCredential($repo, $uid, 'c-' . $uid, false, false);
            $repo->saveTotp($uid, 'enc-' . $uid, self::NOW);
            $repo->replaceRecoveryCodes($uid, ['h'], self::NOW);
            $repo->insertTrustedDevice($uid, 't-' . $uid, null, null, self::NOW + 100, self::NOW);
        }

        $repo->revokeAllForUser('alice');

        $this->assertFalse($repo->hasAnyMethod('alice'));
        $this->assertSame(0, $repo->countUnusedRecoveryCodes('alice'));
        $this->assertSame([], $repo->listActiveTrustedDevices('alice', self::NOW));
        $this->assertTrue($repo->hasAnyMethod('bob'));
        $this->assertNotNull($repo->getTotp('bob'));
        $this->assertSame(1, $repo->countUnusedRecoveryCodes('bob'));
        $this->assertCount(1, $repo->listActiveTrustedDevices('bob', self::NOW));
    }


    public function testTotpDeletionReportsWhetherAnythingWasRemoved(): void
    {
        $repo = $this->repo();
        $repo->saveTotp('alice', 'enc', self::NOW);

        $this->assertFalse($repo->deleteTotp('bob'));
        $this->assertNotNull($repo->getTotp('alice'));
        $this->assertTrue($repo->deleteTotp('alice'));
        $this->assertFalse($repo->deleteTotp('alice'));
        $this->assertNull($repo->getTotp('alice'));
    }


    public function testTotpTimestepOnlyMovesForwardAndResetsOnReEnrollment(): void
    {
        $repo = $this->repo();
        $repo->saveTotp('alice', 'enc-1', self::NOW);
        $this->assertNull($this->totp($repo, 'alice')->lastTimestep);

        $repo->updateTotpTimestep('alice', 100, self::NOW + 1);
        $this->assertSame(100, $this->totp($repo, 'alice')->lastTimestep);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 1), $this->totp($repo, 'alice')->lastUsedAt);

        $repo->updateTotpTimestep('alice', 100, self::NOW + 2);
        $repo->updateTotpTimestep('alice', 99, self::NOW + 3);
        $this->assertSame(100, $this->totp($repo, 'alice')->lastTimestep);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 1), $this->totp($repo, 'alice')->lastUsedAt);

        $repo->updateTotpTimestep('bob', 500, self::NOW);
        $this->assertSame(100, $this->totp($repo, 'alice')->lastTimestep);

        $repo->saveTotp('alice', 'enc-2', self::NOW + 10);
        $totp = $this->totp($repo, 'alice');
        $this->assertSame('enc-2', $totp->secretEncrypted);
        $this->assertNull($totp->lastTimestep);
        $this->assertNull($totp->lastUsedAt);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW), $totp->createdAt);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 10), $totp->updatedAt);
    }


    public function testReplacingRecoveryCodesDropsOldOnesOfThatUserOnly(): void
    {
        $repo = $this->repo();
        $repo->replaceRecoveryCodes('alice', ['old1', 'old2'], self::NOW);
        $repo->replaceRecoveryCodes('bob', ['bob1'], self::NOW);

        $repo->replaceRecoveryCodes('alice', ['new1'], self::NOW + 1);

        $alice = $repo->listUnusedRecoveryCodes('alice');
        $this->assertCount(1, $alice);
        $this->assertSame('new1', $alice[0]->codeHash);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 1), $alice[0]->createdAt);
        $this->assertSame('bob1', $repo->listUnusedRecoveryCodes('bob')[0]->codeHash);
    }


    public function testRecoveryCodeCanBeMarkedUsedOnlyOnceAndStopsBeingListed(): void
    {
        $repo = $this->repo();
        $repo->replaceRecoveryCodes('alice', ['h1', 'h2'], self::NOW);
        $ids = array_map(static fn (RecoveryCodeRecord $r): int => $r->id, $repo->listUnusedRecoveryCodes('alice'));

        $this->assertTrue($repo->markRecoveryCodeUsed($ids[0], self::NOW + 5));
        $this->assertFalse($repo->markRecoveryCodeUsed($ids[0], self::NOW + 6));
        $this->assertFalse($repo->markRecoveryCodeUsed(999999, self::NOW));
        $this->assertSame(1, $repo->countUnusedRecoveryCodes('alice'));
        $this->assertSame([$ids[1]], array_map(static fn (RecoveryCodeRecord $r): int => $r->id, $repo->listUnusedRecoveryCodes('alice')));
    }


    public function testTrustedDeviceLookupIsBoundToUserTokenAndExpiry(): void
    {
        $repo = $this->repo();
        $repo->insertTrustedDevice('alice', 'tok-a', 'Chrome', '192.0.2.1', self::NOW + 100, self::NOW);
        $repo->insertTrustedDevice('bob', 'tok-b', null, null, self::NOW + 100, self::NOW + 1);

        $device = $repo->findValidTrustedDevice('alice', 'tok-a', self::NOW + 99);
        $this->assertNotNull($device);
        $this->assertSame('Chrome', $device->deviceLabel);
        $this->assertSame('192.0.2.1', $device->ipAddress);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 100), $device->expiresAt);
        $this->assertNull($repo->findValidTrustedDevice('alice', 'tok-a', self::NOW + 100));
        $this->assertNull($repo->findValidTrustedDevice('alice', 'tok-b', self::NOW));
        $this->assertNull($repo->findValidTrustedDevice('bob', 'tok-a', self::NOW));
        $this->assertCount(1, $repo->listActiveTrustedDevices('alice', self::NOW + 99));
        $this->assertCount(0, $repo->listActiveTrustedDevices('alice', self::NOW + 100));
    }


    public function testTrustedDeviceDeletionRequiresTheOwningUser(): void
    {
        $repo = $this->repo();
        $repo->insertTrustedDevice('alice', 'tok-a', null, null, self::NOW + 100, self::NOW);
        $id = $repo->listActiveTrustedDevices('alice', self::NOW)[0]->id;

        $this->assertFalse($repo->deleteTrustedDevice($id, 'bob'));
        $this->assertCount(1, $repo->listActiveTrustedDevices('alice', self::NOW));
        $this->assertTrue($repo->deleteTrustedDevice($id, 'alice'));
        $this->assertFalse($repo->deleteTrustedDevice($id, 'alice'));
    }


    public function testRotationReplacesTheTokenOfThatDeviceOnly(): void
    {
        $repo = $this->repo();
        $repo->insertTrustedDevice('alice', 'tok-1', null, null, self::NOW + 100, self::NOW);
        $repo->insertTrustedDevice('alice', 'tok-2', null, null, self::NOW + 100, self::NOW);
        $first = $repo->findValidTrustedDevice('alice', 'tok-1', self::NOW);
        $this->assertNotNull($first);

        $repo->rotateTrustedDeviceToken($first->id, 'tok-1b', self::NOW + 500, '203.0.113.9', self::NOW + 10);

        $this->assertNull($repo->findValidTrustedDevice('alice', 'tok-1', self::NOW + 11));
        $rotated = $repo->findValidTrustedDevice('alice', 'tok-1b', self::NOW + 11);
        $this->assertNotNull($rotated);
        $this->assertSame('203.0.113.9', $rotated->ipAddress);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 500), $rotated->expiresAt);
        $this->assertSame(gmdate('Y-m-d H:i:s', self::NOW + 10), $rotated->lastUsedAt);
        $this->assertNotNull($repo->findValidTrustedDevice('alice', 'tok-2', self::NOW + 11));
    }


    public function testAuditLogFiltersCombineAndDefaultLimitIsOneHundred(): void
    {
        $repo = $this->repo();
        $repo->insertAuditLog('admin1', 'alice', 'admin_reset_all', 'why', '192.0.2.1', self::NOW);
        $repo->insertAuditLog('admin2', 'alice', 'admin_reset_totp', null, null, self::NOW + 1);
        $repo->insertAuditLog('admin1', 'bob', 'admin_reset_all', 'x', '192.0.2.1', self::NOW + 2);

        $this->assertCount(3, $repo->queryAuditLog());
        $this->assertCount(2, $repo->queryAuditLog(targetUid: 'alice'));
        $this->assertCount(2, $repo->queryAuditLog(actorUid: 'admin1'));
        $this->assertCount(2, $repo->queryAuditLog(action: 'admin_reset_all'));
        $this->assertCount(1, $repo->queryAuditLog(targetUid: 'alice', actorUid: 'admin1'));
        $this->assertCount(1, $repo->queryAuditLog(targetUid: 'alice', action: 'admin_reset_totp'));
        $this->assertCount(0, $repo->queryAuditLog(targetUid: 'bob', actorUid: 'admin2'));
        $this->assertCount(3, $repo->queryAuditLog(targetUid: '', actorUid: '', action: ''));

        $entries = $repo->queryAuditLog();
        $this->assertSame('bob', $entries[0]->targetUid);
        $alice = $repo->queryAuditLog(targetUid: 'alice');
        $this->assertSame('admin_reset_totp', $alice[0]->action);
        $this->assertNull($alice[0]->ipAddress);
        $this->assertNull($alice[0]->reason);
        $this->assertSame('why', $alice[1]->reason);
        $this->assertSame('192.0.2.1', $alice[1]->ipAddress);
        $this->assertSame('admin_reset_totp', $repo->queryAuditLog(targetUid: 'alice', limit: 1)[0]->action);

        for ($i = 0; $i < 105; $i++) {
            $repo->insertAuditLog('a', 't', 'x', null, null, self::NOW + 10 + $i);
        }
        $this->assertCount(100, $repo->queryAuditLog());
        $this->assertCount(100, $repo->queryAuditLog(limit: 0));
        $this->assertCount(100, $repo->queryAuditLog(limit: -5));
        $this->assertCount(3, $repo->queryAuditLog(limit: 3));
        $this->assertCount(1, $repo->queryAuditLog(limit: 1));
    }


    public function testRateLimitStateRoundTripsIncludingLockAndUpdates(): void
    {
        $repo = $this->repo();
        $repo->saveRateLimit(new RateLimitState('k', 2, self::NOW, null));
        $this->assertNull($repo->getRateLimit('k')?->lockedUntil);

        $repo->saveRateLimit(new RateLimitState('k', 5, self::NOW + 1, self::NOW + 900));
        $state = $repo->getRateLimit('k');
        $this->assertNotNull($state);
        $this->assertSame(5, $state->attempts);
        $this->assertSame(self::NOW + 1, $state->windowStartedAt);
        $this->assertSame(self::NOW + 900, $state->lockedUntil);

        $repo->saveRateLimit(new RateLimitState('k', 1, self::NOW + 2, null));
        $this->assertNull($repo->getRateLimit('k')?->lockedUntil);

        $repo->saveRateLimit(new RateLimitState('other', 3, self::NOW, self::NOW + 50));
        $repo->deleteRateLimit('k');
        $this->assertNull($repo->getRateLimit('k'));
        $this->assertSame(self::NOW + 50, $repo->getRateLimit('other')?->lockedUntil);
    }


    private function credential(MfaRepository $repo, string $credentialId): WebAuthnCredential
    {
        $credential = $repo->findWebAuthnCredentialById($credentialId);
        $this->assertNotNull($credential);

        return $credential;
    }


    private function totp(MfaRepository $repo, string $uid): TotpRecord
    {
        $record = $repo->getTotp($uid);
        $this->assertNotNull($record);

        return $record;
    }


    private function repo(): MfaRepository
    {
        return $this->createServices()->repository;
    }


    private function freshRepo(): MfaRepository
    {
        return $this->createServices(sspConfig: $this->loadSspConfig())->repository;
    }


    private function addCredential(
        MfaRepository $repo,
        string $uid,
        string $credentialId,
        bool $eligible,
        bool $state,
    ): void {
        $repo->insertWebAuthnCredential(
            $uid,
            $credentialId,
            '{}',
            1,
            null,
            null,
            $eligible,
            $state,
            'label',
            self::NOW,
        );
    }
}
