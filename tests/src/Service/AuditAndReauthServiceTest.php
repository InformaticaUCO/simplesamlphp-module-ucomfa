<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class AuditAndReauthServiceTest extends MfaTestCase
{
    public function testAuditLogAndReauthWindow(): void
    {
        $services = $this->createServices();
        $session = Session::getSessionFromRequest();
        $reauth = $services->reauth($session);

        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), 1700000000));
        $reauth->markVerified('alice', MfaMethod::Totp, 1700000000);
        $this->assertTrue($reauth->isRecentlyVerified('alice', AllowedMethods::all(), 1700000599));
        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), 1700000601));

        $reauth->clear('alice');
        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), 1700000010));

        $services->repository->audit('admin1', 'alice', 'admin_reset_all', 'Lost phone', '127.0.0.1', 1700000000);
        $entries = $services->repository->queryAuditLog(targetUid: 'alice', actorUid: 'admin1');
        $this->assertCount(1, $entries);
        $this->assertSame('admin_reset_all', $entries[0]->action);
    }
}
