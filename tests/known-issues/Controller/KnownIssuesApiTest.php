<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

/** Correct behaviour for known issue B3; must fail against the current src. */
final class KnownIssuesApiTest extends MfaTestCase
{
    /** B3: removing the last method must also delete the recovery codes. */
    public function testB3RevokingLastTotpDeletesRecoveryCodes(): void
    {
        $services = $this->createServices();
        $session = Session::getSessionFromRequest();
        $services->repository->saveTotp('alice', 'enc');
        $services->recoveryCodes->generateForUser('alice');
        $services->reauth($session)->markVerified('alice');
        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new PortalController($this->loadSspConfig(), $services, $session, $auth);

        $controller->revoke(
            Request::create('/x', 'POST', ['csrf_token' => $services->csrf($session)->token('portal')]),
            'totp',
        );

        $this->assertFalse($services->repository->hasAnyMethod('alice'));
        $this->assertSame(0, $services->repository->countUnusedRecoveryCodes('alice'));
    }
}
