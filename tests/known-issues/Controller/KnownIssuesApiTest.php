<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function json_encode;

/** Correct behaviour for known issues A1, B3, C1; each test must fail against the current src. */
final class KnownIssuesApiTest extends MfaTestCase
{
    /** A1: registering a passkey with an existing method requires recent reauth. */
    public function testA1RegisterOptionsWithExistingTotpRequiresRecentReauth(): void
    {
        $services = $this->createServices();
        $session = Session::getSessionFromRequest();
        $services->repository->saveTotp('alice', 'enc');
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new WebAuthnApiController($services, $session, $auth);

        $response = $controller->registerOptions(Request::create('/api', 'POST', server: [
            'HTTP_X_CSRF_TOKEN' => $services->csrf($session)->token('portal'),
        ]));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertNull($session->getData('ucomfa:webauthn_options', 'reg:alice'));
    }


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


    /** C1: an inline login state of an unrelated AuthSource (e.g. admin) must not be accepted. */
    public function testC1PasswordlessOptionsRejectsInlineStateOfNonPasskeySource(): void
    {
        $services = $this->createServices();
        $session = Session::getSessionFromRequest();
        $state = ['Attributes' => [], '\SimpleSAML\Auth\Source.id' => 'admin'];
        $authStateId = State::saveState($state, UserPassBase::STAGEID);
        $controller = new WebAuthnApiController($services, $session);

        $response = $controller->passwordlessOptions(Request::create('/api', 'POST', server: [
            'HTTP_X_CSRF_TOKEN' => $services->csrf($session)->token(PasskeyLoginController::CSRF_SCOPE),
            'CONTENT_TYPE' => 'application/json',
        ], content: (string) json_encode(['authStateId' => $authStateId])));

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
    }
}
