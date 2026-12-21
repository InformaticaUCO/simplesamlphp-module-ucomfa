<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function preg_match;

final class VerifyControllerTest extends MfaTestCase
{
    public function testTotpVerificationRateLimitingAndTrustedCookie(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $secret = $services->totp->generateSecret();
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($secret));

        $state = ['Attributes' => ['uid' => ['alice'], 'mail' => ['alice@example.org']]];
        $resumedState = null;

        $controller = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            resumeHandler: static function (array $s) use (&$resumedState): Response {
                $resumedState = $s;
                return new Response('RESUMED');
            },
        );

        // GET renders TOTP form and CSRF token
        $getResp = $controller->index(new Request(query: ['StateId' => 'st1']));
        $this->assertInstanceOf(Template::class, $getResp);
        $html = $getResp->getContents();
        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m);
        $token = $m[1] ?? self::fail('Missing CSRF token');

        // Wrong code fails with 401
        $badReq = Request::create('/verify', 'POST', [
            'StateId' => 'st1',
            'csrf_token' => $token,
            'method' => 'totp',
            'code' => '000000',
        ]);
        $badResp = $controller->index($badReq);
        $this->assertSame(Response::HTTP_UNAUTHORIZED, $badResp->getStatusCode());

        // Valid code resumes processing, emits REFEDS MFA, and sets trusted device cookie
        $validCode = TOTP::createFromSecret($secret)->now();
        $goodReq = Request::create('/verify', 'POST', [
            'StateId' => 'st1',
            'csrf_token' => $token,
            'method' => 'totp',
            'code' => $validCode,
            'remember_device' => '1',
        ]);
        $goodResp = $controller->index($goodReq);
        $this->assertSame('RESUMED', $goodResp->getContent());
        $this->assertIsArray($resumedState);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $resumedState['saml:AuthnContextClassRef']);
        $this->assertTrue($resumedState[MfaFilter::STATE_COMPLETED]);
        $this->assertNotEmpty($goodResp->headers->getCookies());
    }


    public function testRecoveryCodeVerificationAndRateLimitLockout(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($services->totp->generateSecret()));
        $codes = $services->recoveryCodes->generateForUser('alice');

        $state = ['Attributes' => ['uid' => ['alice']]];
        $resumed = false;

        $controller = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            resumeHandler: static function (array $s) use (&$resumed): Response {
                $resumed = true;
                return new Response('OK');
            },
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st2']));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m);
        $token = $m[1] ?? self::fail('Missing CSRF token');

        // 5 bad attempts trigger 429 on 6th
        for ($i = 0; $i < 5; $i++) {
            $resp = $controller->index(Request::create('/verify', 'POST', [
                'StateId' => 'st2',
                'csrf_token' => $token,
                'method' => 'recovery',
                'code' => 'BAD-CODE',
            ]));
            $this->assertSame(Response::HTTP_UNAUTHORIZED, $resp->getStatusCode());
        }

        $lockedResp = $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st2',
            'csrf_token' => $token,
            'method' => 'recovery',
            'code' => $codes[0],
        ]));
        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $lockedResp->getStatusCode());
        $this->assertFalse($resumed);
    }


    public function testAutoReturnAfterEnrollmentResumesWhenSessionMfaVerified(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $services->repository->saveTotp('alice', 'enc');

        $session = Session::getSessionFromRequest();
        $session->setData(PortalController::SESSION_RETURN_STATE_ID, 'alice', 'st3');
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $this->loginSession($session);
        $services->sessionMark($session)->record($state, 'alice');
        /** @var array<string, mixed>|null $resumedState */
        $resumedState = null;

        $controller = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => $state,
            resumeHandler: static function (array $s) use (&$resumedState): Response {
                $resumedState = $s;

                return new Response('RESUMED');
            },
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st3']));
        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertNull($session->getData(PortalController::SESSION_RETURN_STATE_ID, 'alice'));
        $this->assertIsArray($resumedState);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $resumedState['saml:AuthnContextClassRef'] ?? null);
        $this->assertTrue($resumedState[MfaFilter::STATE_COMPLETED] ?? null);
    }


    public function testSingleMethodSimplifiesTabsAndEnrollmentLinkUsesReturnStateId(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        // 1. Enrollment required: link includes returnStateId= and has no target="_blank"
        $enrollController = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => [
                'Attributes' => ['uid' => ['bob']],
                'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT]],
            ],
            resumeHandler: static fn (array $s): Response => new Response('OK'),
        );

        $enrollResp = $enrollController->index(new Request(query: ['StateId' => 'st4']));
        $this->assertInstanceOf(Template::class, $enrollResp);
        $enrollHtml = $enrollResp->getContents();
        $this->assertStringContainsString('returnStateId=st4', $enrollHtml);
        $this->assertStringNotContainsString('target="_blank"', $enrollHtml);

        // 2. Single method (TOTP + recovery codes): no .ucomfa-tabs bar, shows secondary recovery link & autosubmit
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($services->totp->generateSecret()));
        $services->recoveryCodes->generateForUser('alice');

        $singleController = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => ['Attributes' => ['uid' => ['alice']]],
            resumeHandler: static fn (array $s): Response => new Response('OK'),
        );

        $singleResp = $singleController->index(new Request(query: ['StateId' => 'st5']));
        $this->assertInstanceOf(Template::class, $singleResp);
        $singleHtml = $singleResp->getContents();
        $this->assertStringNotContainsString('class="ucomfa-tabs"', $singleHtml);
        $this->assertStringContainsString('Use a recovery code', $singleHtml);
        $this->assertStringContainsString('data-totp-autosubmit="1"', $singleHtml);
    }


    public function testResumesWithoutRefedsMfaWhenAllMethodsRevokedInOptInMode(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        /** @var array<string, mixed>|null $resumedState */
        $resumedState = null;
        $controller = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => ['Attributes' => ['uid' => ['bob']]],
            resumeHandler: static function (array $s) use (&$resumedState): Response {
                $resumedState = $s;

                return new Response('RESUMED');
            },
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st6']));
        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertIsArray($resumedState);
        $this->assertTrue($resumedState[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertNotSame(MfaConfig::REFEDS_MFA_CONTEXT, $resumedState['saml:AuthnContextClassRef'] ?? null);
    }
}
