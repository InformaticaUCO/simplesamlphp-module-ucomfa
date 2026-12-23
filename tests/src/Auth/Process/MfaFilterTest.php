<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class MfaFilterTest extends MfaTestCase
{
    public function testOptInUserWithoutMfaPassesThrough(): void
    {
        $services = $this->createServices();
        /** @var string|null $redirected */
        $redirected = null;
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirected): void {
                $redirected = $url;
            },
        );

        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);

        $this->assertNull($redirected);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
    }


    public function testOptInUserWithEnrolledTotpRedirectsToVerify(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        /** @var string|null $redirected */
        $redirected = null;

        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirected): void {
                $redirected = $url;
            },
        );

        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);

        $this->assertNotNull($redirected);
        $this->assertStringContainsString('module.php/ucomfa/verify?StateId=', $redirected);
        $this->assertFalse($state[MfaFilter::STATE_ENROLLMENT_REQUIRED]);
    }


    public function testRequiredAttributesAndRefedsMfaTriggerChallengeEvenWithoutEnrolledMethods(): void
    {
        $mfaConfig = $this->defaultMfaConfig(
            enforcementMode: MfaConfig::MODE_OPT_IN,
            requiredAttributes: ['eduPersonAffiliation' => ['staff']],
            honorRefedsMfa: true,
        );
        $services = $this->createServices($mfaConfig);

        /** @var string|null $redirected */
        $redirected = null;
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirected): void {
                $redirected = $url;
            },
        );

        // Staff user without MFA -> enrollment required
        $staffState = ['Attributes' => ['uid' => ['bob'], 'eduPersonAffiliation' => ['staff']]];
        $filter->process($staffState);
        $this->assertNotNull($redirected);
        $this->assertTrue($staffState[MfaFilter::STATE_ENROLLMENT_REQUIRED]);

        // Student requesting REFEDS MFA -> enrollment required
        /** @var string|null $redirected */
        $redirected = null;
        $refedsState = [
            'Attributes' => ['uid' => ['carol'], 'eduPersonAffiliation' => ['student']],
            'saml:RequestedAuthnContext' => [
                'AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT],
            ],
        ];
        $filter->process($refedsState);
        $this->assertNotNull($redirected);
        $this->assertTrue($refedsState[MfaFilter::STATE_ENROLLMENT_REQUIRED]);
    }


    public function testSkipAuthSourcesAndTrustedDeviceBypassChallenge(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');

        // 1. Skip auth source (e.g. eid-cert or passkey)
        /** @var string|null $redirected */
        $redirected = null;
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirected): void {
                $redirected = $url;
            },
        );

        $skipState = [
            'Attributes' => ['uid' => ['alice']],
            'Source' => ['auth' => 'passkey'],
        ];
        $filter->process($skipState);
        $this->assertNull($redirected);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $skipState['saml:AuthnContextClassRef']);

        // 2. Trusted device cookie
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        self::assertNotNull($cookie);
        $trustedReq = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: $trustedReq,
            redirectHandler: static function (string $url) use (&$redirected): void {
                $redirected = $url;
            },
        );

        $trustedState = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($trustedState);
        $this->assertNull($redirected);
        $this->assertTrue($trustedState[MfaFilter::STATE_COMPLETED]);
    }
}
