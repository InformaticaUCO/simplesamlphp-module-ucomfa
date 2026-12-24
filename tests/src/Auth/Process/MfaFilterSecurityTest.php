<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use ArrayObject;
use ReflectionProperty;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class MfaFilterSecurityTest extends MfaTestCase
{
    /** @var \ArrayObject<int, string> */
    private ArrayObject $redirects;


    protected function setUp(): void
    {
        parent::setUp();
        $this->redirects = new ArrayObject();
    }


    public function testPriorityOverrideIsAppliedAndRemovedFromTheFilterConfig(): void
    {
        $cfg = ['%priority' => 10, 'other' => 'kept'];
        $filter = new MfaFilter($cfg, null);

        $this->assertSame(10, $filter->priority);
        $this->assertSame(['other' => 'kept'], $cfg);
    }


    public function testSkippedAuthSourceIsMarkedCompletedWithoutChallenge(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $filter = $this->filter($services);

        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => 'eid-cert']];
        $filter->process($state);

        $this->assertSame([], $this->redirects->getArrayCopy());
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED]);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef']);
    }


    public function testSkipDecisionUsesAuthId(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $filter = $this->filter($services);

        $viaAuthId = ['Attributes' => ['uid' => ['alice']], 'AuthId' => 'eid-cert'];
        $filter->process($viaAuthId);
        $this->assertTrue($viaAuthId[MfaFilter::STATE_COMPLETED]);
        $this->assertSame([], $this->redirects->getArrayCopy());
    }


    public function testUnlistedOrMalformedSourcesAreNotSkipped(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $session = Session::getSessionFromRequest();
        $session->setData(MultiAuth::SESSION_SOURCE, 'multi', 'eid-cert');
        $this->configurePortalAuthSource();
        $filter = $this->filter($services, $session);

        foreach (
            [
                ['Source' => ['auth' => 'default-sp']],
                ['Source' => ['other' => 'passkey']],
                ['Source' => ['auth' => ['passkey']]],
                ['Source' => 'passkey'],
                ['AuthId' => 'multi'],
                ['AuthId' => ['passkey']],
                [],
            ] as $extra
        ) {
            $this->redirects = new ArrayObject();
            $state = ['Attributes' => ['uid' => ['alice']]] + $extra;
            $filter->process($state);

            $this->assertCount(1, $this->redirects, 'must challenge: ' . \json_encode($extra));
            $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        }
    }


    public function testCompletedStateIsNotChallengedAgain(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $filter = $this->filter($services);

        $state = ['Attributes' => ['uid' => ['alice']], MfaFilter::STATE_COMPLETED => true];
        $filter->process($state);

        $this->assertSame([], $this->redirects->getArrayCopy());
    }


    public function testVerifiedSessionBypassesTheChallengeUnlessAuthenticationIsForced(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $session = Session::getSessionFromRequest();
        $this->loginSession($session);
        $services->sessionMark($session)->record(['Source' => ['auth' => self::IDP_AUTH]], 'alice', MfaMethod::Totp);
        $filter = $this->filter($services, $session);

        $normal = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $filter->process($normal);
        $this->assertTrue($normal[MfaFilter::STATE_COMPLETED]);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $normal['saml:AuthnContextClassRef']);
        $this->assertSame([], $this->redirects->getArrayCopy());

        $forced = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH], 'ForceAuthn' => true];
        $filter->process($forced);
        $this->assertCount(1, $this->redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $forced);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $forced);
    }


    public function testTheGivenSessionIsUsedInsteadOfTheOneOfTheRequest(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $session = Session::getSessionFromRequest();
        $this->loginSession($session);
        $services->sessionMark($session)->record(['Source' => ['auth' => self::IDP_AUTH]], 'alice', MfaMethod::Totp);
        (new ReflectionProperty(Session::class, 'instance'))->setValue(null, null);
        (new ReflectionProperty(Session::class, 'sessions'))->setValue(null, []);
        $this->assertNotSame($session, Session::getSessionFromRequest());

        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $this->filter($services, $session)->process($state);

        $this->assertSame([], $this->redirects->getArrayCopy());
    }


    public function testSessionVerificationOfAnotherUserDoesNotApply(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $session = Session::getSessionFromRequest();
        $this->loginSession($session);
        $services->sessionMark($session)->record(['Source' => ['auth' => self::IDP_AUTH]], 'bob', MfaMethod::Totp);
        $session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', 'yes');
        $filter = $this->filter($services, $session);

        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $filter->process($state);

        $this->assertCount(1, $this->redirects);
    }


    public function testTrustedDeviceBypassRotatesTheTokenWithoutMarkingTheSession(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $session = Session::getSessionFromRequest();
        $this->loginSession($session);
        $request = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $filter = $this->filter($services, $session, $request);

        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $filter->process($state);

        $this->assertSame([], $this->redirects->getArrayCopy());
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED]);
        $this->assertFalse($services->sessionMark($session)->isSatisfiedBy($state, 'alice'));
        $this->assertNull($services->trustedDevices->validateAndRotate('alice', $request, AllowedMethods::all()));
    }


    public function testTrustedDeviceCookieIsIgnoredWhenAuthenticationIsForced(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $session = Session::getSessionFromRequest();
        $this->loginSession($session);
        $request = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $filter = $this->filter($services, $session, $request);

        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH], 'ForceAuthn' => true];
        $filter->process($state);

        $this->assertCount(1, $this->redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        $this->assertNull($session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $tokenHash = hash('sha256', (string) $cookie->getValue());
        $this->assertNotNull($services->repository->findValidTrustedDevice('alice', $tokenHash));
    }


    public function testTrustedDeviceOfAnotherUserDoesNotBypassTheChallenge(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $cookie = $services->trustedDevices->issueDeviceCookie('bob', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $request = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $filter = $this->filter($services, null, $request);

        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);

        $this->assertCount(1, $this->redirects);
    }


    public function testTrustedDeviceIsNotConsultedForUsersWithoutEnrolledMethods(): void
    {
        $mfaConfig = $this->defaultMfaConfig(enforcementMode: MfaConfig::MODE_REQUIRED);
        $services = $this->createServices($mfaConfig);
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $request = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
        $filter = $this->filter($services, null, $request);

        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);

        $this->assertCount(1, $this->redirects);
        $this->assertTrue($state[MfaFilter::STATE_ENROLLMENT_REQUIRED]);
        $tokenHash = hash('sha256', (string) $cookie->getValue());
        $this->assertNotNull($services->repository->findValidTrustedDevice('alice', $tokenHash));
    }


    public function testPolicyDecisionTable(): void
    {
        $refeds = ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT]]];

        $required = new MfaConfig(enforcementMode: MfaConfig::MODE_REQUIRED);
        $this->assertTrue(MfaFilter::policyRequiresMfa([], [], $required));

        $optIn = new MfaConfig();
        $this->assertFalse(MfaFilter::policyRequiresMfa([], [], $optIn));
        $this->assertTrue(MfaFilter::policyRequiresMfa($refeds, [], $optIn));

        $ignoring = new MfaConfig(honorRefedsMfa: false);
        $this->assertFalse(MfaFilter::policyRequiresMfa($refeds, [], $ignoring));

        $byAttribute = new MfaConfig(requiredAttributes: ['role' => ['admin']]);
        $this->assertTrue(MfaFilter::policyRequiresMfa([], ['role' => ['admin']], $byAttribute));
        $this->assertFalse(MfaFilter::policyRequiresMfa([], ['role' => ['user']], $byAttribute));
    }


    public function testRefedsRequestDetection(): void
    {
        $ref = MfaConfig::REFEDS_MFA_CONTEXT;
        $filter = $this->filter($this->createServices());
        $user = ['Attributes' => ['uid' => ['alice']]];

        foreach (
            [
                [],
                ['saml:RequestedAuthnContext' => 'x'],
                ['saml:RequestedAuthnContext' => []],
                ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $ref]],
                ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => ['urn:other', 1, null]]],
            ] as $extra
        ) {
            $state = $user + $extra;
            $filter->process($state);

            $this->assertSame([], $this->redirects->getArrayCopy(), 'no MFA: ' . \json_encode($extra));
        }

        $state = $user + ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => ['urn:other', $ref]]];
        $filter->process($state);
        $this->assertCount(1, $this->redirects);
    }


    public function testRedirectCarriesTheSavedStateAndEnrollmentFlag(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $filter = $this->filter($services);

        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);

        $this->assertCount(1, $this->redirects);
        $this->assertMatchesRegularExpression(
            '#/module\.php/ucomfa/verify\?StateId=[^&]+$#',
            $this->redirects->getArrayCopy()[0],
        );
        $this->assertFalse($state[MfaFilter::STATE_ENROLLMENT_REQUIRED]);
    }


    private function filter(
        MfaServiceFactory $services,
        ?Session $session = null,
        ?Request $request = null,
    ): MfaFilter {
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: $session ?? Session::getSessionFromRequest(),
            request: $request ?? new Request(),
            redirectHandler: function (string $url): void {
                $this->redirects[] = $url;
            },
        );

        return $filter;
    }
}
