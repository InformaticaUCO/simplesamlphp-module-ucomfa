<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use PHPUnit\Framework\Attributes\TestWith;
use SimpleSAML\Auth\State;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

/** REFEDS MFA Profile v2.0: phishing-resistant requests and the time of authentication. */
final class MfaFilterRefedsTest extends MfaTestCase
{
    private const string PHR = 'https://refeds.org/profile/mfa/phr';

    private const int LOGIN_TIME = 1700000000;


    private ?string $redirect = null;


    /**
     * @param list<string> $contexts
     */
    #[TestWith([[self::PHR]])]
    #[TestWith([[self::PHR, Constants::AC_PASSWORD_PROTECTED_TRANSPORT]])]
    public function testPhishingResistantMfaAsksForAPasskey(array $contexts): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $state = $this->state($contexts);

        $this->process($services, $state);

        $this->assertNotNull($this->redirect);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
        $this->assertSame(['passkey'], $services->config->methodsForLogin($state)->values());
    }


    public function testPhishingResistantMfaWithGeneralMfaAsAlternativeAsksForGeneralMfa(): void
    {
        $state = $this->state([self::PHR, MfaConfig::REFEDS_MFA_CONTEXT]);
        $this->process($this->createServices(), $state);

        $this->assertNotNull($this->redirect);
        $this->assertTrue($state[MfaFilter::STATE_ENROLLMENT_REQUIRED] ?? null);
    }


    public function testPhishingResistantMfaIsIgnoredWhenRefedsIsNotHonored(): void
    {
        $state = $this->state([self::PHR]);
        $this->process($this->createServices($this->defaultMfaConfig(honorRefedsMfa: false)), $state);

        $this->assertNull($this->redirect);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    public function testTheTimeOfTheLoginSurvivesTheRedirectToVerify(): void
    {
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $this->loginSession(Session::getSessionFromRequest(), authnInstant: self::LOGIN_TIME);
        $state = $this->state([]);
        $this->process($services, $state);

        parse_str((string) parse_url((string) $this->redirect, PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);
        $saved = State::loadState($query['StateId'], MfaFilter::STAGE_VERIFY);
        $this->assertSame(self::LOGIN_TIME, $saved['AuthnInstant'] ?? null);
    }


    public function testTheTimeOfTheLoginIsSetForAPasswordlessLogin(): void
    {
        $services = $this->createServices();
        $this->loginSession(Session::getSessionFromRequest(), authnInstant: self::LOGIN_TIME);
        $state = [MfaFilter::STATE_COMPLETED => true] + $this->state([]);
        $this->process($services, $state);

        $this->assertSame(self::LOGIN_TIME, $state['AuthnInstant'] ?? null);
    }


    public function testAnExistingAuthnInstantIsKept(): void
    {
        $services = $this->createServices();
        $this->loginSession(Session::getSessionFromRequest(), authnInstant: self::LOGIN_TIME);
        $state = ['AuthnInstant' => self::LOGIN_TIME - 60] + $this->state([]);
        $this->process($services, $state);

        $this->assertSame(self::LOGIN_TIME - 60, $state['AuthnInstant']);
    }


    public function testNoAuthnInstantIsMadeUpWithoutAnAuthenticatedSource(): void
    {
        $state = $this->state([]);
        $this->process($this->createServices(), $state);

        $this->assertArrayNotHasKey('AuthnInstant', $state);
    }


    /**
     * @param list<string> $contexts
     * @return array<string, mixed>
     */
    private function state(array $contexts): array
    {
        return [
            'Attributes' => ['uid' => ['alice']],
            'Source' => ['auth' => self::IDP_AUTH],
            'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $contexts, 'Comparison' => 'exact'],
        ];
    }


    /**
     * @param array<string, mixed> $state
     * @param-out array<mixed> $state
     */
    private function process(MfaServiceFactory $services, array &$state): void
    {
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: function (string $url): void {
                $this->redirect = $url;
            },
        );
        $filter->process($state);
    }
}
