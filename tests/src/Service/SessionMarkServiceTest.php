<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MethodPolicy;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\SessionMarkService;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class SessionMarkServiceTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    private Configuration $sspConfig;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session, self::IDP_AUTH, self::NOW);
        $repository = $this->createServices(sspConfig: $this->sspConfig)->repository;
        $repository->saveTotp('alice', 'enc');
        $repository->saveTotp('bob', 'enc');
    }


    public function testMarkLastsTheConfiguredLifetime(): void
    {
        $marks = $this->marks(new MfaConfig(sessionMfaLifetime: 3600));

        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 3599));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 3600));
    }


    public function testDefaultLifetimeIsEightHours(): void
    {
        $marks = $this->marks(new MfaConfig());

        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 28799));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 28800));
    }


    public function testMarkWithoutTimestampUsesTheCurrentTime(): void
    {
        $marks = $this->marks(new MfaConfig(sessionMfaLifetime: 60));

        $marks->record($this->state(), 'alice', MfaMethod::Totp);

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice'));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', \time() + 61));
        $marks->record($this->state(), 'bob', MfaMethod::Totp, self::NOW);
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'bob'));
    }


    public function testForceAuthnIsNeverSatisfiedByTheMark(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);

        $this->assertFalse($marks->isSatisfiedBy($this->state() + ['ForceAuthn' => true], 'alice', self::NOW));
        $this->assertTrue($marks->isSatisfiedBy($this->state() + ['ForceAuthn' => false], 'alice', self::NOW));
    }


    public function testMalformedMarksAreIgnored(): void
    {
        $marks = $this->marks(new MfaConfig());
        $valid = [
            'authority' => self::IDP_AUTH,
            'authnInstant' => self::NOW,
            'method' => 'totp',
            'verifiedAt' => self::NOW,
            'expires' => self::NOW + 60,
            'methods' => [],
            'devices' => [],
        ];

        foreach (
            [
                true,
                [],
                ['expires' => 'never'] + $valid,
                ['verifiedAt' => null] + $valid,
                ['authnInstant' => (string) self::NOW] + $valid,
                ['authority' => 'other'] + $valid,
                ['method' => null] + $valid,
                ['method' => true] + $valid,
                ['method' => 'sms'] + $valid,
                \array_diff_key($valid, ['method' => 0]),
                ['methods' => null] + $valid,
                ['methods' => ['totp:gone']] + $valid,
                ['methods' => [[]]] + $valid,
                ['devices' => null] + $valid,
                ['devices' => [1]] + $valid,
                \array_diff_key($valid, ['expires' => 0]),
                \array_diff_key($valid, ['verifiedAt' => 0]),
                \array_diff_key($valid, ['authority' => 0]),
                \array_diff_key($valid, ['authnInstant' => 0]),
                \array_diff_key($valid, ['methods' => 0]),
                \array_diff_key($valid, ['devices' => 0]),
            ] as $mark
        ) {
            $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', $mark);
            $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW), \json_encode($mark) ?: '');
        }

        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', $valid);
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));
    }


    public function testAnExternalMarkNeedsNoMethodButTheOthersNeedAnAllowedOne(): void
    {
        $marks = $this->marks(new MfaConfig(
            methods: new MethodPolicy(new AllowedMethods(MfaMethod::Passkey, MfaMethod::RecoveryCodes)),
        ));

        $marks->record($this->state(), 'alice', null, self::NOW);
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));

        foreach (MfaMethod::cases() as $method) {
            $marks->record($this->state(), 'alice', $method, self::NOW);
            $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW), $method->value);
        }
    }


    public function testStatesThatCannotBeBoundAreNeitherMarkedNorSatisfied(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);
        $this->loginSession($this->session, 'no-instant', self::NOW, logoutFirst: false);
        $this->setAuthnInstant('no-instant', (string) self::NOW);

        $unbound = [[], ['Source' => 'x'], ['Source' => ['auth' => 1]]];
        $unbound[] = $this->state('nobody');
        $unbound[] = $this->state('no-instant');
        foreach ($unbound as $state) {
            $marks->record($state, 'bob', MfaMethod::Totp, self::NOW);
            $this->assertFalse($marks->isSatisfiedBy($state, 'alice', self::NOW));
        }
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'bob'));
    }


    public function testMarkIsNotSatisfiedOnceTheAuthenticationExpired(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);
        $this->loginSession($this->session, self::IDP_AUTH, self::NOW, logoutFirst: false, expire: \time() - 1);

        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));
    }


    public function testStateIsBoundOnceToItsAuthentication(): void
    {
        $marks = $this->marks(new MfaConfig());
        $state = $this->state();
        $this->assertFalse($marks->isCurrent($state));

        $marks->bindState($state);
        $this->assertSame(
            ['authority' => self::IDP_AUTH, 'authnInstant' => self::NOW],
            $state[MfaFilter::STATE_AUTHENTICATION] ?? null,
        );
        $this->assertTrue($marks->isCurrent($state));

        $this->loginSession($this->session, self::IDP_AUTH, self::NOW + 1);
        $marks->bindState($state);
        $this->assertSame(
            ['authority' => self::IDP_AUTH, 'authnInstant' => self::NOW],
            $state[MfaFilter::STATE_AUTHENTICATION] ?? null,
        );
        $this->assertFalse($marks->isCurrent($state));
        $marks->record($state, 'alice', MfaMethod::Totp, self::NOW);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));

        $unbound = $this->state('nobody');
        $marks->bindState($unbound);
        $this->assertArrayNotHasKey(MfaFilter::STATE_AUTHENTICATION, $unbound);
    }


    public function testRecordingRegistersTheLogoutHandlerOfTheAuthentication(): void
    {
        $this->marks(new MfaConfig())->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);

        $this->assertSame(
            [[SessionMarkService::class, 'onLogout']],
            $this->session->getAuthData(self::IDP_AUTH, 'LogoutHandlers'),
        );
    }


    public function testLogoutDropsTheMarksOfEveryUserButNothingElse(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);
        $marks->record($this->state(), 'bob', MfaMethod::Totp, self::NOW);
        $this->session->setData('ucomfa:other', 'alice', 'kept');

        $this->session->doLogout(self::IDP_AUTH);

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertSame('kept', $this->session->getData('ucomfa:other', 'alice'));
    }


    public function testClearOnlyDropsTheGivenUser(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', MfaMethod::Totp, self::NOW);
        $marks->record($this->state(), 'bob', MfaMethod::Totp, self::NOW);

        $marks->clear('alice');

        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'bob', self::NOW));
    }


    /**
     * @return array<string, mixed>
     */
    private function state(string $authSource = self::IDP_AUTH): array
    {
        return ['Source' => ['auth' => $authSource]];
    }


    private function setAuthnInstant(string $authority, mixed $authnInstant): void
    {
        $property = new \ReflectionProperty(Session::class, 'authData');
        /** @var array<string, array<string, mixed>> $authData */
        $authData = $property->getValue($this->session);
        $authData[$authority]['AuthnInstant'] = $authnInstant;
        $property->setValue($this->session, $authData);
    }


    private function marks(MfaConfig $config): SessionMarkService
    {
        $repository = $this->createServices(sspConfig: $this->sspConfig)->repository;

        return new SessionMarkService($config, $repository, $this->session);
    }
}
