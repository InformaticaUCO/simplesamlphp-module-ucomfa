<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Auth\State;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\SessionMarkService;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class SessionMarkServiceTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->loadSspConfig();
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session, self::IDP_AUTH, self::NOW);
    }


    public function testMarkLastsTheConfiguredLifetime(): void
    {
        $marks = $this->marks(new MfaConfig(sessionMfaLifetime: 3600));

        $marks->record($this->state(), 'alice', self::NOW);

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 3599));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 3600));
    }


    public function testDefaultLifetimeIsEightHours(): void
    {
        $marks = $this->marks(new MfaConfig());

        $marks->record($this->state(), 'alice', self::NOW);

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 28799));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW + 28800));
    }


    public function testMarkWithoutTimestampUsesTheCurrentTime(): void
    {
        $marks = $this->marks(new MfaConfig(sessionMfaLifetime: 60));

        $marks->record($this->state(), 'alice');

        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice'));
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', \time() + 61));
        $marks->record($this->state(), 'bob', self::NOW);
        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'bob'));
    }


    public function testForceAuthnIsNeverSatisfiedByTheMark(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', self::NOW);

        $this->assertFalse($marks->isSatisfiedBy($this->state() + ['ForceAuthn' => true], 'alice', self::NOW));
        $this->assertTrue($marks->isSatisfiedBy($this->state() + ['ForceAuthn' => false], 'alice', self::NOW));
    }


    public function testMalformedMarksAreIgnored(): void
    {
        $marks = $this->marks(new MfaConfig());
        $valid = ['authority' => self::IDP_AUTH, 'authnInstant' => self::NOW, 'expires' => self::NOW + 60];

        foreach (
            [
                true,
                [],
                ['expires' => 'never'] + $valid,
                ['authnInstant' => (string) self::NOW] + $valid,
                ['authority' => 'other'] + $valid,
                ['authority' => self::IDP_AUTH, 'authnInstant' => self::NOW],
                ['authnInstant' => self::NOW, 'expires' => self::NOW + 60],
                ['authority' => self::IDP_AUTH, 'expires' => self::NOW + 60],
            ] as $mark
        ) {
            $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', $mark);
            $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW), \json_encode($mark) ?: '');
        }

        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', $valid);
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));
    }


    public function testStatesThatCannotBeBoundAreNeitherMarkedNorSatisfied(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', self::NOW);
        $this->loginSession($this->session, 'no-instant', self::NOW, logoutFirst: false);
        $this->setAuthnInstant('no-instant', (string) self::NOW);

        $unbound = [[], ['Source' => 'x'], ['Source' => ['auth' => 1]]];
        $unbound[] = $this->state('nobody');
        $unbound[] = $this->state('no-instant');
        foreach ($unbound as $state) {
            $marks->record($state, 'bob', self::NOW);
            $this->assertFalse($marks->isSatisfiedBy($state, 'alice', self::NOW));
        }
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'bob'));
    }


    public function testMarkIsNotSatisfiedOnceTheAuthenticationExpired(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', self::NOW);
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
        $marks->record($state, 'alice', self::NOW);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));

        $unbound = $this->state('nobody');
        $marks->bindState($unbound);
        $this->assertArrayNotHasKey(MfaFilter::STATE_AUTHENTICATION, $unbound);
    }


    public function testRecordingRegistersTheLogoutHandlerOfTheAuthentication(): void
    {
        $this->marks(new MfaConfig())->record($this->state(), 'alice', self::NOW);

        $this->assertSame(
            [[SessionMarkService::class, 'onLogout']],
            $this->session->getAuthData(self::IDP_AUTH, 'LogoutHandlers'),
        );
    }


    public function testLogoutDropsTheMarksOfEveryUserButNothingElse(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', self::NOW);
        $marks->record($this->state(), 'bob', self::NOW);
        $this->session->setData('ucomfa:other', 'alice', 'kept');

        $this->session->doLogout(self::IDP_AUTH);

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        $this->assertSame('kept', $this->session->getData('ucomfa:other', 'alice'));
    }


    public function testClearOnlyDropsTheGivenUser(): void
    {
        $marks = $this->marks(new MfaConfig());
        $marks->record($this->state(), 'alice', self::NOW);
        $marks->record($this->state(), 'bob', self::NOW);

        $marks->clear('alice');

        $this->assertFalse($marks->isSatisfiedBy($this->state(), 'alice', self::NOW));
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'bob', self::NOW));
    }


    public function testEnrollmentIgnoresMissingOrUnknownReturnStates(): void
    {
        $marks = $this->marks(new MfaConfig());

        foreach ([null, '', 42, 'unknown-state'] as $returnStateId) {
            $marks->recordEnrollment('alice', $returnStateId);
        }

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testEnrollmentMarksOnlyThePendingStateOfTheSameUser(): void
    {
        $marks = $this->marks(new MfaConfig(uidAttribute: 'eppn'));
        $pending = $this->state() + [MfaFilter::STATE_ENROLLMENT_REQUIRED => true];
        $withUid = $pending + ['Attributes' => ['uid' => ['alice'], 'eppn' => ['alice@example.org']]];
        $otherUid = $pending + ['Attributes' => ['eppn' => ['bob'], 'uid' => ['alice']]];
        $noAttributes = $pending + ['Attributes' => 'alice'];

        $marks->recordEnrollment('alice', State::saveState($otherUid, MfaFilter::STAGE_VERIFY));
        $marks->recordEnrollment('alice', State::saveState($noAttributes, MfaFilter::STAGE_VERIFY));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));

        $marks->recordEnrollment('alice@example.org', State::saveState($withUid, MfaFilter::STAGE_VERIFY));
        $this->assertTrue($marks->isSatisfiedBy($this->state(), 'alice@example.org'));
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
        return new SessionMarkService($config, $this->session);
    }
}
