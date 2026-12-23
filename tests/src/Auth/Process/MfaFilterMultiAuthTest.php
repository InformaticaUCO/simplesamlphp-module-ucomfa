<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use ArrayObject;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module\core\Auth\Source\SourceIPSelector;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\exampleauth\Auth\Source\UserClick;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\AuthIdOnlySource;
use Symfony\Component\HttpFoundation\Request;

/** Behind MultiAuth, skip_auth_sources applies to the source that completed the login, not to the one clicked. */
final class MfaFilterMultiAuthTest extends MfaTestCase
{
    private const int INSTANT = 1700000000;


    private MfaServiceFactory $services;

    private Session $session;

    /** @var \ArrayObject<int, string> */
    private ArrayObject $redirects;


    protected function setUp(): void
    {
        parent::setUp();
        $this->redirects = new ArrayObject();
        // 'eid-cert' stands for a certificate source: its stage and AuthId keys are not those of a password one
        $this->configure(['passkey', 'eid-cert']);
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session, 'multi', self::INSTANT);
    }


    /**
     * @return array<string, array{string}>
     */
    public static function strongSources(): array
    {
        return ['passkey' => ['passkey'], 'certificate' => ['eid-cert']];
    }


    #[DataProvider('strongSources')]
    public function testClickingAStrongSourceInAnotherTabDoesNotVouchForAPassword(string $clicked): void
    {
        $state = $this->passwordState('userpass');
        MultiAuth::delegateAuthentication($clicked, [
            MultiAuth::AUTHID => 'multi',
            MultiAuth::SOURCESID => [$clicked => []],
        ]);
        $this->assertSame($clicked, $this->session->getData(MultiAuth::SESSION_SOURCE, 'multi'));

        $this->assertChallenged($state);
    }


    public function testCertificateIsAcceptedEvenIfThePasswordPageWasVisitedFirst(): void
    {
        $state = $this->passwordState('userpass');
        $this->seal($state, UserClick::AUTHID, UserClick::STAGEID, 'eid-cert');

        $this->assertAccepted($state);
    }


    public function testPasswordAfterTheCertificateIsChallenged(): void
    {
        $state = $this->idpState();
        $this->seal($state, UserClick::AUTHID, UserClick::STAGEID, 'eid-cert');
        $this->seal($state, UserPassBase::AUTHID, UserPassBase::STAGEID, 'userpass');

        $this->assertChallenged($state);
    }


    public function testAcceptedSourceIsRememberedForAnotherSp(): void
    {
        $login = $this->idpState();
        $this->seal($login, UserClick::AUTHID, UserClick::STAGEID, 'eid-cert');
        $this->assertAccepted($login);

        $this->assertAccepted($this->idpState());
        $this->assertChallenged($this->idpState() + ['ForceAuthn' => true]);

        $this->loginSession($this->session, 'multi', self::INSTANT + 500);
        $this->assertChallenged($this->idpState());
    }


    public function testAcceptedSourceWithoutUidPassesUnmarked(): void
    {
        $state = ['Attributes' => []] + $this->idpState();
        $this->seal($state, UserClick::AUTHID, UserClick::STAGEID, 'eid-cert');

        $this->assertAccepted($state);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testOnlyTheListedOneOfTwoPasswordSourcesIsAccepted(): void
    {
        $this->configure(['userpass-sms']);

        $this->assertChallenged($this->passwordState('userpass'));
        $this->assertAccepted($this->passwordState('userpass-sms'));
    }


    public function testSourcesThatOnlyChooseAnotherAreNotAccepted(): void
    {
        $this->configure(['inner-multi', 'by-ip']);

        $state = $this->idpState();
        $this->seal($state, MultiAuth::AUTHID, MultiAuth::STAGEID, 'inner-multi');
        $this->assertChallenged($state);

        $state = $this->idpState();
        $this->seal($state, SourceIPSelector::AUTHID, SourceIPSelector::STAGEID, 'by-ip');
        $this->assertChallenged($state);
    }


    public function testSourcesWithoutUsableConstantsOrUnknownAreChallenged(): void
    {
        $this->configure(['no-stage', 'gone']);

        foreach (['no-stage', 'gone'] as $sourceId) {
            $state = $this->idpState();
            $this->seal($state, 'some:AuthId', 'some:stage', $sourceId);
            $this->assertChallenged($state);
        }
    }


    public function testSourceThatDoesNotDeclareItsStageIsChallenged(): void
    {
        $this->configure(['authid-only']);

        $this->assertChallenged([AuthIdOnlySource::AUTHID => 'authid-only'] + $this->idpState());
    }


    /**
     * @param list<string> $skipAuthSources
     */
    private function configure(array $skipAuthSources): void
    {
        $sspConfig = $this->loadSspConfig(extra: [
            'module.enable' => [
                'admin' => true,
                'core' => true,
                'exampleauth' => true,
                'multiauth' => true,
                'ucomfa' => true,
            ],
        ]);
        $userPass = ['exampleauth:UserPass', 'alice:secret' => ['uid' => ['alice']]];
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'multi' => ['multiauth:MultiAuth', 'sources' => ['userpass', 'passkey', 'eid-cert']],
            'inner-multi' => ['multiauth:MultiAuth', 'sources' => ['userpass']],
            'by-ip' => ['core:SourceIPSelector', 'zones' => ['default' => 'userpass']],
            'userpass' => $userPass,
            'userpass-sms' => $userPass,
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['alice' => ['uid' => ['alice']]]],
            'eid-cert' => ['exampleauth:UserClick', 'users' => ['alice' => ['uid' => ['alice']]]],
            'authid-only' => [AuthIdOnlySource::class],
            'no-stage' => ['exampleauth:StaticSource', 'uid' => ['alice']],
        ]), 'authsources.php');
        $this->services = $this->createServices(
            new MfaConfig(
                rpId: 'localhost',
                allowedOrigins: ['http://localhost'],
                encryptionKey: \base64_encode('0123456789abcdef0123456789abcdef'),
                skipAuthSources: $skipAuthSources,
            ),
            $sspConfig,
        );
        $this->services->repository->saveTotp('alice', 'enc');
    }


    /**
     * @return array<string, mixed>
     */
    private function idpState(): array
    {
        return [
            'Attributes' => ['uid' => ['alice']],
            'Source' => ['auth' => 'multi'],
            MultiAuth::AUTHID => 'multi',
        ];
    }


    /**
     * @return array<mixed>
     */
    private function passwordState(string $sourceId): array
    {
        $state = $this->idpState();
        $this->seal($state, UserPassBase::AUTHID, UserPassBase::STAGEID, $sourceId);

        return $state;
    }


    /**
     * Leaves $state the way an AuthSource does when it saves it to show its page.
     *
     * @param array<mixed> $state
     */
    private function seal(array &$state, string $authIdKey, string $stage, string $sourceId): void
    {
        $state[$authIdKey] = $sourceId;
        State::saveState($state, $stage);
    }


    /**
     * @param array<mixed> $state
     */
    private function assertAccepted(array $state): void
    {
        $this->process($state);

        $this->assertCount(0, $this->redirects);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
    }


    /**
     * @param array<mixed> $state
     */
    private function assertChallenged(array $state): void
    {
        $this->process($state);

        $this->assertCount(1, $this->redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    /**
     * @param array<mixed> $state
     */
    private function process(array &$state): void
    {
        $this->redirects->exchangeArray([]);
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: new Request(),
            redirectHandler: function (string $url): void {
                $this->redirects[] = $url;
            },
        );
        $filter->process($state);
    }
}
