<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\NoState;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class VerifyControllerSessionMarkTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var non-empty-string */
    private string $secret;

    /** @var list<array<string, mixed>> */
    private array $resumed = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(sspConfig: $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->resumed = [];
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);
    }


    // M1: ForceAuthn must ask for the second factor again even though this authentication already passed MFA
    public function testForceAuthnStateShowsChallengeEvenWhenSessionIsAlreadyVerified(): void
    {
        $this->verifyWithTotp($this->saveIdpState());
        $this->assertCount(1, $this->resumed);

        $resp = $this->controller()->index($this->get($this->saveIdpState(['ForceAuthn' => true])));

        $this->assertCount(1, $this->resumed);
        $this->assertInstanceOf(Template::class, $resp);
    }


    public function testMarkOfAPreviousAuthenticationDoesNotResume(): void
    {
        $this->verifyWithTotp($this->saveIdpState());
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $resp = $this->controller()->index($this->get($this->saveIdpState()));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertCount(1, $this->resumed);
    }


    public function testVerifiedSessionResumesAnotherLoginOfTheSameAuthentication(): void
    {
        $this->verifyWithTotp($this->saveIdpState());

        $resp = $this->controller()->index($this->get($this->saveIdpState()));

        $this->assertSame('RESUMED', $resp->getContent());
        $this->assertCount(2, $this->resumed);
    }


    public function testCompletedStateCannotBeResumedTwice(): void
    {
        $this->verifyWithTotp($this->saveIdpState());
        $stateId = $this->saveIdpState([
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_VERIFIED_METHODS => $this->services->repository->methodIds('alice'),
            MfaFilter::STATE_AUTHENTICATION => ['authority' => self::IDP_AUTH, 'authnInstant' => 1700000000],
        ]);
        $controller = $this->controller();

        $this->assertSame('RESUMED', $controller->index($this->get($stateId))->getContent());

        $this->expectException(NoState::class);
        try {
            $controller->index($this->get($stateId));
        } finally {
            $this->assertCount(2, $this->resumed);
        }
    }


    public function testStateResumedThroughTheSessionMarkCannotBeReplayed(): void
    {
        $this->verifyWithTotp($this->saveIdpState());
        $stateId = $this->saveIdpState();
        $controller = $this->controller();

        $this->assertSame('RESUMED', $controller->index($this->get($stateId))->getContent());

        $this->expectException(NoState::class);
        try {
            $controller->index($this->get($stateId));
        } finally {
            $this->assertCount(2, $this->resumed);
        }
    }


    public function testStateVerifiedWithTotpCannotBeReplayed(): void
    {
        $stateId = $this->saveIdpState();
        $this->verifyWithTotp($stateId);

        $this->expectException(NoState::class);
        try {
            $this->controller()->index($this->get($stateId));
        } finally {
            $this->assertCount(1, $this->resumed);
        }
    }


    public function testStateResumedForUserWithoutMethodsCannotBeReplayed(): void
    {
        $this->services->repository->deleteTotp('alice');
        $stateId = $this->saveIdpState();
        $controller = $this->controller();

        $this->assertSame('RESUMED', $controller->index($this->get($stateId))->getContent());

        $this->expectException(NoState::class);
        $controller->index($this->get($stateId));
    }


    public function testStateOfAPreviousAuthenticationIsNotResumedWithTheMarkOfTheNewOne(): void
    {
        $stale = $this->stateSavedByTheFilter();
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);
        $this->verifyWithTotp($this->saveIdpState());

        $this->expectException(NoState::class);
        try {
            $this->controller()->index($this->get($stale));
        } finally {
            $this->assertCount(1, $this->resumed);
        }
    }


    public function testStateOfAPreviousAuthenticationCannotBeVerifiedAgain(): void
    {
        $stale = $this->stateSavedByTheFilter();
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $this->expectException(NoState::class);
        try {
            $this->verifyWithTotp($stale);
        } finally {
            $this->assertSame([], $this->resumed);
            $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
        }
    }


    public function testStateSavedByTheFilterIsVerifiedWithinItsAuthentication(): void
    {
        $this->verifyWithTotp($this->stateSavedByTheFilter());

        $this->assertCount(1, $this->resumed);
        $this->assertTrue($this->resumed[0][MfaFilter::STATE_COMPLETED] ?? null);
    }


    private function stateSavedByTheFilter(): string
    {
        $redirects = [];
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: new Request(),
            redirectHandler: static function (string $url) use (&$redirects): void {
                $redirects[] = $url;
            },
        );
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $filter->process($state);
        $this->assertCount(1, $redirects);
        \parse_str((string) \parse_url($redirects[0], \PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);

        return $query['StateId'];
    }


    /**
     * @param array<string, mixed> $extra
     */
    private function saveIdpState(array $extra = []): string
    {
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]] + $extra;

        return State::saveState($state, MfaFilter::STAGE_VERIFY);
    }


    private function verifyWithTotp(string $stateId): void
    {
        $response = $this->controller()->index(Request::create('/verify', 'POST', [
            'StateId' => $stateId,
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
            'method' => 'totp',
            'code' => TOTP::createFromSecret($this->secret)->now(),
        ]));
        $this->assertSame('RESUMED', $response->getContent());
    }


    private function get(string $stateId): Request
    {
        return new Request(query: ['StateId' => $stateId]);
    }


    private function controller(): VerifyController
    {
        return new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            resumeHandler: function (array $s): Response {
                $this->resumed[] = $s;

                return new Response('RESUMED');
            },
        );
    }
}
