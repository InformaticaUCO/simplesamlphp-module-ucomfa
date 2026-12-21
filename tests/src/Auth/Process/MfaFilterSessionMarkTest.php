<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use ArrayObject;
use OTPHP\TOTP;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/** The "MFA done" session mark only vouches for the authentication in which the second factor was verified. */
final class MfaFilterSessionMarkTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var non-empty-string */
    private string $secret;

    /** @var \ArrayObject<int, string> */
    private ArrayObject $redirects;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(sspConfig: $this->sspConfig);
        $this->session = Session::getSessionFromRequest();
        $this->secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
        $this->redirects = new ArrayObject();
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);
    }


    public function testVerificationIsReusedForAnotherSpWithinTheSameAuthentication(): void
    {
        $this->verifyWithTotp($this->idpState());

        $state = $this->idpState();
        $this->filter()->process($state);

        $this->assertSame([], $this->redirects->getArrayCopy());
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
    }


    public function testLogoutDeletesTheMark(): void
    {
        $this->verifyWithTotp($this->idpState());
        $this->assertNotSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));

        $this->session->doLogout(self::IDP_AUTH);

        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testNewLoginAfterLogoutIsChallengedAgain(): void
    {
        $this->verifyWithTotp($this->idpState());
        $this->session->doLogout(self::IDP_AUTH);
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500);

        $this->assertChallenged($this->idpState());
    }


    public function testMarkIsBoundToTheAuthnInstantOfTheAuthentication(): void
    {
        $this->verifyWithTotp($this->idpState());
        $this->loginSession($this->session, self::IDP_AUTH, 1700000500, logoutFirst: false);

        $this->assertChallenged($this->idpState());
    }


    public function testMarkIsIgnoredOnceTheAuthenticationHasExpired(): void
    {
        $this->verifyWithTotp($this->idpState());
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000, logoutFirst: false, expire: \time() - 1);

        $this->assertChallenged($this->idpState());
    }


    public function testMarkIsBoundToTheAuthSourceOfTheAuthentication(): void
    {
        $this->loginSession($this->session, 'other-userpass', 1700000000);
        $this->verifyWithTotp($this->idpState());

        $this->assertChallenged($this->idpState('other-userpass'));
    }


    public function testStateWithoutAnAuthenticatedSourceIsNeverMarked(): void
    {
        $unbound = [[], ['Source' => ['auth' => 'not-logged-in']], ['Source' => 'x'], ['Source' => ['auth' => 1]]];
        foreach ($unbound as $extra) {
            $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');
            $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
            $state = ['Attributes' => ['uid' => ['alice']]] + $extra;
            $this->verifyWithTotp($state);

            $this->assertChallenged($state);
        }
    }


    public function testPreUpgradeBooleanMarkIsIgnored(): void
    {
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true, Session::DATA_TIMEOUT_SESSION_END);

        $this->assertChallenged($this->idpState());
    }


    public function testTrustedDeviceWritesAMarkThatLogoutDeletes(): void
    {
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request());
        $this->assertNotNull($cookie);
        $withCookie = new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);

        $state = $this->idpState();
        $this->filter($withCookie)->process($state);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);

        $sso = $this->idpState();
        $this->filter()->process($sso);
        $this->assertTrue($sso[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame([], $this->redirects->getArrayCopy());

        $this->session->doLogout(self::IDP_AUTH);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    /**
     * @return array<string, mixed>
     */
    private function idpState(string $authSource = self::IDP_AUTH): array
    {
        return ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => $authSource]];
    }


    /**
     * @param array<string, mixed> $state
     */
    private function verifyWithTotp(array $state): void
    {
        $controller = new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            stateLoader: static fn (string $id): array => $state,
            resumeHandler: static fn (array $s): Response => new Response('RESUMED'),
        );
        $response = $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
            'method' => 'totp',
            'code' => TOTP::createFromSecret($this->secret)->now(),
        ]));
        $this->assertSame('RESUMED', $response->getContent());
    }


    /**
     * @param array<string, mixed> $state
     */
    private function assertChallenged(array $state): void
    {
        $this->redirects = new ArrayObject();
        $this->filter()->process($state);

        $this->assertCount(1, $this->redirects);
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    private function filter(?Request $request = null): MfaFilter
    {
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: $request ?? new Request(),
            redirectHandler: function (string $url): void {
                $this->redirects[] = $url;
            },
        );

        return $filter;
    }
}
