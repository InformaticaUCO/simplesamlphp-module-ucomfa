<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use ArrayObject;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use Symfony\Component\HttpFoundation\Request;

use function time;

/** A passwordless login marks the IdP authentication it creates, so SSO to other SPs needs no second factor. */
final class PasskeySessionMarkTest extends MfaTestCase
{
    private MfaServiceFactory $services;

    private Session $session;

    /** @var \ArrayObject<int, string> */
    private ArrayObject $redirects;


    protected function setUp(): void
    {
        parent::setUp();
        $config = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'session_mfa_lifetime' => 60,
        ]));
        $this->services = $this->createServices($config);
        PasskeyAssertion::enroll($this->services, 'alice', 'cred-alice');
        $this->session = Session::getSessionFromRequest();
        $this->redirects = new ArrayObject();
    }


    public function testPasskeyLoginReplacingAPreviousLoginMarksTheNewAuthenticationUntilLogout(): void
    {
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);

        $this->passkeyLogin(1700000500);

        $sso = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => self::IDP_AUTH]];
        $this->filter()->process($sso);
        $this->assertSame([], $this->redirects->getArrayCopy());
        $this->assertTrue($sso[MfaFilter::STATE_COMPLETED] ?? null);
        $mark = $this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $this->assertIsArray($mark);
        $this->assertLessThanOrEqual(time() + 60, $mark['expires'] ?? null);

        $this->session->doLogout(self::IDP_AUTH);
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    /** Runs finalizeLogin and what SimpleSAMLphp does after it: Session::doLogin, then the IdP authproc chain. */
    private function passkeyLogin(int $authnInstant): void
    {
        $info = ['AuthId' => 'inline-passkey'];
        $cfg = ['static_users' => ['alice' => ['uid' => ['alice']]]];
        $source = new Passkey($info, $cfg);
        $attributes = $source->resolveUserAttributes('alice');
        $this->assertNotNull($attributes);

        $state = [
            '\SimpleSAML\Auth\Source.id' => self::IDP_AUTH,
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
            'LoginCompletedHandler' => function (array $completed) use ($authnInstant): void {
                $this->loginSession($this->session, self::IDP_AUTH, $authnInstant);
                $completed['Source'] = ['auth' => self::IDP_AUTH];
                $this->filter()->process($completed);
                $this->assertSame([], $this->redirects->getArrayCopy());
                throw new RuntimeException('completed');
            },
        ];
        try {
            $source->finalizeLogin($state, 'alice', $attributes, $this->session, $this->services);
            self::fail('Expected the login to complete');
        } catch (RuntimeException $e) {
            $this->assertSame('completed', $e->getMessage());
        }
    }


    private function filter(): MfaFilter
    {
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

        return $filter;
    }
}
