<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class PasskeyLoginControllerInlineBindingTest extends MfaTestCase
{
    private Configuration $sspConfig;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $users = ['static_users' => ['alice' => ['uid' => ['alice']]]];
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'admin' => ['core:AdminPassword'],
            'passkey' => ['ucomfa:Passkey'] + $users,
            'passkey-custom' => ['ucomfa:Passkey'] + $users,
        ]), 'authsources.php');
    }


    public function testDelegateRejectsAdminStateEvenWhenAssociated(): void
    {
        $this->assertDelegateRejected('admin', ['admin' => 'passkey']);
    }


    public function testDelegateRejectsUnassociatedUserPassState(): void
    {
        $this->assertDelegateRejected('other-userpass', ['userpass' => 'passkey']);
        $this->assertDelegateRejected(null, ['userpass' => 'passkey']);
    }


    public function testDelegateUsesTheConfiguredPasskeyAndIgnoresThePostedSource(): void
    {
        $authStateId = $this->multiAuthState('userpass');

        $response = $this->controller(['userpass' => 'passkey-custom'])->delegate(
            Request::create('/passkey/delegate', 'POST', ['AuthState' => $authStateId, 'source' => 'passkey']),
        );

        $this->assertInstanceOf(RunnableResponse::class, $response);
        $selected = Session::getSessionFromRequest()->getData(MultiAuth::SESSION_SOURCE, 'multi');
        $this->assertSame('passkey-custom', $selected);
    }


    /**
     * @param array<string, string> $inline
     */
    private function assertDelegateRejected(?string $userPassAuthId, array $inline): void
    {
        $authStateId = $this->multiAuthState($userPassAuthId);
        try {
            $this->controller($inline)->delegate(
                Request::create('/passkey/delegate', 'POST', ['AuthState' => $authStateId, 'source' => 'passkey']),
            );
            $this->fail('Expected BadRequest for ' . \var_export($userPassAuthId, true));
        } catch (BadRequest) {
            $this->assertNull(Session::getSessionFromRequest()->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        }
    }


    private function multiAuthState(?string $userPassAuthId): string
    {
        $state = [
            MultiAuth::AUTHID => 'multi',
            MultiAuth::SOURCESID => ['admin' => [], 'passkey' => [], 'passkey-custom' => []],
        ];
        if ($userPassAuthId !== null) {
            $state[UserPassBase::AUTHID] = $userPassAuthId;
        }

        return State::saveState($state, UserPassBase::STAGEID);
    }


    /**
     * @param array<string, string> $inline
     */
    private function controller(array $inline): PasskeyLoginController
    {
        $mfaConfig = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'inline_passkey_sources' => $inline,
        ]));

        return new PasskeyLoginController(
            sspConfig: $this->sspConfig,
            services: $this->createServices($mfaConfig, $this->sspConfig),
            session: Session::getSessionFromRequest(),
        );
    }
}
