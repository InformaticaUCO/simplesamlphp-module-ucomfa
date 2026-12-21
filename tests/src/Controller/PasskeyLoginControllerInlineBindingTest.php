<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use RuntimeException;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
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


    public function testCompleteInlineRejectsStateWithoutTheUserPassAuthSource(): void
    {
        $this->assertRejected(['core:AuthSource' => 'admin'], ['admin' => 'passkey']);
    }


    public function testCompleteInlineRejectsAdminStateEvenWhenAssociated(): void
    {
        $this->assertRejected([UserPassBase::AUTHID => 'admin'], ['admin' => 'passkey']);
    }


    public function testCompleteInlineRejectsBoundUserPassStateOfAnAdminLogin(): void
    {
        foreach (['admin', 'login-admin'] as $adminId) {
            $this->assertRejected(
                ['\SimpleSAML\Auth\Source.id' => $adminId, UserPassBase::AUTHID => 'userpass'],
                ['userpass' => 'passkey'],
            );
        }
    }


    public function testCompleteInlineRejectsUnassociatedUserPassAuthSource(): void
    {
        $this->assertRejected([UserPassBase::AUTHID => 'other-userpass'], ['userpass' => 'passkey']);
        $this->assertRejected([UserPassBase::AUTHID => 'userpass'], []);
    }


    public function testCompleteInlineRejectsAssociationToANonPasskeySource(): void
    {
        $this->assertRejected([UserPassBase::AUTHID => 'userpass'], ['userpass' => 'admin']);
        $this->assertRejected([UserPassBase::AUTHID => 'userpass'], ['userpass' => 'missing']);
    }


    public function testCompleteInlineFinalizesWithTheConfiguredPasskeyNotTheOneInTheState(): void
    {
        $captured = null;
        $state = $this->verifiedState([
            UserPassBase::AUTHID => 'userpass',
            Passkey::AUTHID_KEY => 'passkey',
            MultiAuth::AUTHID => 'multi',
            'LoginCompletedHandler' => static function (array $s) use (&$captured): void {
                $captured = $s;
                throw new RuntimeException('completed');
            },
        ]);
        $session = Session::getSessionFromRequest();

        $response = $this->controller($state, ['userpass' => 'passkey-custom'])
            ->completeInline(new Request(query: ['AuthState' => 'a']));
        $this->assertInstanceOf(RunnableResponse::class, $response);
        try {
            $response->sendContent();
            $this->fail('Expected LoginCompletedHandler to intercept completeAuth');
        } catch (RuntimeException $e) {
            $this->assertSame('completed', $e->getMessage());
        }

        $this->assertIsArray($captured);
        $this->assertSame('passkey-custom', $session->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        $this->assertSame('alice', $captured[MfaFilter::STATE_PASSKEY_UID] ?? null);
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

        $response = $this->controller([], ['userpass' => 'passkey-custom'])->delegate(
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
            $this->controller([], $inline)->delegate(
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
     * @param array<string, mixed> $extra
     * @param array<string, string> $inline
     */
    private function assertRejected(array $extra, array $inline): void
    {
        try {
            $this->controller($this->verifiedState($extra), $inline)
                ->completeInline(new Request(query: ['AuthState' => 'a']));
            $this->fail('Expected BadRequest for ' . \json_encode($extra));
        } catch (BadRequest) {
            $this->assertNull(Session::getSessionFromRequest()->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
            $this->assertNull(Session::getSessionFromRequest()->getData('ucomfa:reauth', 'alice'));
        }
    }


    /**
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    private function verifiedState(array $extra): array
    {
        return $extra + [
            PasskeyLoginController::STATE_VERIFIED_UID => 'alice',
            PasskeyLoginController::STATE_VERIFIED_ATTRS => ['uid' => ['alice']],
        ];
    }


    /**
     * @param array<string, mixed> $state
     * @param array<string, string> $inline
     */
    private function controller(array $state, array $inline): PasskeyLoginController
    {
        $mfaConfig = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'inline_passkey_sources' => $inline,
        ]));

        return new PasskeyLoginController(
            sspConfig: $this->sspConfig,
            services: $this->createServices($mfaConfig, $this->sspConfig),
            session: Session::getSessionFromRequest(),
            inlineStateLoader: static fn (string $id): array => $state,
        );
    }
}
