<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use RuntimeException;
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
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

final class PasskeyLoginControllerSecurityTest extends MfaTestCase
{
    /** @var array<string, mixed> */
    private array $state = [];

    private Configuration $sspConfig;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $users = ['static_users' => ['alice' => ['uid' => ['alice']]]];
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey'] + $users,
            'passkey-custom' => ['ucomfa:Passkey'] + $users,
        ], '[ARRAY]', 'simplesaml'), 'authsources.php');
        $this->state = [
            PasskeyLoginController::STATE_VERIFIED_UID => 'alice',
            PasskeyLoginController::STATE_VERIFIED_ATTRS => ['uid' => ['alice']],
            Passkey::AUTHID_KEY => 'passkey',
        ];
    }


    public function testVerifiedStateIsNotFinalizedUnlessCompleteFlagIsSet(): void
    {
        $controller = $this->controller();

        $this->assertInstanceOf(Template::class, $controller->index(new Request(query: ['AuthState' => 'a'])));
        $this->assertInstanceOf(
            Template::class,
            $controller->index(new Request(query: ['AuthState' => 'a', 'complete' => '0'])),
        );
        $this->assertInstanceOf(
            RunnableResponse::class,
            $controller->index(new Request(query: ['AuthState' => 'a', 'complete' => '1'])),
        );
    }


    public function testCompleteFlagWithoutVerifiedPasskeyRendersLoginInsteadOfFinalizing(): void
    {
        $incomplete = [
            [],
            [PasskeyLoginController::STATE_VERIFIED_UID => 'alice'],
            [PasskeyLoginController::STATE_VERIFIED_ATTRS => ['uid' => ['alice']]],
            [PasskeyLoginController::STATE_VERIFIED_UID => '', PasskeyLoginController::STATE_VERIFIED_ATTRS => []],
            [PasskeyLoginController::STATE_VERIFIED_UID => 42, PasskeyLoginController::STATE_VERIFIED_ATTRS => []],
        ];
        foreach ($incomplete as $state) {
            $this->state = $state;
            $resp = $this->controller()->index(new Request(query: ['AuthState' => 'a', 'complete' => '1']));
            $this->assertInstanceOf(Template::class, $resp);
        }
    }


    public function testIndexAndCompleteInlineRequireAuthState(): void
    {
        $controller = $this->controller();

        foreach (['index', 'completeInline'] as $action) {
            foreach ([new Request(), new Request(query: ['AuthState' => ''])] as $request) {
                try {
                    $controller->$action($request);
                    self::fail('Expected BadRequest from ' . $action);
                } catch (BadRequest) {
                    $this->addToAssertionCount(1);
                }
            }
        }
    }


    public function testCompleteInlineRejectsStatesWithoutAFullyVerifiedPasskey(): void
    {
        $incomplete = [
            [],
            [PasskeyLoginController::STATE_VERIFIED_UID => 'alice'],
            [PasskeyLoginController::STATE_VERIFIED_ATTRS => ['uid' => ['alice']]],
            [PasskeyLoginController::STATE_VERIFIED_UID => '', PasskeyLoginController::STATE_VERIFIED_ATTRS => []],
            [PasskeyLoginController::STATE_VERIFIED_UID => 42, PasskeyLoginController::STATE_VERIFIED_ATTRS => []],
            [PasskeyLoginController::STATE_VERIFIED_UID => 'alice', PasskeyLoginController::STATE_VERIFIED_ATTRS => 'x'],
        ];
        foreach ($incomplete as $state) {
            $this->state = $state + [UserPassBase::AUTHID => 'userpass'];
            try {
                $this->controller()->completeInline(new Request(query: ['AuthState' => 'a']));
                self::fail('Expected BadRequest');
            } catch (BadRequest) {
                $this->assertNull(Session::getSessionFromRequest()->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
                $this->assertNull(Session::getSessionFromRequest()->getData('ucomfa:reauth', 'alice'));
            }
        }
    }


    public function testFinalizationUsesTheAuthSourceRecordedInTheState(): void
    {
        $captured = null;
        $this->state[Passkey::AUTHID_KEY] = 'passkey-custom';
        $this->state[MultiAuth::AUTHID] = 'multi';
        $this->state['LoginCompletedHandler'] = static function (array $s) use (&$captured): void {
            $captured = $s;
            throw new RuntimeException('completed');
        };
        $session = Session::getSessionFromRequest();

        $response = $this->controller()->index(new Request(query: ['AuthState' => 'a', 'complete' => '1']));
        $this->assertInstanceOf(RunnableResponse::class, $response);
        try {
            $response->sendContent();
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        $this->assertIsArray($captured);
        $this->assertSame('passkey-custom', $session->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        $this->assertSame('alice', $captured[MfaFilter::STATE_PASSKEY_UID] ?? null);
    }


    private function controller(): PasskeyLoginController
    {
        return new PasskeyLoginController(
            sspConfig: $this->sspConfig,
            services: $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
                'inline_passkey_sources' => ['userpass' => 'passkey'],
            ])), $this->sspConfig),
            session: Session::getSessionFromRequest(),
            stateLoader: fn (string $id): array => $this->state,
            inlineStateLoader: fn (string $id): array => $this->state,
        );
    }
}
