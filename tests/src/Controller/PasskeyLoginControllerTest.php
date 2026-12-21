<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

final class PasskeyLoginControllerTest extends MfaTestCase
{
    public function testIndexRendersBackButton(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $session = Session::getSessionFromRequest();

        $controller = new PasskeyLoginController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => ['Attributes' => []],
        );

        $resp = $controller->index(new Request(query: ['AuthState' => 'auth1']));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        $this->assertStringContainsString('data-ucomfa-back="1"', $html);
        $this->assertStringContainsString('Use username and password', $html);
    }


    public function testCompleteInlineReturnsRunnableResponseThatFinalizesRefedsMfa(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'inline_passkey_sources' => ['userpass' => 'passkey'],
        ])), $sspConfig);
        $session = Session::getSessionFromRequest();

        $authSources = Configuration::loadFromArray([
            'passkey' => [
                'ucomfa:Passkey',
                'static_users' => [
                    'alice' => [
                        'uid' => ['alice'],
                        'mail' => ['alice@example.org'],
                    ],
                ],
            ],
        ], '[ARRAY]', 'simplesaml');
        Configuration::setPreLoadedConfig($authSources, 'authsources.php');

        /** @var array<string, mixed>|null $capturedState */
        $capturedState = null;
        $attrs = [
            'uid' => ['alice'],
            'mail' => ['alice@example.org'],
        ];
        $state = [
            PasskeyLoginController::STATE_VERIFIED_UID => 'alice',
            PasskeyLoginController::STATE_VERIFIED_ATTRS => $attrs,
            Passkey::AUTHID_KEY => 'passkey',
            UserPassBase::AUTHID => 'userpass',
            'LoginCompletedHandler' => static function (array $completed) use (&$capturedState): void {
                $capturedState = $completed;
                throw new RuntimeException('completed');
            },
        ];

        $controller = new PasskeyLoginController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            inlineStateLoader: static fn (string $id): array => $state,
        );

        $response = $controller->completeInline(new Request(query: ['AuthState' => 'auth-inline-1']));
        $this->assertInstanceOf(RunnableResponse::class, $response);

        try {
            $response->sendContent();
            self::fail('Expected LoginCompletedHandler to intercept completeAuth');
        } catch (RuntimeException $e) {
            $this->assertSame('completed', $e->getMessage());
        }

        $this->assertIsArray($capturedState);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $capturedState['saml:AuthnContextClassRef'] ?? null);
        $this->assertTrue($capturedState[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame($attrs, $capturedState['Attributes'] ?? null);
        $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_UID, $capturedState);
        $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_ATTRS, $capturedState);
        $this->assertArrayNotHasKey(Passkey::AUTHID_KEY, $capturedState);
        $this->assertSame('alice', $capturedState[MfaFilter::STATE_PASSKEY_UID] ?? null);
        $this->assertTrue($services->reauth($session)->isRecentlyVerified('alice'));
    }
}
