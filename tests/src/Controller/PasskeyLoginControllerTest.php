<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

use function str_contains;

final class PasskeyLoginControllerTest extends MfaTestCase
{
    /**
     * @return array<string, array{0: array<string, mixed>, 1: bool}>
     */
    public static function waysToThePage(): array
    {
        $password = ['userpass' => []];
        $passkey = ['passkey' => []];

        return [
            'source of the IdP' => [[], false],
            'selector' => [[MultiAuth::SOURCESID => $password + $passkey], true],
            'selector skipped, no other source fits' => [[MultiAuth::SOURCESID => $passkey], false],
        ];
    }


    /**
     * @param array<string, mixed> $state
     */
    #[DataProvider('waysToThePage')]
    public function testOffersToGoBackOnlyIfThereIsASelector(array $state, bool $offered): void
    {
        $sspConfig = $this->loadSspConfig();
        $controller = new PasskeyLoginController(
            sspConfig: $sspConfig,
            services: $this->createServices(sspConfig: $sspConfig),
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
        );

        $resp = $controller->index(new Request(query: ['AuthState' => 'auth1']));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        $this->assertStringContainsString('Continue with Passkey', $html);
        $this->assertSame($offered, str_contains($html, 'data-ucomfa-back="1"'));
        $this->assertSame($offered, str_contains($html, 'Use username and password'));
    }


    public function testCompleteFlagReturnsRunnableResponseThatFinalizesRefedsMfa(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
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

        PasskeyAssertion::enroll($services, 'alice', 'cred-alice');
        /** @var array<string, mixed>|null $capturedState */
        $capturedState = null;
        $attrs = [
            'uid' => ['alice'],
            'mail' => ['alice@example.org'],
        ];
        $state = [
            PasskeyLoginController::STATE_VERIFIED_UID => 'alice',
            PasskeyLoginController::STATE_VERIFIED_ATTRS => $attrs,
            MfaFilter::STATE_PASSKEY_ID => $services->repository->methodIds('alice')[0],
            Passkey::AUTHID_KEY => 'passkey',
            'LoginCompletedHandler' => static function (array $completed) use (&$capturedState): void {
                $capturedState = $completed;
                throw new RuntimeException('completed');
            },
        ];

        $controller = new PasskeyLoginController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => $state,
        );

        $response = $controller->index(new Request(query: ['AuthState' => 'auth-inline-1', 'complete' => '1']));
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
        $this->assertTrue($services->reauth($session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }
}
