<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\AdminController;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\SelfRecoveryController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Yaml\Yaml;

use function array_diff;
use function array_keys;
use function array_unique;
use function array_values;
use function dirname;
use function explode;
use function in_array;
use function json_encode;
use function sort;

/**
 * A valid CSRF token only opens the POST routes of its own scope.
 */
final class CsrfScopeTest extends MfaTestCase
{
    private const array SCOPES = ['portal', 'verify', 'passkey_login', 'self_recovery', 'admin'];

    /** Scope of each POST route; "enroll" is the same route within a login, with its stateId */
    private const array ROUTES = [
        'ucomfa-api-passwordless-options' => 'passkey_login',
        'ucomfa-api-passwordless-verify' => 'passkey_login',
        'ucomfa-verify' => 'verify',
        'ucomfa-api-auth-options' => 'verify',
        'ucomfa-api-auth-verify' => 'verify',
        'ucomfa-portal-logout' => 'portal',
        'ucomfa-api-register-options' => 'portal',
        'ucomfa-api-register-options enroll' => 'verify',
        'ucomfa-api-register-verify' => 'portal',
        'ucomfa-api-register-verify enroll' => 'verify',
        'ucomfa-api-reauth-webauthn-options' => 'portal',
        'ucomfa-api-reauth-webauthn-verify' => 'portal',
        'ucomfa-api-reauth-totp-verify' => 'portal',
        'ucomfa-totp-setup' => 'portal',
        'ucomfa-recovery-codes' => 'portal',
        'ucomfa-revoke' => 'portal',
        'ucomfa-self-recovery' => 'self_recovery',
        'ucomfa-admin-reset' => 'admin',
    ];

    /** Only starts the passkey login of a pending login, whose AuthState is as unguessable as a token */
    private const array WITHOUT_TOKEN = ['ucomfa-passkey-delegate'];


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = $this->createServices(
            $this->defaultMfaConfig(
                MfaConfig::MODE_REQUIRED,
                selfRecoveryEnabled: true,
                selfRecoveryAuthSources: ['eid'],
            ),
            $this->sspConfig,
        );
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session);
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret('JBSWY3DPEHPK3PXP'));
        $this->services->reauth($this->session)->markVerified('alice');
    }


    public function testEveryPostRouteHasAScope(): void
    {
        $known = self::WITHOUT_TOKEN;
        foreach (array_keys(self::ROUTES) as $route) {
            $known[] = explode(' ', $route)[0];
        }
        $known = array_values(array_unique($known));
        $routes = array_keys(self::postRoutes());
        sort($known);
        sort($routes);

        $this->assertSame($routes, $known);
    }


    /**
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function routes(): iterable
    {
        foreach (self::ROUTES as $route => $scope) {
            yield $route => [$route, $scope];
        }
    }


    #[DataProvider('routes')]
    public function testTokensOfOtherScopesAreRefused(string $route, string $scope): void
    {
        foreach (array_diff(self::SCOPES, [$scope]) as $other) {
            $this->assertSame(Response::HTTP_FORBIDDEN, $this->post($route, $other)->getStatusCode(), $other);
        }
        $this->assertNotNull($this->services->repository->getTotp('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());

        $this->assertNotSame(Response::HTTP_FORBIDDEN, $this->post($route, $scope)->getStatusCode(), $scope);
    }


    private function post(string $route, string $scope): Response
    {
        [$name, $variant] = explode(' ', $route) + [1 => ''];
        [$class, $method] = explode('::', self::postRoutes()[$name]);
        $withState = $variant === 'enroll' || !in_array($name, [
            'ucomfa-api-register-options',
            'ucomfa-api-register-verify',
        ], true);
        $verifyId = $this->state(MfaFilter::STAGE_VERIFY);
        $isRecovery = $name === 'ucomfa-self-recovery';
        $request = Request::create('/', 'POST', [
            'csrf_token' => $this->services->csrf($this->session)->token($scope),
            'StateId' => $verifyId,
            'method' => 'enroll_totp',
            'uid' => 'alice',
            'reason' => 'Verified in person',
        ] + ($isRecovery ? ['eid' => 'eid'] : []), content: (string) json_encode([
            'authStateId' => $this->state(Passkey::STAGE_LOGIN),
            'credential' => ['id' => 'unknown'],
        ] + ($withState ? ['stateId' => $verifyId] : [])));

        $controller = $this->controller($class);
        $response = $name === 'ucomfa-revoke'
            ? $this->portal()->revoke($request, 'totp')
            : $controller->{$method}($request);
        $this->assertInstanceOf(Response::class, $response);

        return $response;
    }


    private function controller(string $class): object
    {
        return match ($class) {
            PortalController::class => $this->portal(),
            WebAuthnApiController::class => new WebAuthnApiController($this->services, $this->session, $this->auth()),
            VerifyController::class => new VerifyController($this->sspConfig, $this->services, $this->session),
            SelfRecoveryController::class => new SelfRecoveryController(
                $this->sspConfig,
                $this->services,
                $this->session,
                authFactory: fn (): Simple => $this->auth(),
            ),
            AdminController::class => new AdminController(
                sspConfig: $this->sspConfig,
                services: $this->services,
                session: $this->session,
                adminAuthOverride: $this->auth('admin1'),
            ),
            default => self::fail('No controller for ' . $class),
        };
    }


    private function portal(): PortalController
    {
        return new PortalController($this->sspConfig, $this->services, $this->session, $this->auth());
    }


    private function auth(string $uid = 'alice'): Simple
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => [$uid], 'schacPersonalUniqueID' => ['1']]);
        $auth->method('getAuthData')->willReturn(MfaConfig::REFEDS_MFA_CONTEXT);

        return $auth;
    }


    /**
     * The pending login of someone without methods, who may enroll the first one.
     */
    private function state(string $stage): string
    {
        $state = [
            'Attributes' => ['uid' => ['newcomer'], 'schacPersonalUniqueID' => ['1']],
            'Source' => ['auth' => self::IDP_AUTH],
            MfaFilter::STATE_ENROLLMENT_REQUIRED => true,
        ];
        $this->services->sessionMark($this->session)->bindState($state);

        return State::saveState($state, $stage);
    }


    /**
     * @return array<string, string> Controller of each route that accepts POST
     */
    private static function postRoutes(): array
    {
        $found = [];
        /** @var array<string, array{defaults: array{_controller: string}, methods: list<string>}> $routes */
        $routes = Yaml::parseFile(dirname(__DIR__, 3) . '/routing/routes/routes.yml');
        foreach ($routes as $name => $route) {
            if (in_array('POST', $route['methods'], true)) {
                $found[$name] = $route['defaults']['_controller'];
            }
        }

        return $found;
    }
}
