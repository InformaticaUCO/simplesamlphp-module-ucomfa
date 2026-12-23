<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Module\ucomfa\Controller\AdminController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Who gets into the panel when it is delegated to a saml:SP, with the real session and AuthSource lookup.
 */
final class AdminControllerDelegatedAccessTest extends MfaTestCase
{
    private const string HELPDESK_SP = 'helpdesk-sp';

    private const string PASSWORD_CONTEXT = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->useAdminAuthSource(self::HELPDESK_SP);
        $this->session = Session::getSessionFromRequest();
        $this->services->repository->saveTotp('alice', 'enc');
    }


    private function useAdminAuthSource(string $authSource): void
    {
        $this->services = $this->createServices(
            new MfaConfig(
                rpId: 'localhost',
                allowedOrigins: ['http://localhost'],
                encryptionKey: self::ENCRYPTION_KEY,
                adminAuthSource: $authSource,
                adminAllowedUids: ['operator', 'admin'],
            ),
            $this->sspConfig,
        );
    }


    private function controller(?Utils\Auth $authUtils = null, ?Simple $auth = null): AdminController
    {
        return new AdminController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            authUtils: $authUtils,
            session: $this->session,
            adminAuthOverride: $auth,
        );
    }


    private function loginOperator(?string $context, string $uid = 'operator'): void
    {
        $this->loginSession(
            $this->session,
            self::HELPDESK_SP,
            attributes: ['uid' => [$uid]],
            persistentAuthData: ['saml:sp:AuthnContext' => $context],
        );
    }


    private function call(string $endpoint, ?AdminController $controller = null): Response
    {
        $controller ??= $this->controller();

        return match ($endpoint) {
            'index' => $controller->index(new Request(query: ['uid' => 'alice'])),
            'audit' => $controller->audit(new Request()),
            default => $controller->reset(Request::create('/admin/reset', 'POST', [
                'csrf_token' => $this->services->csrf($this->session)->token('admin'),
                'uid' => 'alice',
                'scope' => 'all',
                'reason' => 'Verified in person',
            ])),
        };
    }


    private function assertRefused(string $endpoint): void
    {
        try {
            $this->call($endpoint);
            self::fail($endpoint . ' let the operator in');
        } catch (Error\Error $e) {
            $this->assertSame('UNAUTHORIZED', $e->getErrorCode());
        }

        $this->assertTrue($this->services->repository->hasAnyMethod('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    /**
     * @return array<string, array{string}>
     */
    public static function endpoints(): array
    {
        return ['index' => ['index'], 'reset' => ['reset'], 'audit' => ['audit']];
    }


    /**
     * @return iterable<string, array{string, string|null}>
     */
    public static function endpointsWithoutMfa(): iterable
    {
        foreach (['index', 'reset', 'audit'] as $endpoint) {
            yield $endpoint . ', password' => [$endpoint, self::PASSWORD_CONTEXT];
            yield $endpoint . ', no context' => [$endpoint, null];
        }
    }


    #[DataProvider('endpointsWithoutMfa')]
    public function testAuthorizedOperatorWithoutRefedsMfaIsRefused(string $endpoint, ?string $context): void
    {
        $this->loginOperator($context);

        $this->assertRefused($endpoint);
    }


    #[DataProvider('endpoints')]
    public function testAuthorizedOperatorWithRefedsMfaGetsInWithoutTheAdminMenu(string $endpoint): void
    {
        // A uid equal to the built-in administrator's name must not bring its menu
        $this->loginOperator(MfaConfig::REFEDS_MFA_CONTEXT, 'admin');

        $response = $this->call($endpoint);

        if ($response instanceof Template) {
            $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
            $this->assertFalse($response->data['useAdminMenu']);
            $this->assertArrayNotHasKey('menu', $response->data);
        } else {
            $this->assertSame(Response::HTTP_FOUND, $response->getStatusCode());
            $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        }
    }


    #[DataProvider('endpoints')]
    public function testUnauthorizedUserWithRefedsMfaIsRefused(string $endpoint): void
    {
        $this->loginOperator(MfaConfig::REFEDS_MFA_CONTEXT, 'student');

        $this->assertRefused($endpoint);
    }


    /**
     * @return array<string, array{string, bool}>
     */
    public static function administratorSessions(): array
    {
        return [
            'delegated panel' => [self::HELPDESK_SP, false],
            'delegated panel, also signed in as an operator without MFA' => [self::HELPDESK_SP, true],
            'built-in panel' => ['admin', false],
        ];
    }


    #[DataProvider('administratorSessions')]
    public function testSimpleSamlAdministratorGetsInWithMenuAndCanReset(string $authSource, bool $operatorToo): void
    {
        $this->useAdminAuthSource($authSource);
        $this->loginSession($this->session, 'admin', attributes: ['user' => ['admin']]);
        if ($operatorToo) {
            $this->loginOperator(self::PASSWORD_CONTEXT);
        }

        foreach (['index', 'audit'] as $endpoint) {
            $page = $this->call($endpoint);
            $this->assertInstanceOf(Template::class, $page);
            $this->assertTrue($page->data['useAdminMenu']);
            $this->assertIsArray($page->data['menu']);
            $this->assertArrayHasKey('logout', $page->data['menu']);
        }

        $this->assertSame(Response::HTTP_FOUND, $this->call('reset')->getStatusCode());
        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        $this->assertSame('admin', $this->services->repository->queryAuditLog()[0]->actorUid);
    }


    #[DataProvider('endpoints')]
    public function testDelegatedPanelSendsVisitorsToTheHelpdeskLogin(string $endpoint): void
    {
        $authUtils = $this->createMock(Utils\Auth::class);
        $authUtils->method('isAdmin')->willReturn(false);
        $authUtils->expects($this->never())->method('requireAdmin');
        $helpdesk = $this->createStub(Simple::class);
        $helpdesk->method('requireAuth')->willThrowException(new RuntimeException('helpdesk login'));

        $this->expectExceptionMessage('helpdesk login');
        $this->call($endpoint, $this->controller($authUtils, $helpdesk));
    }
}
