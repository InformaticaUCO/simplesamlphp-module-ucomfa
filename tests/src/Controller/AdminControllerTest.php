<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Error;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucomfa\Controller\AdminController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function preg_match;

final class AdminControllerTest extends MfaTestCase
{
    public function testSearchResetRequiresReasonAndLogsAudit(): void
    {
        $sspConfig = $this->loadSspConfig('en');
        $services = $this->createServices(sspConfig: $sspConfig);
        $services->repository->saveTotp('alice', 'enc');
        $services->recoveryCodes->generateForUser('alice');

        $controller = new AdminController(
            sspConfig: $sspConfig,
            services: $services,
            authUtils: $this->createStub(Utils\Auth::class),
            menu: new Menu(),
            session: Session::getSessionFromRequest(),
        );

        $indexResp = $controller->index(new Request(query: ['uid' => 'alice']));
        $this->assertInstanceOf(Template::class, $indexResp);
        $html = $indexResp->getContents();
        $this->assertStringContainsString('MFA status for alice', $html);
        $this->assertStringNotContainsString('enc', $html);

        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m);
        $token = $m[1] ?? self::fail('Missing CSRF token');

        // Missing reason is rejected
        $missingReason = $controller->reset(Request::create('/admin/reset', 'POST', [
            'csrf_token' => $token,
            'uid' => 'alice',
            'scope' => 'all',
            'reason' => '',
        ]));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $missingReason->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));

        // Valid reset clears MFA and writes audit log
        $okResp = $controller->reset(Request::create('/admin/reset', 'POST', [
            'csrf_token' => $token,
            'uid' => 'alice',
            'scope' => 'all',
            'reason' => 'In-person ID verification at helpdesk',
        ]));
        $this->assertSame(Response::HTTP_FOUND, $okResp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));

        $auditResp = $controller->audit(new Request(query: ['target' => 'alice']));
        $this->assertInstanceOf(Template::class, $auditResp);
        $auditHtml = $auditResp->getContents();
        $this->assertStringContainsString('admin_reset_all', $auditHtml);
        $this->assertStringContainsString('In-person ID verification at helpdesk', $auditHtml);
    }


    public function testConfigPageHookAndSpanishTranslation(): void
    {
        require_once __DIR__ . '/../../../hooks/hook_configpage.php';

        $sspConfig = $this->loadSspConfig('es');
        $template = new Template($sspConfig, 'ucomfa:admin/audit.twig');
        $template->data['useAdminMenu'] = false;
        $template->data['entries'] = [];
        $template->data['filterTarget'] = '';
        $template->data['filterActor'] = '';
        $template->data['filterAction'] = '';
        $template->data['adminUrl'] = '/admin';
        $template->data['auditUrl'] = '/admin/audit';
        $template->data['links'] = [];

        ucomfa_hook_configpage($template);
        $this->assertNotEmpty($template->data['links']);
        $this->assertStringContainsString('Registro de Auditoría MFA', $template->getContents());
    }


    public function testUnauthorizedDelegatedAdminIsRejected(): void
    {
        $sspConfig = $this->loadSspConfig('en');
        $services = $this->createServices($this->defaultMfaConfig(), $sspConfig);

        $auth = $this->createStub(\SimpleSAML\Auth\Simple::class);
        $auth->method('getAttributes')->willReturn(['uid' => ['student']]);
        $auth->method('getAuthData')->willReturn(MfaConfig::REFEDS_MFA_CONTEXT);

        $controller = new AdminController(
            sspConfig: $sspConfig,
            services: $services,
            authUtils: $this->createStub(Utils\Auth::class),
            menu: new Menu(),
            session: Session::getSessionFromRequest(),
            adminAuthOverride: $auth,
        );

        $this->expectException(Error\Error::class);
        $controller->index(new Request());
    }
}
