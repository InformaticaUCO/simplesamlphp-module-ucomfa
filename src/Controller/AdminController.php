<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function in_array;
use function is_array;
use function is_string;
use function sprintf;
use function trim;
use function var_export;

/**
 * Helpdesk / Admin panel (/module.php/ucomfa/admin) for inspecting user MFA state, resetting, and auditing.
 */
final class AdminController
{
    private const string CSRF_SCOPE = 'admin';

    private const string SESSION_FLASH = 'ucomfa:admin_flash';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Utils\Auth $authUtils;

    private Menu $menu;

    private Session $session;

    private ?Simple $adminAuthOverride;


    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Utils\Auth $authUtils = null,
        ?Menu $menu = null,
        ?Session $session = null,
        ?Simple $adminAuthOverride = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->authUtils = $authUtils ?? new Utils\Auth();
        $this->menu = $menu ?? new Menu();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->adminAuthOverride = $adminAuthOverride;
    }


    public function index(Request $request): Response
    {
        $actorUid = $this->requireAdminAccess();
        $targetUid = trim((string) ($request->query->get('uid') ?? ''));

        $summary = null;
        $recentAudit = [];
        if ($targetUid !== '') {
            $passkeys = $this->services->repository->listWebAuthnCredentials($targetUid);
            $totp = $this->services->repository->getTotp($targetUid);
            $unusedCodes = $this->services->repository->countRecoveryCodes($targetUid);
            $trustedDevices = $this->services->repository->listActiveTrustedDevices($targetUid);
            $recentAudit = $this->services->repository->queryAuditLog(targetUid: $targetUid, limit: 20);

            $summary = [
                'uid' => $targetUid,
                'passkeys' => $passkeys,
                'hasTotp' => $totp !== null,
                'totpLastUsed' => $totp?->lastUsedAt,
                'totpCreatedAt' => $totp?->createdAt,
                'unusedCodesCount' => $unusedCodes,
                'trustedDevicesCount' => count($trustedDevices),
                'hasAnyMethod' => $passkeys !== [] || $totp !== null,
            ];
        }

        $t = $this->createTemplate('ucomfa:admin/index.twig');
        $t->data['actorUid'] = $actorUid;
        $t->data['searchUid'] = $targetUid;
        $t->data['summary'] = $summary;
        $t->data['recentAudit'] = $recentAudit;
        $t->data['flash'] = $this->consumeFlash();
        $t->data['adminUrl'] = Module::getModuleURL('ucomfa/admin');
        $t->data['resetUrl'] = Module::getModuleURL('ucomfa/admin/reset');
        $t->data['auditUrl'] = Module::getModuleURL('ucomfa/admin/audit');
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);

        return $this->finalizeTemplate($t);
    }


    public function reset(Request $request): Response
    {
        $actorUid = $this->requireAdminAccess();
        $all = $request->request->all();
        $targetUid = trim(is_string($all['uid'] ?? null) ? $all['uid'] : '');
        $scope = trim(is_string($all['scope'] ?? null) ? $all['scope'] : 'all');
        $reason = trim(is_string($all['reason'] ?? null) ? $all['reason'] : '');
        $targetMail = trim(is_string($all['mail'] ?? null) ? $all['mail'] : '');

        if (!$this->services->csrf($this->session)->isValidRequest($request, self::CSRF_SCOPE)) {
            $this->setFlash('error', Translate::noop('The request is not valid or the page has expired.'));
            $indexReq = new Request(query: $targetUid !== '' ? ['uid' => $targetUid] : []);

            return $this->index($indexReq)->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        if ($targetUid === '' || $reason === '') {
            $this->setFlash('error', Translate::noop('Both user identifier and reason are required.'));
            $indexReq = new Request(query: $targetUid !== '' ? ['uid' => $targetUid] : []);

            return $this->index($indexReq)->setStatusCode(Response::HTTP_BAD_REQUEST);
        }

        if (!in_array($scope, ['all', 'passkeys', 'totp', 'trusted'], true)) {
            throw new Error\BadRequest('Invalid reset scope: ' . $scope);
        }

        $action = match ($scope) {
            'passkeys' => 'admin_reset_passkeys',
            'totp' => 'admin_reset_totp',
            'trusted' => 'admin_reset_trusted',
            default => 'admin_reset_all',
        };

        $this->services->repository->audit($actorUid, $targetUid, $action, $reason, $request->getClientIp());
        switch ($scope) {
            case 'passkeys':
                $this->services->repository->deleteAllWebAuthnCredentials($targetUid);
                break;
            case 'totp':
                $this->services->repository->deleteTotp($targetUid);
                break;
            case 'trusted':
                $this->services->repository->deleteAllTrustedDevices($targetUid);
                break;
            default:
                $this->services->repository->revokeAllForUser($targetUid);
                break;
        }

        if ($targetMail !== '') {
            $this->services->notifier->notify($targetMail, $targetUid, $action, $reason);
        }

        $this->setFlash('success', Translate::noop('MFA reset completed and recorded in audit log.'));

        return new RedirectResponse(Module::getModuleURL('ucomfa/admin', ['uid' => $targetUid]));
    }


    public function audit(Request $request): Response
    {
        $actorUid = $this->requireAdminAccess();
        $targetUid = trim((string) ($request->query->get('target') ?? ''));
        $filterActor = trim((string) ($request->query->get('actor') ?? ''));
        $action = trim((string) ($request->query->get('action') ?? ''));

        $entries = $this->services->repository->queryAuditLog(
            targetUid: $targetUid !== '' ? $targetUid : null,
            actorUid: $filterActor !== '' ? $filterActor : null,
            action: $action !== '' ? $action : null,
            limit: 100,
        );

        $t = $this->createTemplate('ucomfa:admin/audit.twig');
        $t->data['actorUid'] = $actorUid;
        $t->data['entries'] = $entries;
        $t->data['filterTarget'] = $targetUid;
        $t->data['filterActor'] = $filterActor;
        $t->data['filterAction'] = $action;
        $t->data['adminUrl'] = Module::getModuleURL('ucomfa/admin');
        $t->data['auditUrl'] = Module::getModuleURL('ucomfa/admin/audit');

        return $this->finalizeTemplate($t);
    }


    private function requireAdminAccess(): string
    {
        // Emergency access: must work even when the helpdesk login does not
        if ($this->authUtils->isAdmin()) {
            return 'admin';
        }

        $config = $this->services->config;
        if ($config->adminAuthSource === 'admin' && $this->adminAuthOverride === null) {
            $this->authUtils->requireAdmin();
            return 'admin';
        }

        $auth = $this->adminAuthOverride ?? new Simple($config->adminAuthSource, null, $this->session);
        $auth->requireAuth();

        $context = $auth->getAuthData('saml:sp:AuthnContext');
        if ($context !== MfaConfig::REFEDS_MFA_CONTEXT) {
            Logger::error(sprintf(
                'ucomfa: /admin refused: the login through "%s" asserted %s instead of REFEDS MFA. Check its'
                . ' AuthnContextClassRef; the operator stays refused until that session is closed.',
                $config->adminAuthSource,
                var_export($context, true),
            ));
            throw new Error\Error('UNAUTHORIZED');
        }

        $attributes = $auth->getAttributes();
        $uid = $config->extractUid($attributes) ?? '';
        if (!$config->isAdminAuthorized($uid, $attributes)) {
            throw new Error\Error('UNAUTHORIZED');
        }

        return $uid;
    }


    private function createTemplate(string $name): Template
    {
        $t = new Template($this->sspConfig, $name);
        $t->data['useAdminMenu'] = $this->authUtils->isAdmin();
        if ($t->data['useAdminMenu']) {
            $t->addTemplatesFromModule('admin');
            $t->getLocalization()->addModuleDomain('admin');
            Translate::addDefaultDomain('admin');
            $this->menu->addOption('logout', $this->authUtils->getAdminLogoutURL(), Translate::noop('Log out'));
        }

        return $t;
    }


    private function finalizeTemplate(Template $t): Template
    {
        if ($t->data['useAdminMenu']) {
            return $this->menu->insert($t);
        }

        return $t;
    }


    private function setFlash(string $type, string $message): void
    {
        $this->session->setData(self::SESSION_FLASH, 'msg', ['type' => $type, 'message' => $message], 120);
    }


    /**
     * @return array{type: string, message: string}|null
     */
    private function consumeFlash(): ?array
    {
        $flash = $this->session->getData(self::SESSION_FLASH, 'msg');
        $this->session->deleteData(self::SESSION_FLASH, 'msg');
        if (!is_array($flash) || !is_string($flash['type'] ?? null) || !is_string($flash['message'] ?? null)) {
            return null;
        }

        return ['type' => $flash['type'], 'message' => $flash['message']];
    }
}
