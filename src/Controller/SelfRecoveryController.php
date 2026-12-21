<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function count;
use function in_array;
use function is_array;
use function is_string;
use function mb_strtolower;
use function preg_replace;
use function trim;

/**
 * Online MFA self-revocation controller using configured external eID AuthSources.
 */
final class SelfRecoveryController
{
    private const string CSRF_SCOPE = 'self_recovery';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var callable(string): array<string, mixed> */
    private $stateLoader;

    /** @var callable(string): \SimpleSAML\Auth\Simple */
    private $authFactory;


    /**
     * @param (callable(string): array<string, mixed>)|null $stateLoader
     * @param (callable(string): \SimpleSAML\Auth\Simple)|null $authFactory
     */
    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?callable $stateLoader = null,
        ?callable $authFactory = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->stateLoader = $stateLoader ?? static function (string $stateId): array {
            /** @var array<string, mixed> $loaded */
            $loaded = State::loadState($stateId, MfaFilter::STAGE_VERIFY);

            return $loaded;
        };
        $this->authFactory = $authFactory ?? fn (string $source): Simple => new Simple($source, null, $this->session);
    }


    public function index(Request $request): Response
    {
        $config = $this->services->config;
        if (!$config->selfRecoveryEnabled || $config->selfRecoveryAuthSources === []) {
            throw new Error\NotFound('Self-recovery is not enabled.');
        }

        $stateId = $request->query->get('StateId') ?? ($request->request->all()['StateId'] ?? '');
        $stateId = is_string($stateId) ? $stateId : '';

        [$uid, $targetAttrs, $mail] = $this->resolveTargetIdentity($stateId);

        $selectedEid = $request->query->get('eid') ?? ($request->request->all()['eid'] ?? '');
        $selectedEid = is_string($selectedEid) ? $selectedEid : '';

        if ($selectedEid === '' && count($config->selfRecoveryAuthSources) === 1 && $request->isMethod('GET')) {
            $params = ['eid' => $config->selfRecoveryAuthSources[0]];
            if ($stateId !== '') {
                $params['StateId'] = $stateId;
            }

            return new RedirectResponse(Module::getModuleURL('ucomfa/self-recovery', $params));
        }

        $eidVerified = false;
        $matchSucceeded = false;
        $errorMessage = null;

        if ($selectedEid !== '') {
            if (!in_array($selectedEid, $config->selfRecoveryAuthSources, true)) {
                throw new Error\BadRequest('Invalid self-recovery AuthSource.');
            }

            $eidAuth = ($this->authFactory)($selectedEid);
            $eidAuth->requireAuth();

            $eidAttrs = $eidAuth->getAttributes();
            $matchSpec = $config->resolveSelfRecoveryMatch($selectedEid);
            $expectedMatch = $config->extractFirstAttribute($targetAttrs, $matchSpec['user']);
            $eidMatch = $config->extractFirstAttribute($eidAttrs, $matchSpec['eid']);
            $eidVerified = true;

            if ($this->valuesMatch($expectedMatch, $eidMatch, $matchSpec['strip_prefix'])) {
                $matchSucceeded = true;
            } else {
                $reason = match (true) {
                    $expectedMatch === null || trim($expectedMatch) === '' => 'missing_user_attribute',
                    $eidMatch === null || trim($eidMatch) === '' => 'missing_eid_attribute',
                    default => 'value_mismatch',
                };
                Logger::warning(
                    'ucomfa: self-recovery match failed for source=' . $selectedEid
                    . ' user_attr=' . $matchSpec['user']
                    . ' eid_attr=' . $matchSpec['eid']
                    . ' reason=' . $reason,
                );
                $this->services->audit->log(
                    $uid,
                    $uid,
                    'self_recovery_rejected',
                    $selectedEid . ': ' . $reason,
                    $request->getClientIp(),
                );
                $errorMessage = Translate::noop(
                    'The verified electronic identity does not match the account being recovered.',
                );
            }
        }

        if ($request->isMethod('POST')) {
            if (!$this->services->csrf($this->session)->isValidRequest($request, self::CSRF_SCOPE)) {
                return $this->renderTemplate(
                    $stateId,
                    $uid,
                    $selectedEid,
                    $eidVerified,
                    $matchSucceeded,
                    Translate::noop('The page has expired. Please try again.'),
                )->setStatusCode(Response::HTTP_FORBIDDEN);
            }

            if (!$matchSucceeded) {
                return $this->renderTemplate(
                    $stateId,
                    $uid,
                    $selectedEid,
                    $eidVerified,
                    false,
                    $errorMessage ?? Translate::noop('Identity verification is required before revoking MFA.'),
                )->setStatusCode(Response::HTTP_FORBIDDEN);
            }

            $this->services->repository->revokeAllForUser($uid);
            $this->services->sessionMark($this->session)->clear($uid);
            $this->services->reauth($this->session)->clear($uid);
            $this->services->audit->log($uid, $uid, 'self_recovery', $selectedEid, $request->getClientIp());
            $this->services->notifier->notify($mail, $uid, 'self_recovery', $selectedEid);

            $redirectTarget = $stateId !== ''
                ? Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId])
                : Module::getModuleURL('ucomfa/');
            $response = new RedirectResponse($redirectTarget);
            $response->headers->setCookie($this->services->trustedDevices->clearCookie($request));

            return $response;
        }

        return $this->renderTemplate($stateId, $uid, $selectedEid, $eidVerified, $matchSucceeded, $errorMessage);
    }


    /**
     * @return array{0: string, 1: array<string, mixed>, 2: string}
     */
    private function resolveTargetIdentity(string $stateId): array
    {
        $config = $this->services->config;
        if ($stateId !== '') {
            $state = ($this->stateLoader)($stateId);
            /** @var array<string, mixed> $attrs */
            $attrs = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        } else {
            $auth = ($this->authFactory)($this->services->portalAuthSource());
            $auth->requireAuth();
            $attrs = $auth->getAttributes();
        }

        $uid = $config->extractUid($attrs);
        if ($uid === null || $uid === '') {
            throw new Error\BadRequest('Missing user identifier.');
        }

        $mail = $config->extractFirstAttribute($attrs, $config->mailAttribute) ?? '';

        return [$uid, $attrs, $mail];
    }


    private function valuesMatch(?string $expected, ?string $actual, bool $stripPrefix): bool
    {
        if ($expected === null || $actual === null) {
            return false;
        }
        $expectedNorm = mb_strtolower(trim($expected));
        $actualNorm = mb_strtolower(trim($actual));
        if ($expectedNorm === '' || $actualNorm === '') {
            return false;
        }
        if ($expectedNorm === $actualNorm) {
            return true;
        }
        if (!$stripPrefix) {
            return false;
        }

        $expectedSuffix = preg_replace('/^.*[\/:]/', '', $expectedNorm) ?? '';
        $actualSuffix = preg_replace('/^.*[\/:]/', '', $actualNorm) ?? '';

        return $expectedSuffix !== '' && $expectedSuffix === $actualSuffix;
    }


    private function renderTemplate(
        string $stateId,
        string $uid,
        string $selectedEid,
        bool $eidVerified,
        bool $matchSucceeded,
        ?string $errorMessage,
    ): Template {
        $config = $this->services->config;
        $t = new Template($this->sspConfig, 'ucomfa:recovery/self_revoke.twig');
        $t->data['stateId'] = $stateId;
        $t->data['uid'] = $uid;
        $t->data['selectedEid'] = $selectedEid;
        $t->data['eidSources'] = $config->selfRecoveryAuthSources;
        $t->data['eidLabels'] = $config->selfRecoveryLabels;
        $t->data['eidVerified'] = $eidVerified;
        $t->data['matchSucceeded'] = $matchSucceeded;
        $t->data['errorMessage'] = $errorMessage;
        $t->data['selfRecoveryUrl'] = Module::getModuleURL('ucomfa/self-recovery');
        $t->data['backUrl'] = $stateId !== ''
            ? Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId])
            : Module::getModuleURL('ucomfa/');
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);

        return $t;
    }
}
