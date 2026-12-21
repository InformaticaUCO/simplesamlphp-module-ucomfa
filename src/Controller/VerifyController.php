<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function is_array;
use function is_string;
use function trim;

/**
 * Handles interactive 2FA challenge verification during login (/module.php/ucomfa/verify).
 */
final class VerifyController
{
    private const string CSRF_SCOPE = 'verify';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var callable(string): array<string, mixed> */
    private $stateLoader;

    /** @var callable(array<string, mixed>): \Symfony\Component\HttpFoundation\Response */
    private $resumeHandler;


    /**
     * @param (callable(string): array<string, mixed>)|null $stateLoader
     * @param (callable(array<string, mixed>): \Symfony\Component\HttpFoundation\Response)|null $resumeHandler
     */
    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?callable $stateLoader = null,
        ?callable $resumeHandler = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->stateLoader = $stateLoader ?? static function (string $stateId): array {
            /** @var array<string, mixed> $loaded */
            $loaded = State::loadState($stateId, MfaFilter::STAGE_VERIFY);

            return $loaded;
        };
        $this->resumeHandler = $resumeHandler ?? static fn (array $state): Response =>
            new RunnableResponse([ProcessingChain::class, 'resumeProcessing'], [$state]);
    }


    public function index(Request $request): Response
    {
        $stateId = $this->extractStateId($request);
        $state = ($this->stateLoader)($stateId);
        $marks = $this->services->sessionMark($this->session);

        $completed = !empty($state[MfaFilter::STATE_COMPLETED]);
        if (($completed || isset($state[MfaFilter::STATE_AUTHENTICATION])) && !$marks->isCurrent($state)) {
            State::deleteState($state);
            throw new Error\NoState();
        }
        if ($completed) {
            return $this->resume($state);
        }

        $config = $this->services->config;
        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $config->extractFirstAttribute($attributes, $config->uidAttribute);
        if ($uid === null || $uid === '') {
            throw new Error\BadRequest('Missing user identifier in authentication state.');
        }

        $mail = $config->extractFirstAttribute($attributes, $config->mailAttribute) ?? '';
        $passkeys = $this->services->repository->listWebAuthnCredentials($uid);
        $totp = $this->services->repository->getTotp($uid);
        $unusedCodes = $this->services->repository->countUnusedRecoveryCodes($uid);
        $hasNoMethods = ($passkeys === [] && $totp === null);
        if ($hasNoMethods && !MfaFilter::policyRequiresMfa($state, $attributes, $config)) {
            $this->session->deleteData(PortalController::SESSION_RETURN_STATE_ID, $uid);
            $state[MfaFilter::STATE_COMPLETED] = true;

            return $this->resume($state);
        }
        $enrollmentRequired = $hasNoMethods;

        if (!$enrollmentRequired && $marks->isSatisfiedBy($state, $uid)) {
            $this->session->deleteData(PortalController::SESSION_RETURN_STATE_ID, $uid);
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[MfaFilter::STATE_COMPLETED] = true;

            return $this->resume($state);
        }

        if ($enrollmentRequired) {
            return $this->renderTemplate(
                stateId: $stateId,
                uid: $uid,
                hasPasskey: false,
                hasTotp: false,
                hasRecoveryCodes: false,
                enrollmentRequired: true,
                activeTab: 'passkey',
                errorMessage: null,
            );
        }

        $defaultTab = $passkeys !== [] ? 'passkey' : 'totp';

        if (!$request->isMethod('POST')) {
            return $this->renderTemplate(
                stateId: $stateId,
                uid: $uid,
                hasPasskey: $passkeys !== [],
                hasTotp: $totp !== null,
                hasRecoveryCodes: $unusedCodes > 0,
                enrollmentRequired: false,
                activeTab: $defaultTab,
                errorMessage: null,
            );
        }

        $csrf = $this->services->csrf($this->session);
        $rawMethod = $request->request->all()['method'] ?? 'totp';
        $method = is_string($rawMethod) ? trim($rawMethod) : 'totp';
        $activeTab = $method === 'recovery' ? 'recovery' : 'totp';

        if (!$csrf->isValidRequest($request, self::CSRF_SCOPE)) {
            return $this->renderTemplate(
                stateId: $stateId,
                uid: $uid,
                hasPasskey: $passkeys !== [],
                hasTotp: $totp !== null,
                hasRecoveryCodes: $unusedCodes > 0,
                enrollmentRequired: false,
                activeTab: $activeTab,
                errorMessage: Translate::noop('The page has expired. Please try again.'),
            )->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        $bucketKey = $this->services->rateLimits->bucketKey('verify', $uid, $request->getClientIp());
        if ($this->services->rateLimits->isBlocked($bucketKey)) {
            return $this->renderTemplate(
                stateId: $stateId,
                uid: $uid,
                hasPasskey: $passkeys !== [],
                hasTotp: $totp !== null,
                hasRecoveryCodes: $unusedCodes > 0,
                enrollmentRequired: false,
                activeTab: $activeTab,
                errorMessage: Translate::noop('Too many failed attempts. Please wait a few minutes and try again.'),
            )->setStatusCode(Response::HTTP_TOO_MANY_REQUESTS);
        }

        $rawCode = $request->request->all()['code'] ?? '';
        $code = is_string($rawCode) ? trim($rawCode) : '';
        $rememberDevice = !empty($request->request->all()['remember_device']);
        $verified = false;
        $usedRecovery = false;

        if ($method === 'totp' && $totp !== null) {
            $secret = $this->services->totp->decryptSecret($totp->secretEncrypted);
            $matchedStep = $this->services->totp->verifyCode($secret, $code, $totp->lastTimestep);
            if ($matchedStep !== null) {
                $this->services->repository->updateTotpTimestep($uid, $matchedStep);
                $verified = true;
            }
        } elseif ($method === 'recovery') {
            if ($this->services->recoveryCodes->verifyAndConsume($uid, $code)) {
                $verified = true;
                $usedRecovery = true;
            }
        }

        if (!$verified) {
            $locked = $this->services->rateLimits->recordFailure($bucketKey);
            if ($locked) {
                $this->services->audit->log($uid, $uid, 'mfa_failed_ratelimit', null, $request->getClientIp());
            }

            return $this->renderTemplate(
                stateId: $stateId,
                uid: $uid,
                hasPasskey: $passkeys !== [],
                hasTotp: $totp !== null,
                hasRecoveryCodes: $unusedCodes > 0,
                enrollmentRequired: false,
                activeTab: $activeTab,
                errorMessage: Translate::noop('Invalid verification code. Please check and try again.'),
            )->setStatusCode(Response::HTTP_UNAUTHORIZED);
        }

        $this->services->rateLimits->reset($bucketKey);
        $this->services->reauth($this->session)->markVerified($uid);
        $marks->record($state, $uid);

        if ($usedRecovery) {
            $this->services->audit->log($uid, $uid, 'recovery_code_used', null, $request->getClientIp());
            $this->services->notifier->notify($mail, $uid, 'recovery_code_used');
        } else {
            $this->services->audit->log($uid, $uid, 'mfa_verified', 'totp', $request->getClientIp());
        }

        $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
        $state[MfaFilter::STATE_COMPLETED] = true;

        $response = $this->resume($state);
        if ($rememberDevice) {
            $cookie = $this->services->trustedDevices->issueDeviceCookie($uid, $request);
            if ($cookie !== null) {
                $response->headers->setCookie($cookie);
            }
        }

        return $response;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function resume(array $state): Response
    {
        State::deleteState($state);

        return ($this->resumeHandler)($state);
    }


    private function extractStateId(Request $request): string
    {
        $stateId = $request->query->get('StateId') ?? ($request->request->all()['StateId'] ?? null);
        if (!is_string($stateId) || $stateId === '') {
            throw new Error\BadRequest('Missing StateId parameter.');
        }

        return $stateId;
    }


    private function renderTemplate(
        string $stateId,
        string $uid,
        bool $hasPasskey,
        bool $hasTotp,
        bool $hasRecoveryCodes,
        bool $enrollmentRequired,
        string $activeTab,
        ?string $errorMessage,
    ): Template {
        $config = $this->services->config;
        $t = new Template($this->sspConfig, 'ucomfa:verify.twig');
        $t->data['uid'] = $uid;
        $t->data['stateId'] = $stateId;
        $t->data['hasPasskey'] = $hasPasskey;
        $t->data['hasTotp'] = $hasTotp;
        $t->data['hasRecoveryCodes'] = $hasRecoveryCodes;
        $t->data['enrollmentRequired'] = $enrollmentRequired;
        $t->data['activeTab'] = $activeTab;
        $t->data['errorMessage'] = $errorMessage;
        $t->data['trustedDeviceEnabled'] = $config->trustedDeviceEnabled;
        $t->data['trustedDeviceDays'] = $config->trustedDeviceLifetimeDays;
        $t->data['selfRecoveryEnabled'] = $config->selfRecoveryEnabled && $config->selfRecoveryAuthSources !== [];
        $t->data['selfRecoveryUrl'] = Module::getModuleURL('ucomfa/self-recovery', ['StateId' => $stateId]);
        $t->data['portalUrl'] = $enrollmentRequired
            ? Module::getModuleURL('ucomfa/', ['returnStateId' => $stateId])
            : Module::getModuleURL('ucomfa/');
        $t->data['verifyUrl'] = Module::getModuleURL('ucomfa/verify');
        $t->data['authOptionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/auth-options');
        $t->data['authVerifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/auth-verify');
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);

        return $t;
    }
}
