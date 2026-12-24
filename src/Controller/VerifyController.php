<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use Exception;
use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\LoginRefusal;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\LoginEnrollmentService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function base64_encode;
use function is_array;
use function is_string;
use function trim;

/**
 * Handles interactive 2FA challenge verification during login (/module.php/ucomfa/verify).
 */
final class VerifyController
{
    private const string CSRF_SCOPE = 'verify';

    private const string SESSION_PENDING_TOTP = 'ucomfa:verify_pending_totp';


    private Configuration $sspConfig;

    private readonly ?MfaServiceFactory $injectedServices;

    /** Set by index(): building them needs the database. */
    private MfaServiceFactory $services;

    private Session $session;

    /** @var callable(string): array<string, mixed> */
    private $stateLoader;

    /** @var callable(array<mixed>): \Symfony\Component\HttpFoundation\Response */
    private $resumeHandler;


    /**
     * @param (callable(string): array<string, mixed>)|null $stateLoader
     * @param (callable(array<mixed>): \Symfony\Component\HttpFoundation\Response)|null $resumeHandler
     */
    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?callable $stateLoader = null,
        ?callable $resumeHandler = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->injectedServices = $services;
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
        $config = $this->injectedServices->config ?? MfaConfig::fromConfiguration();
        try {
            $this->services = $this->injectedServices ?? new MfaServiceFactory($config);

            return $this->challenge($request, $stateId, $state);
        } catch (Exception $e) {
            return $this->refuse($state, LoginRefusal::onDatabaseFailure($e, $state, $config) ?? throw $e);
        }
    }


    /**
     * @param array<string, mixed> $state
     */
    private function challenge(Request $request, string $stateId, array $state): Response
    {
        $config = $this->services->config;
        $marks = $this->services->sessionMark($this->session);

        $completed = !empty($state[MfaFilter::STATE_COMPLETED]);
        if (($completed || isset($state[MfaFilter::STATE_AUTHENTICATION])) && !$marks->isCurrent($state)) {
            State::deleteState($state);
            throw new Error\NoState();
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $config->extractUid($attributes);
        if ($uid === null) {
            throw new Error\BadRequest('Missing user identifier in authentication state.');
        }

        if ($completed) {
            $verified = $state[MfaFilter::STATE_VERIFIED_METHODS] ?? [];
            if ($verified === [] || !$this->services->repository->stillHasMethods($uid, $verified)) {
                return $this->refuse($state, LoginRefusal::onVerifiedMethodRemoved($uid, $state, $config));
            }
        }

        if (is_array($state[LoginEnrollmentService::STATE_FRESH_CODES] ?? null)) {
            return $this->showFreshCodes($stateId, $state, $uid);
        }
        if ($completed) {
            return $this->resume($state);
        }

        if (
            $request->isMethod('POST')
            && ($request->request->all()['method'] ?? null) === 'cancel'
            && $this->services->csrf($this->session)->isValidRequest($request, self::CSRF_SCOPE)
        ) {
            return $this->refuse($state, LoginRefusal::error(
                $state,
                $config,
                'The user did not complete the second factor',
            ));
        }

        $allowed = $config->methodsForLogin($state);
        if (!$allowed->hasPrimary()) {
            return $this->refuse($state, LoginRefusal::onNoMethodLeft($uid, $state, $config));
        }

        $mail = $config->extractFirstAttribute($attributes, $config->mailAttribute) ?? '';
        $passkeys = $this->services->repository->listWebAuthnCredentials($uid);
        $totp = $this->services->repository->getTotp($uid);
        $unusedCodes = $this->services->repository->countRecoveryCodes($uid);
        $hasNoMethods = ($passkeys === [] && $totp === null);
        if ($hasNoMethods && $marks->isPasswordless($state)) {
            $marks->endPasswordless($state);

            return $this->refuse($state, LoginRefusal::onPasskeyRemoved($uid, $state, $config));
        }
        if ($hasNoMethods && !MfaFilter::policyRequiresMfa($state, $attributes, $config)) {
            $state[MfaFilter::STATE_COMPLETED] = true;

            return $this->resume($state);
        }
        if ($hasNoMethods) {
            return $this->enroll($request, $stateId, $state, $uid, $mail);
        }

        if ($marks->isSatisfiedBy($state, $uid)) {
            $state['saml:AuthnContextClassRef'] = $config->contextToAssert($state);
            $state[MfaFilter::STATE_COMPLETED] = true;

            return $this->resume($state);
        }

        $enrollment = $this->services->loginEnrollment($this->session);
        if ($enrollment->enrollingUid($state) !== null) {
            return $this->enroll($request, $stateId, $state, $uid, $mail);
        }

        $needsChange = $enrollment->needsChange($uid, $allowed);
        $accepted = $enrollment->acceptedMethods($state, $needsChange);
        $hasPasskey = $passkeys !== [] && $accepted->allows(MfaMethod::Passkey);
        $page = fn (string $tab, ?string $error = null, int $status = Response::HTTP_OK): Template =>
            $this->renderTemplate(
                $stateId,
                $uid,
                $state,
                $hasPasskey,
                $totp !== null && $accepted->allows(MfaMethod::Totp),
                $unusedCodes > 0 && $accepted->allows(MfaMethod::RecoveryCodes),
                false,
                $tab,
                $error,
                $needsChange,
            )->setStatusCode($status);
        $defaultTab = $hasPasskey ? 'passkey' : 'totp';

        if (!$request->isMethod('POST')) {
            return $page($defaultTab);
        }

        $csrf = $this->services->csrf($this->session);
        $rawMethod = $request->request->all()['method'] ?? 'totp';
        $method = is_string($rawMethod) ? trim($rawMethod) : 'totp';
        $verifiedWith = $method === 'recovery' ? MfaMethod::RecoveryCodes : MfaMethod::Totp;
        $isAccepted = $accepted->allows($verifiedWith);
        $activeTab = !$isAccepted ? $defaultTab : ($method === 'recovery' ? 'recovery' : 'totp');

        if (!$csrf->isValidRequest($request, self::CSRF_SCOPE)) {
            return $page(
                $activeTab,
                Translate::noop('The page has expired. Please try again.'),
                Response::HTTP_FORBIDDEN,
            );
        }

        if (!$isAccepted) {
            return $page($activeTab, $this->refusedMethodError($state), Response::HTTP_FORBIDDEN);
        }

        $attempt = $this->services->rateLimits->attempt($uid);
        if ($attempt === null) {
            return $page(
                $activeTab,
                Translate::noop('Too many failed attempts. Please try again later.'),
                Response::HTTP_TOO_MANY_REQUESTS,
            );
        }

        $rawCode = $request->request->all()['code'] ?? '';
        $code = is_string($rawCode) ? trim($rawCode) : '';
        $rememberDevice = !empty($request->request->all()['remember_device']);
        $verified = false;

        if ($method === 'totp' && $totp !== null) {
            $secret = $this->services->totp->decryptSecret($totp->secretEncrypted);
            $matchedStep = $this->services->totp->verifyCode($secret, $code, $totp->lastTimestep);
            $verified = $matchedStep !== null && $this->services->repository->updateTotpTimestep($uid, $matchedStep);
        } elseif ($method === 'recovery') {
            $verified = $this->services->recoveryCodes->verifyAndConsume($uid, $code);
        }

        if (!$verified) {
            $this->services->rateLimits->recordFailure(
                $attempt,
                $uid,
                $mail,
                'verify:' . $activeTab,
                $request->getClientIp(),
            );

            return $page(
                $activeTab,
                Translate::noop('Invalid verification code. Please check and try again.'),
                Response::HTTP_UNAUTHORIZED,
            );
        }

        $this->services->rateLimits->reset($uid);
        if ($verifiedWith === MfaMethod::RecoveryCodes) {
            $this->services->repository->audit($uid, $uid, 'recovery_code_used', null, $request->getClientIp());
            $this->services->notifier->notify($mail, $uid, 'recovery_code_used');
        } else {
            $this->services->repository->audit($uid, $uid, 'mfa_verified', 'totp', $request->getClientIp());
        }

        if ($needsChange || !$allowed->allows($verifiedWith)) {
            return new RedirectResponse(Module::getModuleURL('ucomfa/verify', [
                'StateId' => $enrollment->startChange($state, $uid, $verifiedWith),
            ]));
        }

        $this->services->reauth($this->session)->markVerified($uid, $verifiedWith);
        $state['saml:AuthnContextClassRef'] = $config->contextToAssert($state);
        $state[MfaFilter::STATE_COMPLETED] = true;

        $cookie = $rememberDevice
            ? $this->services->trustedDevices->issueDeviceCookie($uid, $request, $verifiedWith)
            : null;
        $marks->record($state, $uid, $verifiedWith);
        $response = $this->resume($state);
        if ($cookie !== null) {
            $response->headers->setCookie($cookie);
        }

        return $response;
    }


    /**
     * Enrolls the first method of a user, or an allowed one, inside this login; the uid comes from the state only.
     *
     * @param array<string, mixed> $state
     */
    private function enroll(Request $request, string $stateId, array $state, string $uid, string $mail): Response
    {
        $allowed = $this->services->config->methodsForLogin($state);
        $enrollment = $this->services->loginEnrollment($this->session);
        $isPost = $request->isMethod('POST');
        if ($enrollment->enrollingUid($state) === null) {
            $t = $this->renderEnrollment($stateId, $uid, $state);
            $t->data['restartUrl'] = is_string($state[State::RESTART] ?? null) ? $state[State::RESTART] : null;

            return $t->setStatusCode($isPost ? Response::HTTP_FORBIDDEN : Response::HTTP_OK);
        }

        $post = $request->request->all();
        $isTotpPost = $isPost && ($post['method'] ?? null) === 'enroll_totp';
        if (!$allowed->allows(MfaMethod::Totp)) {
            $t = $this->renderEnrollment(
                $stateId,
                $uid,
                $state,
                errorMessage: $isTotpPost ? $this->refusedMethodError($state) : null,
            );
            $t->data['enrollmentAllowed'] = true;

            return $t->setStatusCode($isTotpPost ? Response::HTTP_FORBIDDEN : Response::HTTP_OK);
        }

        $secret = $this->session->getData(self::SESSION_PENDING_TOTP, $stateId);
        if (!is_string($secret) || $secret === '') {
            $secret = $this->services->totp->generateSecret();
            $this->session->setData(self::SESSION_PENDING_TOTP, $stateId, $secret, 600);
        }
        $accountLabel = $mail !== '' ? $mail : $uid;
        if (!$isTotpPost) {
            return $this->renderEnrollment($stateId, $uid, $state, $secret, $accountLabel);
        }

        if (!$this->services->csrf($this->session)->isValidRequest($request, self::CSRF_SCOPE)) {
            return $this->renderEnrollment(
                $stateId,
                $uid,
                $state,
                $secret,
                $accountLabel,
                Translate::noop('The page has expired. Please try again.'),
            )->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        $code = is_string($post['code'] ?? null) ? $post['code'] : '';
        $matchedStep = $this->services->totp->verifyCode($secret, $code);
        if ($matchedStep === null) {
            return $this->renderEnrollment(
                $stateId,
                $uid,
                $state,
                $secret,
                $accountLabel,
                Translate::noop('Invalid verification code. Please check your authenticator app.'),
            )->setStatusCode(Response::HTTP_BAD_REQUEST);
        }

        $this->services->repository->saveTotp($uid, $this->services->totp->encryptSecret($secret));
        $this->session->deleteData(self::SESSION_PENDING_TOTP, $stateId);
        if (!$enrollment->mayKeepNew($state, $uid)) {
            $this->services->repository->deleteTotp($uid);

            // It is not granted any more: the page asks to sign in again
            return $this->enroll($request, $stateId, $state, $uid, $mail);
        }
        $this->services->repository->updateTotpTimestep($uid, $matchedStep);
        $this->services->repository->audit($uid, $uid, 'totp_enabled', null, $request->getClientIp());
        $this->services->notifier->notify($mail, $uid, 'totp_enabled');

        return new RedirectResponse(Module::getModuleURL('ucomfa/verify', [
            'StateId' => $enrollment->resume($state, $uid, MfaMethod::Totp, $request->getClientIp()),
        ]));
    }


    /**
     * Shows the recovery codes of an enrollment once: the next request goes on with the login.
     *
     * @param array<string, mixed> $state
     */
    private function showFreshCodes(string $stateId, array $state, string $uid): Response
    {
        $codes = $state[LoginEnrollmentService::STATE_FRESH_CODES];
        unset($state[LoginEnrollmentService::STATE_FRESH_CODES]);
        State::saveState($state, MfaFilter::STAGE_VERIFY);

        $t = $this->renderTemplate($stateId, $uid, $state);
        $t->data['enrolledCodes'] = $codes;
        $t->data['organization'] = $this->services->config->organization;
        $t->data['continueUrl'] = Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]);

        return $t;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function renderEnrollment(
        string $stateId,
        string $uid,
        array $state,
        ?string $secret = null,
        string $accountLabel = '',
        ?string $errorMessage = null,
    ): Template {
        $t = $this->renderTemplate($stateId, $uid, $state, enrollmentRequired: true, errorMessage: $errorMessage);
        $t->data['isChange'] = $this->services->repository->hasAnyMethod($uid);
        if ($secret === null) {
            return $t;
        }

        $qrSvg = $this->services->totp->renderQrCodeSvg(
            $this->services->totp->getProvisioningUri($secret, $accountLabel),
        );
        $t->data['enrollmentAllowed'] = true;
        $t->data['totpSecret'] = $secret;
        $t->data['totpQrDataUri'] = 'data:image/svg+xml;base64,' . base64_encode($qrSvg);

        return $t;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function resume(array $state): Response
    {
        State::deleteState($state);

        return ($this->resumeHandler)($state);
    }


    /**
     * Answers the SP with an error instead of leaving the user on this page (REFEDS MFA v2.0 §4.2.6).
     *
     * @param array<string, mixed> $state
     */
    private function refuse(array $state, SamlError $error): Response
    {
        State::deleteState($state);

        return new RunnableResponse([State::class, 'throwException'], [$state, $error]);
    }


    private function extractStateId(Request $request): string
    {
        $stateId = $request->query->get('StateId') ?? ($request->request->all()['StateId'] ?? null);
        if (!is_string($stateId) || $stateId === '') {
            throw new Error\BadRequest('Missing StateId parameter.');
        }

        return $stateId;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function refusedMethodError(array $state): string
    {
        return $this->services->config->isPhrRequired($state)
            ? Translate::noop('This service only accepts a Passkey.')
            : AllowedMethods::REFUSED;
    }


    /**
     * @param array<mixed> $state
     */
    private function renderTemplate(
        string $stateId,
        string $uid,
        array $state,
        bool $hasPasskey = false,
        bool $hasTotp = false,
        bool $hasRecoveryCodes = false,
        bool $enrollmentRequired = false,
        string $activeTab = 'passkey',
        ?string $errorMessage = null,
        bool $needsChange = false,
    ): Template {
        $config = $this->services->config;
        $allowed = $config->methodsForLogin($state);
        $t = new Template($this->sspConfig, 'ucomfa:verify.twig');
        $t->setCache(['no_store' => true]);
        $t->data['uid'] = $uid;
        $t->data['stateId'] = $stateId;
        $t->data['hasPasskey'] = $hasPasskey;
        $t->data['hasTotp'] = $hasTotp;
        $t->data['hasRecoveryCodes'] = $hasRecoveryCodes;
        $t->data['enrollmentRequired'] = $enrollmentRequired;
        $t->data['activeTab'] = $activeTab;
        $t->data['errorMessage'] = $errorMessage;
        $t->data['trustedDeviceEnabled'] = $config->trustedDeviceEnabled && !$needsChange;
        $t->data['trustedDeviceDays'] = $config->trustedDeviceLifetimeDays;
        $t->data['selfRecoveryEnabled'] = $config->selfRecoveryEnabled && $config->selfRecoveryAuthSources !== [];
        $t->data['selfRecoveryUrl'] = Module::getModuleURL('ucomfa/self-recovery', ['StateId' => $stateId]);
        $t->data['isChange'] = false;
        $t->data['needsChange'] = $needsChange;
        $t->data['serviceRequiresPasskey'] = $config->isPhrRequired($state);
        $t->data['mustUsePasskey'] = !empty($state[LoginEnrollmentService::STATE_MUST_USE_PASSKEY]);
        $t->data['isCompleted'] = !empty($state[MfaFilter::STATE_COMPLETED]);
        $t->data['allowsPasskey'] = $allowed->allows(MfaMethod::Passkey);
        $t->data['allowsTotp'] = $allowed->allows(MfaMethod::Totp);
        $t->data['allowsRecoveryCodes'] = $allowed->allows(MfaMethod::RecoveryCodes);
        $t->data['enrollmentAllowed'] = false;
        $t->data['registerOptionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/register-options');
        $t->data['registerVerifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/register-verify');
        $t->data['enrolledCodes'] = null;
        $t->data['restartUrl'] = null;
        $t->data['verifyUrl'] = Module::getModuleURL('ucomfa/verify');
        $t->data['authOptionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/auth-options');
        $t->data['authVerifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/auth-verify');
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);

        return $t;
    }
}
