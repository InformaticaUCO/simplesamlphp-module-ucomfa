<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Process;

use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Auth\State;
use SimpleSAML\Error;
use SimpleSAML\Module;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\saml\Error\NoAuthnContext;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\SessionMarkService;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;

use function in_array;
use function is_array;
use function is_string;

/**
 * IdP authentication processing filter enforcing MFA policies (opt-in, attribute, or REFEDS MFA).
 */
class MfaFilter extends ProcessingFilter
{
    public const string STAGE_VERIFY = 'ucomfa:verify';

    public const string SESSION_MFA_TYPE = 'ucomfa:session_mfa';

    public const string STATE_COMPLETED = 'ucomfa:completed';

    public const string STATE_ENROLLMENT_REQUIRED = 'ucomfa:enrollment_required';

    /** Uid of a passwordless login, marked here because the session only holds its AuthnInstant after doLogin. */
    public const string STATE_PASSKEY_UID = 'ucomfa:passkey_uid';

    /** The authentication (AuthSource and AuthnInstant) a state saved for /verify belongs to. */
    public const string STATE_AUTHENTICATION = 'ucomfa:authentication';


    public int $priority = 80;

    private ?MfaServiceFactory $servicesOverride = null;

    private ?Session $sessionOverride = null;

    private ?Request $requestOverride = null;

    /** @var (callable(string): void)|null */
    private $redirectHandler = null;


    /**
     * @param array<mixed> &$config
     * @param-out array<mixed> $config
     */
    public function __construct(array &$config, mixed $reserved)
    {
        parent::__construct($config, $reserved);
    }


    /**
     * @param (callable(string): void)|null $redirectHandler
     */
    public function setTestDoubles(
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?Request $request = null,
        ?callable $redirectHandler = null,
    ): void {
        $this->servicesOverride = $services;
        $this->sessionOverride = $session;
        $this->requestOverride = $request;
        $this->redirectHandler = $redirectHandler;
    }


    /**
     * @param array<mixed> &$state
     * @param-out array<mixed> $state
     */
    public function process(array &$state): void
    {
        $services = $this->servicesOverride ?? new MfaServiceFactory();
        $config = $services->config;
        $session = $this->sessionOverride ?? Session::getSessionFromRequest();
        $marks = $services->sessionMark($session);
        $request = $this->requestOverride ?? Request::createFromGlobals();

        if ($config->honorRefedsMfa && self::isOnlyRefedsPhrRequested($state)) {
            // Not a plain throw: after a fresh login SSP would show it to the user instead of answering the SP
            State::throwException(
                $state,
                new NoAuthnContext(Constants::STATUS_RESPONDER, 'Phishing-resistant MFA is not supported'),
            );
        }
        $marks->restoreAuthnInstant($state);

        if (!empty($state[self::STATE_COMPLETED])) {
            $this->recordPasskeyLogin($state, $marks);
            return;
        }

        if ($this->shouldSkipAuthSource($state, $session, $config)) {
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $config->extractUid($attributes);
        if ($uid === null || $uid === '') {
            throw new Error\Exception('ucomfa: missing uid attribute "' . $config->uidAttribute . '" in state');
        }

        $hasEnrolled = $services->repository->hasAnyMethod($uid);
        $policyRequiresMfa = self::policyRequiresMfa($state, $attributes, $config);

        if (!$hasEnrolled && !$policyRequiresMfa) {
            return;
        }

        if ($marks->isSatisfiedBy($state, $uid)) {
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        if (empty($state['ForceAuthn']) && $hasEnrolled) {
            $rotatedCookie = $services->trustedDevices->validateAndRotate($uid, $request);
            if ($rotatedCookie !== null) {
                $this->applyCookie($rotatedCookie);
                $marks->record($state, $uid);
                $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
                $state[self::STATE_COMPLETED] = true;
                return;
            }
        }

        $state[self::STATE_ENROLLMENT_REQUIRED] = !$hasEnrolled;
        $marks->bindState($state);
        $stateId = State::saveState($state, self::STAGE_VERIFY);
        $url = Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]);

        $this->redirect($url);
    }


    /**
     * @param array<mixed> $state
     */
    private function recordPasskeyLogin(array &$state, SessionMarkService $marks): void
    {
        $uid = $state[self::STATE_PASSKEY_UID] ?? null;
        unset($state[self::STATE_PASSKEY_UID]);
        if (is_string($uid)) {
            $marks->record($state, $uid);
        }
    }


    /**
     * @param array<string, mixed> $state
     */
    private function shouldSkipAuthSource(array $state, Session $session, MfaConfig $config): bool
    {
        $candidates = [];

        if (is_array($state['Source'] ?? null) && is_string($state['Source']['auth'] ?? null)) {
            $candidates[] = $state['Source']['auth'];
        }
        if (is_string($state['AuthId'] ?? null)) {
            $candidates[] = $state['AuthId'];
        }

        foreach ($candidates as $sourceId) {
            if (in_array($sourceId, $config->skipAuthSources, true)) {
                return true;
            }
            $selected = $session->getData(MultiAuth::SESSION_SOURCE, $sourceId);
            if (is_string($selected) && in_array($selected, $config->skipAuthSources, true)) {
                return true;
            }
        }

        return false;
    }


    /**
     * @param array<string, mixed> $state
     * @param array<string, mixed> $attributes
     */
    public static function policyRequiresMfa(array $state, array $attributes, MfaConfig $config): bool
    {
        if ($config->enforcementMode === MfaConfig::MODE_REQUIRED) {
            return true;
        }

        if ($config->matchesRequiredAttributes($attributes)) {
            return true;
        }

        if ($config->honorRefedsMfa && self::isRefedsMfaRequested($state)) {
            return true;
        }

        return false;
    }


    /**
     * @param array<string, mixed> $state
     */
    public static function isRefedsMfaRequested(array $state): bool
    {
        return self::isContextRequested($state, MfaConfig::REFEDS_MFA_CONTEXT);
    }


    /**
     * @param array<mixed> $state
     */
    private static function isOnlyRefedsPhrRequested(array $state): bool
    {
        return self::isContextRequested($state, MfaConfig::REFEDS_PHR_CONTEXT)
            && !self::isContextRequested($state, MfaConfig::REFEDS_MFA_CONTEXT);
    }


    /**
     * @param array<mixed> $state
     */
    private static function isContextRequested(array $state, string $context): bool
    {
        $requested = $state['saml:RequestedAuthnContext'] ?? null;
        $refs = is_array($requested) ? ($requested['AuthnContextClassRef'] ?? null) : null;

        return is_array($refs) && in_array($context, $refs, true);
    }


    private function applyCookie(Cookie $cookie): void
    {
        if ($this->redirectHandler !== null) {
            return;
        }

        $httpUtils = new Utils\HTTP();
        $httpUtils->setCookie(
            $cookie->getName(),
            $cookie->getValue(),
            [
                'expire' => $cookie->getExpiresTime(),
                'path' => $cookie->getPath(),
                'secure' => $cookie->isSecure(),
                'httponly' => $cookie->isHttpOnly(),
                'samesite' => $cookie->getSameSite() ?? 'Lax',
            ],
            false,
        );
    }


    private function redirect(string $url): void
    {
        if ($this->redirectHandler !== null) {
            ($this->redirectHandler)($url);
            return;
        }

        $httpUtils = new Utils\HTTP();
        $httpUtils->redirectTrustedURL($url);
        throw new Error\Exception('Redirect failed');
    }
}
