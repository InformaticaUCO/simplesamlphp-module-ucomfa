<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Process;

use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Auth\State;
use SimpleSAML\Error;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;

use function array_filter;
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
        if (!empty($state[self::STATE_COMPLETED])) {
            return;
        }

        $services = $this->servicesOverride ?? new MfaServiceFactory();
        $config = $services->config;
        $session = $this->sessionOverride ?? Session::getSessionFromRequest();
        $request = $this->requestOverride ?? Request::createFromGlobals();

        if ($this->shouldSkipAuthSource($state, $session, $config)) {
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $config->extractFirstAttribute($attributes, $config->uidAttribute);
        if ($uid === null || $uid === '') {
            Logger::warning('ucomfa: missing uid attribute "' . $config->uidAttribute . '" in state');
            return;
        }

        $hasEnrolled = $services->repository->hasAnyMethod($uid);
        $policyRequiresMfa = self::policyRequiresMfa($state, $attributes, $config);

        if (!$hasEnrolled && !$policyRequiresMfa) {
            return;
        }

        $forceAuthn = !empty($state['ForceAuthn']);
        if (!$forceAuthn && $session->getData(self::SESSION_MFA_TYPE, $uid) === true) {
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        if (!$forceAuthn && $hasEnrolled) {
            $rotatedCookie = $services->trustedDevices->validateAndRotate($uid, $request);
            if ($rotatedCookie !== null) {
                $this->applyCookie($rotatedCookie);
                $session->setData(self::SESSION_MFA_TYPE, $uid, true, Session::DATA_TIMEOUT_SESSION_END);
                $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
                $state[self::STATE_COMPLETED] = true;
                return;
            }
        }

        $state[self::STATE_ENROLLMENT_REQUIRED] = !$hasEnrolled;
        $stateId = State::saveState($state, self::STAGE_VERIFY);
        $url = Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]);

        $this->redirect($url);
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
        $requested = $state['saml:RequestedAuthnContext'] ?? null;
        if (!is_array($requested)) {
            return false;
        }

        $refs = $requested['AuthnContextClassRef'] ?? [];
        if (!is_array($refs)) {
            return false;
        }

        $cleanRefs = array_filter($refs, static fn (mixed $v): bool => is_string($v));

        return in_array(MfaConfig::REFEDS_MFA_CONTEXT, $cleanRefs, true);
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
