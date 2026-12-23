<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Process;

use Closure;
use Exception;
use ReflectionClass;
use ReflectionClassConstant;
use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\core\Auth\Source\AbstractSourceSelector;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\saml\Error\NoAuthnContext;
use SimpleSAML\Module\saml\Error\NoPassive;
use SimpleSAML\Module\ucomfa\Auth\LoginRefusal;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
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
use function sprintf;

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
        $config = $this->servicesOverride->config ?? MfaConfig::fromConfiguration();
        if ($config->honorRefedsMfa && self::isOnlyRefedsPhrRequested($state)) {
            // Not a plain throw: after a fresh login SSP would show it to the user instead of answering the SP
            State::throwException(
                $state,
                new NoAuthnContext(Constants::STATUS_RESPONDER, 'Phishing-resistant MFA is not supported'),
            );
        }

        $services = $this->servicesOverride
            ?? self::usingDatabase($state, $config, static fn (): MfaServiceFactory => new MfaServiceFactory($config));
        $session = $this->sessionOverride ?? Session::getSessionFromRequest();
        $marks = $services->sessionMark($session);
        $request = $this->requestOverride ?? Request::createFromGlobals();
        $marks->restoreAuthnInstant($state);

        if (!empty($state[self::STATE_COMPLETED])) {
            $this->recordPasskeyLogin($state, $config, $marks);
            return;
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $config->extractUid($attributes);

        if (self::shouldSkipAuthSource($state, $config, $session)) {
            if ($uid !== null) {
                // Behind MultiAuth, the state of the next SP no longer tells which source completed the login
                self::usingDatabase($state, $config, static fn () => $marks->record($state, $uid));
            }
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        if ($uid === null) {
            throw new Error\Exception('ucomfa: missing uid attribute "' . $config->uidAttribute . '" in state');
        }

        $hasEnrolled = self::usingDatabase(
            $state,
            $config,
            static fn (): bool => $services->repository->hasAnyMethod($uid),
        );
        $policyRequiresMfa = self::policyRequiresMfa($state, $attributes, $config);

        if (!$hasEnrolled && !$policyRequiresMfa) {
            return;
        }

        $passwordChangedAt = $config->passwordChangedAt($attributes);
        if ($config->passwordChangedAttribute !== '' && $passwordChangedAt === null) {
            Logger::warning(sprintf(
                'ucomfa: no "%s" for "%s": a password change ends neither the session MFA nor the trusted devices',
                $config->passwordChangedAttribute,
                $uid,
            ));
        } elseif ($passwordChangedAt === MfaConfig::PASSWORD_CHANGE_UNKNOWN) {
            Logger::warning(sprintf(
                'ucomfa: "%s" of "%s" is not a Unix timestamp: session MFA and trusted devices are refused',
                $config->passwordChangedAttribute,
                $uid,
            ));
        }

        if (self::usingDatabase($state, $config, static fn (): bool => $marks->isSatisfiedBy($state, $uid))) {
            $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
            $state[self::STATE_COMPLETED] = true;
            return;
        }

        if (empty($state['ForceAuthn']) && $hasEnrolled && !self::isRefedsMfaRequested($state, $config)) {
            $rotatedCookie = self::usingDatabase(
                $state,
                $config,
                static fn (): ?Cookie => $services->trustedDevices->validateAndRotate(
                    $uid,
                    $request,
                    passwordChangedAt: $passwordChangedAt,
                ),
            );
            if ($rotatedCookie !== null) {
                $this->applyCookie($rotatedCookie);
                // Neither assert REFEDS MFA nor mark the session: the cookie is not a factor (REFEDS MFA v2.0 §4.2.2.3)
                $state[self::STATE_COMPLETED] = true;
                return;
            }
        }

        if (!empty($state['isPassive'])) {
            State::throwException(
                $state,
                new NoPassive(Constants::STATUS_RESPONDER, 'The second factor needs user interaction'),
            );
        }

        $state[self::STATE_ENROLLMENT_REQUIRED] = !$hasEnrolled;
        $marks->bindState($state);
        $stateId = State::saveState($state, self::STAGE_VERIFY);
        $url = Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]);

        $this->redirect($url);
    }


    /**
     * Runs $operation, and answers the SP with an error if the database fails.
     *
     * @template T
     * @param array<mixed> $state
     * @param \Closure(): T $operation
     * @return T
     */
    private static function usingDatabase(array $state, MfaConfig $config, Closure $operation): mixed
    {
        try {
            return $operation();
        } catch (Exception $e) {
            $error = LoginRefusal::onDatabaseFailure($e, $state, $config);
            if ($error !== null) {
                State::throwException($state, $error);
            }
            throw $e;
        }
    }


    /**
     * @param array<mixed> $state
     */
    private function recordPasskeyLogin(array &$state, MfaConfig $config, SessionMarkService $marks): void
    {
        $uid = $state[self::STATE_PASSKEY_UID] ?? null;
        unset($state[self::STATE_PASSKEY_UID]);
        if (is_string($uid)) {
            self::usingDatabase($state, $config, static fn () => $marks->record($state, $uid));
        }
    }


    /**
     * @param array<mixed> $state
     */
    private static function shouldSkipAuthSource(array $state, MfaConfig $config, Session $session): bool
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
                self::refuseSkippingLogin($sourceId, $session);
                return true;
            }
        }

        foreach ($config->skipAuthSources as $sourceId) {
            if (self::isCompletedBy($sourceId, $state)) {
                return true;
            }
        }

        return false;
    }


    /**
     * ucomfa:Login refuses it too, but a session may be open since before it was listed.
     */
    private static function refuseSkippingLogin(string $sourceId, Session $session): void
    {
        if (
            Login::completedSessionOf($sourceId, $session)
            || (Configuration::getOptionalConfig('authsources.php')->hasValue($sourceId)
                && Source::getById($sourceId) instanceof Login)
        ) {
            throw Login::skipError($sourceId);
        }
    }


    /**
     * Whether $sourceId was the last AuthSource to save $state. MultiAuth::SESSION_SOURCE is no proof of it: it holds
     * the source last clicked in any tab.
     *
     * @param array<mixed> $state
     */
    private static function isCompletedBy(string $sourceId, array $state): bool
    {
        // Avoids building sources that took no part in this login
        if (!in_array($sourceId, $state, true)) {
            return false;
        }
        $source = Source::getById($sourceId);
        if ($source === null || $source instanceof MultiAuth || $source instanceof AbstractSourceSelector) {
            return false;
        }

        $constants = (new ReflectionClass($source))->getConstants(ReflectionClassConstant::IS_PUBLIC);
        $stage = $constants['STAGEID'] ?? null;
        $authIdKey = $constants['AUTHID'] ?? null;

        return is_string($stage)
            && is_string($authIdKey)
            && ($state[State::STAGE] ?? null) === $stage
            && ($state[$authIdKey] ?? null) === $sourceId;
    }


    /**
     * @param array<mixed> $state
     * @param array<mixed> $attributes
     */
    public static function policyRequiresMfa(array $state, array $attributes, MfaConfig $config): bool
    {
        if ($config->enforcementMode === MfaConfig::MODE_REQUIRED) {
            return true;
        }

        return $config->matchesRequiredAttributes($attributes)
            || self::isRefedsMfaRequested($state, $config);
    }


    /**
     * @param array<mixed> $state
     */
    public static function isRefedsMfaRequested(array $state, MfaConfig $config): bool
    {
        return $config->honorRefedsMfa && self::isContextRequested($state, MfaConfig::REFEDS_MFA_CONTEXT);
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
