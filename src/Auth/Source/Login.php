<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Source;

use ReflectionProperty;
use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Error;
use SimpleSAML\Module;
use SimpleSAML\Module\core\Auth\Source\AdminPassword;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use Throwable;

use function call_user_func;
use function in_array;
use function is_array;
use function is_callable;
use function is_string;

/**
 * Login page with password and Passkey. It checks nothing itself: password_source and passkey_source do.
 */
class Login extends Source
{
    public const string STAGE_LOGIN = 'ucomfa:login';

    public const string AUTHID_KEY = 'ucomfa:login:AuthId';

    /** Session data: the source that completed the login, which gets the logout */
    private const string SESSION_SOURCE = 'ucomfa:login:source';

    private const string STATE_SOURCE = 'ucomfa:login:completedBy';

    private const string STATE_HANDLER = 'ucomfa:login:handler';

    private const string STATE_PAGE_ID = 'ucomfa:login:pageId';


    /** @var array<mixed> */
    private array $options;

    /** @var (callable(string): void)|null */
    private $redirectHandler = null;


    /**
     * @param array<mixed> $info
     * @param array<mixed> &$config
     * @param-out array<mixed> $config
     */
    public function __construct(array $info, array &$config)
    {
        parent::__construct($info, $config);
        $this->options = $config;
    }


    /**
     * @param (callable(string): void)|null $redirectHandler
     */
    public function setTestDoubles(?callable $redirectHandler = null): void
    {
        $this->redirectHandler = $redirectHandler;
    }


    /**
     * @param array<mixed> &$state
     * @param-out array<mixed> $state
     */
    public function authenticate(array &$state): void
    {
        $passwordSource = $this->passwordSource();
        $this->configuredPasskeySource();
        // This source, or the MultiAuth that has it
        $startedBy = $state['\SimpleSAML\Auth\Source.id'] ?? $this->authId;
        foreach (MfaConfig::fromConfiguration()->skipAuthSources as $skipped) {
            if ($skipped === $this->authId || $skipped === $startedBy) {
                throw self::skipError($skipped);
            }
        }
        // The ids that Utils\Auth::isAdmin() trusts
        if (in_array($startedBy, ['admin', 'login-admin'], true)) {
            throw $this->configurationError('cannot log in the administrator of SimpleSAMLphp');
        }

        // ECP has no page
        if (($state['saml:Binding'] ?? null) === Constants::BINDING_PAOS) {
            $passwordSource->authenticate($state);
            self::markSession($this->authId, $state);
            self::rememberSource($this->authId, $passwordSource->getAuthId(), $state);
            return;
        }

        $forcedUsername = (new ReflectionProperty(UserPassBase::class, 'forcedUsername'))->getValue($passwordSource);
        if ($forcedUsername !== null) {
            $state['forcedUsername'] = $forcedUsername;
        }
        $state[self::AUTHID_KEY] = $this->authId;
        $url = Module::getModuleURL('ucomfa/login', ['AuthState' => State::saveState($state, self::STAGE_LOGIN)]);

        if ($this->redirectHandler !== null) {
            ($this->redirectHandler)($url);
            return;
        }

        $httpUtils = new Utils\HTTP();
        $httpUtils->redirectTrustedURL($url);
    }


    /**
     * @param array<mixed> &$state
     */
    public function logout(array &$state): void
    {
        $sourceId = Session::getSessionFromRequest()->getData(self::SESSION_SOURCE, $this->authId);
        if (is_string($sourceId)) {
            Source::getById($sourceId)?->logout($state);
        }
    }


    /**
     * @param array<mixed> $state A state saved for STAGE_LOGIN.
     */
    public static function ofState(array $state): self
    {
        $authId = $state[self::AUTHID_KEY] ?? null;
        $source = is_string($authId) ? Source::getById($authId) : null;

        return $source instanceof self ? $source : throw new Error\Exception('Invalid Login AuthSource');
    }


    /**
     * The username that the user cannot change, if any.
     *
     * @param array<mixed> $state
     */
    public static function forcedUsername(array $state): ?string
    {
        $username = $state['forcedUsername'] ?? null;

        return is_string($username) ? $username : null;
    }


    public function passwordSource(): UserPassBase
    {
        $id = $this->sourceId('password_source') ?? throw $this->configurationError('needs a password_source');
        $source = Source::getById($id);
        if (!$source instanceof UserPassBase || $source instanceof AdminPassword) {
            throw $this->configurationError(
                'password_source "' . $id . '" must be based on UserPassBase, and not on core:AdminPassword',
            );
        }

        return $source;
    }


    /**
     * The source of the Passkeys that may complete the login in $state, or null if it only accepts a password.
     *
     * @param array<mixed> $state
     */
    public function passkeySource(array $state): ?Passkey
    {
        // A Passkey could belong to another user
        return self::forcedUsername($state) === null
            && MfaConfig::fromConfiguration()->methods->global->allows(MfaMethod::Passkey)
                ? $this->configuredPasskeySource()
                : null;
    }


    /**
     * Only returns, with the reason, if the password is not accepted; $state stays as it was.
     *
     * @param array<mixed> $state
     */
    public function logInWithPassword(
        array $state,
        string $username,
        #[\SensitiveParameter] string $password,
    ): ?Error\Error {
        $source = $this->passwordSource();
        // Under another id, never sent to the browser, so that core/loginuserpass cannot take over the login
        $attempt = self::completedBy($source->getAuthId(), $state);
        unset($attempt[State::ID]);
        $attempt[UserPassBase::AUTHID] = $source->getAuthId();
        $attemptId = State::saveState($attempt, UserPassBase::STAGEID);

        try {
            $source::handleLogin($attemptId, $username, $password);
        } catch (Throwable $e) {
            // Without its state the password was accepted, and a later step failed
            $rejected = State::loadState($attemptId, UserPassBase::STAGEID, true) !== null;
            State::deleteState($attempt);

            return $rejected && $e instanceof Error\Error ? $e : throw $e;
        }

        return null;
    }


    /**
     * Prepares $state for $sourceId to complete it: completeAuth() never returns, and a failure must leave no trace.
     *
     * @param array<mixed> $state
     * @return array<mixed>
     */
    public static function completedBy(string $sourceId, array $state): array
    {
        $state[self::STATE_SOURCE] = $sourceId;
        $state[self::STATE_PAGE_ID] = $state[State::ID] ?? null;
        $state[self::STATE_HANDLER] = $state['LoginCompletedHandler'] ?? null;
        $state['LoginCompletedHandler'] = [self::class, 'finishLogin'];

        return $state;
    }


    /**
     * Called by completeAuth() when either source accepts the user.
     *
     * @param array<mixed> $state
     */
    public static function finishLogin(array $state): void
    {
        $authId = $state[self::AUTHID_KEY] ?? null;
        $sourceId = $state[self::STATE_SOURCE] ?? null;
        $handler = $state[self::STATE_HANDLER] ?? null;
        $pageId = $state[self::STATE_PAGE_ID] ?? null;
        if (!is_string($authId) || !is_string($sourceId) || !is_string($pageId) || !is_callable($handler)) {
            throw new Error\Exception('Invalid state of a ucomfa:Login login');
        }

        $state[State::ID] = $pageId;
        $state['LoginCompletedHandler'] = $handler;
        unset(
            $state[self::STATE_SOURCE],
            $state[self::STATE_HANDLER],
            $state[self::STATE_PAGE_ID],
        );
        State::deleteState($state);
        self::markSession($authId, $state);
        self::rememberSource($authId, $sourceId, $state);

        call_user_func($handler, $state);
    }


    /**
     * Whether a source of this type completed the login that $session has open with $authority, e.g. a MultiAuth.
     */
    public static function completedSessionOf(string $authority, Session $session): bool
    {
        return $session->getAuthData($authority, self::AUTHID_KEY) !== null;
    }


    /**
     * SimpleSAMLphp keeps the mark with the login itself, unlike MultiAuth::SESSION_SOURCE, which any tab changes.
     *
     * @param array<mixed> &$state
     * @param-out array<mixed> $state
     */
    private static function markSession(string $authId, array &$state): void
    {
        $persistent = $state['PersistentAuthData'] ?? null;
        $state[self::AUTHID_KEY] = $authId;
        $state['PersistentAuthData'] = [...(is_array($persistent) ? $persistent : []), self::AUTHID_KEY];
    }


    /**
     * @param array<mixed> $state
     */
    private static function rememberSource(string $authId, string $sourceId, array $state): void
    {
        $session = Session::getSessionFromRequest();
        $session->setData(self::SESSION_SOURCE, $authId, $sourceId, Session::DATA_TIMEOUT_SESSION_END);

        // Another tab, or passkey_source itself, may have written there
        $multiAuthId = $state[MultiAuth::AUTHID] ?? null;
        if (is_string($multiAuthId)) {
            $session->setData(MultiAuth::SESSION_SOURCE, $multiAuthId, $authId, Session::DATA_TIMEOUT_SESSION_END);
        }
    }


    private function configuredPasskeySource(): ?Passkey
    {
        $id = $this->sourceId('passkey_source');
        if ($id === null) {
            return null;
        }
        $source = Source::getById($id);

        return $source instanceof Passkey
            ? $source
            : throw $this->configurationError('passkey_source "' . $id . '" must be a ucomfa:Passkey AuthSource');
    }


    private function sourceId(string $option): ?string
    {
        $id = $this->options[$option] ?? null;

        return $id === null || is_string($id)
            ? $id
            : throw $this->configurationError($option . ' must be the name of an AuthSource');
    }


    public static function skipError(string $authId): Error\ConfigurationError
    {
        return new Error\ConfigurationError(
            '"' . $authId . '" cannot be in skip_auth_sources: the password logins of ucomfa:Login need MFA',
            'module_ucomfa.php',
        );
    }


    private function configurationError(string $reason): Error\ConfigurationError
    {
        return new Error\ConfigurationError('ucomfa:Login "' . $this->authId . '": ' . $reason, 'authsources.php');
    }
}
