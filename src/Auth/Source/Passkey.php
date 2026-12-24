<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Source;

use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Utils;

use function array_diff;
use function array_filter;
use function array_keys;
use function array_values;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function str_starts_with;

/**
 * Passwordless Passkey AuthSource. Its own authproc filters add the user's attributes (or static_users, for testing).
 */
class Passkey extends Source
{
    public const string STAGE_LOGIN = 'ucomfa:passkey';

    public const string AUTHID_KEY = 'ucomfa:passkey:AuthId';

    /** SimpleSAMLphp keeps it with the login itself, until the next one */
    public const string PASSWORDLESS = 'ucomfa:passwordless';

    /** Not `idp`: those filters run later, on the login itself */
    private const string AUTHPROC_MODE = 'ucomfa:passkey';

    /** Options of the LDAP lookup this source used to do itself, besides search.* */
    private const array REMOVED_OPTIONS = [
        'connection_string',
        'encryption',
        'version',
        'extension',
        'debug',
        'options',
        'timeout',
        'attributes',
        'attributes.binary',
    ];


    private Configuration $sourceConfig;

    private string $uidAttribute;

    /** @var array<string> */
    private array $requiredAttributes = [];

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
        $this->sourceConfig = Configuration::loadFromArray($config, 'authsources[' . $this->authId . ']');
        $this->uidAttribute = MfaConfig::fromConfiguration()->uidAttribute;
        $this->checkConfiguration();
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
        self::checkIsAllowed(MfaConfig::fromConfiguration());
        $state[self::AUTHID_KEY] = $this->authId;
        $stateId = State::saveState($state, self::STAGE_LOGIN);
        $url = Module::getModuleURL('ucomfa/passkey/login', ['AuthState' => $stateId]);

        if ($this->redirectHandler !== null) {
            ($this->redirectHandler)($url);
            return;
        }

        $httpUtils = new Utils\HTTP();
        $httpUtils->redirectTrustedURL($url);
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError If nobody may use a Passkey.
     */
    public static function checkIsAllowed(MfaConfig $config): void
    {
        if (!$config->methods->global->allows(MfaMethod::Passkey)) {
            throw new Error\ConfigurationError(
                'methods.allowed does not have "passkey", which ucomfa:Passkey needs',
                'module_ucomfa.php',
            );
        }
    }


    /**
     * @param array<mixed> $state A state saved for STAGE_LOGIN.
     */
    public static function ofState(array $state): self
    {
        $authId = $state[self::AUTHID_KEY] ?? null;
        $source = is_string($authId) ? Source::getById($authId) : null;

        return $source instanceof self ? $source : throw new Error\Exception('Invalid Passkey AuthSource');
    }


    /**
     * Resolves the attributes of the user who owns the Passkey.
     *
     * @return array<string, list<mixed>>|null Null when the user is not in static_users or lacks a required attribute.
     * @throws \Throwable Anything that a filter throws, also PHP errors.
     */
    public function resolveUserAttributes(string $uid): ?array
    {
        if ($this->sourceConfig->hasValue('static_users')) {
            $entry = $this->sourceConfig->getArray('static_users')[$uid] ?? null;
            if (!is_array($entry)) {
                return null;
            }
            $normalized = [];
            foreach ($entry as $attr => $vals) {
                if (!is_string($attr)) {
                    continue;
                }
                $normalized[$attr] = is_array($vals) ? array_values($vals) : [$vals];
            }
            return $normalized;
        }

        return $this->runAuthproc($uid);
    }


    /**
     * What a filter that paused the chain to show a page would return to.
     */
    public static function refuseResumedLookup(): never
    {
        throw new Error\Exception('A filter of a Passkey AuthSource cannot show a page');
    }


    /**
     * Finalizes passwordless authentication and marks REFEDS MFA in state; MfaFilter marks the session.
     *
     * @param array<mixed> $state
     * @param array<string, list<mixed>> $attributes
     */
    public function finalizeLogin(
        array $state,
        string $uid,
        array $attributes,
        ?Session $session = null,
        ?MfaServiceFactory $services = null,
    ): void {
        $activeSession = $session ?? Session::getSessionFromRequest();
        $svc = $services ?? new MfaServiceFactory();

        $state['Attributes'] = $attributes;
        $state['saml:AuthnContextClassRef'] = $svc->config->contextToAssert($state);
        $state[MfaFilter::STATE_COMPLETED] = true;
        $state[MfaFilter::STATE_PASSKEY_UID] = $uid;
        $persistent = $state['PersistentAuthData'] ?? null;
        $state[self::PASSWORDLESS] = true;
        $state['PersistentAuthData'] = [...(is_array($persistent) ? $persistent : []), self::PASSWORDLESS];

        $multiAuthId = $state[MultiAuth::AUTHID] ?? null;
        if (is_string($multiAuthId) && $multiAuthId !== '') {
            $activeSession->setData(
                MultiAuth::SESSION_SOURCE,
                $multiAuthId,
                $this->authId,
                Session::DATA_TIMEOUT_SESSION_END,
            );
        }
        $svc->reauth($activeSession)->markVerified($uid, MfaMethod::Passkey);

        self::completeAuth($state);
    }


    /**
     * Whether a Passkey alone completed the login behind $state, or the one that $session has open now.
     *
     * @param array<mixed> $state An IdP authproc state.
     */
    public static function completedLogin(array $state, Session $session): bool
    {
        $authority = is_array($state['Source'] ?? null) ? ($state['Source']['auth'] ?? null) : null;

        // An authproc filter may have paused the login, and the user signed in again in another tab
        return ($state[self::PASSWORDLESS] ?? null) === true
            || (is_string($authority) && self::completedSessionOf($authority, $session));
    }


    /**
     * Whether a Passkey alone completed the login that $session has open with $authority, e.g. a MultiAuth.
     */
    public static function completedSessionOf(string $authority, Session $session): bool
    {
        return $session->getAuthData($authority, self::PASSWORDLESS) === true;
    }


    private function checkConfiguration(): void
    {
        foreach (array_keys($this->sourceConfig->toArray()) as $option) {
            $option = (string) $option;
            if (in_array($option, self::REMOVED_OPTIONS, true) || str_starts_with($option, 'search.')) {
                throw $this->configurationError(
                    'option "' . $option
                    . '" is no longer supported: use an ldap:AttributeAddFromLDAP filter in authproc',
                );
            }
        }

        $hasAuthproc = $this->sourceConfig->hasValue('authproc');
        if ($hasAuthproc === $this->sourceConfig->hasValue('static_users')) {
            throw $this->configurationError('needs either authproc or static_users');
        }
        if (!$hasAuthproc) {
            return;
        }
        if (!is_array($this->sourceConfig->getValue('authproc'))) {
            throw $this->configurationError('authproc must be an array');
        }

        $required = $this->sourceConfig->getOptionalValue('required_attributes', null);
        $this->requiredAttributes = array_filter(
            is_array($required) ? $required : [],
            static fn (mixed $name): bool => is_string($name) && $name !== '',
        );
        if (
            $this->requiredAttributes !== $required
            || array_diff($this->requiredAttributes, [$this->uidAttribute]) === []
        ) {
            throw $this->configurationError(
                'needs required_attributes with at least one attribute other than "' . $this->uidAttribute . '"',
            );
        }
    }


    private function configurationError(string $reason): Error\ConfigurationError
    {
        return new Error\ConfigurationError(
            'ucomfa:Passkey "' . $this->authId . '" ' . $reason,
            'authsources.php',
        );
    }


    /**
     * @return array<string, list<string>>|null
     */
    private function runAuthproc(string $uid): ?array
    {
        $state = [
            'Attributes' => [$this->uidAttribute => [$uid]],
            'isPassive' => true,
            'ReturnCall' => [self::class, 'refuseResumedLookup'],
        ];
        $chain = new ProcessingChain(
            ['entityid' => $this->authId, 'authproc' => $this->sourceConfig->getArray('authproc')],
            ['entityid' => 'ucomfa:Passkey'],
            self::AUTHPROC_MODE,
        );
        $chain->processState($state);

        $attributes = self::stringLists($state['Attributes']);
        $attributes[$this->uidAttribute] = [$uid];

        foreach ($this->requiredAttributes as $name) {
            if (MfaConfig::extractStringValues($attributes[$name] ?? null) === []) {
                Logger::warning(
                    'ucomfa: "' . $this->authId . '" refused a login: no value for required attribute "' . $name . '"',
                );
                return null;
            }
        }

        return $attributes;
    }


    /**
     * @return array<string, list<string>>
     */
    private static function stringLists(mixed $attributes): array
    {
        $lists = [];
        foreach (is_array($attributes) ? $attributes : [] as $name => $values) {
            if (!is_string($name)) {
                continue;
            }
            $lists[$name] = [];
            foreach (is_array($values) ? $values : [$values] as $value) {
                if (is_string($value) || is_int($value)) {
                    $lists[$name][] = (string) $value;
                }
            }
        }

        return $lists;
    }
}
