<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Auth\Source;

use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\core\Auth\Source\AdminPassword;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ldap\Connector\Ldap;
use SimpleSAML\Module\ldap\Connector\LdapHelpers;
use SimpleSAML\Module\ldap\ConnectorInterface;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use Symfony\Component\Ldap\Adapter\ExtLdap\Query;

use function array_map;
use function array_values;
use function base64_encode;
use function in_array;
use function is_array;
use function is_string;

/**
 * Passwordless Passkey AuthSource resolving user attributes from configurable LDAP or static users.
 */
class Passkey extends Source
{
    use LdapHelpers;


    public const string STAGE_LOGIN = 'ucomfa:passkey';

    public const string AUTHID_KEY = 'ucomfa:passkey:AuthId';


    private Configuration $sourceConfig;

    private ?ConnectorInterface $connectorOverride = null;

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
    }


    /**
     * @param (callable(string): void)|null $redirectHandler
     */
    public function setTestDoubles(
        ?ConnectorInterface $connector = null,
        ?callable $redirectHandler = null,
    ): void {
        $this->connectorOverride = $connector;
        $this->redirectHandler = $redirectHandler;
    }


    /**
     * @param array<mixed> &$state
     * @param-out array<mixed> $state
     */
    public function authenticate(array &$state): void
    {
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
     * @param array<mixed> $state A state saved for STAGE_LOGIN.
     */
    public static function ofState(array $state): self
    {
        $authId = $state[self::AUTHID_KEY] ?? null;
        $source = is_string($authId) ? Source::getById($authId) : null;

        return $source instanceof self ? $source : throw new Error\Exception('Invalid Passkey AuthSource');
    }


    /**
     * Returns the Passkey AuthSource that inline_passkey_sources binds to the UserPassBase login in $state.
     *
     * @param array<mixed> $state
     */
    public static function forInlineState(array $state, MfaConfig $config): ?self
    {
        $userPassId = $state[UserPassBase::AUTHID] ?? null;
        if (!is_string($userPassId)) {
            return null;
        }
        $passkeyId = $config->inlinePasskeySources[$userPassId] ?? null;
        if ($passkeyId === null) {
            Logger::warning('ucomfa: no inline_passkey_sources binding for AuthSource "' . $userPassId . '"');
            return null;
        }
        // The ids Utils\Auth::isAdmin() trusts; a bound child of an admin MultiAuth must not log in as admin
        $isAdminLogin = in_array($state['\SimpleSAML\Auth\Source.id'] ?? null, ['admin', 'login-admin'], true);
        if ($isAdminLogin || Source::getById($userPassId) instanceof AdminPassword) {
            return null;
        }
        $source = Source::getById($passkeyId);

        return $source instanceof self ? $source : null;
    }


    /**
     * Resolves the authenticated user's attributes from static_users or inline LDAP config.
     *
     * @return array<string, list<mixed>>|null Null when the user does not exist or is excluded by filter.
     */
    public function resolveUserAttributes(string $uid): ?array
    {
        $staticUsers = $this->sourceConfig->getOptionalArray('static_users', []);
        if ($staticUsers !== []) {
            $entry = $staticUsers[$uid] ?? null;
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

        $connector = $this->connectorOverride ?? $this->buildLdapConnector();
        $searchUsername = $this->sourceConfig->getOptionalString('search.username', null);
        $searchPassword = $this->sourceConfig->getOptionalString('search.password', null);

        try {
            $connector->bind($searchUsername, $searchPassword);
        } catch (Error\Error $e) {
            Logger::warning('ucomfa: Passkey LDAP search bind failed: ' . $e->getMessage());
            return null;
        }

        $filter = $this->buildSearchFilter($uid);
        $searchBase = $this->sourceConfig->getArrayizeString('search.base');
        $searchScope = $this->sourceConfig->getOptionalString('search.scope', Query::SCOPE_SUB);
        $timeout = $this->sourceConfig->getOptionalInteger('timeout', 3);
        $rawAttributes = $this->sourceConfig->getOptionalValue('attributes', ['*']);
        $attributes = is_array($rawAttributes) ? $rawAttributes : ['*'];

        $entry = $connector->search(
            $searchBase,
            $filter,
            [
                'scope' => $searchScope,
                'timeout' => $timeout,
                'filter' => $attributes,
            ],
            true,
        );
        if ($entry === null) {
            return null;
        }

        $binaries = $this->sourceConfig->getOptionalArray('attributes.binary', []);
        $result = [];
        foreach ($entry->getAttributes() as $name => $values) {
            $values = is_array($values) ? array_values($values) : [$values];
            $result[(string) $name] = in_array($name, $binaries, true)
                ? array_map(static fn (mixed $v): mixed => is_string($v) ? base64_encode($v) : $v, $values)
                : $values;
        }

        return $result;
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
        $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
        $state[MfaFilter::STATE_COMPLETED] = true;
        $state[MfaFilter::STATE_PASSKEY_UID] = $uid;

        $multiAuthId = $state[MultiAuth::AUTHID] ?? null;
        if (is_string($multiAuthId) && $multiAuthId !== '') {
            $activeSession->setData(
                MultiAuth::SESSION_SOURCE,
                $multiAuthId,
                $this->authId,
                Session::DATA_TIMEOUT_SESSION_END,
            );
        }
        $svc->reauth($activeSession)->markVerified($uid);

        self::completeAuth($state);
    }


    private function buildLdapConnector(): ConnectorInterface
    {
        return new Ldap(
            connection_strings: $this->sourceConfig->getString('connection_string'),
            encryption: $this->sourceConfig->getOptionalString('encryption', 'ssl'),
            version: $this->sourceConfig->getOptionalInteger('version', 3),
            extension: $this->sourceConfig->getOptionalString('extension', 'ext_ldap'),
            debug: $this->sourceConfig->getOptionalBoolean('debug', false),
            options: $this->sourceConfig->getOptionalArray('options', [
                'network_timeout' => 3,
                'referrals' => false,
            ]),
        );
    }


    private function buildSearchFilter(string $username): string
    {
        $searchAttributes = $this->sourceConfig->getOptionalArray('search.attributes', ['uid']);
        $searchFilter = $this->sourceConfig->getOptionalString('search.filter', null);

        $escaped = $this->escapeFilterValue($username);
        $escapedValue = is_string($escaped) ? $escaped : '';

        $orParts = '';
        foreach ($searchAttributes as $attr) {
            if (is_string($attr) && $attr !== '') {
                $orParts .= '(' . $attr . '=' . $escapedValue . ')';
            }
        }
        $filter = '(|' . $orParts . ')';

        if ($searchFilter !== null && $searchFilter !== '') {
            $filter = '(&' . $filter . $searchFilter . ')';
        }

        return $filter;
    }
}
