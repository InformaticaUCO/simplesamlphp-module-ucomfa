<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa;

use InvalidArgumentException;
use SimpleSAML\Configuration;
use SimpleSAML\Error;

use function array_filter;
use function array_intersect;
use function array_key_exists;
use function array_map;
use function array_values;
use function base64_decode;
use function getenv;
use function hex2bin;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function max;
use function mb_check_encoding;
use function mb_strlen;
use function preg_match;
use function sprintf;
use function str_starts_with;
use function strlen;
use function substr;
use function trim;

use const PHP_INT_MAX;

/**
 * Immutable configuration value object for the ucomfa module.
 */
final readonly class MfaConfig
{
    public const string REFEDS_MFA_CONTEXT = 'https://refeds.org/profile/mfa';

    public const string REFEDS_PHR_CONTEXT = 'https://refeds.org/profile/mfa/phr';

    public const int PASSWORD_CHANGE_UNKNOWN = PHP_INT_MAX;

    /** Length of the uid columns */
    public const int MAX_UID_LENGTH = 128;

    public const string MODE_OPT_IN = 'opt-in';

    public const string MODE_REQUIRED = 'required';

    public const array DEFAULT_RATE_LIMITS = [
        ['max_attempts' => 5, 'window_sec' => 900],
        ['max_attempts' => 10, 'window_sec' => 3600],
        ['max_attempts' => 20, 'window_sec' => 86400],
    ];


    /**
     * @param list<string> $allowedOrigins
     * @param array<string, list<string>> $requiredAttributes
     * @param list<string> $skipAuthSources
     * @param list<string> $selfRecoveryAuthSources
     * @param list<string> $adminAllowedUids
     * @param list<string> $adminAllowedEntitlements
     * @param array<string, string> $selfRecoveryLabels
     * @param array<string, array{user: string, eid: string, strip_prefix: bool}> $selfRecoveryMatchAttributes
     * @param list<array{max_attempts: int, window_sec: int}> $rateLimits
     */
    public function __construct(
        public string $organization = 'SimpleSAMLphp IdP',
        public string $rpId = '',
        public string $rpName = 'SimpleSAMLphp Identity Provider',
        public array $allowedOrigins = [],
        public string $authSource = 'default-sp',
        public string $uidAttribute = 'uid',
        public string $mailAttribute = 'mail',
        public string $displayNameAttribute = 'displayName',
        public string $enforcementMode = self::MODE_OPT_IN,
        public array $requiredAttributes = [],
        public bool $honorRefedsMfa = true,
        public string $encryptionKey = '',
        public array $skipAuthSources = ['passkey'],
        public bool $trustedDeviceEnabled = true,
        public string $trustedDeviceCookieName = 'SSP_MFA_TRUST',
        public int $trustedDeviceLifetimeDays = 30,
        public int $reauthWindowSec = 600,
        public array $rateLimits = self::DEFAULT_RATE_LIMITS,
        public bool $selfRecoveryEnabled = false,
        public array $selfRecoveryAuthSources = [],
        public string $selfRecoveryMatchAttribute = 'schacPersonalUniqueID',
        public string $adminAuthSource = 'admin',
        public array $adminAllowedUids = [],
        public array $adminAllowedEntitlements = [],
        public string $adminEntitlementAttribute = 'eduPersonEntitlement',
        public bool $notificationsEnabled = false,
        public string $notificationsFrom = '',
        public string $notificationsFromName = '',
        public array $selfRecoveryLabels = [],
        public string $totpIssuer = '',
        public array $selfRecoveryMatchAttributes = [],
        public int $sessionMfaLifetime = 28800,
        public string $cronTag = 'daily',
        public int $auditRetentionDays = 365,
        public string $passwordChangedAttribute = '',
        public MethodPolicy $methods = new MethodPolicy(),
    ) {
        if (!in_array($this->enforcementMode, [self::MODE_OPT_IN, self::MODE_REQUIRED], true)) {
            throw new InvalidArgumentException('Invalid enforcement mode: ' . $this->enforcementMode);
        }
        if ($this->trustedDeviceLifetimeDays < 1) {
            throw new InvalidArgumentException('trusted_device.lifetime_days must be at least 1');
        }
        if ($this->reauthWindowSec < 1) {
            // Without re-auth, a login by trusted device could replace a factor (REFEDS MFA v2.0 §3.2)
            throw new InvalidArgumentException('reauth_window_sec must be at least 1');
        }
        if ($this->rateLimits === []) {
            throw new InvalidArgumentException('rate_limit needs at least one window');
        }
        foreach ($this->rateLimits as $window) {
            if ($window['max_attempts'] < 1 || $window['window_sec'] < 1) {
                throw new InvalidArgumentException('rate_limit settings must be positive');
            }
        }
        if ($this->sessionMfaLifetime < 1) {
            throw new InvalidArgumentException('session_mfa_lifetime must be at least 1');
        }
    }


    public static function fromConfiguration(?Configuration $moduleConfig = null): self
    {
        $cfg = $moduleConfig ?? Configuration::getOptionalConfig('module_ucomfa.php');

        $enforcement = $cfg->getOptionalArray('enforcement', []);
        $trustedDevice = $cfg->getOptionalArray('trusted_device', []);
        $selfRecovery = $cfg->getOptionalArray('self_recovery', []);
        $admin = $cfg->getOptionalArray('admin', []);
        $notifications = $cfg->getOptionalArray('notifications', []);
        $totp = $cfg->getOptionalArray('totp', []);

        $envKey = getenv('MFA_ENCRYPTION_KEY');
        $rawKey = $cfg->getOptionalString('encryption_key', is_string($envKey) ? $envKey : '');

        $mode = self::stringValue($enforcement['mode'] ?? null, self::MODE_OPT_IN);
        $raw = $cfg->toArray();

        $selfRecoveryMatchAttribute = self::stringValue(
            $selfRecovery['match_attribute'] ?? null,
            'schacPersonalUniqueID',
        );

        return new self(
            organization: $cfg->getOptionalString('organization', 'SimpleSAMLphp IdP'),
            rpId: trim($cfg->getOptionalString('rp_id', '')),
            rpName: $cfg->getOptionalString('rp_name', 'SimpleSAMLphp Identity Provider'),
            allowedOrigins: self::stringList($cfg->getOptionalArray('allowed_origins', [])),
            authSource: $cfg->getOptionalString('auth_source', 'default-sp'),
            uidAttribute: $cfg->getOptionalString('uid_attribute', 'uid'),
            mailAttribute: $cfg->getOptionalString('mail_attribute', 'mail'),
            displayNameAttribute: $cfg->getOptionalString('display_name_attribute', 'displayName'),
            enforcementMode: $mode,
            requiredAttributes: self::parseRequiredAttributes($enforcement['required_attributes'] ?? []),
            honorRefedsMfa: self::boolValue($enforcement['honor_refeds_mfa'] ?? null, true),
            encryptionKey: $rawKey,
            skipAuthSources: self::stringList($cfg->getOptionalArray('skip_auth_sources', ['passkey'])),
            trustedDeviceEnabled: self::boolValue($trustedDevice['enabled'] ?? null, true),
            trustedDeviceCookieName: self::stringValue($trustedDevice['cookie_name'] ?? null, 'SSP_MFA_TRUST'),
            trustedDeviceLifetimeDays: self::intValue($trustedDevice['lifetime_days'] ?? null, 30),
            reauthWindowSec: $cfg->getOptionalInteger('reauth_window_sec', 600),
            rateLimits: self::parseRateLimits($cfg->getOptionalArray('rate_limit', [])),
            selfRecoveryEnabled: self::boolValue($selfRecovery['enabled'] ?? null, false),
            selfRecoveryAuthSources: self::stringList($selfRecovery['auth_sources'] ?? []),
            selfRecoveryMatchAttribute: $selfRecoveryMatchAttribute,
            adminAuthSource: self::stringValue($admin['auth_source'] ?? null, 'admin'),
            adminAllowedUids: self::stringList($admin['allowed_uids'] ?? []),
            adminAllowedEntitlements: self::stringList($admin['allowed_entitlements'] ?? []),
            adminEntitlementAttribute: self::stringValue(
                $admin['entitlement_attribute'] ?? null,
                'eduPersonEntitlement',
            ),
            notificationsEnabled: self::boolValue($notifications['enabled'] ?? null, false),
            notificationsFrom: self::stringValue($notifications['from'] ?? null, ''),
            notificationsFromName: self::stringValue($notifications['from_name'] ?? null, ''),
            selfRecoveryLabels: self::stringMap($selfRecovery['labels'] ?? []),
            totpIssuer: trim(self::stringValue($totp['issuer'] ?? null, '')),
            selfRecoveryMatchAttributes: self::parseSelfRecoveryMatchAttributes(
                $selfRecovery['match_attributes'] ?? [],
                $selfRecoveryMatchAttribute,
            ),
            sessionMfaLifetime: $cfg->getOptionalInteger('session_mfa_lifetime', 28800),
            cronTag: $cfg->getOptionalString('cron_tag', 'daily'),
            // An explicit null disables the purge, unlike a missing option
            auditRetentionDays: array_key_exists('audit_retention_days', $raw)
                ? self::intValue($raw['audit_retention_days'], 0)
                : 365,
            passwordChangedAttribute: trim($cfg->getOptionalString('password_changed_attribute', '')),
            methods: MethodPolicy::fromSetting(array_key_exists('methods', $raw) ? $raw['methods'] : []),
        );
    }


    /**
     * Decodes the configured 32-byte encryption key, given in base64 (optionally prefixed with base64:)
     * or in hex.
     */
    public function decodeEncryptionKey(): string
    {
        $raw = trim($this->encryptionKey);
        if ($raw === '') {
            throw new Error\ConfigurationError('ucomfa needs encryption_key (or MFA_ENCRYPTION_KEY)', 'module_ucomfa.php');
        }

        $decoded = preg_match('/^[0-9a-fA-F]{64}$/', $raw) === 1
            ? hex2bin($raw)
            : base64_decode(str_starts_with($raw, 'base64:') ? substr($raw, 7) : $raw, true);
        if ($decoded === false || strlen($decoded) !== 32) {
            throw new Error\ConfigurationError('ucomfa encryption_key must be 32 bytes in base64 or hex', 'module_ucomfa.php');
        }

        return $decoded;
    }


    /**
     * Checks whether any configured required_attributes rule matches the user's attributes.
     *
     * @param array<mixed> $attributes
     */
    public function matchesRequiredAttributes(array $attributes): bool
    {
        return self::matchesAnyAttribute($this->requiredAttributes, $attributes);
    }


    /**
     * Whether $attributes has any of the values of $rules; a rule without values accepts any.
     *
     * @param array<string, list<string>> $rules
     * @param array<mixed> $attributes
     */
    public static function matchesAnyAttribute(array $rules, array $attributes): bool
    {
        foreach ($rules as $attrName => $expectedValues) {
            $userValues = self::extractStringValues($attributes[$attrName] ?? null);
            if ($userValues === []) {
                continue;
            }
            if ($expectedValues === [] || array_intersect($userValues, $expectedValues) !== []) {
                return true;
            }
        }

        return false;
    }


    /**
     * The only place that decides which methods are valid in a login.
     *
     * @param array<mixed> $state The state of the login, with the attributes of the user and the request of the SP.
     */
    public function methodsForLogin(array $state): AllowedMethods
    {
        $methods = $this->methodsForUser($state);

        return $this->isPhrRequired($state) ? $methods->restrictedTo([MfaMethod::Passkey->value]) : $methods;
    }


    /**
     * The methods of the user whatever the SP requests, for what outlives the login.
     *
     * @param array<mixed> $state The state of the login, with the attributes of the user.
     */
    public function methodsForUser(array $state): AllowedMethods
    {
        return $this->methods->forAttributes(is_array($state['Attributes'] ?? null) ? $state['Attributes'] : []);
    }


    /**
     * The identifier of the REFEDS MFA Profile that the login has to reach, or null if the SP requests none.
     * General MFA is enough if the SP lists both.
     *
     * @param array<mixed> $state
     */
    public function requestedContext(array $state): ?string
    {
        $requested = $state['saml:RequestedAuthnContext'] ?? null;
        $refs = is_array($requested) ? ($requested['AuthnContextClassRef'] ?? null) : null;
        if (!$this->honorRefedsMfa || !is_array($refs)) {
            return null;
        }
        foreach ([self::REFEDS_MFA_CONTEXT, self::REFEDS_PHR_CONTEXT] as $context) {
            if (in_array($context, $refs, true)) {
                return $context;
            }
        }

        return null;
    }


    /**
     * @param array<mixed> $state
     */
    public function isPhrRequired(array $state): bool
    {
        return $this->requestedContext($state) === self::REFEDS_PHR_CONTEXT;
    }


    /**
     * What to assert once the login in $state is verified with one of methodsForLogin().
     *
     * @param array<mixed> $state
     */
    public function contextToAssert(array $state): string
    {
        return $this->requestedContext($state) ?? self::REFEDS_MFA_CONTEXT;
    }


    /**
     * Checks whether a user authenticated through admin.auth_source is authorized for /admin.
     *
     * @param array<mixed> $attributes
     */
    public function isAdminAuthorized(string $uid, array $attributes): bool
    {
        if ($uid !== '' && in_array($uid, $this->adminAllowedUids, true)) {
            return true;
        }

        if ($this->adminAllowedEntitlements !== []) {
            $entitlements = self::extractStringValues($attributes[$this->adminEntitlementAttribute] ?? null);
            if (array_intersect($entitlements, $this->adminAllowedEntitlements) !== []) {
                return true;
            }
        }

        return false;
    }


    /**
     * Resolves the attribute matching specification for a given self-recovery eID AuthSource.
     *
     * @return array{user: string, eid: string, strip_prefix: bool}
     */
    public function resolveSelfRecoveryMatch(string $eidSource): array
    {
        return $this->selfRecoveryMatchAttributes[$eidSource] ?? [
            'user' => $this->selfRecoveryMatchAttribute,
            'eid' => $this->selfRecoveryMatchAttribute,
            'strip_prefix' => false,
        ];
    }


    /**
     * The user identifier: the first value of uid_attribute, trimmed but otherwise as the directory gives it.
     *
     * @param array<mixed> $attributes
     * @throws \SimpleSAML\Error\Exception If it is too long or not UTF-8: without strict mode, MySQL/MariaDB
     *   would alter it, maybe into the uid of another user.
     */
    public function extractUid(array $attributes): ?string
    {
        $raw = $attributes[$this->uidAttribute] ?? null;
        $first = is_array($raw) ? (array_values($raw)[0] ?? null) : $raw;
        $uid = is_string($first) ? trim($first) : '';
        if (!mb_check_encoding($uid, 'UTF-8')) {
            throw new Error\Exception(sprintf('ucomfa: uid attribute "%s" is not valid UTF-8', $this->uidAttribute));
        }
        if (mb_strlen($uid, 'UTF-8') > self::MAX_UID_LENGTH) {
            throw new Error\Exception(sprintf(
                'ucomfa: uid attribute "%s" is longer than %d characters',
                $this->uidAttribute,
                self::MAX_UID_LENGTH,
            ));
        }

        return $uid !== '' ? $uid : null;
    }


    /**
     * @param array<mixed> $attributes
     */
    public function extractFirstAttribute(array $attributes, string $attributeName): ?string
    {
        $values = self::extractStringValues($attributes[$attributeName] ?? null);
        return $values[0] ?? null;
    }


    /**
     * The latest Unix timestamp in password_changed_attribute, or null without the setting or a value.
     * A malformed value gives PASSWORD_CHANGE_UNKNOWN, later than any shortcut.
     *
     * @param array<mixed> $attributes
     */
    public function passwordChangedAt(array $attributes): ?int
    {
        if ($this->passwordChangedAttribute === '') {
            return null;
        }

        $latest = null;
        $raw = $attributes[$this->passwordChangedAttribute] ?? null;
        foreach (is_array($raw) ? $raw : [$raw] as $value) {
            $text = is_int($value) ? (string) $value : (is_string($value) ? trim($value) : $value);
            if ($text === null || $text === '') {
                continue;
            }
            if (!is_string($text) || preg_match('/^\d{1,18}$/D', $text) !== 1) {
                return self::PASSWORD_CHANGE_UNKNOWN;
            }
            $latest = max($latest ?? 0, (int) $text);
        }

        return $latest;
    }


    /**
     * The values that are not empty, with the integers as strings.
     *
     * @return list<string>
     */
    public static function extractStringValues(mixed $raw): array
    {
        $out = [];
        foreach (is_array($raw) ? $raw : [$raw] as $item) {
            if (is_string($item) || is_int($item)) {
                $trimmed = trim((string) $item);
                if ($trimmed !== '') {
                    $out[] = $trimmed;
                }
            }
        }

        return $out;
    }


    /**
     * @return array<string, list<string>>
     */
    private static function parseRequiredAttributes(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $out = [];
        foreach ($raw as $key => $values) {
            if (!is_string($key) || $key === '') {
                continue;
            }
            $out[$key] = self::stringList($values);
        }

        return $out;
    }


    /**
     * @return list<string>
     */
    private static function stringList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        return array_values(array_filter(
            array_map(
                static fn (mixed $v): string => is_string($v) ? trim($v) : '',
                $raw,
            ),
            static fn (string $v): bool => $v !== '',
        ));
    }


    /**
     * @return array<string, string>
     */
    private static function stringMap(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $out = [];
        foreach ($raw as $key => $value) {
            if (!is_string($key) || $key === '' || !is_string($value)) {
                continue;
            }
            $trimmed = trim($value);
            if ($trimmed !== '') {
                $out[$key] = $trimmed;
            }
        }

        return $out;
    }


    /**
     * @return array<string, array{user: string, eid: string, strip_prefix: bool}>
     */
    private static function parseSelfRecoveryMatchAttributes(mixed $raw, string $defaultAttr): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $out = [];
        foreach ($raw as $source => $spec) {
            if (!is_string($source) || $source === '') {
                continue;
            }
            if (is_string($spec)) {
                $trimmed = trim($spec);
                if ($trimmed !== '') {
                    $out[$source] = [
                        'user' => $trimmed,
                        'eid' => $trimmed,
                        'strip_prefix' => false,
                    ];
                }
                continue;
            }
            if (!is_array($spec)) {
                continue;
            }
            $userAttr = trim(self::stringValue($spec['user'] ?? null, $defaultAttr));
            $eidAttr = trim(self::stringValue($spec['eid'] ?? null, $defaultAttr));
            if ($userAttr === '' || $eidAttr === '') {
                continue;
            }
            $out[$source] = [
                'user' => $userAttr,
                'eid' => $eidAttr,
                'strip_prefix' => self::boolValue($spec['strip_prefix'] ?? null, false),
            ];
        }

        return $out;
    }


    /**
     * @param array<mixed> $raw
     * @return list<array{max_attempts: int, window_sec: int}>
     */
    private static function parseRateLimits(array $raw): array
    {
        $out = [];
        foreach ($raw as $window) {
            if (
                !is_array($window)
                || !is_int($window['max_attempts'] ?? null)
                || !is_int($window['window_sec'] ?? null)
            ) {
                return self::DEFAULT_RATE_LIMITS;
            }
            $out[] = ['max_attempts' => $window['max_attempts'], 'window_sec' => $window['window_sec']];
        }

        return $out !== [] ? $out : self::DEFAULT_RATE_LIMITS;
    }


    private static function stringValue(mixed $raw, string $default): string
    {
        return is_string($raw) ? $raw : $default;
    }


    private static function boolValue(mixed $raw, bool $default): bool
    {
        return is_bool($raw) ? $raw : $default;
    }


    private static function intValue(mixed $raw, int $default): int
    {
        return is_int($raw) ? $raw : $default;
    }
}
