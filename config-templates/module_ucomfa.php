<?php

/**
 * Configuration template for the ucomfa module.
 *
 * Copy this file to your SimpleSAMLphp config directory as `module_ucomfa.php`.
 */

$config = [
    // Institution display name (used in notifications, recovery export & default TOTP issuer)
    'organization' => 'SimpleSAMLphp IdP',

    // Optional TOTP issuer override shown in authenticator apps (defaults to 'organization')
    'totp' => [
        'issuer' => '',
    ],

    // Required. WebAuthn Relying Party ID: domain of the IdP, without scheme or port, e.g. 'idp.example.org'.
    // Changing it later invalidates every registered passkey
    'rp_id' => '',

    // WebAuthn Relying Party display name
    'rp_name' => 'SimpleSAMLphp Identity Provider',

    // Required. Origins the IdP is served from, with scheme and any non-default port,
    // e.g. ['https://idp.example.org']
    'allowed_origins' => [],

    // saml:SP AuthSource of the self-service portal (/module.php/ucomfa/) whose 'idp' is the entityID of this
    // hosted IdP, so that MfaFilter guards it; anything else is refused. Users without a method enroll their first
    // one during the login.
    'auth_source' => 'default-sp',

    // Attribute names in the user's authentication state
    'uid_attribute' => 'uid',
    'mail_attribute' => 'mail',
    'display_name_attribute' => 'displayName',

    // Policy: 'opt-in' | 'required'
    'enforcement' => [
        'mode' => 'opt-in',
        // Example: ['eduPersonAffiliation' => ['staff', 'faculty']]
        'required_attributes' => [],
        'honor_refeds_mfa' => true,
    ],

    // Methods that users may register and use ('passkey', 'totp', 'recovery_codes'), not who needs MFA. Each rule in 'restrict' whose
    // attributes match leaves only its 'allowed' ones. Every list needs 'passkey' or 'totp'. See "Allowed methods" in
    // the README
    'methods' => [
        'allowed' => ['passkey', 'totp', 'recovery_codes'],
        // Example: [['attributes' => ['eduPersonAffiliation' => ['staff']], 'allowed' => ['passkey']]]
        'restrict' => [],
    ],

    // 32-byte key (base64-encoded, optional 'base64:' prefix, or 64 hex chars) that encrypts the TOTP secrets.
    // Required. Recommended: set via MFA_ENCRYPTION_KEY environment variable.
    'encryption_key' => (string) (getenv('MFA_ENCRYPTION_KEY') ?: ''),

    // AuthSources that are two factors by themselves and bypass MfaFilter. Behind MultiAuth, list the source
    // itself, not the MultiAuth one. A ucomfa:Login source is refused, also through its MultiAuth, and a
    // ucomfa:Passkey one has no effect. See "Skipping MFA for strong AuthSources" in the README.
    'skip_auth_sources' => [],

    // "Remember this device" trusted cookie settings
    'trusted_device' => [
        'enabled' => true,
        'cookie_name' => 'SSP_MFA_TRUST',
        'lifetime_days' => 30,
    ],

    // Seconds since the last MFA verification during which portal changes (adding, replacing or removing a method,
    // regenerating recovery codes) are allowed without re-auth. At least 1
    'reauth_window_sec' => 600,

    // Maximum seconds a completed MFA is reused for SSO within the same login; logout or a new login always ends it
    'session_mfa_lifetime' => 28800,

    // Attribute with the Unix timestamp of the last password change: the trusted devices and session MFA from before
    // it stop being accepted. Empty = disabled. See "Password changes" in the README, it needs a fresh value on SSO
    'password_changed_attribute' => '',

    // Brute-force protection for TOTP and recovery codes: attempts per user, shared by the login and re-auth and
    // counted in the SimpleSAMLphp database so that every node sees them. Every window applies at once; a success
    // resets them all
    'rate_limit' => [
        ['max_attempts' => 5, 'window_sec' => 900],
        ['max_attempts' => 10, 'window_sec' => 3600],
        ['max_attempts' => 20, 'window_sec' => 86400],
    ],

    // Optional online self-revocation via strong external eID AuthSources (e.g. X.509 certificate or national eID)
    'self_recovery' => [
        'enabled' => false,
        'auth_sources' => [],
        // Optional display labels per AuthSource ID, e.g. ['eid-cert' => 'Digital Certificate / eID']
        'labels' => [],
        'match_attribute' => 'schacPersonalUniqueID',
        // Optional per-AuthSource attribute matching overrides (supports string or user/eid/strip_prefix map):
        // 'match_attributes' => [
        //     'eid-cert' => 'uid',
        //     'national-eid' => [
        //         'user' => 'nationalId',
        //         'eid' => 'http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier',
        //         'strip_prefix' => true,
        //     ],
        // ],
        'match_attributes' => [],
    ],

    // Admin / helpdesk panel (/module.php/ucomfa/admin)
    // SimpleSAMLphp's built-in administrator always has access, without a second factor.
    // auth_source is 'admin' (nobody else) or a dedicated saml:SP that requests REFEDS MFA (see README): its operators
    // need REFEDS MFA in the response and to be in allowed_uids / allowed_entitlements.
    'admin' => [
        'auth_source' => 'admin',
        'allowed_uids' => [],
        'allowed_entitlements' => [],
        'entitlement_attribute' => 'eduPersonEntitlement',
    ],

    // Tag of the cron module that purges expired trusted devices, old audit entries and expired rate-limit counters
    'cron_tag' => 'daily',

    // Days the audit log is kept (set by your data protection officer); 0 or null keeps it forever
    'audit_retention_days' => 365,

    // Optional email security alerts when MFA methods are added, used for recovery, or reset
    'notifications' => [
        'enabled' => false,
        'from' => '',
        'from_name' => '',
    ],
];
