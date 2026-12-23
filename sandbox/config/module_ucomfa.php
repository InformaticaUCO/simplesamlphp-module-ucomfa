<?php

$config = [
    'organization' => 'Sandbox IdP',
    'rp_id' => 'localhost',
    'rp_name' => 'Sandbox Identity Provider',
    'allowed_origins' => ['http://localhost:8080'],
    'auth_source' => 'default-sp',
    'uid_attribute' => 'uid',
    'mail_attribute' => 'mail',
    'display_name_attribute' => 'displayName',
    'enforcement' => [
        'mode' => 'opt-in',
        'required_attributes' => [],
        'honor_refeds_mfa' => true,
    ],
    'methods' => [
        'restrict' => [
            ['attributes' => ['mfaGroup' => ['passkey-only']], 'allowed' => ['passkey']],
        ],
    ],
    'encryption_key' => (string) (getenv('MFA_ENCRYPTION_KEY') ?: ''),
    'skip_auth_sources' => ['passkey'],
    'trusted_device' => [
        'enabled' => true,
        'cookie_name' => 'SSP_MFA_TRUST',
        'lifetime_days' => 30,
    ],
    'reauth_window_sec' => 600,
    'self_recovery' => [
        'enabled' => true,
        'auth_sources' => ['eid-recovery'],
        'match_attribute' => 'schacPersonalUniqueID',
    ],
    'admin' => [
        'auth_source' => 'admin',
        'allowed_uids' => [],
        'allowed_entitlements' => [],
    ],
    'notifications' => [
        'enabled' => false,
    ],
];
