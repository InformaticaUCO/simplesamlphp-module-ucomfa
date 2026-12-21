<?php

// Runs after the sandbox's authsources.php.
$config['passkey'] = [
    'ucomfa:Passkey',
    'static_users' => [
        'student' => [
            'uid' => ['student'],
            'eduPersonAffiliation' => ['student'],
            'mail' => ['student@example.org'],
            'displayName' => ['Student User'],
        ],
        'employee' => [
            'uid' => ['employee'],
            'eduPersonAffiliation' => ['employee'],
            'mail' => ['employee@example.org'],
            'displayName' => ['Employee User'],
        ],
    ],
];

// Password by default; ?source=passkey on the IdP's SSO URL picks the passkey.
$config['userpass-or-passkey'] = [
    'multiauth:MultiAuth',
    'sources' => [
        'example-userpass' => [
            'AuthnContextClassRef' => [
                'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
                'https://refeds.org/profile/mfa',
            ],
        ],
        'passkey' => ['AuthnContextClassRef' => ['https://refeds.org/profile/mfa']],
    ],
    'preselect' => 'example-userpass',
];

$config['eid-recovery'] = [
    'exampleauth:UserPass',
    'student:studentpass' => [
        'uid' => ['student'],
        'schacPersonalUniqueID' => ['urn:schac:personalUniqueID:es:DNI:11111111A'],
    ],
];
