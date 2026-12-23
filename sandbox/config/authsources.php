<?php

// Runs after the sandbox's authsources.php.
$config['passkey'] = [
    'ucomfa:Passkey',
    'authproc' => [
        10 => [
            'class' => 'core:PHP',
            'code' => '
                $directory = [
                    "student" => [
                        "eduPersonAffiliation" => ["student"],
                        "mail" => ["student@example.org"],
                        "displayName" => ["Student User"],
                    ],
                    "employee" => [
                        "eduPersonAffiliation" => ["employee"],
                        "mail" => ["employee@example.org"],
                        "displayName" => ["Employee User"],
                    ],
                ];
                $attributes += $directory[$attributes["uid"][0]] ?? [];
            ',
        ],
    ],
    'required_attributes' => ['mail'],
];

// For tests/e2e/xss.spec.js
$hostile = '"></script><img src=x onerror=alert(1)>';
$config['example-userpass']['users']['hostile:hostilepass'] = [
    'uid' => [$hostile],
    'mail' => [$hostile],
    'displayName' => [$hostile],
];

// For tests/e2e/methods.spec.js: the same user before and after joining a group that must use Passkeys
foreach (['changer' => [], 'changer-restricted' => ['mfaGroup' => ['passkey-only']]] as $username => $group) {
    $config['example-userpass']['users'][$username . ':changerpass'] = $group + [
        'uid' => ['changer'],
        'mail' => ['changer@example.org'],
        'displayName' => ['Changer User'],
    ];
}

$config['login'] = [
    'ucomfa:Login',
    'password_source' => 'example-userpass',
    'passkey_source' => 'passkey',
];

// The page of ucomfa:Login by default; ?source=passkey on the IdP's SSO URL picks the one of ucomfa:Passkey.
$config['login-or-passkey'] = [
    'multiauth:MultiAuth',
    'sources' => [
        'login' => [
            'AuthnContextClassRef' => [
                'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
                'https://refeds.org/profile/mfa',
                // Never asserted: lets ucomfa:MfaFilter refuse it with NoAuthnContext
                'https://refeds.org/profile/mfa/phr',
            ],
        ],
        'passkey' => ['AuthnContextClassRef' => ['https://refeds.org/profile/mfa']],
    ],
    'preselect' => 'login',
];

$config['eid-recovery'] = [
    'exampleauth:UserPass',
    'student:studentpass' => [
        'uid' => ['student'],
        'schacPersonalUniqueID' => ['urn:schac:personalUniqueID:es:DNI:11111111A'],
    ],
];
