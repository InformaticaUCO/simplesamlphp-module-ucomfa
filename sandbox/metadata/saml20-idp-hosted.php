<?php

// Runs after the sandbox's saml20-idp-hosted.php. The cookie is for tests/e2e/passkey-source.spec.js.
$metadata[$baseUrl . '/simplesaml/module.php/saml/idp/metadata']['auth'] =
    ($_COOKIE['sandbox_idp_auth'] ?? null) === 'passkey' ? 'passkey' : 'login-or-passkey';
