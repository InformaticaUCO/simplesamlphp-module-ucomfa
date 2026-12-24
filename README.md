# simplesamlphp-module-ucomfa

Unified, institution- and theme-agnostic Multi-Factor Authentication module for **SimpleSAMLphp 2.5+** (`PHP >= 8.3`).

> [!WARNING]
> **Not production ready.** This module has no release yet and is undergoing a security review. Do not deploy it.

Before deploying, read the [threat model](docs/threat-model.md): what the module protects, what it does not, and the assumptions it makes about your deployment.

## Features

- **Passkeys / WebAuthn (`web-auth/webauthn-lib` v5)**: Dual-purpose discoverable credentials (`residentKey=required`, `userVerification=required`) supporting both **2FA** and **Passwordless login** (`ucomfa:Passkey` AuthSource, which gets the user attributes from LDAP, SQL or any other directory through SimpleSAMLphp filters).
- **Login Page (`ucomfa:Login`)**: Username, password and Passkey on the same page, with Passkey suggestions in the username field (Conditional UI). It works with any theme.
- **TOTP (`spomky-labs/otphp` + `bacon/bacon-qr-code`)**: Secrets encrypted at rest with libsodium's `crypto_secretbox` (XSalsa20-Poly1305, `MFA_ENCRYPTION_KEY`) and strict anti-replay timestep tracking. Optional `totp.issuer` (overrides `organization` in authenticator apps).
- **Mandatory Recovery Codes**: 10 single-use recovery codes (`password_hash`) generated automatically when a user enrolls their first MFA method, unless they are not [allowed](#allowed-methods-methods).
- **Allowed Methods (`methods`)**: Choose which of Passkeys, TOTP and recovery codes are accepted, for everyone or by attribute.
- **Trusted Devices**: Optional `HttpOnly; Secure; SameSite=Lax` cookie storing SHA-256 token hashes in SQL and rotating tokens on every use. The term is fixed: the device is forgotten `lifetime_days` after the box was ticked, however often it is used. Each new device is audited (`trusted_device_added`).
- **Flexible Policies (`ucomfa:MfaFilter`)**: `opt-in` (voluntary), `required`, attribute-based (`required_attributes`), or on-demand when an SP requests `https://refeds.org/profile/mfa` or, for a Passkey, `https://refeds.org/profile/mfa/phr` (emitting it upon completion; a trusted device neither satisfies such a request nor emits it).
- **Self-Service Portal & Inline Step-up UX**: Users manage multiple Passkeys, TOTP, recovery codes, and trusted devices from a single portal using native `<dialog>` modals (QR setup, recovery code generation/copy/download/print, and destructive action confirmation), 6-digit TOTP auto-submit, and inline MFA step-up verification (`/api/reauth/webauthn-options`, `/api/reauth/webauthn-verify`, `/api/reauth/totp-verify`) instead of forcing a full password re-login when the re-auth window expires.
- **Online Self-Recovery (optional)**: Configurable external eID AuthSources (e.g., X.509 certificate or national eID) with optional human-readable button labels (`self_recovery.labels`), automatic redirect when a single provider is configured, and matching against `match_attribute`.
- **Enrollment Within the Login**: When an SP or policy requires MFA and the user has no method configured, `/verify` lets them register a Passkey or TOTP inside that login (authenticated by its `StateId`), shows the recovery codes and resumes the SP login. A new Passkey has to be used once before the login goes on.
- **Helpdesk / Admin Panel (`/admin`)**: Delegable to helpdesk/support staff via `allowed_uids` or `allowed_entitlements`, with mandatory reset reasons, audit log (`/admin/audit`), and optional email security alerts.
- **Portable SQL & Themes**: Supports MySQL/MariaDB, PostgreSQL, and SQLite with automatic DDL migration respecting `database.prefix`. Templates extend standard `base.twig` with `en`/`es` translations.

## Installation

```bash
composer require informaticauco/simplesamlphp-module-ucomfa
```

Copy `config-templates/module_ucomfa.php` to your SimpleSAMLphp `config/` directory and generate a **32-byte encryption key once**:

```bash
openssl rand -base64 32
```

Store that fixed output in your secret manager or persistent environment configuration (e.g., `.env`, Docker/Kubernetes Secret, systemd `EnvironmentFile`):

```env
MFA_ENCRYPTION_KEY=<paste-generated-key-here>
```

> [!IMPORTANT]
> **Do not regenerate `MFA_ENCRYPTION_KEY` on startup.** It must remain constant and securely backed up: if the key changes or is lost, existing encrypted TOTP secrets in the database can no longer be decrypted and users will have to re-enroll their authenticator app.

Set also `rp_id` and `allowed_origins` to the domain and origins of the IdP. They and the encryption key are required: without them every login through the module fails with a configuration error.

```php
'rp_id' => 'idp.example.org',
'allowed_origins' => ['https://idp.example.org'],
```

### Behind a reverse proxy

The audit log and the trusted devices record the address that PHP sees in `REMOTE_ADDR`, which behind a proxy is the proxy's. Neither SimpleSAMLphp nor this module reads `X-Forwarded-*`, so make the web server restore the original values, accepting them only from the proxy. The recorded address is only as reliable as this setting: if any client is trusted, anyone can forge it. For Apache with `mod_remoteip` and `mod_setenvif`:

```apache
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 192.0.2.10
SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on
```

`HTTPS=on` is needed when the proxy terminates TLS; otherwise the trusted-device cookie is issued without `Secure`. The proxy must overwrite `X-Forwarded-Proto`, and clients must not reach the web server directly.

### Database schema

The module keeps its tables in the SimpleSAMLphp database (`database.dsn`, MySQL/MariaDB, PostgreSQL or SQLite) and records the schema version in `mfa_schema_version`. Each request that uses the module reads that version; if the schema is missing or outdated, the first request creates or upgrades it, which needs `CREATE` and `ALTER` (and `INDEX` on MySQL/MariaDB; on PostgreSQL, the owner of the tables). To run SimpleSAMLphp with an account limited to `SELECT`, `INSERT`, `UPDATE` and `DELETE`, migrate beforehand, and after each upgrade of the module, with an account that may create and alter tables:

```bash
UCOMFA_DB_PASSWORD=... php modules/ucomfa/bin/migrate.php --username=ADMIN_ACCOUNT
```

Without `--username` it uses the account and password of `config.php`; with it, the password comes from `UCOMFA_DB_PASSWORD` or is asked for, never from an argument. On PostgreSQL, grant the SimpleSAMLphp account those privileges on the tables and `USAGE` on their sequences.

Identifiers and token hashes use a binary collation on every engine (`utf8mb4_bin` on MySQL/MariaDB), so `alice`, `Alice` and `alicé` are different users. Dates are stored in UTC.

`uid_attribute` must name a canonical identifier of the directory that is unique, never reassigned and at most 128 characters long, such as `uid`. Do not use a mail address: its case may vary between systems, and each variant would be a different user. Values that are longer or not valid UTF-8 are refused with an error.

Enable the module in `config/config.php`:

```php
'module.enable' => [
    'ucomfa' => true,
],
```

Add the AuthProc filter to `authproc.idp` in `config/config.php`:

```php
'authproc.idp' => [
    80 => ['class' => 'ucomfa:MfaFilter'],
],
```

The self-service portal, its API and self-recovery without a pending login sign in with `auth_source`, which must be a `saml:SP` AuthSource whose `idp` is the entityID of this SimpleSAMLphp's hosted IdP (`saml20-idp-hosted`), so that `ucomfa:MfaFilter` runs in front of the portal. An SP with another `idp`, or without one (discovery), is refused as well. Any other AuthSource (for example the IdP's own `ldap:Ldap` or `exampleauth:UserPass`) is refused with a configuration error: it would let the password alone manage the MFA methods. In the portal, adding, replacing or removing a method next to an existing one needs an MFA verification within `reauth_window_sec`; only the first method of an account starts that window. It must be at least 1. With `notifications.enabled`, users get an email when a Passkey is added or a TOTP is enabled (`totp_enabled`) or replaced (`totp_replaced`), in the portal or during the login. Emails are written in `language.default`.

TOTP and recovery codes are limited per user, whatever the source IP, and the login and the portal re-auth share the count: by default 5 attempts every 15 minutes, 10 every hour and 20 every day (`rate_limit`, a list of windows that all apply at once). Each attempt is counted before the code is checked, in the SimpleSAMLphp database with `symfony/rate-limiter` and `symfony/lock`, so parallel requests and several nodes cannot exceed it. If the attempt cannot be counted, or its lock is not free after 5 seconds, no code is checked and the login is refused. A correct code or a Passkey resets the count. Every failure is audited (`mfa_failed`), and so is the lockout (`mfa_locked`), which with `notifications.enabled` also emails the user. Its tables are `mfa_rate_limit_cache` and `mfa_rate_limit_locks`, with `database.prefix`.

Once a user passes MFA, SSO to other SPs reuses it only within the same IdP authentication (AuthSource and `AuthnInstant`) and for at most `session_mfa_lifetime` seconds (default 28800, 8 h). Logging out, logging in again or a `ForceAuthn` request asks for the second factor again. So does removing a method, replacing the TOTP key or revoking a trusted device, in every session of the user, also if a Passkey alone opened it; services already open stay open. After removing a method or replacing the TOTP key, the portal also asks for a new verification before the next change.

A session opened with a Passkey alone never registers the first method, since nobody typed the password. If its user is left without methods (helpdesk reset, self-recovery or removing the last one in the portal), the next login gets a SAML error, also with `opt-in`, and ends the IdP session, and the portal asks to sign in again. The next request shows the login page, where the user can sign in with the password. If the IdP only has `ucomfa:Passkey`, without a password, those users cannot sign in: offer it through `ucomfa:Login` or `MultiAuth`.

Removing any Passkey or TOTP of an account, in the portal or from `/admin`, or replacing its TOTP key, also deletes its trusted devices; removing the last one deletes its recovery codes too. Recovery codes cannot be generated without a method, and enrolling the first one discards any codes or trusted devices left from before. The admin reset is written to the audit log before anything is deleted: if the audit fails, nothing is deleted.

### Allowed Methods (`methods`)

By default users may register and use Passkeys (`passkey`), an authenticator app (`totp`) and recovery codes (`recovery_codes`). `methods.allowed` limits them for everyone, and each rule in `methods.restrict` for the users with one of its attribute values:

```php
'methods' => [
    'allowed' => ['passkey', 'totp', 'recovery_codes'],
    'restrict' => [
        [
            'attributes' => ['eduPersonEntitlement' => ['urn:mace:example.org:admin']],
            'allowed' => ['passkey'],
        ],
    ],
],
```

A user gets the methods that are in `allowed` and in every rule that matches, so a rule never adds one. Attributes match as in `enforcement.required_attributes`.

`methods` decides which methods are valid, not who needs MFA. To require it from the same users, add the attribute to `enforcement.required_attributes` too.

| Setting | Result |
|---|---|
| Unknown method or option, a list with neither `passkey` nor `totp`, or a rule without `attributes` | Configuration error |
| The rules leave a user with neither `passkey` nor `totp` | The login fails, also with `opt-in`, and the reason is logged |
| `passkey` is not in `allowed` | `ucomfa:Passkey` is a configuration error when used; `ucomfa:Login` only offers the password |

- **The attributes must reach `ucomfa:MfaFilter`**, for every SP, so remove them, if needed, in a later filter, and with passwordless logins the `authproc` of `ucomfa:Passkey` must add them too. If one is missing its rule does not match, and the user keeps **more** methods. Use attributes that are always released and that users cannot edit, with strings or integers as values: others do not match, and are logged.
- The portal does not need the attributes: it applies the rules as they were at the user's last pass through `ucomfa:MfaFilter` in that session. A rule or attribute added later reaches an open portal session at its next pass; a change of `allowed` applies at once.
- Users who have methods, but none allowed, verify one of them in the next login, also with `opt-in`, only to register an allowed one, without which they do not enter. A recovery code also works, if recovery codes are allowed. The change is audited as `mfa_method_changed` (`totp -> passkey`), unless only the SP [requires the Passkey](#refeds-mfa-profile-v20).
- The old method is kept, and would work again in the same way if the user were left without an allowed one, for example by removing the last Passkey in the portal or after a partial helpdesk reset. Advise users to remove it after the change.
- **Register an allowed method before joining a restricted group.** Until the first login after joining, the old method is enough to register the new one. Users without any method register the first one with only the password, so critical groups should do it before getting the attribute.
- Methods that are not allowed stay in the portal as disabled, and can only be removed. A second factor verified with one of them, a trusted device included, is not accepted in later logins.
- Without `recovery_codes`, none are created, shown or accepted. Whoever loses the only method then needs self-recovery or the helpdesk, so ask users to register two Passkeys. With `['totp']` alone there is no other way, since each account has one TOTP.
- Devices trusted before upgrading the module do not say with which method, so they are ignored: those users verify once more.
- AuthSources in `skip_auth_sources` are not affected.

### Password Changes

A password change does not reach the module by itself: a stolen trusted-device cookie, or a browser with SSO still active, keeps skipping the second factor. Set `password_changed_attribute` to an attribute with the Unix timestamp of the last change, and trusted devices remembered and second factors verified before it stop being accepted. Passkeys, TOTP and recovery codes are never touched.

- **Read the attribute on every request.** On SSO, SimpleSAMLphp reuses the attributes of the login, so a date released by the AuthSource never ends an open session. Fetch it with an AuthProc filter placed before `ucomfa:MfaFilter`.
- The module does not convert formats. For the `pwdChangedTime` of OpenLDAP:

```php
'authproc.idp' => [
    70 => [
        'class' => 'ldap:AttributeAddFromLDAP',
        'authsource' => 'ldap-userpass',
        'attributes' => ['pwdChanged' => 'pwdChangedTime'],
        'attribute.policy' => 'replace',
        'search.filter' => '(uid=%uid%)',
    ],
    71 => [
        'class' => 'core:PHP',
        'code' => '
            if (isset($attributes["pwdChanged"][0])) {
                $changed = new \DateTimeImmutable($attributes["pwdChanged"][0]);
                $attributes["pwdChanged"] = [(string) $changed->getTimestamp()];
            }
        ',
    ],
    80 => ['class' => 'ucomfa:MfaFilter'],
],
```

- If the attribute is missing, as in accounts that never changed their password, nothing is invalidated. If it is not a timestamp, no trusted device or earlier verification is accepted, so every SP asks for the second factor. Both log a warning.
- After the change, an open SSO session is asked for the second factor once.
- Routine changes count too: if passwords expire every 6 months, users remember their devices again every 6 months.
- Without the attribute, reset the trusted devices from `/admin` when a password is changed because of a compromise.

### Purging Old Data (`cron`)

Expired trusted devices, audit entries older than `audit_retention_days` (default 365; `0` or `null` keeps the audit forever) and the expired rate-limit counters are deleted when the [`cron` module](https://simplesamlphp.org/docs/stable/cron/cron.html) runs the tag `cron_tag` (default `daily`). Enable `cron` in `module.enable`, copy `modules/cron/config/module_cron.php.dist` to `config/module_cron.php` with that tag in `allowed_tags`, and schedule it with your system's cron, e.g. `php modules/cron/bin/cron.php -t daily`. The retention period should be set by your data protection officer.

### Online Self-Recovery

The eID AuthSource must release the attribute set in `match_attribute` (or the `eid` key of `match_attributes`) itself: `/self-recovery` signs in to it with `Simple::requireAuth`, so the hosted IdP's `authproc` filters do not run on it. Enable `strip_prefix` only when both sources identify people of the same country, since it compares only what follows the last `/` or `:`. A rejected match is audited as `self_recovery_rejected`, with the source and the reason but no identifier.

### Passwordless Passkey AuthSource (`ucomfa:Passkey`)

Only needed for **passwordless** Passkey login (not required if Passkeys are only used as 2FA). It emits `REFEDS MFA` directly. Once the Passkey is verified, it runs its own list of [authentication processing filters](https://simplesamlphp.org/docs/stable/simplesamlphp-authproc.html), `authproc`, which start with the uid of its owner in `uid_attribute` and add the other attributes.

With LDAP or Active Directory, install and enable [`simplesamlphp/simplesamlphp-module-ldap`](https://github.com/simplesamlphp/simplesamlphp-module-ldap) and reuse the connection of an `ldap:Ldap` AuthSource:

```php
'ldap-userpass' => [
    'ldap:Ldap',
    'connection_string' => 'ldaps://ldap.example.org',
    'search.enable' => true,
    'search.base' => ['ou=people,dc=example,dc=org'],
    'search.attributes' => ['uid'],
    'search.username' => 'cn=reader,dc=example,dc=org',
    'search.password' => getenv('LDAP_READER_PASSWORD'),
    'options' => ['network_timeout' => 3, 'timeout' => 5, 'referrals' => false],
],
'passkey' => [
    'ucomfa:Passkey',
    'authproc' => [
        10 => [
            'class' => 'ldap:AttributeAddFromLDAP',
            'authsource' => 'ldap-userpass',
            // accountStatus is an example: use what marks a disabled account in your directory
            'search.filter' => '(&(uid=%uid%)(objectClass=person)(!(accountStatus=disabled)))',
            'attributes' => ['mail', 'displayName'],
        ],
    ],
    'required_attributes' => ['mail'],
],
```

With SQL, a REST API or anything else, use `core:PHP` or a filter of another module:

```php
'passkey' => [
    'ucomfa:Passkey',
    'authproc' => [
        10 => [
            'class' => 'core:PHP',
            'code' => '
                $db = new \PDO("mysql:host=db.example.org;dbname=people", "reader", getenv("PEOPLE_DB_PASSWORD"));
                $query = $db->prepare("SELECT mail, name FROM people WHERE uid = ? AND active = 1");
                $query->execute([$attributes["uid"][0]]);
                $person = $query->fetch(\PDO::FETCH_ASSOC);
                if ($person !== false) {
                    $attributes["mail"] = [$person["mail"]];
                    $attributes["displayName"] = [$person["name"]];
                }
            ',
        ],
    ],
    'required_attributes' => ['mail'],
],
```

- **`required_attributes` is what refuses unknown and disabled users**, since a filter that finds nobody does not fail. Each one needs a non-empty value. List at least one attribute besides `uid_attribute` that every user has and that comes from the directory: a constant, or a value built from the uid, would let in users who no longer exist. The query must exclude disabled accounts.
- If a filter fails, the login is refused and the cause is only in the log. Filters that show a page are not supported: those that honour `isPassive` are refused in the same way, but others redirect, and the browser gets their page although the login is still refused. `core:Cardinality` is one of them, and its page names the attributes; throw an exception from `core:PHP` instead.
- Only the attributes are kept, as lists of strings, and `uid_attribute` is always the uid of the owner of the Passkey. The filters in `authproc.idp` run later, as in any other login.
- `ldap:AttributeAddFromLDAP` merges the attributes of every entry it finds, so `search.filter` must match one person at most. It needs an explicit list in `attributes`; `null` does not return them all.
- `authsource` must be an `ldap:Ldap` source. Its `search.base` and search account are only inherited with `search.enable = true`; otherwise set them in the filter, or every user is refused.
- Set `timeout` in the `options` of the `ldap:Ldap` source: without it, a server that accepts the connection but does not answer blocks the request. `options` replaces the defaults, so list the three keys.
- In OpenLDAP, a condition on an attribute that the schema does not define matches nobody, not even with `!`, so every user is refused.
- `ldap:AttributeAddFromLDAP` finds nobody if the uid contains `%`.
- Do not use the `DEBUG` log level in production: SimpleSAMLphp writes the settings of the filters to the log, passwords included.
- `core:PHP` runs code from the configuration. Pass the uid to the queries as a bound parameter.
- Users who exist only in an external IdP (CAS, SAML) or in RADIUS, with nowhere to look them up, cannot sign in without a password. Their Passkeys still work as a second factor.
- For testing only, `static_users` (`['alice' => ['uid' => ['alice'], 'mail' => ['alice@example.org']]]`) replaces `authproc` and `required_attributes`.

### Login Page with Password and Passkey (`ucomfa:Login`)

An AuthSource with its own page, which replaces the one of SimpleSAMLphp. It checks nothing by itself: `password_source` validates the password and `passkey_source` the Passkey.

```php
'login' => [
    'ucomfa:Login',
    'password_source' => 'ldap-userpass', // any AuthSource based on UserPassBase
    'passkey_source' => 'passkey',        // optional, a ucomfa:Passkey AuthSource
],
```

Set it as the `auth` of the hosted IdP, or as a source of `multiauth:MultiAuth`.

- After the password, `ucomfa:MfaFilter` asks for the second factor as usual. A Passkey is already `REFEDS MFA`.
- Without `passkey_source`, the page only has the password form. Without JavaScript or WebAuthn, the Passkey button is hidden.
- The options of `password_source` for the page still apply: `core:loginpage_links`, `remember.username.enabled`, `remember.username.checked` and a forced username. With a forced username, Passkeys are not offered, since they could belong to another user.
- The restrictions of `password_source` (search filter, allowed users, etc.) do not apply to Passkeys: repeat them in the `authproc` of `passkey_source`.
- `core:AdminPassword`, organization selectors (`UserPassOrgBase`) and sources that redirect elsewhere (CAS, SAML) are refused as `password_source`. The source itself cannot be called `admin` or `login-admin`, nor be used by a `MultiAuth` with one of those names.
- Do not list it, or the `MultiAuth` that contains it, in `skip_auth_sources`: its password logins would skip MFA, so they fail with a configuration error, and so do Passkey logins.
- Logout goes to the source that completed the login.
- ECP requests have no page and go straight to `password_source`.

#### Themes

To change the page, copy `templates/login.twig` to `themes/<theme>/ucomfa/login.twig` in the module of your theme. It gets the variables of `core:loginuserpass.twig` (among them `errorcode`, `errorcodes` and `errorparams` for the error, and `forceUsername` if the user cannot change the username), `portalUrl` (the self-service portal), `allowsPasskey` (whether `methods.allowed` has `passkey`) and, only if Passkeys are offered, `passkey`. The script stays in the module and finds these elements:

| Element | Needs |
|---|---|
| Username field | `name="username"` and `autocomplete="username webauthn"`, or only `username` without `passkey` |
| Password field | `name="password"` and `autocomplete="current-password"`, in the same form as its submit button, which the script disables while it verifies a Passkey |
| Passkey button | `id="ucomfa-login-passkey"`, `type="button"`, `hidden` (the script shows it), `data-options-url="{{ passkey.optionsUrl }}"`, `data-verify-url="{{ passkey.verifyUrl }}"`, `data-csrf-token="{{ passkey.csrfToken }}"` and `data-auth-state-id="{{ passkey.authStateId }}"` |
| Passkey messages | `id="ucomfa-login-status"` and `hidden`, inside an element with `role="status"` that is always visible |

The form is sent by `POST` to `formURL`; the checkboxes are `remember_username` and `remember_me`, with the value `Yes`. If there is a `passkey`, load the texts and the script at the end of the page:

```twig
{% include "@ucomfa/_js_messages.twig" %}
<script src="{{ asset('js/webauthn.js', 'ucomfa') }}" defer></script>
```

### Using REFEDS MFA with `multiauth:MultiAuth`

`multiauth:MultiAuth` filters its configured `sources` by `AuthnContextClassRef` **before** `ucomfa:MfaFilter` runs. When an SP requests `https://refeds.org/profile/mfa`, any source inside `MultiAuth` that omits it will be filtered out (or trigger a `NoAuthnContextException` if none match).

Declare `'AuthnContextClassRef'` on each source that should handle REFEDS MFA requests:

```php
'sources' => [
    'userpass' => [
        'text' => ['en' => 'Username and password'],
        'AuthnContextClassRef' => [
            'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
            'https://refeds.org/profile/mfa',
            'https://refeds.org/profile/mfa/phr',
        ],
    ],
    'passkey' => [
        'text' => ['en' => 'Sign in with Passkey'],
        'AuthnContextClassRef' => [
            'https://refeds.org/profile/mfa',
            'https://refeds.org/profile/mfa/phr',
        ],
    ],
],
```

This only allows `MultiAuth` to select the source; `ucomfa:MfaFilter` (for password logins) and `ucomfa:Passkey` still enforce MFA and only assert the REFEDS identifiers after strong authentication completes.

### Skipping MFA for strong AuthSources (`skip_auth_sources`)

Listing an AuthSource means that it is two factors by itself (e.g. a smart card with PIN, or a password plus SMS in the same source; not SMS alone). The module does not check it: it asserts `https://refeds.org/profile/mfa` for those logins.

- Listing a `ucomfa:Passkey` source has no effect. Its logins already count as MFA, and SSO reuses them while their session mark is valid: after `session_mfa_lifetime`, or if that Passkey is removed, the user is asked for a method. That also applies if its `MultiAuth` is listed.
- Behind `multiauth:MultiAuth`, list the source itself (e.g. `eid-cert`), not the `MultiAuth` one.
- A `ucomfa:Login` source is refused, also through its `MultiAuth`. If its `password_source` is two factors by itself, list that one.
- In both cases, the source is recognised by the login state it saved, so its class must define public `STAGEID` and `AUTHID` constants and save the state with them, as is customary in SimpleSAMLphp. Otherwise (`saml:SP`, for example) the second factor is asked for.
- Run `ucomfa:MfaFilter` before any other `authproc` filter that shows a page: those overwrite the stage in the state.
- Behind `MultiAuth` or `ucomfa:Login`, SSO to other SPs relies on the session mark: after `session_mfa_lifetime` the login is treated like any other. The source must release the uid attribute: without it there is no mark and SSO to a second SP fails with an error.

### REFEDS MFA Profile v2.0

- A request for `https://refeds.org/profile/mfa/phr` (phishing-resistant MFA) needs a Passkey, either after the password or passwordless. TOTP, recovery codes, trusted devices and the sources in `skip_auth_sources` are not enough: those users are asked for the Passkey, also within a session that already passed MFA.
- A user without a Passkey registers one in that login, after verifying another method if there is any, and then uses it. The other methods stay as they were.
- If the user cancels, or [`methods`](#allowed-methods-methods) does not allow Passkeys to them, the answer is a `NoAuthnContext` error.
- If the request also lists `https://refeds.org/profile/mfa`, that is the one required and asserted, even with a Passkey. Other contexts listed next to `phr` change nothing.
- If no source declares a requested context, `MultiAuth` fails with an error that lacks `NoAuthnContext`: add `https://refeds.org/profile/mfa/phr` to the `AuthnContextClassRef` of the sources too.
- The profile is not met with `honor_refeds_mfa = false`, which ignores these requests, nor with a single-factor AuthSource in `skip_auth_sources`: the module asserts `https://refeds.org/profile/mfa` for the sources listed there without checking anything.
- A request with `IsPassive` that needs the second factor, or enrolling one, is answered with a `NoPassive` error; a trusted device or an MFA already verified in the session still work.
- A user who cannot pass the second factor can cancel: the SP gets `NoAuthnContext` if it requested either identifier, `AuthnFailed` otherwise.
- If the module's database fails, `ucomfa:MfaFilter` and `/verify` refuse the login for everyone, also users without MFA, and the SP gets the same errors. The cause is only in the SimpleSAMLphp log: `ucomfa: login refused, the database is unavailable`.

### Delegated Helpdesk Panel with MFA

With the default `'auth_source' => 'admin'` only the SimpleSAMLphp administrator can use `/admin`. To delegate it, give the panel its own `saml:SP` that requests REFEDS MFA from this IdP; with `honor_refeds_mfa` enabled, `ucomfa:MfaFilter` then requires the operator's MFA (or enrollment). `ForceAuthn` makes every sign-in to the panel ask for the password and the second factor, ignoring the SSO session; drop it to reuse a second factor verified earlier in that session. Trusted devices never open the panel:

```php
// authsources.php
'helpdesk-sp' => [
    'saml:SP',
    'entityID' => 'https://idp.example.org/ucomfa-helpdesk',
    'idp' => 'https://idp.example.org/idp',
    'AuthnContextClassRef' => 'https://refeds.org/profile/mfa',
    'ForceAuthn' => true,
],

// module_ucomfa.php
'admin' => [
    'auth_source' => 'helpdesk-sp',
    'allowed_entitlements' => ['urn:mace:example.org:helpdesk'],
],
```

- `auth_source` must be `admin` or a `saml:SP`. Operators are refused if the response does not assert `https://refeds.org/profile/mfa`; the reason is logged, and they stay refused until they close that session.
- The SimpleSAMLphp administrator can always use the panel, also when it is delegated, as emergency access: sign in to the SimpleSAMLphp administration and follow the link under Configuration. It has no second factor and is audited as `admin`, so use a long password known to few people and, if possible, restrict in the web server the networks that can reach the administration.

Register `helpdesk-sp` in the IdP's `saml20-sp-remote.php`. Use a dedicated SP rather than the portal's: requesting REFEDS MFA on the portal SP would ask for the second factor on every portal visit.

## Local Development & Testing (Sandbox)

This repository includes a `sandbox/` configuration powered by `informaticauco/simplesamlphp-sandbox` and MariaDB:

```bash
composer install
vendor/bin/phpcs
vendor/bin/phpstan analyse -c phpstan.neon --no-progress
vendor/bin/phpstan analyse -c phpstan-dev.neon --no-progress
vendor/bin/phpunit
vendor/bin/infection --only-covering-test-cases src/Service src/Auth

# End-to-end tests against live SimpleSAMLphp + MariaDB
vendor/bin/sandbox up
vendor/bin/sandbox smoke
tests/e2e/sandbox.sh
(cd tests/e2e && npm ci && npx playwright test)
vendor/bin/sandbox down
```

The Playwright tests need Node 20+ and Google Chrome. They reset the MFA of the sandbox users `employee`, `changer` and `hostile`, so they can be repeated on a running sandbox.

## License

Copyright (c) 2026 Universidad de Córdoba (InformaticaUCO). Licensed under the [EUPL-1.2](LICENSE).
