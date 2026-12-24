# Threat model

What this module protects, against whom, and — just as important — what it does
not protect against. Read it before deploying: several of the properties below
hold only if the deployment meets the assumptions in section 2.

## 1. Scope and baseline

This document covers **the module**, not any particular deployment. Everything the
module relies on from its environment is listed in section 2 as an assumption the
operator must meet.

The baseline for comparison is **an IdP with no MFA at all**. That is the situation
this module is meant to improve on, and it is the yardstick for every trade-off
here: a control that closes 90% of a gap is worth having even though 10% remains.

No system is perfect — Google's is not, Microsoft's is not, and this one is not.
The goal is to make attacks as hard as reasonably possible, and in particular that
**the module must not let anyone impersonate another person, nor reach a service
without MFA where MFA applies**. That property is what most of the implementation
effort went into, and it is the one to protect in any future change.

## 2. Assumptions about the environment

These are the operator's responsibility. If one of them does not hold, the
corresponding property in section 5 does not hold either.

| Assumption | Why it matters |
| --- | --- |
| `rp_id` and `allowed_origins` match the IdP | The module refuses to run without them, but cannot tell whether they are right. A wrong value is not a bypass: passkeys just do not work. |
| Behind a reverse proxy, the web server restores `REMOTE_ADDR` and `HTTPS`, trusting only that proxy | SimpleSAMLphp has no setting for it. Otherwise audit records the proxy's address for everyone, or a forged one, and the trusted-device cookie may lack `Secure`. |
| `uid_attribute` names a canonical directory identifier | The module takes the uid as the directory gives it, trimmed, and compares it with a binary collation: `alice`, `Alice` and `alicé` are different users. With `ldap:Ldap` the value comes from the directory, so this holds. Pointing it at a mail address, or deriving it from what the user typed, breaks it. A uid of more than 128 characters, or not valid UTF-8, is refused, since a database without strict mode would alter it, maybe into another user's. |
| The `authproc` of `ucomfa:Passkey` finds only active accounts, one per uid, and its `required_attributes` come from the directory | A passkey outlives the account it was enrolled for, and a filter that finds nobody does not fail: a required attribute without a value is all that refuses that login. A constant, a value built from the uid, or a query that also finds disabled accounts, lets them in. |
| The attributes in `methods.restrict` always reach `MfaFilter`, whatever the SP and also from the `authproc` of `ucomfa:Passkey`, and users cannot edit them | A rule whose attribute is missing does not match, so the user keeps more methods, in that login and in the portal, and the module cannot tell. A filter that drops it for some SP must run after `MfaFilter`. |
| `MFA_ENCRYPTION_KEY` is constant and backed up | The module refuses to run without a valid key, but cannot tell whether it is the one that encrypted the secrets. Losing it makes every stored TOTP secret undecryptable. There is no re-encryption command: rotating the key means re-enrolling every user. |
| The schema is migrated with an account that may create and alter tables | A partially migrated schema is not a safe state. |
| The `authproc` of the `passkey_source` of a `ucomfa:Login` repeats the restrictions of its `password_source` | Each source only applies its own: someone excluded from the password login could still enter with a passkey. |
| Attribute release is governed by the federation and the IdP's own `authproc` | This module asserts an authentication context; it releases no user attributes and makes no decision about which SP may see what. |
| Accounts are issued with their first factor | See the residual risk in section 7.2. |
| The password system is not integrated with the IdP | The module cannot observe a password change. If the deployment can publish the time of the last change as an attribute, section 7.3 uses it; otherwise revocation is a procedure, not a mechanism. |

## 3. Assets, in priority order

When two of these conflict, the earlier one wins.

1. **Truthfulness of the assertion.** When the IdP asserts
   `https://refeds.org/profile/mfa`, it tells every SP in the federation that two
   factors were verified. A false assertion does not only harm the account
   attacked: it devalues the claim for every relying party, including other
   institutions. This is why the module **fails closed** everywhere — if a check
   cannot be performed, the login is refused rather than allowed through.
2. **Confidentiality and integrity of enrolment data.** TOTP secrets, recovery
   code hashes, passkey records, and the knowledge of who has what enrolled.
   Hence encryption at rest and hashing.
3. **Availability of login.** Being locked out is real damage, but it is loud,
   visible and recoverable, whereas a truthfulness failure is silent and
   retroactive. A targeted lockout is therefore accepted as service damage, not
   treated as a breach (section 7.4).

## 4. Actors in the model

| Actor | What they are granted |
| --- | --- |
| Holds the victim's password | Everything a password gives. This is the attacker MFA exists for, and the module must stop them. |
| Steals a session or a cookie | A browser session, a trusted-device cookie, or a `StateId` from a URL. Note that a `StateId` is a key into the holder's own session, not a bearer token, so it is useless from another browser. |
| Steals a device or a passkey | Whatever that passkey opens, until it is removed. The theft is outside the module; that removing the passkey ends its use is a promise of the module (section 7.5 has the limit). |
| A helpdesk operator, malicious or compromised | Whatever the delegated panel grants: resetting any account's MFA. See section 7.1. |
| Can read the database | A backup, a replica, a dump. TOTP secrets are encrypted, recovery codes and device tokens are hashed, and passkey records hold public keys only. What is readable is *who has which methods*, and the audit log, which contains IP addresses. |

**Out of the model**, explicitly:

- **The SimpleSAMLphp administrator** and **anyone who achieves code execution on
  the IdP**. They own the IdP; the module offers them no guarantee whatsoever, and
  pretending otherwise would weaken this document.
- **Whoever fully controls the user's device**, with root access or malware. They act
  as the user, and no IdP can tell them apart. What the module still owes is that
  access ends once the method they took is removed.
- **Vetting the members of the federation.** An SP that holds agreed metadata is a
  party the federation accepted, and the federation answers for that. An SP can
  trigger a user's first enrolment by requesting MFA, and can force
  re-authentication — both accepted. Treating every member as a suspect would
  defeat the purpose of federating.

### What counts as a vulnerability of the module

The module answers for its own decisions, not for what happens on the user's device
or on the server. A flaw is a vulnerability of the module if all three hold:

1. The attacker starts from something in the table above.
2. They gain something they did not have: access without MFA, another person's
   identity, access that survives a removal, or a false assertion.
3. The module can prevent it.

It is then fixed, unless the fix costs more than it protects; in that case it is
accepted and recorded in section 7.

**Race conditions** follow the same rule. How short the window is does not decide;
whether the attacker can trigger or repeat it, and what they gain, does:

| Race | Decision |
| --- | --- |
| The attacker can trigger or repeat it, and gains access | Fixed. Examples: parallel TOTP attempts against the rate limit, or registering passkeys in a loop while the helpdesk resets the account. |
| It depends on a moment the attacker neither controls nor can retry | Accepted |
| It also needs a factor the attacker does not have | Accepted. Example: section 7.6. |
| It only causes an error or a nuisance | An ordinary bug, not a security one |

## 5. Properties that must always hold

1. No path lets one person authenticate as another. In a passwordless login with
   `authproc`, the uid is always the one stored with the passkey, whatever the filters
   do, and they pass nothing but attributes to the login. On the page of `ucomfa:Login`,
   only the configuration of the AuthSource that started the login says which sources can
   complete it: a request cannot choose another (`LoginPasskeyBindingTest`), the pending
   login is not accepted by the login page of SimpleSAMLphp, and once a source completes
   it, or a passkey is verified, the other can no longer be used. A forced username rules
   passkeys out. Neither this page nor `core:AdminPassword` through it can log in the
   SimpleSAMLphp administrator.
2. No path reaches a service without MFA where policy or the SP requires it. A password
   typed in `ucomfa:Login` does not count as MFA, unless the operator lists its
   `password_source` in `skip_auth_sources` as two factors by itself. Listing the
   `ucomfa:Login` source, or the `MultiAuth` through which the user reached it, is a
   configuration error when a login starts. For a session already open it is also an
   error if the IdP uses the listed source; if the IdP uses a `MultiAuth` and only the
   `ucomfa:Login` inside it is listed, that entry is ignored and the second factor is
   asked for as usual. The session knows which login it holds by a mark that
   SimpleSAMLphp keeps with it, not by the last source clicked, so the other sources of a
   listed `MultiAuth` are still skipped (`MfaFilterLoginTest`).
3. Every failure — database down, decryption failure, missing attribute,
   rate-limiter error — refuses the login. Never fail open. An attempt that cannot
   be counted is an error too: the counts live in a cache, which by itself would
   ignore a failed read or write (`DatabaseFailureTest`). When the database fails in
   `MfaFilter` or `/verify`, the SP gets a SAML error; its cause only goes to the log.
   The page of `ucomfa:Login` does not use the database (`LoginDatabaseFailureTest`).
   A passwordless login is refused too if an `authproc` filter of `ucomfa:Passkey`
   fails or needs to show a page, and it leaves no use of the passkey, audit entry or
   verified state (`PasskeyAuthprocLoginTest`). A filter that redirects without
   honouring `isPassive` can still show its own page.
4. Factors are independent: adding, replacing or recovering a factor requires a
   factor, not just the password (REFEDS §3.2). A user whose methods are no longer
   allowed verifies one of them to enrol another, and until then the login gets no
   assertion, mark or trusted device (`VerifyMethodsTest`). A login with a passkey
   alone never enrols the first method: if the user is left without any, `MfaFilter` and
   `/verify` refuse the login and end the IdP session, and an open portal registers
   nothing until a login with password. After storing a method in such a session, the
   portal and `/verify` check that the ones from before are still there, and otherwise
   remove it (section 7.6 has the exception). A passkey removed after it was
   verified, but before the login ends, does not complete it either
   (`PasswordlessSessionTest`, `PasskeyLoginMethodsTest`).
5. A password change invalidates shortcuts, never factors. A remembered-device
   cookie and a session mark are cached results of an earlier check and must not
   outlive the password they were granted under; a passkey, a TOTP secret and the
   recovery codes are the second factor itself. Deleting them because the password
   changed would turn the compromise of factor one into the removal of factor two,
   which is the opposite of what MFA is for. An operator may still reset a factor
   explicitly (section 7.1); what must never happen is an automatic reset as a side
   effect of a password change.
6. The assertion means what section 6 says it means, and nothing more.
7. A method that is not allowed neither authenticates nor can be registered, in any
   page or API, and a session mark, re-authentication or trusted device obtained with
   it is no longer accepted. The only exception is the change of method in invariant 4.
   The rules are evaluated in one place (`MfaConfig::methodsForLogin`); the portal, whose
   SP may lack the attributes, uses the result of the last pass through `MfaFilter` in
   the session, and allows nothing if it has none and there are rules
   (`PortalMethodsTest`). So a rule or attribute added later reaches an open portal
   session at its next pass; the global list applies at once.

## 6. What the assertion promises

`https://refeds.org/profile/mfa` is asserted when, in this IdP authentication, the
user presented a password **and** a second factor (a passkey or a TOTP code), or a
passkey alone in `ucomfa:Passkey` or `ucomfa:Login`, which also verifies the user, or
when an earlier authentication in the same IdP session did so and is being reused
within `session_mfa_lifetime` — which REFEDS §4.2.3.2 permits.

`https://refeds.org/profile/mfa/phr` is asserted only if the SP requests it without the
other, and only when the user presented a passkey in this IdP authentication, after the
password or alone. For neither identifier is registering a passkey enough: whatever the
SP requested, the login goes on, without a mark, until that passkey is used
(`PhishingResistantTest`). The identifier describes that login, not how the passkey was
enrolled: a user without one may enrol it with the password alone if there is no other
method (section 7.2), or with a TOTP or recovery code, which can be phished.

Neither is asserted on the strength of a remembered-device cookie, because a
cookie is a challenge bypass and not a factor (see the conformance table below).

Two deliberate exceptions for General MFA, both the operator's choice:

- `skip_auth_sources` asserts General MFA, never `phr`, for the listed AuthSources without
  checking anything. Listing a source that is not genuinely two factors makes the
  assertion false; the module cannot detect this, except for `ucomfa:Login`, which is
  refused, also through its `MultiAuth`.
- A recovery code used in place of the second factor. Whether a printed code is
  "something you have" or, once stored next to the password, merely another
  "something you know", REFEDS §3.1 does not settle. Treat recovery codes as a
  break-glass path, not as a routine second factor.

## 7. Accepted residual risks

### 7.1 A single helpdesk operator can reset any account

One operator, acting alone, can remove all MFA from any account immediately. A
reason is mandatory, the action is written to the audit log before anything is
deleted, and the affected user is notified — but that detects, it does not prevent.

Accepted, because an operator who can already reset passwords holds the full
impersonation primitive anyway; removing MFA adds no power, and unlike a password
reset it is audited and notified. Deployments should check one thing: whether the
operators of this panel are **the same population** as those who reset passwords.
If the panel is delegated more widely, the set of people who can impersonate grows.

### 7.2 Whoever holds the password enrols the first factor

For an account with no factor yet, whoever has the password enrols their own and
becomes the legitimate holder of that account's second factor. This is the
chicken-and-egg problem of every MFA rollout: it can only be closed by issuing the
password and the enrolment in the same act, which is a property of the account
issuance process, not of this module. REFEDS §3.2 explicitly permits it ("Initial
enrolment ... MAY take place subject to authentication by only a single factor").

Two consequences: `notifications.enabled` is not optional in production, since the
notification is the only detection control; and `required` is preferable to
`opt-in`, because it closes the window at each user's next login instead of leaving
it open for years.

The same holds for someone added to a group in `methods.restrict`: without a method,
the password is enough to enrol an allowed one, and with old ones, any of them is
enough, whatever its strength. That is so whenever the user has no allowed method, not
only the first time: also after removing the last passkey in the portal, or after a
helpdesk reset that leaves the old one. Members of critical groups should enrol an
allowed method before getting the attribute, and remove the old one.

### 7.3 A stolen trusted-device cookie skips the second factor

Opt-in per device, fixed term, token rotated on every use (keeping the original
expiry, so using it never extends it), revocable from the portal, and ignored under
`ForceAuthn`. The cookie is a bearer token: whoever holds it skips the challenge
until it expires or is revoked.

Binding it to an IP range or a User-Agent was considered and rejected: the
User-Agent travels in the same request the cookie is stolen from, and IP filtering
breaks roaming devices every day for an obstacle an attacker clears by proxying.

What matters instead is what revokes it. A stolen session cookie dies with the
session; this one outlives the usual remediation, because the password changes in
the directory and the module never learns of it. Two answers, in order of
preference:

1. If the deployment publishes the time of the last password change as an
   attribute (`password_changed_attribute`), a cookie issued before it stops being
   accepted, and so does a session mark verified before it — which also covers the
   browser that returns to the IdP with SSO still active. A second factor verified
   after the change marks that session again: whoever passes it holds the factor,
   and asking once more on every SP would prove nothing new. The module expects a Unix timestamp and does
   no format conversion: normalising `pwdChangedTime` or `pwdLastSet` is the job of
   the authproc filters SimpleSAMLphp already ships, ordered before this one. The
   attribute must be read again on each request: on SSO, SimpleSAMLphp reuses the
   attributes of the login, and a date from then never ends the mark. A
   malformed value refuses every shortcut. A missing one invalidates nothing, a
   deliberate exception to invariant 3: many directories leave it empty until the
   first change, and those users would be left without shortcuts. Both log a
   warning. The directory
   does not tell a routine change from a forced one, so an expiry policy also makes
   users remember their devices again; accepted.
2. Otherwise this is a procedure, not a mechanism: the incident runbook must close
   an account compromise by revoking trusted devices as well, which the delegated
   panel already does and audits. A password reset alone does not.

Either way, the factors themselves survive the change — see invariant 5.

### 7.4 A targeted lockout, and what per-user limits do not cover

Exhausting a user's TOTP and recovery-code attempts locks them out for up to a day,
but it requires their password first: the only two call sites that consume attempts
need either a `StateId` held in the caller's own session or an authenticated portal
session. Someone who already holds the password gains nothing but denial, and the
lockout is audited and notified. Passkey verification consumes no attempts, so it
keeps working.

Limits are per user and not per IP, by design: a library NAT carries hundreds of
legitimate people, and an address filter is evaded by a farm of addresses. The cost
of that choice is that **nothing aggregates**. An attacker holding many harvested
passwords can spend every account's daily allowance without any single account
standing out; the attack scales with the number of passwords and the defence does
not scale at all. The answer is not a tighter limit but a global count of failures
per window with an alert on it — to get N guesses an attacker must produce N
failures, wherever they come from, and the baseline of legitimate MFA failures is
small and stable. The response is human: a mass password reset collapses the
premise. Recovery codes are not exposed to this at the same order of magnitude;
the six-digit TOTP is.

### 7.5 The IdP cannot end a session held at a service provider

Ending every session everywhere, as a consumer provider does, is not available in a
federation. A service provider's session belongs to that provider and lasts as long
as it says; SAML Single Logout must be started from inside that session or by the
provider itself, and support for it across a federation is uneven.

The module's reach is therefore: stop granting new authentications, and stop
honouring the MFA claim. Both work in every browser at once and without enumerating
anything, because the session mark is re-validated against the database on each
pass (`SessionMarkService::isSatisfiedBy` checks that the methods and the trusted
devices it was granted under still exist). That includes sessions opened with a passkey
alone: `skip_auth_sources` does not apply to them. Sessions already open at a service
provider run out their own clock.

Note also that SimpleSAMLphp's default session store is `phpsession`, which the IdP
cannot enumerate at all; with `store.type = 'sql'` sessions are rows in a key-value
table keyed by session id, with no index by user. Revoking by reference, as above,
is what makes that irrelevant.

### 7.6 A method stored in the middle of a reset

A reset deletes passkeys, TOTP and the rest in several statements, not in one
transaction. In a session opened with a passkey alone, whose user has only a TOTP
left, a passkey stored exactly between two of them survives the reset.

Accepted, because the attacker must have passed that TOTP as well. A registration
that overlaps the reset at any other point leaves nothing behind (invariant 4).

## 8. REFEDS MFA Profile v2.0 conformance

Status against each normative clause that binds a SAML IdP, in the version of 10 June
2026. There is no official conformance suite for this profile, so the table is
generated from `tests/src/Conformance/RefedsMfaProfileTest.php`, one test per clause,
and that test fails if they differ. Do not edit it by hand.

<!-- RefedsMfaProfileTest -->

| Clause | Status |
| --- | --- |
| §3.1 two of four factor types | Met for password + passkey and password + TOTP; a passkey must also verify the user. Recovery codes: see section 6. |
| §3.2 enrolment under a single factor, then independence | Met: first enrolment needs only the password; adding, replacing or removing a factor needs a recent MFA verification, which a trusted device is not; self-recovery uses an external eID (`SelfRecoveryControllerSecurityTest`). |
| §4.2.2.1 assert on General MFA requested | Met, also when the second factor is a passkey, which must be used even if it was registered in this login (`PhishingResistantTest`). Not met, by the operator's choice, with `honor_refeds_mfa = false`, which ignores the request. |
| §4.2.2.2 Phishing-Resistant MFA | Met: `phr` is asserted only for a passkey used in this authentication, never for one that was only registered, another method, a trusted device or a source in `skip_auth_sources`; otherwise the answer is `NoAuthnContext`. If the SP also lists General MFA, that is what is required and asserted. Behind `MultiAuth`, a source must declare `phr`; otherwise a fresh login fails without `NoAuthnContext`. Not met, by the operator's choice, with `honor_refeds_mfa = false`, which ignores the request. |
| §4.2.2.3 MUST NOT assert after a bypass | Met: a trusted-device cookie does not satisfy a request for the identifier, and a login resolved by it neither asserts it nor records a session mark; neither does a login without a second factor. Not met, by the operator's choice, when `skip_auth_sources` lists a source that is not two factors. |
| §4.2.3.1 step-up to phr | Met: a session with only a password, or with General MFA, is asked for the passkey, also if it was obtained by registering one. A user without a passkey registers it, after verifying another method if there is any, and then uses it. |
| §4.2.3.2 session reuse | Met: `session_mfa_lifetime`, bound to the AuthSource and `AuthnInstant` of the authentication that verified the factors. |
| §4.2.4.1 set the time of authentication | Met (SAML `AuthnInstant`). |
| §4.2.4.2 earliest interactive factor | Met: a second factor verified later in the session keeps the time of the login. |
| §4.2.4.3 only interactive factors set the time | Met by the module, which only takes the time from the AuthSource; an AuthSource that logs in without interaction (Kerberos, for example) sets it too. |
| §4.2.4.4 do not advance on passive reuse | Met: reusing the session keeps the time of the login. |
| §4.2.5 forced authentication | Met: under `ForceAuthn`, SimpleSAMLphp asks for the password again, and the module ignores trusted devices and the session mark. |
| §4.2.6 answer with an error, do not strand the user | Met: `IsPassive` is answered with `NoPassive` if a page would be needed, and a user who cannot pass the second factor, or is locked out, can return to the SP with an error. If the database fails, the filter and `/verify` answer with an error too. |
| §4.3 SAML binding | Met: `AuthnContextClassRef`, `AuthnInstant` and second-level `NoAuthnContext`. For `phr` behind `MultiAuth`, see §4.2.2.2. |

<!-- /RefedsMfaProfileTest -->

## 9. Maintaining this document

Any change that touches an authentication path updates this file in the same
commit. A threat model that is six months stale is worse than none, because it
grants false confidence.

Open tasks arising from this model:

1. Count MFA failures globally per window and alert on the count (section 7.4).

## 10. Limits of this document

This model covers the attacks its authors were able to name. A defect against
§4.2.2.3, since fixed, was not found by reviewing the code or the tests; it
surfaced only when the code was read side by side with the normative text of the
profile. That is the reusable lesson: check the implementation against
specifications, not against your own intuition about it.
