# REFEDS MFA Profile: FAQ for this module

Written for this project, in our own words, on 23 December 2026. Not a REFEDS document.

Sources:

- The profile v2.0 (`REFEDS-mfa-profile-2.0.md`). Normative. Section numbers below are its numbers.
- *Practitioner's Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, 10 June 2026, linked from <https://wiki.refeds.org/display/PRO/MFA>. Informative. It states no licence, so no copy is kept here; what matters for the module is restated below.
- The REFEDS wiki FAQ, five pages under <https://wiki.refeds.org/spaces/PRO/pages/77465127/MFA+Profile+FAQ>. Informative, last updated 21 November 2023 and **written for v1.2**: it knows nothing about `phr` and cites the old section numbers.

Where the wiki and v2.0 disagree, v2.0 wins. Each answer says where it comes from.

## What the IdP asserts

### The whole matrix

| The SP asks for | The user authenticated with | The IdP answers |
|---|---|---|
| Nothing | Anything | Whatever is true |
| `mfa` | General MFA | `mfa` |
| `mfa` | Phishing-resistant MFA | `mfa` |
| `mfa` | Less than MFA | Error, `NoAuthnContext` |
| `phr` | Phishing-resistant MFA | `phr` |
| `phr` | Anything else, General MFA included | Error, `NoAuthnContext` |

It follows from §4.2.2 and is the same matrix as the table in Guide §2.1. The questions below cover each row and the cases the matrix leaves out.

### The SP asks for nothing. May the IdP assert `mfa`?

Yes, if MFA was really performed. With no requested context the IdP may assert anything that is true, `phr` included. (Wiki, IdP guidance; Guide §2.1; profile appendix A.1.1.)

### The SP asks for another context class, not a REFEDS one. May the IdP assert `mfa`?

No. The answer must match the request and must be true. If the SP lists specific values, the IdP can answer `mfa` only if `mfa` is among them. It may still perform MFA. (Wiki, IdP guidance.)

### The SP asks for `mfa` and the user signs in with a passkey. `mfa` or `phr`?

`mfa`, and only `mfa`. (§4.2.2.1; Guide §2.1.)

### The SP asks for both `mfa` and `phr`.

The SP should not do this (§4.2.1). If it does, the IdP is free to satisfy either one; most choose the one with the least user impact, usually `mfa`. (Guide §3.2.)

### The SP asks for `phr` and the IdP cannot do it.

Error with second-level status `NoAuthnContext`, even if the user passed General MFA. An existing General MFA session must not be reused for it. (§4.2.2.2, §4.2.3.1, §4.3; appendix A.1.3.)

### The SP asks for a context class the IdP does not know.

Same answer as for one it knows but cannot satisfy: `NoAuthnContext`. This comes from SAML itself, not from the profile. (Wiki, SP guidance.)

### Does an IdP have to perform MFA to support the profile?

No. Supporting it means recognising the request and answering correctly, with the identifier or with the error. (Guide §2.1, note.)

## Sessions, step-up and time

### The user has a session without MFA and the SP asks for `mfa`.

The IdP may ask only for the missing factor (step-up) or for all of them again. Either way, the time reported should be that of the **oldest** interactive challenge of the session. (§4.2.4.2; Wiki, IdP guidance; Guide §2.2.)

### The user has a session with MFA and the SP asks for `mfa`.

The IdP may answer without a new challenge, unless the request carries `ForceAuthn`. (§4.2.3.2.)

### What does `ForceAuthn` require?

The IdP should authenticate the user again with all required factors, each with user interaction (§4.2.5). The wiki, for v1.2, was looser: "challenged in some form", with all factors being the common reading. v2.0 says all.

### How old may the MFA be?

The profile sets no limit. The only control is the SP reading `AuthnInstant`, which is why the IdP should report the oldest time and never a newer one. (§4.2.4.)

### "Remember this device": may the IdP assert `mfa` when the second factor was remembered?

This is the one question where the sources pull apart.

- The wiki (v1.2) says the profile allows such features. Its only constraint is that the cookie alone must not move the authentication time, and that is a recommendation.
- v2.0 keeps that time rule (§4.2.4, §4.2.4.4) and adds §4.2.2.3: the IdP MUST NOT assert when a bypass or omission of a factor occurs. §4.2.4 calls a remembered-device cookie a "challenge bypass mechanism".

Read together, the strict reading is that a login resolved by the cookie omits a factor and must not assert. The module follows the strict reading. The lenient reading treats the cookie as a kind of session reuse (§4.2.3.2). The text does not settle it. Strict is always conformant; lenient may not be.

### The MFA service is down. May the IdP let the user through and assert anyway?

No. Failing open is named as the example of a forbidden bypass. (§4.2.2.3; Wiki, IdP guidance.)

### Should the IdP record which kind of MFA was performed?

Yes. The guide recommends logs that tell General MFA from phishing-resistant MFA, for diagnostics and audits. Asserting `phr` needs the same fact at run time: the session must remember which method verified it. (Guide §2.3.)

## Users who cannot pass

### The SP asks for `mfa` and the user has no second factor enrolled.

The IdP may tell the user and offer enrolment on the spot; the first enrolment may happen under a single factor (§3.2). All that is required is to leave the user somewhere sensible or return them to the SP with an error. (Wiki, IdP guidance; §4.2.6.)

### What error, and how?

A SAML error response with second-level `NoAuthnContext`. It means "authentication strength not met", not a protocol failure. The page shown to the user should say why, so they know whether retrying helps. The guide also recommends publishing an `errorURL` in the IdP metadata. (§4.2.6, §4.3; Guide §4.)

## Local policy and exceptions

### May the identifiers be used for the institution's own MFA policy?

No. Use a local value for local policy. (§1.5.1; Wiki, institution policies.)

### How are exceptions to MFA handled?

They are not allowed: an authentication that used an exception must not be asserted as `mfa`. Break-glass paths and operational exceptions must not "contaminate" the REFEDS signal. (Wiki, institution policies; Guide §2.4; §4.2.2.3.)

### Which second factors are acceptable?

The profile lists none. It asks for two different factor types (§3.1) that are independent (§3.2). For `phr`, at least one factor must be phishing-resistant: bound to the real verifier and not based on a secret or code that an attacker could capture or ask the user to reveal (§3.5).

## What an SP can rely on

Useful to know what an SP will and will not do with our answers.

- Asking for `mfa` guarantees nothing. The SP must check the value in the assertion it receives, because a user can reach it with an unsolicited response or a hand-made request. (Wiki, SP guidance.)
- SAML has no "prefer MFA but accept less". SPs work around it with a plain first request and a later step-up, or by asking for `mfa` and retrying without it on error. So expect plain requests followed by `mfa` requests in the same session, and `mfa` requests whose error is followed by a plain one. (Wiki, SP guidance; Guide §3.1.)
- The SP should use `Comparison="exact"`. Other values give unpredictable results. (§4.3.)

## SimpleSAMLphp notes from the wiki

Both notes carry a warning in the wiki that they may be out of date.

- **Proxy mode.** A SimpleSAMLphp proxy needed a patch to pass the requested `AuthnContextClassRef` from the SP to the upstream IdP (simplesamlphp/simplesamlphp#833). The wiki says it is now part of the released product, as the option `proxymode.passAuthnContextClassRef`. It matters only if the IdP that runs this module is also a proxy.
- **Proxy to Azure AD.** A patch for SimpleSAMLphp 1.19 that maps Microsoft's `multipleauthn` context to `mfa`. The wiki itself warns that it ignores how the tenant's MFA is configured. Not relevant here.

The wiki has nothing on a SimpleSAMLphp IdP that performs the MFA itself, which is this module's case.

## What to test

The guide's list of what an implementer should verify (Guide §5), restated for an IdP:

1. **Signal.** The identifier asserted is the strength really achieved, limited to what the SP asked for.
2. **Time.** `AuthnInstant` is the user's earliest interaction that counts towards the assertion.
3. **Step-up and reuse.** A stronger session satisfies a weaker request without a new challenge; a request for more than the session has triggers a new authentication.
4. **Errors.** A request that fails or is not supported ends in a protocol error and a message the user can act on.
5. **Interoperability.** The same behaviour against more than one SP implementation or federation. Where a federation offers a conformance or readiness service, use it before going to production.

The conformance suite covers 1 to 4 against the module's own SAML responses. It does not cover 5: no real SP takes part.

## Where the wiki's v1.2 references are in v2.0

| Wiki (v1.2) | v2.0 |
|---|---|
| Section 1, institution-specific signalling | §1.5.1 |
| Sections 4.1 and 4.2, factor types and independence | §3.1 and §3.2 |
| Section 4, no failing open | §4.2.2.3 |
| Section 4.3, authentication time | §4.2.4 |
| Sections 5.1.2.2 and 5.2.2.2, forced authentication | §4.2.5, §4.3 and §4.4 |
| Section 5, SAML binding | §4.3 |

Taken from how the wiki cites them; the v1.2 text was not read.

## Open questions for this module

Raised by these readings and not yet checked against the code or the conformance suite.

1. **A request for a non-REFEDS context class.** Does the module assert `mfa` when the SP asked only for, say, `PasswordProtectedTransport` and the user passed MFA? It must not.
2. **A request for an unknown context class.** Is the answer `NoAuthnContext`?
3. **A request for both identifiers.** Asserting `mfa` is allowed; there is no test for it.
4. **Recovery codes.** They count as the second factor and `mfa` is asserted. Under "exceptions are not allowed" and Guide §2.4, a break-glass path should arguably not assert.
5. **`skip_auth_sources`.** Same concern: an operator exception that asserts `mfa` without the module checking anything.
6. **Trusted devices.** The module takes the strict reading. Confirm that this is the wanted one, since the lenient reading is what v1.2 deployments did.
7. **`errorURL`.** Not published or documented by the module.
