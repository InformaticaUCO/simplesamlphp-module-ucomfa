<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\State;
use SimpleSAML\Module\exampleauth\Auth\Source\UserClick;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;

use function is_array;

/** Requests for https://refeds.org/profile/mfa/phr, from MfaFilter to the end of /verify. */
final class PhishingResistantTest extends MethodsTestCase
{
    private const string MFA = MfaConfig::REFEDS_MFA_CONTEXT;

    private const string PHR = MfaConfig::REFEDS_PHR_CONTEXT;

    private const array GENERAL = ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [self::MFA]]];

    private const array REQUEST = ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [self::PHR]]];


    public function testAPasskeyAfterThePasswordIsAsserted(): void
    {
        $this->enrollPasskey();
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());

        $this->assertAsserted(self::PHR, $this->resumed);
    }


    /**
     * @return array<string, array{list<string>}>
     */
    public static function generalRequests(): array
    {
        return [
            'General MFA' => [[self::MFA]],
            'both' => [[self::PHR, self::MFA]],
            'none' => [[]],
        ];
    }


    /**
     * @param list<string> $contexts
     */
    #[DataProvider('generalRequests')]
    public function testAPasskeyIsAssertedAsGeneralMfaUnlessOnlyPhishingResistantMfaIsRequested(array $contexts): void
    {
        $this->enrollPasskey();
        $request = ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $contexts]];
        $stateId = $this->pendingLogin(extra: $request);
        $this->verifyWithPasskey($stateId);
        $this->openVerify($stateId);

        $this->assertAsserted(self::MFA, $this->resumed);

        // The session is reused, each time with what was requested
        $this->assertSame(self::PHR, $this->reused(self::REQUEST));
        $this->assertSame(self::MFA, $this->reused($request));
    }


    public function testTheRequestIsIgnoredIfTheProfileIsNotHonored(): void
    {
        $this->useMethods([], ['enforcement' => ['honor_refeds_mfa' => false]]);
        $this->enrollTotp();
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $this->assertSame('RESUMED', $this->postVerify($stateId, 'totp', $this->code())->getContent());

        $this->assertAsserted(self::MFA, $this->resumed);
    }


    public function testOnlyThePasskeyIsOfferedAndAccepted(): void
    {
        $this->enrollPasskey();
        $this->enrollTotp();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-auth-passkey"', $page);
        $this->assertStringContainsString('This service only accepts a Passkey.', $page);
        $this->assertStringNotContainsString('id="ucomfa-totp-code"', $page);
        $this->assertStringNotContainsString('id="ucomfa-recovery-code"', $page);

        foreach (['totp' => $this->code(), 'recovery' => $codes[0], 'enroll_totp' => $this->code()] as $method => $code) {
            $refused = $this->assertPage($this->postVerify($stateId, $method, $code), Response::HTTP_FORBIDDEN);
            $this->assertSame('This service only accepts a Passkey.', $refused->data['errorMessage']);
        }
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        // Nor does any of them register another passkey
        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
    }


    public function testCancellingIsAnsweredWithNoAuthnContext(): void
    {
        $this->enrollPasskey();
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $error = $this->assertAnsweredWithAnError(fn () => $this->postVerify($stateId, 'cancel', ''));

        $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
    }


    public function testASessionVerifiedWithTotpStepsUpWithThePasskey(): void
    {
        $this->enrollPasskey();
        $this->enrollTotp();
        $this->logInWithTotp(remember: true);
        // The TOTP is accepted for General MFA, and neither it nor the device is for this
        $this->assertSame(self::MFA, $this->reused());

        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $this->verifyWithPasskey($stateId);
        $this->openVerify($stateId);

        $this->assertAsserted(self::PHR, $this->resumed);
        $this->assertSame(self::LOGIN_TIME, $this->resumed['AuthnInstant'] ?? null);
        $this->assertSame(self::PHR, $this->reused(self::REQUEST));
    }


    public function testADeviceTrustedWithAPasskeyDoesNotReplaceIt(): void
    {
        $this->enrollPasskey();
        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $this->verifyWithPasskey($stateId, ['rememberDevice' => true]);
        $this->assertArrayHasKey('SSP_MFA_TRUST', $this->cookies);

        $this->newSession();

        $this->pendingLogin(extra: self::REQUEST);
        $this->assertNotChallenged();
        // The device leaves no trace that this request could take for a Passkey
        $this->pendingLogin(extra: self::REQUEST);
    }


    public function testAForcedLoginAsksForThePasskeyAgain(): void
    {
        $this->enrollPasskey();
        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $this->verifyWithPasskey($stateId);

        $this->pendingLogin(extra: self::REQUEST + ['ForceAuthn' => true]);
    }


    public function testAPassiveRequestIsAnsweredWithNoPassiveUnlessTheSessionIsEnough(): void
    {
        $this->enrollPasskey();
        $passive = self::REQUEST + ['isPassive' => true];
        $state = $this->idpState(extra: $passive);
        $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
        $this->assertSame(Constants::STATUS_NO_PASSIVE, $error->getSubStatus());

        $this->verifyWithPasskey($this->pendingLogin(extra: self::REQUEST));

        $this->assertSame(self::PHR, $this->reused($passive));
    }


    public function testAUserWithoutMethodsRegistersAPasskeyAndThenUsesIt(): void
    {
        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringContainsString('This service only accepts a Passkey, and you do not have one yet.', $page);
        $this->assertStringNotContainsString('value="enroll_totp"', $page);
        $refused = $this->postVerify($stateId, 'enroll_totp', '000000');
        $this->assertSame(
            'This service only accepts a Passkey.',
            $this->assertPage($refused, Response::HTTP_FORBIDDEN)->data['errorMessage'],
        );

        $this->assertSame(200, $this->registerPasskeyInLogin($stateId)->getStatusCode());

        // Registering it is not using it
        $this->assertNothingVerifiedYet();
        $codes = $this->assertPage($this->openVerify($stateId));
        $this->assertCount(10, (array) $codes->data['enrolledCodes']);
        $this->assertStringNotContainsString('Continue to service', $codes->getContents());
        $page = $this->assertPage($this->openVerify($stateId));
        $this->assertNull($page->data['enrolledCodes']);
        $this->assertStringContainsString('id="ucomfa-auth-passkey"', $page->getContents());
        $this->assertStringContainsString('Passkey added. Use it now to continue to the service.', $page->getContents());
        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
        $this->assertNothingVerifiedYet();

        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertAsserted(self::PHR, $this->resumed);
        $this->assertSame(self::PHR, $this->reused(self::REQUEST));
    }


    public function testTheRecoveryCodesAreShownAlsoIfThePasskeyIsUsedBefore(): void
    {
        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $this->registerPasskeyInLogin($stateId);
        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());

        $page = $this->assertPage($this->openVerify($stateId));

        $this->assertCount(10, (array) $page->data['enrolledCodes']);
        $this->assertStringContainsString('Continue to service', $page->getContents());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertAsserted(self::PHR, $this->resumed);
    }


    public function testAUserWithOnlyTotpVerifiesItToRegisterAPasskeyAndKeepsBoth(): void
    {
        $this->enrollTotp();
        $stateId = $this->pendingLogin(extra: self::REQUEST);
        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-totp-code"', $page);
        $this->assertStringContainsString('This service only accepts a Passkey, and you do not have one yet.', $page);
        $this->assertStringNotContainsString('no longer accepted', $page);
        $this->assertStringNotContainsString('remember_device', $page);
        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());

        $this->assertInstanceOf(RedirectResponse::class, $this->postVerify($stateId, 'totp', $this->code()));

        $this->assertNothingVerifiedYet();
        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringContainsString('Identity confirmed. Now set up the Passkey that the service requires.', $page);
        $this->assertStringNotContainsString('no longer accepted', $page);
        $this->registerPasskeyInLogin($stateId);
        $this->assertNothingVerifiedYet();
        // There were no recovery codes
        $this->assertCount(10, (array) $this->assertPage($this->openVerify($stateId))->data['enrolledCodes']);
        $this->verifyWithPasskey($stateId);
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertAsserted(self::PHR, $this->resumed);
        $this->assertSame([], $this->audited('mfa_method_changed'));
        $this->assertCount(1, $this->audited('passkey_added'));

        $this->newBrowser();
        $this->logInWithTotp();
    }


    public function testARecoveryCodeAlsoAllowsRegisteringThePasskey(): void
    {
        $this->enrollTotp();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $this->assertInstanceOf(RedirectResponse::class, $this->postVerify($stateId, 'recovery', $codes[0]));
        $this->registerPasskeyInLogin($stateId);

        // Those left are kept, so there are none to show
        $page = $this->assertPage($this->openVerify($stateId));
        $this->assertNull($page->data['enrolledCodes']);
        $this->assertStringContainsString('id="ucomfa-auth-passkey"', $page->getContents());
        $this->assertSame(9, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertNothingVerifiedYet();
    }


    public function testARecoveryCodeThatIsNotAllowedDoesNot(): void
    {
        $this->enrollTotp();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $this->useMethods(['allowed' => ['passkey', 'totp']]);
        $stateId = $this->pendingLogin(extra: self::REQUEST);

        $this->assertPage($this->postVerify($stateId, 'recovery', $codes[0]), Response::HTTP_FORBIDDEN);

        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->postVerify($stateId, 'totp', $this->code());
        $this->registerPasskeyInLogin($stateId);
        $this->verifyWithPasskey($stateId);
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
    }


    public function testAChangeThatThePolicyRequiresTooIsAuditedAsSuch(): void
    {
        $this->enrollTotp();
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $stateId = $this->pendingLogin(self::ADMIN, self::REQUEST);

        $this->postVerify($stateId, 'totp', $this->code());
        $this->registerPasskeyInLogin($stateId);

        $this->assertSame(['totp -> passkey'], $this->audited('mfa_method_changed'));
    }


    public function testAPasskeyOnlyRegisteredForGeneralMfaIsNoProofForTheNextService(): void
    {
        $stateId = $this->pendingLogin(extra: self::GENERAL);
        $this->registerPasskeyInLogin($stateId);

        $this->pendingLogin(extra: self::REQUEST);
        // Nor for this one, until it is used
        $this->pendingLogin(extra: self::GENERAL);
        $this->assertNothingVerifiedYet();

        $this->openVerify($stateId);
        $this->verifyWithPasskey($stateId);
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertAsserted(self::MFA, $this->resumed);
        $this->assertSame(self::PHR, $this->reused(self::REQUEST));
    }


    public function testAPasskeyOnlyRegisteredInAChangeOfMethodIsNoProofForTheNextService(): void
    {
        $this->enrollTotp();
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $stateId = $this->pendingLogin(self::ADMIN, self::GENERAL);
        $this->postVerify($stateId, 'totp', $this->code());
        $this->registerPasskeyInLogin($stateId);

        $this->pendingLogin(self::ADMIN, self::REQUEST);
        $this->assertNothingVerifiedYet();
    }


    public function testAPasskeyOnlyRegisteredInAnotherTabIsNoProof(): void
    {
        $pending = $this->pendingLogin(extra: self::REQUEST);
        $this->registerPasskeyInLogin($this->pendingLogin(extra: self::GENERAL));

        $page = $this->assertPage($this->openVerify($pending))->getContents();

        $this->assertStringContainsString('id="ucomfa-auth-passkey"', $page);
        $this->assertNothingVerifiedYet();
    }


    public function testAPasskeyUsedInAnotherTabIsAssertedInThisOne(): void
    {
        $this->enrollPasskey();
        $first = $this->pendingLogin(extra: self::REQUEST);
        $second = $this->pendingLogin(extra: self::REQUEST);
        $this->verifyWithPasskey($first);

        $this->assertSame('RESUMED', $this->openVerify($second)->getContent());

        $this->assertAsserted(self::PHR, $this->resumed);
    }


    public function testTheUserMayGiveUpAfterRegisteringThePasskey(): void
    {
        $this->useMethods(['allowed' => ['passkey']], [
            'self_recovery' => ['enabled' => true, 'auth_sources' => ['eid-cert'], 'match_attribute' => 'dni'],
        ]);
        $stateId = $this->pendingLogin(extra: self::GENERAL);
        $this->registerPasskeyInLogin($stateId);

        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('Passkey added. Use it now to continue to the service.', $page);
        $this->assertStringContainsString('Lost your device?', $page);
        $error = $this->assertAnsweredWithAnError(fn () => $this->postVerify($stateId, 'cancel', ''));

        $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
    }


    public function testAUserWhoMayNotUsePasskeysIsRefusedAndTheReasonIsLogged(): void
    {
        $this->enrollTotp();
        $this->useMethods(['restrict' => [['attributes' => self::ADMIN, 'allowed' => ['totp']]]]);

        $log = $this->captureLog(function (): void {
            $state = $this->idpState(self::ADMIN, self::REQUEST);
            $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
            $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
        });

        $this->assertStringContainsString(
            'login refused, the service requires a Passkey and "methods" does not allow it to "alice"',
            $log,
        );
        $this->assertStringNotContainsString('no method is left', $log);

        // The setting may also change while the user is in /verify
        $this->useMethods([]);
        $stateId = $this->pendingLogin(self::ADMIN, self::REQUEST);
        $this->useMethods(['allowed' => ['totp']]);
        $error = $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));
        $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
    }


    public function testTheRequestDoesNotLimitThePortal(): void
    {
        $this->pendingLogin(extra: self::REQUEST);

        $this->assertSame(
            AllowedMethods::all()->values(),
            $this->services->portalMethods($this->session)->find('alice')?->values(),
        );
    }


    public function testAnExternalSourceStepsUpWithThePasskey(): void
    {
        $this->enrollPasskey();
        $this->newBrowser('eid-cert');
        $source = ['Source' => ['auth' => 'eid-cert']];

        $this->assertSame(self::MFA, $this->reused($source));
        $stateId = $this->pendingLogin(extra: $source + self::REQUEST);
        $this->verifyWithPasskey($stateId);
        $this->openVerify($stateId);

        $this->assertAsserted(self::PHR, $this->resumed);
        // A login that the external source is enough for does not forget the Passkey
        $this->assertSame(self::MFA, $this->reused($source));
        $this->assertSame(self::PHR, $this->reused($source + self::REQUEST));
    }


    public function testAnExternalSourceBehindMultiAuthStepsUpToo(): void
    {
        $this->newBrowser('multi');
        $login = ['Source' => ['auth' => 'multi'], MultiAuth::AUTHID => 'multi'];
        $completed = $login + [UserClick::AUTHID => 'eid-cert', State::STAGE => UserClick::STAGEID];

        $this->pendingLogin(extra: $completed + self::REQUEST);
        $this->assertSame(self::MFA, $this->reused($completed));
        // Now there is a mark of the external source
        $this->assertSame(self::MFA, $this->reused($login + self::GENERAL));
        $this->pendingLogin(extra: $login + self::REQUEST);
    }


    public function testAnExternalSourceWithoutUidIsAnsweredWithNoAuthnContext(): void
    {
        $this->newBrowser('eid-cert');
        $state = ['Attributes' => [], 'Source' => ['auth' => 'eid-cert']] + self::REQUEST;

        $log = $this->captureLog(function () use ($state): void {
            $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
            $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
        });

        $this->assertStringContainsString('ucomfa: login refused, no "uid" to look for a Passkey', $log);
    }


    public function testAPasskeySourceIsAsserted(): void
    {
        $this->enrollPasskey();
        $this->newBrowser('passkey');
        $source = ['Source' => ['auth' => 'passkey']];

        $this->assertSame(self::PHR, $this->reused([
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_PASSKEY_UID => 'alice',
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
        ] + $source + self::REQUEST));
        // SSO, with the source in skip_auth_sources and without it
        $this->assertSame(self::PHR, $this->reused($source + self::REQUEST));
        $this->useMethods([], ['skip_auth_sources' => []]);
        $this->assertSame(self::PHR, $this->reused($source + self::REQUEST));
        $this->assertSame(self::MFA, $this->reused($source));
    }


    public function testALoginCompletedWithoutAPasskeyIsNotAsserted(): void
    {
        $state = $this->idpState(extra: [MfaFilter::STATE_COMPLETED => true] + self::REQUEST);
        $state['saml:AuthnContextClassRef'] = self::MFA;

        $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));

        $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());
    }


    /**
     * What MfaFilter asserts without asking the user for anything.
     *
     * @param array<string, mixed> $extra
     */
    private function reused(array $extra = []): mixed
    {
        $state = $this->idpState(extra: $extra);
        $this->assertNull($this->filter($state), 'The login was challenged');

        return $state['saml:AuthnContextClassRef'] ?? null;
    }


    /**
     * @param array<mixed>|null $state
     */
    private function assertAsserted(string $context, ?array $state): void
    {
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame($context, $state['saml:AuthnContextClassRef'] ?? null);
    }


    private function assertNothingVerifiedYet(): void
    {
        $this->assertNull($this->resumed);
        $mark = $this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $this->assertNotSame(MfaMethod::Passkey->value, is_array($mark) ? $mark['method'] ?? null : null);
        $this->assertFalse(
            $this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()),
        );
    }
}
