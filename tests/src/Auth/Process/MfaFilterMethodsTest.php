<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use SimpleSAML\Auth\State;
use SimpleSAML\Database;
use SimpleSAML\Module\exampleauth\Auth\Source\UserClick;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;

use function is_array;

/** What MfaFilter does with a method that is no longer allowed. */
final class MfaFilterMethodsTest extends MethodsTestCase
{
    /** Rules that leave no primary method to the users with ADMIN */
    private const array NOTHING_LEFT = [
        'allowed' => ['totp', 'recovery_codes'],
        'restrict' => [['attributes' => self::ADMIN, 'allowed' => ['passkey']]],
    ];


    public function testWithoutAnyMethodLeftTheSpGetsAnErrorAndTheReasonIsLogged(): void
    {
        $this->useMethods(self::NOTHING_LEFT);

        $log = $this->captureLog(function (): void {
            $state = $this->idpState(self::ADMIN);
            $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
            $this->assertSame(Constants::STATUS_AUTHN_FAILED, $error->getSubStatus());
        });
        $this->assertStringContainsString('no method is left for "alice"', $log);

        $state = $this->idpState(self::ADMIN, [
            'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT]],
        ]);
        $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
        $this->assertSame(Constants::STATUS_NO_AUTHN_CONTEXT, $error->getSubStatus());

        // The others are not affected
        $state = $this->idpState();
        $this->assertNull($this->filter($state));
    }


    public function testAnEnrolledUserWithoutAnyMethodLeftGetsAnErrorToo(): void
    {
        $this->enrollTotp();
        $this->logInWithTotp(remember: true);
        $this->useMethods(self::NOTHING_LEFT);

        $state = $this->idpState(self::ADMIN);
        $this->assertAnsweredWithAnError(fn () => $this->filter($state));
    }


    public function testAnExternalSourcePassesWithoutAnyMethodLeft(): void
    {
        $this->useMethods(self::NOTHING_LEFT, ['enforcement' => ['mode' => 'required']]);
        $this->newBrowser('multi');
        $state = ['Source' => ['auth' => 'multi'], MultiAuth::AUTHID => 'multi'] + $this->idpState(self::ADMIN);
        $sso = $state;
        $state[UserClick::AUTHID] = 'eid-cert';
        State::saveState($state, UserClick::STAGEID);

        $this->assertNull($this->filter($state));
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);

        // Behind MultiAuth, only the session mark tells it to the next SP
        $this->assertNull($this->filter($sso));
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $sso['saml:AuthnContextClassRef'] ?? null);

        $forced = ['Source' => ['auth' => 'multi'], 'ForceAuthn' => true] + $this->idpState(self::ADMIN);
        $this->assertAnsweredWithAnError(fn () => $this->filter($forced));
    }


    public function testASessionVerifiedWithTotpIsChallengedOnceOnlyPasskeysAreAllowed(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->logInWithTotp();

        $this->assertNotChallenged();
        $this->pendingLogin(self::ADMIN);
    }


    public function testASessionVerifiedWithAnAllowedMethodNeedsAnAllowedPrimaryMethod(): void
    {
        $this->enrollTotp();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $stateId = $this->pendingLogin();
        $response = $this->postVerify($stateId, 'recovery', $codes[0], ['remember_device' => '1']);
        $this->assertSame('RESUMED', $response->getContent());
        $this->assertNotChallenged();

        $this->useMethods(['allowed' => ['passkey', 'recovery_codes']]);

        $this->pendingLogin();
        $this->newSession();
        $this->pendingLogin();

        $this->enrollPasskey();
        $this->assertNotChallenged();
    }


    public function testASessionMarkWithoutMethodIsNotValid(): void
    {
        $this->enrollTotp();
        $this->logInWithTotp();
        $mark = $this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $this->assertIsArray($mark);
        $this->assertSame('totp', $mark['method'] ?? null);

        unset($mark['method']);
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', $mark);

        $this->pendingLogin();
    }


    public function testADeviceTrustedWithTotpDoesNotSkipThePasskey(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->logInWithTotp(remember: true);
        $this->newSession();

        $this->pendingLogin(self::ADMIN);
        $this->assertNotChallenged();
    }


    public function testADeviceTrustedWithAPasskeyIsStillAccepted(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->enrollPasskey();
        $this->verifyWithPasskey($this->pendingLogin(self::ADMIN), ['rememberDevice' => true]);
        $this->newSession();

        $this->assertNotChallenged(self::ADMIN);
    }


    public function testADeviceTrustedBeforeTheUpgradeIsIgnored(): void
    {
        $this->enrollTotp();
        $this->logInWithTotp(remember: true);
        $this->newSession();

        Database::getInstance($this->sspConfig)->write('UPDATE mfa_trusted_devices SET method = NULL');

        $this->pendingLogin();
    }


    public function testAPasskeySourceIsNotExternal(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY + ['allowed' => ['passkey']]);
        $this->enrollPasskey();
        $this->newBrowser('passkey');

        // Without the mark of its Passkey, being in skip_auth_sources is not enough
        $source = ['Source' => ['auth' => 'passkey']];
        $state = $source + $this->idpState();
        $this->assertNotNull($this->filter($state));

        $login = [
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_PASSKEY_UID => 'alice',
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
        ];
        $state = $login + $source + $this->idpState();
        $this->assertNull($this->filter($state));
        $state = $source + $this->idpState();
        $this->assertNull($this->filter($state));
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
        $mark = $this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice');
        $this->assertSame('passkey', is_array($mark) ? $mark['method'] ?? null : null);

        // SSO after the setting changes
        $this->useMethods(['allowed' => ['totp']]);
        $state = ['Source' => ['auth' => 'passkey']] + $this->idpState();
        $this->assertNotNull($this->filter($state));
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    public function testAPasskeySourceNamedByTheStateIsNotExternalEither(): void
    {
        $this->useMethods(['allowed' => ['totp']]);
        $this->enrollPasskey();

        $state = $this->idpState(extra: ['AuthId' => 'passkey']);

        $this->assertNotNull($this->filter($state));
    }


    public function testAPasskeyLoginIsCheckedAgainstTheAttributesThatTheFilterSees(): void
    {
        $this->useMethods(['restrict' => [['attributes' => self::ADMIN, 'allowed' => ['totp']]]]);
        $this->enrollPasskey();
        $this->newBrowser('passkey');
        $login = [
            'Source' => ['auth' => 'passkey'],
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_PASSKEY_UID => 'alice',
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
        ];

        $state = $login + $this->idpState(self::ADMIN);
        $log = $this->captureLog(function () use ($state): void {
            $this->assertAnsweredWithAnError(fn () => $this->filter($state));
        });
        $this->assertStringContainsString(
            'ucomfa: login refused, "alice" signed in with a Passkey, which is not allowed',
            $log,
        );
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertSame(['totp'], $this->services->portalMethods($this->session)->find('alice')?->values());

        $state = $login + $this->idpState();
        $this->assertNull($this->filter($state));
        $this->assertSame(AllowedMethods::all()->values(), $this->services->portalMethods($this->session)
            ->find('alice')?->values());
        $this->assertNotNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }
}
