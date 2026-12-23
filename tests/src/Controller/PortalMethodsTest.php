<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_column;
use function in_array;
use function is_string;
use function str_contains;
use function substr_count;
use function time;

/** The portal, whose SP does not get the attributes used in `restrict`. */
final class PortalMethodsTest extends MethodsTestCase
{
    private const string REFUSED = 'This method is not allowed for your account.';


    public function testTheRestrictionAppliesEvenIfThePortalDoesNotGetTheAttribute(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->enrollPasskey();
        $this->verifyWithPasskey($this->pendingLogin(self::ADMIN));

        $this->assertTotpAndCodesAreRefused();
        $this->assertSame(200, $this->portalApi('registerOptions')->getStatusCode());
        $page = $this->portalPage();
        $this->assertStringNotContainsString('data-open-totp-modal', $page);
        $this->assertStringNotContainsString('id="ucomfa-regenerate-codes-btn"', $page);
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringContainsString('register a second Passkey', $page);
    }


    public function testTheGlobalListAppliesWithoutALoginThroughTheFilter(): void
    {
        $this->useMethods(['allowed' => ['passkey']]);

        $this->assertTotpAndCodesAreRefused();
        $this->assertSame(200, $this->portalApi('registerOptions')->getStatusCode());
    }


    public function testPasskeysCannotBeRegisteredWhenOnlyTotpIsAllowed(): void
    {
        $options = $this->portalApi('registerOptions');
        $this->useMethods(['allowed' => ['totp', 'recovery_codes']]);

        $this->assertNotAllowed($this->portalApi('registerOptions'));
        $this->assertNotAllowed($this->portalApi('registerVerify', ['credential' => $this->attestation($options)]));
        $this->assertSame([], $this->services->repository->listWebAuthnCredentials('alice'));
        $page = $this->portalPage();
        $this->assertStringNotContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringContainsString('data-open-totp-modal', $page);
        $this->assertStringNotContainsString('register a second Passkey', $page);
    }


    public function testAMissingRecordRefusesEverythingAndAsksToSignInAgain(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);

        $this->assertTotpAndCodesAreRefused();
        $this->assertNotAllowed($this->portalApi('registerOptions'));
        $page = $this->portalPage();
        $this->assertStringContainsString('To manage your verification methods, sign in again.', $page);
        $this->assertStringContainsString('reauth=1', $page);
        $this->assertStringNotContainsString('id="ucomfa-register-passkey"', $page);

        // A user with methods cannot re-authenticate either
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->assertNotAllowed($this->portalApi('reauthOptions'));
        $this->assertNotAllowed($this->portalApi('reauthTotpVerify', ['code' => $this->code()]));
    }


    public function testReauthenticationOnlyAcceptsAllowedMethods(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $options = $this->portalApi('reauthOptions');
        $this->useMethods(['allowed' => ['totp']]);

        $this->assertNotAllowed($this->portalApi('reauthOptions'));
        $this->assertNotAllowed($this->portalApi('reauthVerify', [
            'credential' => $this->assertion((string) $options->getContent()),
        ]));
        $this->assertNull($this->services->repository->listWebAuthnCredentials('alice')[0]->lastUsedAt);
        $page = $this->portalPage();
        $this->assertStringContainsString('data-has-passkey="0"', $page);
        $this->assertStringContainsString('data-has-totp="1"', $page);
        $this->assertStringNotContainsString('id="ucomfa-reauth-passkey"', $page);

        $this->useMethods(['allowed' => ['passkey']]);
        $code = $this->code();
        $this->assertNotAllowed($this->portalApi('reauthTotpVerify', ['code' => $code]));
        $this->assertNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertSame([], $this->audited('mfa_failed'));
        $this->assertNull($this->session->getData('ucomfa:reauth', 'alice'));
        $page = $this->portalPage();
        $this->assertStringContainsString('data-has-totp="0"', $page);
        $this->assertStringNotContainsString('id="ucomfa-reauth-totp-form"', $page);
    }


    public function testAReauthenticationWithAMethodThatIsNoLongerAllowedChangesNothing(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp);
        $this->assertSame(200, $this->portalApi('registerOptions')->getStatusCode());

        $this->useMethods(['allowed' => ['passkey', 'recovery_codes']]);

        $this->assertSame(403, $this->portalApi('registerOptions')->getStatusCode());
        $this->assertSame(403, $this->portal()->recoveryCodes($this->form())->getStatusCode());
        $this->assertSame(403, $this->portal()->revoke($this->form(), 'totp')->getStatusCode());
        $this->assertNotNull($this->services->repository->getTotp('alice'));
    }


    public function testMethodsThatAreNotAllowedAreDisabledAndCanOnlyBeRemoved(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->services->recoveryCodes->generateForUser('alice');
        $this->useMethods(['allowed' => ['passkey']]);
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Passkey);

        $page = $this->portalPage();
        $this->assertSame(2, substr_count($page, 'No longer allowed. You can only remove this method.'));
        $this->assertStringContainsString('/revoke/totp"', $page);
        $this->assertStringContainsString('/revoke/recovery"', $page);
        $this->assertStringNotContainsString('data-open-totp-modal', $page);

        $this->assertSame(302, $this->portal()->revoke($this->form(), 'recovery')->getStatusCode());
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([''], $this->audited('recovery_codes_removed'));
        $this->assertSame(302, $this->portal()->revoke($this->form(), 'totp')->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertSame(['recovery_codes_removed', 'totp_disabled'], array_column($this->notifier->sent, 'event'));
        $this->assertStringNotContainsString('No longer allowed. You can only remove this method.', $this->portalPage());
    }


    public function testRemovingADisabledMethodStillNeedsAReauthentication(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $this->services->recoveryCodes->generateForUser('alice');
        $this->useMethods(['allowed' => ['passkey']]);

        foreach (['totp', 'recovery'] as $type) {
            $this->assertSame(403, $this->portal()->revoke($this->form(), $type)->getStatusCode());
        }
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testADisabledPasskeyIsListedAsSuch(): void
    {
        $this->enrollPasskey();
        $this->useMethods(['allowed' => ['totp']]);

        $page = $this->portalPage();

        $this->assertStringContainsString('No longer allowed. You can only remove this method.', $page);
        $this->assertStringContainsString('/revoke/passkey/', $page);
    }


    public function testAUserWithOnlyDisabledMethodsIsSentToSignInAgain(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']]);

        $page = $this->portalPage();

        $this->assertStringContainsString('None of your methods is accepted any more.', $page);
        $this->assertStringNotContainsString('requires a recent MFA verification', $page);
        $this->assertNotAllowed($this->portalApi('reauthTotpVerify', ['code' => $this->code()]));
        $this->assertSame(403, $this->portalApi('registerOptions')->getStatusCode());
    }


    public function testNoRecoveryCodesAreCreatedWhenTheyAreNotAllowed(): void
    {
        $this->useMethods(['allowed' => ['passkey', 'totp']]);

        $done = $this->portalApi('registerVerify', [
            'credential' => $this->attestation($this->portalApi('registerOptions')),
        ]);
        $this->assertSame('ok', $this->json($done)['status'] ?? null);
        $this->assertNull($this->json($done)['recoveryCodes'] ?? null);

        $this->services->repository->revokeAllForUser('alice');
        $secret = $this->json($this->portal()->totpSetup($this->ajax('GET')))['secret'] ?? null;
        $this->assertTrue(is_string($secret) && $secret !== '');
        $done = $this->portal()->totpSetup($this->ajax('POST', ['code' => TOTP::createFromSecret($secret)->now()]));
        $this->assertSame('ok', $this->json($done)['status'] ?? null);
        $this->assertNull($this->json($done)['recoveryCodes'] ?? null);
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testASecondPasskeyIsOnlyAdvisedToWhomHasExactlyOne(): void
    {
        $this->useMethods(['allowed' => ['passkey']]);
        $advice = 'Your account cannot use recovery codes: register a second Passkey';
        $this->assertStringNotContainsString($advice, $this->portalPage());

        $this->enrollPasskey();
        $this->assertStringContainsString($advice, $this->portalPage());

        PasskeyAssertion::enroll($this->services, 'alice', 'cred-second');
        $this->assertStringNotContainsString($advice, $this->portalPage());
    }


    public function testTheCardsOfMethodsNeitherAllowedNorRegisteredAreHidden(): void
    {
        $passwordless = 'Passkeys work both as a second factor';
        $this->assertCards(['passkey', 'totp', 'recovery'], $this->portalPage());
        $this->assertStringContainsString($passwordless, $this->portalPage());

        $this->useMethods(['allowed' => ['passkey']]);
        $this->assertCards(['passkey'], $this->portalPage());

        // Nothing else says that there are no recovery codes
        $this->useMethods(['allowed' => ['totp']]);
        $this->assertCards(['totp', 'recovery'], $this->portalPage());
        $this->assertStringContainsString('Your account cannot use recovery codes.', $this->portalPage());

        $this->enrollPasskey();
        $this->assertCards(['passkey', 'totp', 'recovery'], $this->portalPage());
        $this->assertStringNotContainsString($passwordless, $this->portalPage());

        $this->useMethods(['allowed' => ['passkey']]);
        $this->enrollTotp();
        $this->services->recoveryCodes->generateForUser('alice');
        $this->assertCards(['passkey', 'totp', 'recovery'], $this->portalPage());
        $this->assertStringNotContainsString('Disable TOTP', $this->portalPage());
    }


    public function testAPortalThatNeedsAPasskeyHasTheWarningForBrowsersWithoutThem(): void
    {
        $this->assertStringNotContainsString('id="ucomfa-passkey-needed"', $this->portalPage());

        $this->useMethods(['allowed' => ['passkey']]);
        $this->element($this->portal()->index(new Request()), "//*[@role='alert']/*[@id='ucomfa-passkey-needed']");
    }


    public function testAMissingRecordOnlyAsksToSignInAgainOnADirectVisit(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);

        foreach (['totpSetup', 'recoveryCodes'] as $action) {
            $page = $this->assertPage($this->portal()->$action(new Request()), Response::HTTP_FORBIDDEN);
            $this->assertStringContainsString('To manage your verification methods, sign in again.', $page->getContents());
            $this->assertNull($page->data['flash'] ?? null);
        }
    }


    public function testTrustedDevicesThatAreNoLongerAcceptedSaySo(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        foreach (['totp-pc' => MfaMethod::Totp, 'passkey-pc' => MfaMethod::Passkey] as $label => $method) {
            $this->services->repository->insertTrustedDevice('alice', $label, $label, null, time() + 60, $method);
        }
        $this->assertStringNotContainsString('No longer accepted', $this->portalPage());

        $this->useMethods(['allowed' => ['passkey']]);
        $page = $this->portal()->index(new Request());
        $row = fn (string $label): string => $this->element($page, "//tr[contains(., '{$label}')]")->textContent;
        $this->assertStringContainsString('No longer accepted', $row('totp-pc'));
        $this->assertStringNotContainsString('No longer accepted', $row('passkey-pc'));
    }


    /**
     * @param list<string> $expected
     */
    private function assertCards(array $expected, string $page): void
    {
        $titles = [
            'passkey' => 'Passkeys &amp; Security Keys',
            'totp' => 'Authenticator App (TOTP)',
            'recovery' => 'Recovery Codes',
        ];
        foreach ($titles as $card => $title) {
            $this->assertSame(in_array($card, $expected, true), str_contains($page, "<h3>{$title}</h3>"), $card);
        }
    }


    public function testLogoutForgetsTheAllowedMethods(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $state = $this->idpState(self::ADMIN);
        $this->assertNull($this->filter($state));
        $this->assertSame(['passkey'], $this->session->getData('ucomfa:allowed_methods', 'alice'));

        $this->portal()->logout($this->form());

        $this->assertNull($this->session->getData('ucomfa:allowed_methods', 'alice'));
    }


    private function assertTotpAndCodesAreRefused(): void
    {
        $this->assertNotAllowed($this->portal()->totpSetup($this->ajax('GET')));
        $this->session->setData('ucomfa:pending_totp', 'alice', $this->secret);
        $this->assertNotAllowed($this->portal()->totpSetup($this->ajax('POST', [
            'code' => TOTP::createFromSecret($this->secret)->now(),
        ])));
        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertPage($this->portal()->totpSetup(new Request()), Response::HTTP_FORBIDDEN);

        $this->session->setData('ucomfa:fresh_recovery_codes', 'alice', ['AAAA-BBBB']);
        $this->assertNotAllowed($this->portal()->recoveryCodes($this->ajax('POST')));
        $page = $this->assertPage($this->portal()->recoveryCodes(new Request()), Response::HTTP_FORBIDDEN);
        $this->assertStringNotContainsString('AAAA-BBBB', $page->getContents());
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
    }


    private function assertNotAllowed(Response $response): void
    {
        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode(), (string) $response->getContent());
        $this->assertSame(self::REFUSED, $this->json($response)['error'] ?? null);
    }


    private function portalPage(): string
    {
        return $this->assertPage($this->portal()->index(new Request()))->getContents();
    }


    /**
     * @param array<string, mixed> $body
     */
    private function portalApi(string $endpoint, array $body = []): JsonResponse
    {
        return $this->api($endpoint, $body, 'portal');
    }


    /**
     * @param array<string, string> $data
     */
    private function ajax(string $method, array $data = []): Request
    {
        $request = $method === 'POST' ? $this->form($data) : new Request();
        $request->headers->set('Accept', 'application/json');

        return $request;
    }


    /**
     * @param array<string, string> $data
     */
    private function form(array $data = []): Request
    {
        return Request::create('/portal', 'POST', $data + [
            'csrf_token' => $this->services->csrf($this->session)->token('portal'),
        ]);
    }
}
