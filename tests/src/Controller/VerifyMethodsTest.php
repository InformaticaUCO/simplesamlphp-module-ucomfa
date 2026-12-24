<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use Closure;
use OTPHP\TOTP;
use SimpleSAML\Auth\State;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\InterleavingDatabase;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;

use function array_column;

/** /verify and its API only accept the allowed methods, and change the ones that no longer are. */
final class VerifyMethodsTest extends MethodsTestCase
{
    private const array REQUIRED = ['enforcement' => ['mode' => 'required']];


    public function testATotpOrARecoveryCodeIsRefusedWithoutBeingUsedWhenOnlyPasskeysAreAllowed(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();

        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-auth-passkey"', $page);
        $this->assertStringNotContainsString('name="code"', $page);

        $code = $this->code();
        foreach (['totp' => $code, 'recovery' => $codes[0]] as $method => $value) {
            $response = $this->postVerify($stateId, $method, $value);
            $html = $this->assertPage($response, Response::HTTP_FORBIDDEN)->getContents();
            $this->assertStringContainsString('This method is not allowed for your account.', $html);
            $this->assertStringContainsString('id="ucomfa-auth-passkey"', $html);
        }
        $this->assertNull($this->services->repository->getTotp('alice')?->lastTimestep);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->audited('mfa_failed'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));

        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
    }


    public function testAPasskeyIsRefusedWhenOnlyTotpIsAllowed(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $stateId = $this->pendingLogin();
        $options = $this->api('authOptions', ['stateId' => $stateId]);
        $this->useMethods(['allowed' => ['totp', 'recovery_codes']]);

        $this->assertStringNotContainsString(
            'id="ucomfa-auth-passkey"',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );
        $this->assertNotAllowed($this->api('authOptions', ['stateId' => $stateId]));
        $this->assertNotAllowed($this->api('authVerify', [
            'stateId' => $stateId,
            'credential' => $this->assertion((string) $options->getContent()),
        ]));
        $this->assertNull($this->services->repository->listWebAuthnCredentials('alice')[0]->lastUsedAt);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testARuleOnlyAffectsTheUsersWithTheAttribute(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->enrollTotp();
        $this->enrollPasskey();

        $admin = $this->pendingLogin(self::ADMIN);
        $this->assertPage($this->postVerify($admin, 'totp', $this->code()), Response::HTTP_FORBIDDEN);
        $other = $this->pendingLogin();
        $this->assertSame('RESUMED', $this->postVerify($other, 'totp', $this->code())->getContent());
    }


    public function testTheFirstMethodMustBeAnAllowedOne(): void
    {
        $this->useMethods(['allowed' => ['passkey']], self::REQUIRED);
        $stateId = $this->pendingLogin();

        $page = $this->assertPage($this->openVerify($stateId));
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $page->getContents());
        $this->assertStringNotContainsString('value="enroll_totp"', $page->getContents());
        $this->assertArrayNotHasKey('totpSecret', $page->data);
        $this->session->setData('ucomfa:verify_pending_totp', $stateId, $this->secret);
        $this->assertPage($this->postVerify($stateId, 'enroll_totp', $this->code()), Response::HTTP_FORBIDDEN);
        $this->assertNull($this->services->repository->getTotp('alice'));

        $this->assertSame(200, $this->registerPasskeyInLogin($stateId)->getStatusCode());
        // No recovery codes to show
        $this->assertStringContainsString(
            'Passkey added. Use it now to continue to the service.',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );
        $this->assertNothingCompletedYet();
        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->audited('mfa_method_changed'));
    }


    public function testAPasskeyCannotBeTheFirstMethodWhenOnlyTotpIsAllowed(): void
    {
        $this->useMethods([], self::REQUIRED);
        $stateId = $this->pendingLogin();
        $options = $this->api('registerOptions', ['stateId' => $stateId]);
        $this->useMethods(['allowed' => ['totp', 'recovery_codes']], self::REQUIRED);

        $page = $this->assertPage($this->openVerify($stateId));
        $this->assertStringNotContainsString('id="ucomfa-register-passkey"', $page->getContents());
        $this->assertStringContainsString('value="enroll_totp"', $page->getContents());
        $this->assertNotAllowed($this->api('registerOptions', ['stateId' => $stateId]));
        $this->assertNotAllowed($this->api('registerVerify', [
            'stateId' => $stateId,
            'credential' => $this->attestation($options),
        ]));
        $this->assertSame([], $this->services->repository->listWebAuthnCredentials('alice'));
    }


    public function testAUserWithOnlyTotpVerifiesItRegistersAPasskeyAndEnters(): void
    {
        $this->enrollTotp();
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        // With opt-in too, MFA is not skipped
        $stateId = $this->pendingLogin(self::ADMIN);

        // The password alone registers nothing
        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-totp-code"', $page);
        $this->assertStringNotContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringNotContainsString('remember_device', $page);
        $this->assertStringContainsString('is no longer accepted', $page);
        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());

        $response = $this->postVerify($stateId, 'totp', $this->code(), ['remember_device' => '1']);

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertNothingCompletedYet();
        $page = $this->assertPage($this->openVerify($stateId))->getContents();
        $this->assertStringContainsString('id="ucomfa-register-passkey"', $page);
        $this->assertStringNotContainsString('value="enroll_totp"', $page);
        // Another login of the same session starts over
        $this->assertStringContainsString(
            'id="ucomfa-totp-code"',
            $this->assertPage($this->openVerify($this->pendingLogin(self::ADMIN)))->getContents(),
        );

        $this->assertSame(200, $this->registerPasskeyInLogin($stateId)->getStatusCode());
        $this->assertPage($this->openVerify($stateId));
        $this->assertNothingCompletedYet();
        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $this->assertedContext());
        $this->assertSame(['totp -> passkey'], $this->audited('mfa_method_changed'));
        $this->assertNotChallenged(self::ADMIN);
        $this->assertNotNull($this->services->repository->getTotp('alice'));

        // From now on the TOTP is refused, and the change is not offered again
        $this->newBrowser();
        $stateId = $this->pendingLogin(self::ADMIN);
        $refused = $this->postVerify($stateId, 'totp', $this->code());
        $this->assertPage($refused, Response::HTTP_FORBIDDEN);
        $this->assertSame(200, $this->verifyWithPasskey($stateId, ['rememberDevice' => true])->getStatusCode());
        $this->assertArrayHasKey('SSP_MFA_TRUST', $this->cookies);
    }


    public function testAUserWithOnlyAPasskeyChangesToTotp(): void
    {
        $this->enrollPasskey();
        $this->useMethods(['allowed' => ['totp', 'recovery_codes']]);
        $stateId = $this->pendingLogin();

        $response = $this->verifyWithPasskey($stateId, ['rememberDevice' => true]);

        $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        $redirectUrl = $this->json($response)['redirectUrl'] ?? null;
        $this->assertIsString($redirectUrl);
        $this->assertStringContainsString('verify?StateId=', $redirectUrl);
        $this->assertNothingCompletedYet();
        $page = $this->assertPage($this->openVerify($stateId));
        $this->assertStringNotContainsString('id="ucomfa-register-passkey"', $page->getContents());
        $secret = $page->data['totpSecret'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        $code = TOTP::createFromSecret($secret)->now();
        $this->assertInstanceOf(RedirectResponse::class, $this->postVerify($stateId, 'enroll_totp', $code));
        $this->assertCount(10, (array) ($this->assertPage($this->openVerify($stateId))->data['enrolledCodes'] ?? null));
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertSame(['passkey -> totp'], $this->audited('mfa_method_changed'));
        $this->assertNotChallenged();
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
    }


    public function testARecoveryCodeStartsTheChangeOnlyIfRecoveryCodesAreAllowed(): void
    {
        $this->enrollTotp();
        $codes = $this->services->recoveryCodes->generateForUser('alice');
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();

        $this->assertPage($this->postVerify($stateId, 'recovery', $codes[0]), Response::HTTP_FORBIDDEN);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));

        $this->useMethods(['allowed' => ['passkey', 'recovery_codes']]);
        $response = $this->postVerify($stateId, 'recovery', $codes[0], ['remember_device' => '1']);
        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertNothingCompletedYet();
        $this->registerPasskeyInLogin($stateId);
        $this->assertSame(['recovery_codes -> passkey'], $this->audited('mfa_method_changed'));
        $this->assertSame(9, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testAWrongCodeDoesNotStartTheChange(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();

        $this->assertPage($this->postVerify($stateId, 'totp', '000000'), Response::HTTP_UNAUTHORIZED);

        $this->assertSame(['verify:totp'], $this->audited('mfa_failed'));
        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
    }


    public function testRevokingTheMethodVerifiedStopsTheChange(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']], self::REQUIRED);
        $stateId = $this->pendingLogin();
        $this->postVerify($stateId, 'totp', $this->code());
        $options = $this->api('registerOptions', ['stateId' => $stateId]);
        $this->assertSame(200, $options->getStatusCode());

        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));

        $response = $this->api('registerVerify', [
            'stateId' => $stateId,
            'credential' => $this->attestation($options),
        ]);
        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame([], $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertStringContainsString(
            'id="ucomfa-totp-code"',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );
    }


    public function testTheChangeBelongsToTheAuthenticationThatStartedIt(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();
        $this->postVerify($stateId, 'totp', $this->code());

        $this->loginSession($this->session, self::IDP_AUTH, self::LOGIN_TIME + 1);

        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
    }


    public function testTheChangeEndsOnceTheUserHasAnAllowedMethod(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();
        $this->postVerify($stateId, 'totp', $this->code());
        $this->enrollPasskey();

        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
        $this->assertStringContainsString(
            'id="ucomfa-auth-passkey"',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );
    }


    public function testAMethodThatIsNotAllowedNeverCompletesALoginWhateverChangesMeanwhile(): void
    {
        $read = 0;
        do {
            $this->useMethods(['allowed' => ['passkey']]);
            $this->services->repository->revokeAllForUser('alice');
            $this->newBrowser();
            $this->enrollTotp();
            $this->enrollPasskey();
            $code = $this->code();
            $stateId = $this->pendingLogin();
            $repository = $this->services->repository;
            $database = $this->interleave(
                ++$read,
                static fn (): int => $repository->deleteAllWebAuthnCredentials('alice'),
            );

            $this->postVerify($stateId, 'totp', $code);

            $this->assertNull($this->resumed, "Passkey removed after read {$read}");
            $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        } while ($database->hasRun());
        $this->assertGreaterThan(5, $read);
    }


    public function testAPasskeyThatIsNotAllowedNeverCompletesALoginWhateverChangesMeanwhile(): void
    {
        $read = 0;
        do {
            $this->useMethods(['allowed' => ['totp']]);
            $this->services->repository->revokeAllForUser('alice');
            $this->newBrowser();
            $this->enrollPasskey();
            $stateId = $this->pendingLogin();
            $options = $this->api('authOptions', ['stateId' => $stateId]);
            $credential = $this->assertion((string) $options->getContent());
            $database = $this->interleave(++$read, $this->enrollTotp(...));

            $this->api('authVerify', ['stateId' => $stateId, 'credential' => $credential]);

            $state = State::loadState($stateId, MfaFilter::STAGE_VERIFY);
            $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state, "TOTP enrolled after read {$read}");
            $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        } while ($database->hasRun());
        $this->assertGreaterThan(5, $read);
    }


    private function interleave(int $read, Closure $hook): InterleavingDatabase
    {
        $database = InterleavingDatabase::of(Database::getInstance($this->sspConfig), $read, $hook);
        $this->services = new MfaServiceFactory(
            $this->services->config,
            $database,
            $this->notifier,
            $this->sspConfig,
            self::fastHasher(),
        );

        return $database;
    }


    public function testWithoutJavaScriptThePagesSayThatPasskeysNeedIt(): void
    {
        $this->useMethods(['allowed' => ['passkey']], self::REQUIRED);
        $text = 'Passkeys need JavaScript.';
        $enrolment = $this->element(
            $this->openVerify($this->pendingLogin()),
            "//*[contains(@class, 'ucomfa-card') and .//*[@id='ucomfa-register-passkey']]//noscript",
        );
        $this->assertStringContainsString($text, $enrolment->textContent);

        $this->enrollPasskey();
        $challenge = $this->element(
            $this->openVerify($this->pendingLogin()),
            "//*[@data-ucomfa-panel='passkey']//noscript",
        );
        $this->assertStringContainsString($text, $challenge->textContent);
    }


    public function testWhatChangesOnThePageIsAnnounced(): void
    {
        $this->enrollTotp();
        $this->useMethods(['allowed' => ['passkey']]);
        $stateId = $this->pendingLogin();

        $page = $this->openVerify($stateId);
        $this->element($page, "//*[@role='alert']/*[@id='ucomfa-passkey-needed' and @hidden]");
        $this->element($page, "//*[@id='ucomfa-change-warning']");
        $this->assertSame('ucomfa-change-warning', $this->element($page, "//*[@id='ucomfa-totp-code']")
            ->getAttribute('aria-describedby'));

        $page = $this->postVerify($stateId, 'totp', '000000');
        $this->element($page, "//*[@id='ucomfa-verify-error' and @role='alert']");
        $input = $this->element($page, "//*[@id='ucomfa-totp-code']");
        $this->assertSame('ucomfa-change-warning ucomfa-verify-error', $input->getAttribute('aria-describedby'));
        $this->assertSame('true', $input->getAttribute('aria-invalid'));

        $this->useMethods([]);
        $this->services->recoveryCodes->generateForUser('alice');
        $page = $this->postVerify($stateId, 'recovery', 'wrong');
        $this->assertFalse($this->element($page, "//*[@id='ucomfa-totp-code']")->hasAttribute('aria-describedby'));
        $this->assertSame('ucomfa-verify-error', $this->element($page, "//*[@id='ucomfa-recovery-code']")
            ->getAttribute('aria-describedby'));

        $this->enrollPasskey();
        $this->element($this->openVerify($stateId), "//*[@role='status']/*[@id='ucomfa-auth-status']");
    }


    public function testWhatChangesInTheEnrolmentIsAnnounced(): void
    {
        $this->useMethods([], self::REQUIRED);
        $stateId = $this->pendingLogin();

        $page = $this->openVerify($stateId);
        $this->element($page, "//*[@role='status']/*[@id='ucomfa-register-status']");
        $this->assertFalse($this->element($page, "//*[@id='ucomfa-enroll-totp-code']")->hasAttribute('aria-describedby'));

        $page = $this->postVerify($stateId, 'enroll_totp', '000000');
        $this->assertSame('ucomfa-verify-error', $this->element($page, "//*[@id='ucomfa-enroll-totp-code']")
            ->getAttribute('aria-describedby'));
    }


    public function testTheLinkToSelfRecoveryOnlyMentionsTheCodesIfTheyAreAllowed(): void
    {
        $recovery = ['self_recovery' => ['enabled' => true, 'auth_sources' => ['eid-cert']]];
        $this->enrollTotp();
        $this->useMethods([], $recovery);
        $stateId = $this->pendingLogin();
        $this->assertStringContainsString(
            'Lost your device and recovery codes?',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );

        $this->useMethods(['allowed' => ['totp']], $recovery);
        $this->assertStringContainsString(
            'Lost your device?',
            $this->assertPage($this->openVerify($stateId))->getContents(),
        );
    }


    public function testNoMethodLeftAnswersTheSpWithAnError(): void
    {
        $this->enrollTotp();
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $stateId = $this->pendingLogin(self::ADMIN);
        $this->useMethods(['allowed' => ['totp']] + self::ADMINS_NEED_PASSKEY);

        $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));
    }


    public function testNoRecoveryCodesAreCreatedWhenTheyAreNotAllowed(): void
    {
        $this->useMethods(['allowed' => ['passkey', 'totp']], self::REQUIRED);
        $stateId = $this->pendingLogin();
        $secret = $this->assertPage($this->openVerify($stateId))->data['totpSecret'] ?? null;
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        $this->postVerify($stateId, 'enroll_totp', TOTP::createFromSecret($secret)->now());

        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame(['totp_enabled'], array_column($this->notifier->sent, 'event'));
    }


    public function testAPageThatNeedsAPasskeyHasTheWarningForBrowsersWithoutThem(): void
    {
        $this->enrollTotp();
        $this->enrollPasskey();
        $warning = 'id="ucomfa-passkey-needed"';

        $page = $this->assertPage($this->openVerify($this->pendingLogin()));
        $this->assertStringNotContainsString($warning, $page->getContents());

        $this->useMethods(['allowed' => ['passkey']]);
        $page = $this->assertPage($this->openVerify($this->pendingLogin()));
        $this->assertStringContainsString($warning, $page->getContents());
        $this->assertStringContainsString('Continue on another device or browser', $page->getContents());

        $this->useMethods(['allowed' => ['passkey']], self::REQUIRED);
        $this->services->repository->revokeAllForUser('alice');
        $page = $this->assertPage($this->openVerify($this->pendingLogin()));
        $this->assertStringContainsString($warning, $page->getContents());
    }


    private function assertedContext(): mixed
    {
        return $this->resumed['saml:AuthnContextClassRef'] ?? null;
    }


    private function assertNothingCompletedYet(): void
    {
        $this->assertNull($this->resumed);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertNull($this->session->getData('ucomfa:reauth', 'alice'));
        $this->assertSame([], $this->cookies);
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice'));
    }


    private function assertNotAllowed(JsonResponse $response): void
    {
        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertSame('This method is not allowed for your account.', $this->json($response)['error'] ?? null);
    }
}
