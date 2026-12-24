<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use SimpleSAML\Auth\State;
use SimpleSAML\Database;
use SimpleSAML\Module\saml\Error\NoPassive;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\InterleavingDatabase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function parse_str;
use function parse_url;
use function time;

use const PHP_URL_QUERY;

/** A session opened with a Passkey alone, once the Passkey is removed or its verification expires. */
final class PasswordlessSessionTest extends MethodsTestCase
{
    private const array GENERAL = [
        'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_MFA_CONTEXT]],
    ];

    private const array PHR = [
        'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => [MfaConfig::REFEDS_PHR_CONTEXT]],
    ];


    /**
     * @return array<string, array{string}>
     */
    public static function authorities(): array
    {
        return [
            'ucomfa:Passkey' => ['passkey'],
            // Also when it is in skip_auth_sources
            'MultiAuth or ucomfa:Login' => ['multi'],
        ];
    }


    #[DataProvider('authorities')]
    public function testSsoReusesThePasskeyWhileItsMarkIsValid(string $authority): void
    {
        $this->logInWithPasskey($authority);

        $requests = [MfaConfig::REFEDS_MFA_CONTEXT => [], MfaConfig::REFEDS_PHR_CONTEXT => self::PHR];
        foreach ($requests as $asserted => $sp) {
            $state = $this->sso($authority, $sp);
            $this->assertNull($this->filter($state));
            $this->assertSame($asserted, $state['saml:AuthnContextClassRef'] ?? null);
        }
    }


    /**
     * @param array<string, mixed> $sp
     */
    #[TestWith(['passkey', []])]
    #[TestWith(['passkey', self::GENERAL])]
    #[TestWith(['passkey', self::PHR])]
    #[TestWith(['multi', []])]
    #[TestWith(['multi', self::PHR])]
    public function testRemovingThePasskeyAsksForAnotherMethod(string $authority, array $sp): void
    {
        $this->logInWithPasskey($authority);
        $this->enrollTotp();
        $this->removePasskeys();

        $state = $this->sso($authority, $sp);

        $this->assertNotNull($this->filter($state));
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);
    }


    #[DataProvider('authorities')]
    public function testAnExpiredMarkIsNotRenewedWithoutThePasskey(string $authority): void
    {
        $this->logInWithPasskey($authority);
        $this->services->sessionMark($this->session)
            ->record($this->sso($authority), 'alice', MfaMethod::Passkey, time() - 28801);

        $state = $this->sso($authority, self::PHR);
        $stateId = $this->filter($state);

        $this->assertNotNull($stateId);
        $this->verifyWithPasskey($stateId);
        $this->openVerify($stateId);
        $this->assertSame(MfaConfig::REFEDS_PHR_CONTEXT, $this->resumed['saml:AuthnContextClassRef'] ?? null);
    }


    public function testAPassiveRequestAfterTheMarkExpiresIsAnsweredWithNoPassive(): void
    {
        $this->logInWithPasskey('passkey');
        $this->services->sessionMark($this->session)->clear('alice');
        $state = $this->sso('passkey', ['isPassive' => true]);

        $this->expectException(NoPassive::class);
        $this->filter($state);
    }


    /**
     * @param array<string, mixed> $sp
     * @param array<string, mixed> $extra
     */
    #[TestWith(['passkey', []])]
    #[TestWith(['passkey', self::GENERAL, Constants::STATUS_NO_AUTHN_CONTEXT])]
    #[TestWith(['passkey', self::PHR, Constants::STATUS_NO_AUTHN_CONTEXT])]
    #[TestWith(['multi', []])]
    #[TestWith(['multi', self::GENERAL, Constants::STATUS_NO_AUTHN_CONTEXT])]
    #[TestWith(['multi', [], Constants::STATUS_AUTHN_FAILED, ['enforcement' => ['mode' => 'required']]])]
    public function testWithoutMethodsLeftTheLoginIsRefusedAndEnds(
        string $authority,
        array $sp,
        string $subStatus = Constants::STATUS_AUTHN_FAILED,
        array $extra = [],
    ): void {
        $this->useMethods([], $extra);
        $this->logInWithPasskey($authority);
        $this->removePasskeys();
        $state = $this->sso($authority, $sp);

        $log = $this->captureLog(function () use ($state, $subStatus): void {
            $error = $this->assertAnsweredWithAnError(fn () => $this->filter($state));
            $this->assertSame($subStatus, $error->getSubStatus());
        });

        $this->assertStringContainsString(
            'ucomfa: login refused, "alice" signed in with a Passkey that was removed',
            $log,
        );
        $this->assertFalse($this->session->isValid($authority));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testTheRefusalDoesNotDependOnTheMark(): void
    {
        $this->logInWithPasskey('multi');
        $this->services->sessionMark($this->session)->clear('alice');
        $this->removePasskeys();
        $state = $this->sso('multi');

        $this->assertAnsweredWithAnError(fn () => $this->filter($state));
    }


    /** Listing the MultiAuth is not a way to keep a Passkey that was removed. */
    public function testASkippedMultiAuthDoesNotSkipItsPasskeyLogins(): void
    {
        $this->useMethods([], ['skip_auth_sources' => ['multi']]);
        $this->logInWithPasskey('multi');
        $this->enrollTotp();
        $this->removePasskeys();

        $state = $this->sso('multi');
        $this->assertNotNull($this->filter($state));

        $this->newBrowser('multi');
        $state = $this->sso('multi');
        $this->assertNull($this->filter($state));
    }


    public function testALaterLoginWithPasswordMayRegisterAMethod(): void
    {
        $this->logInWithPasskey('multi');
        $this->removePasskeys();
        $refused = $this->sso('multi');
        $this->assertAnsweredWithAnError(fn () => $this->filter($refused));

        $this->loginSession($this->session, 'multi', self::LOGIN_TIME + 60);
        $state = $this->sso('multi', self::GENERAL);

        $this->assertNotNull($this->filter($state));
        $this->assertTrue($state[MfaFilter::STATE_ENROLLMENT_REQUIRED]);
        $this->assertSame(200, $this->registerPasskeyOptionsInPortal());
        $this->assertPage($this->portal()->totpSetup(new Request()));
    }


    /**
     * @param array<string, mixed> $sp
     */
    #[TestWith([[], Constants::STATUS_AUTHN_FAILED])]
    #[TestWith([self::GENERAL, Constants::STATUS_NO_AUTHN_CONTEXT])]
    public function testAPendingLoginIsRefusedToo(array $sp, string $subStatus): void
    {
        $this->logInWithPasskey('multi');
        $this->services->sessionMark($this->session)->clear('alice');
        $state = $this->sso('multi', $sp);
        $stateId = $this->filter($state);
        $this->assertNotNull($stateId);
        $this->removePasskeys();

        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
        $error = $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));

        $this->assertSame($subStatus, $error->getSubStatus());
        $this->assertFalse($this->session->isValid('multi'));
        $this->assertNull($this->resumed);
    }


    /** The Passkey may be removed while MfaFilter runs. */
    public function testAStateThatAsksForEnrollmentRegistersNothing(): void
    {
        $this->logInWithPasskey('multi');
        $this->removePasskeys();
        $state = $this->sso('multi', [MfaFilter::STATE_ENROLLMENT_REQUIRED => true] + self::GENERAL);
        $this->services->sessionMark($this->session)->bindState($state);
        $stateId = State::saveState($state, MfaFilter::STAGE_VERIFY);

        $this->assertSame(403, $this->api('registerOptions', ['stateId' => $stateId])->getStatusCode());
        $this->assertSame(403, $this->api('registerVerify', ['stateId' => $stateId])->getStatusCode());
        $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));
    }


    #[DataProvider('authorities')]
    public function testAnOpenPortalDoesNotRegisterTheFirstMethod(string $authority): void
    {
        $this->logInWithPasskey($authority);
        $setup = $this->portal()->totpSetup(new Request());
        $this->assertPage($setup);
        $this->removePasskeys();

        $this->assertPortalRegistersNothing();

        // The refusal of another SP ends the login of the IdP, but not the one of the portal
        $state = $this->sso($authority);
        $this->assertAnsweredWithAnError(fn () => $this->filter($state));
        $this->assertPortalRegistersNothing();
    }


    public function testRemovingTheLastMethodInThePortalAsksToSignInAgain(): void
    {
        $this->logInWithPasskey('multi');
        $credential = $this->services->repository->listWebAuthnCredentials('alice')[0];

        $response = $this->portal()->revoke(Request::create('/revoke', 'POST', [
            'csrf_token' => $this->services->csrf($this->session)->token('portal'),
        ]), 'passkey', (string) $credential->id);

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        $this->assertPortalRegistersNothing();
    }


    public function testThePortalStillRegistersASecondMethod(): void
    {
        $this->logInWithPasskey('multi');

        $this->assertSame(200, $this->registerPasskeyOptionsInPortal());
        $page = $this->assertPage($this->portal()->index(new Request()));
        $this->assertTrue($page->data['areMethodsKnown']);
    }


    /** Another filter showed a page before MfaFilter, and meanwhile the user logged in again with a password. */
    public function testALoginPausedBeforeMfaFilterIsStillPasswordless(): void
    {
        $this->logInWithPasskey('multi');
        $this->removePasskeys();
        $paused = $this->sso('multi', self::GENERAL + [Passkey::PASSWORDLESS => true]);
        $this->loginSession($this->session, 'multi', self::LOGIN_TIME + 60);

        $this->assertAnsweredWithAnError(fn () => $this->filter($paused));

        $this->assertTrue($this->session->isValid('multi'), 'The login with password ended');
        $this->assertPortalRegistersNothing();
    }


    /** An authproc filter paused the login, or the reset came just before. */
    #[TestWith([false])]
    #[TestWith([true])]
    public function testTheFilterRefusesAFreshLoginWhosePasskeyWasRemoved(bool $hasAnother): void
    {
        $this->logInWithPasskey('multi');
        $fresh = $this->sso('multi', [
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_PASSKEY_UID => 'alice',
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
        ]);
        $this->services->sessionMark($this->session)->clear('alice');
        $this->removePasskeys();
        if ($hasAnother) {
            $this->enrollTotp();
        }

        $this->assertAnsweredWithAnError(fn () => $this->filter($fresh));

        $this->assertFalse($this->session->isValid('multi'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    /**
     * The login is completed by the next request, which may come later.
     *
     * @param array<string, mixed> $extra
     */
    #[TestWith([[], true])]
    #[TestWith([[], false])]
    #[TestWith([['ForceAuthn' => true], true])]
    #[TestWith([['ForceAuthn' => true], false])]
    public function testAVerifiedLoginIsNotResumedOnceItsPasskeyIsRemoved(array $extra, bool $hasAnother): void
    {
        $this->logInWithPasskey('multi');
        $this->services->sessionMark($this->session)->clear('alice');
        $state = $this->sso('multi', self::PHR + $extra);
        $stateId = $this->filter($state);
        $this->assertNotNull($stateId);
        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());
        $this->services->repository->revokeAllForUser('alice');
        if ($hasAnother) {
            $this->enrollTotp();
        }

        $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));

        $this->assertNull($this->resumed);
    }


    public function testAResetWhileThePortalRegistersAPasskeyLeavesNoMethod(): void
    {
        $this->assertResetLeavesNoMethod(function (): callable {
            $options = $this->api('registerOptions', scope: 'portal');
            $this->assertSame(200, $options->getStatusCode());
            $body = ['credential' => $this->attestation($options, 'cred-new')];

            return fn (): Response => $this->api('registerVerify', $body, 'portal');
        });
    }


    #[TestWith([false])]
    #[TestWith([true])]
    public function testAResetWhileThePortalSetsUpTheTotpLeavesNoMethod(bool $hadTotp): void
    {
        $this->assertResetLeavesNoMethod(function () use ($hadTotp): callable {
            if ($hadTotp) {
                $this->enrollTotp();
                $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Passkey);
            }
            $page = $this->assertPage($this->portal()->totpSetup(new Request()));
            $secret = $page->data['secret'];
            $this->assertIsString($secret);
            $this->assertNotSame('', $secret);
            $request = Request::create('/totp/setup', 'POST', [
                'csrf_token' => $this->services->csrf($this->session)->token('portal'),
                'code' => TOTP::createFromSecret($secret)->now(),
            ]);

            return fn (): Response => $this->portal()->totpSetup($request);
        });
    }


    public function testAResetWhileALoginChangesToAPasskeyLeavesNoMethod(): void
    {
        $this->useMethods(self::ADMINS_NEED_PASSKEY);
        $this->assertResetLeavesNoMethod(function (): callable {
            $this->enrollTotp();
            $this->removePasskeys();
            $changing = $this->postVerify($this->pendingSso(self::ADMIN), 'totp', $this->code());
            $stateId = $this->stateIdIn((string) $changing->headers->get('Location'));
            $options = $this->api('registerOptions', ['stateId' => $stateId]);
            $this->assertSame(200, $options->getStatusCode());
            $body = ['stateId' => $stateId, 'credential' => $this->attestation($options, 'cred-new')];

            return fn (): Response => $this->api('registerVerify', $body);
        });
    }


    public function testAResetWhileALoginChangesToTheTotpLeavesNoMethod(): void
    {
        $this->useMethods(['restrict' => [['attributes' => self::ADMIN, 'allowed' => ['totp']]]]);
        $this->assertResetLeavesNoMethod(function (): callable {
            $changing = $this->json($this->verifyWithPasskey($this->pendingSso(self::ADMIN)));
            $this->assertIsString($changing['redirectUrl']);
            $stateId = $this->stateIdIn($changing['redirectUrl']);
            $secret = $this->assertPage($this->openVerify($stateId))->data['totpSecret'];
            $this->assertIsString($secret);
            $this->assertNotSame('', $secret);
            $code = TOTP::createFromSecret($secret)->now();

            return fn (): Response => $this->postVerify($stateId, 'enroll_totp', $code);
        });
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    private function pendingSso(array $attributes): string
    {
        $state = $this->idpState($attributes, ['Source' => ['auth' => 'multi']]);
        $stateId = $this->filter($state);
        $this->assertNotNull($stateId);

        return $stateId;
    }


    private function stateIdIn(string $url): string
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);

        return $query['StateId'];
    }


    /**
     * Resets the user after each query of a request, and checks that the request leaves nothing behind.
     *
     * @param callable(): (callable(): \Symfony\Component\HttpFoundation\Response) $prepare
     */
    private function assertResetLeavesNoMethod(callable $prepare): void
    {
        $plain = $this->services;
        $refused = 0;
        for ($query = 1; $query < 100; $query++) {
            $plain->repository->revokeAllForUser('alice');
            $this->logInWithPasskey('multi');
            $register = $prepare();
            $this->notifier->sent = [];
            $db = InterleavingDatabase::of(
                Database::getInstance($this->sspConfig),
                $query,
                static fn () => $plain->repository->revokeAllForUser('alice'),
            );
            $this->services = new MfaServiceFactory(
                $plain->config,
                $db,
                notifier: $this->notifier,
                sspConfig: $this->sspConfig,
                hasher: self::fastHasher(),
            );
            $response = $register();
            $this->services = $plain;
            if (!$db->hasRun()) {
                $this->assertGreaterThan(0, $refused);
                return;
            }

            $this->assertFalse($plain->repository->hasAnyMethod('alice'), "After query {$query}");
            if ($response->getStatusCode() === 403) {
                $refused++;
                $this->assertSame([], $this->notifier->sent, "After query {$query}");
                $this->assertSame(0, $plain->repository->countRecoveryCodes('alice'), "After query {$query}");
            }
        }
        self::fail('The request never ended');
    }


    private function logInWithPasskey(string $authority): void
    {
        $this->enrollPasskey();
        $this->newBrowser($authority);
        $this->loginSession(
            $this->session,
            $authority,
            self::LOGIN_TIME,
            persistentAuthData: [Passkey::PASSWORDLESS => true],
        );
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Passkey);
        $state = $this->sso($authority, [
            MfaFilter::STATE_COMPLETED => true,
            MfaFilter::STATE_PASSKEY_UID => 'alice',
            MfaFilter::STATE_PASSKEY_ID => $this->services->repository->methodIds('alice')[0],
        ]);
        $this->assertNull($this->filter($state));
    }


    /**
     * @param array<string, mixed> $sp
     * @return array<string, mixed>
     */
    private function sso(string $authority, array $sp = []): array
    {
        return $this->idpState(extra: ['Source' => ['auth' => $authority]] + $sp);
    }


    /** What the helpdesk does. */
    private function removePasskeys(): void
    {
        foreach ($this->services->repository->listWebAuthnCredentials('alice') as $credential) {
            $this->services->repository->deleteWebAuthnCredential($credential->id, 'alice');
        }
    }


    private function registerPasskeyOptionsInPortal(): int
    {
        return $this->api('registerOptions', scope: 'portal')->getStatusCode();
    }


    private function assertPortalRegistersNothing(): void
    {
        $this->assertSame(403, $this->registerPasskeyOptionsInPortal());
        $this->assertSame(403, $this->api('registerVerify', scope: 'portal')->getStatusCode());
        $this->assertSame(403, $this->portal()->totpSetup(new Request())->getStatusCode());
        $this->assertSame(403, $this->portal()->totpSetup(Request::create('/totp/setup', 'POST', [
            'csrf_token' => $this->services->csrf($this->session)->token('portal'),
            'code' => $this->code(),
        ]))->getStatusCode());
        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));

        $page = $this->assertPage($this->portal()->index(new Request()));
        $this->assertFalse($page->data['areMethodsKnown']);
        $this->assertStringContainsString('sign in again', $page->getContents());
    }
}
