<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use Exception;
use PHPUnit\Framework\Attributes\TestWith;
use SimpleSAML\Auth\Source;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\NoState;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

use function json_decode;
use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

/** Passwordless sign-in when Passkeys are not allowed. */
final class PasskeyLoginMethodsTest extends LoginTestCase
{
    private const array ONLY_TOTP = ['methods' => ['allowed' => ['totp', 'recovery_codes']]];


    public function testThePasskeySourceIsAConfigurationErrorWhenUsed(): void
    {
        $authState = $this->startWithPasskeySource();
        $options = $this->callApi('passwordlessOptions', ['authStateId' => $authState]);
        $this->configure(module: self::ONLY_TOTP);

        $this->assertConfigurationError(fn () => $this->startWithPasskeySource());
        foreach ([[], ['complete' => '1']] as $extra) {
            $this->assertConfigurationError(fn () => (new PasskeyLoginController(
                $this->sspConfig,
                $this->services,
                $this->session,
            ))->index(new Request(query: ['AuthState' => $authState] + $extra)));
        }
        $this->assertRefused(
            'This method is not allowed for your account.',
            $this->callApi('passwordlessOptions', ['authStateId' => $authState]),
        );
        $this->assertRefused(
            'This method is not allowed for your account.',
            $this->answerWithPasskey($authState, (string) $options->getContent()),
        );
        $this->assertPasskeyWasNotUsed();
    }


    public function testTheLoginPageOnlyOffersThePassword(): void
    {
        $this->configure(module: self::ONLY_TOTP);
        $authState = $this->start();

        $page = $this->open($authState);

        $this->assertArrayNotHasKey('passkey', $page->data);
        $this->assertStringNotContainsString('ucomfa-login-passkey', $page->getContents());
        $this->assertStringNotContainsString('Manage your Passkeys', $page->getContents());
        $this->assertStringContainsString('Manage your verification methods', $page->getContents());
        $this->assertSame(403, $this->callApi('passwordlessOptions', ['authStateId' => $authState])->getStatusCode());
        $this->assertSame(['alice'], ((array) $this->logIn($authState)['Attributes'])['uid'] ?? null);
    }


    public function testAUserWhoseRulesExcludePasskeysIsRefusedBeforeItsUseIsStored(): void
    {
        $this->configure(module: ['methods' => ['restrict' => [
            ['attributes' => ['from' => ['passkey']], 'allowed' => ['totp']],
        ]]]);

        foreach ([$this->start(), $this->startWithPasskeySource()] as $authState) {
            $options = $this->callApi('passwordlessOptions', ['authStateId' => $authState]);
            $this->assertRefused(
                'Your account cannot sign in with a Passkey. Use another sign-in method.',
                $this->answerWithPasskey($authState, (string) $options->getContent()),
            );
        }
        $this->assertPasskeyWasNotUsed();
        $this->assertSame([], $this->services->repository->queryAuditLog(targetUid: 'alice'));
    }


    public function testARuleForOthersDoesNotAffectThePasskey(): void
    {
        $this->configure(module: ['methods' => ['restrict' => [
            ['attributes' => ['from' => ['elsewhere']], 'allowed' => ['totp']],
        ]]]);

        $this->assertSame(['alice'], ((array) $this->logInWithPasskey($this->start())['Attributes'])['uid'] ?? null);
    }


    /** The browser finishes the login in another request, which may come later. */
    #[TestWith(['login', false])]
    #[TestWith(['login', true])]
    #[TestWith(['passkey', false])]
    #[TestWith(['passkey', true])]
    public function testAVerifiedPasskeyThatWasRemovedDoesNotLogIn(string $authority, bool $hasAnother): void
    {
        $authState = $authority === 'login' ? $this->start() : $this->startWithPasskeySource();
        parse_str((string) parse_url($this->verifyPasskey($authState), PHP_URL_QUERY), $query);
        $this->services->repository->revokeAllForUser('alice');
        if ($hasAnother) {
            PasskeyAssertion::enroll($this->services, 'alice', 'cred-new');
        }

        foreach (['the first time', 'again'] as $attempt) {
            $error = null;
            try {
                (new PasskeyLoginController($this->sspConfig, $this->services, $this->session))
                    ->index(new Request(query: $query))->sendContent();
            } catch (Exception $e) {
                $error = $e;
            }
            $this->assertInstanceOf($attempt === 'again' ? NoState::class : SamlError::class, $error, $attempt);
        }

        $this->assertFalse($this->session->isValid($authority));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    /**
     * @param list<string> $requested
     */
    #[TestWith([[MfaConfig::REFEDS_PHR_CONTEXT], MfaConfig::REFEDS_PHR_CONTEXT])]
    #[TestWith([[MfaConfig::REFEDS_MFA_CONTEXT], MfaConfig::REFEDS_MFA_CONTEXT])]
    #[TestWith([[MfaConfig::REFEDS_PHR_CONTEXT, MfaConfig::REFEDS_MFA_CONTEXT], MfaConfig::REFEDS_MFA_CONTEXT])]
    #[TestWith([[], MfaConfig::REFEDS_MFA_CONTEXT])]
    public function testThePasskeyIsAssertedWithTheContextRequested(array $requested, string $asserted): void
    {
        $request = ['saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $requested]];

        $state = $this->logInWithPasskey($this->start(params: $request));

        $this->assertSame($asserted, $state['saml:AuthnContextClassRef'] ?? null);
    }


    private function startWithPasskeySource(): string
    {
        $source = Source::getById('passkey');
        $this->assertInstanceOf(Passkey::class, $source);
        $source->setTestDoubles(redirectHandler: static fn (string $url) => throw new Redirected($url));
        $state = [];
        try {
            $source->authenticate($state);
        } catch (Redirected $redirected) {
            parse_str((string) parse_url($redirected->url, PHP_URL_QUERY), $query);
            $this->assertIsString($query['AuthState'] ?? null);

            return $query['AuthState'];
        }
        self::fail('The page was not opened');
    }


    /**
     * @param callable(): mixed $use
     */
    private function assertConfigurationError(callable $use): void
    {
        try {
            $use();
        } catch (ConfigurationError $e) {
            $this->assertStringContainsString('methods.allowed does not have "passkey"', $e->getMessage());
            return;
        }
        self::fail('It was used');
    }


    private function assertRefused(string $error, JsonResponse $response): void
    {
        $this->assertSame(403, $response->getStatusCode(), (string) $response->getContent());
        $this->assertSame(['error' => $error], json_decode((string) $response->getContent(), true));
    }


    private function assertPasskeyWasNotUsed(): void
    {
        $passkeys = $this->services->repository->listWebAuthnCredentials('alice');
        $this->assertNotSame([], $passkeys);
        foreach ($passkeys as $passkey) {
            $this->assertNull($passkey->lastUsedAt);
        }
    }
}
