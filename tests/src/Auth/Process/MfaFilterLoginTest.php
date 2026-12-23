<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Source;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\LoginCompleted;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;

/** The filter after a login with ucomfa:Login. */
final class MfaFilterLoginTest extends LoginTestCase
{
    public function testAPasswordStillNeedsTheSecondFactor(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $state = $this->logIn($this->start());

        $this->assertChallenged($state);
    }


    public function testAPasswordAfterTryingThePasskeyNeedsTheSecondFactor(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $authState = $this->start();
        $this->callApi('passwordlessOptions', ['authStateId' => $authState]);

        $this->assertChallenged($this->logIn($authState));
    }


    public function testAPasskeyIsRefedsMfaWithoutASecondFactor(): void
    {
        $state = $this->logInWithPasskey($this->start());
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));

        $this->process($state);

        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
        $this->assertNotNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));

        // SSO to another SP
        $sso = ['Attributes' => ['uid' => ['alice']], 'Source' => ['auth' => 'login']];
        $this->process($sso);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $sso['saml:AuthnContextClassRef'] ?? null);
    }


    public function testAPasswordSourceThatIsTwoFactorsCanBeSkipped(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $state = $this->logIn($this->start());

        $this->process($state, ['userpass']);

        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $state['saml:AuthnContextClassRef'] ?? null);
    }


    public function testASessionOpenedBeforeSkippingTheLoginSourceIsRefused(): void
    {
        $state = $this->logIn($this->start());

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('skip_auth_sources');
        $this->process($state, ['login']);
    }


    /**
     * @return array<string, array{string}>
     */
    public static function methods(): array
    {
        return ['password' => ['password'], 'passkey' => ['passkey'], 'ECP' => ['ECP']];
    }


    #[DataProvider('methods')]
    public function testASessionOpenedBeforeSkippingItsMultiAuthIsRefused(string $method): void
    {
        $this->logInThroughMultiAuth($method);
        // Another tab
        $this->session->setData(MultiAuth::SESSION_SOURCE, 'multi', 'userpass');
        $sso = ['Attributes' => ['uid' => ['alice']]];

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('"multi" cannot be in skip_auth_sources');
        $this->process($sso, ['multi'], 'multi');
    }


    public function testTheOtherSourcesOfASkippedMultiAuthAreStillSkipped(): void
    {
        $this->logInThroughMultiAuth('password');
        $this->loginSession($this->session, 'multi');
        // Another tab
        $this->session->setData(MultiAuth::SESSION_SOURCE, 'multi', 'login');
        $sso = ['Attributes' => ['uid' => ['alice']]];

        $this->process($sso, ['multi'], 'multi');

        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $sso['saml:AuthnContextClassRef'] ?? null);
    }


    public function testBehindMultiAuthAnOpenSessionOfASkippedLoginNeedsTheSecondFactor(): void
    {
        $this->logInThroughMultiAuth('password');
        $this->services->repository->saveTotp('alice', 'enc');

        $this->assertChallenged(['Attributes' => ['uid' => ['alice']]], ['login'], 'multi');
    }


    private function logInThroughMultiAuth(string $method): void
    {
        $this->configure(['multi' => ['multiauth:MultiAuth', 'sources' => ['login' => [], 'userpass' => []]]]);
        $params = [MultiAuth::AUTHID => 'multi', MultiAuth::SOURCESID => ['login' => []]];
        if ($method === 'ECP') {
            $_SERVER['PHP_AUTH_USER'] = 'alice';
            $_SERVER['PHP_AUTH_PW'] = 'secret';
            $state = $params + $this->multiAuthState() + ['saml:Binding' => Constants::BINDING_PAOS];
            try {
                MultiAuth::doAuthentication($this->loginSource(), $state);
            } catch (LoginCompleted) {
                return;
            }
        }
        $authState = $this->start(params: $params, startedBy: 'multi');
        $method === 'password' ? $this->logIn($authState) : $this->logInWithPasskey($authState);
    }


    /**
     * @return array<string, mixed>
     */
    private function multiAuthState(): array
    {
        return [
            '\SimpleSAML\Auth\Source.id' => 'multi',
            '\SimpleSAML\Auth\Source.Return' => [LoginCompleted::class, 'handle'],
            'LoginCompletedHandler' => [Source::class, 'loginCompleted'],
        ];
    }


    private function loginSource(): Source
    {
        $source = Source::getById('login');
        $this->assertNotNull($source);

        return $source;
    }


    /**
     * @param array<string, mixed> $state
     * @param list<string> $skipAuthSources
     */
    private function assertChallenged(
        array $state,
        array $skipAuthSources = ['passkey'],
        string $auth = 'login',
    ): void {
        try {
            $this->process($state, $skipAuthSources, $auth);
            self::fail('No second factor was asked for');
        } catch (Redirected $redirected) {
            $this->assertStringContainsString('/ucomfa/verify?', $redirected->url);
        }
        $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
    }


    /**
     * @param array<mixed> $state
     * @param list<string> $skipAuthSources
     */
    private function process(array &$state, array $skipAuthSources = ['passkey'], string $auth = 'login'): void
    {
        $state['Source'] = ['auth' => $auth];
        $services = $this->createServices(new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: self::ENCRYPTION_KEY,
            skipAuthSources: $skipAuthSources,
        ), $this->sspConfig);
        $config = [];
        $filter = new MfaFilter($config, null);
        $filter->setTestDoubles(
            services: $services,
            session: $this->session,
            redirectHandler: static fn (string $url) => throw new Redirected($url),
        );
        $filter->process($state);
    }
}
