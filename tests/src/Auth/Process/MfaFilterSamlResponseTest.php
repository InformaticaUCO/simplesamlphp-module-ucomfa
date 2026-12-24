<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use Closure;
use DOMXPath;
use Exception;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\IdP;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\SamlResponseTestCase;

/** What the SP receives when SimpleSAMLphp's own IdP code runs the filter. */
final class MfaFilterSamlResponseTest extends SamlResponseTestCase
{
    /**
     * @return array<string, array{\Closure(array<string, mixed>): void}>
     */
    public static function entryPoints(): array
    {
        return [
            // Source::loginCompleted() calls postAuth() outside any try block
            'fresh login' => [static fn (array $state) => IdP::postAuth($state)],
            'SSO' => [static fn (array $state) => IdP::getById(self::IDP)->handleAuthenticationRequest($state)],
        ];
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testAUserWhoMayNotUsePasskeysGetsNoAuthnContextForPhishingResistantMfa(Closure $enter): void
    {
        $this->configureModule(['methods' => ['allowed' => ['totp']]]);

        $xpath = $this->response($enter, [MfaConfig::REFEDS_PHR_CONTEXT]);

        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $xpath);
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testAPasswordlessLoginWithoutMethodsIsRefusedAndEndsButKeepsTheOpenServices(Closure $enter): void
    {
        $session = Session::getSessionFromRequest();
        $this->loginSession(
            $session,
            authnInstant: self::LOGIN_TIME,
            attributes: ['uid' => ['alice']],
            persistentAuthData: [Passkey::PASSWORDLESS => true],
        );
        // They still get the single logout
        $idp = IdP::getById(self::IDP);
        $idp->addAssociation(['id' => 'saml:https://other.example.org', 'Handler' => 'unused']);

        $xpath = $this->response($enter, []);

        $this->assertError(Constants::STATUS_AUTHN_FAILED, $xpath);
        $this->assertFalse($idp->isAuthenticated());
        $this->assertCount(1, $idp->getAssociations());
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testWithoutTheDatabaseTheLoginFails(Closure $enter): void
    {
        $this->takeDatabaseDown();

        $this->assertError(Constants::STATUS_AUTHN_FAILED, $this->response($enter, []));
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testWithoutTheDatabaseARequestForMfaIsAnsweredWithNoAuthnContext(Closure $enter): void
    {
        $this->takeDatabaseDown();

        $this->assertError(
            Constants::STATUS_NO_AUTHN_CONTEXT,
            $this->response($enter, [MfaConfig::REFEDS_MFA_CONTEXT]),
        );
    }


    public function testTheCauseOfADatabaseFailureOnlyGoesToTheLog(): void
    {
        $this->takeDatabaseDown();
        $response = null;
        $log = $this->captureLog(function () use (&$response): void {
            $response = $this->response(IdP::postAuth(...), []);
        });

        $this->assertInstanceOf(DOMXPath::class, $response);
        $this->assertSame(
            'The second factor cannot be checked now',
            $response->evaluate('string(//samlp:StatusMessage)'),
        );
        $this->assertStringContainsString(
            'ucomfa: login refused, the database is unavailable: Database error: SQLSTATE[HY000] [14]',
            $log,
        );
    }


    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>, string}>
     */
    public static function configurationErrors(): array
    {
        return [
            'no encryption key' => [['encryption_key' => ''], [], 'encryption_key'],
            'no DSN' => [[], ['database.dsn' => null], 'database.dsn'],
        ];
    }


    /**
     * @param array<string, mixed> $module
     * @param array<string, mixed> $ssp
     */
    #[DataProvider('configurationErrors')]
    public function testAConfigurationErrorIsNotTakenForADatabaseFailure(array $module, array $ssp, string $cause): void
    {
        $this->configureModule($module);
        $this->configureSsp($ssp);

        $this->expectException(Exception::class);
        $this->expectExceptionMessage($cause);
        $this->response(IdP::postAuth(...), []);
    }


    public function testWithoutTheDatabaseARequestForMfaThatIsNotHonoredFailsAsAnyOther(): void
    {
        $this->configureModule(['enforcement' => ['honor_refeds_mfa' => false]]);
        $this->takeDatabaseDown();

        $this->assertError(
            Constants::STATUS_AUTHN_FAILED,
            $this->response(IdP::postAuth(...), [MfaConfig::REFEDS_MFA_CONTEXT]),
        );
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testWithoutTheDatabaseAPhishingResistantRequestIsAnsweredWithNoAuthnContext(Closure $enter): void
    {
        $this->takeDatabaseDown();

        $response = $this->response($enter, [MfaConfig::REFEDS_PHR_CONTEXT]);

        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $response);
        $this->assertSame(
            'The second factor cannot be checked now',
            $response->evaluate('string(//samlp:StatusMessage)'),
        );
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testAssertionCarriesTheTimeOfTheLogin(Closure $enter): void
    {
        $xpath = $this->response($enter, []);

        $this->assertNotNull($xpath, 'No SAML response was sent.');
        $this->assertSame('2023-11-14T22:13:20Z', $xpath->evaluate('string(//saml:AuthnStatement/@AuthnInstant)'));
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     * @param list<string> $contexts
     */
    private function response(Closure $enter, array $contexts): ?DOMXPath
    {
        return $this->sentBy(fn () => $enter($this->authnRequest($contexts)));
    }
}
