<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use Closure;
use DOMXPath;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\IdP;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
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
    public function testPhishingResistantRequestIsAnsweredWithNoAuthnContext(Closure $enter): void
    {
        $xpath = $this->response($enter, [MfaConfig::REFEDS_MFA_CONTEXT . '/phr']);

        $this->assertSame(
            Constants::STATUS_RESPONDER,
            $xpath->evaluate('string(/samlp:Response/samlp:Status/samlp:StatusCode/@Value)'),
        );
        $this->assertSame(
            Constants::STATUS_NO_AUTHN_CONTEXT,
            $xpath->evaluate('string(/samlp:Response/samlp:Status/samlp:StatusCode/samlp:StatusCode/@Value)'),
        );
        $this->assertSame('_request', $xpath->evaluate('string(/samlp:Response/@InResponseTo)'));
        $this->assertSame(0.0, $xpath->evaluate('count(//saml:Assertion)'));
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     */
    #[DataProvider('entryPoints')]
    public function testAssertionCarriesTheTimeOfTheLogin(Closure $enter): void
    {
        $xpath = $this->response($enter, []);

        $this->assertSame('2023-11-14T22:13:20Z', $xpath->evaluate('string(//saml:AuthnStatement/@AuthnInstant)'));
    }


    /**
     * @param \Closure(array<string, mixed>): void $enter
     * @param list<string> $contexts
     */
    private function response(Closure $enter, array $contexts): DOMXPath
    {
        $xpath = $this->sentBy(fn () => $enter($this->authnRequest($contexts)));
        $this->assertNotNull($xpath, 'No SAML response was sent.');

        return $xpath;
    }
}
