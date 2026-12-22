<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use Closure;
use DOMDocument;
use DOMXPath;
use PHPUnit\Framework\Attributes\DataProvider;
use SAML2\Compat\ContainerSingleton;
use SAML2\Compat\MockContainer;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\IdP;
use SimpleSAML\Module;
use SimpleSAML\Module\saml\IdP\SAML2;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\SamlMessageSent;

use function base64_decode;
use function base64_encode;
use function is_string;

/** What the SP receives when SimpleSAMLphp's own IdP code runs the filter. */
final class MfaFilterSamlResponseTest extends MfaTestCase
{
    private const string IDP = 'saml2:' . self::HOSTED_IDP;

    private const int LOGIN_TIME = 1700000000;


    protected function setUp(): void
    {
        parent::setUp();
        // SSP caches which modules are enabled, and this test enables more than the others
        Module::$module_info = [];
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'enable.saml20-idp' => true,
            'module.enable' => ['exampleauth' => true, 'saml' => true, 'ucomfa' => true],
            'authproc.idp' => [80 => ['class' => 'ucomfa:MfaFilter']],
        ] + $this->loadSspConfig()->toArray(), '[ARRAY]', 'simplesaml'), 'config.php');
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => base64_encode('0123456789abcdef0123456789abcdef'),
        ]), 'module_ucomfa.php');
        $this->configurePortalAuthSource();
        ContainerSingleton::setContainer(new class extends MockContainer {
            /** @param array<mixed> $data */
            public function postRedirect(?string $url = null, array $data = []): void
            {
                $message = $data['SAMLResponse'] ?? null;
                throw new SamlMessageSent(is_string($message) ? (string) base64_decode($message, true) : '');
            }
        });
        $this->loginSession(
            Session::getSessionFromRequest(),
            authnInstant: self::LOGIN_TIME,
            attributes: ['uid' => ['alice']],
        );
    }


    protected function tearDown(): void
    {
        ContainerSingleton::setContainer(ContainerSingleton::initSspContainer());
        Module::$module_info = [];
        parent::tearDown();
    }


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
        try {
            $enter([
                'Responder' => [SAML2::class, 'sendResponse'],
                State::EXCEPTION_HANDLER_FUNC => [SAML2::class, 'handleAuthError'],
                'core:IdP' => self::IDP,
                'core:SP' => 'https://sp.example.org',
                'IdPMetadata' => ['entityid' => self::HOSTED_IDP],
                'SPMetadata' => [
                    'entityid' => 'https://sp.example.org',
                    'saml20.sign.response' => false,
                    'saml20.sign.assertion' => false,
                ],
                'saml:RequestId' => '_request',
                'saml:RelayState' => null,
                'saml:ConsumerURL' => 'https://sp.example.org/acs',
                'saml:Binding' => Constants::BINDING_HTTP_POST,
                'saml:NameIDFormat' => Constants::NAMEID_TRANSIENT,
                'saml:RequestedAuthnContext' => ['AuthnContextClassRef' => $contexts, 'Comparison' => 'exact'],
            ]);
        } catch (SamlMessageSent $sent) {
            $document = new DOMDocument();
            $document->loadXML($sent->xml);
            $xpath = new DOMXPath($document);
            $xpath->registerNamespace('samlp', Constants::NS_SAMLP);
            $xpath->registerNamespace('saml', Constants::NS_SAML);

            return $xpath;
        }

        $this->fail('No SAML response was sent.');
    }
}
