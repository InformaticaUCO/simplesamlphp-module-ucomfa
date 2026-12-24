<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Closure;
use DOMDocument;
use DOMXPath;
use ReflectionProperty;
use SAML2\Compat\ContainerSingleton;
use SAML2\Compat\MockContainer;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\IdP;
use SimpleSAML\Module;
use SimpleSAML\Module\saml\IdP\SAML2;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\Support\SamlMessageSent;

use function base64_decode;
use function is_string;

/**
 * Lets SimpleSAMLphp's own IdP code answer the SP, and reads the SAML response.
 */
abstract class SamlResponseTestCase extends MfaTestCase
{
    protected const string IDP = 'saml2:' . self::HOSTED_IDP;

    protected const int LOGIN_TIME = 1700000000;


    protected function setUp(): void
    {
        parent::setUp();
        // SSP caches which modules are enabled, and this test enables more than the others
        Module::$module_info = [];
        // And the IdP, with the session of the first test
        (new ReflectionProperty(IdP::class, 'idpCache'))->setValue(null, []);
        $this->loadSspConfig();
        $this->configureSsp([
            'enable.saml20-idp' => true,
            'module.enable' => ['exampleauth' => true, 'saml' => true, 'ucomfa' => true],
            'authproc.idp' => [80 => ['class' => 'ucomfa:MfaFilter']],
        ]);
        $this->configureModule();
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
     * @param array<string, mixed> $extra
     */
    protected function configureModule(array $extra = []): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray($extra + [
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
        ]), 'module_ucomfa.php');
    }


    /** From here on, the module cannot connect to its database. */
    protected function takeDatabaseDown(): void
    {
        $this->configureSsp(['database.dsn' => self::UNREACHABLE_DSN]);
    }


    /**
     * @param array<string, mixed> $changes
     */
    protected function configureSsp(array $changes): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray(
            $changes + Configuration::getInstance()->toArray(),
            '[ARRAY]',
            'simplesaml',
        ), 'config.php');
    }


    /**
     * The state of an AuthnRequest, as SimpleSAMLphp builds it.
     *
     * @param list<string> $contexts
     * @return array<string, mixed>
     */
    protected function authnRequest(array $contexts): array
    {
        return [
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
        ];
    }


    /**
     * The SAML response sent by $run, or null if it sends none.
     *
     * @param \Closure(): void $run
     */
    protected function sentBy(Closure $run): ?DOMXPath
    {
        try {
            $run();
        } catch (SamlMessageSent $sent) {
            $document = new DOMDocument();
            $document->loadXML($sent->xml);
            $xpath = new DOMXPath($document);
            $xpath->registerNamespace('samlp', Constants::NS_SAMLP);
            $xpath->registerNamespace('saml', Constants::NS_SAML);

            return $xpath;
        }

        return null;
    }


    /**
     * @phpstan-assert !null $response
     */
    protected function assertError(string $subStatus, ?DOMXPath $response): void
    {
        $this->assertNotNull($response, 'The SP got no answer.');
        $this->assertSame(
            Constants::STATUS_RESPONDER,
            $response->evaluate('string(/samlp:Response/samlp:Status/samlp:StatusCode/@Value)'),
        );
        $this->assertSame(
            $subStatus,
            $response->evaluate('string(/samlp:Response/samlp:Status/samlp:StatusCode/samlp:StatusCode/@Value)'),
        );
        $this->assertSame('_request', $response->evaluate('string(/samlp:Response/@InResponseTo)'));
        $this->assertSame(0.0, $response->evaluate('count(//saml:Assertion)'));
    }
}
