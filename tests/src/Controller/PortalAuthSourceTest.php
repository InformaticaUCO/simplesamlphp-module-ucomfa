<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use ReflectionProperty;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NullNotifier;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

use function base64_encode;

/** M4: the portal must log in through this IdP, with the MFA filter in front, never with a first-factor source. */
final class PortalAuthSourceTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->configurePortalAuthSource();
        $this->session = Session::getSessionFromRequest();
    }


    public function testPortalRefusesAFirstFactorAuthSource(): void
    {
        $this->authenticate('idp-userpass');

        $this->expectException(ConfigurationError::class);
        $this->portal('idp-userpass')->index(new Request());
    }


    public function testApiRefusesAFirstFactorAuthSource(): void
    {
        $this->authenticate('idp-userpass');
        $services = $this->services('idp-userpass');

        $this->expectException(ConfigurationError::class);
        (new WebAuthnApiController($services, $this->session))->registerOptions($this->apiRequest($services));
    }


    public function testApiRefusesAnUnknownAuthSource(): void
    {
        $services = $this->services('missing');

        $this->expectException(ConfigurationError::class);
        (new WebAuthnApiController($services, $this->session))->reauthOptions($this->apiRequest($services));
    }


    public function testApiRefusesASamlSpOfAnotherIdp(): void
    {
        $this->configurePortalAuthSource('https://other-idp.example/idp');
        $services = $this->services('default-sp');

        $this->expectException(ConfigurationError::class);
        (new WebAuthnApiController($services, $this->session))->reauthOptions($this->apiRequest($services));
    }


    public function testApiRefusesASamlSpWithDiscovery(): void
    {
        $this->configurePortalAuthSource(null);
        $services = $this->services('default-sp');

        $this->expectException(ConfigurationError::class);
        (new WebAuthnApiController($services, $this->session))->reauthOptions($this->apiRequest($services));
    }


    public function testApiRefusesThePortalWithoutAHostedIdp(): void
    {
        $dir = \sys_get_temp_dir() . '/ucomfa-no-hosted-idp';
        @\mkdir($dir);
        Configuration::setPreLoadedConfig(Configuration::loadFromArray(
            ['metadata.sources' => [['type' => 'flatfile', 'directory' => $dir]]] + $this->sspConfig->toArray(),
            '[ARRAY]',
            'simplesaml',
        ), 'config.php');
        $services = $this->services('default-sp');

        $this->expectException(ConfigurationError::class);
        (new WebAuthnApiController($services, $this->session))->reauthOptions($this->apiRequest($services));
    }


    public function testPortalAcceptsASamlSpAuthSource(): void
    {
        $this->authenticate('default-sp');

        $page = $this->portal('default-sp')->index(new Request());

        $this->assertInstanceOf(Template::class, $page);
        $this->assertSame('alice', $page->data['uid'] ?? null);
    }


    private function authenticate(string $authority): void
    {
        $this->loginSession($this->session, $authority);
        $property = new ReflectionProperty(Session::class, 'authData');
        /** @var array<string, array<string, mixed>> $authData */
        $authData = $property->getValue($this->session);
        $authData[$authority]['Attributes'] = ['uid' => ['alice']];
        $property->setValue($this->session, $authData);
    }


    private function portal(string $authSource): PortalController
    {
        return new PortalController($this->sspConfig, $this->services($authSource), $this->session);
    }


    private function services(string $authSource): MfaServiceFactory
    {
        return new MfaServiceFactory(
            new MfaConfig(
                rpId: 'localhost',
                authSource: $authSource,
                encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
            ),
            Database::getInstance($this->sspConfig),
            new NullNotifier(),
        );
    }


    private function apiRequest(MfaServiceFactory $services): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $services->csrf($this->session)->token('portal'),
        ], content: '{}');
    }
}
