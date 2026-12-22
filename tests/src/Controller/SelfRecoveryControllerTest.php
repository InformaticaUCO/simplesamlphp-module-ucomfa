<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Controller\SelfRecoveryController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function preg_match;

final class SelfRecoveryControllerTest extends MfaTestCase
{
    public function testSelfRecoveryRevokesWhenMatchAttributeMatches(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = $this->defaultMfaConfig(
            selfRecoveryEnabled: true,
            selfRecoveryAuthSources: ['eid-recovery'],
        );
        $services = $this->createServices($mfaConfig, $sspConfig);
        $services->repository->saveTotp('alice', 'enc');

        $state = [
            'Attributes' => [
                'uid' => ['alice'],
                'schacPersonalUniqueID' => ['urn:schac:personalUniqueID:es:DNI:11111111A'],
            ],
        ];
        $eidAuth = $this->createStub(Simple::class);
        $eidAuth->method('getAttributes')->willReturn([
            'schacPersonalUniqueID' => ['urn:schac:personalUniqueID:es:DNI:11111111a'],
        ]);

        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            authFactory: static fn (string $src): Simple => $eidAuth,
        );

        $resp = $controller->index(new Request(query: [
            'StateId' => 'st1',
            'eid' => 'eid-recovery',
        ]));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        $this->assertStringContainsString('Revoke my MFA', $html);
        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m);
        $token = $m[1] ?? self::fail('Missing CSRF token');

        $resp = $controller->index(Request::create('/self-recovery', 'POST', [
            'csrf_token' => $token,
            'StateId' => 'st1',
            'eid' => 'eid-recovery',
        ]));
        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
    }


    public function testSelfRecoveryBlocksWhenMatchAttributeMismatches(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = $this->defaultMfaConfig(
            selfRecoveryEnabled: true,
            selfRecoveryAuthSources: ['eid-recovery'],
        );
        $services = $this->createServices($mfaConfig, $sspConfig);
        $services->repository->saveTotp('alice', 'enc');

        $state = [
            'Attributes' => [
                'uid' => ['alice'],
                'schacPersonalUniqueID' => ['11111111A'],
            ],
        ];
        $eidAuth = $this->createStub(Simple::class);
        $eidAuth->method('getAttributes')->willReturn([
            'schacPersonalUniqueID' => ['99999999Z'],
        ]);

        $session = Session::getSessionFromRequest();
        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => $state,
            authFactory: static fn (string $src): Simple => $eidAuth,
        );

        $resp = $controller->index(new Request(query: [
            'StateId' => 'st1',
            'eid' => 'eid-recovery',
        ]));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        $this->assertStringNotContainsString('Revoke my MFA', $html);

        $token = $services->csrf($session)->token('self_recovery');

        $resp = $controller->index(Request::create('/self-recovery', 'POST', [
            'csrf_token' => $token,
            'StateId' => 'st1',
            'eid' => 'eid-recovery',
        ]));
        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    public function testAutoRedirectsWhenSingleEidProviderConfigured(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = $this->defaultMfaConfig(
            selfRecoveryEnabled: true,
            selfRecoveryAuthSources: ['eid-cert'],
        );
        $services = $this->createServices($mfaConfig, $sspConfig);

        $state = [
            'Attributes' => [
                'uid' => ['alice'],
                'schacPersonalUniqueID' => ['11111111A'],
            ],
        ];
        $eidAuth = $this->createStub(Simple::class);

        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            authFactory: static fn (string $src): Simple => $eidAuth,
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st1']));
        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $location = $resp->headers->get('Location') ?? '';
        $this->assertStringContainsString('ucomfa/self-recovery', $location);
        $this->assertStringContainsString('StateId=st1', $location);
        $this->assertStringContainsString('eid=eid-cert', $location);
    }


    public function testRendersCustomLabelsForMultipleEidProviders(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = $this->defaultMfaConfig(
            selfRecoveryEnabled: true,
            selfRecoveryAuthSources: ['eid-cert', 'eid-sso'],
            selfRecoveryLabels: [
                'eid-cert' => 'Digital Certificate',
                'eid-sso' => 'National eID',
            ],
        );
        $services = $this->createServices($mfaConfig, $sspConfig);

        $state = [
            'Attributes' => [
                'uid' => ['alice'],
                'schacPersonalUniqueID' => ['11111111A'],
            ],
        ];
        $eidAuth = $this->createStub(Simple::class);

        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            authFactory: static fn (string $src): Simple => $eidAuth,
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st1']));
        $this->assertInstanceOf(Template::class, $resp);
        $html = $resp->getContents();
        $this->assertStringContainsString('Verify with Digital Certificate', $html);
        $this->assertStringContainsString('Verify with National eID', $html);
    }


    public function testSelfRecoverySupportsPerSourceMatchAttributesAndStripPrefix(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'organization' => 'Example University',
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'self_recovery' => [
                'enabled' => true,
                'auth_sources' => ['eid-cert', 'national-eid'],
                'match_attribute' => 'schacPersonalUniqueID',
                'match_attributes' => [
                    'eid-cert' => 'uid',
                    'national-eid' => [
                        'user' => 'nationalId',
                        'eid' => 'http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier',
                        'strip_prefix' => true,
                    ],
                ],
            ],
        ]));
        $services = $this->createServices($mfaConfig, $sspConfig);
        $services->repository->saveTotp('alice', 'enc');

        $state = [
            'Attributes' => [
                'uid' => ['alice'],
                'nationalId' => ['12345678A'],
            ],
        ];
        $certAuth = $this->createStub(Simple::class);
        $certAuth->method('getAttributes')->willReturn([
            'uid' => ['ALICE'],
        ]);
        $eidAuth = $this->createStub(Simple::class);
        $eidAuth->method('getAttributes')->willReturn([
            'http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier' => ['ES/ES/12345678a'],
        ]);

        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: Session::getSessionFromRequest(),
            stateLoader: static fn (string $id): array => $state,
            authFactory: static fn (string $src): Simple => $src === 'eid-cert' ? $certAuth : $eidAuth,
        );

        // Simple per-source match ('eid-cert' => 'uid')
        $respCert = $controller->index(new Request(query: [
            'StateId' => 'st1',
            'eid' => 'eid-cert',
        ]));
        $this->assertInstanceOf(Template::class, $respCert);
        $this->assertStringContainsString('Revoke my MFA', $respCert->getContents());

        // Mapped attributes with prefix stripping ('national-eid')
        $respEid = $controller->index(new Request(query: [
            'StateId' => 'st1',
            'eid' => 'national-eid',
        ]));
        $this->assertInstanceOf(Template::class, $respEid);
        $html = $respEid->getContents();
        $this->assertStringContainsString('Revoke my MFA', $html);

        preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m);
        $token = $m[1] ?? self::fail('Missing CSRF token');

        $postResp = $controller->index(Request::create('/self-recovery', 'POST', [
            'csrf_token' => $token,
            'StateId' => 'st1',
            'eid' => 'national-eid',
        ]));
        $this->assertSame(Response::HTTP_FOUND, $postResp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
    }
}
