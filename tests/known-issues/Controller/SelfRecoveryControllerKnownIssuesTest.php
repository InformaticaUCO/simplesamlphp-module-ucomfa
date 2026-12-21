<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Module\ucomfa\Controller\SelfRecoveryController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class SelfRecoveryControllerKnownIssuesTest extends MfaTestCase
{
    // B1: SelfRecoveryController.php:222-227 strip_prefix compares only the last segment
    public function testStripPrefixDoesNotMatchDifferentIdentifierSchemesWithSameSuffix(): void
    {
        $sspConfig = $this->loadSspConfig();
        $mfaConfig = new \SimpleSAML\Module\ucomfa\MfaConfig(
            organization: 'Test',
            rpId: 'localhost',
            encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
            selfRecoveryEnabled: true,
            selfRecoveryAuthSources: ['eid'],
            selfRecoveryMatchAttributes: [
                'eid' => ['user' => 'nationalId', 'eid' => 'personId', 'strip_prefix' => true],
            ],
        );
        $services = $this->createServices($mfaConfig, $sspConfig);
        $services->repository->saveTotp('alice', 'enc');
        $session = Session::getSessionFromRequest();

        $eid = $this->createStub(Simple::class);
        $eid->method('getAttributes')->willReturn(['personId' => ['urn:es:DNI:12345678A']]);
        $controller = new SelfRecoveryController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => [
                'Attributes' => ['uid' => ['alice'], 'nationalId' => ['urn:fr:CNI:12345678A']],
            ],
            authFactory: static fn (string $src): Simple => $eid,
        );

        $resp = $controller->index(Request::create('/self-recovery', 'POST', [
            'StateId' => 'st',
            'eid' => 'eid',
            'csrf_token' => $services->csrf($session)->token('self_recovery'),
        ]));

        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }
}
