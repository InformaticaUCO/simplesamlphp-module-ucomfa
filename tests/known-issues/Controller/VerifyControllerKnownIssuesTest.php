<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class VerifyControllerKnownIssuesTest extends MfaTestCase
{
    // M1: VerifyController.php:102-108 resumes on the session flag even if the request demands ForceAuthn
    public function testForceAuthnStateShowsChallengeEvenWhenSessionIsAlreadyVerified(): void
    {
        $sspConfig = $this->loadSspConfig();
        $services = $this->createServices(sspConfig: $sspConfig);
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($services->totp->generateSecret()));
        $session = Session::getSessionFromRequest();
        $session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        $resumed = false;

        $controller = new VerifyController(
            sspConfig: $sspConfig,
            services: $services,
            session: $session,
            stateLoader: static fn (string $id): array => [
                'Attributes' => ['uid' => ['alice']],
                'ForceAuthn' => true,
            ],
            resumeHandler: static function (array $s) use (&$resumed): Response {
                $resumed = true;

                return new Response('RESUMED');
            },
        );

        $resp = $controller->index(new Request(query: ['StateId' => 'st']));

        $this->assertFalse($resumed);
        $this->assertInstanceOf(Template::class, $resp);
    }
}
