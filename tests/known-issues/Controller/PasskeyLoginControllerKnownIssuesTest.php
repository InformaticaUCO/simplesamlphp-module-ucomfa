<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Configuration;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class PasskeyLoginControllerKnownIssuesTest extends MfaTestCase
{
    // C1: PasskeyLoginController.php:128-146 finalizes a UserPassBase state owned by any authsource (e.g. admin)
    public function testCompleteInlineRejectsStateOfNonPasskeyAuthSource(): void
    {
        $sspConfig = $this->loadSspConfig();
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['admin' => ['uid' => ['admin']]]],
        ], '[ARRAY]', 'simplesaml'), 'authsources.php');

        $controller = new PasskeyLoginController(
            sspConfig: $sspConfig,
            services: $this->createServices(sspConfig: $sspConfig),
            session: Session::getSessionFromRequest(),
            inlineStateLoader: static fn (string $id): array => [
                'core:AuthSource' => 'admin',
                PasskeyLoginController::STATE_VERIFIED_UID => 'admin',
                PasskeyLoginController::STATE_VERIFIED_ATTRS => ['uid' => ['admin']],
            ],
        );

        $this->expectException(BadRequest::class);
        $controller->completeInline(new Request(query: ['AuthState' => 'a']));
    }
}
