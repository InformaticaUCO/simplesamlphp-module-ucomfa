<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use RuntimeException;
use SimpleSAML\Error\Exception;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class PasskeyTest extends MfaTestCase
{
    public function testResolvesStaticUsersAndRedirectsOnAuthenticate(): void
    {
        $this->loadSspConfig();
        $info = ['AuthId' => 'passkey'];
        $cfg = [
            'static_users' => [
                'alice' => [
                    'uid' => ['alice'],
                    'mail' => 'alice@example.org',
                ],
            ],
        ];
        $source = new Passkey($info, $cfg);

        $redirected = null;
        $source->setTestDoubles(redirectHandler: static function (string $url) use (&$redirected): void {
            $redirected = $url;
        });

        $attrs = $source->resolveUserAttributes('alice');
        $this->assertSame(['uid' => ['alice'], 'mail' => ['alice@example.org']], $attrs);
        $this->assertNull($source->resolveUserAttributes('unknown'));

        $state = [];
        $source->authenticate($state);
        $this->assertNotNull($redirected);
        $this->assertStringContainsString('module.php/ucomfa/passkey/login?AuthState=', $redirected);
    }


    public function testStaticUsersAreReindexedAndWrapScalars(): void
    {
        $info = ['AuthId' => 'passkey'];
        $cfg = ['static_users' => ['alice' => [
            0 => 'ignored-numeric-key',
            'uid' => [5 => 'alice', 9 => 'a2'],
            'mail' => 'alice@example.org',
        ]]];
        $source = new Passkey($info, $cfg);

        $this->assertSame(
            ['uid' => ['alice', 'a2'], 'mail' => ['alice@example.org']],
            $source->resolveUserAttributes('alice'),
        );
    }


    public function testEmptyStaticUsersRefuseEverybody(): void
    {
        $info = ['AuthId' => 'passkey'];
        $cfg = ['static_users' => []];

        $this->assertNull((new Passkey($info, $cfg))->resolveUserAttributes('alice'));
    }


    public function testFinalizeLoginEmitsRefedsMfa(): void
    {
        $services = $this->createServices();
        $info = ['AuthId' => 'passkey'];
        $cfg = ['static_users' => []];
        $source = new Passkey($info, $cfg);

        /** @var array<string, mixed>|null $capturedState */
        $capturedState = null;
        $state = [
            MultiAuth::AUTHID => 'multi',
            'LoginCompletedHandler' => static function (array $completed) use (&$capturedState): void {
                $capturedState = $completed;
                throw new RuntimeException('completed');
            },
        ];
        $session = Session::getSessionFromRequest();
        $session->setData(MultiAuth::SESSION_SOURCE, 'multi', 'userpass');
        try {
            $source->finalizeLogin($state, 'alice', ['uid' => ['alice']], $session, $services);
        } catch (RuntimeException $e) {
            $this->assertSame('completed', $e->getMessage());
        }

        $this->assertIsArray($capturedState);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $capturedState['saml:AuthnContextClassRef']);
        $this->assertTrue($capturedState[MfaFilter::STATE_COMPLETED]);
        $this->assertSame('alice', $capturedState[MfaFilter::STATE_PASSKEY_UID] ?? null);
        $this->assertSame('passkey', $session->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        $this->assertTrue($services->reauth($session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    public function testAStateWithoutItsPasskeySourceIsRefused(): void
    {
        $this->expectException(Exception::class);
        $this->expectExceptionMessage('Invalid Passkey AuthSource');
        Passkey::ofState([]);
    }
}
