<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use RuntimeException;
use SimpleSAML\Module\ldap\ConnectorInterface;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\Ldap\Entry;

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


    public function testResolvesAttributesFromLdapConnectorAndEmitsRefedsMfa(): void
    {
        $services = $this->createServices();
        $connector = $this->createStub(ConnectorInterface::class);
        $connector->method('search')->willReturn(new Entry('uid=alice,ou=people,dc=example,dc=org', [
            'uid' => ['alice'],
            'mail' => ['alice@example.org'],
        ]));

        $info = ['AuthId' => 'passkey'];
        $cfg = [
            'connection_string' => 'ldaps://ldap.example.org',
            'search.base' => ['ou=people,dc=example,dc=org'],
            'search.attributes' => ['uid'],
            'search.filter' => '(&(objectClass=posixAccount)(!(schacuserstatus=PERM_IdpLogin:off)))',
            'attributes' => ['uid', 'mail'],
        ];
        $source = new Passkey($info, $cfg);
        $source->setTestDoubles(connector: $connector);

        $attrs = $source->resolveUserAttributes('alice');
        $this->assertNotNull($attrs);
        $this->assertSame(['alice@example.org'], $attrs['mail']);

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
            $source->finalizeLogin($state, 'alice', $attrs, $session, $services);
        } catch (RuntimeException $e) {
            $this->assertSame('completed', $e->getMessage());
        }

        $this->assertIsArray($capturedState);
        $this->assertSame(MfaConfig::REFEDS_MFA_CONTEXT, $capturedState['saml:AuthnContextClassRef']);
        $this->assertTrue($capturedState[MfaFilter::STATE_COMPLETED]);
        $this->assertSame('alice', $capturedState[MfaFilter::STATE_PASSKEY_UID] ?? null);
        $this->assertSame('passkey', $session->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        $this->assertTrue($services->reauth($session)->isRecentlyVerified('alice'));
    }
}
