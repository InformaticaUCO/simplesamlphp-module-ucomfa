<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\PortalMethodsService;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function array_keys;

final class PortalMethodsServiceTest extends MfaTestCase
{
    private const string TYPE = 'ucomfa:allowed_methods';

    private const array RESTRICTED = [
        'restrict' => [['attributes' => ['role' => ['admin']], 'allowed' => ['passkey', 'recovery_codes']]],
    ];


    private Configuration $sspConfig;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session);
    }


    public function testItKeepsTheMethodsOfEachUserWithinTheCurrentGlobalList(): void
    {
        $service = $this->service(self::RESTRICTED);
        $service->record($this->state(['role' => ['admin']]), 'alice');
        $service->record($this->state([]), 'bob');

        $this->assertSame(['passkey', 'recovery_codes'], $service->find('alice')?->values());
        $this->assertSame(['passkey', 'totp', 'recovery_codes'], $service->find('bob')?->values());

        $changed = $this->service(['allowed' => ['passkey']]);
        $this->assertSame(['passkey'], $changed->find('alice')?->values());
        $this->assertSame([], $this->service(['allowed' => ['totp']])->find('alice')?->values());
    }


    public function testWithoutARecordOnlyTheGlobalListIsKnown(): void
    {
        $this->assertSame(['totp'], $this->service(['allowed' => ['totp']])->find('alice')?->values());
        $this->assertNull($this->service(self::RESTRICTED)->find('alice'));

        $this->session->setData(self::TYPE, 'alice', 'passkey');
        $this->assertNull($this->service(self::RESTRICTED)->find('alice'));
    }


    public function testClearOnlyForgetsTheGivenUserAndLogoutEveryone(): void
    {
        $service = $this->service(self::RESTRICTED);
        foreach (['alice', 'bob', '123'] as $uid) {
            $service->record($this->state([]), $uid);
        }
        $this->session->setData('ucomfa:other', 'alice', 'kept');

        $service->clear('alice');
        $this->assertSame(['bob', 123], array_keys($this->session->getDataOfType(self::TYPE)));

        $this->session->doLogout(self::IDP_AUTH);
        $this->assertSame([], $this->session->getDataOfType(self::TYPE));
        $this->assertSame('kept', $this->session->getData('ucomfa:other', 'alice'));
    }


    public function testTheLogoutHandlersAreRegisteredOncePerAuthentication(): void
    {
        $service = $this->service(self::RESTRICTED);
        $marks = $this->createServices()->sessionMark($this->session);
        $record = function () use ($service, $marks): void {
            foreach (['alice', 'bob', 'alice'] as $uid) {
                $service->record($this->state([]), $uid);
                $marks->record($this->state([]), $uid, null);
            }
        };
        $record();
        $this->assertCount(2, (array) $this->session->getAuthData(self::IDP_AUTH, 'LogoutHandlers'));

        $this->loginSession($this->session, self::IDP_AUTH);
        $this->assertNull($this->session->getData(self::TYPE, 'alice'));
        $record();
        $this->session->doLogout(self::IDP_AUTH);

        $this->assertSame([], $this->session->getDataOfType(self::TYPE));
        $this->assertSame([], $this->session->getDataOfType(MfaFilter::SESSION_MFA_TYPE));
    }


    public function testALoginThatIsNotInTheSessionIsRecordedToo(): void
    {
        $service = $this->service(self::RESTRICTED);

        foreach ([[], ['Source' => 'x'], ['Source' => ['auth' => 1]], ['Source' => ['auth' => 'gone']]] as $state) {
            $this->session->deleteData(self::TYPE, 'alice');
            $service->record($state, 'alice');
            $this->assertNotNull($service->find('alice'));
        }
    }


    public function testALoginPausedBeforeAnotherWithPasswordIsRecordedAsPasswordless(): void
    {
        $service = $this->service([]);

        $service->record([Passkey::PASSWORDLESS => true] + $this->state([]), 'alice');
        $this->assertNull($service->find('alice'));

        $service->record($this->state([]), 'alice');
        $this->assertNotNull($service->find('alice'));
    }


    /**
     * @param array<string, mixed> $methods
     */
    private function service(array $methods): PortalMethodsService
    {
        $config = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'methods' => $methods,
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
        ]));

        return $this->createServices($config, $this->sspConfig)->portalMethods($this->session);
    }


    /**
     * @param array<string, list<string>> $attributes
     * @return array<string, mixed>
     */
    private function state(array $attributes): array
    {
        return ['Source' => ['auth' => self::IDP_AUTH], 'Attributes' => $attributes];
    }
}
