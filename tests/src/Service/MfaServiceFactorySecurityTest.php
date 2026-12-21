<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MailNotifier;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NotifierInterface;
use SimpleSAML\Module\ucomfa\Service\NullNotifier;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

final class MfaServiceFactorySecurityTest extends MfaTestCase
{
    public function testNotifierFollowsTheNotificationsSetting(): void
    {
        $db = Database::getInstance($this->loadSspConfig());

        $off = new MfaServiceFactory(new MfaConfig(notificationsEnabled: false), $db);
        $on = new MfaServiceFactory(new MfaConfig(notificationsEnabled: true), $db);

        $this->assertInstanceOf(NullNotifier::class, $off->notifier);
        $this->assertInstanceOf(MailNotifier::class, $on->notifier);
    }


    public function testInjectedCollaboratorsAreUsed(): void
    {
        $db = Database::getInstance($this->loadSspConfig());
        $notifier = new class implements NotifierInterface {
            public function notify(string $to, string $uid, string $event, ?string $detail = null): void
            {
            }
        };

        $factory = new MfaServiceFactory(new MfaConfig(notificationsEnabled: true), $db, $notifier);
        $factory->repository->saveTotp('alice', 'enc');

        $this->assertSame($notifier, $factory->notifier);
        $this->assertNotNull((new MfaServiceFactory(new MfaConfig(), $db))->repository->getTotp('alice'));
    }


    public function testInjectedDatabaseWinsOverTheConfigurationForTheRepository(): void
    {
        $db = Database::getInstance($this->loadSspConfig());
        (new MfaServiceFactory(new MfaConfig(), $db))->repository->saveTotp('alice', 'enc');

        $factory = new MfaServiceFactory(new MfaConfig(), $db, null, $this->loadSspConfig());

        $this->assertNotNull($factory->repository->getTotp('alice'));
    }
}
