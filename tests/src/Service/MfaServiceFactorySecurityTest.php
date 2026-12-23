<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Database;
use SimpleSAML\Logger;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NotifierInterface;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function count;
use function password_needs_rehash;
use function preg_grep;

final class MfaServiceFactorySecurityTest extends MfaTestCase
{
    public function testNothingIsMailedWithNotificationsDisabled(): void
    {
        $db = Database::getInstance($this->loadSspConfig());
        Logger::setCaptureLog();
        $attempts = [];

        foreach (['off' => false, 'on' => true] as $key => $enabled) {
            // The invalid sender makes any attempt fail and be logged before a message can leave.
            $config = $this->config($enabled);
            Logger::clearCapturedLog();
            (new MfaServiceFactory($config, $db))->notifier->notify('alice@example.org', 'alice', 'totp_enabled');
            $attempts[$key] = count(preg_grep('/failed to send notification email/', Logger::getCapturedLog()) ?: []);
        }
        Logger::setCaptureLog(false);
        Logger::clearCapturedLog();

        $this->assertSame(['off' => 0, 'on' => 1], $attempts);
    }


    public function testInjectedCollaboratorsAreUsed(): void
    {
        $db = Database::getInstance($this->loadSspConfig());
        $notifier = new class implements NotifierInterface {
            public function notify(string $to, string $uid, string $event, ?string $detail = null): void
            {
            }
        };

        $factory = new MfaServiceFactory($this->config(true), $db, $notifier, hasher: self::fastHasher());
        $factory->repository->saveTotp('alice', 'enc');
        $factory->recoveryCodes->generateForUser('alice', 1);

        $this->assertSame($notifier, $factory->notifier);
        foreach ($factory->repository->listRecoveryCodes('alice') as $hash) {
            $this->assertIsString($hash);
            $this->assertStringStartsWith('$2y$04$', $hash);
        }
        $this->assertNotNull((new MfaServiceFactory($this->config(), $db))->repository->getTotp('alice'));
    }


    public function testInjectedDatabaseWinsOverTheConfigurationForTheRepository(): void
    {
        $db = Database::getInstance($this->loadSspConfig());
        (new MfaServiceFactory($this->config(), $db))->repository->saveTotp('alice', 'enc');

        $factory = new MfaServiceFactory($this->config(), $db, null, $this->loadSspConfig());

        $this->assertNotNull($factory->repository->getTotp('alice'));
    }


    public function testRecoveryCodesAreHashedWithTheDefaultsOfPhp(): void
    {
        $factory = new MfaServiceFactory($this->config(), Database::getInstance($this->loadSspConfig()));
        $factory->recoveryCodes->generateForUser('alice', 1);

        $hashes = $factory->repository->listRecoveryCodes('alice');
        $this->assertCount(1, $hashes);
        foreach ($hashes as $hash) {
            $this->assertIsString($hash);
            $this->assertFalse(password_needs_rehash($hash, PASSWORD_DEFAULT));
        }
    }


    private function config(bool $notificationsEnabled = false): MfaConfig
    {
        return new MfaConfig(
            rpId: 'localhost',
            allowedOrigins: ['http://localhost'],
            encryptionKey: self::ENCRYPTION_KEY,
            notificationsEnabled: $notificationsEnabled,
            notificationsFrom: 'invalid',
        );
    }
}
