<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function password_hash;
use function str_replace;
use function strtolower;

use const PASSWORD_DEFAULT;

final class RecoveryCodeServiceSecurityTest extends MfaTestCase
{
    public function testGeneratedCodesHaveTheDocumentedFormatAndAreDistinct(): void
    {
        $codes = $this->createServices()->recoveryCodes->generateForUser('alice');

        $this->assertCount(10, $codes);
        $this->assertCount(10, \array_unique($codes));
        foreach ($codes as $code) {
            $this->assertMatchesRegularExpression('/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/', $code);
        }
    }


    public function testRegeneratingInvalidatesThePreviousBatch(): void
    {
        $services = $this->createServices();
        $old = $services->recoveryCodes->generateForUser('alice');
        $new = $services->recoveryCodes->generateForUser('alice');

        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', $old[0]));
        $this->assertSame(10, $services->repository->countRecoveryCodes('alice'));
        $this->assertTrue($services->recoveryCodes->verifyAndConsume('alice', $new[0]));
    }


    public function testCodeOfAnotherUserIsRejectedAndNotConsumed(): void
    {
        $services = $this->createServices();
        $aliceCodes = $services->recoveryCodes->generateForUser('alice');
        $services->recoveryCodes->generateForUser('bob');

        $this->assertFalse($services->recoveryCodes->verifyAndConsume('bob', $aliceCodes[0]));
        $this->assertSame(10, $services->repository->countRecoveryCodes('alice'));
        $this->assertSame(10, $services->repository->countRecoveryCodes('bob'));
        $this->assertTrue($services->recoveryCodes->verifyAndConsume('alice', $aliceCodes[0]));
    }


    public function testConsumedCodeCannotBeReusedEvenWithDifferentFormatting(): void
    {
        $services = $this->createServices();
        $codes = $services->recoveryCodes->generateForUser('alice');
        $loose = strtolower(str_replace('-', ' ', $codes[3]));

        $this->assertTrue($services->recoveryCodes->verifyAndConsume('alice', $loose));
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', $codes[3]));
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', strtolower($codes[3])));
        $this->assertSame(9, $services->repository->countRecoveryCodes('alice'));
    }


    public function testCodesShorterThanSixCharactersAreNeverAccepted(): void
    {
        $services = $this->createServices();
        $services->repository->replaceRecoveryCodes('alice', [
            password_hash('ABCDE', PASSWORD_DEFAULT),
            password_hash('ABC234', PASSWORD_DEFAULT),
        ]);

        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', 'ABCDE'));
        $this->assertSame(2, $services->repository->countRecoveryCodes('alice'));
        $this->assertTrue($services->recoveryCodes->verifyAndConsume('alice', 'ABC-234'));
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', '------'));
        $this->assertFalse($services->recoveryCodes->verifyAndConsume('alice', ''));
    }


    public function testOnlyHashesOfTheCodesArePersisted(): void
    {
        $services = $this->createServices();
        $codes = $services->recoveryCodes->generateForUser('alice');

        $hashes = $services->repository->listRecoveryCodes('alice');
        $this->assertCount(10, $hashes);
        foreach ($hashes as $hash) {
            $this->assertIsString($hash);
            $this->assertNotContains($hash, $codes);
            $this->assertStringStartsWith('$', $hash);
        }
    }
}
