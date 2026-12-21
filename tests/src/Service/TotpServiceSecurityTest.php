<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use DateTimeImmutable;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use RuntimeException;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\TotpService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function base64_decode;
use function base64_encode;
use function random_bytes;
use function sodium_crypto_secretbox;
use function sodium_crypto_secretbox_open;
use function str_repeat;
use function substr;

final class TotpServiceSecurityTest extends MfaTestCase
{
    // Second half of timestep 56666667, so floor() and round()/ceil() disagree
    private const int MID_STEP = 1700000025;

    private const int STEP = 56666667;


    public function testAcceptsOnlyCurrentAndAdjacentTimesteps(): void
    {
        [$service, $secret, $totp] = $this->fixture();

        foreach ([self::STEP - 1, self::STEP, self::STEP + 1] as $step) {
            $this->assertSame(
                $step,
                $service->verifyCode($secret, $totp->at($step * 30), null, self::MID_STEP),
            );
        }
        foreach ([self::STEP - 2, self::STEP + 2, self::STEP + 3] as $step) {
            $this->assertNull($service->verifyCode($secret, $totp->at($step * 30), null, self::MID_STEP));
        }
    }


    public function testWindowFollowsTheFlooredTimestepAtTheEndOfAPeriod(): void
    {
        [$service, $secret, $totp] = $this->fixture();
        $lastSecond = (self::STEP * 30) + 29;

        $this->assertNull($service->verifyCode($secret, $totp->at((self::STEP + 2) * 30), null, $lastSecond));
        $this->assertSame(
            self::STEP - 1,
            $service->verifyCode($secret, $totp->at((self::STEP - 1) * 30), null, $lastSecond),
        );
    }


    public function testReplayOfAnyOlderOrEqualTimestepIsRejected(): void
    {
        [$service, $secret, $totp] = $this->fixture();

        $this->assertNull($service->verifyCode(
            $secret,
            $totp->at(self::STEP * 30),
            self::STEP,
            self::MID_STEP,
        ));
        $this->assertNull($service->verifyCode(
            $secret,
            $totp->at((self::STEP - 1) * 30),
            self::STEP,
            self::MID_STEP,
        ));
        $this->assertSame(
            self::STEP + 1,
            $service->verifyCode($secret, $totp->at((self::STEP + 1) * 30), self::STEP, self::MID_STEP),
        );
    }


    public function testCodeOfAnotherSecretIsRejected(): void
    {
        [$service, $secret] = $this->fixture();
        $other = $service->generateSecret();
        $otherCode = TOTP::createFromSecret($other)->at(self::MID_STEP);

        $this->assertNotSame($secret, $other);
        $this->assertNull($service->verifyCode($secret, $otherCode, null, self::MID_STEP));
    }


    public function testCodeMustBeExactlySixDigitsAfterRemovingWhitespace(): void
    {
        [$service, $secret, $totp] = $this->fixture();
        $code = $totp->at(self::MID_STEP);

        $this->assertSame(self::STEP, $service->verifyCode($secret, ' ' . $code, null, self::MID_STEP));
        $this->assertSame(
            self::STEP,
            $service->verifyCode($secret, substr($code, 0, 3) . ' ' . substr($code, 3), null, self::MID_STEP),
        );
        $this->assertNull($service->verifyCode($secret, '1' . $code, null, self::MID_STEP));
        $this->assertNull($service->verifyCode($secret, $code . '1', null, self::MID_STEP));
        $this->assertNull($service->verifyCode($secret, substr($code, 1), null, self::MID_STEP));
        $this->assertNull($service->verifyCode($secret, '', null, self::MID_STEP));
        $this->assertNull($service->verifyCode('', $code, null, self::MID_STEP));
    }


    public function testTimestampZeroIsValidAndNegativeTimestampIsRejected(): void
    {
        [$service, $secret, $totp] = $this->fixture();

        $this->assertSame(0, $service->verifyCode($secret, $totp->at(0), null, 0));
        $this->assertNull($service->verifyCode($secret, $totp->at(0), null, -1));
    }


    public function testUsesInjectedClockWhenNoTimestampIsGiven(): void
    {
        $clock = new class (self::MID_STEP) implements ClockInterface {
            public function __construct(private readonly int $ts)
            {
            }


            public function now(): DateTimeImmutable
            {
                return (new DateTimeImmutable())->setTimestamp($this->ts);
            }
        };
        $service = new TotpService($this->defaultMfaConfig(), $clock);
        $secret = $service->generateSecret();
        $code = TOTP::createFromSecret($secret)->at(self::MID_STEP);

        $this->assertSame(self::STEP, $service->verifyCode($secret, $code));
        $this->assertNull($service->verifyCode($secret, TOTP::createFromSecret($secret)->at(self::MID_STEP - 300)));
    }


    public function testProvisioningUriRequiresSecretAndAccountAndCarriesLabelAndIssuer(): void
    {
        [$service, $secret] = $this->fixture();

        $uri = $service->getProvisioningUri($secret, 'alice@example.org', 'Custom IdP');
        $this->assertStringContainsString('alice%40example.org', $uri);
        $this->assertStringContainsString('issuer=Custom%20IdP', $uri);
        $this->assertStringContainsString('secret=' . $secret, $uri);

        foreach ([['', 'alice'], [$secret, '']] as [$s, $uid]) {
            try {
                $service->getProvisioningUri($s, $uid);
                $this->fail('Expected RuntimeException');
            } catch (RuntimeException $e) {
                $this->assertStringContainsString('must not be empty', $e->getMessage());
            }
        }
    }


    public function testMalformedEncryptedPayloadsAreRejectedBeforeDecryption(): void
    {
        [$service] = $this->fixture();
        $payloads = [
            'not base64 !!',
            '',
            base64_encode('abc'),
            base64_encode(str_repeat('a', 28)),
            base64_encode(str_repeat('a', SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES)),
        ];

        foreach ($payloads as $payload) {
            try {
                $service->decryptSecret($payload);
                $this->fail('Expected RuntimeException');
            } catch (RuntimeException $e) {
                $this->assertSame('Invalid encrypted TOTP secret payload', $e->getMessage());
            }
        }
    }


    public function testEncryptionUsesFreshIvAndWrongKeyCannotDecrypt(): void
    {
        [$service, $secret] = $this->fixture();

        $this->assertNotSame($service->encryptSecret($secret), $service->encryptSecret($secret));

        $sameKey = new TotpService($this->defaultMfaConfig());
        $encrypted = $service->encryptSecret($secret);
        $this->assertSame($secret, $sameKey->decryptSecret($encrypted));

        $config = new MfaConfig(
            rpId: 'localhost',
            encryptionKey: base64_encode(str_repeat('k', 32)),
        );
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Failed to decrypt');
        (new TotpService($config))->decryptSecret($encrypted);
    }


    public function testSecretIsASecretboxWithItsRandomNonceInFront(): void
    {
        [$service, $secret] = $this->fixture();
        $key = $this->defaultMfaConfig()->decodeEncryptionKey();

        $raw = base64_decode($service->encryptSecret($secret), true);
        $this->assertIsString($raw);
        $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $box = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $this->assertSame($secret, sodium_crypto_secretbox_open($box, $nonce, $key));

        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $encrypted = base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $key));
        $this->assertSame($secret, $service->decryptSecret($encrypted));
    }


    /**
     * @return array{0: \SimpleSAML\Module\ucomfa\Service\TotpService, 1: non-empty-string, 2: \OTPHP\TOTP}
     */
    private function fixture(): array
    {
        $service = new TotpService($this->defaultMfaConfig());
        $secret = $service->generateSecret();

        return [$service, $secret, TOTP::createFromSecret($secret)];
    }
}
