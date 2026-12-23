<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use DateTimeImmutable;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use RuntimeException;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\TotpService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function substr_replace;

final class TotpServiceTest extends MfaTestCase
{
    public function testEncryptDecryptRoundTripAndTamperDetection(): void
    {
        $service = new TotpService($this->defaultMfaConfig());
        $secret = $service->generateSecret();

        $encrypted = $service->encryptSecret($secret);
        $this->assertNotSame($secret, $encrypted);
        $this->assertSame($secret, $service->decryptSecret($encrypted));

        $tampered = substr_replace($encrypted, $encrypted[0] === 'A' ? 'B' : 'A', 0, 1);
        $this->expectException(RuntimeException::class);
        $service->decryptSecret($tampered);
    }


    public function testVerifyCodeAndAntiReplayProtection(): void
    {
        $timestamp = 1700000010;
        $clock = $this->createStub(ClockInterface::class);
        $clock->method('now')->willReturn(new DateTimeImmutable('@' . $timestamp));
        $service = new TotpService($this->defaultMfaConfig(), $clock);
        $secret = $service->generateSecret();
        $totp = TOTP::createFromSecret($secret);
        $code = $totp->at($timestamp);

        $step = $service->verifyCode($secret, $code);
        $this->assertNotNull($step);

        // Same timestep must be rejected (anti-replay)
        $this->assertNull($service->verifyCode($secret, $code, $step));

        // Previous timestep is rejected once newer timestep is recorded
        $prevCode = $totp->at($timestamp - 30);
        $this->assertNull($service->verifyCode($secret, $prevCode, $step));

        // Next timestep succeeds
        $nextCode = $totp->at($timestamp + 30);
        $nextStep = $service->verifyCode($secret, $nextCode, $step);
        $this->assertSame($step + 1, $nextStep);
    }


    public function testQrSvgAndProvisioningUri(): void
    {
        $service = new TotpService($this->defaultMfaConfig());
        $secret = $service->generateSecret();
        $uri = $service->getProvisioningUri($secret, 'alice');
        $svg = $service->renderQrCodeSvg($uri);

        $this->assertStringStartsWith('otpauth://totp/', $uri);
        $this->assertStringContainsString('Test%20University', $uri);
        $this->assertStringContainsString('<svg', $svg);
    }


    public function testProvisioningUriUsesCustomTotpIssuer(): void
    {
        $config = MfaConfig::fromConfiguration(Configuration::loadFromArray([
            'organization' => 'Example Organization',
            'encryption_key' => self::ENCRYPTION_KEY,
            'totp' => [
                'issuer' => 'Example IdP',
            ],
        ]));
        $service = new TotpService($config);
        $secret = $service->generateSecret();
        $uri = $service->getProvisioningUri($secret, 'alice');

        $this->assertStringContainsString('Example%20IdP', $uri);
        $this->assertStringNotContainsString('Example%20Organization', $uri);
    }
}
