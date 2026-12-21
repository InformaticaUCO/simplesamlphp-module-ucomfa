<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use OTPHP\InternalClock;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use RuntimeException;
use SimpleSAML\Module\ucomfa\MfaConfig;

use function base64_decode;
use function base64_encode;
use function floor;
use function hash_equals;
use function preg_match;
use function preg_replace;
use function random_bytes;
use function sodium_crypto_secretbox;
use function sodium_crypto_secretbox_open;
use function strlen;
use function substr;

/**
 * TOTP provisioning, QR generation, secret encryption with sodium secretbox, and anti-replay verification.
 */
final class TotpService
{
    private const int PERIOD = 30;


    private readonly ClockInterface $clock;


    public function __construct(
        private readonly MfaConfig $config,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new InternalClock();
    }


    /**
     * @return non-empty-string
     */
    public function generateSecret(): string
    {
        return TOTP::generate($this->clock)->getSecret();
    }


    public function getProvisioningUri(string $secret, string $uid, ?string $issuer = null): string
    {
        if ($secret === '' || $uid === '') {
            throw new RuntimeException('TOTP secret and uid must not be empty');
        }
        $defaultIssuer = $this->config->totpIssuer !== ''
            ? $this->config->totpIssuer
            : $this->config->organization;
        $resolvedIssuer = $issuer ?? $defaultIssuer;
        if ($resolvedIssuer === '') {
            $resolvedIssuer = 'SimpleSAMLphp';
        }

        $totp = TOTP::createFromSecret($secret, $this->clock);
        $totp->setLabel($uid);
        $totp->setIssuer($resolvedIssuer);

        return $totp->getProvisioningUri();
    }


    public function renderQrCodeSvg(string $provisioningUri, int $size = 220): string
    {
        $renderer = new ImageRenderer(
            new RendererStyle($size, 2),
            new SvgImageBackEnd(),
        );
        $writer = new Writer($renderer);

        return $writer->writeString($provisioningUri);
    }


    public function encryptSecret(string $secret): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $this->config->decodeEncryptionKey()));
    }


    public function decryptSecret(string $encrypted): string
    {
        $key = $this->config->decodeEncryptionKey();
        $raw = base64_decode($encrypted, true);
        if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw new RuntimeException('Invalid encrypted TOTP secret payload');
        }

        $plaintext = sodium_crypto_secretbox_open(
            substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            $key,
        );
        if ($plaintext === false) {
            throw new RuntimeException('Failed to decrypt TOTP secret (invalid key or tampered ciphertext)');
        }

        return $plaintext;
    }


    /**
     * Verifies a 6-digit TOTP code with +-1 period leeway and strict anti-replay check.
     *
     * @return int|null The matched timestep if valid and newer than $lastTimestep; null otherwise.
     */
    public function verifyCode(
        string $secret,
        string $code,
        ?int $lastTimestep = null,
        ?int $timestamp = null,
    ): ?int {
        if ($secret === '') {
            return null;
        }
        $normalized = preg_replace('/\s+/', '', $code) ?? '';
        if (preg_match('/^\d{6}$/', $normalized) !== 1) {
            return null;
        }

        $now = $timestamp ?? $this->clock->now()->getTimestamp();
        if ($now < 0) {
            return null;
        }

        $totp = TOTP::createFromSecret($secret, $this->clock);
        $currentStep = (int) floor($now / self::PERIOD);

        foreach ([0, -1, 1] as $offset) {
            $step = $currentStep + $offset;
            if ($step < 0) {
                continue;
            }
            $candidateTime = $step * self::PERIOD;
            if (hash_equals($totp->at($candidateTime), $normalized)) {
                if ($lastTimestep !== null && $step <= $lastTimestep) {
                    return null;
                }
                return $step;
            }
        }

        return null;
    }
}
