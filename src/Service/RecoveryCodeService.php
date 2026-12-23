<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

use function is_string;
use function preg_replace;
use function random_int;
use function strlen;
use function strtoupper;
use function substr;

/**
 * Generates and verifies single-use recovery codes (10 codes per batch).
 */
final class RecoveryCodeService
{
    public const int DEFAULT_COUNT = 10;

    // Excludes ambiguous characters (0, O, 1, I, L)
    private const string ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';


    public function __construct(
        private readonly MfaRepository $repository,
        private readonly PasswordHasherInterface $hasher,
    ) {
    }


    /**
     * Generates a fresh batch of 10 single-use recovery codes, replacing any previous batch.
     *
     * @return list<string> Plaintext recovery codes (shown once to the user).
     */
    public function generateForUser(string $uid, int $count = self::DEFAULT_COUNT, ?int $now = null): array
    {
        $plainCodes = [];
        $hashes = [];

        for ($i = 0; $i < $count; $i++) {
            $code = $this->randomCode();
            $plainCodes[] = $code;
            $hashes[] = $this->hasher->hash($this->normalize($code));
        }

        $this->repository->replaceRecoveryCodes($uid, $hashes, $now);

        return $plainCodes;
    }


    /**
     * Ensures the user has recovery codes when enrolling their first MFA method.
     *
     * @return list<string>|null Newly generated codes, or null if there were some already or they are not in $allowed.
     */
    public function ensureOnFirstMethod(string $uid, AllowedMethods $allowed, ?int $now = null): ?array
    {
        if (!$allowed->allows(MfaMethod::RecoveryCodes) || $this->repository->countRecoveryCodes($uid) > 0) {
            return null;
        }

        return $this->generateForUser($uid, self::DEFAULT_COUNT, $now);
    }


    public function verifyAndConsume(string $uid, string $inputCode): bool
    {
        $normalized = $this->normalize($inputCode);
        if (strlen($normalized) < 6) {
            return false;
        }

        foreach ($this->repository->listRecoveryCodes($uid) as $id => $hash) {
            if (is_string($hash) && $this->hasher->verify($hash, $normalized)) {
                return $this->repository->consumeRecoveryCode((int) $id);
            }
        }

        return false;
    }


    private function normalize(string $code): string
    {
        $cleaned = preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '';

        return strtoupper($cleaned);
    }


    private function randomCode(): string
    {
        $max = strlen(self::ALPHABET) - 1;
        $raw = '';
        for ($i = 0; $i < 8; $i++) {
            $raw .= self::ALPHABET[random_int(0, $max)];
        }

        return substr($raw, 0, 4) . '-' . substr($raw, 4, 4);
    }
}
