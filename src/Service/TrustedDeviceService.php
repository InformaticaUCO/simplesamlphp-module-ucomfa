<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use DateTimeImmutable;
use DateTimeZone;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;

use function bin2hex;
use function hash;
use function is_string;
use function mb_substr;
use function random_bytes;
use function str_contains;
use function str_starts_with;
use function time;

/**
 * Manages "Remember this device" HttpOnly cookies backed by rotated SHA-256 token hashes.
 */
final class TrustedDeviceService
{
    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
    ) {
    }


    public function issueDeviceCookie(string $uid, Request $request, MfaMethod $verified, ?int $now = null): ?Cookie
    {
        if (!$this->config->trustedDeviceEnabled) {
            return null;
        }

        $current = $now ?? time();
        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $expiresAt = $current + ($this->config->trustedDeviceLifetimeDays * 86400);

        $label = self::summarizeUserAgent($request->headers->get('User-Agent'));
        $this->repository->insertTrustedDevice(
            uid: $uid,
            tokenHash: $tokenHash,
            deviceLabel: $label,
            ipAddress: $request->getClientIp(),
            expiresAtTimestamp: $expiresAt,
            method: $verified,
            now: $current,
        );
        $this->repository->audit($uid, $uid, 'trusted_device_added', $label, $request->getClientIp(), $current);

        return $this->buildCookie($token, $expiresAt, $request->isSecure());
    }


    /**
     * Validates the incoming cookie for $uid and rotates the token on success, keeping the original expiry.
     * Refuses a device remembered before $passwordChangedAt or with a method that is not in $allowed, and also any
     * device if $uid has no Passkey or TOTP in $allowed.
     */
    public function validateAndRotate(
        string $uid,
        Request $request,
        AllowedMethods $allowed,
        ?int $now = null,
        ?int $passwordChangedAt = null,
    ): ?Cookie {
        if (!$this->config->trustedDeviceEnabled) {
            return null;
        }

        // all(): InputBag::get() throws on a non-scalar value
        $rawCookie = $request->cookies->all()[$this->config->trustedDeviceCookieName] ?? null;
        if (!is_string($rawCookie) || $rawCookie === '') {
            return null;
        }

        $current = $now ?? time();
        $tokenHash = hash('sha256', $rawCookie);
        $record = $this->repository->findValidTrustedDevice($uid, $tokenHash, $current);
        if (
            $record === null
            || !$allowed->allowsValue($record->method)
            || !$this->repository->hasMethod($uid, $allowed)
        ) {
            return null;
        }
        if ($passwordChangedAt !== null && $passwordChangedAt > self::timestamp($record->createdAt)) {
            return null;
        }

        $newToken = bin2hex(random_bytes(32));
        $newHash = hash('sha256', $newToken);

        $this->repository->rotateTrustedDeviceToken(
            id: $record->id,
            newTokenHash: $newHash,
            ipAddress: $request->getClientIp(),
            now: $current,
        );

        $expiresAt = self::timestamp($record->expiresAt);

        return $this->buildCookie($newToken, $expiresAt, $request->isSecure());
    }


    public function clearCookie(Request $request): Cookie
    {
        return $this->buildCookie('', 1, $request->isSecure());
    }


    public static function summarizeUserAgent(?string $userAgent): ?string
    {
        if ($userAgent === null || $userAgent === '') {
            return null;
        }

        $browser = match (true) {
            str_contains($userAgent, 'Edg/') => 'Edge',
            str_contains($userAgent, 'Chrome/') => 'Chrome',
            str_contains($userAgent, 'Firefox/') => 'Firefox',
            str_contains($userAgent, 'Safari/') => 'Safari',
            default => mb_substr($userAgent, 0, 40),
        };

        $os = match (true) {
            str_contains($userAgent, 'iPhone') || str_contains($userAgent, 'iPad') => 'iOS',
            str_contains($userAgent, 'Android') => 'Android',
            str_contains($userAgent, 'Mac OS X') => 'macOS',
            str_contains($userAgent, 'Windows') => 'Windows',
            str_contains($userAgent, 'Linux') => 'Linux',
            default => '',
        };

        $summary = $os !== '' ? $browser . ' on ' . $os : $browser;
        if (str_starts_with($summary, 'Mozilla/')) {
            return mb_substr($userAgent, 0, 120);
        }

        return mb_substr($summary, 0, 160);
    }


    private static function timestamp(string $utc): int
    {
        return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->getTimestamp();
    }


    private function buildCookie(string $value, int $expiresAt, bool $secure): Cookie
    {
        return Cookie::create(
            name: $this->config->trustedDeviceCookieName,
            value: $value,
            expire: $expiresAt,
            path: '/',
            secure: $secure,
            httpOnly: true,
            sameSite: Cookie::SAMESITE_LAX,
        );
    }
}
