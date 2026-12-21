<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use ParagonIE\ConstantTime\Base64UrlSafe;

use function hash;
use function is_string;
use function json_encode;
use function pack;
use function str_repeat;
use function strlen;

/**
 * Builds the browser's answer to a WebAuthn registration ("none" attestation) for an ES256 key.
 */
final class PasskeyAttestation
{
    /**
     * @param array<mixed> $options Decoded registration options returned by register-options.
     * @return array<string, mixed>
     */
    public static function credential(array $options, string $rawId, Es256KeyPair $key): array
    {
        $challenge = is_string($options['challenge'] ?? null) ? $options['challenge'] : '';
        $clientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => 'http://localhost',
        ]);
        $userPresentVerifiedAndAttested = 0x45;
        $authData = hash('sha256', 'localhost', true) . pack('C', $userPresentVerifiedAndAttested) . pack('N', 0)
            . str_repeat("\0", 16) . pack('n', strlen($rawId)) . $rawId . $key->cose;
        // CBOR map {"fmt": "none", "attStmt": {}, "authData": <bytes>}
        $attestation = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" . pack('C', strlen($authData)) . $authData;
        $b64 = static fn (string $v): string => Base64UrlSafe::encodeUnpadded($v);

        return [
            'id' => $b64($rawId),
            'rawId' => $b64($rawId),
            'type' => 'public-key',
            'response' => ['clientDataJSON' => $b64($clientData), 'attestationObject' => $b64($attestation)],
        ];
    }
}
