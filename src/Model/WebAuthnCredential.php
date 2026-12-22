<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Model;

/**
 * Stored WebAuthn / Passkey credential metadata and serialized CredentialRecord.
 */
final readonly class WebAuthnCredential
{
    public function __construct(
        public int $id,
        public string $uid,
        public string $publicKeyRecord,
        public string $label,
        public ?string $lastUsedAt,
        public string $createdAt,
    ) {
    }
}
