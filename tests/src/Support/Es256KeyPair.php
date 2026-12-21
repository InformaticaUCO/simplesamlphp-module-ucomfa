<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use OpenSSLAsymmetricKey;
use RuntimeException;

use function is_array;
use function openssl_pkey_get_details;
use function openssl_pkey_new;
use function str_pad;

use const OPENSSL_KEYTYPE_EC;
use const STR_PAD_LEFT;

/**
 * P-256 key pair with its public key encoded as COSE, for signing test WebAuthn assertions.
 */
final readonly class Es256KeyPair
{
    private function __construct(
        public OpenSSLAsymmetricKey $private,
        public string $cose,
    ) {
    }


    public static function generate(): self
    {
        $key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $details = $key !== false ? openssl_pkey_get_details($key) : false;
        if ($key === false || !is_array($details)) {
            throw new RuntimeException('Cannot generate a P-256 key');
        }
        // OpenSSL drops leading zero bytes of the coordinates; COSE needs exactly 32
        $x = str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT);
        $y = str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT);

        return new self($key, "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" . $x . "\x22\x58\x20" . $y);
    }
}
