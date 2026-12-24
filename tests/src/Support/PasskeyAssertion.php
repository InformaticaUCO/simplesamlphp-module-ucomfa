<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use ParagonIE\ConstantTime\Base64UrlSafe;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function hash;
use function json_decode;
use function json_encode;
use function openssl_sign;
use function pack;

use const OPENSSL_ALGO_SHA256;

/**
 * Stores a passkey and builds the browser's answer to a WebAuthn authentication with it.
 */
final class PasskeyAssertion
{
    public const int USER_PRESENT = 0x01;

    public const int USER_PRESENT_AND_VERIFIED = 0x05;


    public static function enroll(MfaServiceFactory $services, string $uid, string $rawId): Es256KeyPair
    {
        $key = Es256KeyPair::generate();
        $record = CredentialRecord::create(
            publicKeyCredentialId: $rawId,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: $key->cose,
            userHandle: $uid,
            counter: 0,
        );
        $services->repository->insertWebAuthnCredential(
            uid: $uid,
            credentialId: Base64UrlSafe::encodeUnpadded($rawId),
            publicKeyRecord: $services->webAuthn->serializeCredentialRecord($record),
            label: 'k',
        );

        return $key;
    }


    /**
     * @return array<string, mixed>
     */
    public static function credential(
        string $optionsJson,
        string $uid,
        string $rawId,
        Es256KeyPair $key,
        int $flags = self::USER_PRESENT_AND_VERIFIED,
        int $counter = 1,
    ): array {
        /** @var array<string, mixed> $options */
        $options = json_decode($optionsJson, true);
        $clientData = (string) json_encode([
            'type' => 'webauthn.get',
            'challenge' => $options['challenge'] ?? '',
            'origin' => 'http://localhost',
        ]);
        $authData = hash('sha256', 'localhost', true) . pack('C', $flags) . pack('N', $counter);
        $signature = '';
        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $key->private, OPENSSL_ALGO_SHA256);
        $b64 = static fn (string $v): string => Base64UrlSafe::encodeUnpadded($v);

        return [
            'id' => $b64($rawId),
            'rawId' => $b64($rawId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $b64($clientData),
                'authenticatorData' => $b64($authData),
                'signature' => $b64($signature),
                'userHandle' => $b64($uid),
            ],
        ];
    }
}
