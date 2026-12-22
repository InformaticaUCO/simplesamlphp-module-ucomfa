<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;
use SimpleSAML\Module\ucomfa\Service\WebAuthnService;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Uid\Uuid;
use Throwable;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\TrustPath\EmptyTrustPath;

use function array_column;
use function hash;
use function json_decode;
use function json_encode;
use function openssl_sign;
use function pack;
use function strlen;

use const OPENSSL_ALGO_SHA256;

final class WebAuthnServiceSecurityTest extends MfaTestCase
{
    private const string RAW_ID = 'cred-alice-12345';


    /**
     * @param list<string> $allowedOrigins
     */
    #[DataProvider('incompleteConfigurations')]
    public function testMissingRelyingPartySettingIsAConfigurationError(
        string $rpId,
        array $allowedOrigins,
        string $missing,
    ): void {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage($missing);

        new WebAuthnService(new MfaConfig(rpId: $rpId, allowedOrigins: $allowedOrigins));
    }


    /**
     * @return array<string, array{string, list<string>, string}>
     */
    public static function incompleteConfigurations(): array
    {
        return [
            'no rp_id' => ['', ['https://idp.example.org'], 'rp_id'],
            'no allowed_origins' => ['idp.example.org', [], 'allowed_origins'],
        ];
    }


    public function testAuthenticationOptionsRequireUserVerificationAndRestrictToGivenCredentials(): void
    {
        $service = new WebAuthnService($this->defaultMfaConfig());
        $credential = $this->credential($service, $this->record(Es256KeyPair::generate()->cose, 0));
        $expectedId = Base64UrlSafe::encodeUnpadded(self::RAW_ID);

        $options = $this->decode($service->createAuthenticationOptionsJson(Request::create('/'), [$credential]));

        $this->assertSame('required', $options['userVerification']);
        $this->assertSame('localhost', $options['rpId']);
        $this->assertSame([$expectedId], array_column($this->arr($options['allowCredentials']), 'id'));
        $this->assertSame(32, strlen(Base64UrlSafe::decodeNoPadding($this->str($options['challenge']))));

        $other = $this->decode($service->createAuthenticationOptionsJson(Request::create('/'), [$credential]));
        $this->assertNotSame($options['challenge'], $other['challenge']);

        $discoverable = $this->decode($service->createAuthenticationOptionsJson(Request::create('/')));
        $this->assertSame([], $discoverable['allowCredentials'] ?? []);
    }


    public function testRegistrationOptionsDemandVerifiedDiscoverableCredentialsAndExcludeExistingOnes(): void
    {
        $service = new WebAuthnService($this->defaultMfaConfig());
        $credential = $this->credential($service, $this->record(Es256KeyPair::generate()->cose, 0));
        $expectedId = Base64UrlSafe::encodeUnpadded(self::RAW_ID);

        $options = $this->decode(
            $service->createRegistrationOptionsJson('alice', 'Alice', Request::create('/'), [$credential]),
        );

        $this->assertSame('required', $this->arr($options['authenticatorSelection'])['userVerification']);
        $this->assertSame('required', $this->arr($options['authenticatorSelection'])['residentKey']);
        $this->assertSame('none', $options['attestation']);
        $this->assertSame('localhost', $this->arr($options['rp'])['id']);
        $this->assertSame('alice', $this->arr($options['user'])['name']);
        $this->assertSame('Alice', $this->arr($options['user'])['displayName']);
        $this->assertSame([-7, -257], array_column($this->arr($options['pubKeyCredParams']), 'alg'));
        $this->assertSame([$expectedId], array_column($this->arr($options['excludeCredentials']), 'id'));
        $this->assertSame(60000, $options['timeout']);
        $this->assertSame(32, strlen(Base64UrlSafe::decodeNoPadding($this->str($options['challenge']))));

        $anonymous = $this->decode($service->createRegistrationOptionsJson('alice', '', Request::create('/')));
        $this->assertSame('alice', $this->arr($anonymous['user'])['displayName']);
    }


    public function testValidAssertionIsAcceptedAndReturnsTheUpdatedCounter(): void
    {
        $f = $this->assertionFixture(counter: 7, storedCounter: 5);

        ['service' => $service, 'response' => $response, 'options' => $options, 'stored' => $stored] = $f;
        $record = $service->verifyAuthentication($response, $options, $stored, $f['request'], 'alice');

        $this->assertSame(7, $record->counter);
    }


    public function testAssertionWithNonIncreasingCounterIsRejectedAsClonedAuthenticator(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 5, storedCounter: 5));
    }


    public function testAssertionWithoutUserVerificationIsRejected(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 7, storedCounter: 5, flags: 0x01));
    }


    public function testAssertionFromAnUnexpectedOriginIsRejected(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 7, storedCounter: 5, origin: 'https://evil.example'));
    }


    public function testAssertionForAnotherRelyingPartyIsRejected(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 7, storedCounter: 5, rpIdHashFor: 'evil.example'));
    }


    public function testAssertionAnsweringAnotherChallengeIsRejected(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 7, storedCounter: 5, challenge: 'another-challenge'));
    }


    public function testAssertionSignedByAnotherKeyIsRejected(): void
    {
        $this->assertRejected($this->assertionFixture(counter: 7, storedCounter: 5, signWithOtherKey: true));
    }


    public function testAssertionForAnotherUserHandleIsRejectedEvenWhenTheCallerPinsIt(): void
    {
        $f = $this->assertionFixture(counter: 7, storedCounter: 5, userHandle: 'mallory');

        $this->assertRejected($f);
        $this->expectException(Throwable::class);
        $f['service']->verifyAuthentication($f['response'], $f['options'], $f['stored'], $f['request'], 'mallory');
    }


    public function testAttestationResponseIsNotAnAssertion(): void
    {
        $service = new WebAuthnService($this->defaultMfaConfig());
        $response = json_encode([
            'id' => Base64UrlSafe::encodeUnpadded('x'),
            'rawId' => Base64UrlSafe::encodeUnpadded('x'),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64UrlSafe::encodeUnpadded('{}'),
                'attestationObject' => Base64UrlSafe::encodeUnpadded('x'),
            ],
        ]);
        $this->assertIsString($response);
        $options = $service->createAuthenticationOptionsJson(Request::create('/'));
        $record = $service->serializeCredentialRecord($this->record(Es256KeyPair::generate()->cose, 1));

        $this->expectException(Throwable::class);
        $service->verifyAuthentication($response, $options, $record, Request::create('http://localhost/'), 'alice');
    }


    public function testRegistrationRejectsMalformedResponsesAndCredentialRecordsRoundTrip(): void
    {
        $service = new WebAuthnService($this->defaultMfaConfig());
        $record = $this->record(Es256KeyPair::generate()->cose, 3);

        $restored = $service->deserializeCredentialRecord($service->serializeCredentialRecord($record));
        $this->assertSame(3, $restored->counter);
        $this->assertSame(self::RAW_ID, $restored->publicKeyCredentialId);

        $options = $service->createRegistrationOptionsJson('alice', 'Alice', Request::create('http://localhost/'));
        $this->expectException(Throwable::class);
        $service->verifyRegistration('{"id":"x"}', $options, Request::create('http://localhost/'));
    }


    /**
     * @param array{service: \SimpleSAML\Module\ucomfa\Service\WebAuthnService, response: string, options: string, stored: string, request: \Symfony\Component\HttpFoundation\Request} $f
     */
    private function assertRejected(array $f): void
    {
        try {
            $f['service']->verifyAuthentication($f['response'], $f['options'], $f['stored'], $f['request'], 'alice');
        } catch (Throwable) {
            $this->addToAssertionCount(1);
            return;
        }
        $this->fail('The assertion should have been rejected');
    }


    /**
     * @return array{service: \SimpleSAML\Module\ucomfa\Service\WebAuthnService, response: string, options: string, stored: string, request: \Symfony\Component\HttpFoundation\Request}
     */
    private function assertionFixture(
        int $counter,
        int $storedCounter,
        int $flags = 0x05,
        string $origin = 'http://localhost',
        string $rpIdHashFor = 'localhost',
        ?string $challenge = null,
        bool $signWithOtherKey = false,
        string $userHandle = 'alice',
    ): array {
        $service = new WebAuthnService($this->defaultMfaConfig());
        $keys = Es256KeyPair::generate();
        $signer = $signWithOtherKey ? Es256KeyPair::generate() : $keys;
        $stored = $service->serializeCredentialRecord($this->record($keys->cose, $storedCounter));
        $options = $service->createAuthenticationOptionsJson(Request::create('http://localhost/'));
        $issued = $this->decode($options)['challenge'];

        $clientData = json_encode([
            'type' => 'webauthn.get',
            'challenge' => $challenge !== null ? Base64UrlSafe::encodeUnpadded($challenge) : $issued,
            'origin' => $origin,
        ]);
        $this->assertIsString($clientData);
        $authData = hash('sha256', $rpIdHashFor, true) . pack('C', $flags) . pack('N', $counter);
        $signature = '';
        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $signer->private, OPENSSL_ALGO_SHA256);

        $response = json_encode([
            'id' => Base64UrlSafe::encodeUnpadded(self::RAW_ID),
            'rawId' => Base64UrlSafe::encodeUnpadded(self::RAW_ID),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64UrlSafe::encodeUnpadded($clientData),
                'authenticatorData' => Base64UrlSafe::encodeUnpadded($authData),
                'signature' => Base64UrlSafe::encodeUnpadded($signature),
                'userHandle' => Base64UrlSafe::encodeUnpadded($userHandle),
            ],
        ]);
        $this->assertIsString($response);

        return [
            'service' => $service,
            'response' => $response,
            'options' => $options,
            'stored' => $stored,
            'request' => Request::create('http://localhost/'),
        ];
    }


    private function credential(WebAuthnService $service, CredentialRecord $record): WebAuthnCredential
    {
        return new WebAuthnCredential(
            id: 1,
            uid: 'alice',
            publicKeyRecord: $service->serializeCredentialRecord($record),
            label: 'key',
            lastUsedAt: null,
            createdAt: '2023-11-14 00:00:00',
        );
    }


    private function record(string $cose, int $counter): CredentialRecord
    {
        return CredentialRecord::create(
            publicKeyCredentialId: self::RAW_ID,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: ['internal'],
            attestationType: 'none',
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: $cose,
            userHandle: 'alice',
            counter: $counter,
        );
    }


    /**
     * @return array<mixed>
     */
    private function arr(mixed $value): array
    {
        $this->assertIsArray($value);

        return $value;
    }


    private function str(mixed $value): string
    {
        $this->assertIsString($value);

        return $value;
    }


    /**
     * @return array<mixed>
     */
    private function decode(string $json): array
    {
        $data = json_decode($json, true);
        $this->assertIsArray($data);

        return $data;
    }
}
