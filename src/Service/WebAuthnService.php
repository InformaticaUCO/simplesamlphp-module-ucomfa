<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use Cose\Algorithms;
use RuntimeException;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

use function array_map;
use function random_bytes;

/**
 * WebAuthn / Passkey ceremony service wrapping web-auth/webauthn-lib v5.
 */
final class WebAuthnService
{
    private const int CHALLENGE_BYTES = 32;

    private const int TIMEOUT_MS = 60000;


    private SerializerInterface $serializer;

    private AttestationStatementSupportManager $attestationManager;


    public function __construct(
        private readonly MfaConfig $config,
    ) {
        $this->attestationManager = new AttestationStatementSupportManager([
            new NoneAttestationStatementSupport(),
        ]);
        $this->serializer = (new WebauthnSerializerFactory($this->attestationManager))->create();
    }


    public function resolveRpId(Request $request): string
    {
        if ($this->config->rpId !== '') {
            return $this->config->rpId;
        }

        return $request->getHost();
    }


    /**
     * @return list<string>
     */
    public function resolveAllowedOrigins(Request $request): array
    {
        if ($this->config->allowedOrigins !== []) {
            return $this->config->allowedOrigins;
        }

        return [$request->getSchemeAndHttpHost()];
    }


    /**
     * Creates PublicKeyCredentialCreationOptions JSON for registering a dual-purpose Passkey.
     *
     * @param list<\SimpleSAML\Module\ucomfa\Model\WebAuthnCredential> $existingCredentials
     */
    public function createRegistrationOptionsJson(
        string $uid,
        string $displayName,
        Request $request,
        array $existingCredentials = [],
    ): string {
        $rpId = $this->resolveRpId($request);
        $rpEntity = PublicKeyCredentialRpEntity::create($this->config->rpName, $rpId);
        $userEntity = PublicKeyCredentialUserEntity::create($uid, $uid, $displayName !== '' ? $displayName : $uid);

        $excludeCredentials = [];
        foreach ($existingCredentials as $cred) {
            $record = $this->deserializeCredentialRecord($cred->publicKeyRecord);
            $excludeCredentials[] = $record->getPublicKeyCredentialDescriptor();
        }

        $options = PublicKeyCredentialCreationOptions::create(
            rp: $rpEntity,
            user: $userEntity,
            challenge: random_bytes(self::CHALLENGE_BYTES),
            pubKeyCredParams: [
                PublicKeyCredentialParameters::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Algorithms::COSE_ALGORITHM_ES256,
                ),
                PublicKeyCredentialParameters::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Algorithms::COSE_ALGORITHM_RS256,
                ),
            ],
            authenticatorSelection: AuthenticatorSelectionCriteria::create(
                authenticatorAttachment: AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_NO_PREFERENCE,
                userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
            ),
            attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            excludeCredentials: $excludeCredentials,
            timeout: self::TIMEOUT_MS,
        );

        return $this->serializer->serialize($options, 'json');
    }


    public function verifyRegistration(
        string $responseJson,
        string $optionsJson,
        Request $request,
    ): CredentialRecord {
        $options = $this->serializer->deserialize($optionsJson, PublicKeyCredentialCreationOptions::class, 'json');
        $credential = $this->serializer->deserialize($responseJson, PublicKeyCredential::class, 'json');

        $response = $credential->response;
        if (!$response instanceof AuthenticatorAttestationResponse) {
            throw new RuntimeException('Expected AuthenticatorAttestationResponse');
        }

        $factory = new CeremonyStepManagerFactory();
        $factory->setAttestationStatementSupportManager($this->attestationManager);
        $factory->setAllowedOrigins($this->resolveAllowedOrigins($request));

        $validator = AuthenticatorAttestationResponseValidator::create($factory->creationCeremony());

        return $validator->check($response, $options, $this->resolveRpId($request));
    }


    /**
     * Creates PublicKeyCredentialRequestOptions JSON.
     *
     * Pass $existingCredentials = [] for discoverable passwordless authentication.
     *
     * @param list<\SimpleSAML\Module\ucomfa\Model\WebAuthnCredential> $existingCredentials
     */
    public function createAuthenticationOptionsJson(
        Request $request,
        array $existingCredentials = [],
    ): string {
        $allowCredentials = array_map(
            fn (WebAuthnCredential $cred): PublicKeyCredentialDescriptor =>
                $this->deserializeCredentialRecord($cred->publicKeyRecord)->getPublicKeyCredentialDescriptor(),
            $existingCredentials,
        );

        $options = PublicKeyCredentialRequestOptions::create(
            challenge: random_bytes(self::CHALLENGE_BYTES),
            rpId: $this->resolveRpId($request),
            allowCredentials: $allowCredentials,
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: self::TIMEOUT_MS,
        );

        return $this->serializer->serialize($options, 'json');
    }


    public function extractCredentialIdFromResponse(string $responseJson): string
    {
        $credential = $this->serializer->deserialize($responseJson, PublicKeyCredential::class, 'json');

        return $credential->rawId;
    }


    public function verifyAuthentication(
        string $responseJson,
        string $optionsJson,
        string $storedRecordJson,
        Request $request,
        ?string $expectedUserHandle = null,
    ): CredentialRecord {
        $options = $this->serializer->deserialize($optionsJson, PublicKeyCredentialRequestOptions::class, 'json');
        $credential = $this->serializer->deserialize($responseJson, PublicKeyCredential::class, 'json');

        $response = $credential->response;
        if (!$response instanceof AuthenticatorAssertionResponse) {
            throw new RuntimeException('Expected AuthenticatorAssertionResponse');
        }

        $record = $this->deserializeCredentialRecord($storedRecordJson);
        $userHandle = $expectedUserHandle ?? $response->userHandle ?? $record->userHandle;

        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins($this->resolveAllowedOrigins($request));

        $validator = AuthenticatorAssertionResponseValidator::create($factory->requestCeremony());

        return $validator->check($record, $response, $options, $this->resolveRpId($request), $userHandle);
    }


    public function serializeCredentialRecord(CredentialRecord $record): string
    {
        return $this->serializer->serialize($record, 'json');
    }


    public function deserializeCredentialRecord(string $json): CredentialRecord
    {
        return $this->serializer->deserialize($json, CredentialRecord::class, 'json');
    }
}
