<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use ParagonIE\ConstantTime\Base64UrlSafe;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Error;
use SimpleSAML\Module;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

use function implode;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function mb_substr;
use function trim;

/**
 * JSON API endpoints for WebAuthn / Passkey registration, 2FA verification, and passwordless login.
 */
final class WebAuthnApiController
{
    private const string SESSION_CHALLENGE_TYPE = 'ucomfa:webauthn_options';


    private MfaServiceFactory $services;

    private Session $session;

    private ?Simple $authOverride;


    public function __construct(
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?Simple $authOverride = null,
    ) {
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->authOverride = $authOverride;
    }


    public function registerOptions(Request $request): JsonResponse
    {
        $registrant = $this->authenticateRegistration($request);
        if ($registrant instanceof JsonResponse) {
            return $registrant;
        }
        $uid = $registrant['uid'];
        $config = $this->services->config;

        $displayName = $config->extractFirstAttribute($registrant['attributes'], $config->displayNameAttribute) ?? $uid;
        $existing = $this->services->repository->listWebAuthnCredentials($uid);
        $optionsJson = $this->services->webAuthn->createRegistrationOptionsJson(
            $uid,
            $displayName,
            $request,
            $existing,
        );

        $this->session->setData(self::SESSION_CHALLENGE_TYPE, $registrant['challengeKey'], $optionsJson, 300);

        return new JsonResponse($this->decodeJson($optionsJson));
    }


    public function registerVerify(Request $request): JsonResponse
    {
        $registrant = $this->authenticateRegistration($request);
        if ($registrant instanceof JsonResponse) {
            return $registrant;
        }
        $uid = $registrant['uid'];
        $config = $this->services->config;

        $optionsJson = $this->session->getData(self::SESSION_CHALLENGE_TYPE, $registrant['challengeKey']);
        $this->session->deleteData(self::SESSION_CHALLENGE_TYPE, $registrant['challengeKey']);
        if (!is_string($optionsJson) || $optionsJson === '') {
            return new JsonResponse(['error' => 'Registration challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $payload = $this->decodeJson($request->getContent());
        $credentialData = $payload['credential'] ?? null;
        if (!is_array($credentialData)) {
            return new JsonResponse(['error' => 'Missing credential payload'], Response::HTTP_BAD_REQUEST);
        }

        $label = trim(is_string($payload['label'] ?? null) ? $payload['label'] : '');
        if ($label === '') {
            $label = 'Passkey';
        }
        $label = mb_substr($label, 0, 100);

        try {
            $responseJson = (string) json_encode($credentialData, JSON_THROW_ON_ERROR);
            $record = $this->services->webAuthn->verifyRegistration($responseJson, $optionsJson, $request);
        } catch (Throwable $e) {
            return new JsonResponse(['error' => $e->getMessage()], Response::HTTP_BAD_REQUEST);
        }

        $credIdEncoded = Base64UrlSafe::encodeUnpadded($record->publicKeyCredentialId);
        $serializedRecord = $this->services->webAuthn->serializeCredentialRecord($record);
        $transports = $record->transports !== [] ? implode(',', $record->transports) : null;

        $this->services->repository->insertWebAuthnCredential(
            uid: $uid,
            credentialId: $credIdEncoded,
            publicKeyRecord: $serializedRecord,
            signCount: $record->counter,
            aaguid: $record->aaguid->toRfc4122(),
            transports: $transports,
            backupEligible: $record->backupEligible === true,
            backupState: $record->backupStatus === true,
            label: $label,
        );
        $this->services->audit->log($uid, $uid, 'passkey_added', $label, $request->getClientIp());
        $mail = $config->extractFirstAttribute($registrant['attributes'], $config->mailAttribute) ?? '';
        $this->services->notifier->notify($mail, $uid, 'passkey_added', $label);

        if ($registrant['state'] !== null) {
            $stateId = $this->services->loginEnrollment($this->session)->complete($registrant['state'], $uid);

            return new JsonResponse([
                'status' => 'ok',
                'redirectUrl' => Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]),
            ]);
        }

        $newCodes = $this->services->recoveryCodes->ensureOnFirstMethod($uid);
        if ($newCodes !== null) {
            $this->session->setData(PortalController::SESSION_FRESH_CODES, $uid, $newCodes, 600);
        }
        if (!$registrant['hadMethods']) {
            $this->services->reauth($this->session)->markVerified($uid);
        }

        return new JsonResponse([
            'status' => 'ok',
            'recoveryCodesGenerated' => $newCodes !== null,
            'redirectUrl' => $newCodes !== null
                ? Module::getModuleURL('ucomfa/recovery-codes', ['initial' => '1'])
                : Module::getModuleURL('ucomfa/'),
            'recoveryCodes' => $newCodes,
        ]);
    }


    public function authOptions(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, 'verify')) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }

        $payload = $this->decodeJson($request->getContent());
        $stateId = is_string($payload['stateId'] ?? null) ? $payload['stateId'] : '';
        if ($stateId === '') {
            return new JsonResponse(['error' => 'Missing stateId'], Response::HTTP_BAD_REQUEST);
        }

        $state = State::loadState($stateId, MfaFilter::STAGE_VERIFY, true);
        if (!is_array($state)) {
            return new JsonResponse(['error' => 'Session state expired'], Response::HTTP_BAD_REQUEST);
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $this->services->config->extractFirstAttribute($attributes, $this->services->config->uidAttribute);
        if ($uid === null || $uid === '') {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }

        $credentials = $this->services->repository->listWebAuthnCredentials($uid);
        if ($credentials === []) {
            return new JsonResponse(['error' => 'No Passkeys enrolled'], Response::HTTP_BAD_REQUEST);
        }

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson($request, $credentials);
        $this->session->setData(self::SESSION_CHALLENGE_TYPE, 'auth:' . $stateId, $optionsJson, 300);

        return new JsonResponse($this->decodeJson($optionsJson));
    }


    public function authVerify(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, 'verify')) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }

        $payload = $this->decodeJson($request->getContent());
        $stateId = is_string($payload['stateId'] ?? null) ? $payload['stateId'] : '';
        $credentialData = $payload['credential'] ?? null;
        if ($stateId === '' || !is_array($credentialData)) {
            return new JsonResponse(['error' => 'Invalid request payload'], Response::HTTP_BAD_REQUEST);
        }

        $state = State::loadState($stateId, MfaFilter::STAGE_VERIFY, true);
        $optionsJson = $this->session->getData(self::SESSION_CHALLENGE_TYPE, 'auth:' . $stateId);
        $this->session->deleteData(self::SESSION_CHALLENGE_TYPE, 'auth:' . $stateId);
        if (!is_array($state) || !is_string($optionsJson) || $optionsJson === '') {
            return new JsonResponse(['error' => 'Authentication challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $this->services->config->extractFirstAttribute($attributes, $this->services->config->uidAttribute);
        if ($uid === null || $uid === '') {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }

        $errorResponse = $this->verifyUserPasskey($uid, $credentialData, $optionsJson, $request);
        if ($errorResponse !== null) {
            return $errorResponse;
        }

        $marks = $this->services->sessionMark($this->session);
        $this->services->rateLimits->reset($uid);
        $this->services->reauth($this->session)->markVerified($uid);
        $marks->record($state, $uid);
        $marks->bindState($state);
        $this->services->audit->log($uid, $uid, 'mfa_verified', 'passkey', $request->getClientIp());

        $state['saml:AuthnContextClassRef'] = MfaConfig::REFEDS_MFA_CONTEXT;
        $state[MfaFilter::STATE_COMPLETED] = true;
        State::saveState($state, MfaFilter::STAGE_VERIFY);

        $response = new JsonResponse([
            'status' => 'ok',
            'redirectUrl' => Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]),
        ]);

        if (!empty($payload['rememberDevice'])) {
            $cookie = $this->services->trustedDevices->issueDeviceCookie($uid, $request);
            if ($cookie !== null) {
                $response->headers->setCookie($cookie);
            }
        }

        return $response;
    }


    public function passwordlessOptions(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, PasskeyLoginController::CSRF_SCOPE)) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }

        $payload = $this->decodeJson($request->getContent());
        $authStateId = is_string($payload['authStateId'] ?? null) ? $payload['authStateId'] : '';
        if ($authStateId === '') {
            return new JsonResponse(['error' => 'Missing authStateId'], Response::HTTP_BAD_REQUEST);
        }

        $loaded = $this->loadPasswordlessState($authStateId);
        if ($loaded === null) {
            return new JsonResponse(['error' => 'Authentication state expired'], Response::HTTP_BAD_REQUEST);
        }

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson($request);
        $this->session->setData(self::SESSION_CHALLENGE_TYPE, 'pwdless:' . $authStateId, $optionsJson, 300);

        return new JsonResponse($this->decodeJson($optionsJson));
    }


    public function passwordlessVerify(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, PasskeyLoginController::CSRF_SCOPE)) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }

        $payload = $this->decodeJson($request->getContent());
        $authStateId = is_string($payload['authStateId'] ?? null) ? $payload['authStateId'] : '';
        $credentialData = $payload['credential'] ?? null;
        if ($authStateId === '' || !is_array($credentialData)) {
            return new JsonResponse(['error' => 'Invalid request payload'], Response::HTTP_BAD_REQUEST);
        }

        $loaded = $this->loadPasswordlessState($authStateId);
        $optionsJson = $this->session->getData(self::SESSION_CHALLENGE_TYPE, 'pwdless:' . $authStateId);
        $this->session->deleteData(self::SESSION_CHALLENGE_TYPE, 'pwdless:' . $authStateId);
        if ($loaded === null || !is_string($optionsJson) || $optionsJson === '') {
            return new JsonResponse(['error' => 'Passkey login challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $state = $loaded['state'];
        $source = $loaded['source'];
        $isInline = $source !== null;

        try {
            $responseJson = (string) json_encode($credentialData, JSON_THROW_ON_ERROR);
            $rawId = $this->services->webAuthn->extractCredentialIdFromResponse($responseJson);
            $encodedId = Base64UrlSafe::encodeUnpadded($rawId);
            $stored = $this->services->repository->findWebAuthnCredentialById($encodedId);
            if ($stored === null) {
                return new JsonResponse(['error' => 'Passkey not recognized'], Response::HTTP_UNAUTHORIZED);
            }

            $updatedRecord = $this->services->webAuthn->verifyAuthentication(
                $responseJson,
                $optionsJson,
                $stored->publicKeyRecord,
                $request,
                $stored->uid,
            );
        } catch (Throwable $e) {
            return new JsonResponse(['error' => $e->getMessage()], Response::HTTP_UNAUTHORIZED);
        }

        if ($source === null) {
            $authId = is_string($state[Passkey::AUTHID_KEY] ?? null) ? $state[Passkey::AUTHID_KEY] : 'passkey';
            $source = Source::getById($authId);
            if (!$source instanceof Passkey) {
                throw new Error\Exception('Invalid Passkey AuthSource: ' . $authId);
            }
        }

        $attributes = $source->resolveUserAttributes($stored->uid);
        if ($attributes === null) {
            return new JsonResponse(
                ['error' => 'Account is unavailable or disabled in directory'],
                Response::HTTP_FORBIDDEN,
            );
        }

        $this->services->repository->updateWebAuthnUsage(
            id: $stored->id,
            publicKeyRecord: $this->services->webAuthn->serializeCredentialRecord($updatedRecord),
            signCount: $updatedRecord->counter,
            backupState: $updatedRecord->backupStatus === true,
        );
        $this->services->audit->log(
            $stored->uid,
            $stored->uid,
            'mfa_verified',
            'passwordless',
            $request->getClientIp(),
        );

        $state[PasskeyLoginController::STATE_VERIFIED_UID] = $stored->uid;
        $state[PasskeyLoginController::STATE_VERIFIED_ATTRS] = $attributes;

        if ($isInline) {
            State::saveState($state, UserPassBase::STAGEID);
            $redirectUrl = Module::getModuleURL('ucomfa/passkey/complete-inline', [
                'AuthState' => $authStateId,
            ]);
        } else {
            State::saveState($state, Passkey::STAGE_LOGIN);
            $redirectUrl = Module::getModuleURL('ucomfa/passkey/login', [
                'AuthState' => $authStateId,
                'complete' => '1',
            ]);
        }

        return new JsonResponse([
            'status' => 'ok',
            'redirectUrl' => $redirectUrl,
        ]);
    }


    public function reauthOptions(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];

        $credentials = $this->services->repository->listWebAuthnCredentials($uid);
        if ($credentials === []) {
            return new JsonResponse(['error' => 'No Passkeys enrolled'], Response::HTTP_BAD_REQUEST);
        }

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson($request, $credentials);
        $this->session->setData(self::SESSION_CHALLENGE_TYPE, 'reauth:' . $uid, $optionsJson, 300);

        return new JsonResponse($this->decodeJson($optionsJson));
    }


    public function reauthVerify(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];

        $optionsJson = $this->session->getData(self::SESSION_CHALLENGE_TYPE, 'reauth:' . $uid);
        $this->session->deleteData(self::SESSION_CHALLENGE_TYPE, 'reauth:' . $uid);
        if (!is_string($optionsJson) || $optionsJson === '') {
            return new JsonResponse(['error' => 'Re-authentication challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $payload = $this->decodeJson($request->getContent());
        $credentialData = $payload['credential'] ?? null;
        if (!is_array($credentialData)) {
            return new JsonResponse(['error' => 'Missing credential payload'], Response::HTTP_BAD_REQUEST);
        }

        $errorResponse = $this->verifyUserPasskey($uid, $credentialData, $optionsJson, $request);
        if ($errorResponse !== null) {
            return $errorResponse;
        }

        $this->services->rateLimits->reset($uid);
        $this->services->reauth($this->session)->markVerified($uid);
        $this->services->audit->log($uid, $uid, 'mfa_reauth', 'passkey', $request->getClientIp());

        return new JsonResponse(['status' => 'ok']);
    }


    public function reauthTotpVerify(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];

        $totp = $this->services->repository->getTotp($uid);
        if ($totp === null) {
            return new JsonResponse(['error' => 'TOTP is not configured'], Response::HTTP_BAD_REQUEST);
        }

        $attempt = $this->services->rateLimits->attempt($uid);
        if ($attempt === null) {
            return new JsonResponse(
                ['error' => 'Too many failed attempts. Please try again later.'],
                Response::HTTP_TOO_MANY_REQUESTS,
            );
        }

        $payload = $this->decodeJson($request->getContent());
        $code = trim(is_string($payload['code'] ?? null) ? $payload['code'] : '');
        $secret = $this->services->totp->decryptSecret($totp->secretEncrypted);
        $matchedStep = $this->services->totp->verifyCode($secret, $code, $totp->lastTimestep);

        if ($matchedStep === null || !$this->services->repository->updateTotpTimestep($uid, $matchedStep)) {
            $mail = $this->services->config->extractFirstAttribute(
                $portalAuth['attributes'],
                $this->services->config->mailAttribute,
            );
            $this->services->rateLimits->recordFailure(
                $attempt,
                $uid,
                $mail ?? '',
                'reauth:totp',
                $request->getClientIp(),
            );

            return new JsonResponse(['error' => 'Invalid verification code'], Response::HTTP_UNAUTHORIZED);
        }

        $this->services->rateLimits->reset($uid);
        $this->services->reauth($this->session)->markVerified($uid);
        $this->services->audit->log($uid, $uid, 'mfa_reauth', 'totp', $request->getClientIp());

        return new JsonResponse(['status' => 'ok']);
    }


    /**
     * @return array{uid: string, attributes: array<string, mixed>}|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function authenticatePortalRequest(Request $request): array|JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, 'portal')) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }

        $auth = $this->userAuth();
        if (!$auth->isAuthenticated()) {
            return new JsonResponse(['error' => 'Authentication required'], Response::HTTP_UNAUTHORIZED);
        }

        /** @var array<string, mixed> $attributes */
        $attributes = $auth->getAttributes();
        $uid = $this->services->config->extractFirstAttribute($attributes, $this->services->config->uidAttribute);
        if ($uid === null || $uid === '') {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }

        return ['uid' => $uid, 'attributes' => $attributes];
    }


    /**
     * Who registers a passkey: the user of a pending login enrolling its first method (with its stateId), or the
     * portal user, who needs a recent MFA verification when another method already exists.
     *
     * @return array{
     *     uid: string,
     *     attributes: array<string, mixed>,
     *     challengeKey: string,
     *     state: array<string, mixed>|null,
     *     hadMethods: bool,
     * }|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function authenticateRegistration(Request $request): array|JsonResponse
    {
        $stateId = $this->decodeJson($request->getContent())['stateId'] ?? null;
        if ($stateId !== null) {
            return $this->authenticateEnrollment($request, $stateId);
        }

        $portalAuth = $this->authenticatePortalRequest($request);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];
        $hadMethods = $this->services->repository->hasAnyMethod($uid);
        if ($hadMethods && !$this->services->reauth($this->session)->isRecentlyVerified($uid)) {
            return new JsonResponse(['error' => 'Recent MFA verification required'], Response::HTTP_FORBIDDEN);
        }

        return $portalAuth + ['challengeKey' => 'reg:' . $uid, 'state' => null, 'hadMethods' => $hadMethods];
    }


    /**
     * @return array{
     *     uid: string,
     *     attributes: array<string, mixed>,
     *     challengeKey: string,
     *     state: array<string, mixed>,
     *     hadMethods: false,
     * }|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function authenticateEnrollment(Request $request, mixed $stateId): array|JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, 'verify')) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }
        $refused = new JsonResponse(['error' => 'Enrollment is not available'], Response::HTTP_FORBIDDEN);
        if (!is_string($stateId)) {
            return $refused;
        }
        $state = State::loadState($stateId, MfaFilter::STAGE_VERIFY, true);
        $uid = is_array($state) ? $this->services->loginEnrollment($this->session)->enrollingUid($state) : null;
        if (!is_array($state) || $uid === null) {
            return $refused;
        }
        /** @var array<string, mixed> $state */
        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];

        return [
            'uid' => $uid,
            'attributes' => $attributes,
            'challengeKey' => 'enroll:' . $stateId,
            'state' => $state,
            'hadMethods' => false,
        ];
    }


    /**
     * @return array{state: array<string, mixed>, source: ?\SimpleSAML\Module\ucomfa\Auth\Source\Passkey}|null
     */
    private function loadPasswordlessState(string $authStateId): ?array
    {
        $parsed = State::parseStateID($authStateId);
        $rawId = is_string($parsed['id'] ?? null) && $parsed['id'] !== '' ? $parsed['id'] : $authStateId;

        try {
            $state = State::loadState($rawId, Passkey::STAGE_LOGIN, true);
            if (is_array($state)) {
                /** @var array<string, mixed> $state */
                return ['state' => $state, 'source' => null];
            }
        } catch (Throwable) {
            // State belongs to another stage (e.g. inline UserPassBase login); probe inline stage below.
        }

        try {
            $inlineState = State::loadState($rawId, UserPassBase::STAGEID, true);
        } catch (Throwable) {
            return null;
        }
        $source = is_array($inlineState) ? Passkey::forInlineState($inlineState, $this->services->config) : null;
        if ($source === null) {
            return null;
        }

        /** @var array<string, mixed> $inlineState */
        return ['state' => $inlineState, 'source' => $source];
    }


    /**
     * @param array<array-key, mixed> $credentialData
     */
    private function verifyUserPasskey(
        string $uid,
        array $credentialData,
        string $optionsJson,
        Request $request,
    ): ?JsonResponse {
        try {
            $responseJson = (string) json_encode($credentialData, JSON_THROW_ON_ERROR);
            $rawId = $this->services->webAuthn->extractCredentialIdFromResponse($responseJson);
            $encodedId = Base64UrlSafe::encodeUnpadded($rawId);
            $stored = $this->services->repository->findWebAuthnCredentialById($encodedId);
            if ($stored === null || $stored->uid !== $uid) {
                return new JsonResponse(['error' => 'Unknown Passkey for user'], Response::HTTP_UNAUTHORIZED);
            }

            $updatedRecord = $this->services->webAuthn->verifyAuthentication(
                $responseJson,
                $optionsJson,
                $stored->publicKeyRecord,
                $request,
                $uid,
            );
        } catch (Throwable $e) {
            return new JsonResponse(['error' => $e->getMessage()], Response::HTTP_UNAUTHORIZED);
        }

        $this->services->repository->updateWebAuthnUsage(
            id: $stored->id,
            publicKeyRecord: $this->services->webAuthn->serializeCredentialRecord($updatedRecord),
            signCount: $updatedRecord->counter,
            backupState: $updatedRecord->backupStatus === true,
        );

        return null;
    }


    private function userAuth(): Simple
    {
        return $this->authOverride ?? $this->services->portalAuth($this->session);
    }


    /**
     * @return array<string, mixed>
     */
    private function decodeJson(string $json): array
    {
        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
