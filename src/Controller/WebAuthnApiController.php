<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use ParagonIE\ConstantTime\Base64UrlSafe;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\TrustedDeviceService;
use SimpleSAML\Session;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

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
            $existing,
        );

        return $this->startCeremony($registrant['challengeKey'], $optionsJson);
    }


    public function registerVerify(Request $request): JsonResponse
    {
        $registrant = $this->authenticateRegistration($request);
        if ($registrant instanceof JsonResponse) {
            return $registrant;
        }
        $uid = $registrant['uid'];
        $config = $this->services->config;

        $optionsJson = $this->takeCeremony($registrant['challengeKey']);
        if ($optionsJson === null) {
            return new JsonResponse(['error' => 'Registration challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $payload = $this->decodeJson($request->getContent());
        $credentialData = $payload['credential'] ?? null;
        if (!is_array($credentialData)) {
            return new JsonResponse(['error' => 'Missing credential payload'], Response::HTTP_BAD_REQUEST);
        }

        $label = trim(is_string($payload['label'] ?? null) ? $payload['label'] : '');
        if ($label === '') {
            $label = TrustedDeviceService::summarizeUserAgent($request->headers->get('User-Agent')) ?? 'Passkey';
        }
        $label = mb_substr($label, 0, 100);

        try {
            $responseJson = (string) json_encode($credentialData, JSON_THROW_ON_ERROR);
            $record = $this->services->webAuthn->verifyRegistration($responseJson, $optionsJson);
        } catch (Throwable $e) {
            return $this->internalError('Passkey registration failed', $e, Response::HTTP_BAD_REQUEST);
        }

        $credIdEncoded = Base64UrlSafe::encodeUnpadded($record->publicKeyCredentialId);
        $serializedRecord = $this->services->webAuthn->serializeCredentialRecord($record);

        $this->services->repository->insertWebAuthnCredential(
            uid: $uid,
            credentialId: $credIdEncoded,
            publicKeyRecord: $serializedRecord,
            label: $label,
        );
        $mayKeepNew = $registrant['state'] === null
            ? $this->services->portalMethods($this->session)->mayKeepNew($uid, $registrant['methods'])
            : $this->services->loginEnrollment($this->session)->mayKeepNew($registrant['state'], $uid);
        if (!$mayKeepNew) {
            $added = $this->services->repository->findWebAuthnCredentialById($credIdEncoded);
            if ($added !== null) {
                $this->services->repository->deleteWebAuthnCredential($added->id, $uid);
            }

            return self::reauthRequired();
        }
        $this->services->repository->audit($uid, $uid, 'passkey_added', $label, $request->getClientIp());
        $mail = $config->extractFirstAttribute($registrant['attributes'], $config->mailAttribute) ?? '';
        $this->services->notifier->notify($mail, $uid, 'passkey_added', $label);

        if ($registrant['state'] !== null) {
            $stateId = $this->services->loginEnrollment($this->session)->resume(
                $registrant['state'],
                $uid,
                MfaMethod::Passkey,
                $request->getClientIp(),
            );

            return new JsonResponse([
                'status' => 'ok',
                'redirectUrl' => Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]),
            ]);
        }

        $newCodes = $this->services->recoveryCodes->ensureOnFirstMethod(
            $uid,
            $this->services->portalMethods($this->session)->allowed($uid),
        );
        if ($registrant['methods'] === []) {
            $this->services->reauth($this->session)->markVerified($uid, MfaMethod::Passkey);
        }

        return (new JsonResponse([
            'status' => 'ok',
            'redirectUrl' => Module::getModuleURL('ucomfa/'),
            'recoveryCodes' => $newCodes,
        ]))->setCache(['no_store' => true]);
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
        $uid = $this->services->config->extractUid($attributes);
        if ($uid === null) {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }

        $enrollment = $this->services->loginEnrollment($this->session);
        $allowed = $this->services->config->methodsForLogin($state);
        $needsChange = $enrollment->needsChange($uid, $allowed);
        if (!$enrollment->acceptedMethods($state, $needsChange)->allows(MfaMethod::Passkey)) {
            return self::refusedMethod();
        }

        $credentials = $this->services->repository->listWebAuthnCredentials($uid);
        if ($credentials === []) {
            return new JsonResponse(['error' => 'No Passkeys enrolled'], Response::HTTP_BAD_REQUEST);
        }

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson($credentials);
        return $this->startCeremony('auth:' . $stateId, $optionsJson);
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
        $optionsJson = $this->takeCeremony('auth:' . $stateId);
        if (!is_array($state) || $optionsJson === null) {
            return new JsonResponse(['error' => 'Authentication challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];
        $uid = $this->services->config->extractUid($attributes);
        if ($uid === null) {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }

        $enrollment = $this->services->loginEnrollment($this->session);
        $allowed = $this->services->config->methodsForLogin($state);
        $needsChange = $enrollment->needsChange($uid, $allowed);
        if (!$enrollment->acceptedMethods($state, $needsChange)->allows(MfaMethod::Passkey)) {
            return self::refusedMethod();
        }

        $passkey = $this->verifyPasskey($uid, $credentialData, $optionsJson);
        if ($passkey instanceof JsonResponse) {
            return $passkey;
        }

        $marks = $this->services->sessionMark($this->session);
        $this->services->rateLimits->reset($uid);
        $marks->bindState($state);
        $this->services->repository->audit($uid, $uid, 'mfa_verified', 'passkey', $request->getClientIp());
        if ($needsChange || !$allowed->allows(MfaMethod::Passkey)) {
            return new JsonResponse([
                'status' => 'ok',
                'redirectUrl' => Module::getModuleURL('ucomfa/verify', [
                    'StateId' => $enrollment->startChange($state, $uid, MfaMethod::Passkey),
                ]),
            ]);
        }

        $this->services->reauth($this->session)->markVerified($uid, MfaMethod::Passkey);
        $state['saml:AuthnContextClassRef'] = $this->services->config->contextToAssert($state);
        $state[MfaFilter::STATE_COMPLETED] = true;
        $state[MfaFilter::STATE_VERIFIED_METHODS] = [MfaRepository::passkeyMethodId($passkey)];
        $cookie = empty($payload['rememberDevice'])
            ? null
            : $this->services->trustedDevices->issueDeviceCookie($uid, $request, MfaMethod::Passkey);
        $marks->record($state, $uid, MfaMethod::Passkey);
        State::saveState($state, MfaFilter::STAGE_VERIFY);

        $response = new JsonResponse([
            'status' => 'ok',
            'redirectUrl' => Module::getModuleURL('ucomfa/verify', ['StateId' => $stateId]),
        ]);

        if ($cookie !== null) {
            $response->headers->setCookie($cookie);
        }

        return $response;
    }


    public function passwordlessOptions(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, PasskeyLoginController::CSRF_SCOPE)) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }
        if (!$this->services->config->methods->global->allows(MfaMethod::Passkey)) {
            return self::refusedMethod();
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

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson();
        return $this->startCeremony('pwdless:' . $authStateId, $optionsJson);
    }


    public function passwordlessVerify(Request $request): JsonResponse
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, PasskeyLoginController::CSRF_SCOPE)) {
            return new JsonResponse(['error' => 'Invalid CSRF token'], Response::HTTP_FORBIDDEN);
        }
        if (!$this->services->config->methods->global->allows(MfaMethod::Passkey)) {
            return self::refusedMethod();
        }

        $payload = $this->decodeJson($request->getContent());
        $authStateId = is_string($payload['authStateId'] ?? null) ? $payload['authStateId'] : '';
        $credentialData = $payload['credential'] ?? null;
        if ($authStateId === '' || !is_array($credentialData)) {
            return new JsonResponse(['error' => 'Invalid request payload'], Response::HTTP_BAD_REQUEST);
        }

        $loaded = $this->loadPasswordlessState($authStateId);
        $optionsJson = $this->takeCeremony('pwdless:' . $authStateId);
        if ($loaded === null || $optionsJson === null) {
            return new JsonResponse(['error' => 'Passkey login challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        ['state' => $state, 'source' => $source] = $loaded;

        $checked = $this->checkPasskey(null, $credentialData, $optionsJson);
        if ($checked instanceof JsonResponse) {
            return $checked;
        }

        try {
            $attributes = $source->resolveUserAttributes($checked['stored']->uid);
        } catch (Throwable $e) {
            return $this->internalError(
                'Sign-in is temporarily unavailable. Please try again later.',
                $e,
                Response::HTTP_SERVICE_UNAVAILABLE,
            );
        }
        if ($attributes === null) {
            return new JsonResponse(
                ['error' => 'Account is unavailable or disabled in directory'],
                Response::HTTP_FORBIDDEN,
            );
        }

        if (!$this->services->config->methodsForLogin(['Attributes' => $attributes])->allows(MfaMethod::Passkey)) {
            return new JsonResponse(
                ['error' => 'Your account cannot sign in with a Passkey. Use another sign-in method.'],
                Response::HTTP_FORBIDDEN,
            );
        }

        // Checked again: the passkey may have been used or removed while the directory answered
        $stored = $this->verifyPasskey($checked['stored']->uid, $credentialData, $optionsJson);
        if ($stored instanceof JsonResponse) {
            return $stored;
        }

        $this->services->repository->audit(
            $stored->uid,
            $stored->uid,
            'mfa_verified',
            'passwordless',
            $request->getClientIp(),
        );

        $state[PasskeyLoginController::STATE_VERIFIED_UID] = $stored->uid;
        $state[PasskeyLoginController::STATE_VERIFIED_ATTRS] = $attributes;
        $state[MfaFilter::STATE_PASSKEY_ID] = MfaRepository::passkeyMethodId($stored);

        $state[Passkey::AUTHID_KEY] = $source->getAuthId();
        State::saveState($state, Passkey::STAGE_LOGIN);

        return new JsonResponse([
            'status' => 'ok',
            'redirectUrl' => Module::getModuleURL('ucomfa/passkey/login', [
                'AuthState' => $authStateId,
                'complete' => '1',
            ]),
        ]);
    }


    public function reauthOptions(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request, MfaMethod::Passkey);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];

        $credentials = $this->services->repository->listWebAuthnCredentials($uid);
        if ($credentials === []) {
            return new JsonResponse(['error' => 'No Passkeys enrolled'], Response::HTTP_BAD_REQUEST);
        }

        $optionsJson = $this->services->webAuthn->createAuthenticationOptionsJson($credentials);
        return $this->startCeremony('reauth:' . $uid, $optionsJson);
    }


    public function reauthVerify(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request, MfaMethod::Passkey);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];

        $optionsJson = $this->takeCeremony('reauth:' . $uid);
        if ($optionsJson === null) {
            return new JsonResponse(['error' => 'Re-authentication challenge expired'], Response::HTTP_BAD_REQUEST);
        }

        $payload = $this->decodeJson($request->getContent());
        $credentialData = $payload['credential'] ?? null;
        if (!is_array($credentialData)) {
            return new JsonResponse(['error' => 'Missing credential payload'], Response::HTTP_BAD_REQUEST);
        }

        $passkey = $this->verifyPasskey($uid, $credentialData, $optionsJson);
        if ($passkey instanceof JsonResponse) {
            return $passkey;
        }

        $this->services->rateLimits->reset($uid);
        $this->services->reauth($this->session)->markVerified($uid, MfaMethod::Passkey);
        $this->services->repository->audit($uid, $uid, 'mfa_reauth', 'passkey', $request->getClientIp());

        return new JsonResponse(['status' => 'ok']);
    }


    public function reauthTotpVerify(Request $request): JsonResponse
    {
        $portalAuth = $this->authenticatePortalRequest($request, MfaMethod::Totp);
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
        $this->services->reauth($this->session)->markVerified($uid, MfaMethod::Totp);
        $this->services->repository->audit($uid, $uid, 'mfa_reauth', 'totp', $request->getClientIp());

        return new JsonResponse(['status' => 'ok']);
    }


    /**
     * The portal user, if $method is allowed.
     *
     * @return array{uid: string, attributes: array<mixed>}|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function authenticatePortalRequest(Request $request, MfaMethod $method): array|JsonResponse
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
        $uid = $this->services->config->extractUid($attributes);
        if ($uid === null) {
            return new JsonResponse(['error' => 'Missing user identifier'], Response::HTTP_BAD_REQUEST);
        }
        if (!$this->services->portalMethods($this->session)->allowed($uid)->allows($method)) {
            return self::refusedMethod();
        }

        return ['uid' => $uid, 'attributes' => $attributes];
    }


    /**
     * Who registers a passkey: the user of a pending login enrolling a method (with its stateId), or the
     * portal user, who needs a recent MFA verification when another method already exists.
     *
     * @return array{
     *     uid: string,
     *     attributes: array<mixed>,
     *     challengeKey: string,
     *     state: array<string, mixed>|null,
     *     methods: list<string>,
     * }|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function authenticateRegistration(Request $request): array|JsonResponse
    {
        $stateId = $this->decodeJson($request->getContent())['stateId'] ?? null;
        if ($stateId !== null) {
            return $this->authenticateEnrollment($request, $stateId);
        }

        $portalAuth = $this->authenticatePortalRequest($request, MfaMethod::Passkey);
        if ($portalAuth instanceof JsonResponse) {
            return $portalAuth;
        }
        $uid = $portalAuth['uid'];
        $allowed = $this->services->portalMethods($this->session)->allowed($uid);
        $methods = $this->services->repository->methodIds($uid);
        if ($methods !== [] && !$this->services->reauth($this->session)->isRecentlyVerified($uid, $allowed)) {
            return self::reauthRequired();
        }

        return $portalAuth + ['challengeKey' => 'reg:' . $uid, 'state' => null, 'methods' => $methods];
    }


    /**
     * @return array{
     *     uid: string,
     *     attributes: array<mixed>,
     *     challengeKey: string,
     *     state: array<string, mixed>,
     *     methods: list<string>,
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
        if (!$this->services->config->methodsForLogin($state)->allows(MfaMethod::Passkey)) {
            return self::refusedMethod();
        }
        /** @var array<string, mixed> $state */
        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];

        return [
            'uid' => $uid,
            'attributes' => $attributes,
            'challengeKey' => 'enroll:' . $stateId,
            'state' => $state,
            'methods' => [],
        ];
    }


    private static function reauthRequired(): JsonResponse
    {
        return new JsonResponse(['error' => 'Recent MFA verification required'], Response::HTTP_FORBIDDEN);
    }


    private static function refusedMethod(): JsonResponse
    {
        return new JsonResponse(['error' => AllowedMethods::REFUSED], Response::HTTP_FORBIDDEN);
    }


    /**
     * The pending login and the Passkey source that completes it: its own, or the one configured in ucomfa:Login.
     *
     * @return array{state: array<mixed>, source: \SimpleSAML\Module\ucomfa\Auth\Source\Passkey}|null
     */
    private function loadPasswordlessState(string $authStateId): ?array
    {
        // Without the URL, State::loadState() throws on a wrong stage instead of redirecting
        $rawId = State::parseStateID($authStateId)['id'];
        if (!is_string($rawId)) {
            return null;
        }

        try {
            $state = State::loadState($rawId, Passkey::STAGE_LOGIN, true);

            return is_array($state) ? ['state' => $state, 'source' => Passkey::ofState($state)] : null;
        } catch (Throwable) {
            // It may be of a ucomfa:Login page
        }

        try {
            $state = State::loadState($rawId, Login::STAGE_LOGIN, true);
            $source = is_array($state) ? Login::ofState($state)->passkeySource($state) : null;
        } catch (Throwable $e) {
            Logger::warning('ucomfa: passkey login refused: ' . $e->getMessage());
            return null;
        }

        return is_array($state) && $source !== null
            ? ['state' => Login::completedBy($source->getAuthId(), $state), 'source' => $source]
            : null;
    }


    /**
     * Verifies the browser's answer and stores the new state of the passkey.
     *
     * @param array<array-key, mixed> $credentialData
     */
    private function verifyPasskey(
        string $uid,
        array $credentialData,
        string $optionsJson,
    ): WebAuthnCredential|JsonResponse {
        $checked = $this->checkPasskey($uid, $credentialData, $optionsJson);
        if ($checked instanceof JsonResponse) {
            return $checked;
        }

        $this->services->repository->updateWebAuthnUsage(
            id: $checked['stored']->id,
            publicKeyRecord: $this->services->webAuthn->serializeCredentialRecord($checked['updated']),
        );

        return $checked['stored'];
    }


    /**
     * Verifies the browser's answer without storing anything. $uid is null in a passwordless login.
     *
     * @param array<array-key, mixed> $credentialData
     * @return array{
     *     stored: \SimpleSAML\Module\ucomfa\Model\WebAuthnCredential,
     *     updated: \Webauthn\CredentialRecord,
     * }|\Symfony\Component\HttpFoundation\JsonResponse
     */
    private function checkPasskey(?string $uid, array $credentialData, string $optionsJson): array|JsonResponse
    {
        try {
            // webauthn-lib rejects a response whose id and rawId differ
            $id = $credentialData['id'] ?? null;
            $stored = is_string($id) ? $this->services->repository->findWebAuthnCredentialById($id) : null;
            if ($stored === null || ($uid !== null && $stored->uid !== $uid)) {
                return new JsonResponse(['error' => 'Passkey not recognized'], Response::HTTP_UNAUTHORIZED);
            }

            $updated = $this->services->webAuthn->verifyAuthentication(
                (string) json_encode($credentialData, JSON_THROW_ON_ERROR),
                $optionsJson,
                $stored->publicKeyRecord,
                $stored->uid,
            );
        } catch (Throwable $e) {
            return $this->internalError('Passkey verification failed', $e, Response::HTTP_UNAUTHORIZED);
        }

        return ['stored' => $stored, 'updated' => $updated];
    }


    private function startCeremony(string $key, string $optionsJson): JsonResponse
    {
        $this->session->setData(self::SESSION_CHALLENGE_TYPE, $key, $optionsJson, 300);

        return new JsonResponse($this->decodeJson($optionsJson));
    }


    /**
     * The options of a pending ceremony, usable only once.
     */
    private function takeCeremony(string $key): ?string
    {
        $optionsJson = $this->session->getData(self::SESSION_CHALLENGE_TYPE, $key);
        $this->session->deleteData(self::SESSION_CHALLENGE_TYPE, $key);

        return is_string($optionsJson) && $optionsJson !== '' ? $optionsJson : null;
    }


    private function internalError(string $error, Throwable $e, int $status): JsonResponse
    {
        Logger::warning('ucomfa: ' . $error . ': ' . $e::class . ': ' . $e->getMessage());

        return new JsonResponse(['error' => $error], $status);
    }


    private function userAuth(): Simple
    {
        return $this->authOverride ?? $this->services->portalAuth($this->session);
    }


    /**
     * @return array<mixed>
     */
    private function decodeJson(string $json): array
    {
        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
