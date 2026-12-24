<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function count;
use function is_array;
use function is_string;
use function json_decode;
use function str_contains;
use function trim;

/**
 * User self-service MFA management portal (/module.php/ucomfa/).
 */
final class PortalController
{
    private const string CSRF_SCOPE = 'portal';

    private const string SESSION_PENDING_TOTP = 'ucomfa:pending_totp';

    public const string SESSION_FRESH_CODES = 'ucomfa:fresh_recovery_codes';

    private const string SESSION_FLASH = 'ucomfa:portal_flash';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    private ?Simple $authOverride;


    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?Simple $authOverride = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->authOverride = $authOverride;
    }


    public function index(Request $request): Response
    {
        $auth = $this->userAuth();
        $auth->requireAuth();

        [$uid, $displayName] = $this->resolveUserIdentity($auth);

        if ($request->query->get('reauth') === '1') {
            $auth->login(['ForceAuthn' => true, 'ReturnTo' => Module::getModuleURL('ucomfa/')]);
        }

        $passkeys = $this->services->repository->listWebAuthnCredentials($uid);
        $totp = $this->services->repository->getTotp($uid);
        $unusedCodesCount = $this->services->repository->countRecoveryCodes($uid);
        $trustedDevices = $this->services->repository->listActiveTrustedDevices($uid);
        $hasMfa = $passkeys !== [] || $totp !== null;
        $methods = $this->services->portalMethods($this->session);
        $allowed = $methods->allowed($uid);
        $reauthValid = !$hasMfa || $this->services->reauth($this->session)->isRecentlyVerified($uid, $allowed);

        $flash = $this->consumeFlash();

        $t = new Template($this->sspConfig, 'ucomfa:portal/index.twig');
        $t->data['uid'] = $uid;
        $t->data['displayName'] = $displayName;
        $t->data['organization'] = $this->services->config->organization;
        $t->data['passkeys'] = $passkeys;
        $t->data['totp'] = $totp;
        $t->data['hasMfa'] = $hasMfa;
        $t->data['hasPasskey'] = $passkeys !== [];
        $t->data['hasTotp'] = $totp !== null;
        $t->data['areMethodsKnown'] = $methods->find($uid) !== null;
        $t->data['hasAllowedMethod'] = $this->services->repository->hasMethod($uid, $allowed);
        $t->data['allowedMethods'] = $allowed->values();
        $t->data['allowsPasskey'] = $allowed->allows(MfaMethod::Passkey);
        $t->data['allowsTotp'] = $allowed->allows(MfaMethod::Totp);
        $t->data['allowsRecoveryCodes'] = $allowed->allows(MfaMethod::RecoveryCodes);
        $t->data['unusedCodesCount'] = $unusedCodesCount;
        $t->data['trustedDevices'] = $trustedDevices;
        $t->data['reauthValid'] = $reauthValid;
        $t->data['flash'] = $flash;
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);
        $t->data['totpSetupUrl'] = Module::getModuleURL('ucomfa/totp/setup');
        $t->data['recoveryCodesUrl'] = Module::getModuleURL('ucomfa/recovery-codes');
        $t->data['registerOptionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/register-options');
        $t->data['registerVerifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/register-verify');
        $t->data['reauthWebAuthnOptionsUrl'] = Module::getModuleURL('ucomfa/api/reauth/webauthn-options');
        $t->data['reauthWebAuthnVerifyUrl'] = Module::getModuleURL('ucomfa/api/reauth/webauthn-verify');
        $t->data['reauthTotpVerifyUrl'] = Module::getModuleURL('ucomfa/api/reauth/totp-verify');
        $t->data['revokeBaseUrl'] = Module::getModuleURL('ucomfa/revoke');
        $t->data['reauthUrl'] = Module::getModuleURL('ucomfa/', ['reauth' => '1']);
        $t->data['logoutUrl'] = Module::getModuleURL('ucomfa/logout');

        return $t;
    }


    public function logout(Request $request): Response
    {
        if (!$this->services->csrf($this->session)->isValidRequest($request, self::CSRF_SCOPE)) {
            $this->setFlash('error', Translate::noop('The request is not valid or the page has expired.'));

            return $this->index(new Request())->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        $auth = $this->userAuth();
        if ($auth->isAuthenticated()) {
            [$uid] = $this->resolveUserIdentity($auth);
            $this->services->sessionMark($this->session)->clear($uid);
            $this->services->reauth($this->session)->clear($uid);
            $this->services->portalMethods($this->session)->clear($uid);
        }
        $auth->logout(Module::getModuleURL('ucomfa/'));

        return new RedirectResponse(Module::getModuleURL('ucomfa/'));
    }


    public function totpSetup(Request $request): Response
    {
        $auth = $this->userAuth();
        $auth->requireAuth();

        [$uid, , $mail] = $this->resolveUserIdentity($auth);
        $accountLabel = $mail !== '' ? $mail : $uid;
        $csrf = $this->services->csrf($this->session);
        $isJson = $this->wantsJson($request);

        $allowed = $this->services->portalMethods($this->session)->allowed($uid);
        if (!$allowed->allows(MfaMethod::Totp)) {
            return $this->refuseMethod($uid, $isJson);
        }

        $methods = $this->services->repository->methodIds($uid);
        if ($methods !== [] && !$this->services->reauth($this->session)->isRecentlyVerified($uid, $allowed)) {
            return $this->askForReauth($isJson);
        }

        if (!$request->isMethod('POST')) {
            $pendingSecret = $this->services->totp->generateSecret();
            $this->session->setData(self::SESSION_PENDING_TOTP, $uid, $pendingSecret, 600);

            if ($isJson) {
                $uri = $this->services->totp->getProvisioningUri($pendingSecret, $accountLabel);
                $qrSvg = $this->services->totp->renderQrCodeSvg($uri);

                return (new JsonResponse([
                    'qrSvg' => $qrSvg,
                    'secret' => $pendingSecret,
                    'csrfToken' => $csrf->token(self::CSRF_SCOPE),
                ]))->setCache(['no_store' => true]);
            }

            return $this->renderTotpSetup($uid, $accountLabel, $pendingSecret, null);
        }

        $pendingSecret = $this->session->getData(self::SESSION_PENDING_TOTP, $uid);

        if (!$csrf->isValidRequest($request, self::CSRF_SCOPE)) {
            $errorMessage = Translate::noop('The page has expired. Please try again.');
            if ($isJson) {
                return new JsonResponse(['error' => $errorMessage], Response::HTTP_FORBIDDEN);
            }

            if (!is_string($pendingSecret) || $pendingSecret === '') {
                $pendingSecret = $this->services->totp->generateSecret();
                $this->session->setData(self::SESSION_PENDING_TOTP, $uid, $pendingSecret, 600);
            }

            return $this->renderTotpSetup($uid, $accountLabel, $pendingSecret, $errorMessage)
                ->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        if (!is_string($pendingSecret) || $pendingSecret === '') {
            $errorMessage = Translate::noop('The page has expired. Please try again.');
            $pendingSecret = $this->services->totp->generateSecret();
            $this->session->setData(self::SESSION_PENDING_TOTP, $uid, $pendingSecret, 600);
            if ($isJson) {
                return new JsonResponse(['error' => $errorMessage], Response::HTTP_BAD_REQUEST);
            }

            return $this->renderTotpSetup($uid, $accountLabel, $pendingSecret, $errorMessage)
                ->setStatusCode(Response::HTTP_BAD_REQUEST);
        }

        $postData = $request->request->all();
        if ($postData === [] && $isJson) {
            $decoded = json_decode($request->getContent(), true);
            if (is_array($decoded)) {
                $postData = $decoded;
            }
        }

        $rawCode = $postData['code'] ?? '';
        $code = is_string($rawCode) ? trim($rawCode) : '';
        $matchedStep = $this->services->totp->verifyCode($pendingSecret, $code);
        if ($matchedStep === null) {
            $errorMessage = Translate::noop('Invalid verification code. Please check your authenticator app.');
            if ($isJson) {
                return new JsonResponse(['error' => $errorMessage], Response::HTTP_BAD_REQUEST);
            }

            return $this->renderTotpSetup($uid, $accountLabel, $pendingSecret, $errorMessage)
                ->setStatusCode(Response::HTTP_BAD_REQUEST);
        }

        $event = $this->services->repository->getTotp($uid) !== null ? 'totp_replaced' : 'totp_enabled';
        $encrypted = $this->services->totp->encryptSecret($pendingSecret);
        $this->session->deleteData(self::SESSION_PENDING_TOTP, $uid);
        if ($event === 'totp_replaced') {
            if (!$this->services->repository->replaceTotp($uid, $encrypted)) {
                return $this->askForReauth($isJson);
            }
        } else {
            $this->services->repository->saveTotp($uid, $encrypted);
            if (!$this->services->portalMethods($this->session)->mayKeepNew($uid, $methods)) {
                $this->services->repository->deleteTotp($uid);

                return $this->askForReauth($isJson);
            }
        }
        $this->services->repository->updateTotpTimestep($uid, $matchedStep);

        $newCodes = $this->services->recoveryCodes->ensureOnFirstMethod($uid, $allowed);
        if ($methods === []) {
            $this->services->reauth($this->session)->markVerified($uid, MfaMethod::Totp);
        }
        $this->services->repository->audit($uid, $uid, $event, null, $request->getClientIp());
        $this->services->notifier->notify($mail, $uid, $event);

        if ($isJson) {
            return (new JsonResponse([
                'status' => 'ok',
                'recoveryCodes' => $newCodes,
                'redirectUrl' => Module::getModuleURL('ucomfa/'),
            ]))->setCache(['no_store' => true]);
        }

        if ($newCodes !== null) {
            $this->session->setData(self::SESSION_FRESH_CODES, $uid, $newCodes, 600);
            return new RedirectResponse(Module::getModuleURL('ucomfa/recovery-codes', ['initial' => '1']));
        }

        $this->setFlash('success', $event === 'totp_replaced'
            ? Translate::noop('Authenticator app (TOTP) replaced successfully.')
            : Translate::noop('Authenticator app (TOTP) enabled successfully.'));
        return new RedirectResponse(Module::getModuleURL('ucomfa/'));
    }


    public function recoveryCodes(Request $request): Response
    {
        $auth = $this->userAuth();
        $auth->requireAuth();

        [$uid, , $mail] = $this->resolveUserIdentity($auth);
        $isJson = $this->wantsJson($request);
        $allowed = $this->services->portalMethods($this->session)->allowed($uid);
        if (!$allowed->allows(MfaMethod::RecoveryCodes)) {
            return $this->refuseMethod($uid, $isJson);
        }

        $csrf = $this->services->csrf($this->session);
        $hasMfa = $this->services->repository->hasAnyMethod($uid);
        $reauthValid = $this->services->reauth($this->session)->isRecentlyVerified($uid, $allowed);

        $freshCodes = $this->session->getData(self::SESSION_FRESH_CODES, $uid);
        $codesList = is_array($freshCodes) ? array_values($freshCodes) : null;
        if ($codesList !== null) {
            $this->session->deleteData(self::SESSION_FRESH_CODES, $uid);
        }

        $errorMessage = null;

        if ($request->isMethod('POST')) {
            if (!$csrf->isValidRequest($request, self::CSRF_SCOPE)) {
                $errorMessage = Translate::noop('The page has expired. Please try again.');
                if ($isJson) {
                    return new JsonResponse(['error' => $errorMessage], Response::HTTP_FORBIDDEN);
                }

                return $this->renderRecoveryCodes($uid, $codesList, $reauthValid, $errorMessage)
                    ->setStatusCode(Response::HTTP_FORBIDDEN);
            }

            if (!$hasMfa) {
                $errorMessage = Translate::noop(
                    'Recovery codes are generated when you set up your first Passkey or authenticator app.',
                );
                if ($isJson) {
                    return new JsonResponse(['error' => $errorMessage], Response::HTTP_FORBIDDEN);
                }

                return $this->renderRecoveryCodes($uid, null, $reauthValid, null)
                    ->setStatusCode(Response::HTTP_FORBIDDEN);
            }

            if (!$reauthValid) {
                $errorMessage = Translate::noop(
                    'Recent MFA verification is required before regenerating recovery codes.',
                );
                if ($isJson) {
                    return new JsonResponse(['error' => $errorMessage], Response::HTTP_FORBIDDEN);
                }

                return $this->renderRecoveryCodes($uid, null, false, $errorMessage)
                    ->setStatusCode(Response::HTTP_FORBIDDEN);
            }

            $codesList = $this->services->recoveryCodes->generateForUser($uid);
            $this->services->repository->audit($uid, $uid, 'recovery_codes_generated', null, $request->getClientIp());
            $this->services->notifier->notify($mail, $uid, 'recovery_codes_generated');

            if ($isJson) {
                return (new JsonResponse([
                    'status' => 'ok',
                    'codes' => $codesList,
                    'unusedCount' => count($codesList),
                ]))->setCache(['no_store' => true]);
            }
        }

        return $this->renderRecoveryCodes(
            $uid,
            $codesList,
            $reauthValid,
            $errorMessage,
            $request->query->get('initial') === '1',
        );
    }


    public function revoke(Request $request, string $type, string $id = ''): Response
    {
        $auth = $this->userAuth();
        $auth->requireAuth();

        [$uid, , $mail] = $this->resolveUserIdentity($auth);
        $csrf = $this->services->csrf($this->session);

        if (!$csrf->isValidRequest($request, self::CSRF_SCOPE)) {
            $this->setFlash('error', Translate::noop('The request is not valid or the page has expired.'));

            return $this->index(new Request())->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        $hasMfa = $this->services->repository->hasAnyMethod($uid);
        $allowed = $this->services->portalMethods($this->session)->allowed($uid);
        if ($hasMfa && !$this->services->reauth($this->session)->isRecentlyVerified($uid, $allowed)) {
            $this->setFlash('error', Translate::noop('Please re-verify your MFA before making changes.'));

            return $this->index(new Request())->setStatusCode(Response::HTTP_FORBIDDEN);
        }

        $ip = $request->getClientIp();
        $response = new RedirectResponse(Module::getModuleURL('ucomfa/'));

        switch ($type) {
            case 'passkey':
                $credId = (int) $id;
                if ($credId > 0 && $this->services->repository->deleteWebAuthnCredential($credId, $uid)) {
                    $this->services->repository->audit($uid, $uid, 'passkey_removed', (string) $credId, $ip);
                    $this->services->notifier->notify($mail, $uid, 'passkey_removed');
                    $this->setFlash('success', Translate::noop('Passkey removed.'));
                }
                break;

            case 'totp':
                if ($this->services->repository->deleteTotp($uid)) {
                    $this->services->repository->audit($uid, $uid, 'totp_disabled', null, $ip);
                    $this->services->notifier->notify($mail, $uid, 'totp_disabled');
                    $this->setFlash('success', Translate::noop('Authenticator app (TOTP) disabled.'));
                }
                break;

            case 'recovery':
                if ($this->services->repository->deleteAllRecoveryCodes($uid) > 0) {
                    $this->services->repository->audit($uid, $uid, 'recovery_codes_removed', null, $ip);
                    $this->services->notifier->notify($mail, $uid, 'recovery_codes_removed');
                    $this->setFlash('success', Translate::noop('Recovery codes removed.'));
                }
                break;

            case 'trusted':
                if ($id !== '') {
                    $this->services->repository->deleteTrustedDevice((int) $id, $uid);
                } else {
                    $this->services->repository->deleteAllTrustedDevices($uid);
                }
                $this->services->repository->audit($uid, $uid, 'trusted_devices_revoked', null, $ip);
                $this->services->notifier->notify($mail, $uid, 'trusted_devices_revoked');
                $response->headers->setCookie($this->services->trustedDevices->clearCookie($request));
                $this->setFlash('success', Translate::noop('Trusted devices revoked.'));
                break;

            case 'all':
                $this->services->repository->revokeAllForUser($uid);
                $this->services->sessionMark($this->session)->clear($uid);
                $this->services->reauth($this->session)->clear($uid);
                $this->services->repository->audit($uid, $uid, 'user_revoke_all', null, $ip);
                $this->services->notifier->notify($mail, $uid, 'user_revoke_all');
                $response->headers->setCookie($this->services->trustedDevices->clearCookie($request));
                $this->setFlash('success', Translate::noop('All MFA methods have been disabled.'));
                break;

            default:
                throw new Error\BadRequest('Unknown revocation type: ' . $type);
        }

        return $response;
    }


    private function askForReauth(bool $isJson): Response
    {
        $errorMessage = Translate::noop('Please re-verify your MFA before making changes.');
        if ($isJson) {
            return new JsonResponse(['error' => $errorMessage], Response::HTTP_FORBIDDEN);
        }
        $this->setFlash('error', $errorMessage);

        return $this->index(new Request())->setStatusCode(Response::HTTP_FORBIDDEN);
    }


    private function refuseMethod(string $uid, bool $isJson): Response
    {
        if ($isJson) {
            return new JsonResponse(['error' => AllowedMethods::REFUSED], Response::HTTP_FORBIDDEN);
        }
        // Otherwise the page asks to sign in again
        if ($this->services->portalMethods($this->session)->find($uid) !== null) {
            $this->setFlash('error', AllowedMethods::REFUSED);
        }

        return $this->index(new Request())->setStatusCode(Response::HTTP_FORBIDDEN);
    }


    private function renderTotpSetup(string $uid, string $accountLabel, string $secret, ?string $errorMessage): Template
    {
        $uri = $this->services->totp->getProvisioningUri($secret, $accountLabel);
        $qrSvg = $this->services->totp->renderQrCodeSvg($uri);

        $t = new Template($this->sspConfig, 'ucomfa:portal/register_totp.twig');
        $t->setCache(['no_store' => true]);
        $t->data['uid'] = $uid;
        $t->data['secret'] = $secret;
        $t->data['qrSvg'] = $qrSvg;
        $t->data['errorMessage'] = $errorMessage;
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);
        $t->data['setupUrl'] = Module::getModuleURL('ucomfa/totp/setup');
        $t->data['portalUrl'] = Module::getModuleURL('ucomfa/');

        return $t;
    }


    /**
     * @param list<mixed>|null $freshCodes
     */
    private function renderRecoveryCodes(
        string $uid,
        ?array $freshCodes,
        bool $reauthValid,
        ?string $errorMessage,
        bool $isInitial = false,
    ): Template {
        $t = new Template($this->sspConfig, 'ucomfa:portal/recovery_codes.twig');
        $t->setCache(['no_store' => true]);
        $t->data['uid'] = $uid;
        $t->data['organization'] = $this->services->config->organization;
        $t->data['freshCodes'] = $freshCodes;
        $t->data['unusedCount'] = $this->services->repository->countRecoveryCodes($uid);
        $t->data['hasMfa'] = $this->services->repository->hasAnyMethod($uid);
        $t->data['reauthValid'] = $reauthValid;
        $t->data['isInitial'] = $isInitial;
        $t->data['errorMessage'] = $errorMessage;
        $t->data['csrfField'] = CsrfService::FIELD_NAME;
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);
        $t->data['recoveryCodesUrl'] = Module::getModuleURL('ucomfa/recovery-codes');
        $t->data['portalUrl'] = Module::getModuleURL('ucomfa/');
        $t->data['reauthUrl'] = Module::getModuleURL('ucomfa/', ['reauth' => '1']);

        return $t;
    }


    private function userAuth(): Simple
    {
        return $this->authOverride ?? $this->services->portalAuth($this->session);
    }


    /**
     * @return array{0: string, 1: string, 2: string}
     */
    private function resolveUserIdentity(Simple $auth): array
    {
        $attributes = $auth->getAttributes();
        $config = $this->services->config;
        $uid = $config->extractUid($attributes);
        if ($uid === null) {
            throw new Error\Exception('Authenticated user is missing attribute: ' . $config->uidAttribute);
        }

        $displayName = $config->extractFirstAttribute($attributes, $config->displayNameAttribute) ?? $uid;
        $mail = $config->extractFirstAttribute($attributes, $config->mailAttribute) ?? '';

        return [$uid, $displayName, $mail];
    }


    private function setFlash(string $type, string $message): void
    {
        $this->session->setData(self::SESSION_FLASH, 'msg', ['type' => $type, 'message' => $message], 120);
    }


    /**
     * @return array{type: string, message: string}|null
     */
    private function consumeFlash(): ?array
    {
        $flash = $this->session->getData(self::SESSION_FLASH, 'msg');
        $this->session->deleteData(self::SESSION_FLASH, 'msg');
        if (!is_array($flash) || !is_string($flash['type'] ?? null) || !is_string($flash['message'] ?? null)) {
            return null;
        }

        return ['type' => $flash['type'], 'message' => $flash['message']];
    }


    private function wantsJson(Request $request): bool
    {
        return str_contains((string) $request->headers->get('Accept', ''), 'application/json')
            || $request->headers->get('X-Requested-With') === 'XMLHttpRequest';
    }
}
