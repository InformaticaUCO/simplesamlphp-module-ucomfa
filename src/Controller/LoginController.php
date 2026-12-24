<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function is_string;
use function time;
use function trim;

/**
 * The page of ucomfa:Login. It does not use the database: if that is down, MfaFilter answers the SP.
 */
final class LoginController
{
    private Configuration $sspConfig;

    private Session $session;


    public function __construct(
        ?Configuration $sspConfig = null,
        ?Session $session = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->session = $session ?? Session::getSessionFromRequest();
    }


    public function index(Request $request): Response
    {
        $authStateId = $request->query->all()['AuthState'] ?? null;
        if (!is_string($authStateId) || $authStateId === '') {
            throw new Error\BadRequest('Missing AuthState parameter.');
        }

        /** @var array<string, mixed> $state */
        $state = State::loadState($authStateId, Login::STAGE_LOGIN);
        $source = Login::ofState($state);
        $passwordSource = $source->passwordSource();
        $passkeySource = $source->passkeySource($state);
        $forcedUsername = Login::forcedUsername($state);
        $rememberUsername = $passwordSource->getRememberUsernameEnabled() && $forcedUsername === null;
        $usernameCookie = $passwordSource->getAuthId() . '-username';

        $username = $forcedUsername
            ?? self::nonEmptyString($state['core:username'] ?? null)
            ?? ($rememberUsername ? self::nonEmptyString($request->cookies->all()[$usernameCookie] ?? null) : null)
            ?? '';
        $error = null;

        $form = $request->isMethod('POST') ? $request->request->all() : [];
        $submittedUsername = is_string($form['username'] ?? null) ? trim($form['username']) : '';
        $password = is_string($form['password'] ?? null) ? $form['password'] : '';
        if ($submittedUsername !== '' || $password !== '') {
            $username = $forcedUsername ?? $submittedUsername;
            if ($rememberUsername) {
                self::rememberUsername($usernameCookie, $username, isset($form['remember_username']));
            }
            if ($passwordSource->isRememberMeEnabled() && isset($form['remember_me'])) {
                $state['RememberMe'] = true;
            }
            $error = $source->logInWithPassword($state, $username, $password);
        }

        $t = new Template($this->sspConfig, 'ucomfa:login.twig');
        // The names that core:loginuserpass.twig uses
        $t->data['formURL'] = Module::getModuleURL('ucomfa/login', ['AuthState' => $authStateId]);
        $t->data['username'] = $username;
        $t->data['forceUsername'] = $forcedUsername !== null;
        $t->data['rememberUsernameEnabled'] = $rememberUsername;
        $t->data['rememberUsernameChecked'] = $form !== []
            ? isset($form['remember_username'])
            : $passwordSource->getRememberUsernameChecked() || $request->cookies->has($usernameCookie);
        $t->data['rememberMeEnabled'] = $passwordSource->isRememberMeEnabled();
        $t->data['rememberMeChecked'] = $form !== []
            ? isset($form['remember_me'])
            : $passwordSource->isRememberMeChecked();
        $t->data['loginpage_links'] = $passwordSource->getLoginLinks();
        $t->data['errorcode'] = $error?->getErrorCode();
        $t->data['errorcodes'] = ($error?->getErrorCodes() ?? new Error\ErrorCodes())->getAllMessages();
        $t->data['errorparams'] = $error?->getParameters();
        $t->data['SPMetadata'] = $state['SPMetadata'] ?? null;
        $t->data['portalUrl'] = Module::getModuleURL('ucomfa/');
        $t->data['allowsPasskey'] = MfaConfig::fromConfiguration()->methods->global->allows(MfaMethod::Passkey);
        if ($passkeySource !== null) {
            $t->data['passkey'] = [
                'optionsUrl' => Module::getModuleURL('ucomfa/api/webauthn/passwordless-options'),
                'verifyUrl' => Module::getModuleURL('ucomfa/api/webauthn/passwordless-verify'),
                'csrfToken' => (new CsrfService($this->session))->token(PasskeyLoginController::CSRF_SCOPE),
                'authStateId' => $authStateId,
            ];
        }

        return $t;
    }


    private static function rememberUsername(string $cookie, string $username, bool $remember): void
    {
        $httpUtils = new Utils\HTTP();
        $httpUtils->setCookie($cookie, $username, [
            'expire' => time() + ($remember ? 3153600 : -300),
            'secure' => $httpUtils->isHTTPS(),
            'samesite' => $httpUtils->canSetSameSiteNone() ? 'None' : null,
        ], false);
    }


    private static function nonEmptyString(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
