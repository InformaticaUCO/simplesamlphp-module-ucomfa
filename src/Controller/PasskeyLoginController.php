<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function is_array;
use function is_string;

/**
 * Renders the passwordless Passkey login page and completes login once WebAuthn assertion succeeds.
 */
final class PasskeyLoginController
{
    public const string CSRF_SCOPE = 'passkey_login';

    public const string STATE_VERIFIED_UID = 'ucomfa:passkey_verified_uid';

    public const string STATE_VERIFIED_ATTRS = 'ucomfa:passkey_verified_attrs';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var callable(string): array<string, mixed> */
    private $stateLoader;

    /** @var callable(string): array<string, mixed> */
    private $inlineStateLoader;


    /**
     * @param (callable(string): array<string, mixed>)|null $stateLoader
     * @param (callable(string): array<string, mixed>)|null $inlineStateLoader
     */
    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?callable $stateLoader = null,
        ?callable $inlineStateLoader = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->stateLoader = $stateLoader ?? static function (string $stateId): array {
            /** @var array<string, mixed> $loaded */
            $loaded = State::loadState($stateId, Passkey::STAGE_LOGIN);

            return $loaded;
        };
        $this->inlineStateLoader = $inlineStateLoader ?? static function (string $stateId): array {
            /** @var array<string, mixed> $loaded */
            $loaded = State::loadState($stateId, UserPassBase::STAGEID);

            return $loaded;
        };
    }


    public function index(Request $request): Response
    {
        $authStateId = $request->query->get('AuthState');
        if (!is_string($authStateId) || $authStateId === '') {
            throw new Error\BadRequest('Missing AuthState parameter.');
        }

        $state = ($this->stateLoader)($authStateId);

        if ($request->query->get('complete') === '1') {
            $uid = $state[self::STATE_VERIFIED_UID] ?? null;
            $attrs = $state[self::STATE_VERIFIED_ATTRS] ?? null;
            if (is_string($uid) && $uid !== '' && is_array($attrs)) {
                $authId = is_string($state[Passkey::AUTHID_KEY] ?? null) ? $state[Passkey::AUTHID_KEY] : 'passkey';
                $source = Source::getById($authId);
                if (!$source instanceof Passkey) {
                    throw new Error\Exception('Invalid Passkey AuthSource: ' . $authId);
                }

                return $this->buildFinalizeResponse($source, $state, $uid, $attrs);
            }
        }

        $t = new Template($this->sspConfig, 'ucomfa:passkey_login.twig');
        $t->data['authStateId'] = $authStateId;
        $t->data['optionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/passwordless-options');
        $t->data['verifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/passwordless-verify');
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);
        $t->data['organization'] = $this->services->config->organization;

        return $t;
    }


    public function delegate(Request $request): Response
    {
        $all = $request->request->all();
        $authStateId = $all['AuthState'] ?? null;
        if (!is_string($authStateId) || $authStateId === '') {
            throw new Error\AuthSource('passkey', 'AuthState not found');
        }

        /** @var array<string, mixed> $state */
        $state = State::loadState($authStateId, UserPassBase::STAGEID);
        $source = Passkey::forInlineState($state, $this->services->config);
        if ($source === null) {
            throw new Error\BadRequest('Passkey login is not enabled for this AuthSource.');
        }

        return MultiAuth::delegateAuthentication($source->getAuthId(), $state);
    }


    public function completeInline(Request $request): Response
    {
        $authStateId = $request->query->get('AuthState');
        if (!is_string($authStateId) || $authStateId === '') {
            throw new Error\BadRequest('Missing AuthState parameter.');
        }

        $state = ($this->inlineStateLoader)($authStateId);
        $source = Passkey::forInlineState($state, $this->services->config);
        if ($source === null) {
            throw new Error\BadRequest('Passkey login is not enabled for this AuthSource.');
        }
        $uid = $state[self::STATE_VERIFIED_UID] ?? null;
        $attrs = $state[self::STATE_VERIFIED_ATTRS] ?? null;
        if (!is_string($uid) || $uid === '' || !is_array($attrs)) {
            throw new Error\BadRequest('Passkey verification not completed.');
        }

        return $this->buildFinalizeResponse($source, $state, $uid, $attrs);
    }


    /**
     * @param array<string, mixed> $state
     * @param array<array-key, mixed> $attrs
     */
    private function buildFinalizeResponse(Passkey $source, array $state, string $uid, array $attrs): RunnableResponse
    {
        unset($state[self::STATE_VERIFIED_UID], $state[self::STATE_VERIFIED_ATTRS], $state[Passkey::AUTHID_KEY]);

        return new RunnableResponse(
            [$source, 'finalizeLogin'],
            [$state, $uid, $attrs, $this->session, $this->services],
        );
    }
}
