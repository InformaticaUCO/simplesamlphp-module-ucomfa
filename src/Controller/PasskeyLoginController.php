<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Controller;

use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error;
use SimpleSAML\HTTP\RunnableResponse;
use SimpleSAML\Module;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\LoginRefusal;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function count;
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


    /**
     * @param (callable(string): array<string, mixed>)|null $stateLoader
     */
    public function __construct(
        ?Configuration $sspConfig = null,
        ?MfaServiceFactory $services = null,
        ?Session $session = null,
        ?callable $stateLoader = null,
    ) {
        $this->sspConfig = $sspConfig ?? Configuration::getInstance();
        $this->services = $services ?? new MfaServiceFactory();
        $this->session = $session ?? Session::getSessionFromRequest();
        $this->stateLoader = $stateLoader ?? static function (string $stateId): array {
            /** @var array<string, mixed> $loaded */
            $loaded = State::loadState($stateId, Passkey::STAGE_LOGIN);

            return $loaded;
        };
    }


    public function index(Request $request): Response
    {
        Passkey::checkIsAllowed($this->services->config);

        $authStateId = $request->query->get('AuthState');
        if (!is_string($authStateId) || $authStateId === '') {
            throw new Error\BadRequest('Missing AuthState parameter.');
        }

        $state = ($this->stateLoader)($authStateId);

        if ($request->query->get('complete') === '1') {
            $uid = $state[self::STATE_VERIFIED_UID] ?? null;
            $attrs = $state[self::STATE_VERIFIED_ATTRS] ?? null;
            if (is_string($uid) && $uid !== '' && is_array($attrs)) {
                $source = Passkey::ofState($state);
                unset($state[self::STATE_VERIFIED_UID], $state[self::STATE_VERIFIED_ATTRS]);
                unset($state[Passkey::AUTHID_KEY]);
                $passkeyId = $state[MfaFilter::STATE_PASSKEY_ID] ?? null;
                if (!$this->services->repository->stillHasMethods($uid, [$passkeyId])) {
                    State::deleteState($state);

                    return new RunnableResponse(
                        [State::class, 'throwException'],
                        [$state, LoginRefusal::onPasskeyRemoved($uid, $state, $this->services->config)],
                    );
                }

                return new RunnableResponse(
                    [$source, 'finalizeLogin'],
                    [$state, $uid, $attrs, $this->session, $this->services],
                );
            }
        }

        $t = new Template($this->sspConfig, 'ucomfa:passkey_login.twig');
        $t->data['authStateId'] = $authStateId;
        $t->data['optionsUrl'] = Module::getModuleURL('ucomfa/api/webauthn/passwordless-options');
        $t->data['verifyUrl'] = Module::getModuleURL('ucomfa/api/webauthn/passwordless-verify');
        $t->data['csrfToken'] = $this->services->csrf($this->session)->token(self::CSRF_SCOPE);
        // MultiAuth skips its selector if only one source fits the request
        $sources = $state[MultiAuth::SOURCESID] ?? null;
        $t->data['hasSelector'] = is_array($sources) && count($sources) > 1;
        $t->data['organization'] = $this->services->config->organization;

        return $t;
    }
}
