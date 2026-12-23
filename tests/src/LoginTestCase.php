<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use SimpleSAML\Auth\Source;
use SimpleSAML\Configuration;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Controller\LoginController;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\Support\LoginCompleted;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyStub;
use SimpleSAML\Test\Module\ucomfa\Support\PasswordStub;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

use function bin2hex;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function random_bytes;

use const PHP_URL_QUERY;

/**
 * Starts logins with ucomfa:Login the way SimpleSAMLphp does, and submits its page.
 */
abstract class LoginTestCase extends MfaTestCase
{
    protected Configuration $sspConfig;

    protected MfaServiceFactory $services;

    protected Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        PasswordStub::reset();
        PasskeyStub::$logouts = 0;
        $_SERVER['REMOTE_ADDR'] = '198.51.100.1';
        $this->configure();
        $this->session = Session::getSessionFromRequest();
    }


    protected function tearDown(): void
    {
        unset($_SERVER['REMOTE_ADDR'], $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']);
        Module::$module_info = [];
        parent::tearDown();
    }


    /**
     * @param array<string, array<mixed>|null> $sources
     * @param array<string, mixed> $module
     * @param array<string, mixed> $ssp
     */
    protected function configure(
        array $sources = [],
        array $module = [],
        array $ssp = [],
        string $language = 'en',
    ): void {
        $this->sspConfig = $this->loadSspConfig($language, extra: $ssp + [
            'module.enable' => ['core' => true, 'multiauth' => true, 'ucomfa' => true],
        ]);
        Configuration::setPreLoadedConfig(Configuration::loadFromArray($sources + [
            'login' => ['ucomfa:Login', 'password_source' => 'userpass', 'passkey_source' => 'passkey'],
            'password-only' => ['ucomfa:Login', 'password_source' => 'userpass'],
            'userpass' => [PasswordStub::class],
            'passkey' => [PasskeyStub::class, 'static_users' => ['alice' => ['uid' => ['alice'], 'from' => ['passkey']]]],
            'evil' => ['ucomfa:Passkey', 'static_users' => ['alice' => ['uid' => ['alice'], 'from' => ['evil']]]],
        ]), 'authsources.php');
        $config = Configuration::loadFromArray($module + [
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
        ]);
        Configuration::setPreLoadedConfig($config, 'module_ucomfa.php');
        $this->services = $this->createServices(MfaConfig::fromConfiguration($config), $this->sspConfig);
    }


    /**
     * Starts a login and returns the AuthState of its page.
     *
     * @param array<string, mixed> $params
     * @param string|null $startedBy The MultiAuth that delegates the login, if any.
     */
    protected function start(string $authId = 'login', array $params = [], ?string $startedBy = null): string
    {
        $source = Source::getById($authId);
        $this->assertInstanceOf(Login::class, $source);
        $source->setTestDoubles(redirectHandler: static fn (string $url) => throw new Redirected($url));
        try {
            if ($startedBy !== null) {
                $state = $params + [
                    '\SimpleSAML\Auth\Source.id' => $startedBy,
                    '\SimpleSAML\Auth\Source.Return' => [LoginCompleted::class, 'handle'],
                    'LoginCompletedHandler' => [Source::class, 'loginCompleted'],
                ];
                $source->authenticate($state);
            } else {
                $source->initLogin([LoginCompleted::class, 'handle'], null, $params);
            }
        } catch (Redirected $redirected) {
            $this->assertStringContainsString('/module.php/ucomfa/login?', $redirected->url);
            parse_str((string) parse_url($redirected->url, PHP_URL_QUERY), $query);
            $this->assertIsString($query['AuthState'] ?? null);

            return $query['AuthState'];
        }
        self::fail('The page was not opened');
    }


    /**
     * @param array<string, string> $form
     * @param array<string, string> $cookies
     */
    protected function submit(string $authState, array $form, array $cookies = []): Template
    {
        return $this->page(new Request(
            query: ['AuthState' => $authState],
            request: $form,
            cookies: $cookies,
            server: ['REQUEST_METHOD' => 'POST'],
        ));
    }


    /**
     * @param array<string, string> $cookies
     */
    protected function open(string $authState, array $cookies = []): Template
    {
        return $this->page(new Request(query: ['AuthState' => $authState], cookies: $cookies));
    }


    /**
     * The state of the login that the password completes.
     *
     * @param array<string, string> $form
     * @return array<string, mixed>
     */
    protected function logIn(string $authState, string $username = 'alice', array $form = []): array
    {
        try {
            $this->submit($authState, $form + ['username' => $username, 'password' => 'secret']);
        } catch (LoginCompleted $completed) {
            return $completed->state;
        }
        self::fail('The login was not completed');
    }


    /**
     * The state of the login that a passkey of alice completes.
     *
     * @return array<string, mixed>
     */
    protected function logInWithPasskey(string $authState): array
    {
        $url = $this->verifyPasskey($authState);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $page = new PasskeyLoginController($this->sspConfig, $this->services, $this->session);
        try {
            $page->index(new Request(query: $query))->sendContent();
        } catch (LoginCompleted $completed) {
            return $completed->state;
        }
        self::fail('The login was not completed');
    }


    /**
     * The URL that finishes the login after a passkey of alice is accepted.
     */
    protected function verifyPasskey(string $authState): string
    {
        $options = $this->callApi('passwordlessOptions', ['authStateId' => $authState]);
        $this->assertSame(200, $options->getStatusCode(), (string) $options->getContent());
        $response = $this->answerWithPasskey($authState, (string) $options->getContent());
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        $answer = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($answer);
        $this->assertIsString($answer['redirectUrl'] ?? null);

        return $answer['redirectUrl'];
    }


    /**
     * @param array<string, mixed> $extra
     */
    protected function answerWithPasskey(string $authState, string $options, array $extra = []): JsonResponse
    {
        $id = 'cred-' . bin2hex(random_bytes(4));
        $key = PasskeyAssertion::enroll($this->services, 'alice', $id);

        return $this->callApi('passwordlessVerify', $extra + [
            'authStateId' => $authState,
            'credential' => PasskeyAssertion::credential($options, 'alice', $id, $key),
        ]);
    }


    /**
     * @param 'passwordlessOptions'|'passwordlessVerify' $endpoint
     * @param array<string, mixed> $body
     */
    protected function callApi(string $endpoint, array $body): JsonResponse
    {
        $token = $this->services->csrf($this->session)->token(PasskeyLoginController::CSRF_SCOPE);

        return (new WebAuthnApiController($this->services, $this->session))->$endpoint(Request::create(
            '/api',
            'POST',
            server: ['CONTENT_TYPE' => 'application/json', 'HTTP_X_CSRF_TOKEN' => $token],
            content: (string) json_encode($body),
        ));
    }


    private function page(Request $request): Template
    {
        $page = (new LoginController($this->sspConfig, $this->session))->index($request);
        $this->assertInstanceOf(Template::class, $page);

        return $page;
    }
}
