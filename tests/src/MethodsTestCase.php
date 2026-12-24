<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use DOMDocument;
use DOMElement;
use DOMNodeList;
use DOMXPath;
use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Module\saml\Error as SamlError;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAttestation;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_map;
use function is_string;
use function json_decode;
use function json_encode;
use function libxml_clear_errors;
use function libxml_use_internal_errors;
use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

/**
 * A browser of alice that signs in, verifies and uses the portal under the `methods` setting.
 */
abstract class MethodsTestCase extends MfaTestCase
{
    protected const int LOGIN_TIME = 1700000000;

    protected const array ADMIN = ['role' => ['admin']];

    /** Everything is allowed, except for the users with ADMIN */
    protected const array ADMINS_NEED_PASSKEY = [
        'restrict' => [['attributes' => self::ADMIN, 'allowed' => ['passkey']]],
    ];


    protected Configuration $sspConfig;

    protected MfaServiceFactory $services;

    protected RecordingNotifier $notifier;

    protected Session $session;

    /** @var array<string, string> */
    protected array $cookies = [];

    /** @var array<mixed>|null The state of the login that /verify completed */
    protected ?array $resumed = null;

    /** @var non-empty-string */
    protected string $secret = 'JBSWY3DPEHPK3PXP';

    protected ?Es256KeyPair $key = null;

    private int $passkeyUses = 0;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig(extra: [
            'module.enable' => ['core' => true, 'exampleauth' => true, 'multiauth' => true, 'ucomfa' => true],
        ]);
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['alice' => ['uid' => ['alice']]]],
            'eid-cert' => ['exampleauth:UserClick', 'users' => ['alice' => ['uid' => ['alice']]]],
        ]), 'authsources.php');
        $this->notifier = new RecordingNotifier();
        $this->useMethods([]);
        $this->newBrowser();
    }


    /**
     * @param array<string, mixed> $methods
     * @param array<string, mixed> $extra
     */
    protected function useMethods(array $methods, array $extra = []): void
    {
        $config = Configuration::loadFromArray($extra + [
            'methods' => $methods,
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
            'skip_auth_sources' => ['passkey', 'eid-cert'],
        ]);
        Configuration::setPreLoadedConfig($config, 'module_ucomfa.php');
        $this->services = new MfaServiceFactory(
            MfaConfig::fromConfiguration($config),
            notifier: $this->notifier,
            sspConfig: $this->sspConfig,
            hasher: self::fastHasher(),
        );
    }


    protected function newBrowser(string $authority = self::IDP_AUTH): void
    {
        $this->cookies = [];
        $this->newSession($authority);
    }


    /** The browser is restarted: only the trusted-device cookie is left. */
    protected function newSession(string $authority = self::IDP_AUTH): void
    {
        $this->session = Session::getSessionFromRequest();
        foreach (
            [MfaFilter::SESSION_MFA_TYPE, 'ucomfa:reauth', 'ucomfa:allowed_methods', 'ucomfa:passwordless'] as $type
        ) {
            $this->session->deleteData($type, 'alice');
        }
        $this->loginSession($this->session, $authority, self::LOGIN_TIME);
    }


    protected function enrollTotp(): void
    {
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($this->secret));
    }


    protected function enrollPasskey(): void
    {
        $this->key = PasskeyAssertion::enroll($this->services, 'alice', 'cred-alice');
    }


    /** A valid code, also if it was already used in this test. */
    protected function code(): string
    {
        if ($this->services->repository->getTotp('alice') !== null) {
            $this->services->repository->deleteTotp('alice');
            $this->enrollTotp();
        }

        return TOTP::createFromSecret($this->secret)->now();
    }


    /**
     * @param array<string, list<string>> $attributes
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    protected function idpState(array $attributes = [], array $extra = []): array
    {
        return $extra + [
            'Attributes' => ['uid' => ['alice'], 'mail' => ['alice@example.org']] + $attributes,
            'Source' => ['auth' => self::IDP_AUTH],
        ];
    }


    /**
     * Runs MfaFilter: the StateId of /verify, or null if the login went through ($state is left as the filter did).
     *
     * @param array<mixed> $state
     */
    protected function filter(array &$state): ?string
    {
        $url = null;
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->services,
            session: $this->session,
            request: new Request(cookies: $this->cookies),
            redirectHandler: static function (string $to) use (&$url): void {
                $url = $to;
            },
        );
        $filter->process($state);
        parse_str((string) parse_url((string) $url, PHP_URL_QUERY), $query);

        $stateId = $query['StateId'] ?? null;

        return is_string($stateId) ? $stateId : null;
    }


    /**
     * The StateId of a login that MfaFilter sends to /verify.
     *
     * @param array<string, list<string>> $attributes
     * @param array<string, mixed> $extra
     */
    protected function pendingLogin(array $attributes = [], array $extra = []): string
    {
        $state = $this->idpState($attributes, $extra);
        $stateId = $this->filter($state);
        $this->assertNotNull($stateId, 'The login was not challenged');
        $this->assertArrayNotHasKey('saml:AuthnContextClassRef', $state);

        return $stateId;
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    protected function assertNotChallenged(array $attributes = []): void
    {
        $state = $this->idpState($attributes);
        $this->assertNull($this->filter($state), 'The login was challenged');
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);
    }


    /** The only element of $page that $query (XPath) finds. */
    protected function element(Response $page, string $query): DOMElement
    {
        $previous = libxml_use_internal_errors(true);
        $document = new DOMDocument();
        $document->loadHTML($page instanceof Template ? $page->getContents() : (string) $page->getContent());
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $found = (new DOMXPath($document))->query($query);
        $this->assertInstanceOf(DOMNodeList::class, $found);
        $this->assertCount(1, $found, $query);
        $element = $found->item(0);
        $this->assertInstanceOf(DOMElement::class, $element);

        return $element;
    }


    /**
     * @param callable(): mixed $login
     */
    protected function assertAnsweredWithAnError(callable $login): SamlError
    {
        try {
            $response = $login();
            if ($response instanceof Response) {
                $response->sendContent();
            }
        } catch (SamlError $e) {
            return $e;
        }
        self::fail('The SP did not get an error');
    }


    protected function openVerify(string $stateId): Response
    {
        return $this->verify(new Request(query: ['StateId' => $stateId]));
    }


    /**
     * @param array<string, string> $extra
     */
    protected function postVerify(string $stateId, string $method, string $code, array $extra = []): Response
    {
        return $this->verify(Request::create('/verify', 'POST', $extra + [
            'StateId' => $stateId,
            'method' => $method,
            'code' => $code,
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
        ]));
    }


    private function verify(Request $request): Response
    {
        $response = (new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            resumeHandler: function (array $state): Response {
                $this->resumed = $state;

                return new Response('RESUMED');
            },
        ))->index($request);
        $this->keepCookies($response);

        return $response;
    }


    /** Signs in with a password and TOTP, and trusts the device if asked. */
    protected function logInWithTotp(bool $remember = false): void
    {
        $response = $this->postVerify(
            $this->pendingLogin(),
            'totp',
            $this->code(),
            $remember ? ['remember_device' => '1'] : [],
        );
        $this->assertSame('RESUMED', $response->getContent());
    }


    /**
     * @param array<string, mixed> $body
     * @param array<string, list<string>> $portalAttributes
     */
    protected function api(
        string $endpoint,
        array $body = [],
        string $scope = 'verify',
        array $portalAttributes = [],
    ): JsonResponse {
        $api = new WebAuthnApiController($this->services, $this->session, $this->portalAuth($portalAttributes));
        $response = $api->$endpoint(Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token($scope),
        ], content: (string) json_encode($body)));
        $this->assertInstanceOf(JsonResponse::class, $response);
        $this->keepCookies($response);

        return $response;
    }


    /**
     * @param array<string, mixed> $extra
     */
    protected function verifyWithPasskey(string $stateId, array $extra = []): JsonResponse
    {
        $options = $this->api('authOptions', ['stateId' => $stateId]);
        $this->assertSame(200, $options->getStatusCode(), (string) $options->getContent());

        return $this->api('authVerify', $extra + [
            'stateId' => $stateId,
            'credential' => $this->assertion((string) $options->getContent()),
        ]);
    }


    /**
     * @return array<string, mixed>
     */
    protected function assertion(string $options): array
    {
        $this->assertNotNull($this->key);

        return PasskeyAssertion::credential(
            $options,
            'alice',
            'cred-alice',
            $this->key,
            counter: ++$this->passkeyUses,
        );
    }


    /**
     * @return array<string, mixed>
     */
    protected function attestation(JsonResponse $options, string $credentialId = 'cred-alice'): array
    {
        $this->key = Es256KeyPair::generate();

        return PasskeyAttestation::credential($this->json($options), $credentialId, $this->key);
    }


    /** Registers a passkey in the pending login $stateId. */
    protected function registerPasskeyInLogin(string $stateId): JsonResponse
    {
        $options = $this->api('registerOptions', ['stateId' => $stateId]);
        $this->assertSame(200, $options->getStatusCode(), (string) $options->getContent());

        return $this->api('registerVerify', [
            'stateId' => $stateId,
            'label' => 'Laptop',
            'credential' => $this->attestation($options),
        ]);
    }


    protected function portal(): PortalController
    {
        return new PortalController($this->sspConfig, $this->services, $this->session, $this->portalAuth([]));
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    private function portalAuth(array $attributes): Simple
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn($attributes + ['uid' => ['alice'], 'mail' => ['alice@example.org']]);

        return $auth;
    }


    protected function assertPage(Response $response, int $status = Response::HTTP_OK): Template
    {
        $this->assertInstanceOf(Template::class, $response);
        $this->assertSame($status, $response->getStatusCode());

        return $response;
    }


    /**
     * @return array<mixed>
     */
    protected function json(Response $response): array
    {
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);

        return $decoded;
    }


    /**
     * @return list<string> The reasons recorded with $action, newest first
     */
    protected function audited(string $action): array
    {
        return array_map(
            static fn ($entry): string => (string) $entry->reason,
            $this->services->repository->queryAuditLog(action: $action),
        );
    }


    private function keepCookies(Response $response): void
    {
        foreach ($response->headers->getCookies() as $cookie) {
            $this->cookies[$cookie->getName()] = (string) $cookie->getValue();
        }
    }
}
