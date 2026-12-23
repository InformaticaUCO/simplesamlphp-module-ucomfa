<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use Closure;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use SimpleSAML\Auth\ProcessingChain;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Model\AuditEntry;
use SimpleSAML\Module\ucomfa\Model\WebAuthnCredential;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\LdapDirectoryStub;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\Test\Module\ucomfa\Support\UserPassStub;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

use function array_map;
use function json_decode;
use function json_encode;

/** A whole passwordless login whose attributes come from authproc, from both entry points. */
final class PasskeyAuthprocLoginTest extends MfaTestCase
{
    private const string RAW_ID = 'cred-alice-authproc';

    private const string UNAVAILABLE = '{"error":"Sign-in is temporarily unavailable. Please try again later."}';

    private const string NO_ACCOUNT = '{"error":"Account is unavailable or disabled in directory"}';

    private const array LDAP = [
        'class' => 'ldap:AttributeAddFromLDAP',
        'authsource' => 'ldap',
        'search.filter' => '(&(uid=%uid%)(objectClass=person))',
        'attributes' => ['mail'],
    ];


    public static int $idpFilterRuns = 0;

    /** @var \Closure(): void What happens while the directory answers */
    public static Closure $duringLookup;

    private MfaServiceFactory $services;

    private Session $session;

    private Es256KeyPair $key;

    private string $options = '';


    protected function setUp(): void
    {
        parent::setUp();
        self::$idpFilterRuns = 0;
        self::$duringLookup = static function (): void {
        };
        LdapDirectoryStub::reset();
        $sspConfig = $this->loadSspConfig(extra: [
            'module.enable' => ['core' => true, 'ldap' => true, 'ucomfa' => true],
            'authproc.idp' => [10 => ['class' => 'core:PHP', 'code' => self::class . '::$idpFilterRuns++;']],
        ]);
        $module = Configuration::loadFromArray([
            'rp_id' => 'localhost',
            'allowed_origins' => ['http://localhost'],
            'encryption_key' => self::ENCRYPTION_KEY,
        ]);
        Configuration::setPreLoadedConfig($module, 'module_ucomfa.php');
        $this->services = $this->createServices(
            MfaConfig::fromConfiguration($module),
            $sspConfig,
        );
        $this->session = Session::getSessionFromRequest();
        $this->key = PasskeyAssertion::enroll($this->services, 'alice', self::RAW_ID);
    }


    protected function tearDown(): void
    {
        LdapDirectoryStub::reset();
        Module::$module_info = [];
        parent::tearDown();
    }


    #[DataProvider('entryPoints')]
    public function testALoginGetsItsAttributesFromLdap(string $stage): void
    {
        LdapDirectoryStub::$entries['(&(uid=alice)(objectClass=person))'] = [['mail' => ['alice@example.org']]];
        $this->useFilter(self::LDAP);
        $stateId = $this->startLogin($stage);

        $response = $this->verify($stateId);

        $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        $this->assertSame(1, $this->storedCounter());
        $this->assertSame(['mfa_verified'], $this->auditedActions());
        $this->assertSame(
            ['uid' => ['alice'], 'mail' => ['alice@example.org']],
            $this->complete($stateId)['Attributes'] ?? null,
        );
    }


    #[DataProvider('entryPoints')]
    public function testOnlyTheAttributesOfTheLookupReachTheLoginAndTheIdpFiltersRunOnceAfterIt(string $stage): void
    {
        $this->usePhp('$attributes["mail"] = ["m"]; $attributes["uid"] = ["bob"]; $state["fromFilter"] = 1;'
            . ' $state["SPMetadata"] = ["entityid" => "evil"]; $state["LoginCompletedHandler"] = "evil";');
        $stateId = $this->startLogin($stage);

        $response = $this->verify($stateId);
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        $this->assertSame(0, self::$idpFilterRuns);
        $login = $this->complete($stateId);

        $this->assertSame(['uid' => ['alice'], 'mail' => ['m']], $login['Attributes'] ?? null);
        foreach (['fromFilter', 'SPMetadata', 'isPassive', 'ReturnCall', ProcessingChain::FILTERS_INDEX] as $key) {
            $this->assertArrayNotHasKey($key, $login);
        }
        $login['ReturnCall'] = [self::class, 'loginCompleted'];
        (new ProcessingChain(['entityid' => 'idp'], ['entityid' => 'sp']))->processState($login);
        $this->assertSame(1, self::$idpFilterRuns);
    }


    /**
     * @param array<string, mixed> $filter
     */
    #[DataProvider('refusals')]
    public function testARefusedLoginLeavesNoTrace(
        string $stage,
        array $filter,
        int $status,
        string $body,
        string $logged,
        bool $refuseBind = false,
    ): void {
        LdapDirectoryStub::$refuseBind = $refuseBind;
        $this->useFilter($filter);
        $stateId = $this->startLogin($stage);
        $before = $this->storedPasskey();

        $log = $this->captureLog(function () use ($stateId, $status, $body): void {
            $response = $this->verify($stateId);
            $this->assertSame($status, $response->getStatusCode());
            $this->assertSame($body, $response->getContent());
        });

        $this->assertStringContainsString($logged, $log);
        $this->assertEquals($before, $this->storedPasskey());
        $this->assertNull($before->lastUsedAt);
        $this->assertSame([], $this->auditedActions());
        $state = State::loadState($stateId, $stage);
        $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_UID, $state);
        $this->assertArrayNotHasKey(PasskeyLoginController::STATE_VERIFIED_ATTRS, $state);
        $this->assertSame([], $state['Attributes'] ?? null);
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(400, $this->verify($stateId)->getStatusCode(), 'The challenge was used twice');
    }


    /**
     * @return iterable<string, array{0: string, 1: array<string, mixed>, 2: int, 3: string, 4: string, 5?: bool}>
     */
    public static function refusals(): iterable
    {
        $php = static fn (string $code): array => ['class' => 'core:PHP', 'code' => $code];
        $noPassive = 'throw new \SimpleSAML\Module\saml\Error\NoPassive("responder", "consent page");';
        $cases = [
            'not in the directory' => [self::LDAP, 403, self::NO_ACCOUNT, 'required attribute "mail"'],
            'bind refused' => [self::LDAP, 503, self::UNAVAILABLE, 'ldaps://ldap.example.org', true],
            'exception' => [$php('throw new \Exception("secret");'), 503, self::UNAVAILABLE, 'secret'],
            'PHP error' => [$php('throw new \TypeError("secret");'), 503, self::UNAVAILABLE, 'secret'],
            'syntax error' => [$php('this is not PHP'), 503, self::UNAVAILABLE, 'ParseError'],
            'needs a page' => [
                $php('if ($state["isPassive"]) { ' . $noPassive . ' }'),
                503,
                self::UNAVAILABLE,
                'consent page',
            ],
            'unknown filter' => [['class' => 'core:NoSuchFilter'], 503, self::UNAVAILABLE, 'NoSuchFilter'],
            'module not installed' => [['class' => 'nosuchmodule:X'], 503, self::UNAVAILABLE, 'nosuchmodule'],
            'unknown AuthSource' => [
                ['authsource' => 'nosuchsource'] + self::LDAP,
                503,
                self::UNAVAILABLE,
                'nosuchsource',
            ],
        ];
        foreach (self::entryPoints() as $entryPoint => [$stage]) {
            foreach ($cases as $case => $arguments) {
                yield $case . ', ' . $entryPoint => [$stage, ...$arguments];
            }
        }
    }


    public function testAPasskeyRemovedDuringTheLookupDoesNotLogIn(): void
    {
        self::$duringLookup = function (): void {
            $this->services->repository->deleteAllWebAuthnCredentials('alice');
        };
        $this->usePhp('$attributes["mail"] = ["m"]; (' . self::class . '::$duringLookup)();');
        $stateId = $this->startLogin(Passkey::STAGE_LOGIN);

        $response = $this->verify($stateId);

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('{"error":"Passkey not recognized"}', $response->getContent());
        $this->assertSame([], $this->auditedActions());
    }


    public function testACounterUsedDuringTheLookupIsRefusedAsAClone(): void
    {
        self::$duringLookup = function (): void {
            $repository = $this->services->repository;
            $stored = $this->storedPasskey();
            $record = $this->services->webAuthn->deserializeCredentialRecord($stored->publicKeyRecord);
            $record->counter = 5;
            $repository->updateWebAuthnUsage(
                $stored->id,
                $this->services->webAuthn->serializeCredentialRecord($record),
            );
        };
        $this->usePhp('$attributes["mail"] = ["m"]; (' . self::class . '::$duringLookup)();');
        $stateId = $this->startLogin(Passkey::STAGE_LOGIN);

        $response = $this->verify($stateId);

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame(5, $this->storedCounter());
        $this->assertSame([], $this->auditedActions());
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function entryPoints(): iterable
    {
        yield '/passkey/login' => [Passkey::STAGE_LOGIN];
        yield '/login' => [Login::STAGE_LOGIN];
    }


    /**
     * @param array<string, mixed> $state
     */
    public static function loginCompleted(array $state): never
    {
        throw new RuntimeException((string) json_encode($state));
    }


    private function usePhp(string $code): void
    {
        $this->useFilter(['class' => 'core:PHP', 'code' => $code]);
    }


    /**
     * @param array<string, mixed> $filter
     */
    private function useFilter(array $filter): void
    {
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            'login' => ['ucomfa:Login', 'password_source' => 'userpass', 'passkey_source' => 'passkey'],
            'userpass' => [UserPassStub::class],
            'passkey' => ['ucomfa:Passkey', 'authproc' => [10 => $filter], 'required_attributes' => ['mail']],
            'ldap' => [
                'ldap:Ldap',
                'connection_string' => 'ldaps://ldap.example.org',
                'connector' => LdapDirectoryStub::class,
            ],
        ]), 'authsources.php');
    }


    private function startLogin(string $stage): string
    {
        $state = [
            'Attributes' => [],
            'LoginCompletedHandler' => [self::class, 'loginCompleted'],
        ];
        $state += $stage === Passkey::STAGE_LOGIN
            ? [Passkey::AUTHID_KEY => 'passkey']
            : [Login::AUTHID_KEY => 'login'];
        $stateId = State::saveState($state, $stage);
        $this->controller()->passwordlessOptions($this->request(['authStateId' => $stateId]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $stateId);
        $this->assertIsString($options);
        $this->options = $options;

        return $stateId;
    }


    private function verify(string $stateId): JsonResponse
    {
        return $this->controller()->passwordlessVerify($this->request([
            'authStateId' => $stateId,
            'credential' => PasskeyAssertion::credential($this->options, 'alice', self::RAW_ID, $this->key),
        ]));
    }


    /**
     * The state of the login once /passkey/login completes it.
     *
     * @return array<string, mixed>
     */
    private function complete(string $stateId): array
    {
        $page = new PasskeyLoginController(services: $this->services, session: $this->session);
        try {
            $page->index(new Request(query: ['AuthState' => $stateId, 'complete' => '1']))->sendContent();
        } catch (RuntimeException $e) {
            /** @var array<string, mixed> $state */
            $state = (array) json_decode($e->getMessage(), true);

            return $state;
        }
        self::fail('The login was not completed');
    }


    private function controller(): WebAuthnApiController
    {
        return new WebAuthnApiController($this->services, $this->session);
    }


    /**
     * @param array<string, mixed> $body
     */
    private function request(array $body): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token(PasskeyLoginController::CSRF_SCOPE),
        ], content: (string) json_encode($body));
    }


    private function storedPasskey(): WebAuthnCredential
    {
        return $this->services->repository->listWebAuthnCredentials('alice')[0];
    }


    private function storedCounter(): int
    {
        return $this->services->webAuthn->deserializeCredentialRecord($this->storedPasskey()->publicKeyRecord)->counter;
    }


    /**
     * @return list<string>
     */
    private function auditedActions(): array
    {
        return array_map(
            static fn (AuditEntry $entry): string => $entry->action,
            $this->services->repository->queryAuditLog(),
        );
    }
}
