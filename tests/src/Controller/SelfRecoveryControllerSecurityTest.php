<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\NotFound;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\SelfRecoveryController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_column;
use function base64_encode;

final class SelfRecoveryControllerSecurityTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private RecordingNotifier $notifier;

    private Session $session;

    /** @var array<string, mixed> */
    private array $userAttrs = [];

    /** @var array<string, mixed> */
    private array $eidAttrs = [];

    private int $eidAuthCalls = 0;

    private bool $eidRequiresLogin = false;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->notifier = new RecordingNotifier();
        $this->session = Session::getSessionFromRequest();
        $this->userAttrs = [
            'uid' => ['alice'],
            'mail' => ['alice@example.org'],
            'schacPersonalUniqueID' => ['11111111A'],
        ];
        $this->eidAttrs = ['schacPersonalUniqueID' => ['11111111A']];
        $this->eidAuthCalls = 0;
        $this->eidRequiresLogin = false;
    }


    public function testSuccessfulSelfRecoveryRevokesEverythingAndCleansUpSession(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        $services->reauth($this->session)->markVerified('alice', MfaMethod::Totp);
        $controller = $this->controller($services);

        $resp = $controller->index($this->post($services));

        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertCount(0, $services->repository->listWebAuthnCredentials('alice'));
        $this->assertNull($services->repository->getTotp('alice'));
        $this->assertSame(0, $services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $services->repository->listActiveTrustedDevices('alice'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(
            ['self_recovery'],
            array_column($services->repository->queryAuditLog('alice'), 'action'),
        );
        $this->assertSame('eid-recovery', $services->repository->queryAuditLog('alice')[0]->reason);
        $this->assertSame(
            [['recipient' => 'alice@example.org', 'uid' => 'alice', 'event' => 'self_recovery', 'detail' => 'eid-recovery']],
            $this->notifier->sent,
        );
        $location = $resp->headers->get('Location');
        $this->assertIsString($location);
        $this->assertStringContainsString('ucomfa/verify', $location);
        $this->assertStringContainsString('StateId=st1', $location);

        $cookies = $resp->headers->getCookies();
        $this->assertCount(1, $cookies);
        $this->assertSame('SSP_MFA_TRUST', $cookies[0]->getName());
        $this->assertSame('', (string) $cookies[0]->getValue());
        $this->assertLessThan(100, $cookies[0]->getExpiresTime());
    }


    public function testSelfRecoveryDoesNotTouchOtherUsers(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $services->repository->saveTotp('bob', 'enc');
        $this->services()->recoveryCodes->generateForUser('bob');

        $this->controller($services)->index($this->post($services));

        $this->assertNotNull($services->repository->getTotp('bob'));
        $this->assertSame(10, $services->repository->countRecoveryCodes('bob'));
    }


    public function testWithoutStateIdIdentityComesFromPrimaryAuthSourceAndRedirectsToPortal(): void
    {
        $this->configurePortalAuthSource();
        $services = $this->services();
        $services->repository->saveTotp('alice', 'enc');
        $controller = $this->controller($services, withState: false);

        $resp = $controller->index($this->post($services, ['StateId' => '']));

        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
        $location = $resp->headers->get('Location') ?? '';
        $this->assertStringNotContainsString('verify', $location);
        $this->assertStringNotContainsString('StateId', $location);
    }


    public function testWithoutStateIdAFirstFactorPortalAuthSourceIsRefused(): void
    {
        $this->configurePortalAuthSource();
        $services = $this->services(authSource: self::IDP_AUTH);
        $services->repository->saveTotp('alice', 'enc');
        $controller = $this->controller($services, withState: false, primarySource: self::IDP_AUTH);

        try {
            $controller->index($this->post($services, ['StateId' => '']));
            $this->fail('A first-factor auth_source must be refused');
        } catch (ConfigurationError) {
        }

        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    /**
     * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}>
     */
    public static function mismatchProvider(): array
    {
        return [
            'different value' => [
                ['schacPersonalUniqueID' => ['11111111A']],
                ['schacPersonalUniqueID' => ['99999999Z']],
            ],
            'eid attribute missing' => [
                ['schacPersonalUniqueID' => ['11111111A']],
                [],
            ],
            'eid attribute blank' => [
                ['schacPersonalUniqueID' => ['11111111A']],
                ['schacPersonalUniqueID' => ['   ']],
            ],
            'user attribute missing' => [
                [],
                ['schacPersonalUniqueID' => ['11111111A']],
            ],
            'both missing' => [[], []],
            'both blank' => [
                ['schacPersonalUniqueID' => ['  ']],
                ['schacPersonalUniqueID' => ['']],
            ],
            'prefix only differs without strip_prefix' => [
                ['schacPersonalUniqueID' => ['urn:es:DNI:11111111A']],
                ['schacPersonalUniqueID' => ['11111111A']],
            ],
        ];
    }


    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $eid
     */
    #[DataProvider('mismatchProvider')]
    public function testMismatchingIdentityNeverRevokesNorNotifiesButIsAudited(array $user, array $eid): void
    {
        $this->userAttrs = ['uid' => ['alice'], 'mail' => ['alice@example.org']] + $user;
        $this->eidAttrs = $eid;
        $services = $this->services();
        $this->enrollAll($services);
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        $controller = $this->controller($services);

        $resp = $controller->index($this->post($services));

        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertInstanceOf(Template::class, $resp);
        $this->assertStringNotContainsString('Revoke my MFA', $resp->getContents());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
        $this->assertSame(10, $services->repository->countRecoveryCodes('alice'));
        $this->assertCount(1, $services->repository->listActiveTrustedDevices('alice'));
        $this->assertTrue($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $audit = $services->repository->queryAuditLog('alice');
        $this->assertSame(['self_recovery_rejected'], array_column($audit, 'action'));
        $this->assertSame('alice', $audit[0]->actorUid);
        $this->assertStringStartsWith('eid-recovery:', (string) $audit[0]->reason);
        $this->assertStringNotContainsString('11111111A', (string) $audit[0]->reason);
        $this->assertStringNotContainsString('99999999Z', (string) $audit[0]->reason);
        $this->assertSame([], $this->notifier->sent);
        $this->assertSame([], $resp->headers->getCookies());
    }


    public function testRejectedIdentityIsAuditedWithTheReasonButNoIdentifier(): void
    {
        $this->eidAttrs = ['schacPersonalUniqueID' => ['99999999Z']];
        $services = $this->services();
        $services->repository->saveTotp('alice', 'enc');

        $this->controller($services)->index(new Request(query: ['StateId' => 'st1', 'eid' => 'eid-recovery']));

        $audit = $services->repository->queryAuditLog('alice');
        $this->assertSame(['self_recovery_rejected'], array_column($audit, 'action'));
        $this->assertSame('eid-recovery: value_mismatch', $audit[0]->reason);
    }


    public function testInvalidCsrfTokenCannotRevokeEvenWhenIdentityMatches(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $controller = $this->controller($services);
        $services->csrf($this->session)->token('self_recovery');

        foreach ([['csrf_token' => 'forged'], ['csrf_token' => '']] as $extra) {
            $resp = $controller->index(Request::create('/self-recovery', 'POST', $extra + [
                'StateId' => 'st1',
                'eid' => 'eid-recovery',
            ]));
            $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        }

        $this->assertTrue($services->repository->hasAnyMethod('alice'));
        $this->assertSame([], $services->repository->queryAuditLog('alice'));
        $this->assertSame([], $this->notifier->sent);
    }


    public function testPostWithoutEidVerificationCannotRevoke(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $controller = $this->controller($services);

        $resp = $controller->index($this->post($services, ['eid' => '']));

        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
        $this->assertSame(0, $this->eidAuthCalls);
        $this->assertSame([], $this->notifier->sent);
    }


    public function testUnauthenticatedEidSourceInterruptsTheFlowBeforeAnyRevocation(): void
    {
        $this->eidRequiresLogin = true;
        $services = $this->services();
        $this->enrollAll($services);
        $controller = $this->controller($services);

        try {
            $controller->index($this->post($services));
            self::fail('Expected the eID login to interrupt the request');
        } catch (RuntimeException $e) {
            $this->assertSame('login required', $e->getMessage());
        }

        $this->assertTrue($services->repository->hasAnyMethod('alice'));
        $this->assertSame([], $services->repository->queryAuditLog('alice'));
    }


    public function testUnauthenticatedUserWithoutStateIdInterruptsTheFlowBeforeAnyRevocation(): void
    {
        $this->configurePortalAuthSource();
        $services = $this->services();
        $services->repository->saveTotp('alice', 'enc');
        $primary = $this->createStub(Simple::class);
        $primary->method('requireAuth')->willThrowException(new RuntimeException('login required'));
        $controller = new SelfRecoveryController(
            sspConfig: $this->sspConfig,
            services: $services,
            session: $this->session,
            authFactory: static fn (string $source): Simple => $primary,
        );

        try {
            $controller->index($this->post($services, ['StateId' => '']));
            self::fail('Expected the primary login to interrupt the request');
        } catch (RuntimeException $e) {
            $this->assertSame('login required', $e->getMessage());
        }

        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    public function testEidSourceOutsideConfiguredListIsRejectedBeforeAuthenticating(): void
    {
        $services = $this->services();
        $controller = $this->controller($services);

        try {
            $controller->index(new Request(query: ['StateId' => 'st1', 'eid' => 'attacker-source']));
            self::fail('Expected BadRequest');
        } catch (BadRequest) {
            $this->assertSame(0, $this->eidAuthCalls);
        }
    }


    public function testFeatureIsUnavailableWhenDisabledOrWithoutSources(): void
    {
        $cases = [
            'disabled' => [false, ['eid-recovery']],
            'no sources' => [true, []],
            'disabled and no sources' => [false, []],
        ];
        $this->enrollAll($this->services());
        foreach ($cases as [$enabled, $sources]) {
            $services = $this->services(selfRecoveryEnabled: $enabled, sources: $sources);
            try {
                $this->controller($services)->index($this->post($services));
                self::fail('Expected NotFound');
            } catch (NotFound) {
                $this->assertTrue($services->repository->hasAnyMethod('alice'));
            }
        }
    }


    public function testMatchingIsCaseTrimAndUnicodeInsensitive(): void
    {
        $this->userAttrs['schacPersonalUniqueID'] = ['  áéí-7a  '];
        $this->eidAttrs = ['schacPersonalUniqueID' => ['  ÁÉÍ-7A ']];
        $services = $this->services();
        $services->repository->saveTotp('alice', 'enc');

        $resp = $this->controller($services)->index($this->post($services));

        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
    }


    public function testStripPrefixRejectsDifferentTrailingIdentifiers(): void
    {
        $rejected = [
            ['urn:es:11111111A', 'urn:es:22222222B'],
            ['urn:es:', 'urn:fr:'],
            ['urn:es:11111111A', 'urn:es:'],
            ['11111111A', '2222:11111111A:x'],
        ];
        foreach ($rejected as [$user, $eid]) {
            $this->userAttrs['schacPersonalUniqueID'] = [$user];
            $this->eidAttrs = ['schacPersonalUniqueID' => [$eid]];
            $services = $this->services(stripPrefix: true);
            $services->repository->saveTotp('alice', 'enc');
            $resp = $this->controller($services)->index($this->post($services));
            $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode(), $user . ' vs ' . $eid);
            $this->assertTrue($services->repository->hasAnyMethod('alice'));
        }
    }


    public function testPerSourceMatchAttributesAreUsedInsteadOfTheGlobalOne(): void
    {
        $this->userAttrs['nationalId'] = ['X-1'];
        $this->userAttrs['schacPersonalUniqueID'] = ['someone-else'];
        $this->eidAttrs = ['personId' => ['x-1'], 'schacPersonalUniqueID' => ['someone-else']];
        $services = $this->services(matchAttributes: ['eid-recovery' => ['user' => 'nationalId', 'eid' => 'personId']]);
        $services->repository->saveTotp('alice', 'enc');

        $resp = $this->controller($services)->index($this->post($services));

        $this->assertSame(Response::HTTP_FOUND, $resp->getStatusCode());
        $this->assertFalse($services->repository->hasAnyMethod('alice'));
    }


    public function testPerSourceMatchAttributesDoNotFallBackToTheGlobalAttribute(): void
    {
        $this->userAttrs['nationalId'] = ['X-1'];
        $this->eidAttrs = ['personId' => ['Y-2'], 'schacPersonalUniqueID' => ['11111111A']];
        $services = $this->services(matchAttributes: ['eid-recovery' => ['user' => 'nationalId', 'eid' => 'personId']]);
        $services->repository->saveTotp('alice', 'enc');

        $resp = $this->controller($services)->index($this->post($services));

        $this->assertSame(Response::HTTP_FORBIDDEN, $resp->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    public function testGetNeverRevokesAndOnlyOffersRevocationAfterMatch(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $controller = $this->controller($services);

        $resp = $controller->index(new Request(query: ['StateId' => 'st1', 'eid' => 'eid-recovery']));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertStringContainsString('Revoke my MFA', $resp->getContents());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
        $this->assertSame([], $services->repository->queryAuditLog('alice'));
    }


    public function testSingleSourceGetRedirectsButPostDoesNotSkipVerification(): void
    {
        $services = $this->services();
        $this->enrollAll($services);
        $controller = $this->controller($services);

        $redirect = $controller->index(new Request(query: ['StateId' => 'st1']));
        $this->assertSame(Response::HTTP_FOUND, $redirect->getStatusCode());
        $this->assertStringContainsString('eid=eid-recovery', $redirect->headers->get('Location') ?? '');

        $post = $controller->index(Request::create('/self-recovery', 'POST', [
            'StateId' => 'st1',
            'csrf_token' => $services->csrf($this->session)->token('self_recovery'),
        ]));
        $this->assertSame(Response::HTTP_FORBIDDEN, $post->getStatusCode());
        $this->assertTrue($services->repository->hasAnyMethod('alice'));
    }


    public function testMultipleSourcesRenderChooserWithoutRedirect(): void
    {
        $services = $this->services(sources: ['eid-recovery', 'eid-two']);

        $resp = $this->controller($services)->index(new Request(query: ['StateId' => 'st1']));

        $this->assertInstanceOf(Template::class, $resp);
        $this->assertSame(0, $this->eidAuthCalls);
    }


    /**
     * @param list<string> $sources
     * @param array<string, array{user: string, eid: string}> $matchAttributes
     */
    private function services(
        bool $selfRecoveryEnabled = true,
        array $sources = ['eid-recovery'],
        bool $stripPrefix = false,
        array $matchAttributes = [],
        string $authSource = 'default-sp',
    ): MfaServiceFactory {
        $specs = [];
        foreach ($matchAttributes as $source => $spec) {
            $specs[$source] = ['user' => $spec['user'], 'eid' => $spec['eid'], 'strip_prefix' => false];
        }
        if ($stripPrefix) {
            $specs['eid-recovery'] = [
                'user' => 'schacPersonalUniqueID',
                'eid' => 'schacPersonalUniqueID',
                'strip_prefix' => true,
            ];
        }

        return new MfaServiceFactory(
            new MfaConfig(
                organization: 'Test University',
                rpId: 'localhost',
                allowedOrigins: ['http://localhost'],
                encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
                selfRecoveryEnabled: $selfRecoveryEnabled,
                selfRecoveryAuthSources: $sources,
                selfRecoveryMatchAttributes: $specs,
                authSource: $authSource,
            ),
            Database::getInstance($this->sspConfig),
            $this->notifier,
            hasher: self::fastHasher(),
        );
    }


    private function enrollAll(MfaServiceFactory $services): void
    {
        $services->repository->saveTotp('alice', 'enc');
        $services->repository->insertWebAuthnCredential('alice', 'cred', '{}', 'Key');
        $services->recoveryCodes->generateForUser('alice');
        $services->repository->insertTrustedDevice(
            'alice',
            'hash',
            null,
            null,
            4102444800,
            MfaMethod::Totp,
            1700000000,
        );
    }


    private function controller(
        MfaServiceFactory $services,
        bool $withState = true,
        string $primarySource = 'default-sp',
    ): SelfRecoveryController {
        $eid = $this->createStub(Simple::class);
        $eid->method('getAttributes')->willReturnCallback(fn (): array => $this->eidAttrs);
        $eid->method('requireAuth')->willReturnCallback(function (): void {
            if ($this->eidRequiresLogin) {
                throw new RuntimeException('login required');
            }
        });
        $primary = $this->createStub(Simple::class);
        $primary->method('getAttributes')->willReturnCallback(fn (): array => $this->userAttrs);

        return new SelfRecoveryController(
            sspConfig: $this->sspConfig,
            services: $services,
            session: $this->session,
            stateLoader: $withState ? fn (string $id): array => ['Attributes' => $this->userAttrs] : null,
            authFactory: function (string $source) use ($eid, $primary, $primarySource): Simple {
                if ($source === $primarySource) {
                    return $primary;
                }
                $this->eidAuthCalls++;

                return $eid;
            },
        );
    }


    /**
     * @param array<string, string> $override
     */
    private function post(MfaServiceFactory $services, array $override = []): Request
    {
        return Request::create('/self-recovery', 'POST', $override + [
            'StateId' => 'st1',
            'eid' => 'eid-recovery',
            'csrf_token' => $services->csrf($this->session)->token('self_recovery'),
        ]);
    }
}
