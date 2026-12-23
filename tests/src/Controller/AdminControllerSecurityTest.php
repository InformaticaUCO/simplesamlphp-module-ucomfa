<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use Exception;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucomfa\Controller\AdminController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Model\AuditEntry;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NotifierInterface;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class AdminControllerSecurityTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var list<array{string, string, string, string}> */
    private array $notifications = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->notifications = [];
        $this->sspConfig = $this->loadSspConfig();
        $this->session = Session::getSessionFromRequest();

        $notifications = &$this->notifications;
        $notifier = new class ($notifications) implements NotifierInterface {
            /** @param list<array{string, string, string, string}> $log */
            public function __construct(private array &$log)
            {
            }


            public function notify(string $recipientEmail, string $uid, string $eventCode, string $detail = ''): void
            {
                $this->log[] = [$recipientEmail, $uid, $eventCode, $detail];
            }
        };
        $this->services = new MfaServiceFactory(
            $this->defaultMfaConfig(),
            Database::getInstance($this->sspConfig),
            $notifier,
            hasher: self::fastHasher(),
        );
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    private function controller(array $attributes): AdminController
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn($attributes);
        $auth->method('getAuthData')->willReturn(MfaConfig::REFEDS_MFA_CONTEXT);

        return new AdminController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            authUtils: $this->createStub(Utils\Auth::class),
            menu: new Menu(),
            session: $this->session,
            adminAuthOverride: $auth,
        );
    }


    private function adminController(): AdminController
    {
        return $this->controller(['uid' => ['admin1']]);
    }


    /**
     * @param array<string, string> $fields
     */
    private function resetRequest(array $fields, bool $withCsrf = true): Request
    {
        if ($withCsrf) {
            $fields['csrf_token'] = $this->services->csrf($this->session)->token('admin');
        }

        return Request::create('/admin/reset', 'POST', $fields, server: ['REMOTE_ADDR' => '192.0.2.7']);
    }


    /**
     * @return array<mixed>
     */
    private function data(Response $response): array
    {
        $this->assertInstanceOf(Template::class, $response);

        return $response->data;
    }


    /**
     * @return array<mixed>
     */
    private function arr(mixed $value): array
    {
        $this->assertIsArray($value);

        return $value;
    }


    private function seed(string $uid): void
    {
        $repo = $this->services->repository;
        $repo->insertWebAuthnCredential($uid, 'cred-' . $uid, '{}', 'key');
        $repo->saveTotp($uid, 'enc-' . $uid);
        $repo->replaceRecoveryCodes($uid, ['h1', 'h2']);
        $repo->insertTrustedDevice($uid, 'hash-' . $uid, null, null, 4102444800, MfaMethod::Totp);
    }


    /**
     * @return array{int, bool, int, int}
     */
    private function state(string $uid): array
    {
        $repo = $this->services->repository;

        return [
            count($repo->listWebAuthnCredentials($uid)),
            $repo->getTotp($uid) !== null,
            $repo->countRecoveryCodes($uid),
            count($repo->listActiveTrustedDevices($uid, 1700000000)),
        ];
    }


    public function testUidOutsideAllowListIsRejectedOnEveryEndpoint(): void
    {
        $this->seed('alice');
        $student = $this->controller(['uid' => ['student']]);

        foreach (['index', 'audit'] as $method) {
            try {
                $student->$method(new Request());
                self::fail($method . ' must reject unauthorized users');
            } catch (Error\Error) {
                $this->addToAssertionCount(1);
            }
        }

        try {
            $student->reset($this->resetRequest(['uid' => 'alice', 'scope' => 'all', 'reason' => 'x']));
            self::fail('reset must reject unauthorized users');
        } catch (Error\Error) {
            $this->addToAssertionCount(1);
        }

        $this->assertSame([1, true, 2, 1], $this->state('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    public function testEntitlementGrantsAccessAndUsesConfiguredAttribute(): void
    {
        $config = new MfaConfig(
            adminAllowedEntitlements: ['urn:admin'],
            adminEntitlementAttribute: 'myEntitlement',
        );
        $this->assertTrue($config->isAdminAuthorized('', ['myEntitlement' => ['urn:admin']]));
        $this->assertFalse($config->isAdminAuthorized('', ['eduPersonEntitlement' => ['urn:admin']]));
        $this->assertFalse($config->isAdminAuthorized('', ['myEntitlement' => ['urn:other']]));
        $this->assertFalse($config->isAdminAuthorized('', []));
        $this->assertFalse((new MfaConfig(adminAllowedUids: ['']))->isAdminAuthorized('', []));
        $this->assertTrue((new MfaConfig(adminAllowedUids: ['u1']))->isAdminAuthorized('u1', []));
        $this->assertFalse((new MfaConfig(adminAllowedUids: ['u1']))->isAdminAuthorized('u2', []));

        $byEntitlement = $this->controller([
            'uid' => ['helpdesk'],
            'eduPersonEntitlement' => ['urn:mace:example.org:mfa:admin'],
        ]);
        $this->assertSame(Response::HTTP_OK, $byEntitlement->audit(new Request())->getStatusCode());
    }


    public function testResetWithoutValidCsrfChangesNothing(): void
    {
        $this->seed('alice');
        $controller = $this->adminController();

        $missing = $controller->reset($this->resetRequest(
            ['uid' => 'alice', 'scope' => 'all', 'reason' => 'why', 'mail' => 'alice@example.org'],
            withCsrf: false,
        ));
        $wrong = $controller->reset($this->resetRequest(
            ['uid' => 'alice', 'scope' => 'all', 'reason' => 'why', 'csrf_token' => 'forged'],
            withCsrf: false,
        ));

        $this->assertSame(Response::HTTP_FORBIDDEN, $missing->getStatusCode());
        $this->assertSame(Response::HTTP_FORBIDDEN, $wrong->getStatusCode());
        $this->assertSame([1, true, 2, 1], $this->state('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
        $this->assertSame([], $this->notifications);
    }


    public function testResetNeedsTargetAndReasonAndValidScope(): void
    {
        $this->seed('alice');
        $controller = $this->adminController();

        $noReason = $controller->reset($this->resetRequest(['uid' => 'alice', 'scope' => 'all', 'reason' => '  ']));
        $noUid = $controller->reset($this->resetRequest(['uid' => '', 'scope' => 'all', 'reason' => 'why']));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noReason->getStatusCode());
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noUid->getStatusCode());

        try {
            $controller->reset($this->resetRequest(['uid' => 'alice', 'scope' => 'everything', 'reason' => 'why']));
            self::fail('Unknown scope must be rejected');
        } catch (Error\BadRequest) {
            $this->addToAssertionCount(1);
        }

        $this->assertSame([1, true, 2, 1], $this->state('alice'));
        $this->assertSame([], $this->services->repository->queryAuditLog());
    }


    /**
     * @return array<string, array{string, string, array{int, bool, int, int}}>
     */
    public static function scopes(): array
    {
        return [
            'passkeys' => ['passkeys', 'admin_reset_passkeys', [0, true, 2, 0]],
            'totp' => ['totp', 'admin_reset_totp', [1, false, 2, 0]],
            'trusted' => ['trusted', 'admin_reset_trusted', [1, true, 2, 0]],
            'all' => ['all', 'admin_reset_all', [0, false, 0, 0]],
        ];
    }


    /**
     * @param array{int, bool, int, int} $expectedAlice
     */
    #[DataProvider('scopes')]
    public function testResetScopeRemovesItsDataOfTheTargetAndIsAudited(
        string $scope,
        string $action,
        array $expectedAlice,
    ): void {
        $this->seed('alice');
        $this->seed('bob');

        $response = $this->adminController()->reset($this->resetRequest([
            'uid' => ' alice ',
            'scope' => $scope,
            'reason' => ' Verified in person ',
            'mail' => ' alice@example.org ',
        ]));

        $this->assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertStringContainsString('uid=alice', $response->getTargetUrl());
        $this->assertSame($expectedAlice, $this->state('alice'));
        $this->assertSame([1, true, 2, 1], $this->state('bob'));

        $entries = $this->services->repository->queryAuditLog();
        $this->assertCount(1, $entries);
        $this->assertSame('admin1', $entries[0]->actorUid);
        $this->assertSame('alice', $entries[0]->targetUid);
        $this->assertSame($action, $entries[0]->action);
        $this->assertSame('Verified in person', $entries[0]->reason);
        $this->assertSame('192.0.2.7', $entries[0]->ipAddress);
        $this->assertSame([['alice@example.org', 'alice', $action, 'Verified in person']], $this->notifications);
    }


    public function testAuditOnlyTakesTheForwardedAddressFromATrustedProxy(): void
    {
        $forwarded = function (): Request {
            $request = $this->resetRequest(['uid' => 'alice', 'reason' => 'lost phone']);
            $request->headers->set('X-Forwarded-For', '1.2.3.4');

            return $request;
        };

        $this->seed('alice');
        $this->adminController()->reset($forwarded());
        Request::setTrustedProxies(['192.0.2.7'], Request::HEADER_X_FORWARDED_FOR);
        try {
            $this->adminController()->reset($forwarded());
        } finally {
            Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        }

        $ips = array_map(
            static fn (AuditEntry $entry): ?string => $entry->ipAddress,
            $this->services->repository->queryAuditLog(),
        );
        $this->assertSame(['1.2.3.4', '192.0.2.7'], $ips);
    }


    public function testResetDefaultsToAllScope(): void
    {
        $this->seed('alice');

        $this->adminController()->reset($this->resetRequest(['uid' => 'alice', 'reason' => 'lost phone']));

        $this->assertSame([0, false, 0, 0], $this->state('alice'));
        $this->assertSame('admin_reset_all', $this->services->repository->queryAuditLog()[0]->action);
    }


    public function testIndexSummarisesTargetAndRejectsNonExistingSearchGracefully(): void
    {
        $this->seed('alice');
        $this->services->repository->audit('admin1', 'alice', 'admin_reset_totp', 'r', null, 1700000000);
        $controller = $this->adminController();

        $found = $controller->index(new Request(query: ['uid' => ' alice ']));
        $summary = $this->arr($this->data($found)['summary']);
        $this->assertSame('alice', $summary['uid']);
        $this->assertTrue($summary['hasTotp']);
        $this->assertTrue($summary['hasAnyMethod']);
        $this->assertSame(2, $summary['unusedCodesCount']);
        $this->assertSame(1, $summary['trustedDevicesCount']);
        $this->assertCount(1, $this->arr($summary['passkeys']));
        $this->assertCount(1, $this->arr($this->data($found)['recentAudit']));
        $this->assertSame('admin1', $this->data($found)['actorUid']);

        $empty = $controller->index(new Request());
        $this->assertNull($this->data($empty)['summary']);
        $this->assertSame([], $this->data($empty)['recentAudit']);

        $unknown = $controller->index(new Request(query: ['uid' => 'nobody']));
        $this->assertFalse($this->arr($this->data($unknown)['summary'])['hasAnyMethod']);
    }


    public function testAuditFiltersCombineAndFlashIsConsumedOnce(): void
    {
        $this->services->repository->audit('admin1', 'alice', 'admin_reset_all', 'r1', null, 1700000000);
        $this->services->repository->audit('admin2', 'alice', 'admin_reset_totp', 'r2', null, 1700000001);
        $this->services->repository->audit('admin1', 'bob', 'admin_reset_all', 'r3', null, 1700000002);
        $controller = $this->adminController();

        $ids = function (Request $r) use ($controller): array {
            $reasons = [];
            foreach ($this->arr($this->data($controller->audit($r))['entries']) as $entry) {
                $this->assertInstanceOf(AuditEntry::class, $entry);
                $reasons[] = $entry->reason ?? '';
            }

            return $reasons;
        };

        $this->assertSame(['r3', 'r2', 'r1'], $ids(new Request()));
        $this->assertSame(['r2', 'r1'], $ids(new Request(query: ['target' => ' alice '])));
        $this->assertSame(['r1'], $ids(new Request(query: ['target' => 'alice', 'actor' => 'admin1'])));
        $this->assertSame(['r2'], $ids(new Request(query: ['action' => 'admin_reset_totp'])));
        $this->assertSame([], $ids(new Request(query: ['target' => 'bob', 'actor' => 'admin2'])));

        $this->services->repository->audit('admin1', 'alice', 'admin_reset_all', 'r4', null, 1700000003);
        $this->adminController()->reset($this->resetRequest(['uid' => 'alice', 'scope' => 'totp', 'reason' => 'x']));
        $first = $controller->index(new Request());
        $second = $controller->index(new Request());
        $this->assertSame('success', $this->arr($this->data($first)['flash'])['type']);
        $this->assertNull($this->data($second)['flash']);
    }


    public function testEveryEndpointDemandsAdminAuthentication(): void
    {
        $this->seed('alice');
        $auth = $this->createStub(Simple::class);
        $auth->method('requireAuth')->willThrowException(new \RuntimeException('login required'));
        $auth->method('getAttributes')->willReturn(['uid' => ['admin1']]);
        $delegated = new AdminController($this->sspConfig, $this->services, null, new Menu(), $this->session, $auth);

        $builtIn = $this->createStub(Utils\Auth::class);
        $builtIn->method('requireAdmin')->willThrowException(new \RuntimeException('login required'));
        $local = new AdminController($this->sspConfig, $this->services, $builtIn, new Menu(), $this->session);

        foreach ([$delegated, $local] as $controller) {
            foreach (
                [
                    fn () => $controller->index(new Request()),
                    fn () => $controller->audit(new Request()),
                    fn () => $controller->reset($this->resetRequest(['uid' => 'alice', 'reason' => 'x'])),
                ] as $call
            ) {
                try {
                    $call();
                    self::fail('Unauthenticated admin request was served');
                } catch (\RuntimeException) {
                    $this->addToAssertionCount(1);
                }
            }
        }

        $this->assertSame([1, true, 2, 1], $this->state('alice'));
    }


    public function testRejectedResetsKeepSearchContextAndExplainWhy(): void
    {
        $controller = $this->adminController();

        $forged = $controller->reset($this->resetRequest(['uid' => 'alice', 'reason' => 'x'], withCsrf: false));
        $this->assertSame('alice', $this->data($forged)['searchUid']);
        $this->assertSame('error', $this->arr($this->data($forged)['flash'])['type']);

        $noReason = $controller->reset($this->resetRequest(['uid' => 'alice', 'reason' => '']));
        $this->assertSame('alice', $this->data($noReason)['searchUid']);
        $this->assertSame('error', $this->arr($this->data($noReason)['flash'])['type']);

        $noUid = $controller->reset($this->resetRequest(['reason' => 'x']));
        $this->assertSame('', $this->data($noUid)['searchUid']);

        $this->session->setData('ucomfa:admin_flash', 'msg', ['type' => 'success']);
        $this->assertNull($this->data($controller->index(new Request()))['flash']);
    }


    public function testIndexReportsPasskeyOnlyTargetsAndLimitsRecentAudit(): void
    {
        $this->services->repository->insertWebAuthnCredential('alice', 'c', '{}', 'k');
        for ($i = 0; $i < 25; $i++) {
            $this->services->repository->audit('admin1', 'alice', 'a' . $i, null, null, 1700000000 + $i);
        }

        $summary = $this->adminController()->index(new Request(query: ['uid' => 'alice']));

        $this->assertTrue($this->arr($this->data($summary)['summary'])['hasAnyMethod']);
        $this->assertFalse($this->arr($this->data($summary)['summary'])['hasTotp']);
        $this->assertNull($this->arr($this->data($summary)['summary'])['totpLastUsed']);
        $this->assertCount(20, $this->arr($this->data($summary)['recentAudit']));
        $audit = $this->arr($this->data($summary)['recentAudit']);
        $this->assertInstanceOf(AuditEntry::class, $audit[0]);
        $this->assertSame('a24', $audit[0]->action);
    }


    public function testTotpDetailsAreExposedToTheHelpdesk(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->repository->updateTotpTimestep('alice', 5, 1700000000);

        $summary = $this->arr($this->data(
            $this->adminController()->index(new Request(query: ['uid' => 'alice'])),
        )['summary']);

        $this->assertSame('2023-11-14 22:13:20', $summary['totpLastUsed']);
        $this->assertNotNull($summary['totpCreatedAt']);
    }


    public function testAuditListIsCappedAndFiltersAreTrimmed(): void
    {
        for ($i = 0; $i < 101; $i++) {
            $this->services->repository->audit('admin1', 'alice', 'x', null, null, 1700000000 + $i);
        }
        $this->services->repository->audit('admin2', 'bob', 'y', null, null, 1600000000);
        $controller = $this->adminController();

        $this->assertCount(100, $this->arr($this->data($controller->audit(new Request()))['entries']));
        $filtered = $controller->audit(new Request(query: ['actor' => ' admin2 ', 'action' => ' y ']));
        $this->assertCount(1, $this->arr($this->data($filtered)['entries']));
        $this->assertSame('admin2', $this->data($filtered)['filterActor']);
        $this->assertSame('y', $this->data($filtered)['filterAction']);
    }


    public function testScopeIsTrimmedBeforeValidation(): void
    {
        $this->seed('alice');

        $this->adminController()->reset($this->resetRequest(['uid' => 'alice', 'scope' => ' totp ', 'reason' => 'x']));

        $this->assertSame([1, false, 2, 0], $this->state('alice'));
    }


    /**
     * @return array<string, array{string}>
     */
    public static function allScopes(): array
    {
        return ['passkeys' => ['passkeys'], 'totp' => ['totp'], 'trusted' => ['trusted'], 'all' => ['all']];
    }


    #[DataProvider('allScopes')]
    public function testResetDeletesNothingWhenTheAuditCannotBeWritten(string $scope): void
    {
        $this->seed('alice');
        $db = Database::getInstance($this->sspConfig);
        $db->write('DROP TABLE ' . $db->applyPrefix('mfa_audit_log'));

        $request = $this->resetRequest(['uid' => 'alice', 'scope' => $scope, 'reason' => 'r']);

        try {
            $this->adminController()->reset($request);
            self::fail('A failing audit must abort the reset');
        } catch (Exception) {
        }

        $this->assertSame([1, true, 2, 1], $this->state('alice'));
        $this->assertSame([], $this->notifications);
    }


    /**
     * @return array<string, array{string, string}>
     */
    public static function lastMethodScopes(): array
    {
        return ['passkeys' => ['passkeys', 'totp'], 'totp' => ['totp', 'passkeys']];
    }


    #[DataProvider('lastMethodScopes')]
    public function testResettingTheLastMethodAlsoDeletesTheRecoveryCodes(string $scope, string $otherScope): void
    {
        $this->seed('alice');
        $controller = $this->adminController();
        $controller->reset($this->resetRequest(['uid' => 'alice', 'scope' => $otherScope, 'reason' => 'x']));
        $this->assertSame(2, $this->state('alice')[2]);

        $controller->reset($this->resetRequest(['uid' => 'alice', 'scope' => $scope, 'reason' => 'x']));

        $this->assertSame([0, false, 0, 0], $this->state('alice'));
    }
}
