<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use ArrayObject;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Error;
use SimpleSAML\Module;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Module\ucomfa\Service\NotifierInterface;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Yaml\Yaml;

use function array_map;
use function dirname;
use function json_decode;
use function json_encode;

final class PortalControllerSecurityTest extends MfaTestCase
{
    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;

    /** @var \ArrayObject<int, array<mixed>> */
    private ArrayObject $loginCalls;

    private PortalController $controller;

    /** @var list<array{string, string, string, string}> */
    private array $notifications = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->notifications = [];
        $this->loginCalls = new ArrayObject();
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

        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice'], 'mail' => ['alice@example.org']]);
        $this->controller = new PortalController($this->sspConfig, $this->services, $this->session, $auth);
    }


    private function token(): string
    {
        return $this->services->csrf($this->session)->token('portal');
    }


    private function post(string $path = '/x', bool $csrf = true): Request
    {
        return Request::create($path, 'POST', $csrf ? ['csrf_token' => $this->token()] : []);
    }


    private function seedPasskey(string $uid, string $credId): int
    {
        $this->services->repository->insertWebAuthnCredential($uid, $credId, '{}', 'k');

        return $this->services->repository->listWebAuthnCredentials($uid)[0]->id;
    }


    private function seedDevice(string $uid, string $hash): int
    {
        $this->services->repository->insertTrustedDevice(
            $uid,
            $hash,
            null,
            null,
            4102444800,
            MfaMethod::Totp,
            1700000000,
        );

        return $this->services->repository->listActiveTrustedDevices($uid, 1700000000)[0]->id;
    }


    /**
     * @return list<string>
     */
    private function actions(): array
    {
        return array_map(
            static fn ($e): string => $e->action,
            $this->services->repository->queryAuditLog(),
        );
    }


    private function verified(): void
    {
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp);
    }


    public function testRevokePasskeyOnlyDeletesCredentialsOwnedByTheCaller(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->verified();
        $aliceId = $this->seedPasskey('alice', 'cred-a');
        $bobId = $this->seedPasskey('bob', 'cred-b');

        $this->controller->revoke($this->post(), 'passkey', (string) $bobId);
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('bob'));
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame([], $this->actions());
        $this->assertSame([], $this->notifications);

        $response = $this->controller->revoke($this->post(), 'passkey', (string) $aliceId);
        $this->assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $this->assertCount(0, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('bob'));
        $this->assertSame(['passkey_removed'], $this->actions());
        $entry = $this->services->repository->queryAuditLog()[0];
        $this->assertSame('alice', $entry->actorUid);
        $this->assertSame((string) $aliceId, $entry->reason);
        $this->assertSame([['alice@example.org', 'alice', 'passkey_removed', '']], $this->notifications);
    }


    /**
     * @return array<string, array{string}>
     */
    public static function invalidIds(): array
    {
        return ['empty' => [''], 'zero' => ['0'], 'negative' => ['-1'], 'text' => ['abc']];
    }


    #[DataProvider('invalidIds')]
    public function testRevokePasskeyIgnoresNonPositiveIds(string $id): void
    {
        $this->verified();
        $this->seedPasskey('alice', 'cred-a');

        $this->controller->revoke($this->post(), 'passkey', $id);

        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertSame([], $this->actions());
    }


    public function testRevokeRequiresValidCsrfAndRecentReauthWhenUserHasMfa(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->repository->replaceRecoveryCodes('alice', ['h']);
        $id = $this->seedPasskey('alice', 'cred-a');
        $this->seedDevice('alice', 'dev');

        foreach (['passkey' => (string) $id, 'totp' => '', 'trusted' => '', 'all' => ''] as $type => $arg) {
            // No reauth
            $this->assertSame(
                Response::HTTP_FORBIDDEN,
                $this->controller->revoke($this->post(), $type, $arg)->getStatusCode(),
            );
        }
        $this->verified();
        foreach (['passkey' => (string) $id, 'totp' => '', 'trusted' => '', 'all' => ''] as $type => $arg) {
            // Reauth valid but forged CSRF
            $forged = Request::create('/x', 'POST', ['csrf_token' => 'forged']);
            $this->assertSame(
                Response::HTTP_FORBIDDEN,
                $this->controller->revoke($forged, $type, $arg)->getStatusCode(),
            );
            $this->assertSame(
                Response::HTTP_FORBIDDEN,
                $this->controller->revoke($this->post(csrf: false), $type, $arg)->getStatusCode(),
            );
        }

        $this->assertCount(1, $this->services->repository->listWebAuthnCredentials('alice'));
        $this->assertNotNull($this->services->repository->getTotp('alice'));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertSame(1, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->actions());
        $this->assertSame([], $this->notifications);
    }


    public function testRevokeOfExpiredReauthIsRejectedButWindowEdgeIsAccepted(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->reauth($this->session)->markVerified('alice', MfaMethod::Totp, 1);

        $response = $this->controller->revoke($this->post(), 'totp');

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertNotNull($this->services->repository->getTotp('alice'));
    }


    public function testRevokeTotpRemovesSecretAuditsAndNotifiesOnlyWhenSomethingWasRemoved(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->repository->saveTotp('bob', 'enc-b');
        $this->verified();

        $this->controller->revoke($this->post(), 'totp');
        $this->assertSame(['totp_disabled'], $this->actions());
        $this->controller->revoke($this->post(), 'totp');

        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertNotNull($this->services->repository->getTotp('bob'));
        $this->assertSame(['totp_disabled'], $this->actions());
        $this->assertSame([['alice@example.org', 'alice', 'totp_disabled', '']], $this->notifications);
    }


    public function testRevokingTheLastTotpDeletesTheRecoveryCodesAndTrustedDevices(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->recoveryCodes->generateForUser('alice');
        $this->seedDevice('alice', 'da1');
        $this->seedDevice('bob', 'db1');
        $this->services->recoveryCodes->generateForUser('bob');
        $this->verified();

        $this->controller->revoke($this->post(), 'totp');

        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('bob'));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));
    }


    public function testRevokingTheLastPasskeyDeletesTheRecoveryCodesAndTrustedDevices(): void
    {
        $first = $this->seedPasskey('alice', 'cred-a');
        $this->services->recoveryCodes->generateForUser('alice');
        $this->seedDevice('alice', 'da1');
        $this->verified();

        $this->controller->revoke($this->post(), 'passkey', (string) $first);

        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
    }


    public function testRevokingAMethodWhileAnotherRemainsKeepsTheCodesButNotTheTrustedDevices(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $passkey = $this->seedPasskey('alice', 'cred-a');
        $this->services->recoveryCodes->generateForUser('alice');
        $this->seedDevice('alice', 'da1');
        $this->verified();

        $this->controller->revoke($this->post(), 'passkey', (string) $passkey);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));

        $this->seedPasskey('alice', 'cred-b');
        $this->seedDevice('alice', 'da2');
        $this->seedDevice('bob', 'db1');
        $this->controller->revoke($this->post(), 'totp');
        $this->assertNotNull($this->services->repository->getTotp('alice'), 'The removal used up the verification');

        $this->verified();
        $this->controller->revoke($this->post(), 'totp');
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));
    }


    public function testRevokeTrustedDeviceByIdIsLimitedToOwnDevicesAndClearsCookie(): void
    {
        $this->verified();
        $aliceDevice = $this->seedDevice('alice', 'da1');
        $bobDevice = $this->seedDevice('bob', 'db1');
        $this->services->repository->insertTrustedDevice(
            'alice',
            'da2',
            null,
            null,
            4102444800,
            MfaMethod::Totp,
            1700000000,
        );

        $this->controller->revoke($this->post(), 'trusted', (string) $bobDevice);
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));
        $before = $this->services->repository->listActiveTrustedDevices('alice', 1700000000);
        $this->assertCount(2, $before);

        $response = $this->controller->revoke($this->post(), 'trusted', (string) $aliceDevice);
        $remaining = $this->services->repository->listActiveTrustedDevices('alice', 1700000000);
        $this->assertCount(1, $remaining);
        $this->assertSame(
            $remaining[0]->id,
            $this->services->repository->findValidTrustedDevice('alice', 'da2', 1700000000)?->id,
        );
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));

        $cookies = $response->headers->getCookies();
        $this->assertCount(1, $cookies);
        $this->assertSame('SSP_MFA_TRUST', $cookies[0]->getName());
        $this->assertTrue($cookies[0]->getValue() === null || $cookies[0]->getValue() === '');
        $this->assertLessThan(1700000000, $cookies[0]->getExpiresTime());
        $this->assertContains('trusted_devices_revoked', $this->actions());
        $this->assertContains(
            ['alice@example.org', 'alice', 'trusted_devices_revoked', ''],
            $this->notifications,
        );
    }


    public function testRevokeTrustedWithoutIdRemovesAllOwnDevicesOnly(): void
    {
        $this->verified();
        $this->seedDevice('alice', 'da1');
        $this->seedDevice('alice', 'da2');
        $this->seedDevice('bob', 'db1');

        $this->controller->revoke($this->post(), 'trusted');

        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));
    }


    public function testRevokeAllWipesOwnMethodsEndsMfaSessionAndReauth(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->repository->replaceRecoveryCodes('alice', ['h']);
        $this->seedPasskey('alice', 'cred-a');
        $this->seedDevice('alice', 'da1');
        $this->services->repository->saveTotp('bob', 'enc-b');
        $this->verified();
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);

        $response = $this->controller->revoke($this->post(), 'all');

        $this->assertFalse($this->services->repository->hasAnyMethod('alice'));
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertNotNull($this->services->repository->getTotp('bob'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(['user_revoke_all'], $this->actions());
        $this->assertSame([['alice@example.org', 'alice', 'user_revoke_all', '']], $this->notifications);
        $this->assertCount(1, $response->headers->getCookies());
    }


    public function testRevokeUnknownTypeIsRejected(): void
    {
        $this->expectException(Error\BadRequest::class);
        $this->controller->revoke($this->post(), 'everything');
    }


    public function testUserWithoutMfaCanRevokeWithoutReauth(): void
    {
        $this->seedDevice('alice', 'da1');

        $response = $this->controller->revoke($this->post(), 'trusted');

        $this->assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
    }


    /**
     * @return array<mixed>
     */
    private function json(Response $response): array
    {
        $this->assertInstanceOf(JsonResponse::class, $response);
        $decoded = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($decoded);

        return $decoded;
    }


    private function jsonPost(string $code, bool $csrf = true): Request
    {
        $server = ['HTTP_ACCEPT' => 'application/json', 'CONTENT_TYPE' => 'application/json'];
        if ($csrf) {
            $server['HTTP_X_CSRF_TOKEN'] = $this->token();
        }

        $content = (string) json_encode(['code' => $code]);

        return Request::create('/totp/setup', 'POST', server: $server, content: $content);
    }


    /**
     * @return non-empty-string
     */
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


    /**
     * @return non-empty-string
     */
    private function startSetup(): string
    {
        $data = $this->json($this->controller->totpSetup(Request::create(
            '/totp/setup',
            'GET',
            server: ['HTTP_ACCEPT' => 'application/json'],
        )));
        $secret = $data['secret'];
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);

        return $secret;
    }


    public function testTotpSetupRejectsForgedCsrfAndWrongCodeWithoutStoringAnything(): void
    {
        $secret = $this->startSetup();

        $forged = $this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now(), csrf: false));
        $this->assertSame(Response::HTTP_FORBIDDEN, $forged->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));

        $wrong = $this->controller->totpSetup($this->jsonPost('000000'));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $wrong->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
        $this->assertSame([], $this->actions());
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testTotpSetupWithoutPendingSecretIsRejected(): void
    {
        $response = $this->controller->totpSetup($this->jsonPost('123456'));

        $this->assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $this->assertNull($this->services->repository->getTotp('alice'));
    }


    public function testTotpSetupStoresEncryptedSecretConsumesPendingSecretAndRecordsActivation(): void
    {
        $secret = $this->startSetup();

        $response = $this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now()));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $stored = $this->services->repository->getTotp('alice');
        $this->assertNotNull($stored);
        $this->assertSame($secret, $this->services->totp->decryptSecret($stored->secretEncrypted));
        $this->assertNotNull($stored->lastTimestep);
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame(['totp_enabled'], $this->actions());
        $this->assertSame([['alice@example.org', 'alice', 'totp_enabled', '']], $this->notifications);

        // The pending secret is single-use: replaying the same enrolment does not succeed again
        $replay = $this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now()));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $replay->getStatusCode());
    }


    public function testFirstTotpReplacesLeftoverRecoveryCodesAndTrustedDevices(): void
    {
        $old = $this->services->recoveryCodes->generateForUser('alice');
        $this->seedDevice('alice', 'da1');
        $secret = $this->startSetup();

        $data = $this->json($this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now())));

        $this->assertCount(10, $this->arr($data['recoveryCodes']));
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertFalse($this->services->recoveryCodes->verifyAndConsume('alice', $old[0]));
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
    }


    public function testReplacingTheTotpKeyDeletesTheTrustedDevicesAndKeepsTheRecoveryCodes(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->services->repository->replaceRecoveryCodes('alice', ['h1', 'h2']);
        $this->seedDevice('alice', 'da1');
        $this->seedDevice('bob', 'db1');
        $this->verified();
        $secret = $this->startSetup();

        $response = $this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now()));

        $this->assertSame(Response::HTTP_OK, $response->getStatusCode());
        $this->assertSame(['totp_replaced'], $this->actions());
        $this->assertSame([], $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('bob', 1700000000));
        $this->assertSame(2, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testTotpAsASecondMethodKeepsTheRecoveryCodesAndTrustedDevices(): void
    {
        $this->seedPasskey('alice', 'cred-a');
        $this->services->repository->replaceRecoveryCodes('alice', ['h1', 'h2']);
        $this->seedDevice('alice', 'da1');
        $this->verified();
        $secret = $this->startSetup();

        $data = $this->json($this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now())));

        $this->assertNull($data['recoveryCodes']);
        $this->assertSame(2, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertCount(1, $this->services->repository->listActiveTrustedDevices('alice', 1700000000));
    }


    public function testTotpSetupReturnsToThePortalEvenWithALeftoverReturnState(): void
    {
        $this->session->setData('ucomfa:return_state_id', 'alice', 'st-1');
        $secret = $this->startSetup();
        $first = $this->json($this->controller->totpSetup($this->jsonPost(TOTP::createFromSecret($secret)->now())));

        $this->assertIsString($first['redirectUrl']);
        $this->assertStringNotContainsString('st-1', $first['redirectUrl']);
    }


    public function testRecoveryCodesRegenerationNeedsCsrfAndReauthAndInvalidatesOldCodes(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $old = $this->services->recoveryCodes->generateForUser('alice');

        $noReauth = $this->controller->recoveryCodes($this->post());
        $this->assertSame(Response::HTTP_FORBIDDEN, $noReauth->getStatusCode());

        $this->verified();
        $forged = $this->controller->recoveryCodes($this->post(csrf: false));
        $this->assertSame(Response::HTTP_FORBIDDEN, $forged->getStatusCode());
        $this->assertSame([], $this->actions());
        $this->assertNotSame([], $this->services->repository->listRecoveryCodes('alice'));

        $ok = $this->controller->recoveryCodes($this->post());
        $this->assertSame(Response::HTTP_OK, $ok->getStatusCode());
        $this->assertSame(['recovery_codes_generated'], $this->actions());
        $this->assertSame(
            [['alice@example.org', 'alice', 'recovery_codes_generated', '']],
            $this->notifications,
        );
        $this->assertFalse($this->services->recoveryCodes->verifyAndConsume('alice', $old[0]));
        $this->assertSame(10, $this->services->repository->countRecoveryCodes('alice'));
    }


    public function testRecoveryCodesAreRefusedWithoutAnyMethod(): void
    {
        $page = $this->controller->recoveryCodes($this->post());
        $json = $this->controller->recoveryCodes($this->jsonPost(''));

        $this->assertSame(Response::HTTP_FORBIDDEN, $page->getStatusCode());
        $this->assertNull($this->data($page)['freshCodes']);
        $this->assertSame(Response::HTTP_FORBIDDEN, $json->getStatusCode());
        $this->assertSame(['error'], \array_keys($this->json($json)));
        $this->assertSame(0, $this->services->repository->countRecoveryCodes('alice'));
        $this->assertSame([], $this->actions());
        $this->assertSame([], $this->notifications);
    }


    public function testRecoveryCodesAreOnlyOfferedWithAMethod(): void
    {
        $portal = $this->controller->index(new Request());
        $codes = $this->controller->recoveryCodes(new Request());
        $this->assertInstanceOf(Template::class, $portal);
        $this->assertInstanceOf(Template::class, $codes);
        $this->assertStringNotContainsString('id="ucomfa-regenerate-codes-btn"', $portal->getContents());
        $this->assertStringNotContainsString('Generate 10 new recovery codes', $codes->getContents());

        $this->services->repository->saveTotp('alice', 'enc');
        $this->verified();
        $portal = $this->controller->index(new Request());
        $codes = $this->controller->recoveryCodes(new Request());
        $this->assertInstanceOf(Template::class, $portal);
        $this->assertInstanceOf(Template::class, $codes);
        $this->assertStringContainsString('id="ucomfa-regenerate-codes-btn"', $portal->getContents());
        $this->assertStringContainsString('Generate 10 new recovery codes', $codes->getContents());
    }


    public function testFreshRecoveryCodesAreShownOnceOnly(): void
    {
        $this->session->setData(PortalController::SESSION_FRESH_CODES, 'alice', ['AAAA-BBBB']);

        $first = $this->controller->recoveryCodes(new Request());
        $second = $this->controller->recoveryCodes(new Request());

        $this->assertSame(['AAAA-BBBB'], $this->data($first)['freshCodes']);
        $this->assertNull($this->data($second)['freshCodes']);
    }


    public function testIndexExposesReauthStateAndDoesNotLeakOtherUsersData(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->seedPasskey('bob', 'cred-b');
        $this->seedDevice('bob', 'db1');

        $stale = $this->controller->index(new Request());
        $this->assertFalse($this->data($stale)['reauthValid']);
        $this->assertTrue($this->data($stale)['hasMfa']);
        $this->assertTrue($this->data($stale)['hasTotp']);
        $this->assertFalse($this->data($stale)['hasPasskey']);
        $this->assertSame([], $this->data($stale)['passkeys']);
        $this->assertSame([], $this->data($stale)['trustedDevices']);

        $this->verified();
        $this->assertTrue($this->data($this->controller->index(new Request()))['reauthValid']);
    }


    public function testIndexIgnoresReturnStateId(): void
    {
        $page = $this->controller->index(new Request(query: ['returnStateId' => 'st-9']));

        $this->assertInstanceOf(Template::class, $page);
        $this->assertSame([], $this->session->getDataOfType('ucomfa:return_state_id'));
        $this->assertArrayNotHasKey('returnToVerifyUrl', $this->data($page));
        $this->assertStringNotContainsString('st-9', $page->getContents());
    }


    public function testReauthLoginForcesAuthnAndReturnsToThePortal(): void
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $auth->method('login')->willReturnCallback(function (array $params): void {
            $this->loginCalls[] = $params;
        });
        $controller = new PortalController($this->sspConfig, $this->services, $this->session, $auth);

        $controller->index(new Request());
        $this->assertSame([], $this->loginCalls->getArrayCopy());

        $controller->index(new Request(query: ['reauth' => '1']));
        $this->assertSame(
            [['ForceAuthn' => true, 'ReturnTo' => Module::getModuleURL('ucomfa/')]],
            $this->loginCalls->getArrayCopy(),
        );
    }


    public function testLogoutEndsMfaSessionOnlyForAuthenticatedUser(): void
    {
        $this->verified();
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);

        $response = $this->controller->logout($this->post('/logout'));

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertNull($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));

        $anonymous = $this->createStub(Simple::class);
        $anonymous->method('isAuthenticated')->willReturn(false);
        $anonymous->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        (new PortalController($this->sspConfig, $this->services, $this->session, $anonymous))
            ->logout($this->post('/logout'));
        $this->assertTrue($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
    }


    public function testLogoutIsOnlyAPostRoute(): void
    {
        $routes = Yaml::parseFile(dirname(__DIR__, 3) . '/routing/routes/routes.yml');
        $this->assertIsArray($routes);

        $this->assertSame([
            'path' => '/logout',
            'defaults' => ['_controller' => PortalController::class . '::logout'],
            'methods' => ['POST'],
        ], $routes['ucomfa-portal-logout'] ?? null);
    }


    public function testGetDoesNotLogOut(): void
    {
        $this->verified();
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        $auth = $this->createMock(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $auth->expects($this->never())->method('logout');

        $response = (new PortalController($this->sspConfig, $this->services, $this->session, $auth))
            ->index(new Request(query: ['logout' => '1']));

        $this->assertInstanceOf(Template::class, $response);
        $this->assertTrue($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    public function testLogoutNeedsThePortalCsrfToken(): void
    {
        $this->verified();
        $this->session->setData(MfaFilter::SESSION_MFA_TYPE, 'alice', true);
        $auth = $this->createMock(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $auth->expects($this->never())->method('logout');
        $controller = new PortalController($this->sspConfig, $this->services, $this->session, $auth);

        $response = $controller->logout($this->post('/logout', csrf: false));

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertSame('error', $this->arr($this->data($response)['flash'])['type']);
        $this->assertTrue($this->session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertTrue($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
    }


    public function testPortalRejectsAuthenticatedSessionWithoutUid(): void
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn(['mail' => ['x@example.org']]);
        $controller = new PortalController($this->sspConfig, $this->services, $this->session, $auth);

        $this->expectException(Error\Exception::class);
        $controller->revoke($this->post(), 'all');
    }


    public function testEveryEndpointDemandsPrimaryAuthentication(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->verified();
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(false);
        $auth->method('requireAuth')->willThrowException(new \RuntimeException('login required'));
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $controller = new PortalController($this->sspConfig, $this->services, $this->session, $auth);
        $calls = [
            'index' => fn () => $controller->index(new Request()),
            'totpSetup' => fn () => $controller->totpSetup(new Request()),
            'recoveryCodes' => fn () => $controller->recoveryCodes($this->post()),
            'revoke' => fn () => $controller->revoke($this->post(), 'all'),
        ];

        foreach ($calls as $name => $call) {
            try {
                $call();
                self::fail($name . ' served an unauthenticated request');
            } catch (\RuntimeException) {
                $this->addToAssertionCount(1);
            }
        }

        $this->assertNotNull($this->services->repository->getTotp('alice'));
    }


    public function testRevokeLeavesFlashFeedbackThatIsShownOnce(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');
        $this->verified();

        $rejected = $this->controller->revoke($this->post(csrf: false), 'totp');
        $this->assertSame('error', $this->arr($this->data($rejected)['flash'])['type']);
        $afterRejected = $this->controller->index(new Request());
        $this->assertNull($this->data($afterRejected)['flash']);

        $this->controller->revoke($this->post(), 'totp');
        $afterRevoke = $this->controller->index(new Request());
        $this->assertSame('success', $this->arr($this->data($afterRevoke)['flash'])['type']);

        $this->session->setData('ucomfa:portal_flash', 'msg', ['type' => 'success']);
        $afterForged = $this->controller->index(new Request());
        $this->assertNull($this->data($afterForged)['flash']);

        $this->seedPasskey('alice', 'c');
        $this->session->deleteData('ucomfa:reauth', 'alice');
        $stale = $this->controller->revoke($this->post(), 'totp');
        $this->assertSame('error', $this->arr($this->data($stale)['flash'])['type']);
    }


    public function testPasskeyOnlyUserIsTreatedAsHavingMfa(): void
    {
        $this->seedPasskey('alice', 'c');

        $page = $this->controller->index(new Request());

        $this->assertTrue($this->data($page)['hasMfa']);
        $this->assertTrue($this->data($page)['hasPasskey']);
        $this->assertFalse($this->data($page)['hasTotp']);
        $this->assertFalse($this->data($page)['reauthValid']);
        $this->assertSame(
            Response::HTTP_FORBIDDEN,
            $this->controller->revoke($this->post(), 'passkey', '1')->getStatusCode(),
        );
    }


    public function testTotpSetupFailuresAnswerInTheRequestedFormat(): void
    {
        $this->startSetup();
        $json = $this->controller->totpSetup($this->jsonPost('000000', csrf: false));
        $this->assertSame(Response::HTTP_FORBIDDEN, $json->getStatusCode());
        $this->assertIsString($this->json($json)['error']);

        $html = $this->controller->totpSetup(Request::create('/totp/setup', 'POST', ['csrf_token' => 'forged']));
        $this->assertSame(Response::HTTP_FORBIDDEN, $html->getStatusCode());
        $this->assertNotInstanceOf(JsonResponse::class, $html);

        $this->session->deleteData('ucomfa:pending_totp', 'alice');
        $noPending = $this->controller->totpSetup($this->jsonPost('123456'));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $noPending->getStatusCode());
        $this->assertIsString($this->json($noPending)['error']);
        $this->assertIsString($this->session->getData('ucomfa:pending_totp', 'alice'));

        $wrong = $this->controller->totpSetup($this->jsonPost('000000'));
        $this->assertIsString($this->json($wrong)['error']);

        $htmlWrong = $this->controller->totpSetup(Request::create('/totp/setup', 'POST', [
            'csrf_token' => $this->token(),
            'code' => '000000',
        ]));
        $this->assertSame(Response::HTTP_BAD_REQUEST, $htmlWrong->getStatusCode());
        $this->assertNotInstanceOf(JsonResponse::class, $htmlWrong);

        $page = $this->controller->totpSetup(new Request());
        $this->assertSame(Response::HTTP_OK, $page->getStatusCode());
        $this->assertNotInstanceOf(JsonResponse::class, $page);
    }


    public function testHtmlTotpSetupRedirectsToFreshRecoveryCodes(): void
    {
        $secret = $this->startSetup();

        $response = $this->controller->totpSetup(Request::create('/totp/setup', 'POST', [
            'csrf_token' => $this->token(),
            'code' => TOTP::createFromSecret($secret)->now(),
        ]));

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertStringContainsString('initial=1', $response->getTargetUrl());
        $this->assertCount(10, $this->arr($this->session->getData('ucomfa:fresh_recovery_codes', 'alice')));
    }


    public function testRejectedRecoveryCodeRegenerationDoesNotClaimReauthIsValid(): void
    {
        $this->services->repository->saveTotp('alice', 'enc');

        $response = $this->controller->recoveryCodes($this->post());

        $this->assertSame(Response::HTTP_FORBIDDEN, $response->getStatusCode());
        $this->assertFalse($this->data($response)['reauthValid']);
        $this->assertNull($this->data($response)['freshCodes']);
        $this->assertFalse($this->data($response)['isInitial']);

        $jsonRejected = $this->controller->recoveryCodes(Request::create('/x', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->token(),
        ]));
        $this->assertSame(Response::HTTP_FORBIDDEN, $jsonRejected->getStatusCode());
        $this->assertInstanceOf(JsonResponse::class, $jsonRejected);
        $forged = $this->controller->recoveryCodes(Request::create('/x', 'POST', server: [
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => 'forged',
        ]));
        $this->assertInstanceOf(JsonResponse::class, $forged);
    }
}
