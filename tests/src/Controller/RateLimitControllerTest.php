<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use Closure;
use OTPHP\TOTP;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\InterleavingRequest;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use Symfony\Bridge\PhpUnit\ClockMock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_count_values;
use function array_map;
use function base64_encode;
use function gmdate;
use function intdiv;
use function json_encode;
use function sort;
use function time;

final class RateLimitControllerTest extends MfaTestCase
{
    private const int NOW = 1700000000;

    private const string IP_A = '198.51.100.1';

    private const string IP_B = '198.51.100.2';

    private const string IP_C = '203.0.113.9';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private RecordingNotifier $notifier;

    private Session $session;

    /** @var array<string, non-empty-string> */
    private array $secrets = [];

    /** @var list<array<string, mixed>> */
    private array $resumed = [];


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->notifier = new RecordingNotifier();
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session);
        $this->resumed = [];
        $this->services = new MfaServiceFactory(
            MfaConfig::fromConfiguration(Configuration::loadFromArray([
                'rp_id' => 'localhost',
                'allowed_origins' => ['http://localhost'],
                'encryption_key' => base64_encode('0123456789abcdef0123456789abcdef'),
            ])),
            $this->db(),
            $this->notifier,
            hasher: self::fastHasher(),
        );
        foreach (['alice', 'bob'] as $uid) {
            $this->secrets[$uid] = $this->services->totp->generateSecret();
            $this->services->repository->saveTotp($uid, $this->services->totp->encryptSecret($this->secrets[$uid]));
        }
    }


    protected function tearDown(): void
    {
        ClockMock::withClockMock(false);
        parent::tearDown();
    }


    public function testVerifyAndReauthFailuresShareOneBudgetPerUser(): void
    {
        for ($i = 0; $i < 3; $i++) {
            $this->assertStatus(Response::HTTP_UNAUTHORIZED, $this->verify('alice', '000000', self::IP_A));
        }
        for ($i = 0; $i < 2; $i++) {
            $this->assertStatus(Response::HTTP_UNAUTHORIZED, $this->reauth('alice', '000000', self::IP_B));
        }

        $reauth = $this->reauth('alice', $this->validCode('alice'), self::IP_C);
        $verify = $this->verify('alice', $this->validCode('alice'), self::IP_C);

        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $reauth->getStatusCode());
        $this->assertSame(Response::HTTP_TOO_MANY_REQUESTS, $verify->getStatusCode());
        $this->assertSame([], $this->resumed);
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertNull($this->services->repository->getTotp('alice')?->lastTimestep);
    }


    public function testSuccessResetsTheUserBudget(): void
    {
        for ($i = 0; $i < 4; $i++) {
            $this->verify('alice', '000000', self::IP_A);
        }
        $this->assertSame('RESUMED', $this->verify('alice', $this->validCode('alice'), self::IP_A)->getContent());
        $this->session->deleteData(MfaFilter::SESSION_MFA_TYPE, 'alice');

        for ($i = 0; $i < 4; $i++) {
            $this->assertStatus(Response::HTTP_UNAUTHORIZED, $this->reauth('alice', '000000', self::IP_B));
        }
        $this->db()->write('UPDATE mfa_totp SET last_timestep = NULL');
        $this->assertStatus(Response::HTTP_OK, $this->reauth('alice', $this->validCode('alice'), self::IP_B));
    }


    public function testLongerWindowsKeepTheUserLockedAfterTheShortOneEnds(): void
    {
        ClockMock::withClockMock(self::NOW);
        // 5 every 15 minutes, 10 every hour, 20 every day
        foreach ([0, 901, 2700, 901] as $round => $wait) {
            ClockMock::sleep($wait);
            for ($i = 1; $i <= 5; $i++) {
                $response = $this->verify('alice', '000000', self::IP_A);
                $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode(), "round $round, attempt $i");
            }
            $this->assertSame(
                Response::HTTP_TOO_MANY_REQUESTS,
                $this->verify('alice', $this->validCode('alice'), self::IP_A)->getStatusCode(),
                "round $round",
            );
        }

        ClockMock::sleep(901);
        $refused = $this->reauth('alice', $this->validCode('alice'), self::IP_A);
        $this->assertStatus(Response::HTTP_TOO_MANY_REQUESTS, $refused);
        ClockMock::sleep(86400 - 901 - 2700 - 901 - 901 + 1);
        $this->assertStatus(Response::HTTP_OK, $this->reauth('alice', $this->validCode('alice'), self::IP_A));

        $this->assertSame([], $this->resumed);
        $this->assertSame(
            ['mfa_locked' => 4],
            array_count_values(array_map(static fn (array $sent): string => $sent['event'], $this->notifier->sent)),
        );
    }


    public function testEveryFailureAndTheLockoutAreAuditedAndTheHolderIsNotifiedOnce(): void
    {
        ClockMock::withClockMock(self::NOW);
        $this->verify('alice', '000000', self::IP_A);
        $this->verify('alice', '000000', self::IP_A);
        $this->verify('alice', 'BAD-CODE', self::IP_A, 'recovery');
        $this->reauth('alice', '000000', self::IP_B);
        $this->assertSame([], $this->notifier->sent);
        $this->reauth('alice', '000000', self::IP_B);
        $this->reauth('alice', '000000', self::IP_B);
        $this->verify('alice', '000000', self::IP_A);

        $entries = array_map(
            static fn ($e): string => $e->action . '|' . $e->reason . '|' . $e->ipAddress,
            $this->services->repository->queryAuditLog('alice'),
        );
        sort($entries);
        $this->assertSame([
            'mfa_failed|reauth:totp|' . self::IP_B,
            'mfa_failed|reauth:totp|' . self::IP_B,
            'mfa_failed|verify:recovery|' . self::IP_A,
            'mfa_failed|verify:totp|' . self::IP_A,
            'mfa_failed|verify:totp|' . self::IP_A,
            'mfa_locked|until ' . gmdate('Y-m-d H:i:s', self::NOW + 900) . ' UTC|' . self::IP_B,
        ], $entries);
        $this->assertSame(
            [['recipient' => 'alice@example.org', 'uid' => 'alice', 'event' => 'mfa_locked', 'detail' => '']],
            $this->notifier->sent,
        );
    }


    public function testParallelAttemptsNeverVerifyMoreCodesThanTheBudget(): void
    {
        $statuses = [];
        // Each attempt starts the next one after passing the limit check and before its own outcome is recorded
        $attempt = function (int $left) use (&$attempt, &$statuses): void {
            $next = $left > 1 ? static fn () => $attempt($left - 1) : null;
            $statuses[] = $this->reauth('alice', '000000', '198.51.100.' . $left, $next)->getStatusCode();
        };
        $attempt(7);

        $counts = array_count_values($statuses);
        $this->assertSame(5, $counts[Response::HTTP_UNAUTHORIZED] ?? 0, (string) json_encode($statuses));
        $this->assertSame(
            Response::HTTP_TOO_MANY_REQUESTS,
            $this->reauth('alice', $this->validCode('alice'), self::IP_C)->getStatusCode(),
        );
    }


    public function testLoginRejectsACodeWhoseStepAConcurrentRequestConsumed(): void
    {
        // The conditional UPDATE matches no row, as when a parallel request stored this step first
        $this->db()->write(
            'CREATE TRIGGER consumed_elsewhere BEFORE UPDATE OF last_timestep ON mfa_totp'
            . ' BEGIN SELECT RAISE(IGNORE); END',
        );

        $response = $this->verify('alice', $this->validCode('alice'), self::IP_A);

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        $this->assertSame([], $this->resumed);
        $this->assertSame('mfa_failed', $this->services->repository->queryAuditLog('alice')[0]->action ?? null);
    }


    public function testLoginRejectsARecoveryCodeThatAConcurrentRequestConsumed(): void
    {
        $code = $this->services->recoveryCodes->generateForUser('alice')[0];
        // The DELETE matches no row, as when a parallel request deleted it after this one read its hash
        $this->db()->write(
            'CREATE TRIGGER consumed_elsewhere BEFORE DELETE ON mfa_recovery_codes BEGIN SELECT RAISE(IGNORE); END',
        );

        $response = $this->verify('alice', $code, self::IP_A, 'recovery');

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        $this->assertSame([], $this->resumed);
        $this->assertSame('mfa_failed', $this->services->repository->queryAuditLog('alice')[0]->action ?? null);
    }


    public function testReauthRejectsACodeWhoseStepAConcurrentRequestConsumed(): void
    {
        $consumeElsewhere = function (): void {
            $this->services->repository->updateTotpTimestep('alice', intdiv(time(), 30));
        };

        $response = $this->reauth('alice', $this->validCode('alice'), self::IP_A, $consumeElsewhere);

        $this->assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        $this->assertFalse($this->services->reauth($this->session)->isRecentlyVerified('alice', AllowedMethods::all()));
        $this->assertSame('mfa_failed', $this->services->repository->queryAuditLog('alice')[0]->action ?? null);
    }


    private function assertStatus(int $expected, Response $response): void
    {
        $this->assertSame($expected, $response->getStatusCode(), (string) $response->getContent());
    }


    private function db(): Database
    {
        return Database::getInstance($this->sspConfig);
    }


    private function validCode(string $uid): string
    {
        return TOTP::createFromSecret($this->secrets[$uid])->now();
    }


    private function verify(string $uid, string $code, string $ip, string $method = 'totp'): Response
    {
        $controller = new VerifyController(
            sspConfig: $this->sspConfig,
            services: $this->services,
            session: $this->session,
            stateLoader: static fn (string $id): array => [
                'Attributes' => ['uid' => [$uid], 'mail' => [$uid . '@example.org']],
                'Source' => ['auth' => self::IDP_AUTH],
            ],
            resumeHandler: function (array $s): Response {
                $this->resumed[] = $s;

                return new Response('RESUMED');
            },
        );

        return $controller->index(Request::create('/verify', 'POST', [
            'StateId' => 'st',
            'csrf_token' => $this->services->csrf($this->session)->token('verify'),
            'method' => $method,
            'code' => $code,
        ], server: ['REMOTE_ADDR' => $ip]));
    }


    private function reauth(string $uid, string $code, string $ip, ?Closure $whileReadingBody = null): Response
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => [$uid], 'mail' => [$uid . '@example.org']]);
        $request = InterleavingRequest::create('/api/reauth/totp-verify', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token('portal'),
            'REMOTE_ADDR' => $ip,
        ], content: (string) json_encode(['code' => $code]));
        if ($whileReadingBody !== null) {
            $request->onFirstContentRead($whileReadingBody);
        }

        return (new WebAuthnApiController($this->services, $this->session, $auth))->reauthTotpVerify($request);
    }
}
