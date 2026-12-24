<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use Psr\Log\AbstractLogger;
use RuntimeException;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use Stringable;
use Symfony\Component\Cache\Adapter\PdoAdapter;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\PdoStore;
use Symfony\Component\RateLimiter\CompoundLimiter;
use Symfony\Component\RateLimiter\LimiterInterface;
use Symfony\Component\RateLimiter\RateLimit;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\CacheStorage;
use Throwable;

use function array_map;
use function hash;

/**
 * Per-user brute-force protection for TOTP and recovery codes, shared by the login and the re-authentication, and by
 * every node that uses the same database.
 */
final class RateLimitService
{
    /** @var list<\Symfony\Component\RateLimiter\RateLimiterFactory>|null */
    private ?array $factories = null;


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     */
    public function __construct(
        private readonly MfaConfig $config,
        private readonly array $connection,
        private readonly string $cacheTable,
        private readonly string $lockTable,
        private readonly MfaRepository $repository,
        private readonly NotifierInterface $notifier,
    ) {
    }


    public function pruneCache(): void
    {
        self::cacheAdapter($this->connection, $this->cacheTable)->prune();
    }


    /**
     * Counts a verification attempt before it is made; null when the user has no attempts left.
     *
     * @phpstan-impure
     */
    public function attempt(string $uid): ?RateLimit
    {
        $limiter = $this->limiter($uid);
        // Checked first so that attempts refused by a short window are not charged to the longer ones
        if ($limiter->consume(0)->getRemainingTokens() === 0) {
            return null;
        }
        $attempt = $limiter->consume();

        return $attempt->isAccepted() ? $attempt : null;
    }


    public function recordFailure(RateLimit $attempt, string $uid, string $mail, string $reason, ?string $ip): void
    {
        $this->repository->audit($uid, $uid, 'mfa_failed', $reason, $ip);
        if ($attempt->getRemainingTokens() > 0) {
            return;
        }

        $until = 'until ' . $attempt->getRetryAfter()->format('Y-m-d H:i:s') . ' UTC';
        $this->repository->audit($uid, $uid, 'mfa_locked', $until, $ip);
        $this->notifier->notify($mail, $uid, 'mfa_locked');
    }


    public function reset(string $uid): void
    {
        $this->limiter($uid)->reset();
    }


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     */
    public static function cacheAdapter(array $connection, string $table): PdoAdapter
    {
        $cache = new PdoAdapter($connection['dsn'], '', 0, ['db_table' => $table] + self::credentials($connection));
        // The cache only logs its errors, and an attempt that is not counted must not be accepted
        $cache->setLogger(new class extends AbstractLogger {
            /**
             * @param array<mixed> $context
             */
            public function log(mixed $level, string|Stringable $message, array $context = []): never
            {
                $cause = $context['exception'] ?? null;
                throw new RuntimeException(
                    'ucomfa: the rate limiter cannot use its table',
                    previous: $cause instanceof Throwable ? $cause : null,
                );
            }
        });

        return $cache;
    }


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     */
    public static function lockStore(array $connection, string $table): PdoStore
    {
        return new PdoStore($connection['dsn'], ['db_table' => $table] + self::credentials($connection));
    }


    private function limiter(string $uid): LimiterInterface
    {
        $key = hash('sha256', $uid);

        return new CompoundLimiter(array_map(
            static fn (RateLimiterFactory $factory): LimiterInterface => $factory->create($key),
            $this->factories ??= $this->createFactories(),
        ));
    }


    /**
     * @param array{dsn: string, username: ?string, password: ?string, options: array<mixed>} $connection
     * @return array{db_username: ?string, db_password: ?string, db_connection_options: array<mixed>}
     */
    private static function credentials(array $connection): array
    {
        return [
            'db_username' => $connection['username'],
            'db_password' => $connection['password'],
            'db_connection_options' => $connection['options'],
        ];
    }


    /**
     * @return list<\Symfony\Component\RateLimiter\RateLimiterFactory>
     */
    private function createFactories(): array
    {
        $storage = new CacheStorage(self::cacheAdapter($this->connection, $this->cacheTable));
        // Without the lock, parallel requests would read the same count and verify more codes than allowed
        $locks = new LockFactory(new RateLimitLockStore(self::lockStore($this->connection, $this->lockTable)));

        return array_map(
            static fn (array $window): RateLimiterFactory => new RateLimiterFactory([
                'id' => 'ucomfa-' . $window['max_attempts'] . '-' . $window['window_sec'],
                'policy' => 'fixed_window',
                'limit' => $window['max_attempts'],
                'interval' => $window['window_sec'] . ' seconds',
            ], $storage, $locks),
            $this->config->rateLimits,
        );
    }
}
