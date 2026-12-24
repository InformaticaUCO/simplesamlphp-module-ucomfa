<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Repository\MfaRepository;
use SimpleSAML\Session;

use function is_array;
use function is_int;
use function time;

/**
 * Tracks recent MFA verifications in the user's session, with the methods the user had, to guard destructive actions.
 */
final class ReauthService
{
    private const string DATA_TYPE = 'ucomfa:reauth';


    public function __construct(
        private readonly MfaConfig $config,
        private readonly MfaRepository $repository,
        private readonly Session $session,
    ) {
    }


    public function markVerified(string $uid, MfaMethod $verified, ?int $now = null): void
    {
        $this->session->setData(
            self::DATA_TYPE,
            $uid,
            [
                'method' => $verified->value,
                'verifiedAt' => $now ?? time(),
                'methods' => $this->repository->methodIds($uid),
            ],
            Session::DATA_TIMEOUT_SESSION_END,
        );
    }


    public function isRecentlyVerified(string $uid, AllowedMethods $allowed, ?int $now = null): bool
    {
        $mark = $this->session->getData(self::DATA_TYPE, $uid);
        if (!is_array($mark) || !is_int($mark['verifiedAt'] ?? null)) {
            return false;
        }

        $elapsed = ($now ?? time()) - $mark['verifiedAt'];

        return $elapsed >= 0
            && $elapsed <= $this->config->reauthWindowSec
            && $allowed->allowsValue($mark['method'] ?? null)
            && $this->repository->stillHasMethods($uid, $mark['methods'] ?? null);
    }


    public function clear(string $uid): void
    {
        $this->session->deleteData(self::DATA_TYPE, $uid);
    }
}
