<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;

use function is_int;
use function time;

/**
 * Tracks recent MFA verification timestamps in the user's session to guard destructive actions.
 */
final class ReauthService
{
    private const string DATA_TYPE = 'ucomfa:reauth';


    public function __construct(
        private readonly MfaConfig $config,
        private readonly Session $session,
    ) {
    }


    public function markVerified(string $uid, ?int $now = null): void
    {
        $this->session->setData(
            self::DATA_TYPE,
            $uid,
            $now ?? time(),
            Session::DATA_TIMEOUT_SESSION_END,
        );
    }


    public function isRecentlyVerified(string $uid, ?int $now = null): bool
    {
        if ($this->config->reauthWindowSec === 0) {
            return true;
        }

        $verifiedAt = $this->session->getData(self::DATA_TYPE, $uid);
        if (!is_int($verifiedAt)) {
            return false;
        }

        $elapsed = ($now ?? time()) - $verifiedAt;

        return $elapsed >= 0 && $elapsed <= $this->config->reauthWindowSec;
    }


    public function clear(string $uid): void
    {
        $this->session->deleteData(self::DATA_TYPE, $uid);
    }
}
