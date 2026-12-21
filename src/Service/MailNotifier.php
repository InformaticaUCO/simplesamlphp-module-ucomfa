<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Logger;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Utils\EMail;
use Throwable;

use function sprintf;

/**
 * Sends MFA security notifications using SimpleSAMLphp's configured mail transport.
 */
final class MailNotifier implements NotifierInterface
{
    public function __construct(
        private readonly MfaConfig $config,
    ) {
    }


    public function notify(string $recipientEmail, string $uid, string $eventCode, string $detail = ''): void
    {
        if (!$this->config->notificationsEnabled || $recipientEmail === '') {
            return;
        }

        $subject = sprintf('[%s] Security notice: %s', $this->config->organization, $this->describeEvent($eventCode));
        $from = $this->config->notificationsFrom !== '' ? $this->config->notificationsFrom : null;

        try {
            $mailer = new EMail($subject, $from, $recipientEmail);
            $mailer->setText(sprintf(
                'Hello %s, there was a security event on your %s MFA account: %s.',
                $uid,
                $this->config->organization,
                $this->describeEvent($eventCode),
            ));
            $data = [
                'Account' => $uid,
                'Event' => $this->describeEvent($eventCode),
            ];
            if ($detail !== '') {
                $data['Details'] = $detail;
            }
            $mailer->setData($data);
            $mailer->send();
        } catch (Throwable $e) {
            Logger::warning('ucomfa: failed to send notification email: ' . $e->getMessage());
        }
    }


    private function describeEvent(string $eventCode): string
    {
        return match ($eventCode) {
            'passkey_added' => 'A new Passkey was added',
            'passkey_removed' => 'A Passkey was removed',
            'totp_enabled' => 'Authenticator app (TOTP) was enabled',
            'totp_replaced' => 'Authenticator app (TOTP) was replaced',
            'totp_disabled' => 'Authenticator app (TOTP) was disabled',
            'recovery_codes_generated' => 'Recovery codes were regenerated',
            'recovery_code_used' => 'A single-use recovery code was used to sign in',
            'mfa_locked' => 'Verification was locked after too many failed codes',
            'trusted_devices_revoked' => 'Trusted devices were revoked',
            'user_revoke_all' => 'All MFA methods were disabled by the user',
            'self_recovery' => 'MFA was revoked via online self-recovery',
            'admin_reset_all', 'admin_reset_passkeys', 'admin_reset_totp', 'admin_reset_trusted' =>
                'MFA was reset by an administrator',
            default => $eventCode,
        };
    }
}
