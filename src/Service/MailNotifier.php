<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use Closure;
use Gettext\Loader\PoLoader;
use ReflectionProperty;
use SimpleSAML\Configuration;
use SimpleSAML\Locale\Language;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Logger;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Utils\EMail;
use Throwable;

use function dirname;
use function is_file;
use function mb_scrub;
use function preg_replace;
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

        // The plain text template does not escape: a line break would forge the rest of the message.
        $uid = $this->singleLine($uid);
        $detail = $this->singleLine($detail);
        $from = $this->config->notificationsFrom !== '' ? $this->config->notificationsFrom : null;

        try {
            $translate = $this->translator();
            $event = $translate($this->describeEvent($eventCode));
            $subject = sprintf(
                $translate(Translate::noop('[%s] Security notice: %s')),
                $this->config->organization,
                $event,
            );

            $mailer = new EMail($subject, $from, $recipientEmail);
            // EMail leaves PHPMailer's ISO-8859-1 default and offers no way to change it.
            /** @var \PHPMailer\PHPMailer\PHPMailer $phpMailer */
            $phpMailer = (new ReflectionProperty(EMail::class, 'mail'))->getValue($mailer);
            $phpMailer->CharSet = 'utf-8';

            $mailer->setText(sprintf(
                $translate(Translate::noop('Hello %s, there was a security event on your %s MFA account. %s.')),
                $uid,
                $this->config->organization,
                $event,
            ));
            $data = [
                $translate(Translate::noop('Account')) => $uid,
                $translate(Translate::noop('Event')) => $event,
            ];
            if ($detail !== '') {
                $data[$translate(Translate::noop('Details'))] = $detail;
            }
            $mailer->setData($data);
            $mailer->send();
        } catch (Throwable $e) {
            Logger::warning('ucomfa: failed to send notification email: ' . $e->getMessage());
        }
    }


    private function singleLine(string $text): string
    {
        return (string) preg_replace('/[\s\p{Cc}]+/u', ' ', mb_scrub($text, 'UTF-8'));
    }


    /**
     * Reads the catalogue directly: SSP's Localization would replace the page's global translator.
     *
     * @return \Closure(string): string
     */
    private function translator(): Closure
    {
        // Whoever triggers the event may not be the account owner, so the page's language is not used.
        $language = (new Language(Configuration::getInstance(), false))->getDefaultLanguage();
        $file = dirname(__DIR__, 2) . '/locales/' . $language . '/LC_MESSAGES/ucomfa.po';
        if (is_file($file)) {
            $po = (new PoLoader())->loadFile($file);

            return static fn (string $msgid): string => $po->find(null, $msgid)?->getTranslation() ?: $msgid;
        }

        return static fn (string $msgid): string => $msgid;
    }


    private function describeEvent(string $eventCode): string
    {
        return match ($eventCode) {
            'passkey_added' => Translate::noop('A new Passkey was added'),
            'passkey_removed' => Translate::noop('A Passkey was removed'),
            'totp_enabled' => Translate::noop('Authenticator app (TOTP) was enabled'),
            'totp_replaced' => Translate::noop('Authenticator app (TOTP) was replaced'),
            'totp_disabled' => Translate::noop('Authenticator app (TOTP) was disabled'),
            'recovery_codes_generated' => Translate::noop('Recovery codes were regenerated'),
            'recovery_codes_removed' => Translate::noop('Recovery codes were removed'),
            'recovery_code_used' => Translate::noop('A single-use recovery code was used to sign in'),
            'mfa_locked' => Translate::noop('Verification was locked after too many failed codes'),
            'trusted_devices_revoked' => Translate::noop('Trusted devices were revoked'),
            'user_revoke_all' => Translate::noop('All MFA methods were disabled by the user'),
            'self_recovery' => Translate::noop('MFA was revoked via online self-recovery'),
            'admin_reset_all', 'admin_reset_passkeys', 'admin_reset_totp', 'admin_reset_trusted' =>
                Translate::noop('MFA was reset by an administrator'),
            default => $eventCode,
        };
    }
}
