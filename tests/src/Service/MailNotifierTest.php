<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MailNotifier;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function chmod;
use function file_get_contents;
use function file_put_contents;
use function iconv_mime_decode_headers;
use function quoted_printable_decode;
use function str_replace;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

final class MailNotifierTest extends MfaTestCase
{
    private string $sendmail = '';

    private string $outbox = '';


    protected function setUp(): void
    {
        parent::setUp();
        $this->sendmail = (string) tempnam(sys_get_temp_dir(), 'ucomfa_sendmail_');
        $this->outbox = (string) tempnam(sys_get_temp_dir(), 'ucomfa_outbox_');
        file_put_contents($this->sendmail, "#!/bin/sh\ncat > '{$this->outbox}'\n");
        chmod($this->sendmail, 0700);
    }


    protected function tearDown(): void
    {
        unlink($this->sendmail);
        unlink($this->outbox);
        parent::tearDown();
    }


    public function testMailIsWrittenInTheLanguageOfTheUser(): void
    {
        $_COOKIE['language'] = 'es';

        [$subject, $body] = $this->mail('en', 'passkey_added', 'Work laptop');

        $this->assertSame('[Test University] Aviso de seguridad: Se ha añadido una nueva Passkey', $subject);
        $this->assertStringContainsString(
            'Hola, alice. Se ha producido un evento de seguridad en tu cuenta MFA de Test University. '
            . 'Se ha añadido una nueva Passkey.',
            $body,
        );
        foreach (['Cuenta', 'Evento', 'Detalles'] as $label) {
            $this->assertStringContainsString("## $label\n", $body);
        }
        $this->assertStringContainsString('- Work laptop', $body);
        $this->assertStringContainsString('charset=utf-8', $body);
    }


    public function testAdminResetIsWrittenInTheDefaultLanguage(): void
    {
        $_COOKIE['language'] = 'en';

        [$subject] = $this->mail('es', 'admin_reset_all');

        $this->assertSame('[Test University] Aviso de seguridad: Un administrador ha reseteado tu MFA', $subject);
    }


    /**
     * @return array{string, string} Decoded subject and raw message
     */
    private function mail(string $defaultLanguage, string $event, string $detail = ''): array
    {
        $this->loadSspConfig($defaultLanguage, extra: [
            'mail.transport.method' => 'sendmail',
            'mail.transport.options' => ['path' => $this->sendmail],
        ]);
        $config = new MfaConfig(
            organization: 'Test University',
            notificationsEnabled: true,
            notificationsFrom: 'mfa@example.org',
        );

        (new MailNotifier($config))->notify('alice@example.org', 'alice', $event, $detail);

        $raw = (string) file_get_contents($this->outbox);
        $headers = iconv_mime_decode_headers($raw, 0, 'UTF-8') ?: [];

        return [(string) ($headers['Subject'] ?? ''), str_replace("\r\n", "\n", quoted_printable_decode($raw))];
    }
}
