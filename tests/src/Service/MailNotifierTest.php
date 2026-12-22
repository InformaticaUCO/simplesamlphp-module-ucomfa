<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MailNotifier;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;

use function chmod;
use function explode;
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


    public function testMailIsWrittenInTheDefaultLanguage(): void
    {
        $_COOKIE['language'] = 'en';

        [$subject, $body] = $this->mail('passkey_added', 'Work laptop');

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


    #[DataProvider('injectedTextProvider')]
    public function testInjectedTextAddsNoHeadersNorLines(string $injected): void
    {
        [$subject, $body, $raw] = $this->mail('admin_reset_all', 'Detail' . $injected, 'alice' . $injected);

        $headers = iconv_mime_decode_headers(explode("\n\n", str_replace("\r\n", "\n", $raw), 2)[0], 0, 'UTF-8') ?: [];
        $this->assertSame('alice@example.org', $headers['To'] ?? null);
        $this->assertArrayNotHasKey('Bcc', $headers);
        $this->assertStringNotContainsString('INJECTED', $subject);
        $this->assertStringContainsString('- Detail ', $body);
        $this->assertDoesNotMatchRegularExpression('/^\W*(Bcc: )?INJECTED/mu', $body);
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function injectedTextProvider(): iterable
    {
        yield 'header' => ["\r\nBcc: INJECTED@evil.example"];
        yield 'body' => ["\n\n## INJECTED"];
        yield 'carriage return' => ["\r\rINJECTED"];
        yield 'Unicode line separator' => ["\u{2028}INJECTED"];
    }


    #[DataProvider('injectedRecipientProvider')]
    public function testRecipientWithLineBreaksIsRefused(string $recipient): void
    {
        [, , $raw] = $this->mail('passkey_added', 'Work laptop', recipient: $recipient);

        $this->assertSame('', $raw);
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function injectedRecipientProvider(): iterable
    {
        yield 'CRLF' => ["alice@example.org\r\nBcc: x@evil.example"];
        yield 'LF' => ["alice@example.org\nBcc: x@evil.example"];
        yield 'second address' => ['alice@example.org, x@evil.example'];
    }


    /**
     * @return array{string, string, string} Decoded subject, decoded message and raw message
     */
    private function mail(
        string $event,
        string $detail,
        string $uid = 'alice',
        string $recipient = 'alice@example.org',
    ): array {
        $this->loadSspConfig('es', extra: [
            'mail.transport.method' => 'sendmail',
            'mail.transport.options' => ['path' => $this->sendmail],
        ]);
        $config = new MfaConfig(
            organization: 'Test University',
            notificationsEnabled: true,
            notificationsFrom: 'mfa@example.org',
        );

        (new MailNotifier($config))->notify($recipient, $uid, $event, $detail);

        $raw = (string) file_get_contents($this->outbox);
        $headers = iconv_mime_decode_headers($raw, 0, 'UTF-8') ?: [];

        return [
            (string) ($headers['Subject'] ?? ''),
            str_replace("\r\n", "\n", quoted_printable_decode($raw)),
            $raw,
        ];
    }
}
