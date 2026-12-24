<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use PHPUnit\Framework\Attributes\TestWith;
use SimpleSAML\Auth\Source;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\LoginCompleted;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;

use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

/** The session knows whether a Passkey alone opened it. */
final class PasskeySessionTest extends LoginTestCase
{
    /**
     * @param string $authority The AuthSource that holds the session.
     */
    #[TestWith(['login', null])]
    #[TestWith(['multi', 'multi'])]
    public function testOnlyAPasskeyLoginIsPasswordless(string $authority, ?string $startedBy): void
    {
        $this->assertFalse(Passkey::completedSessionOf($authority, $this->session));

        $this->logInWithPasskey($this->start(startedBy: $startedBy));
        $this->assertTrue(Passkey::completedSessionOf($authority, $this->session));

        $this->logIn($this->start(startedBy: $startedBy));
        $this->assertTrue($this->session->isValid($authority));
        $this->assertFalse(Passkey::completedSessionOf($authority, $this->session));
    }


    public function testAlsoWhenTheIdpUsesThePasskeySource(): void
    {
        $source = Source::getById('passkey');
        $this->assertInstanceOf(Passkey::class, $source);
        $source->setTestDoubles(redirectHandler: static fn (string $url) => throw new Redirected($url));
        $query = [];
        try {
            $source->initLogin([LoginCompleted::class, 'handle']);
        } catch (Redirected $redirected) {
            parse_str((string) parse_url($redirected->url, PHP_URL_QUERY), $query);
        }
        $this->assertIsString($query['AuthState'] ?? null);

        $this->logInWithPasskey($query['AuthState']);

        $this->assertTrue(Passkey::completedSessionOf('passkey', $this->session));
    }
}
