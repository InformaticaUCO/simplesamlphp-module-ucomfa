<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasswordStub;
use SimpleSAML\Test\Module\ucomfa\Support\SentCookies;

use function array_filter;
use function array_values;
use function time;

/** In their own process, so that no other test sees the replaced setcookie(). */
#[RunTestsInSeparateProcesses]
final class LoginCookieTest extends LoginTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        require_once __DIR__ . '/../Support/setcookie.php';
        $this->configure(['userpass' => [PasswordStub::class, 'remember.username.enabled' => true]]);
    }


    public function testTheUsernameIsRememberedAsTheCorePageDoes(): void
    {
        $_SERVER['HTTPS'] = 'on';

        $this->logIn($this->start(), form: ['remember_username' => 'Yes']);

        $this->assertCount(1, $this->cookies());
        $cookie = $this->cookies()[0];
        $this->assertEqualsWithDelta(time() + 3153600, $cookie['expires'] ?? null, 5);
        unset($cookie['expires']);
        $this->assertEquals([
            'name' => 'userpass-username',
            'value' => 'alice',
            'path' => '/',
            'domain' => '',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'None',
        ], $cookie);
    }


    public function testItIsAlsoRememberedAfterAWrongPassword(): void
    {
        $form = ['username' => 'alice', 'password' => 'wrong', 'remember_username' => 'Yes'];

        $this->submit($this->start(), $form);

        $this->assertSame('alice', $this->cookies()[0]['value'] ?? null);
        $this->assertFalse($this->cookies()[0]['secure'] ?? null);
    }


    public function testOldBrowsersGetNoSameSite(): void
    {
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (iPhone; CPU iPhone OS 12_0 like Mac OS X)';

        $this->logIn($this->start(), form: ['remember_username' => 'Yes']);

        $this->assertArrayHasKey('samesite', $this->cookies()[0]);
        $this->assertNull($this->cookies()[0]['samesite']);
    }


    public function testWithoutTheBoxTheUsernameIsForgotten(): void
    {
        $this->logIn($this->start());

        $this->assertCount(1, $this->cookies());
        $this->assertEqualsWithDelta(time() - 300, $this->cookies()[0]['expires'] ?? null, 5);
    }


    public function testNoCookieIsSentIfUsernamesAreNotRememberedOrTheUsernameIsForced(): void
    {
        foreach ([[], ['forced' => 'bob', 'remember.username.enabled' => true]] as $options) {
            $this->configure(['userpass' => [PasswordStub::class] + $options]);
            $this->logIn($this->start(), form: ['remember_username' => 'Yes']);
        }

        $this->assertSame([], $this->cookies());
    }


    /**
     * @return list<array<string, mixed>> Without the one of the session
     */
    private function cookies(): array
    {
        return array_values(array_filter(
            SentCookies::$cookies,
            static fn (array $cookie): bool => $cookie['name'] !== 'SimpleSAMLAuthToken',
        ));
    }
}
