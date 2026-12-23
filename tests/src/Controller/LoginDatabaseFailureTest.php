<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use DOMXPath;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Source;
use SimpleSAML\Configuration;
use SimpleSAML\IdP;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Controller\LoginController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Test\Module\ucomfa\SamlResponseTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasswordStub;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

use function parse_str;
use function parse_url;

use const PHP_URL_QUERY;

/** The page of ucomfa:Login, and what the SP receives after it, when the database is down. */
final class LoginDatabaseFailureTest extends SamlResponseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $_SERVER['REMOTE_ADDR'] = '198.51.100.1';
        PasswordStub::reset();
        Configuration::setPreLoadedConfig(Configuration::loadFromArray([
            self::IDP_AUTH => ['ucomfa:Login', 'password_source' => 'userpass', 'passkey_source' => 'passkey'],
            'userpass' => [PasswordStub::class],
            'passkey' => ['ucomfa:Passkey', 'static_users' => ['alice' => ['uid' => ['alice']]]],
        ]), 'authsources.php');
        $this->takeDatabaseDown();
    }


    protected function tearDown(): void
    {
        unset($_SERVER['REMOTE_ADDR']);
        parent::tearDown();
    }


    public function testThePageOpensWithPasswordAndPasskey(): void
    {
        $page = (new LoginController())->index(new Request(['AuthState' => $this->start([])]));

        $this->assertInstanceOf(Template::class, $page);
        $this->assertArrayHasKey('passkey', $page->data);
        $this->assertStringContainsString('name="password"', $page->getContents());
    }


    /**
     * @return array<string, array{list<string>, string}>
     */
    public static function requests(): array
    {
        return [
            'without REFEDS MFA' => [[], Constants::STATUS_AUTHN_FAILED],
            'with REFEDS MFA' => [[MfaConfig::REFEDS_MFA_CONTEXT], Constants::STATUS_NO_AUTHN_CONTEXT],
        ];
    }


    /**
     * @param list<string> $contexts
     */
    #[DataProvider('requests')]
    public function testAfterThePasswordTheSpGetsAnError(array $contexts, string $subStatus): void
    {
        $response = $this->logIn($this->start($contexts));

        $this->assertSame([['alice', 'secret']], PasswordStub::$attempts);
        $this->assertError($subStatus, $response);
    }


    private function logIn(string $authState): ?DOMXPath
    {
        return $this->sentBy(static function () use ($authState): void {
            (new LoginController())->index(new Request(
                query: ['AuthState' => $authState],
                request: ['username' => 'alice', 'password' => 'secret'],
                server: ['REQUEST_METHOD' => 'POST'],
            ));
        });
    }


    /**
     * @param list<string> $contexts
     */
    private function start(array $contexts): string
    {
        $source = Source::getById(self::IDP_AUTH);
        $this->assertInstanceOf(Login::class, $source);
        $source->setTestDoubles(redirectHandler: static fn (string $url) => throw new Redirected($url));
        try {
            $source->initLogin([IdP::class, 'postAuth'], null, $this->authnRequest($contexts));
        } catch (Redirected $redirected) {
            parse_str((string) parse_url($redirected->url, PHP_URL_QUERY), $query);
            $this->assertIsString($query['AuthState'] ?? null);

            return $query['AuthState'];
        }
        self::fail('The page was not opened');
    }
}
