<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\SentCookies;
use Symfony\Component\HttpFoundation\Request;

/** In their own process, so that no other test sees the replaced setcookie(). */
#[RunTestsInSeparateProcesses]
final class MfaFilterCookieTest extends MfaTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        require_once __DIR__ . '/../../Support/setcookie.php';
    }


    public function testTheRotatedTrustedDeviceCookieIsSent(): void
    {
        $old = $this->loginWithTrustedDevice(null);

        $this->assertCount(1, SentCookies::$cookies);
        $cookie = SentCookies::$cookies[0];
        $this->assertSame('SSP_MFA_TRUST', $cookie['name']);
        $this->assertNotSame($old, $cookie['value']);
        $this->assertNotSame('', $cookie['value']);
        $this->assertGreaterThan(\time(), $cookie['expires']);
        $this->assertSame('/', $cookie['path']);
        $this->assertTrue($cookie['secure']);
        $this->assertTrue($cookie['httponly']);
        $this->assertSame('lax', $cookie['samesite']);
    }


    public function testTheLoginGoesOnWhenTheCookieCannotBeSet(): void
    {
        SentCookies::$accepted = false;

        $this->loginWithTrustedDevice(null);

        $this->assertCount(1, SentCookies::$cookies);
    }


    public function testNoCookieIsSentWithARedirectHandler(): void
    {
        $this->loginWithTrustedDevice(static fn () => null);

        $this->assertSame([], SentCookies::$cookies);
    }


    /**
     * @param (callable(string): void)|null $redirectHandler
     */
    private function loginWithTrustedDevice(?callable $redirectHandler): string
    {
        $_SERVER['HTTPS'] = 'on';
        $https = ['HTTPS' => 'on'];
        $services = $this->createServices();
        $services->repository->saveTotp('alice', 'enc');
        $cookie = $services->trustedDevices->issueDeviceCookie('alice', new Request(server: $https), MfaMethod::Totp);
        $this->assertNotNull($cookie);
        $value = (string) $cookie->getValue();
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(cookies: [$cookie->getName() => $value], server: $https),
            redirectHandler: $redirectHandler,
        );
        $state = ['Attributes' => ['uid' => ['alice']]];
        $filter->process($state);
        $this->assertTrue($state[MfaFilter::STATE_COMPLETED] ?? null);

        return $value;
    }
}
