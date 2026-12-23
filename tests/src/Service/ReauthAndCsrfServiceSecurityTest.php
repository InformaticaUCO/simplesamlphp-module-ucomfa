<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Service;

use SimpleSAML\Module\ucomfa\AllowedMethods;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

use function strlen;
use function substr;

final class ReauthAndCsrfServiceSecurityTest extends MfaTestCase
{
    private const int NOW = 1700000000;


    protected function setUp(): void
    {
        parent::setUp();
        $this->loadSspConfig();
    }


    public function testReauthWindowBoundariesAreInclusiveAndPerUser(): void
    {
        $reauth = $this->createServices()->reauth(Session::getSessionFromRequest());
        $reauth->markVerified('alice', MfaMethod::Totp, self::NOW);

        $this->assertTrue($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW));
        $this->assertTrue($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW + 600));
        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW + 601));
        $this->assertFalse($reauth->isRecentlyVerified('bob', AllowedMethods::all(), self::NOW));
    }


    public function testReauthIsOnlyValidWhileTheMethodVerifiedIsAllowed(): void
    {
        $session = Session::getSessionFromRequest();
        $reauth = $this->createServices()->reauth($session);
        $reauth->markVerified('alice', MfaMethod::Totp, self::NOW);

        $this->assertTrue($reauth->isRecentlyVerified('alice', new AllowedMethods(MfaMethod::Totp), self::NOW));
        $this->assertFalse($reauth->isRecentlyVerified('alice', new AllowedMethods(MfaMethod::Passkey), self::NOW));

        $session->setData('ucomfa:reauth', 'alice', ['verifiedAt' => self::NOW, 'methods' => []]);
        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW));
    }


    public function testReauthRejectsVerificationTimestampsInTheFuture(): void
    {
        $reauth = $this->createServices()->reauth(Session::getSessionFromRequest());
        $reauth->markVerified('alice', MfaMethod::Totp, self::NOW + 100);

        $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW));
    }


    public function testReauthIgnoresNonIntegerSessionValues(): void
    {
        $session = Session::getSessionFromRequest();
        $reauth = $this->createServices()->reauth($session);

        $stringTime = ['method' => 'totp', 'verifiedAt' => (string) self::NOW, 'methods' => []];
        foreach ([(string) self::NOW, $stringTime] as $mark) {
            $session->setData('ucomfa:reauth', 'alice', $mark, Session::DATA_TIMEOUT_SESSION_END);
            $this->assertFalse($reauth->isRecentlyVerified('alice', AllowedMethods::all(), self::NOW));
        }
    }


    public function testCsrfTokenIsStableRandomAndScoped(): void
    {
        $csrf = new CsrfService(Session::getSessionFromRequest());
        $token = $csrf->token('admin');

        $this->assertSame(64, strlen($token));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $token);
        $this->assertSame($token, $csrf->token('admin'));
        $this->assertNotSame($token, $csrf->token('portal'));
    }


    public function testCsrfTokenOfAnotherScopeIsRejected(): void
    {
        $csrf = new CsrfService(Session::getSessionFromRequest());
        $adminToken = $csrf->token('admin');
        $csrf->token('portal');

        $this->assertTrue($csrf->isValidRequest($this->post(['csrf_token' => $adminToken]), 'admin'));
        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => $adminToken]), 'portal'));
    }


    public function testCsrfAcceptsHeaderTokenButFormFieldTakesPrecedence(): void
    {
        $csrf = new CsrfService(Session::getSessionFromRequest());
        $token = $csrf->token('portal');

        $header = $this->post([], ['HTTP_X_CSRF_TOKEN' => $token]);
        $this->assertTrue($csrf->isValidRequest($header, 'portal'));

        $both = $this->post(['csrf_token' => $token], ['HTTP_X_CSRF_TOKEN' => 'wrong']);
        $this->assertTrue($csrf->isValidRequest($both, 'portal'));

        $badFieldGoodHeader = $this->post(['csrf_token' => 'wrong'], ['HTTP_X_CSRF_TOKEN' => $token]);
        $this->assertFalse($csrf->isValidRequest($badFieldGoodHeader, 'portal'));
    }


    public function testCsrfRejectsMissingWrongAndNonStringTokens(): void
    {
        $csrf = new CsrfService(Session::getSessionFromRequest());
        $token = $csrf->token('portal');

        $this->assertFalse($csrf->isValidRequest($this->post([]), 'portal'));
        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => '']), 'portal'));
        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => substr($token, 1)]), 'portal'));
        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => [$token]]), 'portal'));
    }


    public function testCsrfRejectsEverythingWhenNoTokenWasIssued(): void
    {
        $csrf = new CsrfService(Session::getSessionFromRequest());

        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => 'anything']), 'portal'));
        $this->assertFalse($csrf->isValidRequest($this->post(['csrf_token' => '']), 'portal'));
        $this->assertFalse($csrf->isValidRequest($this->post([]), 'portal'));
    }


    /**
     * @param array<string, mixed> $body
     * @param array<string, string> $server
     */
    private function post(array $body, array $server = []): Request
    {
        return Request::create('/x', 'POST', $body, server: $server);
    }
}
