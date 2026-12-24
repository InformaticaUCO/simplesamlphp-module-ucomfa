<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Test\Module\ucomfa\MethodsTestCase;

use function parse_str;
use function parse_url;
use function time;

use const PHP_URL_QUERY;

/** A login that one request completes goes on in the next one: what limits the reuse of an MFA does not apply to it. */
final class CompletedLoginTest extends MethodsTestCase
{
    /**
     * @return array<string, array{array<string, list<string>>}>
     */
    public static function passwordChanges(): array
    {
        return [
            'none' => [[]],
            'not a timestamp' => [['pwdChanged' => ['junk']]],
            'ahead of this clock' => [['pwdChanged' => [(string) (time() + 3600)]]],
        ];
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('passwordChanges')]
    public function testAPasskeyUsedNowCompletesTheLogin(array $attributes): void
    {
        $this->useMethods([], ['password_changed_attribute' => 'pwdChanged']);
        $this->enrollPasskey();
        $stateId = $this->pendingLogin($attributes);

        $this->assertSame(200, $this->verifyWithPasskey($stateId)->getStatusCode());

        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
    }


    public function testTheNextRequestMayComeAfterTheMarkExpires(): void
    {
        $this->enrollPasskey();
        $stateId = $this->pendingLogin();
        $this->verifyWithPasskey($stateId);
        $this->services->sessionMark($this->session)
            ->record($this->idpState(), 'alice', MfaMethod::Passkey, time() - 28801);

        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('passwordChanges')]
    public function testTheFirstTotpShowsItsRecoveryCodesAndCompletesTheLogin(array $attributes): void
    {
        $stateId = $this->enrollFirstTotp($attributes);

        $page = $this->assertPage($this->openVerify($stateId));

        $this->assertIsArray($page->data['enrolledCodes']);
        $this->assertSame('RESUMED', $this->openVerify($stateId)->getContent());
    }


    public function testAResetAfterTheFirstTotpStopsTheLogin(): void
    {
        $stateId = $this->enrollFirstTotp([]);
        $this->services->repository->revokeAllForUser('alice');
        $this->enrollPasskey();

        $log = $this->captureLog(function () use ($stateId): void {
            $this->assertAnsweredWithAnError(fn () => $this->openVerify($stateId));
        });

        $this->assertNull($this->resumed);
        $this->assertStringContainsString(
            'ucomfa: login refused, the method that "alice" verified was removed',
            $log,
        );
    }


    /**
     * @param array<string, list<string>> $attributes
     */
    private function enrollFirstTotp(array $attributes): string
    {
        $this->useMethods([], [
            'password_changed_attribute' => 'pwdChanged',
            'enforcement' => ['mode' => 'required'],
        ]);
        $stateId = $this->pendingLogin($attributes);
        $secret = $this->assertPage($this->openVerify($stateId))->data['totpSecret'];
        $this->assertIsString($secret);
        $this->assertNotSame('', $secret);
        $response = $this->postVerify($stateId, 'enroll_totp', TOTP::createFromSecret($secret)->now());
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertIsString($query['StateId'] ?? null);

        return $query['StateId'];
    }
}
