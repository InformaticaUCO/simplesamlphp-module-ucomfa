<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use DOMXPath;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\State;
use SimpleSAML\Database;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\IdP;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\CsrfService;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\SamlResponseTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/** What the SP receives when the database fails while the user is at /verify. */
final class VerifyDatabaseFailureTest extends SamlResponseTestCase
{
    /**
     * @return array<string, array{array<string, string>|null, array<string, mixed>}> The form, or null for a GET, and
     *   what the state adds
     */
    public static function visits(): array
    {
        return [
            'page' => [null, []],
            'code' => [['method' => 'totp', 'code' => '123456'], []],
            'cancel' => [['method' => 'cancel'], []],
            'enrolment' => [
                ['method' => 'enroll_totp', 'code' => '123456'],
                [MfaFilter::STATE_ENROLLMENT_REQUIRED => true],
            ],
            'login already completed' => [null, [
                MfaFilter::STATE_COMPLETED => true,
                'saml:AuthnContextClassRef' => MfaConfig::REFEDS_MFA_CONTEXT,
            ]],
        ];
    }


    /**
     * @param array<string, string>|null $form
     * @param array<string, mixed> $extra
     */
    #[DataProvider('visits')]
    public function testWithoutAConnectionTheSpGetsAnError(?array $form, array $extra): void
    {
        $this->takeDatabaseDown();

        $this->assertRefused(Constants::STATUS_AUTHN_FAILED, $this->state([], $extra), $form);
        $this->assertRefused(
            Constants::STATUS_NO_AUTHN_CONTEXT,
            $this->state([MfaConfig::REFEDS_MFA_CONTEXT], $extra),
            $form,
        );
    }


    /**
     * @return array<string, array{string, list<string>}> What the user does, and what fails
     */
    public static function failures(): array
    {
        return [
            'methods unreadable' => ['page', ['DROP TABLE mfa_totp']],
            'attempt not counted' => ['code', [self::failing('INSERT', 'mfa_rate_limit_cache')]],
            'attempt not locked' => [
                'code',
                ['ALTER TABLE mfa_rate_limit_locks RENAME COLUMN key_token TO gone'],
            ],
            'time step not written' => ['code', [self::failing('UPDATE', 'mfa_totp')]],
            'verification not audited' => ['code', [self::failing('INSERT', 'mfa_audit_log')]],
            'device not trusted' => ['code', [self::failing('INSERT', 'mfa_trusted_devices')]],
            'mark not written' => ['code without trusting the device', ['DROP TABLE mfa_trusted_devices']],
            'failed code not audited' => ['wrong code', [self::failing('INSERT', 'mfa_audit_log')]],
            'method not enrolled' => ['enrolment', [self::failing('INSERT', 'mfa_totp')]],
            'enrolment not marked' => ['enrolment', [self::failing('INSERT', 'mfa_recovery_codes')]],
        ];
    }


    /**
     * @param list<string> $failure
     */
    #[DataProvider('failures')]
    public function testAQueryThatFailsLaterGivesTheSpAnError(string $action, array $failure): void
    {
        $services = new MfaServiceFactory();
        $secret = $services->totp->generateSecret();
        if ($action === 'enrolment') {
            $services->repository->hasAnyMethod('alice');
        } else {
            $services->repository->saveTotp('alice', $services->totp->encryptSecret($secret));
        }
        foreach ($failure as $sql) {
            Database::getInstance()->write($sql);
        }

        $stateId = $this->state(
            [MfaConfig::REFEDS_MFA_CONTEXT],
            [MfaFilter::STATE_ENROLLMENT_REQUIRED => $action === 'enrolment'],
        );
        Session::getSessionFromRequest()->setData('ucomfa:verify_pending_totp', $stateId, $secret, 600);
        $code = TOTP::createFromSecret($secret)->now();

        $this->assertRefused(Constants::STATUS_NO_AUTHN_CONTEXT, $stateId, match ($action) {
            'page' => null,
            'code' => ['method' => 'totp', 'code' => $code, 'remember_device' => '1'],
            'wrong code' => ['method' => 'totp', 'code' => 'wrong'],
            'enrolment' => ['method' => 'enroll_totp', 'code' => $code],
            default => ['method' => 'totp', 'code' => $code],
        });
    }


    public function testTheCauseOnlyGoesToTheLog(): void
    {
        $services = new MfaServiceFactory();
        $services->repository->saveTotp('alice', $services->totp->encryptSecret($services->totp->generateSecret()));
        Database::getInstance()->write(self::failing('INSERT', 'mfa_rate_limit_cache'));

        $log = $this->captureLog(function (): void {
            $form = ['method' => 'totp', 'code' => '123456'];
            $this->assertRefused(Constants::STATUS_AUTHN_FAILED, $this->state([]), $form);
        });

        $this->assertMatchesRegularExpression(
            '/ucomfa: login refused, the database is unavailable: SQLSTATE.*disk full/',
            $log,
        );
    }


    public function testAStateOfAnotherStageIsStillRejected(): void
    {
        $state = $this->authnRequest([]);
        $stateId = State::saveState($state, 'other:stage');
        $this->takeDatabaseDown();

        $this->expectExceptionMessage('Wrong stage in state');
        $this->visit($stateId, null);
    }


    public function testAConfigurationErrorIsNotTakenForADatabaseFailure(): void
    {
        $this->configureModule(['encryption_key' => '']);

        $this->expectException(ConfigurationError::class);
        $this->visit($this->state([]), null);
    }


    public function testATotpThatCannotBeDecryptedIsNotTakenForADatabaseFailure(): void
    {
        (new MfaServiceFactory())->repository->saveTotp('alice', 'enc');

        $this->expectExceptionMessage('Invalid encrypted TOTP secret payload');
        $this->visit($this->state([]), ['method' => 'totp', 'code' => '123456']);
    }


    /**
     * @param array<string, string>|null $form
     */
    private function assertRefused(string $subStatus, string $stateId, ?array $form): void
    {
        $response = $this->visit($stateId, $form);

        $this->assertError($subStatus, $response);
        $this->assertSame(
            'The second factor cannot be checked now',
            $response->evaluate('string(//samlp:StatusMessage)'),
        );
        $session = Session::getSessionFromRequest();
        $this->assertNull($session->getData(MfaFilter::SESSION_MFA_TYPE, 'alice'));
        $this->assertNull(State::loadState($stateId, MfaFilter::STAGE_VERIFY, true));
    }


    /**
     * @param array<string, string>|null $form
     */
    private function visit(string $stateId, ?array $form): ?DOMXPath
    {
        $request = $form === null
            ? new Request(query: ['StateId' => $stateId])
            : Request::create('/verify', 'POST', $form + [
                'StateId' => $stateId,
                'csrf_token' => (new CsrfService(Session::getSessionFromRequest()))->token('verify'),
            ]);

        return $this->sentBy(static function () use ($request): void {
            (new VerifyController(resumeHandler: static function (array $state): Response {
                IdP::postAuthProc($state);

                return new Response();
            }))->index($request)->sendContent();
        });
    }


    /**
     * @param list<string> $contexts
     * @param array<string, mixed> $extra
     */
    private function state(array $contexts, array $extra = []): string
    {
        $state = $extra + $this->authnRequest($contexts) + [
            'Attributes' => ['uid' => ['alice']],
            'Source' => ['entityid' => self::HOSTED_IDP, 'auth' => self::IDP_AUTH],
            MfaFilter::STATE_AUTHENTICATION => ['authority' => self::IDP_AUTH, 'authnInstant' => self::LOGIN_TIME],
            'Destination' => ['entityid' => 'https://sp.example.org'],
        ];

        return State::saveState($state, MfaFilter::STAGE_VERIFY);
    }
}
