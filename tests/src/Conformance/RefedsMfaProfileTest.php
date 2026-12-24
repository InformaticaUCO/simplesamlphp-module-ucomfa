<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Conformance;

use DOMXPath;
use OTPHP\TOTP;
use ReflectionClass;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Configuration;
use SimpleSAML\Error\NoState;
use SimpleSAML\IdP;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\Controller\WebAuthnApiController;
use SimpleSAML\Module\ucomfa\MfaMethod;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\SAML2\Constants;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\SamlResponseTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\Es256KeyPair;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyAssertion;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

use function array_keys;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function gmdate;
use function implode;
use function json_encode;
use function parse_str;
use function parse_url;
use function preg_match;
use function preg_replace_callback;
use function str_replace;

use const PHP_URL_QUERY;

/**
 * REFEDS MFA Profile v2.0 (10 June 2026), one test per normative clause, on the SAML response the SP receives.
 *
 * @see https://refeds.org/profile/mfa
 */
final class RefedsMfaProfileTest extends SamlResponseTestCase
{
    private const string MFA = 'https://refeds.org/profile/mfa';

    private const string PHR = 'https://refeds.org/profile/mfa/phr';

    private const string RAW_ID = 'cred-alice';

    /** The normative clauses that bind a SAML IdP. */
    private const array CLAUSES = [
        '3.1',
        '3.2',
        '4.2.2.1',
        '4.2.2.2',
        '4.2.2.3',
        '4.2.3.1',
        '4.2.3.2',
        '4.2.4.1',
        '4.2.4.2',
        '4.2.4.3',
        '4.2.4.4',
        '4.2.5',
        '4.2.6',
        '4.3',
    ];


    private MfaServiceFactory $services;

    private bool $databaseDown = false;

    private Session $session;

    /** StateId of the challenge the last request led to. */
    private ?string $challenge = null;


    protected function setUp(): void
    {
        parent::setUp();
        $this->services = new MfaServiceFactory();
        $this->databaseDown = false;
        $this->session = Session::getSessionFromRequest();
    }


    /** To update the table: UCOMFA_UPDATE_DOCS=1 vendor/bin/phpunit --filter RefedsMfaProfileTest */
    public function testTheTableOfTheThreatModelComesFromTheseTests(): void
    {
        $rows = [];
        foreach ((new ReflectionClass($this))->getMethods() as $method) {
            foreach ($method->getAttributes(Clause::class) as $attribute) {
                $clause = $attribute->newInstance();
                $name = 'testSection' . str_replace('.', '', $clause->section);
                $this->assertStringStartsWith($name, $method->getName());
                $rows[$clause->section] = "| §{$clause->section} {$clause->requirement} | {$clause->status} |\n";
            }
        }
        $this->assertSame(self::CLAUSES, array_keys($rows));

        $file = dirname(__DIR__, 3) . '/docs/threat-model.md';
        $document = (string) file_get_contents($file);
        $pattern = '/(?<=<!-- RefedsMfaProfileTest -->\n).*?(?=<!-- \/RefedsMfaProfileTest -->)/s';
        $this->assertSame(1, preg_match($pattern, $document, $current));
        $table = "\n| Clause | Status |\n| --- | --- |\n" . implode('', $rows) . "\n";
        if (getenv('UCOMFA_UPDATE_DOCS') === '1') {
            file_put_contents($file, preg_replace_callback($pattern, static fn (): string => $table, $document));
            return;
        }

        $this->assertSame($table, $current[0]);
    }


    #[Clause(
        '3.1',
        'two of four factor types',
        'Met for password + passkey and password + TOTP; a passkey must also verify the user. '
            . 'Recovery codes: see section 6.',
    )]
    public function testSection31TwoFactorTypesAreRequired(): void
    {
        $key = PasskeyAssertion::enroll($this->services, 'alice', self::RAW_ID);
        $this->assertChallenged($this->request([self::MFA]));

        $this->assertSame(
            Response::HTTP_UNAUTHORIZED,
            $this->passkey($key, PasskeyAssertion::USER_PRESENT)->getStatusCode(),
        );
        $this->assertChallenged($this->request([self::MFA]));

        $this->assertSame(Response::HTTP_OK, $this->passkey($key)->getStatusCode());
        $this->assertSame(self::MFA, $this->context($this->resume()));

        $this->loginAgain(self::LOGIN_TIME + 10);
        $secret = $this->enrollTotp();
        $this->assertChallenged($this->request([self::MFA]));
        $this->assertNull($this->totp('000000'));
        $this->assertSame(self::MFA, $this->context($this->totp($this->code($secret))));
    }


    #[Clause(
        '3.2',
        'enrolment under a single factor, then independence',
        'Met: first enrolment needs only the password; adding, replacing or removing a factor needs a recent MFA '
            . 'verification, which a trusted device is not; self-recovery uses an external eID '
            . '(`SelfRecoveryControllerSecurityTest`).',
    )]
    public function testSection32FactorsAreIndependentAfterTheFirstEnrolment(): void
    {
        $this->assertChallenged($this->request([self::MFA]));
        $page = $this->verify()->index(new Request(query: ['StateId' => $this->challenge]));
        $this->assertInstanceOf(Template::class, $page);
        $this->assertTrue($page->data['enrollmentAllowed'] ?? null);

        $secret = $this->enrollTotp();
        $this->assertAssertsNothing($this->request([], http: $this->trustedDevice()));

        $auth = $this->createStub(Simple::class);
        $auth->method('isAuthenticated')->willReturn(true);
        $auth->method('getAttributes')->willReturn(['uid' => ['alice']]);
        $portal = new PortalController(Configuration::getInstance(), $this->services, $this->session, $auth);
        $api = new WebAuthnApiController($this->services, $this->session, $auth);
        $replaceTotp = Request::create('/totp/setup', 'GET', server: ['HTTP_ACCEPT' => 'application/json']);
        $statuses = fn (): array => [
            'replace' => $portal->totpSetup($replaceTotp)->getStatusCode(),
            'add' => $api->registerOptions($this->api('portal', []))->getStatusCode(),
        ];
        $this->assertSame(
            ['replace' => Response::HTTP_FORBIDDEN, 'add' => Response::HTTP_FORBIDDEN],
            $statuses(),
        );
        $portal->revoke(Request::create('/revoke/totp', 'POST', [
            'csrf_token' => $this->services->csrf($this->session)->token('portal'),
        ]), 'totp');
        $this->assertNotNull($this->services->repository->getTotp('alice'));

        $this->assertChallenged($this->request([self::MFA]));
        $this->assertSame(self::MFA, $this->context($this->totp($this->code($secret))));
        $this->assertSame(['replace' => Response::HTTP_OK, 'add' => Response::HTTP_OK], $statuses());
    }


    #[Clause(
        '4.2.2.1',
        'assert on General MFA requested',
        'Met, also when the second factor is a passkey, which must be used even if it was registered in this login '
            . '(`PhishingResistantTest`). Not met, by the operator\'s choice, with '
            . '`honor_refeds_mfa = false`, which ignores the request.',
    )]
    public function testSection4221GeneralMfaIsAssertedOnlyOnceItIsPerformed(): void
    {
        $key = PasskeyAssertion::enroll($this->services, 'alice', self::RAW_ID);

        $this->assertChallenged($this->request([self::MFA]));
        $this->passkey($key);

        $this->assertSame(self::MFA, $this->context($this->resume()));
    }


    public function testSection4221WithoutTheDatabaseTheRequestIsAnsweredWithAnError(): void
    {
        $this->verifiedSession();
        $this->takeDatabaseDown();

        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->request([self::MFA]));
    }


    #[Clause(
        '4.2.2.2',
        'Phishing-Resistant MFA',
        'Met: `phr` is asserted only for a passkey used in this authentication, never for one that was only registered, '
            . 'another method, a trusted device or a source in `skip_auth_sources` other than `ucomfa:Passkey`; '
            . 'otherwise the answer is `NoAuthnContext`. If the SP also lists General MFA, that is what is required and '
            . 'asserted. Behind `MultiAuth`, a source must declare `phr`; otherwise a fresh login fails without '
            . '`NoAuthnContext`. Not met, by the operator\'s choice, with `honor_refeds_mfa = false`, which ignores the '
            . 'request.',
    )]
    public function testSection4222PhishingResistantMfaIsAssertedOnlyForAPasskey(): void
    {
        $key = PasskeyAssertion::enroll($this->services, 'alice', self::RAW_ID);
        $secret = $this->enrollTotp();

        $this->assertChallenged($this->request([self::PHR], http: $this->trustedDevice()));
        $this->assertNull($this->totp($this->code($secret)));
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->cancel());

        $this->assertChallenged($this->request([self::PHR]));
        $this->assertSame(Response::HTTP_OK, $this->passkey($key)->getStatusCode());
        $this->assertSame(self::PHR, $this->context($this->resume()));
        $this->assertSame(self::PHR, $this->context($this->request([self::PHR])));
        $this->assertSame(self::MFA, $this->context($this->request([self::MFA])));
    }


    public function testSection4222AUserWhoMayNotUsePasskeysIsAnsweredWithAnError(): void
    {
        $this->allowOnlyTotp();

        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->request([self::PHR]));
    }


    #[Clause(
        '4.2.2.3',
        'MUST NOT assert after a bypass',
        'Met: a trusted-device cookie does not satisfy a request for the identifier, and a login resolved by it '
            . 'neither asserts it nor records a session mark; neither does a login without a second factor. Not met, '
            . 'by the operator\'s choice, when `skip_auth_sources` lists a source that is not two factors.',
    )]
    public function testSection4223NothingIsAssertedAfterABypass(): void
    {
        $this->assertAssertsNothing($this->request([]));

        $this->enrollTotp();
        $device = $this->trustedDevice();
        $this->assertAssertsNothing($this->request([], http: $device));
        $this->assertChallenged($this->request([self::MFA]));
        $this->assertChallenged($this->request([self::MFA], http: $this->trustedDevice()));
    }


    #[Clause(
        '4.2.3.1',
        'step-up to phr',
        'Met: a session with only a password, or with General MFA, is asked for the passkey, also if it was obtained by '
            . 'registering one. A user without a passkey registers it, after verifying another method if there is any, '
            . 'and then uses it.',
    )]
    public function testSection4231ASessionWithGeneralMfaIsAskedForThePasskey(): void
    {
        $key = PasskeyAssertion::enroll($this->services, 'alice', self::RAW_ID);
        $this->verifiedSession();

        $this->assertChallenged($this->request([self::PHR]));
        $this->passkey($key);
        $stepUp = $this->resume();

        $this->assertSame(self::PHR, $this->context($stepUp));
        $this->assertSame($this->time(self::LOGIN_TIME), $this->instant($stepUp));
    }


    #[Clause(
        '4.2.3.2',
        'session reuse',
        'Met: `session_mfa_lifetime`, bound to the AuthSource and `AuthnInstant` of the authentication that verified '
            . 'the factors.',
    )]
    public function testSection4232ASessionWithGeneralMfaIsReused(): void
    {
        $this->verifiedSession();

        $this->assertSame(self::MFA, $this->context($this->request([self::MFA])));

        $this->loginAgain(self::LOGIN_TIME + 10);
        $this->assertChallenged($this->request([self::MFA]));
    }


    #[Clause('4.2.4.1', 'set the time of authentication', 'Met (SAML `AuthnInstant`).')]
    public function testSection4241TheTimeOfAuthenticationIsSet(): void
    {
        $this->assertSame($this->time(self::LOGIN_TIME), $this->instant($this->verifiedSession()));
    }


    #[Clause(
        '4.2.4.2',
        'earliest interactive factor',
        'Met: a second factor verified later in the session keeps the time of the login.',
    )]
    public function testSection4242TheTimeIsTheOneOfTheEarliestFactor(): void
    {
        $secret = $this->enrollTotp();
        $this->assertAssertsNothing($this->request([], http: $this->trustedDevice()));

        $this->assertChallenged($this->request([self::MFA]));
        $stepUp = $this->totp($this->code($secret));

        $this->assertSame(self::MFA, $this->context($stepUp));
        $this->assertSame($this->time(self::LOGIN_TIME), $this->instant($stepUp));
    }


    #[Clause(
        '4.2.4.3',
        'only interactive factors set the time',
        'Met by the module, which only takes the time from the AuthSource; an AuthSource that logs in without '
            . 'interaction (Kerberos, for example) sets it too.',
    )]
    public function testSection4243ATrustedDeviceDoesNotSetTheTime(): void
    {
        $this->enrollTotp();

        $response = $this->request([], http: $this->trustedDevice());

        $this->assertAssertsNothing($response);
        $this->assertSame($this->time(self::LOGIN_TIME), $this->instant($response));
    }


    #[Clause(
        '4.2.4.4',
        'do not advance on passive reuse',
        'Met: reusing the session keeps the time of the login.',
    )]
    public function testSection4244ReusingTheSessionDoesNotAdvanceTheTime(): void
    {
        $this->verifiedSession();

        $this->assertSame($this->time(self::LOGIN_TIME), $this->instant($this->request([self::MFA])));
    }


    #[Clause(
        '4.2.5',
        'forced authentication',
        'Met: under `ForceAuthn`, SimpleSAMLphp asks for the password again, and the module ignores trusted devices '
            . 'and the session mark.',
    )]
    public function testSection425ForcedAuthenticationAsksForTheSecondFactorAgain(): void
    {
        $this->verifiedSession();

        $this->assertChallenged($this->request([self::MFA], ['ForceAuthn' => true]));
        $this->assertChallenged($this->request([self::MFA], ['ForceAuthn' => true], $this->trustedDevice()));
        $this->assertChallenged($this->request([], ['ForceAuthn' => true], $this->trustedDevice()));
    }


    #[Clause(
        '4.2.6',
        'answer with an error, do not strand the user',
        'Met: `IsPassive` is answered with `NoPassive` if a page would be needed, and a user who '
            . 'cannot pass the second factor, or is locked out, can return to the SP with an error. If the database '
            . 'fails, the filter and `/verify` answer with an error too.',
    )]
    public function testSection426ARequestThatCannotBeSatisfiedIsAnsweredWithAnError(): void
    {
        $passive = ['isPassive' => true];
        $this->assertError(Constants::STATUS_NO_PASSIVE, $this->request([self::MFA], $passive));
        $this->assertError(Constants::STATUS_NO_PASSIVE, $this->request([self::PHR], $passive));
        $this->assertAssertsNothing($this->request([], $passive));

        $this->enrollTotp();
        $this->assertError(Constants::STATUS_NO_PASSIVE, $this->request([self::MFA], $passive));
        $this->assertError(Constants::STATUS_NO_PASSIVE, $this->request([], $passive));
        $this->assertAssertsNothing($this->request([], $passive, $this->trustedDevice()));

        $this->verifiedSession();
        $this->assertSame(self::MFA, $this->context($this->request([self::MFA], $passive)));
    }


    public function testSection426AUserWhoCannotPassMfaCanReturnToTheService(): void
    {
        $this->assertChallenged($this->request([self::MFA]));
        $this->assertStringContainsString('value="cancel"', $this->page());
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->cancel());

        $this->enrollTotp();
        $this->assertChallenged($this->request([self::MFA]));
        for ($i = 0; $i < 6; $i++) {
            $this->assertNull($this->totp('000000'));
        }
        $this->assertStringContainsString('value="cancel"', $this->page());
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->cancel());

        // The SP did not request the profile, so its error does not apply
        $this->assertChallenged($this->request([]));
        $this->assertError(Constants::STATUS_AUTHN_FAILED, $this->cancel());
    }


    public function testSection426WithoutTheDatabaseTheUserReturnsToTheService(): void
    {
        $this->enrollTotp();
        $this->assertChallenged($this->request([self::MFA]));
        $profile = $this->challenge;
        $this->assertChallenged($this->request([]));
        $other = $this->challenge;
        $this->takeDatabaseDown();

        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->request([self::MFA]));
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->request([self::PHR]));
        $this->assertError(Constants::STATUS_AUTHN_FAILED, $this->request([]));

        $this->challenge = $profile;
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $this->cancel());
        $this->challenge = $other;
        $this->assertError(Constants::STATUS_AUTHN_FAILED, $this->resume());
    }


    public function testACancelledLoginCannotBeResumed(): void
    {
        $secret = $this->enrollTotp();
        $this->assertChallenged($this->request([self::MFA]));
        $this->assertNull($this->cancel('forged'));
        $this->assertNotNull($this->cancel());

        $this->expectException(NoState::class);
        $this->totp($this->code($secret));
    }


    #[Clause(
        '4.3',
        'SAML binding',
        'Met: `AuthnContextClassRef`, `AuthnInstant` and second-level `NoAuthnContext`.'
            . ' For `phr` behind `MultiAuth`, see §4.2.2.2.',
    )]
    public function testSection43TheSamlBindingIsUsed(): void
    {
        $verified = $this->verifiedSession();
        $this->assertSame(Constants::STATUS_SUCCESS, $verified->evaluate('string(//samlp:StatusCode/@Value)'));
        $this->assertSame(1.0, $verified->evaluate('count(//saml:AuthnContextClassRef)'));
        $this->assertSame(self::MFA, $this->context($verified));

        $this->allowOnlyTotp();
        $error = $this->request([self::PHR]);
        $this->assertError(Constants::STATUS_NO_AUTHN_CONTEXT, $error);
        $this->assertSame('_request', $error->evaluate('string(/samlp:Response/@InResponseTo)'));
    }


    /**
     * An AuthnRequest within the session: the SAML response, or null if the user is challenged.
     *
     * @param list<string> $contexts
     * @param array<string, mixed> $extra
     */
    private function request(array $contexts, array $extra = [], ?Request $http = null): ?DOMXPath
    {
        $this->challenge = null;
        $idp = ['entityid' => self::HOSTED_IDP, 'auth' => self::IDP_AUTH];
        $state = $extra + $this->authnRequest($contexts);
        // What IdP::postAuth() adds before the filters
        $state = ['Attributes' => ['uid' => ['alice']], 'Source' => $idp, 'Destination' => $state['SPMetadata']]
            + $state;
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->databaseDown ? null : $this->services,
            session: $this->session,
            request: $http ?? new Request(),
            redirectHandler: function (string $url): void {
                parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
                $this->assertIsString($query['StateId'] ?? null);
                $this->challenge = $query['StateId'];
            },
        );

        return $this->sentBy(function () use ($filter, $state): void {
            $filter->process($state);
            if ($this->challenge === null) {
                IdP::postAuthProc($state);
            }
        });
    }


    private function allowOnlyTotp(): void
    {
        $this->configureModule(['methods' => ['allowed' => ['totp']]]);
        $this->services = new MfaServiceFactory();
    }


    protected function takeDatabaseDown(): void
    {
        parent::takeDatabaseDown();
        $this->databaseDown = true;
    }


    /** Answers the challenge with a TOTP code: the SAML response, or null if it is refused. */
    private function totp(string $code): ?DOMXPath
    {
        return $this->sentBy(function () use ($code): void {
            $this->verify()->index(Request::create('/verify', 'POST', [
                'StateId' => $this->challenge,
                'csrf_token' => $this->services->csrf($this->session)->token('verify'),
                'method' => 'totp',
                'code' => $code,
            ]));
        });
    }


    private function page(): string
    {
        $page = $this->verify()->index(new Request(query: ['StateId' => $this->challenge]));
        $this->assertInstanceOf(Template::class, $page);

        return $page->getContents();
    }


    /** Gives up on the challenge: the SAML response, or null if the user stays on the page. */
    private function cancel(?string $csrfToken = null): ?DOMXPath
    {
        return $this->sentBy(function () use ($csrfToken): void {
            $this->verify()->index(Request::create('/verify', 'POST', [
                'StateId' => $this->challenge,
                'csrf_token' => $csrfToken ?? $this->services->csrf($this->session)->token('verify'),
                'method' => 'cancel',
            ]))->sendContent();
        });
    }


    private function passkey(Es256KeyPair $key, int $flags = PasskeyAssertion::USER_PRESENT_AND_VERIFIED): Response
    {
        $api = new WebAuthnApiController($this->services, $this->session, $this->createStub(Simple::class));
        $api->authOptions($this->api('verify', ['stateId' => $this->challenge]));
        $options = $this->session->getData('ucomfa:webauthn_options', 'auth:' . $this->challenge);
        $this->assertIsString($options);

        return $api->authVerify($this->api('verify', [
            'stateId' => $this->challenge,
            'credential' => PasskeyAssertion::credential($options, 'alice', self::RAW_ID, $key, $flags),
        ]));
    }


    /** Follows the redirect of a verified passkey back to /verify. */
    private function resume(): ?DOMXPath
    {
        return $this->sentBy(function (): void {
            $this->verify()->index(new Request(query: ['StateId' => $this->challenge]))->sendContent();
        });
    }


    private function verify(): VerifyController
    {
        return new VerifyController(
            services: $this->databaseDown ? null : $this->services,
            session: $this->session,
            resumeHandler: static function (array $state): Response {
                IdP::postAuthProc($state);

                return new Response();
            },
        );
    }


    /**
     * @param array<string, mixed> $body
     */
    private function api(string $scope, array $body): Request
    {
        return Request::create('/api', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_CSRF_TOKEN' => $this->services->csrf($this->session)->token($scope),
        ], content: (string) json_encode($body));
    }


    /** Passes MFA in the session, and returns the response that asserted it. */
    private function verifiedSession(): DOMXPath
    {
        $secret = $this->enrollTotp();
        $this->assertChallenged($this->request([self::MFA]));
        $response = $this->totp($this->code($secret));
        $this->assertNotNull($response);

        return $response;
    }


    private function loginAgain(int $authnInstant): void
    {
        // A logout would delete the session mark
        $this->loginSession(
            $this->session,
            authnInstant: $authnInstant,
            logoutFirst: false,
            attributes: ['uid' => ['alice']],
        );
    }


    /**
     * @return non-empty-string
     */
    private function enrollTotp(): string
    {
        $secret = $this->services->totp->generateSecret();
        $this->services->repository->saveTotp('alice', $this->services->totp->encryptSecret($secret));

        return $secret;
    }


    /**
     * @param non-empty-string $secret
     */
    private function code(string $secret): string
    {
        return TOTP::createFromSecret($secret)->now();
    }


    private function trustedDevice(): Request
    {
        $cookie = $this->services->trustedDevices->issueDeviceCookie('alice', new Request(), MfaMethod::Totp);
        $this->assertNotNull($cookie);

        return new Request(cookies: [$cookie->getName() => (string) $cookie->getValue()]);
    }


    private function context(?DOMXPath $response): mixed
    {
        $this->assertNotNull($response, 'No SAML response was sent.');

        return $response->evaluate('string(//saml:AuthnStatement//saml:AuthnContextClassRef)');
    }


    private function instant(?DOMXPath $response): mixed
    {
        $this->assertNotNull($response, 'No SAML response was sent.');

        return $response->evaluate('string(//saml:AuthnStatement/@AuthnInstant)');
    }


    private function time(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }


    private function assertChallenged(?DOMXPath $response): void
    {
        $this->assertNull($response);
        $this->assertNotNull($this->challenge);
    }


    private function assertAssertsNothing(?DOMXPath $response): void
    {
        $this->assertNotContains($this->context($response), ['', self::MFA, self::PHR]);
    }
}
