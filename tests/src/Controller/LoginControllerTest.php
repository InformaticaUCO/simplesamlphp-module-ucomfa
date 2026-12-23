<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use DOMDocument;
use DOMElement;
use DOMXPath;
use Exception;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Error\BadRequest;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\LoginController;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\PasswordStub;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

use function iterator_to_array;
use function libxml_clear_errors;
use function libxml_use_internal_errors;
use function unserialize;

final class LoginControllerTest extends LoginTestCase
{
    public function testThePageHasTheFormAndThePasskey(): void
    {
        $authState = $this->start();

        $page = $this->html($this->open($authState));

        $form = $this->element($page, "//form[@method='post']");
        $this->assertStringContainsString('/ucomfa/login?AuthState=' . $authState, $form->getAttribute('action'));
        foreach (['username' => 'Username', 'password' => 'Password'] as $name => $label) {
            $input = $this->element($page, "//form//input[@name='{$name}']");
            $this->assertSame(
                $label,
                $page->evaluate("normalize-space(//label[@for='" . $input->getAttribute('id') . "'])"),
            );
        }
        $username = $this->element($page, "//input[@name='username']");
        $this->assertSame('username webauthn', $username->getAttribute('autocomplete'));
        $this->assertTrue($username->hasAttribute('autofocus'));
        $this->assertSame('current-password', $this->element($page, "//input[@name='password']")
            ->getAttribute('autocomplete'));

        $button = $this->element($page, "//button[@id='ucomfa-login-passkey']");
        $this->assertTrue($button->hasAttribute('hidden'), 'It is of no use without JavaScript');
        $this->assertSame($authState, $button->getAttribute('data-auth-state-id'));
        $this->assertSame(
            $this->services->csrf($this->session)->token(PasskeyLoginController::CSRF_SCOPE),
            $button->getAttribute('data-csrf-token'),
        );
        $this->assertStringEndsWith('/webauthn/passwordless-options', $button->getAttribute('data-options-url'));
        $this->assertStringEndsWith('/webauthn/passwordless-verify', $button->getAttribute('data-verify-url'));
        $this->element($page, "//*[@role='status']//*[@id='ucomfa-login-status']");
        $this->element($page, "//a[contains(@href, '/module.php/ucomfa/')]");
        $this->assertSame(0.0, $page->evaluate('count(//*[@role="alert"]|//*[@aria-invalid])'));
        $this->assertSame([], PasswordStub::$attempts);
    }


    public function testWithoutPasskeySourceThereIsOnlyThePassword(): void
    {
        $authState = $this->start('password-only');
        $template = $this->open($authState);
        $page = $this->html($template);

        $this->assertArrayNotHasKey('passkey', $template->data);
        $this->assertSame(0.0, $page->evaluate("count(//*[starts-with(@id, 'ucomfa-login-')])"));
        $this->assertSame(0.0, $page->evaluate("count(//script[contains(@src, 'webauthn')])"));
        $this->assertSame('username', $this->element($page, "//input[@name='username']")->getAttribute('autocomplete'));
        $this->assertSame(400, $this->callApi('passwordlessOptions', ['authStateId' => $authState])->getStatusCode());
    }


    public function testAWrongPasswordShowsItsErrorAndKeepsTheUsername(): void
    {
        $page = $this->html($this->submit($this->start(), ['username' => ' alice ', 'password' => 'wr0ng']));

        $error = $this->element($page, "//*[@role='alert']");
        $this->assertStringContainsString('Incorrect username or password', $error->textContent);
        $this->assertSame('alice', $this->element($page, "//input[@name='username']")->getAttribute('value'));
        $password = $this->element($page, "//input[@name='password']");
        $this->assertTrue($password->hasAttribute('autofocus'));
        $this->assertSame($error->getAttribute('id'), $password->getAttribute('aria-describedby'));
        $this->assertSame(2.0, $page->evaluate("count(//form//input[@aria-invalid='true'])"));
        $this->assertSame('h1', $this->element($page, '(//h1|//h2|//h3)[1]')->nodeName, 'Headings start at h1');
        $this->assertStringNotContainsString('wr0ng', (string) $page->document->saveHTML());
        $this->assertSame([['alice', 'wr0ng']], PasswordStub::$attempts);
    }


    public function testAfterAWrongPasswordBothMethodsStillWork(): void
    {
        foreach (['password', 'passkey'] as $method) {
            $authState = $this->start();
            $this->submit($authState, ['username' => 'alice', 'password' => 'wrong']);

            $state = $method === 'password' ? $this->logIn($authState) : $this->logInWithPasskey($authState);

            $from = $method === 'password' ? 'userpass' : 'passkey';
            $this->assertSame(['uid' => ['alice'], 'from' => [$from]], $state['Attributes'] ?? null);
        }
    }


    public function testTheErrorsAreInSpanish(): void
    {
        $this->configure(language: 'es');

        $page = $this->html($this->submit($this->start(), ['username' => 'alice', 'password' => 'wrong']));

        // Not SimpleSAMLphp's "Clave de acceso", which is also what some systems call a passkey
        $this->assertSame('Contraseña', $page->evaluate("normalize-space(//label[@for='password'])"));
        $this->assertStringContainsString('incorrectos', $this->element($page, "//*[@role='alert']")->textContent);
        $this->assertStringContainsString(
            'Iniciar sesión con Passkey',
            $this->element($page, "//button[@id='ucomfa-login-passkey']")->textContent,
        );
        $this->assertStringContainsString(
            'Gestiona tus Passkeys',
            $this->element($page, "//a[contains(@href, '/module.php/ucomfa/')]")->textContent,
        );
    }


    public function testAnErrorWithItsOwnTextsShowsThem(): void
    {
        $page = $this->html($this->submit($this->start(), ['username' => 'alice', 'password' => 'expired']));

        $error = $this->element($page, "//*[@role='alert']")->textContent;
        $this->assertStringContainsString('Password expired', $error);
        $this->assertStringContainsString('Change it first.', $error);
    }


    public function testNothingIsTriedWithoutAnswers(): void
    {
        $authState = $this->start();
        foreach ([[], ['username' => ' ', 'password' => '']] as $form) {
            $this->assertNull($this->submit($authState, $form)->data['errorcode']);
        }
        $lists = new Request(['AuthState' => $authState], ['username' => ['a'], 'password' => ['b']]);
        $lists->setMethod('POST');
        $page = $this->controller()->index($lists);

        $this->assertInstanceOf(Template::class, $page);
        $this->assertNull($page->data['errorcode']);
        $this->assertSame([], PasswordStub::$attempts);
    }


    public function testAGetNeverTriesAPassword(): void
    {
        $this->controller()->index(new Request([
            'AuthState' => $this->start(),
            'username' => 'alice',
            'password' => 'secret',
        ]));

        $this->assertSame([], PasswordStub::$attempts);
    }


    public function testAUsernameAloneIsTriedAsInTheCorePage(): void
    {
        $this->submit($this->start(), ['username' => 'alice', 'password' => '']);

        $this->assertSame([['alice', '']], PasswordStub::$attempts);
    }


    public function testAForcedUsernameOverridesTheSubmittedOneAndLeavesOutThePasskey(): void
    {
        $this->configure(['userpass' => [
            PasswordStub::class,
            'forced' => 'bob',
            'remember.username.enabled' => true,
        ]]);
        $authState = $this->start(params: ['core:username' => 'carol']);
        $this->assertSame('bob', $this->open($authState)->data['username']);

        $template = $this->submit($authState, ['username' => 'alice', 'password' => 'wrong']);

        $this->assertSame([['bob', 'wrong']], PasswordStub::$attempts);
        $this->assertTrue($template->data['forceUsername']);
        $this->assertFalse($template->data['rememberUsernameEnabled']);
        $this->assertArrayNotHasKey('passkey', $template->data);
        $input = $this->element($this->html($template), "//input[@id='username']");
        $this->assertTrue($input->hasAttribute('disabled'));
        $this->assertSame('bob', $input->getAttribute('value'));
        $this->assertSame(400, $this->callApi('passwordlessOptions', ['authStateId' => $authState])->getStatusCode());
        $this->assertSame(
            ['uid' => ['bob'], 'from' => ['userpass']],
            $this->logIn($authState)['Attributes'] ?? null,
        );
    }


    public function testTheSuggestedUsernameGoesBeforeTheRememberedOne(): void
    {
        $this->configure(['userpass' => [PasswordStub::class, 'remember.username.enabled' => true]]);
        $cookies = ['userpass-username' => 'carol'];

        $suggested = $this->open($this->start(params: ['core:username' => 'bob']), $cookies);
        $remembered = $this->open($this->start(), $cookies);
        $neither = $this->open($this->start());

        $this->assertSame('bob', $suggested->data['username']);
        $this->assertSame('carol', $remembered->data['username']);
        $this->assertSame('', $neither->data['username']);
        $this->assertTrue($remembered->data['rememberUsernameChecked']);
        $this->assertFalse($neither->data['rememberUsernameChecked']);
        $page = $this->html($remembered);
        $this->assertTrue($this->element($page, "//input[@name='password']")->hasAttribute('autofocus'));
        $this->assertTrue($this->element($page, "//input[@name='remember_username']")->hasAttribute('checked'));
    }


    public function testTheCookieIsIgnoredIfUsernamesAreNotRemembered(): void
    {
        $page = $this->open($this->start(), ['userpass-username' => 'carol']);

        $this->assertSame('', $page->data['username']);
        $this->assertFalse($page->data['rememberUsernameEnabled']);
    }


    public function testRememberMeReachesTheSessionOnlyIfItIsEnabledAndChecked(): void
    {
        $this->assertArrayNotHasKey('RememberMe', $this->logIn($this->start(), form: ['remember_me' => 'Yes']));

        $this->configure(ssp: ['session.rememberme.enable' => true, 'session.rememberme.checked' => true]);
        $authState = $this->start();
        $this->assertTrue($this->element($this->html($this->open($authState)), "//input[@name='remember_me']")
            ->hasAttribute('checked'));
        $this->submit($authState, ['username' => 'alice', 'password' => 'wrong', 'remember_me' => 'Yes']);
        $this->assertArrayNotHasKey('RememberMe', $this->logIn($authState));
        $this->assertTrue($this->logIn($this->start(), form: ['remember_me' => 'Yes'])['RememberMe'] ?? null);
    }


    public function testAFailedAttemptKeepsTheChosenBoxes(): void
    {
        $this->configure(
            ['userpass' => [PasswordStub::class, 'remember.username.enabled' => true]],
            ssp: ['session.rememberme.enable' => true, 'session.rememberme.checked' => true],
        );
        $failed = ['username' => 'alice', 'password' => 'wrong'];

        $checked = $this->submit($this->start(), $failed + ['remember_username' => 'Yes', 'remember_me' => 'Yes']);
        $unchecked = $this->submit($this->start(), $failed, ['userpass-username' => 'alice']);

        $this->assertTrue($checked->data['rememberUsernameChecked']);
        $this->assertTrue($checked->data['rememberMeChecked']);
        $this->assertFalse($unchecked->data['rememberUsernameChecked']);
        $this->assertFalse($unchecked->data['rememberMeChecked']);
    }


    public function testTheLinksAndTheMetadataOfTheServiceReachTheTemplate(): void
    {
        $links = [['href' => 'https://example.org/help', 'text' => 'Help']];
        $this->configure(['userpass' => [PasswordStub::class, 'core:loginpage_links' => $links]]);
        $metadata = ['entityid' => 'https://sp.example.org'];

        $page = $this->open($this->start(params: ['SPMetadata' => $metadata]));

        $this->assertSame($links, $page->data['loginpage_links']);
        $this->assertSame($metadata, $page->data['SPMetadata']);
        $this->assertSame(
            'Help',
            $this->element($this->html($page), "//a[@href='https://example.org/help']")->textContent,
        );
        $this->assertNull($this->open($this->start())->data['SPMetadata']);
    }


    public function testAHostileUsernameAddsNoMarkup(): void
    {
        $payload = '"></script><script>alert(1)</script>';

        $page = $this->html($this->submit($this->start(), ['username' => $payload, 'password' => 'wrong']));

        $this->assertSame($payload, $this->element($page, "//input[@name='username']")->getAttribute('value'));
        $this->assertSame(0.0, $page->evaluate("count(//script[not(@src) and not(@type='application/json')])"));
    }


    public function testAThemeCanReplaceTheTemplate(): void
    {
        $this->configure(ssp: [
            'module.enable' => ['core' => true, 'ucomfa' => true, 'ucomfatheme' => true],
            'theme.use' => 'ucomfatheme:minimal',
        ]);
        $authState = $this->start();

        $page = $this->html($this->open($authState));

        $button = $this->element($page, "//button[@id='ucomfa-login-passkey']");
        $this->assertSame('Go', $button->textContent);
        $this->assertSame($authState, $button->getAttribute('data-auth-state-id'));
        $this->element($page, "//script[contains(@src, '/ucomfa/assets/js/webauthn.js')]");
    }


    public function testAnErrorAfterTheLoginIsNotShownAsAWrongPassword(): void
    {
        $authState = $this->start();
        $this->replaceLoginHandler($authState, 'failAfterTheLogin');

        $this->expectException(ConfigurationError::class);
        $this->submit($authState, ['username' => 'alice', 'password' => 'secret']);
    }


    public static function failAfterTheLogin(): never
    {
        throw new ConfigurationError('a later filter');
    }


    public function testAnErrorAfterALaterStepSavedTheStateIsNotHidden(): void
    {
        $authState = $this->start();
        $this->replaceLoginHandler($authState, 'saveAndFailAfterTheLogin');

        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('a later filter');
        $this->submit($authState, ['username' => 'alice', 'password' => 'secret']);
    }


    /**
     * @param array<string, mixed> $state
     */
    public static function saveAndFailAfterTheLogin(array $state): never
    {
        State::saveState($state, 'other:stage');
        self::failAfterTheLogin();
    }


    private function replaceLoginHandler(string $authState, string $method): void
    {
        $state = $this->session->getData('\SimpleSAML\Auth\State', $authState);
        $this->assertIsString($state);
        $state = unserialize($state);
        $this->assertIsArray($state);
        $state['LoginCompletedHandler'] = [self::class, $method];
        State::saveState($state, Login::STAGE_LOGIN);
    }


    public function testTheConfigurationIsCheckedAgainInThePage(): void
    {
        $authState = $this->start();
        foreach (['password_source' => 'passkey', 'passkey_source' => 'userpass'] as $option => $source) {
            Configuration::setPreLoadedConfig(Configuration::loadFromArray([
                'login' => [$option => $source] + ['ucomfa:Login', 'password_source' => 'userpass'],
                'userpass' => [PasswordStub::class],
                'passkey' => ['ucomfa:Passkey', 'static_users' => []],
            ]), 'authsources.php');
            try {
                $this->open($authState);
                self::fail('The page was opened');
            } catch (ConfigurationError $e) {
                $this->assertStringContainsString($option, $e->getMessage());
            }
            $response = null;
            $log = $this->captureLog(function () use ($authState, &$response): void {
                $response = $this->callApi('passwordlessOptions', ['authStateId' => $authState]);
            });
            if ($option === 'passkey_source') {
                $this->assertSame(400, $response?->getStatusCode());
                $this->assertStringContainsString('passkey_source "userpass"', $log);
            }
        }
    }


    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function requestsWithoutAuthState(): iterable
    {
        yield 'missing' => [[]];
        yield 'empty' => [['AuthState' => '']];
        yield 'list' => [['AuthState' => ['_1']]];
    }


    /**
     * @param array<string, mixed> $query
     */
    #[DataProvider('requestsWithoutAuthState')]
    public function testTheAuthStateIsRequired(array $query): void
    {
        $this->expectException(BadRequest::class);
        $this->controller()->index(new Request($query));
    }


    public function testTheCorePageCannotTakeOverTheLogin(): void
    {
        $authState = $this->start();
        $this->submit($authState, ['username' => 'alice', 'password' => 'wrong']);

        try {
            UserPassBase::handleLogin($authState, 'alice', 'secret');
            self::fail('The login was completed');
        } catch (Exception $e) {
            $this->assertStringContainsString('Wrong stage in state', $e->getMessage());
        }
    }


    public function testAVerifiedPasskeyLoginNoLongerAcceptsAPassword(): void
    {
        $authState = $this->start();
        $this->verifyPasskey($authState);

        $this->expectExceptionMessage("Wrong stage in state. Was '" . Passkey::STAGE_LOGIN . "'");
        $this->submit($authState, ['username' => 'alice', 'password' => 'secret']);
    }


    public function testACompletedPasswordLoginNoLongerAcceptsAPasskey(): void
    {
        $authState = $this->start();
        $this->logIn($authState);

        $response = $this->callApi('passwordlessOptions', ['authStateId' => $authState]);

        $this->assertSame(400, $response->getStatusCode());
    }


    private function controller(): LoginController
    {
        return new LoginController($this->sspConfig, $this->session);
    }


    private function html(Template $page): DOMXPath
    {
        $document = new DOMDocument();
        $errors = libxml_use_internal_errors(true);
        $document->loadHTML('<?xml encoding="UTF-8">' . $page->getContents());
        libxml_clear_errors();
        libxml_use_internal_errors($errors);

        return new DOMXPath($document);
    }


    private function element(DOMXPath $page, string $query): DOMElement
    {
        $nodes = $page->query($query);
        $this->assertNotFalse($nodes);
        $this->assertCount(1, $nodes, $query);
        $element = iterator_to_array($nodes)[0];
        $this->assertInstanceOf(DOMElement::class, $element);

        return $element;
    }
}
