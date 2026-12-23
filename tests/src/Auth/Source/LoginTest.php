<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Source;

use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use SAML2\Constants;
use SimpleSAML\Auth\Source;
use SimpleSAML\Auth\State;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Error\Error;
use SimpleSAML\Error\Exception;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\AdminPasswordStub;
use SimpleSAML\Test\Module\ucomfa\Support\LoginCompleted;
use SimpleSAML\Test\Module\ucomfa\Support\PasskeyStub;
use SimpleSAML\Test\Module\ucomfa\Support\PasswordStub;
use SimpleSAML\Test\Module\ucomfa\Support\Redirected;

use function array_filter;
use function array_keys;
use function array_map;
use function array_values;
use function is_string;
use function str_starts_with;
use function unserialize;

final class LoginTest extends LoginTestCase
{
    public function testThePasswordSourceCompletesALoginStartedWithUcomfaLogin(): void
    {
        $state = $this->logIn($this->start());

        $attributes = ['uid' => ['alice'], 'from' => ['userpass']];
        $this->assertSame($attributes, $state['Attributes'] ?? null);
        $this->assertSame('login', $state['\SimpleSAML\Auth\Source.id'] ?? null);
        $this->assertSame(['login'], $this->session->getAuthorities());
        $this->assertSame($attributes, $this->session->getAuthState('login')['Attributes'] ?? null);
    }


    public function testTheSessionKeepsTheDataThatTheRequestAskedFor(): void
    {
        $this->logIn($this->start(params: ['PersistentAuthData' => ['kept'], 'kept' => 'value']));

        $this->assertSame('value', $this->session->getAuthData('login', 'kept'));
    }


    public function testACompletedLoginLeavesNoPendingState(): void
    {
        $authState = $this->start();
        $this->submit($authState, ['username' => 'alice', 'password' => 'wrong']);
        $before = $this->start();

        $state = $this->logIn($authState);

        $this->assertSame([$before => Login::STAGE_LOGIN], $this->pendingStages());
        $this->assertSame([LoginCompleted::class, 'handle'], $state['\SimpleSAML\Auth\Source.Return'] ?? null);
        $this->assertSame([Login::class, 'loginCompleted'], $state['LoginCompletedHandler'] ?? null);
        $this->assertSame($authState, $state[State::ID] ?? null);
        $this->assertSame(
            [Login::AUTHID_KEY],
            array_values(array_filter(
                array_keys($state),
                static fn (string $key): bool => str_starts_with($key, 'ucomfa:'),
            )),
        );
    }


    /**
     * @return array<string, array{string}>
     */
    public static function failures(): array
    {
        return ['wrong password' => ['wrong'], 'directory down' => ['broken']];
    }


    #[DataProvider('failures')]
    public function testAFailedPasswordLeavesTheLoginAsItWas(string $password): void
    {
        $authState = $this->start();
        $before = $this->session->getData('\SimpleSAML\Auth\State', $authState);

        try {
            $this->submit($authState, ['username' => 'alice', 'password' => $password, 'remember_me' => 'Yes']);
        } catch (RuntimeException $e) {
            $this->assertSame('directory down', $e->getMessage());
        }

        $this->assertSame([$authState => Login::STAGE_LOGIN], $this->pendingStages());
        $this->assertSame($before, $this->session->getData('\SimpleSAML\Auth\State', $authState));
        $this->logIn($authState);
    }


    /**
     * @return array<string, array{array<mixed>, string}>
     */
    public static function wrongConfigurations(): array
    {
        $login = ['ucomfa:Login'];

        return [
            'no password_source' => [$login, 'password_source'],
            'password_source is not a name' => [$login + ['password_source' => ['userpass']], 'password_source'],
            'password_source missing' => [$login + ['password_source' => 'gone'], 'password_source "gone"'],
            'password_source of another type' => [
                $login + ['password_source' => 'passkey'],
                'password_source "passkey"',
            ],
            'password_source is itself' => [$login + ['password_source' => 'login'], 'password_source "login"'],
            'password_source is the administrator' => [
                $login + ['password_source' => 'admin'],
                'password_source "admin"',
            ],
            'password_source extends the administrator' => [
                $login + ['password_source' => 'other-admin'],
                'password_source "other-admin"',
            ],
            'passkey_source is not a name' => [
                $login + ['password_source' => 'userpass', 'passkey_source' => 1],
                '": passkey_source must be the name of an AuthSource',
            ],
            'passkey_source missing' => [
                $login + ['password_source' => 'userpass', 'passkey_source' => 'gone'],
                'passkey_source "gone"',
            ],
            'passkey_source of another type' => [
                $login + ['password_source' => 'userpass', 'passkey_source' => 'userpass'],
                'passkey_source "userpass"',
            ],
        ];
    }


    /**
     * @param array<mixed> $login
     */
    #[DataProvider('wrongConfigurations')]
    public function testAWrongConfigurationDoesNotOpenThePage(array $login, string $reason): void
    {
        $this->configure([
            'login' => $login,
            'admin' => ['core:AdminPassword'],
            'other-admin' => [AdminPasswordStub::class],
        ]);

        $this->assertNotStarted($reason);
    }


    public function testItCannotBeSkippedAsAStrongSource(): void
    {
        $this->configure(module: ['skip_auth_sources' => ['passkey', 'login']]);

        $this->assertNotStarted('skip_auth_sources');
    }


    public function testItCannotBeSkippedThroughItsMultiAuthEither(): void
    {
        $this->configure(module: ['skip_auth_sources' => ['multi']]);
        foreach ([[], ['saml:Binding' => Constants::BINDING_PAOS]] as $request) {
            $state = $request + ['\SimpleSAML\Auth\Source.id' => 'multi'];
            try {
                $this->source('login')->authenticate($state);
                self::fail('The login was started');
            } catch (ConfigurationError $e) {
                $this->assertStringContainsString('"multi" cannot be in skip_auth_sources', $e->getMessage());
            }
        }
        $this->assertSame([], PasswordStub::$attempts);
        $this->start();
    }


    public function testItDoesNotLogInTheAdministratorOfSimpleSamlPhp(): void
    {
        foreach (['admin', 'login-admin'] as $adminId) {
            $this->configure([$adminId => ['ucomfa:Login', 'password_source' => 'userpass']]);
            $this->assertNotStarted('administrator', $adminId);

            // As a child of a MultiAuth with that name
            $state = ['\SimpleSAML\Auth\Source.id' => $adminId];
            try {
                $this->source('login')->authenticate($state);
                self::fail('The page was opened');
            } catch (ConfigurationError $e) {
                $this->assertStringContainsString('administrator', $e->getMessage());
            }
        }
    }


    public function testEcpRequestsGoStraightToThePasswordSource(): void
    {
        $_SERVER['PHP_AUTH_USER'] = 'alice';
        $_SERVER['PHP_AUTH_PW'] = 'secret';
        $state = ['saml:Binding' => Constants::BINDING_PAOS];

        $this->source('login')->authenticate($state);

        $this->assertSame(['uid' => ['alice'], 'from' => ['userpass']], $state['Attributes'] ?? null);
        $this->assertSame([], $this->pendingStages());
        $this->logOut('login');
        $this->assertSame(['userpass'], PasswordStub::$logouts);
    }


    public function testAFailedEcpRequestDoesNotChangeTheLogout(): void
    {
        $_SERVER['PHP_AUTH_USER'] = 'alice';
        $_SERVER['PHP_AUTH_PW'] = 'wrong';
        $state = ['saml:Binding' => Constants::BINDING_PAOS];
        try {
            $this->source('login')->authenticate($state);
            self::fail('The password was accepted');
        } catch (Error $e) {
            $this->assertSame('WRONGUSERPASS', $e->getErrorCode());
        }

        $this->logOut('login');
        $this->assertSame([], PasswordStub::$logouts);
    }


    public function testEcpRequestsUseTheForcedUsername(): void
    {
        $this->configure(['userpass' => [PasswordStub::class, 'forced' => 'bob']]);
        $_SERVER['PHP_AUTH_USER'] = 'alice';
        $_SERVER['PHP_AUTH_PW'] = 'secret';
        $state = ['saml:Binding' => Constants::BINDING_PAOS];

        $this->source('login')->authenticate($state);

        $this->assertSame([['bob', 'secret']], PasswordStub::$attempts);
    }


    public function testLogoutReachesThePasswordSourceThatCompletedTheLogin(): void
    {
        $this->logIn($this->start());

        $this->logOut('login');

        $this->assertSame(['userpass'], PasswordStub::$logouts);
        $this->assertSame(0, PasskeyStub::$logouts);
    }


    public function testLogoutReachesThePasskeySourceThatCompletedTheLogin(): void
    {
        $this->logInWithPasskey($this->start());

        $this->logOut('login');

        $this->assertSame(1, PasskeyStub::$logouts);
        $this->assertSame([], PasswordStub::$logouts);
    }


    public function testAnAttemptThatIsNotCompletedDoesNotChangeTheLogoutOfTheOpenSession(): void
    {
        $this->logInWithPasskey($this->start());

        $this->submit($this->start(), ['username' => 'alice', 'password' => 'wrong']);
        $this->logOut('login');
        $this->assertSame([], PasswordStub::$logouts);
        $this->assertSame(1, PasskeyStub::$logouts);
    }


    public function testEachLoginSourceRemembersItsOwnLogin(): void
    {
        $this->logInWithPasskey($this->start());
        $this->logIn($this->start('password-only'));

        $this->logOut('login');

        $this->assertSame([], PasswordStub::$logouts);
        $this->assertSame(1, PasskeyStub::$logouts);
    }


    public function testLogoutWithNothingRememberedOrARemovedSourceDoesNothing(): void
    {
        $this->logOut('login');

        $this->logIn($this->start());
        $this->configure([
            'login' => ['ucomfa:Login', 'password_source' => 'renamed'],
            'renamed' => [PasswordStub::class],
            'userpass' => null,
        ]);
        $this->logOut('login');

        $this->assertSame([], PasswordStub::$logouts);
    }


    /**
     * @return array<string, array{string}>
     */
    public static function methods(): array
    {
        return ['password' => ['password'], 'passkey' => ['passkey']];
    }


    #[DataProvider('methods')]
    public function testBehindMultiAuthTheLogoutGoesThroughTheLoginSource(string $method): void
    {
        $this->configure(['multi' => ['multiauth:MultiAuth', 'sources' => ['login', 'userpass']]]);
        $authState = $this->start(params: [MultiAuth::AUTHID => 'multi']);
        // Another tab
        $this->session->setData(MultiAuth::SESSION_SOURCE, 'multi', 'userpass');

        $method === 'password' ? $this->logIn($authState) : $this->logInWithPasskey($authState);

        $this->assertSame('login', $this->session->getData(MultiAuth::SESSION_SOURCE, 'multi'));
        $this->logOut('multi');
        $this->assertSame($method === 'password' ? ['userpass'] : [], PasswordStub::$logouts);
        $this->assertSame($method === 'password' ? 0 : 1, PasskeyStub::$logouts);
    }


    public function testAnIncompleteStateDoesNotFinishALogin(): void
    {
        $complete = Login::completedBy('userpass', [
            State::ID => '_1',
            Login::AUTHID_KEY => 'login',
            'LoginCompletedHandler' => [LoginCompleted::class, 'handle'],
        ]);
        foreach (array_keys($complete) as $key) {
            if ($key === State::ID || $key === 'LoginCompletedHandler') {
                continue;
            }
            $state = $complete;
            unset($state[$key]);
            try {
                Login::finishLogin($state);
                self::fail('The login was finished without ' . $key);
            } catch (Exception $e) {
                $this->assertSame('Invalid state of a ucomfa:Login login', $e->getMessage());
            }
        }

        $this->expectException(LoginCompleted::class);
        Login::finishLogin($complete);
    }


    public function testAStateWithoutItsLoginSourceIsRefused(): void
    {
        foreach ([[], [Login::AUTHID_KEY => 'gone'], [Login::AUTHID_KEY => 'userpass']] as $state) {
            try {
                Login::ofState($state);
                self::fail('The state was accepted');
            } catch (Exception $e) {
                $this->assertSame('Invalid Login AuthSource', $e->getMessage());
            }
        }
    }


    private function assertNotStarted(string $reason, string $authId = 'login'): void
    {
        try {
            $this->start($authId);
            self::fail('The page was opened');
        } catch (ConfigurationError $e) {
            $this->assertStringContainsString('"' . $authId . '"', $e->getMessage());
            $this->assertStringContainsString($reason, $e->getMessage());
        }
        $this->assertSame([], $this->pendingStages());
    }


    private function source(string $authId): Source
    {
        $source = Source::getById($authId);
        $this->assertNotNull($source);
        if ($source instanceof Login) {
            $source->setTestDoubles(redirectHandler: static fn (string $url) => throw new Redirected($url));
        }

        return $source;
    }


    private function logOut(string $authId): void
    {
        $state = [];
        $this->source($authId)->logout($state);
    }


    /**
     * @return array<string, mixed>
     */
    private function pendingStages(): array
    {
        return array_map(static function (mixed $saved): mixed {
            $state = is_string($saved) ? unserialize($saved) : null;

            return \is_array($state) ? $state[State::STAGE] ?? null : null;
        }, $this->session->getDataOfType('\SimpleSAML\Auth\State'));
    }
}
