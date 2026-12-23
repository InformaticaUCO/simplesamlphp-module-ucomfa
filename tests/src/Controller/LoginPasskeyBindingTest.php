<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Controller;

use SimpleSAML\Auth\State;
use SimpleSAML\Module\core\Auth\UserPassBase;
use SimpleSAML\Module\ucomfa\Auth\Source\Login;
use SimpleSAML\Module\ucomfa\Auth\Source\Passkey;
use SimpleSAML\Module\ucomfa\Controller\PasskeyLoginController;
use SimpleSAML\Module\ucomfa\Model\AuditEntry;
use SimpleSAML\Test\Module\ucomfa\LoginTestCase;
use SimpleSAML\Test\Module\ucomfa\Support\LoginCompleted;

use function array_map;

/** Only the configuration of the AuthSource that started the login says which Passkey AuthSource completes it. */
final class LoginPasskeyBindingTest extends LoginTestCase
{
    public function testARequestCannotChooseAnotherPasskeySource(): void
    {
        $evil = ['source' => 'evil', 'passkey_source' => 'evil', Passkey::AUTHID_KEY => 'evil'];
        $authState = $this->start(params: $evil);
        $options = $this->callApi('passwordlessOptions', ['authStateId' => $authState] + $evil);

        $response = $this->answerWithPasskey($authState, (string) $options->getContent(), $evil);

        $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        $state = State::loadState($authState, Passkey::STAGE_LOGIN);
        $this->assertSame('passkey', $state[Passkey::AUTHID_KEY] ?? null);
        $this->assertSame(
            ['uid' => ['alice'], 'from' => ['passkey']],
            $state[PasskeyLoginController::STATE_VERIFIED_ATTRS] ?? null,
        );
    }


    public function testThePasskeyPageUsesTheSourceThatStartedIt(): void
    {
        $state = [Passkey::AUTHID_KEY => 'evil', 'LoginCompletedHandler' => [LoginCompleted::class, 'handle']];
        $authState = State::saveState($state, Passkey::STAGE_LOGIN);

        $login = $this->logInWithPasskey($authState);

        $this->assertSame(['evil'], ((array) ($login['Attributes'] ?? []))['from'] ?? null);
    }


    public function testTheLoginsOfOtherSourcesAreRefusedEvenWithAValidPasskey(): void
    {
        $handler = ['LoginCompletedHandler' => [LoginCompleted::class, 'handle']];
        $cases = [
            'core page' => [[UserPassBase::AUTHID => 'userpass'], UserPassBase::STAGEID],
            'admin' => [[UserPassBase::AUTHID => 'admin'], UserPassBase::STAGEID],
            'without passkey_source' => [[Login::AUTHID_KEY => 'password-only'], Login::STAGE_LOGIN],
            'not a login page' => [[Login::AUTHID_KEY => 'userpass'], Login::STAGE_LOGIN],
            'no source' => [[], Login::STAGE_LOGIN],
        ];
        foreach ($cases as $case => [$state, $stage]) {
            $state += $handler;
            $authState = State::saveState($state, $stage);
            $before = $this->session->getData('\SimpleSAML\Auth\State', $authState);
            $options = $this->services->webAuthn->createAuthenticationOptionsJson();
            $this->session->setData('ucomfa:webauthn_options', 'pwdless:' . $authState, $options, 300);

            $responses = [
                $this->answerWithPasskey($authState, $options, ['source' => 'passkey']),
                $this->callApi('passwordlessOptions', ['authStateId' => $authState]),
            ];

            foreach ($responses as $response) {
                $this->assertSame(400, $response->getStatusCode(), $case);
            }
            $this->assertNull($this->session->getData('ucomfa:webauthn_options', 'pwdless:' . $authState), $case);
            $this->assertSame($before, $this->session->getData('\SimpleSAML\Auth\State', $authState), $case);
        }
        $this->assertSame([], array_map(
            static fn (AuditEntry $entry): string => $entry->action,
            $this->services->repository->queryAuditLog(),
        ));
    }
}
