<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Gettext\Translator;
use Gettext\TranslatorFunctions;
use PHPUnit\Framework\Attributes\DataProvider;
use SimpleSAML\Auth\Simple;
use SimpleSAML\Auth\State;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\Controller\PortalController;
use SimpleSAML\Module\ucomfa\Controller\VerifyController;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Module\ucomfa\Service\MfaServiceFactory;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\Support\RecordingNotifier;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

use function array_diff;
use function base64_encode;
use function htmlspecialchars;
use function json_decode;
use function preg_match;
use function preg_match_all;

use const ENT_QUOTES;
use const ENT_SUBSTITUTE;

/** Hostile directory attributes, configuration and translations must not add markup to the pages. */
final class TemplateEscapingTest extends MfaTestCase
{
    private const string PAYLOAD = '"></script><script>alert(1)</script>';


    private Configuration $sspConfig;

    private MfaServiceFactory $services;

    private Session $session;


    protected function setUp(): void
    {
        parent::setUp();
        $this->sspConfig = $this->loadSspConfig();
        $this->services = new MfaServiceFactory(
            new MfaConfig(
                organization: self::PAYLOAD,
                rpId: 'localhost',
                allowedOrigins: ['http://localhost'],
                enforcementMode: MfaConfig::MODE_REQUIRED,
                encryptionKey: base64_encode('0123456789abcdef0123456789abcdef'),
                totpIssuer: self::PAYLOAD,
            ),
            Database::getInstance($this->sspConfig),
            new RecordingNotifier(),
        );
        $this->session = Session::getSessionFromRequest();
        $this->loginSession($this->session, self::IDP_AUTH, 1700000000);
    }


    public function testTotpSetup(): void
    {
        $page = $this->portal()->totpSetup(new Request());

        $html = $this->render($page);
        $this->assertSame(1, preg_match('/<div class="ucomfa-qr">(.*?)<\/div>/s', $html, $qr));
        preg_match_all('/<(\w+)/', $qr[1], $tags);
        $this->assertContains('svg', $tags[1]);
        $this->assertSame([], array_diff($tags[1], ['svg', 'rect', 'g', 'path']));
        $this->assertStringNotContainsString('alert', $qr[1]);
    }


    public function testRecoveryCodes(): void
    {
        $page = $this->portal()->recoveryCodes(new Request());
        $this->assertInstanceOf(Template::class, $page);
        $page->data['freshCodes'] = [self::PAYLOAD];

        $this->assertCodesAreEscaped($this->render($page));
    }


    public function testVerifyWithEnrolledCodes(): void
    {
        $page = $this->verifyPage();
        $page->data['enrolledCodes'] = [self::PAYLOAD];
        $page->data['organization'] = self::PAYLOAD;
        $page->data['continueUrl'] = 'http://localhost/';

        $this->assertCodesAreEscaped($this->render($page));
    }


    public function testVerifyChallenge(): void
    {
        $this->services->repository->saveTotp(self::PAYLOAD, 'enc');

        $html = $this->render($this->verifyPage());

        $this->assertStringContainsString('<strong>' . $this->escaped() . '</strong>', $html);
    }


    #[DataProvider('messagesPageProvider')]
    public function testJsMessagesSurviveAHostileTranslation(string $name): void
    {
        $page = $name === 'verify' ? $this->verifyPage() : $this->portal()->recoveryCodes(new Request());
        $this->assertInstanceOf(Template::class, $page);
        $translator = new Translator();
        $translator->addTranslations(['domain' => 'ucomfa', 'messages' => ['' => ['Account' => [self::PAYLOAD]]]]);
        TranslatorFunctions::register($translator);

        $html = $this->render($page);

        $this->assertSame(1, preg_match('/<script[^>]*id="ucomfa-messages">(.*?)<\/script>/s', $html, $json));
        $messages = json_decode($json[1], true);
        $this->assertIsArray($messages);
        $this->assertSame(self::PAYLOAD, $messages['Account'] ?? null);
    }


    /**
     * @return iterable<string, array{string}>
     */
    public static function messagesPageProvider(): iterable
    {
        yield 'verify' => ['verify'];
        yield 'recovery codes' => ['recovery_codes'];
    }


    private function assertCodesAreEscaped(string $html): void
    {
        foreach (['data-codes', 'data-uid', 'data-organization'] as $attribute) {
            $this->assertStringContainsString($attribute . '="' . $this->escaped() . '"', $html);
        }
        $this->assertStringContainsString('<div class="ucomfa-code-item">' . $this->escaped() . '</div>', $html);
    }


    /** Renders the page and checks that its only scripts are its own. */
    private function render(mixed $page): string
    {
        $this->assertInstanceOf(Template::class, $page);
        $html = $page->getContents();
        preg_match_all('/<script\b[^>]*>/i', $html, $scripts);
        $this->assertNotSame([], $scripts[0]);
        foreach ($scripts[0] as $script) {
            $this->assertMatchesRegularExpression('/ src="| type="application\/json"/', $script);
        }

        return $html;
    }


    private function escaped(): string
    {
        return htmlspecialchars(self::PAYLOAD, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }


    private function portal(): PortalController
    {
        $auth = $this->createStub(Simple::class);
        $auth->method('getAttributes')->willReturn($this->attributes());

        return new PortalController($this->sspConfig, $this->services, $this->session, $auth);
    }


    private function verifyPage(): Template
    {
        $state = [
            'Attributes' => $this->attributes(),
            'Source' => ['auth' => self::IDP_AUTH],
        ];
        $stateId = State::saveState($state, MfaFilter::STAGE_VERIFY);
        $page = (new VerifyController($this->sspConfig, $this->services, $this->session))
            ->index(new Request(query: ['StateId' => $stateId]));
        $this->assertInstanceOf(Template::class, $page);

        return $page;
    }


    /**
     * @return array<string, list<string>>
     */
    private function attributes(): array
    {
        return ['uid' => [self::PAYLOAD], 'mail' => [self::PAYLOAD], 'displayName' => [self::PAYLOAD]];
    }
}
