<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Gettext\Loader\PoLoader;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

use function array_diff;
use function dirname;
use function file_get_contents;
use function preg_match;
use function preg_match_all;

final class TranslationsTest extends TestCase
{
    private const array CORE_MSGIDS = ['Username', 'Remember my username', 'Remember me'];


    public function testEveryJavaScriptMessageIsTranslatedToSpanish(): void
    {
        $root = dirname(__DIR__, 2);
        $partial = (string) file_get_contents($root . '/templates/_js_messages.twig');
        preg_match('/set msgids = \[(.*?)\]/s', $partial, $list);
        preg_match_all("/'([^']+)'/", $list[1] ?? '', $msgids);
        $this->assertTranslatedToSpanish($msgids[1]);
    }


    public function testEveryNotificationTextIsTranslatedToSpanish(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Service/MailNotifier.php');
        preg_match_all("/Translate::noop\(\s*'([^']+)'/", $source, $msgids);

        $this->assertTranslatedToSpanish($msgids[1]);
    }


    #[TestWith(['login'])]
    #[TestWith(['verify'])]
    #[TestWith(['portal/index'])]
    public function testEveryTextOfThePageIsTranslatedToSpanish(string $page): void
    {
        $template = (string) file_get_contents(dirname(__DIR__, 2) . '/templates/' . $page . '.twig');
        preg_match_all("/'([^']+)'\s*\|\s*trans/", $template, $msgids);

        // SimpleSAMLphp translates these
        $this->assertTranslatedToSpanish(array_diff($msgids[1], self::CORE_MSGIDS));
    }


    /** @param array<string> $msgids */
    private function assertTranslatedToSpanish(array $msgids): void
    {
        $this->assertNotEmpty($msgids);
        $po = (new PoLoader())->loadFile(dirname(__DIR__, 2) . '/locales/es/LC_MESSAGES/ucomfa.po');

        foreach ($msgids as $msgid) {
            $this->assertNotEmpty($po->find(null, $msgid)?->getTranslation(), $msgid);
        }
    }
}
