<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use Gettext\Loader\PoLoader;
use PHPUnit\Framework\TestCase;

use function dirname;
use function file_get_contents;
use function preg_match;
use function preg_match_all;

final class TranslationsTest extends TestCase
{
    public function testEveryJavaScriptMessageIsTranslatedToSpanish(): void
    {
        $root = dirname(__DIR__, 2);
        $partial = (string) file_get_contents($root . '/templates/_js_messages.twig');
        preg_match('/set msgids = \[(.*?)\]/s', $partial, $list);
        preg_match_all("/'([^']+)'/", $list[1] ?? '', $msgids);
        $this->assertNotEmpty($msgids[1]);
        $po = (new PoLoader())->loadFile($root . '/locales/es/LC_MESSAGES/ucomfa.po');

        foreach ($msgids[1] as $msgid) {
            $this->assertNotEmpty($po->find(null, $msgid)?->getTranslation(), $msgid);
        }
    }
}
