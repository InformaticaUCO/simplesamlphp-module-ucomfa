<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use SimpleSAML\Error\Exception as SspException;
use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;

final class MfaFilterMissingUidTest extends MfaTestCase
{
    private int $redirects = 0;


    public function testStateWithoutUidFailsClosedInEveryEnforcementMode(): void
    {
        foreach ([MfaConfig::MODE_REQUIRED, MfaConfig::MODE_OPT_IN] as $mode) {
            $filter = $this->filter($mode);
            $states = [
                [],
                ['uid' => ['']],
                ['uid' => []],
                ['mail' => ['a@example.org']],
                // A later value is another identity, not the one the directory put first
                ['uid' => ['', 'bob']],
                ['uid' => [5, 'bob']],
            ];
            foreach ($states as $attrs) {
                $state = ['Attributes' => $attrs];
                try {
                    $filter->process($state);
                    $this->fail('A state without uid must not continue the login unchallenged (' . $mode . ')');
                } catch (SspException) {
                    $this->assertArrayNotHasKey(MfaFilter::STATE_COMPLETED, $state);
                }
            }
        }
        $this->assertSame(0, $this->redirects);
    }


    public function testStateWithoutAttributesFailsClosed(): void
    {
        $state = [];

        $this->expectException(SspException::class);
        $this->expectExceptionMessage('ucomfa: missing uid attribute "uid" in state');
        $this->filter(MfaConfig::MODE_OPT_IN)->process($state);
    }


    public function testSkippedAuthSourceStillPassesWithoutUid(): void
    {
        $state = ['Attributes' => [], 'Source' => ['auth' => 'passkey']];

        $this->filter(MfaConfig::MODE_REQUIRED)->process($state);

        $this->assertTrue($state[MfaFilter::STATE_COMPLETED]);
    }


    private function filter(string $mode): MfaFilter
    {
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $this->createServices($this->defaultMfaConfig(enforcementMode: $mode)),
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: function (string $url): void {
                $this->redirects++;
            },
        );

        return $filter;
    }
}
