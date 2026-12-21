<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Auth\Process;

use SimpleSAML\Module\ucomfa\Auth\Process\MfaFilter;
use SimpleSAML\Module\ucomfa\MfaConfig;
use SimpleSAML\Session;
use SimpleSAML\Test\Module\ucomfa\MfaTestCase;
use Symfony\Component\HttpFoundation\Request;
use Throwable;

// M2: MfaFilter::process() returns silently (fail-open) when the state has no uid.
final class MfaFilterMissingUidTest extends MfaTestCase
{
    public function testStateWithoutUidMustNotPassThroughUnchallenged(): void
    {
        $services = $this->createServices($this->defaultMfaConfig(enforcementMode: MfaConfig::MODE_REQUIRED));
        $cfg = [];
        $filter = new MfaFilter($cfg, null);
        $filter->setTestDoubles(
            services: $services,
            session: Session::getSessionFromRequest(),
            request: new Request(),
            redirectHandler: static function (string $url): void {
            },
        );

        foreach ([[], ['uid' => ['']], ['mail' => ['a@example.org']]] as $attrs) {
            $state = ['Attributes' => $attrs];
            try {
                $filter->process($state);
            } catch (Throwable) {
                $this->addToAssertionCount(1);
                continue;
            }
            $this->fail('A state without uid must raise instead of continuing the login unchallenged');
        }
    }
}
