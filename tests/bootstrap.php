<?php

declare(strict_types=1);

$projectRoot = dirname(__DIR__);
require_once $projectRoot . '/vendor/autoload.php';

// Symlink the module into the SimpleSAMLphp library, which only resolves templates, catalogues and assets there.
// Relative, so that it survives moving the checkout; never removed, as another test run may be using it.
$linkPath = $projectRoot . '/vendor/simplesamlphp/simplesamlphp/modules/ucomfa';
if (!is_link($linkPath)) {
    // Another run may create it at the same time
    @symlink('../../../..', $linkPath);
}

// Lets tests move the clock of the rate limiter and its cache; real time until ClockMock::withClockMock() is enabled
foreach (
    [
        Symfony\Component\Cache\CacheItem::class,
        Symfony\Component\Cache\Adapter\PdoAdapter::class,
        Symfony\Component\RateLimiter\RateLimit::class,
        Symfony\Component\RateLimiter\Policy\Window::class,
        Symfony\Component\RateLimiter\Util\TimeUtil::class,
    ] as $class
) {
    Symfony\Bridge\PhpUnit\ClockMock::register($class);
}
