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
