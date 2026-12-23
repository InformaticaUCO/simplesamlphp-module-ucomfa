<?php

declare(strict_types=1);

use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\XHTML\Template;

/**
 * Adds a link to the MFA administration panel under Admin -> Configuration.
 */
function ucomfa_hook_configpage(Template &$template): void
{
    $template->getLocalization()->addModuleDomain('ucomfa');
    Translate::addDefaultDomain('ucomfa');
    $links = $template->data['links'] ?? [];
    $template->data['links'] = [
        ...(is_array($links) ? $links : []),
        [
            'href' => Module::getModuleURL('ucomfa/admin'),
            'text' => Translate::noop('MFA Administration & Audit'),
        ],
    ];
}
