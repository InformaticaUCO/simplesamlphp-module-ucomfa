<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use SimpleSAML\Error\Error;
use SimpleSAML\Error\ErrorCodes;

/** An error with its own texts, as an AuthSource can define. */
final class PasswordExpired extends Error
{
    public function __construct()
    {
        parent::__construct('EXPIRED');
    }


    public function getErrorCodes(): ErrorCodes
    {
        return new class extends ErrorCodes {
            /** @return array<string, string> */
            public static function getCustomErrorCodeTitles(): array
            {
                return ['EXPIRED' => 'Password expired'];
            }


            /** @return array<string, string> */
            public function getCustomTitles(): array
            {
                return self::getCustomErrorCodeTitles();
            }


            /** @return array<string, string> */
            public static function getCustomErrorCodeDescriptions(): array
            {
                return ['EXPIRED' => 'Change it first.'];
            }


            /** @return array<string, string> */
            public function getCustomDescriptions(): array
            {
                return self::getCustomErrorCodeDescriptions();
            }
        };
    }
}
