<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa\Service;

use SimpleSAML\Session;
use Symfony\Component\HttpFoundation\Request;

use function bin2hex;
use function hash_equals;
use function is_string;
use function random_bytes;

/**
 * Session-backed CSRF token helper.
 */
final class CsrfService
{
    public const string FIELD_NAME = 'csrf_token';

    private const string DATA_TYPE = 'ucomfa:csrf';


    public function __construct(
        private readonly Session $session,
    ) {
    }


    public function token(string $scope = 'default'): string
    {
        $token = $this->session->getData(self::DATA_TYPE, $scope);
        if (!is_string($token) || $token === '') {
            $token = bin2hex(random_bytes(32));
            $this->session->setData(self::DATA_TYPE, $scope, $token, Session::DATA_TIMEOUT_SESSION_END);
        }

        return $token;
    }


    public function isValidRequest(Request $request, string $scope = 'default'): bool
    {
        $expected = $this->session->getData(self::DATA_TYPE, $scope);
        // all(): InputBag::get() throws on a non-scalar value
        $given = $request->request->all()[self::FIELD_NAME] ?? $request->headers->get('X-CSRF-Token');

        return is_string($expected) && $expected !== '' && is_string($given) && hash_equals($expected, $given);
    }
}
