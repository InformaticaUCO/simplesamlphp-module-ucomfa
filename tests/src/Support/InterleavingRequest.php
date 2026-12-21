<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa\Support;

use Closure;
use Symfony\Component\HttpFoundation\Request;

/**
 * Request that runs a hook the first time its body is read, to interleave work in the middle of a controller call.
 */
final class InterleavingRequest extends Request
{
    private ?Closure $beforeContent = null;


    public function onFirstContentRead(Closure $hook): self
    {
        $this->beforeContent = $hook;

        return $this;
    }


    /**
     * @return string|resource
     */
    public function getContent(bool $asResource = false)
    {
        $hook = $this->beforeContent;
        $this->beforeContent = null;
        if ($hook !== null) {
            $hook();
        }

        return parent::getContent($asResource);
    }
}
