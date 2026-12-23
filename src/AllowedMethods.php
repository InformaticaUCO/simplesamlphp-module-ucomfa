<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa;

use function array_filter;
use function array_map;
use function array_values;
use function in_array;

/**
 * The methods that are valid for a user in a login or in the portal.
 */
final readonly class AllowedMethods
{
    /** For the user, wherever a method is refused */
    public const string REFUSED = 'This method is not allowed for your account.';


    /** @var list<\SimpleSAML\Module\ucomfa\MfaMethod> */
    private array $methods;


    public function __construct(MfaMethod ...$methods)
    {
        $this->methods = array_values(array_filter(
            MfaMethod::cases(),
            static fn (MfaMethod $method): bool => in_array($method, $methods, true),
        ));
    }


    public static function all(): self
    {
        return new self(...MfaMethod::cases());
    }


    /**
     * @return list<string>
     */
    public function values(): array
    {
        return array_map(static fn (MfaMethod $method): string => $method->value, $this->methods);
    }


    public function allows(MfaMethod $method): bool
    {
        return in_array($method, $this->methods, true);
    }


    /** For a value kept in the session or the database, which may be missing. */
    public function allowsValue(mixed $value): bool
    {
        return in_array($value, $this->values(), true);
    }


    public function hasPrimary(): bool
    {
        return $this->allows(MfaMethod::Passkey) || $this->allows(MfaMethod::Totp);
    }


    /**
     * @param array<mixed> $values Like the ones of values()
     */
    public function restrictedTo(array $values): self
    {
        return new self(...array_filter(
            $this->methods,
            static fn (MfaMethod $method): bool => in_array($method->value, $values, true),
        ));
    }


    public function with(MfaMethod ...$methods): self
    {
        return new self(...$this->methods, ...$methods);
    }
}
