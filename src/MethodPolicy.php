<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucomfa;

use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Logger;

use function array_diff;
use function array_intersect_key;
use function array_is_list;
use function array_keys;
use function array_values;
use function is_array;
use function is_int;
use function is_string;
use function sprintf;
use function trim;

/**
 * The `methods` setting. A mistake in it is an error, since ignoring it would allow more methods.
 */
final readonly class MethodPolicy
{
    public AllowedMethods $global;


    /**
     * @param list<array{attributes: array<string, list<string>>, allowed: list<string>}> $restrictions
     */
    public function __construct(
        ?AllowedMethods $global = null,
        private array $restrictions = [],
    ) {
        $this->global = $global ?? AllowedMethods::all();
    }


    public static function fromSetting(mixed $raw): self
    {
        $setting = self::options($raw, ['allowed', 'restrict'], 'methods')
            + ['allowed' => AllowedMethods::all()->values(), 'restrict' => []];
        if (!is_array($setting['restrict']) || !array_is_list($setting['restrict'])) {
            throw self::error('methods.restrict must be a list of rules');
        }

        $restrictions = [];
        foreach ($setting['restrict'] as $i => $rawRule) {
            $name = "methods.restrict[{$i}]";
            $rule = self::options($rawRule, ['attributes', 'allowed'], $name);
            $restrictions[] = [
                'attributes' => self::attributes($rule['attributes'] ?? null, $name . '.attributes'),
                'allowed' => self::methods($rule['allowed'] ?? null, $name . '.allowed')->values(),
            ];
        }

        return new self(self::methods($setting['allowed'], 'methods.allowed'), $restrictions);
    }


    public function hasRestrictions(): bool
    {
        return $this->restrictions !== [];
    }


    /**
     * The methods in the global list and in every rule that matches $attributes.
     *
     * @param array<mixed> $attributes
     */
    public function forAttributes(array $attributes): AllowedMethods
    {
        $allowed = $this->global;
        foreach ($this->restrictions as $i => $rule) {
            if (MfaConfig::matchesAnyAttribute($rule['attributes'], $attributes)) {
                $allowed = $allowed->restrictedTo($rule['allowed']);
            } else {
                self::warnOfIgnoredValues($i, array_intersect_key($attributes, $rule['attributes']));
            }
        }

        return $allowed;
    }


    /**
     * @param array<mixed> $attributes The ones of a rule that does not match.
     */
    private static function warnOfIgnoredValues(int $rule, array $attributes): void
    {
        foreach ($attributes as $name => $values) {
            foreach (is_array($values) ? $values : [$values] as $value) {
                if ($value !== null && !is_string($value) && !is_int($value)) {
                    Logger::warning(sprintf(
                        'ucomfa: methods.restrict[%d] ignores a value of "%s" that is not a string or an integer',
                        $rule,
                        $name,
                    ));
                }
            }
        }
    }


    /**
     * @param list<string> $known
     * @return array<mixed>
     */
    private static function options(mixed $raw, array $known, string $name): array
    {
        if (!is_array($raw)) {
            throw self::error($name . ' must be an array');
        }
        $unknown = array_values(array_diff(array_keys($raw), $known));

        return $unknown === [] ? $raw : throw self::error($name . ' has an unknown option "' . $unknown[0] . '"');
    }


    private static function methods(mixed $raw, string $name): AllowedMethods
    {
        if (!is_array($raw)) {
            throw self::error($name . ' must be an array');
        }
        $methods = [];
        foreach ($raw as $value) {
            $value = is_string($value) ? $value : '';
            $methods[] = MfaMethod::tryFrom($value)
                ?? throw self::error($name . ' has an unknown method "' . $value . '"');
        }
        $allowed = new AllowedMethods(...$methods);

        return $allowed->hasPrimary() ? $allowed : throw self::error($name . ' needs "passkey" or "totp"');
    }


    /**
     * @return array<string, list<string>>
     */
    private static function attributes(mixed $raw, string $name): array
    {
        $error = self::error($name . ' must map attribute names to lists of values');
        if (!is_array($raw) || $raw === []) {
            throw $error;
        }
        $attributes = [];
        foreach ($raw as $attribute => $values) {
            if (!is_string($attribute) || $attribute === '' || trim($attribute) !== $attribute || !is_array($values)) {
                throw $error;
            }
            $attributes[$attribute] = [];
            foreach ($values as $value) {
                if (!is_string($value) || trim($value) === '') {
                    throw $error;
                }
                $attributes[$attribute][] = trim($value);
            }
        }

        return $attributes;
    }


    private static function error(string $reason): ConfigurationError
    {
        return new ConfigurationError($reason, 'module_ucomfa.php');
    }
}
