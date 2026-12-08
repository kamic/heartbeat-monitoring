<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

/**
 * Normalisierter Einzel-Metrikwert eines eingehenden Pings (numerisch, Text oder Boolean).
 */
final readonly class MetricValue
{
    public function __construct(
        public string $key,
        public ?float $numericValue = null,
        public ?string $textValue = null,
        public ?string $unit = null,
    ) {
    }

    public static function fromScalar(string $key, int|float|string|bool $value, ?string $unit = null): self
    {
        if (is_int($value) || is_float($value)) {
            $floatVal = (float) $value;
            if (!is_finite($floatVal)) {
                return new self($key, null, null, $unit);
            }

            // -0.0 auf 0.0 normalisieren
            if ($floatVal === 0.0) {
                $floatVal = 0.0;
            }

            return new self($key, $floatVal, null, $unit);
        }

        if (is_bool($value)) {
            return new self($key, null, $value ? 'true' : 'false', $unit);
        }

        return new self($key, null, $value, $unit);
    }
}
