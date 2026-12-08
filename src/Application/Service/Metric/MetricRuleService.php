<?php

declare(strict_types=1);

namespace App\Application\Service\Metric;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Device\DeviceNotFoundException;
use App\Application\Service\Device\DeviceService;
use App\Domain\Entity\Device;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\MetricOperator;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Domänen-Service für Metrik-Schwellwertregeln (`metric_rules`, ADR-09, T3.4).
 *
 * Umgesetzte Anforderungen (OWASP ASVS 5.0.0 V1.2.9, V2.2.1, V2.3.2, V8.2.1, V8.2.2):
 * - CRUD-Verwaltung mit IDOR-Schutz (Admin-Schreibzugriff, Viewer nur Lesezugriff auf zugewiesene Geräte)
 * - Dokumentiertes Geschäftslogik-Limit: max. 30 Metrik-Regeln pro Gerät (`V2.3.2`)
 * - Strikte Positiv-Validierung für `metric_key`, Operator, Schwellwert & Beschreibung (`V2.2.1`)
 * - Deterministische Auswertung aller 8 Operatoren (`>`, `>=`, `<`, `<=`, `==`, `!=`, `contains`, `not_contains`)
 *   ohne Regex-Interpretation (`str_contains`, `V1.2.9`) und ohne PHP-Type-Juggling (`V15.3.5`)
 * - Schweregrad-Aggregation: `DOWN` dominiert `WARNING`, sonst `UP`
 */
final readonly class MetricRuleService
{
    public const int MAX_RULES_PER_DEVICE = 30;
    public const int MAX_METRICS_PER_PING = 50;
    public const string METRIC_KEY_PATTERN = '/^[a-zA-Z0-9._-]{1,64}$/';
    public const int THRESHOLD_MAX_LENGTH = 255;
    public const int DESCRIPTION_MAX_LENGTH = 255;

    /**
     * Strikte Dezimalzahl ohne wissenschaftliche Notation (verhindert PHP-Magic-Hash-/Type-Juggling-Bugs).
     */
    private const string STRICT_DECIMAL_PATTERN = '/^[+-]?(?:\d+\.?\d*|\.\d+)$/';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private DeviceService $deviceService,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Liefert alle Metrik-Regeln eines Geräts (IDOR-geschützt über `DeviceService::getForUser()`).
     *
     * @return list<MetricRule>
     */
    public function listForDevice(User $actor, int $deviceId, ?string $ipAddress = null): array
    {
        $device = $this->deviceService->getForUser($actor, $deviceId, $ipAddress);

        return $this->findRulesForDevice($device, onlyEnabled: false);
    }

    /**
     * Legt eine neue Metrik-Schwellwertregel für ein Gerät an (nur Admin, max. 30 Regeln/Gerät).
     */
    public function create(
        User $actor,
        int $deviceId,
        MetricRuleInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): MetricRule {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $device = $this->findDeviceOrFail($deviceId);
        $currentCount = $this->countRulesForDevice($device);
        if ($currentCount >= self::MAX_RULES_PER_DEVICE) {
            throw new MetricRuleValidationException([
                sprintf('Pro Gerät sind maximal %d Metrik-Regeln zulässig.', self::MAX_RULES_PER_DEVICE),
            ]);
        }

        $validated = $this->validateInput($input);
        $utcNow = $this->toUtc($now);

        $rule = new MetricRule(
            device: $device,
            metricKey: $validated['metricKey'],
            operator: $input->operator,
            thresholdValue: $validated['thresholdValue'],
            severity: $input->severity,
            isEnabled: $input->isEnabled,
            description: $validated['description'],
        );

        $this->entityManager->persist($rule);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'metric_rule.created',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'metric_rule',
            targetId: $rule->getId() !== null ? (string) $rule->getId() : null,
            details: [
                'device_id' => $deviceId,
                'metric_key' => $rule->getMetricKey(),
                'operator' => $rule->getOperator()->value,
                'severity' => $rule->getSeverity()->value,
                'is_enabled' => $rule->isEnabled(),
            ],
            occurredAt: $utcNow,
        );

        return $rule;
    }

    /**
     * Aktualisiert eine bestehende Metrik-Regel eines Geräts (nur Admin, mit Geräte-Zugehörigkeitsprüfung).
     */
    public function update(
        User $actor,
        int $deviceId,
        int $ruleId,
        MetricRuleInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): MetricRule {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $rule = $this->findRuleForDeviceOrFail($deviceId, $ruleId);
        $validated = $this->validateInput($input);
        $utcNow = $this->toUtc($now);

        $rule->update(
            metricKey: $validated['metricKey'],
            operator: $input->operator,
            thresholdValue: $validated['thresholdValue'],
            severity: $input->severity,
            isEnabled: $input->isEnabled,
            description: $validated['description'],
        );

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'metric_rule.updated',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'metric_rule',
            targetId: (string) $ruleId,
            details: [
                'device_id' => $deviceId,
                'metric_key' => $rule->getMetricKey(),
                'operator' => $rule->getOperator()->value,
                'severity' => $rule->getSeverity()->value,
                'is_enabled' => $rule->isEnabled(),
            ],
            occurredAt: $utcNow,
        );

        return $rule;
    }

    /**
     * Aktiviert oder deaktiviert eine bestehende Metrik-Regel (nur Admin).
     */
    public function setEnabled(
        User $actor,
        int $deviceId,
        int $ruleId,
        bool $enabled,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): MetricRule {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $rule = $this->findRuleForDeviceOrFail($deviceId, $ruleId);
        $utcNow = $this->toUtc($now);

        $rule->setEnabled($enabled);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'metric_rule.toggled',
            severity: AuditSeverity::Info,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'metric_rule',
            targetId: (string) $ruleId,
            details: [
                'device_id' => $deviceId,
                'metric_key' => $rule->getMetricKey(),
                'is_enabled' => $enabled,
            ],
            occurredAt: $utcNow,
        );

        return $rule;
    }

    /**
     * Löscht eine Metrik-Regel eines Geräts (nur Admin).
     */
    public function delete(
        User $actor,
        int $deviceId,
        int $ruleId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $this->authorizationService->assertCanManageDevices($actor, $ipAddress);

        $rule = $this->findRuleForDeviceOrFail($deviceId, $ruleId);
        $utcNow = $this->toUtc($now);
        $metricKey = $rule->getMetricKey();

        $this->entityManager->remove($rule);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'metric_rule.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'metric_rule',
            targetId: (string) $ruleId,
            details: [
                'device_id' => $deviceId,
                'metric_key' => $metricKey,
            ],
            occurredAt: $utcNow,
        );
    }

    /**
     * Lädt alle aktiven Metrik-Regeln eines Geräts aus der DB und wertet die übergebenen Metriken aus.
     *
     * @param list<MetricValue> $metrics
     */
    public function evaluateForDevice(Device $device, array $metrics): MetricEvaluationResult
    {
        $rules = $this->findRulesForDevice($device, onlyEnabled: true);

        return $this->evaluate($rules, $metrics);
    }

    /**
     * Wertet eine gegebene Regel-Liste gegen eine Liste von Metrikwerten rein deterministisch aus.
     *
     * - Deaktivierte Regeln werden übersprungen.
     * - Regeln für im Ping nicht enthaltene `metric_key`s lösen nicht aus.
     * - Bei mehreren Treffern dominiert `AlertSeverity::Down` gegenüber `AlertSeverity::Warning`.
     *
     * @param list<MetricRule> $rules
     * @param list<MetricValue> $metrics
     */
    public function evaluate(array $rules, array $metrics): MetricEvaluationResult
    {
        if ($rules === [] || $metrics === []) {
            return new MetricEvaluationResult([], null, DeviceStatus::Up);
        }

        /** @var array<string, MetricValue> $metricsByKey */
        $metricsByKey = [];
        foreach ($metrics as $metric) {
            $metricsByKey[$metric->key] = $metric;
        }

        $matches = [];
        $highestSeverity = null;

        foreach ($rules as $rule) {
            if (!$rule->isEnabled()) {
                continue;
            }

            $metricKey = $rule->getMetricKey();
            if (!isset($metricsByKey[$metricKey])) {
                continue;
            }

            $metric = $metricsByKey[$metricKey];
            if (!$this->evaluateRule($rule, $metric)) {
                continue;
            }

            $matches[] = new MetricRuleMatch(
                rule: $rule,
                metric: $metric,
                summary: $this->formatMatchSummary($rule, $metric),
            );

            if ($rule->getSeverity() === AlertSeverity::Down) {
                $highestSeverity = AlertSeverity::Down;
            } elseif ($highestSeverity === null) {
                $highestSeverity = AlertSeverity::Warning;
            }
        }

        $resultingStatus = match ($highestSeverity) {
            AlertSeverity::Down => DeviceStatus::Down,
            AlertSeverity::Warning => DeviceStatus::Warning,
            null => DeviceStatus::Up,
        };

        return new MetricEvaluationResult($matches, $highestSeverity, $resultingStatus);
    }

    /**
     * Wertet eine einzelne Regel gegen einen einzelnen Metrikwert aus.
     *
     * Operatoren:
     * - `>`, `>=`, `<`, `<=`: strikt numerisch (nicht-numerische Werte lösen niemals aus)
     * - `==`, `!=`: numerisch, wenn sowohl Ist-Wert als auch Schwellwert strikte Dezimalzahlen sind;
     *   andernfalls exakter case-sensitiver String-Vergleich (`===`/`!==`, kein PHP-Type-Juggling)
     * - `contains`, `not_contains`: exakte case-sensitive Teilzeichenketten-Prüfung (`str_contains`,
     *   kein Regex -> ASVS V1.2.9)
     */
    public function evaluateRule(MetricRule $rule, MetricValue $metric): bool
    {
        $operator = $rule->getOperator();
        $thresholdRaw = $rule->getThresholdValue();

        $actualNumeric = $this->resolveNumericValue($metric);
        $actualText = $this->resolveTextValue($metric);

        if ($actualNumeric === null && $actualText === null) {
            return false;
        }

        return match ($operator) {
            MetricOperator::GreaterThan => $this->compareNumeric($actualNumeric, $thresholdRaw, static fn (float $a, float $b): bool => $a > $b),
            MetricOperator::GreaterThanOrEqual => $this->compareNumeric($actualNumeric, $thresholdRaw, static fn (float $a, float $b): bool => $a >= $b),
            MetricOperator::LessThan => $this->compareNumeric($actualNumeric, $thresholdRaw, static fn (float $a, float $b): bool => $a < $b),
            MetricOperator::LessThanOrEqual => $this->compareNumeric($actualNumeric, $thresholdRaw, static fn (float $a, float $b): bool => $a <= $b),
            MetricOperator::Equal => $this->compareEquality($actualNumeric, $actualText, $thresholdRaw, negate: false),
            MetricOperator::NotEqual => $this->compareEquality($actualNumeric, $actualText, $thresholdRaw, negate: true),
            MetricOperator::Contains => $actualText !== null && str_contains($actualText, $thresholdRaw),
            MetricOperator::NotContains => $actualText !== null && !str_contains($actualText, $thresholdRaw),
        };
    }

    /**
     * @param callable(float, float): bool $comparator
     */
    private function compareNumeric(?float $actualNumeric, string $thresholdRaw, callable $comparator): bool
    {
        if ($actualNumeric === null) {
            return false;
        }

        $thresholdNumeric = $this->parseStrictDecimal($thresholdRaw);
        if ($thresholdNumeric === null) {
            return false;
        }

        return $comparator($actualNumeric, $thresholdNumeric);
    }

    private function compareEquality(?float $actualNumeric, ?string $actualText, string $thresholdRaw, bool $negate): bool
    {
        $thresholdNumeric = $this->parseStrictDecimal($thresholdRaw);

        if ($actualNumeric !== null && $thresholdNumeric !== null) {
            $isEqual = $actualNumeric === $thresholdNumeric;

            return $negate ? !$isEqual : $isEqual;
        }

        if ($actualText === null) {
            return false;
        }

        $isEqual = $actualText === $thresholdRaw;

        return $negate ? !$isEqual : $isEqual;
    }

    private function resolveNumericValue(MetricValue $metric): ?float
    {
        if ($metric->numericValue !== null) {
            if (!is_finite($metric->numericValue)) {
                return null;
            }

            return $metric->numericValue === 0.0 ? 0.0 : $metric->numericValue;
        }

        if ($metric->textValue !== null) {
            return $this->parseStrictDecimal($metric->textValue);
        }

        return null;
    }

    private function resolveTextValue(MetricValue $metric): ?string
    {
        if ($metric->textValue !== null) {
            return $metric->textValue;
        }

        if ($metric->numericValue !== null && is_finite($metric->numericValue)) {
            $normalized = $metric->numericValue === 0.0 ? 0.0 : $metric->numericValue;

            return (string) $normalized;
        }

        return null;
    }

    private function parseStrictDecimal(string $raw): ?float
    {
        $trimmed = trim($raw);
        if (preg_match(self::STRICT_DECIMAL_PATTERN, $trimmed) !== 1) {
            return null;
        }

        $value = (float) $trimmed;
        if (!is_finite($value)) {
            return null;
        }

        return $value === 0.0 ? 0.0 : $value;
    }

    /**
     * @return array{metricKey: string, thresholdValue: string, description: ?string}
     */
    private function validateInput(MetricRuleInput $input): array
    {
        $errors = [];

        $metricKey = trim($input->metricKey);
        if (preg_match(self::METRIC_KEY_PATTERN, $metricKey) !== 1) {
            $errors[] = 'Der Metrik-Schlüssel muss 1 bis 64 Zeichen lang sein und darf nur a-z, A-Z, 0-9, Punkt, Unterstrich und Bindestrich enthalten.';
        }

        $thresholdValue = trim($input->thresholdValue);
        if ($thresholdValue === '') {
            $errors[] = 'Der Schwellwert darf nicht leer sein.';
        } elseif (preg_match('/[\x00-\x1F\x7F]/', $thresholdValue) === 1) {
            $errors[] = 'Der Schwellwert darf keine Steuerzeichen oder Zeilenumbrüche enthalten.';
        } elseif (mb_strlen($thresholdValue, 'UTF-8') > self::THRESHOLD_MAX_LENGTH) {
            $errors[] = sprintf('Der Schwellwert darf maximal %d Zeichen lang sein.', self::THRESHOLD_MAX_LENGTH);
        } elseif ($this->isNumericOnlyOperator($input->operator) && $this->parseStrictDecimal($thresholdValue) === null) {
            $errors[] = sprintf(
                'Der Operator "%s" erfordert einen gültigen numerischen Schwellwert (z. B. 90 oder 85.5).',
                $input->operator->value,
            );
        }

        $description = $input->description !== null ? trim($input->description) : null;
        if ($description === '') {
            $description = null;
        }
        if ($description !== null) {
            if (preg_match('/[\x00-\x1F\x7F]/', $description) === 1) {
                $errors[] = 'Die Beschreibung darf keine Steuerzeichen oder Zeilenumbrüche enthalten.';
            } elseif (mb_strlen($description, 'UTF-8') > self::DESCRIPTION_MAX_LENGTH) {
                $errors[] = sprintf('Die Beschreibung darf maximal %d Zeichen lang sein.', self::DESCRIPTION_MAX_LENGTH);
            }
        }

        if ($errors !== []) {
            throw new MetricRuleValidationException($errors);
        }

        return [
            'metricKey' => $metricKey,
            'thresholdValue' => $thresholdValue,
            'description' => $description,
        ];
    }

    private function isNumericOnlyOperator(MetricOperator $operator): bool
    {
        return match ($operator) {
            MetricOperator::GreaterThan,
            MetricOperator::GreaterThanOrEqual,
            MetricOperator::LessThan,
            MetricOperator::LessThanOrEqual => true,
            default => false,
        };
    }

    /**
     * @return list<MetricRule>
     */
    private function findRulesForDevice(Device $device, bool $onlyEnabled): array
    {
        $qb = $this->entityManager->createQueryBuilder()
            ->select('r')
            ->from(MetricRule::class, 'r')
            ->where('r.device = :device')
            ->setParameter('device', $device)
            ->orderBy('r.metricKey', 'ASC')
            ->addOrderBy('r.id', 'ASC');

        if ($onlyEnabled) {
            $qb->andWhere('r.isEnabled = :enabled')
                ->setParameter('enabled', true);
        }

        /** @var list<MetricRule> $rules */
        $rules = $qb->getQuery()->getResult();

        return $rules;
    }

    private function countRulesForDevice(Device $device): int
    {
        return (int) $this->entityManager->createQueryBuilder()
            ->select('COUNT(r.id)')
            ->from(MetricRule::class, 'r')
            ->where('r.device = :device')
            ->setParameter('device', $device)
            ->getQuery()
            ->getSingleScalarResult();
    }

    private function findDeviceOrFail(int $deviceId): Device
    {
        $device = $this->entityManager->find(Device::class, $deviceId);
        if (!$device instanceof Device) {
            throw new DeviceNotFoundException();
        }

        return $device;
    }

    private function findRuleForDeviceOrFail(int $deviceId, int $ruleId): MetricRule
    {
        $rule = $this->entityManager->find(MetricRule::class, $ruleId);
        if (!$rule instanceof MetricRule || $rule->getDevice()->getId() !== $deviceId) {
            throw new MetricRuleNotFoundException();
        }

        return $rule;
    }

    private function formatMatchSummary(MetricRule $rule, MetricValue $metric): string
    {
        $displayValue = $this->resolveTextValue($metric) ?? '';
        $unitSuffix = $metric->unit !== null && trim($metric->unit) !== '' ? ' ' . trim($metric->unit) : '';

        return sprintf(
            '%s = %s%s (%s %s) -> %s',
            $rule->getMetricKey(),
            $displayValue,
            $unitSuffix,
            $rule->getOperator()->value,
            $rule->getThresholdValue(),
            strtoupper($rule->getSeverity()->value),
        );
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
