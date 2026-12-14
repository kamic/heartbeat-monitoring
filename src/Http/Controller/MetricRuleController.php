<?php

declare(strict_types=1);

namespace App\Http\Controller;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Device\DeviceDetailService;
use App\Application\Service\Device\DeviceNotFoundException;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleNotFoundException;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricRuleValidationException;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\MetricOperator;
use App\Http\Middleware\SessionMiddleware;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Exception\HttpNotFoundException;
use Twig\Environment as TwigEnvironment;

/**
 * HTTP-Controller für gerätespezifische Metrik-Schwellwertregeln (`metric_rules`, T3.4 + HTML-PRG T6.3).
 *
 * - Lese-Endpunkt (`/devices/{deviceId}/metric-rules`): IDOR-geschützt (Admin & zugewiesene Viewer).
 * - Schreib-Endpunkte: Strikt `Admin`-exklusiv mit expliziter Eingabe-Whitelist (ASVS V8.2.1, V15.3.3).
 *   Liefert für Browser-Formulare PRG-Redirects (`303`) bzw. HTML-Validierungsfehler (`422`) und
 *   für `Accept: application/json` das gewohnte JSON-API-Format.
 */
final readonly class MetricRuleController
{
    /** @var list<string> */
    private const array ALLOWED_WRITE_FIELDS = [
        'metric_key',
        'operator',
        'threshold_value',
        'severity',
        'is_enabled',
        'description',
    ];

    public function __construct(
        private MetricRuleService $metricRuleService,
        private DeviceDetailService $deviceDetailService,
        private AuthorizationService $authorizationService,
        private TwigEnvironment $twig,
    ) {
    }

    /**
     * @param array<string, string> $args
     */
    public function listRules(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['deviceId'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        try {
            $rules = $this->metricRuleService->listForDevice($actor, $deviceId, $this->getRemoteIp($request));
        } catch (DeviceNotFoundException $exception) {
            return $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404]);
        }

        return $this->json($response, 200, [
            'metric_rules' => array_map(
                fn (MetricRule $rule): array => $this->serializeRule($rule),
                $rules,
            ),
        ]);
    }

    /**
     * @param array<string, string> $args
     */
    public function createRule(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['deviceId'] ?? '');
        if ($deviceId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);
        $rawInput = $this->extractAllowed($request, self::ALLOWED_WRITE_FIELDS);

        try {
            $dto = $this->buildRuleInput($rawInput);
            $rule = $this->metricRuleService->create($actor, $deviceId, $dto, $ip);
        } catch (DeviceNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (MetricRuleValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Metrik-Regel konnte nicht angelegt werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            return $this->renderDeviceDetailWithRuleErrors($request, $response, $actor, $deviceId, $ip, $exception->getErrors(), $rawInput);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 201, ['metric_rule' => $this->serializeRule($rule)]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=rule_created#metric-rules');
    }

    /**
     * @param array<string, string> $args
     */
    public function updateRule(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['deviceId'] ?? '');
        $ruleId = $this->parseId($args['ruleId'] ?? '');
        if ($deviceId === null || $ruleId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte- oder Regel-ID.', 'status' => 400]);
        }

        $ip = $this->getRemoteIp($request);
        $rawInput = $this->extractAllowed($request, self::ALLOWED_WRITE_FIELDS);

        try {
            $dto = $this->buildRuleInput($rawInput);
            $rule = $this->metricRuleService->update($actor, $deviceId, $ruleId, $dto, $ip);
        } catch (MetricRuleNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        } catch (MetricRuleValidationException $exception) {
            if ($this->wantsJson($request)) {
                return $this->json($response, 422, [
                    'error' => 'Metrik-Regel konnte nicht aktualisiert werden.',
                    'errors' => $exception->getErrors(),
                ]);
            }

            return $this->renderDeviceDetailWithRuleErrors(
                $request,
                $response,
                $actor,
                $deviceId,
                $ip,
                $exception->getErrors(),
                $rawInput,
                $ruleId,
            );
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['metric_rule' => $this->serializeRule($rule)]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=rule_updated#metric-rules');
    }

    /**
     * @param array<string, string> $args
     */
    public function toggleRule(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['deviceId'] ?? '');
        $ruleId = $this->parseId($args['ruleId'] ?? '');
        if ($deviceId === null || $ruleId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte- oder Regel-ID.', 'status' => 400]);
        }

        $input = $this->extractAllowed($request, ['is_enabled']);
        if (!array_key_exists('is_enabled', $input)) {
            return $this->json($response, 422, [
                'error' => 'Status der Metrik-Regel fehlt.',
                'errors' => ['Das Feld is_enabled muss angegeben werden.'],
            ]);
        }

        try {
            $rule = $this->metricRuleService->setEnabled(
                $actor,
                $deviceId,
                $ruleId,
                $this->toBool($input['is_enabled']),
                $this->getRemoteIp($request),
            );
        } catch (MetricRuleNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['metric_rule' => $this->serializeRule($rule)]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=rule_toggled#metric-rules');
    }

    /**
     * @param array<string, string> $args
     */
    public function deleteRule(ServerRequestInterface $request, ResponseInterface $response, array $args): ResponseInterface
    {
        $actor = $request->getAttribute(SessionMiddleware::ATTRIBUTE_USER);
        if (!$actor instanceof User) {
            return $this->json($response, 401, ['error' => 'Authentifizierung erforderlich.', 'status' => 401]);
        }

        $deviceId = $this->parseId($args['deviceId'] ?? '');
        $ruleId = $this->parseId($args['ruleId'] ?? '');
        if ($deviceId === null || $ruleId === null) {
            return $this->json($response, 400, ['error' => 'Ungültige Geräte- oder Regel-ID.', 'status' => 400]);
        }

        try {
            $this->metricRuleService->delete($actor, $deviceId, $ruleId, $this->getRemoteIp($request));
        } catch (MetricRuleNotFoundException $exception) {
            return $this->wantsJson($request)
                ? $this->json($response, 404, ['error' => $exception->getMessage(), 'status' => 404])
                : throw new HttpNotFoundException($request);
        }

        if ($this->wantsJson($request)) {
            return $this->json($response, 200, ['status' => 'deleted', 'rule_id' => $ruleId]);
        }

        return $response
            ->withStatus(303)
            ->withHeader('Location', '/devices/' . $deviceId . '?notice=rule_deleted#metric-rules');
    }

    /**
     * @param list<string> $errors
     * @param array<string, mixed> $rawInput
     */
    private function renderDeviceDetailWithRuleErrors(
        ServerRequestInterface $request,
        ResponseInterface $response,
        User $actor,
        int $deviceId,
        string $ip,
        array $errors,
        array $rawInput,
        ?int $editingRuleId = null,
    ): ResponseInterface {
        $detail = $this->deviceDetailService->getDeviceDetail($actor, $deviceId, DeviceDetailService::RANGE_24H, $ip);
        $csrf = $request->getAttribute(SessionMiddleware::ATTRIBUTE_CSRF_TOKEN);

        $defaultRuleForm = [
            'metric_key' => '',
            'operator' => '>',
            'threshold_value' => '',
            'severity' => 'warning',
            'description' => '',
        ];
        $submittedForm = [
            'metric_key' => is_string($rawInput['metric_key'] ?? null) ? trim($rawInput['metric_key']) : '',
            'operator' => is_string($rawInput['operator'] ?? null) ? trim($rawInput['operator']) : '>',
            'threshold_value' => is_scalar($rawInput['threshold_value'] ?? null) ? trim((string) $rawInput['threshold_value']) : '',
            'severity' => is_string($rawInput['severity'] ?? null) ? strtolower(trim($rawInput['severity'])) : 'warning',
            'description' => is_string($rawInput['description'] ?? null) ? trim($rawInput['description']) : '',
        ];
        $ruleEditForm = $editingRuleId !== null
            ? $submittedForm + [
                'is_enabled' => array_key_exists('is_enabled', $rawInput) ? $this->toBool($rawInput['is_enabled']) : true,
            ]
            : null;

        $rendered = $this->twig->render('devices/detail.html.twig', [
            'app_name' => $detail->appName,
            'current_user' => $actor,
            'current_path' => '/devices/' . $deviceId,
            'csrf_token' => is_string($csrf) ? $csrf : '',
            'detail' => $detail,
            'flash_messages' => [],
            'action_errors' => [],
            'rule_errors' => $errors,
            'rule_form' => $editingRuleId === null ? $submittedForm : $defaultRuleForm,
            'rule_edit_id' => $editingRuleId,
            'rule_edit_form' => $ruleEditForm,
        ]);

        $response = $response
            ->withStatus(422)
            ->withHeader('Content-Type', 'text/html; charset=UTF-8');
        $response->getBody()->write($rendered);

        return $response;
    }

    /**
     * @param array<string, mixed> $input
     */
    private function buildRuleInput(array $input): MetricRuleInput
    {
        $metricKey = is_string($input['metric_key'] ?? null) ? $input['metric_key'] : '';

        $rawOperator = is_string($input['operator'] ?? null) ? trim($input['operator']) : '';
        $operator = MetricOperator::tryFrom($rawOperator);
        if (!$operator instanceof MetricOperator) {
            throw new MetricRuleValidationException([
                'Ungültiger Operator (erlaubt: >, >=, <, <=, ==, !=, contains, not_contains).',
            ]);
        }

        $rawThreshold = $input['threshold_value'] ?? null;
        $thresholdValue = '';
        if (is_string($rawThreshold)) {
            $thresholdValue = $rawThreshold;
        } elseif (is_int($rawThreshold)) {
            $thresholdValue = (string) $rawThreshold;
        } elseif (is_float($rawThreshold) && is_finite($rawThreshold)) {
            $thresholdValue = (string) $rawThreshold;
        }

        $rawSeverity = is_string($input['severity'] ?? null) ? strtolower(trim($input['severity'])) : AlertSeverity::Warning->value;
        $severity = AlertSeverity::tryFrom($rawSeverity);
        if (!$severity instanceof AlertSeverity) {
            throw new MetricRuleValidationException(['Ungültiger Schweregrad (erlaubt: warning oder down).']);
        }

        $isEnabled = array_key_exists('is_enabled', $input) ? $this->toBool($input['is_enabled']) : true;
        $description = is_string($input['description'] ?? null) ? $input['description'] : null;

        return new MetricRuleInput(
            metricKey: $metricKey,
            operator: $operator,
            thresholdValue: $thresholdValue,
            severity: $severity,
            isEnabled: $isEnabled,
            description: $description,
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function serializeRule(MetricRule $rule): array
    {
        return [
            'id' => $rule->getId(),
            'device_id' => $rule->getDevice()->getId(),
            'metric_key' => $rule->getMetricKey(),
            'operator' => $rule->getOperator()->value,
            'threshold_value' => $rule->getThresholdValue(),
            'severity' => $rule->getSeverity()->value,
            'is_enabled' => $rule->isEnabled(),
            'description' => $rule->getDescription(),
        ];
    }

    /**
     * @param list<string> $allowed
     *
     * @return array<string, mixed>
     */
    private function extractAllowed(ServerRequestInterface $request, array $allowed): array
    {
        $raw = $request->getParsedBody();
        /** @var array<string, mixed> $arr */
        $arr = is_array($raw) ? $raw : [];

        return $this->authorizationService->filterAllowedInputFields($arr, $allowed);
    }

    private function parseId(string $raw): ?int
    {
        if (preg_match('/^[1-9][0-9]*$/', $raw) !== 1) {
            return null;
        }

        return (int) $raw;
    }

    private function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
        }

        return $value === 1;
    }

    private function getRemoteIp(ServerRequestInterface $request): string
    {
        $params = $request->getServerParams();

        return is_string($params['REMOTE_ADDR'] ?? null) ? $params['REMOTE_ADDR'] : '127.0.0.1';
    }

    private function wantsJson(ServerRequestInterface $request): bool
    {
        $accept = strtolower($request->getHeaderLine('Accept'));

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(ResponseInterface $response, int $statusCode, array $payload): ResponseInterface
    {
        $encoded = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $response = $response
            ->withStatus($statusCode)
            ->withHeader('Content-Type', 'application/json; charset=UTF-8');
        $response->getBody()->write($encoded !== false ? $encoded : '{}');

        return $response;
    }
}
