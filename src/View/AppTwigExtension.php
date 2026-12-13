<?php

declare(strict_types=1);

namespace App\View;

use App\Domain\Enum\DeviceStatus;
use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use InvalidArgumentException;
use Throwable;
use Twig\Extension\AbstractExtension;
use Twig\TwigFilter;
use Twig\TwigFunction;

/**
 * Zentrale Twig-Erweiterung für Übersetzungen, sichere lokale Assets, SVG-Icons,
 * CSRF-Eingabefelder, Status-Badges und Datumsformatierung (T6.1 / ADR-12).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V1.2.1: Kontextgerechte Ausgabekodierung (nur allowlistete HTML-Fragmente mit `is_safe => ['html']`)
 * - V3.4.3: Strikte lokale Asset-Pfade ohne externe CDN-URLs und ohne Inline-Styles/-Scripts
 */
final class AppTwigExtension extends AbstractExtension
{
    public const string DEFAULT_DISPLAY_TIMEZONE = 'Europe/Vienna';

    /** @var array<string, string> */
    private array $assetVersionCache = [];

    public function __construct(
        private readonly Translator $translator,
        private readonly SvgIconRegistry $iconRegistry,
        private readonly string $publicAssetsPath,
        private readonly string $defaultAppName = 'Heartbeat Monitoring',
    ) {
    }

    /**
     * @return list<TwigFunction>
     */
    public function getFunctions(): array
    {
        return [
            new TwigFunction('t', [$this, 'translate']),
            new TwigFunction('csrf_input', [$this, 'csrfInput'], ['is_safe' => ['html']]),
            new TwigFunction('svg_icon', [$this, 'svgIcon'], ['is_safe' => ['html']]),
            new TwigFunction('metric_chart_svg', [$this, 'metricChartSvg'], ['is_safe' => ['html']]),
            new TwigFunction('asset_url', [$this, 'assetUrl']),
            new TwigFunction('status_badge_class', [$this, 'statusBadgeClass']),
            new TwigFunction('status_label', [$this, 'statusLabel']),
            new TwigFunction('is_active_nav', [$this, 'isActiveNav']),
            new TwigFunction('default_app_name', [$this, 'getDefaultAppName']),
        ];
    }

    /**
     * @return list<TwigFilter>
     */
    public function getFilters(): array
    {
        return [
            new TwigFilter('format_datetime', [$this, 'formatDatetime']),
            new TwigFilter('relative_time', [$this, 'formatRelativeTime']),
            new TwigFilter('status_badge_class', [$this, 'statusBadgeClass']),
            new TwigFilter('status_label', [$this, 'statusLabel']),
        ];
    }

    /**
     * @param array<string, string|int|float> $params
     */
    public function translate(string $key, array $params = []): string
    {
        return $this->translator->trans($key, $params);
    }

    public function getDefaultAppName(): string
    {
        return $this->defaultAppName;
    }

    /**
     * Rendert ein verstecktes CSRF-Formularfeld mit explizit HTML-kodiertem Token.
     */
    public function csrfInput(?string $token): string
    {
        $escaped = htmlspecialchars($token ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return sprintf('<input type="hidden" name="_csrf" value="%s">', $escaped);
    }

    /**
     * Rendert eine lokale SVG-Sprite-Referenz gegen eine harte Icon-Allowlist.
     *
     * Unbekannte Icon-Namen werden aus Sicherheitsgründen abgewiesen (`InvalidArgumentException`).
     */
    public function svgIcon(string $name, string $size = 'md', ?string $label = null): string
    {
        if (!$this->iconRegistry->has($name)) {
            throw new InvalidArgumentException(sprintf('Unbekanntes SVG-Icon "%s".', $name));
        }

        $safeSize = $this->iconRegistry->normalizeSize($size);
        $spriteUrl = htmlspecialchars(
            $this->assetUrl(SvgIconRegistry::SPRITE_ASSET_PATH) . '#icon-' . $name,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8',
        );

        if ($label !== null && trim($label) !== '') {
            $escapedLabel = htmlspecialchars(trim($label), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

            return sprintf(
                '<svg class="icon icon--%s" role="img" aria-label="%s" focusable="false"><use href="%s"></use></svg>',
                $safeSize,
                $escapedLabel,
                $spriteUrl,
            );
        }

        return sprintf(
            '<svg class="icon icon--%s" aria-hidden="true" focusable="false"><use href="%s"></use></svg>',
            $safeSize,
            $spriteUrl,
        );
    }

    /**
     * Gibt das vorgenerierte, strikt XML-kodierte SVG eines `SvgMetricChart` aus (ASVS V1.2.1 / V1.3.4).
     */
    public function metricChartSvg(SvgMetricChart $chart): string
    {
        return $chart->svgMarkup;
    }

    /**
     * Liefert eine garantiert lokale `/assets/...`-URL mit kurzem SHA-256-Inhaltshash als Cache-Buster
     * (vermeidet Unix-Zeitstempel-Disclosure im HTML, ZAP 10096).
     *
     * Lehnt externe Schemata (`http:`, `https:`, `//`), Path-Traversal (`..`) und Steuerzeichen ab.
     */
    public function assetUrl(string $relativePath): string
    {
        $raw = str_replace('\\', '/', trim($relativePath));
        if (str_starts_with($raw, '//')) {
            throw new InvalidArgumentException('Ungültiger lokaler Asset-Pfad.');
        }

        $normalized = ltrim($raw, '/');

        if (
            $normalized === ''
            || str_contains($normalized, '..')
            || str_contains($normalized, "\0")
            || preg_match('/^[a-z0-9][a-z0-9\/._-]*$/i', $normalized) !== 1
            || preg_match('#^(?:https?:|data:|javascript:|//)#i', $normalized) === 1
        ) {
            throw new InvalidArgumentException('Ungültiger lokaler Asset-Pfad.');
        }

        $version = $this->resolveAssetVersion($normalized);

        return $version !== null
            ? '/assets/' . $normalized . '?v=' . $version
            : '/assets/' . $normalized;
    }

    public function statusBadgeClass(DeviceStatus|string $status): string
    {
        $value = $status instanceof DeviceStatus ? $status->value : strtolower(trim($status));

        return match ($value) {
            'up' => 'badge--up',
            'down' => 'badge--down',
            'warning' => 'badge--warning',
            'started' => 'badge--started',
            'paused' => 'badge--paused',
            'new' => 'badge--new',
            default => 'badge--neutral',
        };
    }

    public function statusLabel(DeviceStatus|string $status): string
    {
        $value = $status instanceof DeviceStatus ? $status->value : strtolower(trim($status));

        $key = match ($value) {
            'up' => 'status.up',
            'down' => 'status.down',
            'warning' => 'status.warning',
            'started' => 'status.started',
            'paused' => 'status.paused',
            'new' => 'status.new',
            default => 'status.unknown',
        };

        return $this->translator->trans($key);
    }

    public function formatDatetime(
        DateTimeInterface|string|null $value,
        string $timezone = self::DEFAULT_DISPLAY_TIMEZONE,
        string $format = 'd.m.Y H:i:s',
    ): string {
        $dt = $this->parseDateTime($value);
        if ($dt === null) {
            return '–';
        }

        try {
            $targetTz = new DateTimeZone($timezone);
        } catch (Throwable) {
            $targetTz = new DateTimeZone(self::DEFAULT_DISPLAY_TIMEZONE);
        }

        return $dt->setTimezone($targetTz)->format($format);
    }

    public function formatRelativeTime(
        DateTimeInterface|string|null $value,
        ?DateTimeInterface $reference = null,
    ): string {
        $dt = $this->parseDateTime($value);
        if ($dt === null) {
            return $this->translator->trans('common.never');
        }

        $now = $reference !== null
            ? DateTimeImmutable::createFromInterface($reference)
            : new DateTimeImmutable('now', new DateTimeZone('UTC'));

        $diffSeconds = $now->getTimestamp() - $dt->getTimestamp();
        $absSeconds = abs($diffSeconds);

        if ($absSeconds < 45) {
            return $this->translator->trans('common.just_now');
        }

        $isPast = $diffSeconds >= 0;

        if ($absSeconds < 3600) {
            $minutes = (int) round($absSeconds / 60);

            return $this->translator->trans($isPast ? 'common.ago_minutes' : 'common.in_minutes', ['count' => $minutes]);
        }

        if ($absSeconds < 86400) {
            $hours = (int) round($absSeconds / 3600);

            return $this->translator->trans($isPast ? 'common.ago_hours' : 'common.in_hours', ['count' => $hours]);
        }

        $days = (int) round($absSeconds / 86400);

        return $this->translator->trans($isPast ? 'common.ago_days' : 'common.in_days', ['count' => $days]);
    }

    public function isActiveNav(string $currentPath, string $targetPath): bool
    {
        $current = '/' . ltrim(trim($currentPath), '/');
        $target = '/' . ltrim(trim($targetPath), '/');

        if ($target === '/') {
            return $current === '/';
        }

        return $current === $target || str_starts_with($current, $target . '/');
    }

    private function parseDateTime(DateTimeInterface|string|null $value): ?DateTimeImmutable
    {
        if ($value === null) {
            return null;
        }

        if ($value instanceof DateTimeInterface) {
            return DateTimeImmutable::createFromInterface($value);
        }

        $trimmed = trim($value);
        if ($trimmed === '') {
            return null;
        }

        try {
            return new DateTimeImmutable($trimmed, new DateTimeZone('UTC'));
        } catch (Throwable) {
            return null;
        }
    }

    private function resolveAssetVersion(string $normalizedRelativePath): ?string
    {
        if (array_key_exists($normalizedRelativePath, $this->assetVersionCache)) {
            return $this->assetVersionCache[$normalizedRelativePath];
        }

        $fullPath = rtrim($this->publicAssetsPath, '/\\') . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $normalizedRelativePath);
        if (!is_file($fullPath)) {
            return null;
        }

        $hash = hash_file('sha256', $fullPath);
        if ($hash === false) {
            return null;
        }

        $version = substr($hash, 0, 12);
        $this->assetVersionCache[$normalizedRelativePath] = $version;

        return $version;
    }
}
