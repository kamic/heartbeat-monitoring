<?php

declare(strict_types=1);

namespace App\View;

/**
 * Feste Allowlist aller lokal verfügbaren SVG-Icons aus `public/assets/icons/sprite.svg`.
 *
 * Verhindert beliebige Fragment-/Attribut-Injektion bei `svg_icon()`-Aufrufen (ASVS V1.2.1 / V3.4.3).
 */
final readonly class SvgIconRegistry
{
    public const string SPRITE_ASSET_PATH = 'icons/sprite.svg';

    /** @var list<string> */
    public const array ALLOWED_ICONS = [
        'activity',
        'alert-triangle',
        'arrow-left',
        'bell',
        'check-circle',
        'chevron-down',
        'clock',
        'copy',
        'cpu',
        'database',
        'download',
        'edit',
        'eye',
        'help-circle',
        'home',
        'key',
        'layers',
        'lock',
        'log-out',
        'mail',
        'map-pin',
        'menu',
        'moon',
        'pause-circle',
        'plus',
        'refresh-cw',
        'search',
        'server',
        'settings',
        'shield',
        'sliders',
        'sun',
        'trash',
        'upload',
        'user',
        'users',
        'x',
        'x-circle',
    ];

    /** @var list<string> */
    public const array ALLOWED_SIZES = ['xs', 'sm', 'md', 'lg'];

    /** @var array<string, true> */
    private array $iconMap;

    /** @var array<string, true> */
    private array $sizeMap;

    public function __construct()
    {
        $iconMap = [];
        foreach (self::ALLOWED_ICONS as $name) {
            $iconMap[$name] = true;
        }
        $this->iconMap = $iconMap;

        $sizeMap = [];
        foreach (self::ALLOWED_SIZES as $size) {
            $sizeMap[$size] = true;
        }
        $this->sizeMap = $sizeMap;
    }

    public function has(string $name): bool
    {
        return isset($this->iconMap[$name]);
    }

    public function normalizeSize(string $size): string
    {
        return isset($this->sizeMap[$size]) ? $size : 'md';
    }

    /**
     * @return list<string>
     */
    public function getAllowedIcons(): array
    {
        return self::ALLOWED_ICONS;
    }
}
