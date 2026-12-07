<?php

declare(strict_types=1);

namespace App\Http;

use App\Application\Service\CreatedSession;
use App\Config\BootstrapConfig;
use Psr\Http\Message\ResponseInterface;

/**
 * Erzeugt OWASP-ASVS-konforme Session- und CSRF-Cookies sowie Logout-Cleanup-Header.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V3.3.1 & V3.3.3: `__Host-`-Präfix + `Secure` + `Path=/` + kein `Domain`-Attribut
 * - V3.3.2: `SameSite=Strict` gegen CSRF und UI-Redress
 * - V3.3.4: `HttpOnly` verhindert JavaScript-Zugriff auf Session-Tokens
 * - V14.3.1: `Clear-Site-Data: "cache", "cookies", "storage"` bei Logout
 */
final readonly class CookieHelper
{
    public const string PROD_SESSION_COOKIE = '__Host-hb_session';
    public const string DEV_SESSION_COOKIE = 'hb_session_dev';

    public const string PROD_PRELOGIN_CSRF_COOKIE = '__Host-hb_csrf';
    public const string DEV_PRELOGIN_CSRF_COOKIE = 'hb_csrf_dev';

    public const string PROD_MFA_PENDING_COOKIE = '__Host-hb_mfa_pending';
    public const string DEV_MFA_PENDING_COOKIE = 'hb_mfa_pending_dev';

    public const string PROD_TOTP_SETUP_COOKIE = '__Host-hb_totp_setup';
    public const string DEV_TOTP_SETUP_COOKIE = 'hb_totp_setup_dev';

    public const string PROD_WEBAUTHN_CHALLENGE_COOKIE = '__Host-hb_webauthn_challenge';
    public const string DEV_WEBAUTHN_CHALLENGE_COOKIE = 'hb_webauthn_challenge_dev';

    public const string CLEAR_SITE_DATA_VALUE = '"cache", "cookies", "storage"';

    public function __construct(
        private BootstrapConfig $config,
    ) {
    }

    public function getSessionCookieName(): string
    {
        return $this->useSecureHostCookies()
            ? self::PROD_SESSION_COOKIE
            : self::DEV_SESSION_COOKIE;
    }

    public function getPreLoginCsrfCookieName(): string
    {
        return $this->useSecureHostCookies()
            ? self::PROD_PRELOGIN_CSRF_COOKIE
            : self::DEV_PRELOGIN_CSRF_COOKIE;
    }

    public function getMfaPendingCookieName(): string
    {
        return $this->useSecureHostCookies()
            ? self::PROD_MFA_PENDING_COOKIE
            : self::DEV_MFA_PENDING_COOKIE;
    }

    public function getTotpSetupCookieName(): string
    {
        return $this->useSecureHostCookies()
            ? self::PROD_TOTP_SETUP_COOKIE
            : self::DEV_TOTP_SETUP_COOKIE;
    }

    public function getWebAuthnChallengeCookieName(): string
    {
        return $this->useSecureHostCookies()
            ? self::PROD_WEBAUTHN_CHALLENGE_COOKIE
            : self::DEV_WEBAUTHN_CHALLENGE_COOKIE;
    }

    public function useSecureHostCookies(): bool
    {
        return $this->config->isProduction() || $this->config->requireHttps;
    }

    public function buildSessionCookieHeader(string $rawToken, int $maxAgeSeconds): string
    {
        return $this->formatCookie(
            name: $this->getSessionCookieName(),
            value: $rawToken,
            maxAgeSeconds: max(0, $maxAgeSeconds),
            expired: false,
        );
    }

    public function buildExpiredSessionCookieHeader(): string
    {
        return $this->formatCookie(
            name: $this->getSessionCookieName(),
            value: '',
            maxAgeSeconds: 0,
            expired: true,
        );
    }

    public function buildPreLoginCsrfCookieHeader(string $csrfToken, int $maxAgeSeconds = 3600): string
    {
        return $this->formatCookie(
            name: $this->getPreLoginCsrfCookieName(),
            value: $csrfToken,
            maxAgeSeconds: max(0, $maxAgeSeconds),
            expired: false,
        );
    }

    public function buildExpiredPreLoginCsrfCookieHeader(): string
    {
        return $this->formatCookie(
            name: $this->getPreLoginCsrfCookieName(),
            value: '',
            maxAgeSeconds: 0,
            expired: true,
        );
    }

    public function buildMfaPendingCookieHeader(string $encryptedToken, int $maxAgeSeconds = 300): string
    {
        return $this->formatCookie(
            name: $this->getMfaPendingCookieName(),
            value: $encryptedToken,
            maxAgeSeconds: max(0, $maxAgeSeconds),
            expired: false,
        );
    }

    public function buildExpiredMfaPendingCookieHeader(): string
    {
        return $this->formatCookie(
            name: $this->getMfaPendingCookieName(),
            value: '',
            maxAgeSeconds: 0,
            expired: true,
        );
    }

    public function buildTotpSetupCookieHeader(string $encryptedToken, int $maxAgeSeconds = 600): string
    {
        return $this->formatCookie(
            name: $this->getTotpSetupCookieName(),
            value: $encryptedToken,
            maxAgeSeconds: max(0, $maxAgeSeconds),
            expired: false,
        );
    }

    public function buildExpiredTotpSetupCookieHeader(): string
    {
        return $this->formatCookie(
            name: $this->getTotpSetupCookieName(),
            value: '',
            maxAgeSeconds: 0,
            expired: true,
        );
    }

    public function buildWebAuthnChallengeCookieHeader(string $encryptedToken, int $maxAgeSeconds = 300): string
    {
        return $this->formatCookie(
            name: $this->getWebAuthnChallengeCookieName(),
            value: $encryptedToken,
            maxAgeSeconds: max(0, $maxAgeSeconds),
            expired: false,
        );
    }

    public function buildExpiredWebAuthnChallengeCookieHeader(): string
    {
        return $this->formatCookie(
            name: $this->getWebAuthnChallengeCookieName(),
            value: '',
            maxAgeSeconds: 0,
            expired: true,
        );
    }

    public function attachSessionCookie(
        ResponseInterface $response,
        CreatedSession $created,
        int $maxAgeSeconds,
    ): ResponseInterface {
        return $response
            ->withAddedHeader('Set-Cookie', $this->buildSessionCookieHeader($created->rawSessionToken, $maxAgeSeconds))
            ->withAddedHeader('Set-Cookie', $this->buildExpiredPreLoginCsrfCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredMfaPendingCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredTotpSetupCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredWebAuthnChallengeCookieHeader());
    }

    /**
     * Hängt Cookie-Invalidierung und `Clear-Site-Data` für einen sauberen Logout an (ASVS V14.3.1).
     */
    public function attachLogoutHeaders(ResponseInterface $response): ResponseInterface
    {
        return $response
            ->withAddedHeader('Set-Cookie', $this->buildExpiredSessionCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredPreLoginCsrfCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredMfaPendingCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredTotpSetupCookieHeader())
            ->withAddedHeader('Set-Cookie', $this->buildExpiredWebAuthnChallengeCookieHeader())
            ->withHeader('Clear-Site-Data', self::CLEAR_SITE_DATA_VALUE);
    }

    private function formatCookie(
        string $name,
        string $value,
        int $maxAgeSeconds,
        bool $expired,
    ): string {
        $parts = [
            $name . '=' . rawurlencode($value),
            'Path=/',
            'Max-Age=' . $maxAgeSeconds,
        ];

        if ($expired) {
            $parts[] = 'Expires=Thu, 01 Jan 1970 00:00:00 GMT';
        }

        if ($this->useSecureHostCookies()) {
            $parts[] = 'Secure';
        }

        $parts[] = 'HttpOnly';
        $parts[] = 'SameSite=Strict';

        return implode('; ', $parts);
    }
}
