<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use App\Application\Service\CreatedSession;

/**
 * Strukturiertes Ergebnis eines Authentifizierungsschritts (Passwort- oder MFA-Prüfung).
 */
final readonly class AuthResult
{
    public const string STATUS_AUTHENTICATED = 'authenticated';
    public const string STATUS_MFA_REQUIRED = 'mfa_required';
    public const string STATUS_MFA_ONBOARDING_REQUIRED = 'mfa_onboarding_required';
    public const string STATUS_INVALID_CREDENTIALS = 'invalid_credentials';
    public const string STATUS_INVALID_MFA = 'invalid_mfa';
    public const string STATUS_RATE_LIMITED = 'rate_limited';
    public const string STATUS_PENDING_EXPIRED = 'pending_expired';

    public function __construct(
        public string $status,
        public ?CreatedSession $createdSession = null,
        public ?string $pendingMfaToken = null,
        public ?string $factorUsed = null,
        public int $retryAfterSeconds = 0,
        public ?string $errorMessage = null,
    ) {
    }
}
