<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use App\Domain\Entity\User;
use App\Domain\Entity\UserRecoveryCode;
use App\Domain\Enum\AuditSeverity;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;

/**
 * Verwaltung von Einmal-Recovery-Codes (10 Codes à 50 Bit Entropie, Argon2id-gehasht).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.5.1: Jeder Recovery-Code ist exakt einmalig verwendbar (`used_at`)
 * - V6.5.2: Hashing mit Argon2id (gesalzenes Passwort-Hashing für < 112 Bit Lookup-Secrets)
 * - V6.5.3 / V6.5.4: CSPRNG-Generierung mit ~50 Bit Entropie (>= 20 Bit)
 */
final readonly class RecoveryCodeService
{
    public const int DEFAULT_CODE_COUNT = 10;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TokenGenerator $tokenGenerator,
        private PasswordService $passwordService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Erzeugt einen neuen Satz Einmal-Recovery-Codes und ersetzt alle vorherigen Codes des Benutzers atomar.
     *
     * @return list<string> Klartext-Codes zur einmaligen Anzeige
     */
    public function generateForUser(
        User $user,
        int $count = self::DEFAULT_CODE_COUNT,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): array {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $plainCodes = $this->tokenGenerator->generateRecoveryCodes($count);

        $this->entityManager->wrapInTransaction(function () use ($user, $plainCodes, $utcNow): void {
            /** @var list<UserRecoveryCode> $existing */
            $existing = $this->entityManager->getRepository(UserRecoveryCode::class)->findBy(['user' => $user]);
            foreach ($existing as $oldCode) {
                $this->entityManager->remove($oldCode);
            }
            $this->entityManager->flush();

            foreach ($plainCodes as $code) {
                $hash = $this->passwordService->hash($code);
                $this->entityManager->persist(new UserRecoveryCode($user, $hash, $utcNow));
            }
            $this->entityManager->flush();
        });

        $this->auditLogger->log(
            eventType: 'auth.recovery_codes.generated',
            severity: AuditSeverity::Info,
            actorUserId: $user->getId(),
            ipAddress: $ipAddress,
            targetType: 'user',
            targetId: $user->getId() !== null ? (string) $user->getId() : null,
            details: ['count' => count($plainCodes)],
            occurredAt: $utcNow,
        );

        return $plainCodes;
    }

    /**
     * Prüft einen Recovery-Code und entwertet ihn sofort unwiderruflich bei Treffer (ASVS V6.5.1).
     */
    public function verifyAndConsume(
        User $user,
        string $submittedCode,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): bool {
        $normalized = $this->normalizeCode($submittedCode);
        if ($normalized === null) {
            return false;
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        /** @var list<UserRecoveryCode> $unusedCodes */
        $unusedCodes = $this->entityManager->getRepository(UserRecoveryCode::class)->findBy([
            'user' => $user,
            'usedAt' => null,
        ]);

        foreach ($unusedCodes as $codeEntity) {
            if ($this->passwordService->verify($normalized, $codeEntity->getCodeHash())) {
                $codeId = $codeEntity->getId();
                if ($codeId === null) {
                    return false;
                }

                // Atomares bedingtes DB-Update verhindert paralleles Einlösen desselben Einmal-Recovery-Codes (ASVS V2.3.3 / V6.5.1).
                $affectedRows = $this->entityManager->getConnection()->executeStatement(
                    'UPDATE user_recovery_codes
                     SET used_at = :now
                     WHERE id = :id
                       AND used_at IS NULL',
                    [
                        'now' => $utcNow->format('Y-m-d H:i:s'),
                        'id' => $codeId,
                    ],
                );

                if ($affectedRows !== 1) {
                    return false;
                }

                $this->entityManager->refresh($codeEntity);

                $this->auditLogger->log(
                    eventType: 'auth.recovery_code.used',
                    severity: AuditSeverity::Warning,
                    actorUserId: $user->getId(),
                    ipAddress: $ipAddress,
                    targetType: 'user',
                    targetId: $user->getId() !== null ? (string) $user->getId() : null,
                    details: ['remaining_codes' => max(0, count($unusedCodes) - 1)],
                    occurredAt: $utcNow,
                );

                return true;
            }
        }

        return false;
    }

    public function countRemaining(User $user): int
    {
        return $this->entityManager->getRepository(UserRecoveryCode::class)->count([
            'user' => $user,
            'usedAt' => null,
        ]);
    }

    private function normalizeCode(string $input): ?string
    {
        $clean = strtoupper((string) preg_replace('/[\s-]+/', '', trim($input)));
        if (strlen($clean) !== 10 || preg_match('/^[A-Z2-9]{10}$/', $clean) !== 1) {
            return null;
        }

        return substr($clean, 0, 5) . '-' . substr($clean, 5, 5);
    }
}
