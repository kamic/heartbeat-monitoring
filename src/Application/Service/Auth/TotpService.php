<?php

declare(strict_types=1);

namespace App\Application\Service\Auth;

use App\Domain\Entity\User;
use App\Infrastructure\Crypto\CryptoService;
use chillerlan\QRCode\Common\EccLevel;
use chillerlan\QRCode\Output\QRMarkupSVG;
use chillerlan\QRCode\QRCode;
use chillerlan\QRCode\QROptions;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;

/**
 * RFC-6238-TOTP-Verwaltung mit lokalem SVG-QR-Code und striktem Replay-Schutz.
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.5.1: Einmalverwendung je 30-Sekunden-Zeitfenster über `users.totp_last_time_slice`
 * - V6.5.3: 160-Bit CSPRNG-Secret (20 Byte) über `OTPHP\TOTP::generate`
 * - V6.5.5: 30-Sekunden-Gültigkeit (Period = 30 s, 6 Ziffern, max. ±1 Slice Clock-Drift-Toleranz)
 * - V11.3.2: Verschlüsselte Speicherung des Secrets in `users.totp_secret_enc` mit User-AAD
 */
final readonly class TotpService
{
    public const int PERIOD_SECONDS = 30;
    public const int SECRET_BYTES = 20; // 160 Bit CSPRNG
    public const int DIGITS = 6;
    public const int LEEWAY_SLICES = 1;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private CryptoService $cryptoService,
    ) {
    }

    /**
     * Erzeugt ein frisches 160-Bit-TOTP-Secret samt `otpauth://`-URI und lokalem SVG-Data-URI-QR-Code.
     */
    public function generateProvisioningData(
        User $user,
        string $issuer = 'Heartbeat Monitoring',
        ?DateTimeImmutable $now = null,
    ): TotpProvisioningData {
        $clock = new FixedOrSystemClock($now);
        $totp = TOTP::generate($clock, self::SECRET_BYTES);
        $totp->setPeriod(self::PERIOD_SECONDS);
        $totp->setDigits(self::DIGITS);
        $totp->setDigest('sha1');

        $trimmedIssuer = trim($issuer);
        $cleanIssuer = $trimmedIssuer !== '' ? $trimmedIssuer : 'Heartbeat Monitoring';
        $trimmedEmail = trim($user->getEmail());
        $cleanLabel = $trimmedEmail !== '' ? $trimmedEmail : 'user';
        $totp->setLabel($cleanLabel);
        $totp->setIssuer($cleanIssuer);

        $provisioningUri = $totp->getProvisioningUri();
        $qrDataUri = $this->renderLocalSvgQrCode($provisioningUri);

        return new TotpProvisioningData(
            secret: $totp->getSecret(),
            provisioningUri: $provisioningUri,
            qrCodeDataUri: $qrDataUri,
        );
    }

    /**
     * Prüft einen 6-stelligen TOTP-Code gegen ein noch nicht gespeichertes Klartext-Secret (Setup).
     *
     * @return int|null Der passende 30s-Zeit-Slice bei Erfolg, sonst `null`.
     */
    public function verifyCodeAgainstSecret(
        string $plainBase32Secret,
        string $submittedCode,
        ?int $lastUsedTimeSlice = null,
        ?DateTimeImmutable $now = null,
    ): ?int {
        $normalizedCode = $this->normalizeCode($submittedCode);
        if ($normalizedCode === null || $plainBase32Secret === '') {
            return null;
        }

        $clock = new FixedOrSystemClock($now);
        $timestamp = $clock->now()->getTimestamp();
        $currentSlice = intdiv($timestamp, self::PERIOD_SECONDS);

        $totp = TOTP::createFromSecret($plainBase32Secret, $clock);
        $totp->setPeriod(self::PERIOD_SECONDS);
        $totp->setDigits(self::DIGITS);
        $totp->setDigest('sha1');

        for ($offset = -self::LEEWAY_SLICES; $offset <= self::LEEWAY_SLICES; $offset++) {
            $candidateSlice = $currentSlice + $offset;
            if ($candidateSlice < 0) {
                continue;
            }

            // ASVS V6.5.1: Bereits verbrauchte oder ältere Zeitfenster strikt ablehnen (Replay-Schutz).
            if ($lastUsedTimeSlice !== null && $candidateSlice <= $lastUsedTimeSlice) {
                continue;
            }

            $expectedCode = $totp->at($candidateSlice * self::PERIOD_SECONDS);
            if (hash_equals($expectedCode, $normalizedCode)) {
                return $candidateSlice;
            }
        }

        return null;
    }

    /**
     * Aktiviert TOTP für einen Benutzer erst nach erfolgreicher Verifikation eines Live-Codes.
     */
    public function enableForUser(
        User $user,
        string $plainBase32Secret,
        string $verificationCode,
        ?DateTimeImmutable $now = null,
    ): bool {
        $matchedSlice = $this->verifyCodeAgainstSecret($plainBase32Secret, $verificationCode, null, $now);
        if ($matchedSlice === null) {
            return false;
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $encryptedSecret = $this->cryptoService->encrypt($plainBase32Secret, $this->buildAad($user));
        $user->enableTotp($encryptedSecret, $utcNow);
        $user->setTotpLastTimeSlice($matchedSlice, $utcNow);
        $this->entityManager->flush();

        return true;
    }

    /**
     * Verifiziert einen TOTP-Code eines Benutzers und markiert den Zeit-Slice dauerhaft als verbraucht (ASVS V6.5.1).
     */
    public function verifyAndConsumeForUser(
        User $user,
        string $submittedCode,
        ?DateTimeImmutable $now = null,
    ): bool {
        if (!$user->isTotpEnabled()) {
            return false;
        }

        $encryptedSecret = $user->getTotpSecretEnc();
        if ($encryptedSecret === null || $encryptedSecret === '') {
            return false;
        }

        $plainSecret = $this->cryptoService->decrypt($encryptedSecret, $this->buildAad($user));

        try {
            $matchedSlice = $this->verifyCodeAgainstSecret(
                plainBase32Secret: $plainSecret,
                submittedCode: $submittedCode,
                lastUsedTimeSlice: $user->getTotpLastTimeSlice(),
                now: $now,
            );
        } finally {
            sodium_memzero($plainSecret);
        }

        if ($matchedSlice === null) {
            return false;
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $userId = $user->getId();
        if ($userId === null) {
            return false;
        }

        // Atomares bedingtes DB-Update verhindert paralleles Replay desselben TOTP-Zeit-Slices (ASVS V2.3.3 / V6.5.1).
        $affectedRows = $this->entityManager->getConnection()->executeStatement(
            'UPDATE users
             SET totp_last_time_slice = :slice,
                 updated_at = :now
             WHERE id = :id
               AND (totp_last_time_slice IS NULL OR totp_last_time_slice < :slice)',
            [
                'slice' => $matchedSlice,
                'now' => $utcNow->format('Y-m-d H:i:s'),
                'id' => $userId,
            ],
        );

        if ($affectedRows !== 1) {
            return false;
        }

        $this->entityManager->refresh($user);

        return true;
    }

    /**
     * Generiert einen 100 % lokalen SVG-QR-Code als Data-URI (`img-src 'self' data:` CSP-konform).
     */
    private function renderLocalSvgQrCode(string $provisioningUri): string
    {
        $options = new QROptions([
            'outputInterface' => QRMarkupSVG::class,
            'eccLevel' => EccLevel::M,
            'scale' => 5,
            'outputBase64' => true,
            'addQuietzone' => true,
        ]);

        $rendered = (new QRCode($options))->render($provisioningUri);

        return is_string($rendered) ? $rendered : '';
    }

    private function normalizeCode(string $code): ?string
    {
        $clean = preg_replace('/[\s-]+/', '', trim($code));
        if (!is_string($clean) || preg_match('/^\d{6}$/', $clean) !== 1) {
            return null;
        }

        return $clean;
    }

    private function buildAad(User $user): string
    {
        return 'users:totp:' . (string) ($user->getId() ?? 0);
    }
}
