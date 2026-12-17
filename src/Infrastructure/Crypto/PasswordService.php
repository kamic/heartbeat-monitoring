<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

use RuntimeException;

/**
 * Passwort-Hashing (Argon2id) & OWASP-ASVS-5.0.0-L2-Policy-Validierung.
 *
 * Umgesetzte Anforderungen:
 * - V6.2.1 / V6.2.9: Mindestlänge 12 Zeichen (empfohlen >= 15), erlaubt bis 128 Zeichen (>= 64).
 * - V6.2.5: Keine erzwungenen Zeichenklassen (Groß-/Kleinbuchstaben, Ziffern, Sonderzeichen).
 * - V6.2.8: Keine Kürzung oder Veränderung des Passworts vor Hashing/Verifikation.
 * - V6.2.4: Prüfung gegen gebündelte Liste von 5.000 häufigen/geleakten Passwörtern (>= 12 Zeichen).
 * - V6.1.2 / V6.2.11: Prüfung gegen dokumentierte kontextspezifische Wörter + Benutzerkontext.
 * - V6.2.12: Optionale Prüfung über BreachedPasswordCheckerInterface (z. B. HIBP k-Anonymity).
 * - V11.4.2 / V6.5.2: Argon2id für Passwörter und Einmal-Recovery-Codes.
 */
final class PasswordService
{
    public const int MIN_LENGTH = 12;
    public const int MAX_LENGTH = 128;

    /**
     * Dokumentierte kontextspezifische Sperrwörter (ASVS V6.1.2 / V6.2.11).
     *
     * @var list<string>
     */
    private const array STATIC_CONTEXT_WORDS = [
        'heartbeat',
        'heartbeatmonitoring',
        'monitoring',
        'statusdashboard',
        'world4you',
        'homeassistant',
        'healthchecks',
        'uptimekuma',
        'administrator',
        'samariterbund',
    ];

    /**
     * @var array<string, true>|null
     */
    private ?array $commonPasswords = null;

    /**
     * @var array{memory_cost: int, time_cost: int, threads: int}
     */
    private readonly array $argonOptions;

    /**
     * @param array{memory_cost?: int, time_cost?: int, threads?: int} $argonOptions
     */
    public function __construct(
        private readonly string $commonPasswordsFile,
        private readonly ?BreachedPasswordCheckerInterface $breachedChecker = null,
        array $argonOptions = [],
    ) {
        $this->argonOptions = [
            'memory_cost' => $argonOptions['memory_cost'] ?? 65536, // 64 MiB
            'time_cost' => $argonOptions['time_cost'] ?? 3,
            'threads' => $argonOptions['threads'] ?? 1,
        ];
    }

    /**
     * Prüft ein neues Passwort gegen alle OWASP-ASVS-5.0.0-L2-Regeln.
     *
     * @param list<string> $dynamicContextWords Benutzername, E-Mail-Teile, App-Name etc.
     */
    public function validatePolicy(#[\SensitiveParameter] string $password, array $dynamicContextWords = []): PasswordPolicyResult
    {
        $errors = [];

        $charLength = mb_strlen($password, 'UTF-8');
        if ($charLength < self::MIN_LENGTH) {
            $errors[] = sprintf(
                'Das Passwort muss mindestens %d Zeichen lang sein (empfohlen: 15 oder mehr).',
                self::MIN_LENGTH,
            );
        }

        if (strlen($password) > self::MAX_LENGTH) {
            $errors[] = sprintf(
                'Das Passwort darf maximal %d Bytes lang sein.',
                self::MAX_LENGTH,
            );
        }

        if ($errors !== []) {
            return PasswordPolicyResult::failed($errors);
        }

        // Prüfung gegen Top-5.000-Liste (>= 12 Zeichen, V6.2.4)
        $normalized = mb_strtolower(trim($password), 'UTF-8');
        if ($this->isInCommonPasswordList($normalized)) {
            $errors[] = 'Dieses Passwort gehört zu bekannten, häufig geleakten Passwörtern und ist nicht zulässig.';
        }

        // Prüfung gegen kontextspezifische Sperrwörter (V6.1.2 / V6.2.11)
        if ($this->matchesContextWord($password, $dynamicContextWords)) {
            $errors[] = 'Das Passwort basiert zu stark auf kontextspezifischen Begriffen oder Benutzerdaten.';
        }

        // Optionale Online-Prüfung (HIBP k-Anonymity, V6.2.12)
        if ($errors === [] && $this->breachedChecker !== null && $this->breachedChecker->isBreached($password)) {
            $errors[] = 'Dieses Passwort wurde in bekannten Datenlecks gefunden. Bitte wähle ein anderes Passwort.';
        }

        return $errors === [] ? PasswordPolicyResult::ok() : PasswordPolicyResult::failed($errors);
    }

    /**
     * Hasht ein Passwort unverändert (keine Kürzung/Normalisierung, V6.2.8) mit Argon2id.
     */
    public function hash(#[\SensitiveParameter] string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID, $this->argonOptions);
    }

    /**
     * Verifiziert ein Passwort unverändert gegen einen Argon2id-Hash.
     */
    public function verify(#[\SensitiveParameter] string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    /**
     * Prüft, ob ein gespeicherter Passwort-Hash mit aktuellen Parametern neu gehasht werden sollte.
     */
    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, $this->argonOptions);
    }

    /**
     * Hasht einen Einmal-Recovery-Code mit Argon2id (ASVS V6.5.2).
     */
    public function hashRecoveryCode(#[\SensitiveParameter] string $recoveryCode): string
    {
        return $this->hash($this->normalizeRecoveryCode($recoveryCode));
    }

    /**
     * Verifiziert einen eingegebenen Einmal-Recovery-Code gegen seinen Argon2id-Hash.
     */
    public function verifyRecoveryCode(#[\SensitiveParameter] string $recoveryCode, string $hash): bool
    {
        return $this->verify($this->normalizeRecoveryCode($recoveryCode), $hash);
    }

    /**
     * Gibt die Anzahl der geladenen Einträge aus der gebündelten Blocklist zurück (für Audits/Tests).
     */
    public function getCommonPasswordCount(): int
    {
        return count($this->loadCommonPasswords());
    }

    private function isInCommonPasswordList(string $normalizedPassword): bool
    {
        $list = $this->loadCommonPasswords();

        return isset($list[$normalizedPassword]);
    }

    /**
     * @return array<string, true>
     */
    private function loadCommonPasswords(): array
    {
        if ($this->commonPasswords !== null) {
            return $this->commonPasswords;
        }

        if (!is_file($this->commonPasswordsFile)) {
            throw new RuntimeException('Passwort-Blocklist-Datei wurde nicht gefunden.');
        }

        $lines = file($this->commonPasswordsFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            throw new RuntimeException('Passwort-Blocklist-Datei konnte nicht gelesen werden.');
        }

        $set = [];
        foreach ($lines as $line) {
            $trimmed = mb_strtolower(trim($line), 'UTF-8');
            if ($trimmed !== '') {
                $set[$trimmed] = true;
            }
        }

        $this->commonPasswords = $set;

        return $this->commonPasswords;
    }

    /**
     * @param list<string> $dynamicContextWords
     */
    private function matchesContextWord(string $password, array $dynamicContextWords): bool
    {
        // Nur Buchstaben extrahieren, um einfache Varianten wie "Heartbeat2026!" oder "home-assistant_1" zu erkennen
        $lettersOnly = preg_replace('/[^a-z]/', '', mb_strtolower($password, 'UTF-8')) ?? '';
        $lowerFull = mb_strtolower($password, 'UTF-8');

        $allContextWords = array_merge(self::STATIC_CONTEXT_WORDS, $dynamicContextWords);

        foreach ($allContextWords as $word) {
            $cleanWord = preg_replace('/[^a-z]/', '', mb_strtolower(trim($word), 'UTF-8')) ?? '';
            if (strlen($cleanWord) < 4) {
                continue;
            }

            if ($lettersOnly === $cleanWord) {
                return true;
            }

            // Wenn das Passwort nahezu vollständig aus dem Kontextwort besteht (>= 70 % der Buchstaben)
            if (str_contains($lowerFull, $cleanWord) && strlen($lettersOnly) > 0) {
                $ratio = strlen($cleanWord) / strlen($lettersOnly);
                if ($ratio >= 0.70) {
                    return true;
                }
            }
        }

        return false;
    }

    private function normalizeRecoveryCode(string $code): string
    {
        $stripped = preg_replace('/[\s\-]+/', '', strtoupper(trim($code))) ?? '';

        return $stripped;
    }
}
