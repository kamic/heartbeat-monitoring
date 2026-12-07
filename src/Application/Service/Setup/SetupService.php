<?php

declare(strict_types=1);

namespace App\Application\Service\Setup;

use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use Throwable;

/**
 * Geschäftslogik des Erst-Setup-Assistenten (`/setup`, T2.3).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V6.3.2: Keine vorinstallierten Standardkonten; Admin legt eigenes Konto + starkes Passwort an
 * - V13.2.3: Generiert einen 256-Bit-CSPRNG-Cron-Token (nur SHA-256-Hash in DB, keine Defaults)
 * - V2.3.3: Transaktionale Initialisierung inkl. Race-Condition-Schutz gegen Doppel-Setup
 * - ADR-05: Erst-Admin startet mit `mustSetupMfa = true` für verpflichtendes MFA-Onboarding
 */
final readonly class SetupService
{
    public const string KEY_SETUP_COMPLETED_AT = 'setup.completed_at';

    /**
     * @var list<string>
     */
    private const array REQUIRED_EXTENSIONS = [
        'pdo',
        'sodium',
        'curl',
        'mbstring',
        'openssl',
        'intl',
        'bcmath',
        'gmp',
        'fileinfo',
    ];

    public function __construct(
        private BootstrapConfig $config,
        private EntityManagerInterface $entityManager,
        private SettingsService $settingsService,
        private PasswordService $passwordService,
        private TokenGenerator $tokenGenerator,
        private CryptoService $cryptoService,
        private SessionService $sessionService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Prüft, ob das Erst-Setup bereits abgeschlossen wurde (mind. 1 Benutzer vorhanden).
     */
    public function isSetupCompleted(): bool
    {
        $connection = $this->entityManager->getConnection();

        try {
            $schemaManager = $connection->createSchemaManager();
            if (!$schemaManager->tablesExist(['users'])) {
                return false;
            }

            $userCount = (int) $connection->fetchOne('SELECT COUNT(*) FROM users');
            if ($userCount > 0) {
                return true;
            }

            if ($schemaManager->tablesExist(['app_settings'])) {
                $completedAt = $connection->fetchOne(
                    'SELECT setting_value FROM app_settings WHERE setting_key = :key',
                    ['key' => self::KEY_SETUP_COMPLETED_AT],
                );

                return is_string($completedAt) && trim($completedAt) !== '';
            }

            return false;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Prüft alle technischen Voraussetzungen (PHP 8.5, Extensions, Master-Key, DB, Verzeichnisse).
     */
    public function checkEnvironment(): EnvironmentCheckReport
    {
        $items = [];

        // 1. PHP >= 8.5
        $phpOk = version_compare(PHP_VERSION, '8.5.0', '>=');
        $items[] = new EnvironmentCheckItem(
            id: 'php_version',
            label: 'PHP-Version (>= 8.5)',
            passed: $phpOk,
            details: $phpOk ? 'Installiert: PHP ' . PHP_VERSION : 'Gefunden: PHP ' . PHP_VERSION . ' (erforderlich: >= 8.5)',
        );

        // 2. Benötigte PHP-Extensions inkl. passendem PDO-Treiber
        $driver = is_string($this->config->database['driver'] ?? null)
            ? $this->config->database['driver']
            : 'pdo_mysql';
        $requiredExtensions = self::REQUIRED_EXTENSIONS;
        $requiredExtensions[] = $driver === 'pdo_sqlite' ? 'pdo_sqlite' : 'pdo_mysql';

        $missingExtensions = [];
        foreach ($requiredExtensions as $ext) {
            if (!extension_loaded($ext)) {
                $missingExtensions[] = $ext;
            }
        }
        $items[] = new EnvironmentCheckItem(
            id: 'php_extensions',
            label: 'PHP-Erweiterungen',
            passed: $missingExtensions === [],
            details: $missingExtensions === []
                ? 'Alle benötigten Erweiterungen geladen (' . implode(', ', $requiredExtensions) . ')'
                : 'Fehlende Erweiterungen: ' . implode(', ', $missingExtensions),
        );

        // 3. APP_MASTER_KEY prüfen (32 Byte, nicht nur Nullbytes)
        $masterKeyBytes = $this->config->getMasterKeyBytes();
        $masterKeyOk = strlen($masterKeyBytes) === 32 && !hash_equals(str_repeat("\x00", 32), $masterKeyBytes);
        $items[] = new EnvironmentCheckItem(
            id: 'app_master_key',
            label: 'APP_MASTER_KEY (256 Bit)',
            passed: $masterKeyOk,
            details: $masterKeyOk
                ? 'Gültiger 256-Bit-Schlüssel konfiguriert'
                : 'Master-Key darf kein Null-Platzhalter sein',
        );

        // 4. Datenbank-Verbindung prüfen
        $dbOk = false;
        $dbDetails = 'Datenbankverbindung fehlgeschlagen';
        try {
            $this->entityManager->getConnection()->executeQuery('SELECT 1');
            $dbOk = true;
            $dbDetails = 'Verbindung erfolgreich (' . $driver . ')';
        } catch (Throwable) {
            $dbOk = false;
        }
        $items[] = new EnvironmentCheckItem(
            id: 'database_connection',
            label: 'Datenbankverbindung',
            passed: $dbOk,
            details: $dbDetails,
        );

        // 5. Produktions-Sicherheit (Debug aus, HTTPS aktiv)
        $prodSecurityOk = !$this->config->isProduction() || (!$this->config->debug && $this->config->requireHttps);
        $items[] = new EnvironmentCheckItem(
            id: 'production_hardening',
            label: 'HTTPS- & Produktionshärtung',
            passed: $prodSecurityOk,
            details: $prodSecurityOk
                ? ($this->config->requireHttps ? 'HTTPS-Zwang aktiv, Debug aus' : 'Entwicklungs-/Testmodus')
                : 'In Produktion müssen debug=false und require_https=true gesetzt sein',
        );

        return new EnvironmentCheckReport($items);
    }

    /**
     * Führt das Erst-Setup atomar durch: Schema-Migration (falls leer), erster Admin,
     * Standard-Einstellungen, 256-Bit-Cron-Token und initiale Session.
     */
    public function completeSetup(
        string $username,
        string $email,
        string $password,
        string $passwordConfirm,
        string $appName,
        string $ipAddress,
        string $userAgent,
        ?DateTimeImmutable $now = null,
    ): SetupResult {
        if ($this->isSetupCompleted()) {
            throw new SetupAlreadyCompletedException('Das Erst-Setup wurde bereits abgeschlossen.');
        }

        $envReport = $this->checkEnvironment();
        if (!$envReport->allRequiredPassed()) {
            throw new SetupValidationException($envReport->getFailedRequiredLabels());
        }

        $normalizedUsername = strtolower(trim($username));
        $normalizedEmail = strtolower(trim($email));
        $normalizedAppName = trim($appName);
        if ($normalizedAppName === '') {
            $normalizedAppName = 'Heartbeat Monitoring';
        }

        $errors = $this->validateInputs(
            $normalizedUsername,
            $normalizedEmail,
            $password,
            $passwordConfirm,
            $normalizedAppName,
        );
        if ($errors !== []) {
            throw new SetupValidationException($errors);
        }

        // Schema bei komplett leerer DB automatisch über Doctrine Migrations anlegen.
        $schemaManager = $this->entityManager->getConnection()->createSchemaManager();
        if (!$schemaManager->tablesExist(['users', 'app_settings'])) {
            MigrationRunnerFactory::migrate($this->entityManager, $this->config->rootPath . '/migrations', 'latest');
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        $passwordHash = $this->passwordService->hash($password);
        $rawCronToken = $this->tokenGenerator->generateHexToken(32);
        $cronTokenHash = $this->cryptoService->hashLookupToken($rawCronToken);

        /** @var User $admin */
        $admin = $this->entityManager->wrapInTransaction(function () use (
            $normalizedUsername,
            $normalizedEmail,
            $passwordHash,
            $utcNow,
        ): User {
            // Erneute Prüfung innerhalb der Transaktion gegen Race-Condition-Doppel-Setup.
            $existingUsers = (int) $this->entityManager->getConnection()->fetchOne('SELECT COUNT(*) FROM users');
            if ($existingUsers > 0) {
                throw new SetupAlreadyCompletedException('Das Erst-Setup wurde bereits abgeschlossen.');
            }

            $user = new User(
                username: $normalizedUsername,
                email: $normalizedEmail,
                passwordHash: $passwordHash,
                role: UserRole::Admin,
                now: $utcNow,
            );
            $user->setActive(true, $utcNow);
            $user->setMustSetupMfa(true, $utcNow);

            $this->entityManager->persist($user);
            $this->entityManager->flush();

            return $user;
        });

        // Standard-Einstellungen + Anwendungsname + Cron-Token-Hash + Setup-Sperrmarker speichern.
        $this->settingsService->seedDefaults();
        $this->settingsService->setMany([
            SettingsService::KEY_APP_NAME => $normalizedAppName,
            SettingsService::KEY_CRON_TOKEN_HASH => $cronTokenHash,
            self::KEY_SETUP_COMPLETED_AT => $utcNow->format('Y-m-d\TH:i:s\Z'),
        ]);

        // Initiale Session erzeugen, damit der Admin direkt das verpflichtende MFA-Onboarding abschließen kann.
        $initialSession = $this->sessionService->createSession(
            user: $admin,
            ipAddress: $ipAddress,
            userAgent: $userAgent,
            reauthenticated: true,
            now: $utcNow,
        );

        $this->auditLogger->log(
            eventType: 'setup.completed',
            severity: AuditSeverity::Info,
            actorUserId: $admin->getId(),
            ipAddress: $ipAddress,
            targetType: 'system',
            targetId: 'initial_setup',
            details: [
                'admin_username' => $admin->getUsername(),
                'app_name' => $normalizedAppName,
            ],
            occurredAt: $utcNow,
        );

        return new SetupResult(
            adminUser: $admin,
            rawCronToken: $rawCronToken,
            initialSession: $initialSession,
        );
    }

    /**
     * @return list<string>
     */
    private function validateInputs(
        string $username,
        string $email,
        string $password,
        string $passwordConfirm,
        string $appName,
    ): array {
        $errors = [];

        if (preg_match('/^[a-z0-9._-]{3,50}$/', $username) !== 1) {
            $errors[] = 'Der Benutzername muss 3 bis 50 Zeichen lang sein (nur a-z, 0-9, Punkt, Unterstrich, Bindestrich).';
        }

        if (
            $email === ''
            || strlen($email) > 254
            || preg_match('/[\r\n\x00]/', $email) === 1
            || filter_var($email, FILTER_VALIDATE_EMAIL) === false
        ) {
            $errors[] = 'Bitte eine gültige E-Mail-Adresse (maximal 254 Zeichen) angeben.';
        }

        if (mb_strlen($appName, 'UTF-8') > 80 || preg_match('/[\x00-\x1F\x7F]/', $appName) === 1) {
            $errors[] = 'Der Anwendungsname darf maximal 80 Zeichen lang sein und keine Steuerzeichen enthalten.';
        }

        if ($password !== $passwordConfirm) {
            $errors[] = 'Passwort und Passwort-Bestätigung stimmen nicht überein.';
        }

        $emailPrefix = explode('@', $email, 2)[0];
        $contextWords = array_values(array_filter(
            [$username, $emailPrefix, $appName],
            static fn (string $word): bool => $word !== '',
        ));
        $policyResult = $this->passwordService->validatePolicy($password, $contextWords);
        if (!$policyResult->valid) {
            foreach ($policyResult->errors as $policyError) {
                $errors[] = $policyError;
            }
        }

        return $errors;
    }
}
