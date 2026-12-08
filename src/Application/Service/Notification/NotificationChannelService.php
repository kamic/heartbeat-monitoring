<?php

declare(strict_types=1);

namespace App\Application\Service\Notification;

use App\Adapter\Notification\NotificationChannelInterface;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Application\Security\AuthorizationService;
use App\Domain\Entity\Device;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use RuntimeException;

/**
 * Verwaltet benutzerspezifische Alarmierungskanäle (`notification_channels`) inkl. AEAD-Verschlüsselung,
 * Scope-Autorisierung und Quota-Limit (max. 20 Kanäle/Benutzer, OWASP ASVS V2.3.2, V8.2.2, V13.3.1).
 */
final readonly class NotificationChannelService
{
    public const int MAX_CHANNELS_PER_USER = 20;
    public const int LABEL_MIN_LENGTH = 2;
    public const int LABEL_MAX_LENGTH = 100;
    public const int MAX_REPEAT_INTERVAL_MINUTES = 10080; // 7 Tage

    public function __construct(
        private EntityManagerInterface $entityManager,
        private NotificationChannelRegistry $channelRegistry,
        private CryptoService $cryptoService,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
    ) {
    }

    /**
     * Liefert alle eigenen Alarmierungskanäle eines Benutzers.
     *
     * @return list<NotificationChannel>
     */
    public function listForUser(User $actor): array
    {
        /** @var list<NotificationChannel> $channels */
        $channels = $this->entityManager->getRepository(NotificationChannel::class)->findBy(
            ['user' => $actor],
            ['label' => 'ASC', 'id' => 'ASC'],
        );

        return $channels;
    }

    /**
     * Lädt einen eigenen Alarmierungskanal mit strikter Eigentumsprüfung (`AuthorizationService`).
     */
    public function getOwnedForUser(User $actor, int $channelId, ?string $ipAddress = null): NotificationChannel
    {
        return $this->findOwnedOrFail($actor, $channelId, $ipAddress);
    }

    /**
     * Legt einen neuen Alarmierungskanal für den angemeldeten Benutzer an (max. 20 Kanäle, ASVS V2.3.2).
     */
    public function create(
        User $actor,
        NotificationChannelInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): NotificationChannel {
        $actorId = $actor->getId();
        if ($actorId === null) {
            throw new InvalidArgumentException('Benutzer muss persistiert sein.');
        }

        $currentCount = (int) $this->entityManager->createQueryBuilder()
            ->select('COUNT(c.id)')
            ->from(NotificationChannel::class, 'c')
            ->where('c.user = :user')
            ->setParameter('user', $actor)
            ->getQuery()
            ->getSingleScalarResult();

        if ($currentCount >= self::MAX_CHANNELS_PER_USER) {
            throw new NotificationChannelValidationException([
                sprintf('Pro Benutzer sind maximal %d Alarmierungskanäle zulässig.', self::MAX_CHANNELS_PER_USER),
            ]);
        }

        $validated = $this->validateInput($actor, $input);
        $utcNow = $this->toUtc($now);
        $configEnc = $this->encryptConfig($actorId, $input->type, $validated['config']);

        $channel = new NotificationChannel(
            user: $actor,
            type: $input->type,
            label: $validated['label'],
            configEnc: $configEnc,
            now: $utcNow,
        );
        $channel->setEnabled($input->isEnabled, $utcNow);
        $channel->setFallbackEmail($input->type === NotificationChannelType::Email && $input->isFallbackEmail, $utcNow);
        $channel->configureTriggers(
            onDown: $input->notifyOnDown,
            onWarning: $input->notifyOnWarning,
            onUp: $input->notifyOnUp,
            repeatIntervalMinutes: $input->repeatIntervalMinutes,
            now: $utcNow,
        );
        $channel->setScopeJson($validated['scope']->toJson(), $utcNow);

        $this->entityManager->persist($channel);
        $this->entityManager->flush();

        // Niemals Kanal-Konfiguration/Tokens im Audit-Log speichern (ASVS V16.2.5)
        $this->auditLogger->log(
            eventType: 'notification_channel.created',
            severity: AuditSeverity::Info,
            actorUserId: $actorId,
            ipAddress: $ipAddress,
            targetType: 'notification_channel',
            targetId: $channel->getId() !== null ? (string) $channel->getId() : null,
            details: [
                'type' => $channel->getType()->value,
                'label' => $channel->getLabel(),
                'is_enabled' => $channel->isEnabled(),
                'is_fallback_email' => $channel->isFallbackEmail(),
            ],
            occurredAt: $utcNow,
        );

        return $channel;
    }

    /**
     * Aktualisiert einen eigenen Alarmierungskanal (strikte Eigentumsprüfung über `AuthorizationService`).
     */
    public function update(
        User $actor,
        int $channelId,
        NotificationChannelInput $input,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): NotificationChannel {
        $channel = $this->findOwnedOrFail($actor, $channelId, $ipAddress);
        $actorId = $actor->getId();
        if ($actorId === null) {
            throw new InvalidArgumentException('Benutzer muss persistiert sein.');
        }

        if ($input->type !== $channel->getType()) {
            throw new NotificationChannelValidationException(['Der Kanal-Typ kann nach der Erstellung nicht geändert werden.']);
        }

        $validated = $this->validateInput($actor, $input);
        $utcNow = $this->toUtc($now);
        $configEnc = $this->encryptConfig($actorId, $channel->getType(), $validated['config']);

        $channel->setLabel($validated['label'], $utcNow);
        $channel->setConfigEnc($configEnc, $utcNow);
        $channel->setEnabled($input->isEnabled, $utcNow);
        $channel->setFallbackEmail($channel->getType() === NotificationChannelType::Email && $input->isFallbackEmail, $utcNow);
        $channel->configureTriggers(
            onDown: $input->notifyOnDown,
            onWarning: $input->notifyOnWarning,
            onUp: $input->notifyOnUp,
            repeatIntervalMinutes: $input->repeatIntervalMinutes,
            now: $utcNow,
        );
        $channel->setScopeJson($validated['scope']->toJson(), $utcNow);

        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'notification_channel.updated',
            severity: AuditSeverity::Info,
            actorUserId: $actorId,
            ipAddress: $ipAddress,
            targetType: 'notification_channel',
            targetId: (string) $channelId,
            details: [
                'type' => $channel->getType()->value,
                'label' => $channel->getLabel(),
                'is_enabled' => $channel->isEnabled(),
            ],
            occurredAt: $utcNow,
        );

        return $channel;
    }

    /**
     * Löscht einen eigenen Alarmierungskanal (Eigentumsprüfung).
     */
    public function delete(
        User $actor,
        int $channelId,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): void {
        $channel = $this->findOwnedOrFail($actor, $channelId, $ipAddress);
        $utcNow = $this->toUtc($now);
        $type = $channel->getType()->value;
        $label = $channel->getLabel();

        // Verknüpfte NotificationLogs vor dem Entfernen sauber entkoppeln (ON DELETE SET NULL + Identity-Map-Hygiene)
        $this->entityManager->createQueryBuilder()
            ->update(NotificationLog::class, 'l')
            ->set('l.channel', ':nullChannel')
            ->where('l.channel = :channel')
            ->setParameter('nullChannel', null)
            ->setParameter('channel', $channel)
            ->getQuery()
            ->execute();

        $identityMap = $this->entityManager->getUnitOfWork()->getIdentityMap();
        foreach ($identityMap[NotificationLog::class] ?? [] as $managedLog) {
            if ($managedLog instanceof NotificationLog && $managedLog->getChannel() === $channel) {
                $this->entityManager->detach($managedLog);
            }
        }

        $this->entityManager->remove($channel);
        $this->entityManager->flush();

        $this->auditLogger->log(
            eventType: 'notification_channel.deleted',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'notification_channel',
            targetId: (string) $channelId,
            details: ['type' => $type, 'label' => $label],
            occurredAt: $utcNow,
        );
    }

    /**
     * Entschlüsselt die gespeicherte JSON-Konfiguration eines Alarmierungskanals transparent.
     *
     * @return array<string, mixed>
     */
    public function decryptConfig(NotificationChannel $channel): array
    {
        $userId = $channel->getUser()->getId();
        if ($userId === null) {
            throw new RuntimeException('Ungültige Benutzer-Zuordnung am Alarmierungskanal.');
        }

        $aad = self::buildConfigAad($userId, $channel->getType());
        $plaintext = $this->cryptoService->decrypt($channel->getConfigEnc(), $aad);

        /** @var mixed $decoded */
        $decoded = json_decode($plaintext, true);
        if (!is_array($decoded)) {
            throw new RuntimeException('Entschlüsselte Kanal-Konfiguration ist kein gültiges JSON-Objekt.');
        }

        /** @var array<string, mixed> $config */
        $config = $decoded;

        return $config;
    }

    /**
     * Verschlüsselt ein Konfigurations-Array mit kontextgebundener AAD (für Service & Tests).
     *
     * @param array<string, mixed> $config
     */
    public function encryptConfig(int $userId, NotificationChannelType $type, array $config): string
    {
        $json = json_encode($config, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            throw new RuntimeException('Kanal-Konfiguration konnte nicht als JSON serialisiert werden.');
        }

        return $this->cryptoService->encrypt($json, self::buildConfigAad($userId, $type));
    }

    public static function buildConfigAad(int $userId, NotificationChannelType $type): string
    {
        return sprintf('notification_channels:user:%d:type:%s', $userId, $type->value);
    }

    private function findOwnedOrFail(User $actor, int $channelId, ?string $ipAddress): NotificationChannel
    {
        $channel = $this->entityManager->find(NotificationChannel::class, $channelId);
        if (!$channel instanceof NotificationChannel) {
            throw new NotificationChannelNotFoundException();
        }

        $this->authorizationService->assertCanManageNotificationChannel($actor, $channel, $ipAddress);

        return $channel;
    }

    /**
     * @return array{label: string, config: array<string, mixed>, scope: NotificationScope}
     */
    private function validateInput(User $actor, NotificationChannelInput $input): array
    {
        $errors = [];

        $label = trim($input->label);
        if (preg_match('/[\x00-\x1F\x7F]/', $label) === 1) {
            $errors[] = 'Die Kanalbezeichnung darf keine Steuerzeichen enthalten.';
        }
        $labelLen = mb_strlen($label, 'UTF-8');
        if ($labelLen < self::LABEL_MIN_LENGTH || $labelLen > self::LABEL_MAX_LENGTH) {
            $errors[] = sprintf(
                'Die Kanalbezeichnung muss zwischen %d und %d Zeichen lang sein.',
                self::LABEL_MIN_LENGTH,
                self::LABEL_MAX_LENGTH,
            );
        }

        if ($input->repeatIntervalMinutes < 0 || $input->repeatIntervalMinutes > self::MAX_REPEAT_INTERVAL_MINUTES) {
            $errors[] = sprintf(
                'Das Wiederholungs-Intervall muss zwischen 0 und %d Minuten liegen.',
                self::MAX_REPEAT_INTERVAL_MINUTES,
            );
        }

        if ($input->isFallbackEmail && $input->type !== NotificationChannelType::Email) {
            $errors[] = 'Nur E-Mail-Kanäle können als automatischer E-Mail-Fallback markiert werden.';
        }

        $normalizedConfig = $input->config;
        $adapter = $this->channelRegistry->get($input->type);
        if ($adapter instanceof NotificationChannelInterface) {
            try {
                $normalizedConfig = $adapter->validateConfig($input->config);
            } catch (InvalidArgumentException $exception) {
                $errors[] = $exception->getMessage();
            }
        }

        $scope = $input->scope !== null ? NotificationScope::fromArray($input->scope) : NotificationScope::all();
        if ($scope->mode === NotificationScope::MODE_LOCATIONS) {
            if ($scope->locationIds === []) {
                $errors[] = 'Für den Standort-Scope muss mindestens ein Standort ausgewählt werden.';
            } elseif (!$this->authorizationService->canUseNotificationLocationScope($actor, $scope->locationIds)) {
                $errors[] = 'Mindestens ein gewählter Standort ist Ihrem Benutzerkonto nicht zugewiesen.';
            }
        } elseif ($scope->mode === NotificationScope::MODE_DEVICES) {
            if ($scope->deviceIds === []) {
                $errors[] = 'Für den Geräte-Scope muss mindestens ein Gerät ausgewählt werden.';
            } else {
                foreach ($scope->deviceIds as $deviceId) {
                    $device = $this->entityManager->find(Device::class, $deviceId);
                    if (!$device instanceof Device || !$this->authorizationService->canViewDevice($actor, $device)) {
                        $errors[] = 'Mindestens ein gewähltes Gerät existiert nicht oder ist nicht für Sie freigegeben.';
                        break;
                    }
                }
            }
        }

        if ($errors !== []) {
            throw new NotificationChannelValidationException($errors);
        }

        return [
            'label' => $label,
            'config' => $normalizedConfig,
            'scope' => $scope,
        ];
    }

    private function toUtc(?DateTimeImmutable $now): DateTimeImmutable
    {
        return ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
    }
}
