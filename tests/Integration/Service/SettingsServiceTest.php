<?php

declare(strict_types=1);

namespace App\Tests\Integration\Service;

use App\Application\Service\SettingsService;
use App\Domain\Entity\AppSetting;
use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Tests\Support\TestDatabaseFactory;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Integrationstests für `SettingsService` (T1.4 / ASVS V13.3.1 / V11.2.2).
 */
final class SettingsServiceTest extends TestCase
{
    public function testPlaintextAndTypedGettersRoundtripWithDefaults(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x11", 32));
        $settings = new SettingsService($em, $crypto);

        // Standardwerte greifen vor erstem Schreiben
        self::assertSame('Heartbeat Monitoring', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertTrue($settings->getBool(SettingsService::KEY_ENDPOINT_HEALTHCHECKS));
        self::assertFalse($settings->getBool(SettingsService::KEY_ENDPOINT_EMAIL_IMAP));
        self::assertSame(30, $settings->getInt(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES));

        // Benutzerdefinierte Werte setzen und nach Cache-Reset frisch aus DB lesen
        $settings->set(SettingsService::KEY_APP_NAME, 'Heimnetz Status');
        $settings->set(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES, '45');
        $settings->set(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, '1');

        $em->clear();
        $settings->clearCache();

        self::assertSame('Heimnetz Status', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertSame(45, $settings->getInt(SettingsService::KEY_SESSION_IDLE_TIMEOUT_MINUTES));
        self::assertTrue($settings->getBool(SettingsService::KEY_ENDPOINT_EMAIL_IMAP));

        // seedDefaults überschreibt bestehende Werte nicht
        $settings->seedDefaults();
        self::assertSame('Heimnetz Status', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertSame(90, $settings->getInt(SettingsService::KEY_RETENTION_PINGS_DAYS));

        // Löschen fällt wieder auf Default zurück
        $settings->delete(SettingsService::KEY_APP_NAME);
        self::assertSame('Heartbeat Monitoring', $settings->get(SettingsService::KEY_APP_NAME));
    }

    public function testSensitiveKeysAreEncryptedAtRestWithKeyBoundAad(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $crypto = new CryptoService(str_repeat("\x22", 32));
        $settings = new SettingsService($em, $crypto);

        $settings->setMany([
            SettingsService::KEY_SMTP_HOST => 'smtp.world4you.com',
            SettingsService::KEY_SMTP_PASSWORD => 'super-geheimes-smtp-passwort!',
            SettingsService::KEY_WATCHDOG_URL => 'https://hc-ping.com/secret-watchdog-id',
            SettingsService::KEY_CRON_TOKEN_HASH => str_repeat('a', 64),
        ]);

        $em->clear();
        $settings->clearCache();

        // In der DB müssen sensible Werte als v1:-Chiffretext (niemals im Klartext) stehen.
        $rawSmtpPw = $em->find(AppSetting::class, SettingsService::KEY_SMTP_PASSWORD);
        self::assertInstanceOf(AppSetting::class, $rawSmtpPw);
        self::assertTrue($rawSmtpPw->isEncrypted());
        self::assertIsString($rawSmtpPw->getSettingValue());
        self::assertStringStartsWith(CryptoService::VERSION_PREFIX, $rawSmtpPw->getSettingValue());
        self::assertStringNotContainsString('super-geheimes-smtp-passwort', $rawSmtpPw->getSettingValue());

        // Einweg-Hash (`cron.token_hash`) bleibt unverschlüsselt.
        $rawCronHash = $em->find(AppSetting::class, SettingsService::KEY_CRON_TOKEN_HASH);
        self::assertInstanceOf(AppSetting::class, $rawCronHash);
        self::assertFalse($rawCronHash->isEncrypted());
        self::assertSame(str_repeat('a', 64), $rawCronHash->getSettingValue());

        // Transparentes Entschlüsseln über SettingsService
        self::assertSame('super-geheimes-smtp-passwort!', $settings->get(SettingsService::KEY_SMTP_PASSWORD));
        self::assertSame('https://hc-ping.com/secret-watchdog-id', $settings->get(SettingsService::KEY_WATCHDOG_URL));

        // Cross-Row-Swap-Angriff: Chiffretext von smtp.password nach imap.password kopieren -> AAD muss scheitern!
        $em->getConnection()->insert('app_settings', [
            'setting_key' => SettingsService::KEY_IMAP_PASSWORD,
            'setting_value' => $rawSmtpPw->getSettingValue(),
            'is_encrypted' => 1,
            'updated_at' => '2026-12-07 20:00:00',
        ]);
        $em->clear();
        $settings->clearCache();

        $this->expectException(CryptoException::class);
        $settings->get(SettingsService::KEY_IMAP_PASSWORD);
    }

    public function testReEncryptAllSecretsRotatesToNewMasterKeyAndExportAllDecrypts(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $oldKey = str_repeat("\x33", 32);
        $newKey = str_repeat("\x44", 32);

        $oldSettings = new SettingsService($em, new CryptoService($oldKey));
        $oldSettings->set(SettingsService::KEY_SMTP_PASSWORD, 'smtp-secret-1');
        $oldSettings->set(SettingsService::KEY_IMAP_PASSWORD, 'imap-secret-2');
        $oldSettings->set(SettingsService::KEY_SMTP_HOST, 'mail.example.test');

        $exported = $oldSettings->exportAll();
        self::assertSame('smtp-secret-1', $exported[SettingsService::KEY_SMTP_PASSWORD]['value']);
        self::assertTrue($exported[SettingsService::KEY_SMTP_PASSWORD]['is_encrypted']);
        self::assertSame('mail.example.test', $exported[SettingsService::KEY_SMTP_HOST]['value']);
        self::assertFalse($exported[SettingsService::KEY_SMTP_HOST]['is_encrypted']);

        $rotatedCount = $oldSettings->reEncryptAllSecrets($newKey);
        self::assertSame(2, $rotatedCount);

        $em->clear();
        $newSettings = new SettingsService($em, new CryptoService($newKey));
        self::assertSame('smtp-secret-1', $newSettings->get(SettingsService::KEY_SMTP_PASSWORD));
        self::assertSame('imap-secret-2', $newSettings->get(SettingsService::KEY_IMAP_PASSWORD));
        self::assertSame('mail.example.test', $newSettings->get(SettingsService::KEY_SMTP_HOST));
    }

    public function testInvalidSettingKeyIsRejected(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager();
        $settings = new SettingsService($em, new CryptoService(str_repeat("\x55", 32)));

        $this->expectException(InvalidArgumentException::class);
        $settings->set('INVALID KEY WITH SPACES!', 'value');
    }
}
