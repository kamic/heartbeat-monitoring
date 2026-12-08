<?php

declare(strict_types=1);

namespace App\Application\Service\Background;

use DateTimeImmutable;

/**
 * Optionaler Provider für den Admin-exklusiven Komponenten-Update-Abschnitt im Tagesbericht (ADR-14, T5.4 / T5.6).
 *
 * Wird in T5.6 durch `ComponentUpdateCheckService` implementiert, damit reguläre Minor-/Major-Updates
 * genau 1× je neuer Version im Admin-Tagesbericht erscheinen, während Viewer diesen Abschnitt niemals sehen (ASVS V13.4.5).
 */
interface DigestUpdateSectionProviderInterface
{
    /**
     * Liefert einen formatierten Klartext-Abschnitt über offene Komponenten-/CVE-Updates für Admins
     * oder `null`, wenn derzeit keine neuen Hinweise vorliegen.
     */
    public function buildAdminUpdateSection(DateTimeImmutable $utcNow): ?string;

    /**
     * Wird aufgerufen, nachdem mindestens ein Admin den Tagesbericht erfolgreich per E-Mail erhalten hat,
     * damit gemeldete Versionen als benachrichtigt markiert werden können.
     */
    public function markDigestUpdatesNotified(DateTimeImmutable $utcNow): void;
}
