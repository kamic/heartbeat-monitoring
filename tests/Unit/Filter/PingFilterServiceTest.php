<?php

declare(strict_types=1);

namespace App\Tests\Unit\Filter;

use App\Application\Service\Filter\PingFilterContext;
use App\Application\Service\Filter\PingFilterResult;
use App\Application\Service\Filter\PingFilterRules;
use App\Application\Service\Filter\PingFilterService;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Enum\PingSignalType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Deterministische Unit-Tests für `PingFilterService` (T3.4).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.2.9 (kein Regex/ReDoS), V2.2.1 und V2.3.2:
 * - Only-POST-Prüfung für HTTP-Requests (ohne E-Mail-Pings zu blockieren)
 * - Case-sensitive Keyword-Auswertung in strikter Priorität Fail → Success → Start über Subject & Body
 * - Ignored-Signal bei aktiven Keywords ohne Treffer
 * - E-Mail-Absender-Allowlist (exakte Adresse, RFC-5322-Format, exakte `@domain.tld`, CRLF-Schutz)
 */
final class PingFilterServiceTest extends TestCase
{
    private PingFilterService $service;

    protected function setUp(): void
    {
        $this->service = new PingFilterService();
    }

    public function testEmptyRulesPassThroughSuccessAndExplicitSignals(): void
    {
        $rules = PingFilterRules::empty();

        $resSuccess = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Success,
            httpMethod: 'GET',
            body: 'all good',
        ));
        self::assertSame(PingSignalType::Success, $resSuccess->signal);
        self::assertSame(PingFilterResult::REASON_PASSED, $resSuccess->reason);
        self::assertFalse($resSuccess->isIgnored());

        $resFail = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Fail,
            httpMethod: 'GET',
        ));
        self::assertSame(PingSignalType::Fail, $resFail->signal);
        self::assertSame(PingFilterResult::REASON_EXPLICIT_SIGNAL, $resFail->reason);
    }

    public function testOnlyPostRejectsGetAndHeadAndAllowsPostAndEmail(): void
    {
        $rules = new PingFilterRules(onlyPost: true);

        foreach (['GET', 'HEAD', 'PUT', 'get'] as $method) {
            $result = $this->service->evaluate($rules, new PingFilterContext(
                requestedSignal: PingSignalType::Success,
                httpMethod: $method,
            ));
            self::assertSame(PingSignalType::Ignored, $result->signal, 'HTTP ' . $method . ' muss ignoriert werden.');
            self::assertSame(PingFilterResult::REASON_ONLY_POST_REQUIRED, $result->reason);
            self::assertTrue($result->isIgnored());
        }

        // Auch explizites /fail oder /log via GET wird durch only_post abgelehnt
        $getFail = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Fail,
            httpMethod: 'GET',
        ));
        self::assertSame(PingSignalType::Ignored, $getFail->signal);
        self::assertSame(PingFilterResult::REASON_ONLY_POST_REQUIRED, $getFail->reason);

        // POST (auch kleingeschrieben) ist erlaubt
        $postResult = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Success,
            httpMethod: 'post',
        ));
        self::assertSame(PingSignalType::Success, $postResult->signal);

        // E-Mail-Ping hat keine HTTP-Methode -> darf von only_post nicht blockiert werden
        $emailResult = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Success,
            httpMethod: null,
            subject: 'Backup OK',
            isEmail: true,
        ));
        self::assertSame(PingSignalType::Success, $emailResult->signal);
    }

    public function testStrictKeywordPriorityFailOverSuccessOverStartAcrossSubjectAndBody(): void
    {
        $rules = new PingFilterRules(
            subjectKeywordsFail: ['SUBJ_FAIL'],
            subjectKeywordsSuccess: ['SUBJ_OK'],
            subjectKeywordsStart: ['SUBJ_START'],
            bodyKeywordsFail: ['BODY_FAIL'],
            bodyKeywordsSuccess: ['BODY_OK'],
            bodyKeywordsStart: ['BODY_START'],
        );

        // 1. Body-Fail schlägt Subject-Success und Subject-Start (strikte Priorität Fail -> Success -> Start!)
        $r1 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'SUBJ_OK and SUBJ_START',
            body: 'Something went wrong: BODY_FAIL',
        ));
        self::assertSame(PingSignalType::Fail, $r1->signal);
        self::assertSame('body', $r1->matchedField);
        self::assertSame('BODY_FAIL', $r1->matchedKeyword);

        // 2. Subject-Fail gewinnt vor Body-Success & Body-Start
        $r2 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'Alert: SUBJ_FAIL',
            body: 'BODY_OK BODY_START',
        ));
        self::assertSame(PingSignalType::Fail, $r2->signal);
        self::assertSame('subject', $r2->matchedField);
        self::assertSame('SUBJ_FAIL', $r2->matchedKeyword);

        // 3. Body-Success schlägt Subject-Start
        $r3 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'Job SUBJ_START',
            body: 'Finished with BODY_OK',
        ));
        self::assertSame(PingSignalType::Success, $r3->signal);
        self::assertSame('body', $r3->matchedField);
        self::assertSame('BODY_OK', $r3->matchedKeyword);

        // 4. Subject-Success schlägt Body-Start
        $r4 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'Job SUBJ_OK',
            body: 'BODY_START',
        ));
        self::assertSame(PingSignalType::Success, $r4->signal);
        self::assertSame('subject', $r4->matchedField);
        self::assertSame('SUBJ_OK', $r4->matchedKeyword);

        // 5. Start-Keyword greift, wenn weder Fail noch Success passt
        $r5 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'Nightly run',
            body: 'Process BODY_START now',
        ));
        self::assertSame(PingSignalType::Start, $r5->signal);
        self::assertSame('body', $r5->matchedField);
        self::assertSame('BODY_START', $r5->matchedKeyword);

        // 6. Kein Keyword passt -> Ignored-Signal (analog healthchecks.io)
        $r6 = $this->service->evaluate($rules, new PingFilterContext(
            subject: 'Unrelated notification',
            body: 'Nothing matching here',
        ));
        self::assertSame(PingSignalType::Ignored, $r6->signal);
        self::assertSame(PingFilterResult::REASON_NO_KEYWORD_MATCHED, $r6->reason);
        self::assertNull($r6->matchedField);
        self::assertNull($r6->matchedKeyword);
    }

    public function testKeywordMatchingIsStrictlyCaseSensitive(): void
    {
        $rules = new PingFilterRules(
            bodyKeywordsFail: ['ERROR'],
            bodyKeywordsSuccess: ['OK'],
        );

        // Kleingeschriebenes "error" oder "ok" darf NICHT matchen -> Ignored
        $lowerErr = $this->service->evaluate($rules, new PingFilterContext(body: 'fatal error occurred'));
        self::assertSame(PingSignalType::Ignored, $lowerErr->signal);

        $mixedOk = $this->service->evaluate($rules, new PingFilterContext(body: 'Backup Ok'));
        self::assertSame(PingSignalType::Ignored, $mixedOk->signal);

        // Exakte Groß-/Kleinschreibung matcht
        $exactErr = $this->service->evaluate($rules, new PingFilterContext(body: 'Disk ERROR detected'));
        self::assertSame(PingSignalType::Fail, $exactErr->signal);
    }

    public function testKeywordsAreLiteralNotRegexPreventingMetacharacterAndRedosInjection(): void
    {
        // ASVS V1.2.9: Regex-Metazeichen und ReDoS-Muster dürfen niemals als Regex interpretiert werden
        $rules = new PingFilterRules(
            bodyKeywordsFail: ['(a+)+$', 'ERROR.*FATAL', '[0-9]+'],
            bodyKeywordsSuccess: ['OK|PASS'],
        );

        // Würde als Regex matchen, darf aber literal NICHT matchen -> Ignored
        $nonMatching = $this->service->evaluate($rules, new PingFilterContext(
            body: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa! ERROR something FATAL 12345 OK',
        ));
        self::assertSame(PingSignalType::Ignored, $nonMatching->signal);

        // Exakter literaler Treffer matcht hingegen zuverlässig
        $exactLiteral = $this->service->evaluate($rules, new PingFilterContext(
            body: 'Status literal: OK|PASS confirmed',
        ));
        self::assertSame(PingSignalType::Success, $exactLiteral->signal);
        self::assertSame('OK|PASS', $exactLiteral->matchedKeyword);
    }

    /**
     * @return array<string, array{sender: ?string, expectedSignal: PingSignalType}>
     */
    public static function emailSenderAllowlistProvider(): array
    {
        return [
            'exact match lowercase' => ['sender' => 'backup@example.test', 'expectedSignal' => PingSignalType::Success],
            'exact match uppercase' => ['sender' => 'BACKUP@EXAMPLE.TEST', 'expectedSignal' => PingSignalType::Success],
            'rfc5322 display name' => ['sender' => 'Synology NAS <Backup@Example.Test>', 'expectedSignal' => PingSignalType::Success],
            'angle brackets only' => ['sender' => '<alerts@trusted.example>', 'expectedSignal' => PingSignalType::Success],
            'domain match' => ['sender' => 'proxmox@trusted.example', 'expectedSignal' => PingSignalType::Success],
            'spoofed domain suffix rejected' => ['sender' => 'proxmox@evil-trusted.example', 'expectedSignal' => PingSignalType::Ignored],
            'subdomain rejected for exact domain' => ['sender' => 'proxmox@sub.trusted.example', 'expectedSignal' => PingSignalType::Ignored],
            'unknown address rejected' => ['sender' => 'attacker@other.example', 'expectedSignal' => PingSignalType::Ignored],
            'missing sender rejected' => ['sender' => null, 'expectedSignal' => PingSignalType::Ignored],
            'empty sender rejected' => ['sender' => '   ', 'expectedSignal' => PingSignalType::Ignored],
            'crlf injection rejected' => ['sender' => "backup@example.test\r\nBcc: evil@attacker.test", 'expectedSignal' => PingSignalType::Ignored],
            'multiple angle brackets rejected' => ['sender' => '<attacker@evil.test> <backup@example.test>', 'expectedSignal' => PingSignalType::Ignored],
        ];
    }

    #[DataProvider('emailSenderAllowlistProvider')]
    public function testEmailSenderAllowlistValidation(?string $sender, PingSignalType $expectedSignal): void
    {
        $rules = new PingFilterRules(
            allowedSenders: ['backup@example.test', '@trusted.example'],
        );

        $result = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Success,
            senderEmail: $sender,
            isEmail: true,
        ));

        self::assertSame($expectedSignal, $result->signal);
        if ($expectedSignal === PingSignalType::Ignored) {
            self::assertSame(PingFilterResult::REASON_SENDER_NOT_ALLOWED, $result->reason);
        }
    }

    public function testEmailAllowlistDoesNotBlockRegularHttpPings(): void
    {
        $rules = new PingFilterRules(
            allowedSenders: ['backup@example.test'],
        );

        $httpResult = $this->service->evaluate($rules, new PingFilterContext(
            requestedSignal: PingSignalType::Success,
            httpMethod: 'POST',
            body: 'ok',
            senderEmail: null,
            isEmail: false,
        ));

        self::assertSame(PingSignalType::Success, $httpResult->signal);
    }

    public function testEvaluateForDeviceAndMalformedJsonResilience(): void
    {
        $location = new Location('Wien', 'ping_key_12345678901234');
        $device = new Device($location, 'NAS', 'nas', '11111111-1111-4111-8111-111111111111', 'ping_token_123456789012');
        $device->setFilterRulesJson('{"only_post":true,"body_keywords_fail":["FAILED"],"body_keywords_success":["COMPLETED"]}');

        $ignoredGet = $this->service->evaluateForDevice($device, new PingFilterContext(
            httpMethod: 'GET',
            body: 'COMPLETED',
        ));
        self::assertSame(PingSignalType::Ignored, $ignoredGet->signal);

        $failPost = $this->service->evaluateForDevice($device, new PingFilterContext(
            httpMethod: 'POST',
            body: 'Backup FAILED despite COMPLETED earlier',
        ));
        self::assertSame(PingSignalType::Fail, $failPost->signal);

        // Defektes JSON fällt sicher auf leere Regeln zurück (kein Crash)
        $emptyRules = $this->service->parseRules('{invalid-json');
        self::assertFalse($emptyRules->onlyPost);
        self::assertFalse($emptyRules->hasAnyKeywordRules());
        self::assertSame([], $emptyRules->allowedSenders);
    }
}
