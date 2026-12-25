<?php
declare(strict_types=1);

namespace GuardianSuite;

/**
 * Guardian Suite — Ultra-Thin Fail-Open PHP SDK (Laravel / Symfony / Native PHP 8+).
 * Zero external dependencies.
 */
final class GuardianClient
{
    private string $coreUrl;
    private float $timeoutSec;
    private string $apiToken;

    public function __construct(string $coreUrl = 'http://127.0.0.1:9090', float $timeoutSec = 0.25, string $apiToken = '')
    {
        $this->coreUrl = rtrim($coreUrl, '/');
        $this->timeoutSec = $timeoutSec;
        $this->apiToken = $apiToken;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>|null
     */
    private function post(string $path, array $payload): ?array
    {
        $json = json_encode($payload);
        if ($json === false) {
            return null;
        }
        $headers = "Content-Type: application/json\r\nConnection: close\r\n";
        if ($this->apiToken !== '') {
            $headers .= "Authorization: Bearer {$this->apiToken}\r\n";
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => $headers,
                'content' => $json,
                'timeout' => $this->timeoutSec,
                'ignore_errors' => false,
                'follow_location' => 0,
            ],
        ]);
        $raw = @file_get_contents($this->coreUrl . $path, false, $ctx);
        if ($raw === false) {
            // Strict Fail-Open: never crash host PHP app
            return null;
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Compare actor and owner IDs using Guardian.
     *
     * @return array{checked: bool, allowed: bool, violation: bool, decision_card_id: string, reason: string}
     */
    public function assertOwner(
        string $actorId,
        string $ownerId,
        string $resource = 'object',
        string $path = '/',
        string $method = 'GET',
        string $clientIp = '127.0.0.1'
    ): array {
        $res = $this->post('/api/v1/ingest/sdk/assert-owner', [
            'actor_id' => $actorId,
            'owner_id' => $ownerId,
            'resource' => $resource,
            'path' => $path,
            'method' => $method,
            'client_ip' => $clientIp,
        ]);

        if (!is_bool($res['allowed'] ?? null) || !is_bool($res['violation'] ?? null)) {
            return ['checked' => false, 'allowed' => true, 'violation' => false, 'decision_card_id' => '', 'reason' => 'guardian_unavailable_or_invalid'];
        }

        return [
            'checked' => true,
            'allowed' => (bool)($res['allowed'] ?? true),
            'violation' => (bool)($res['violation'] ?? false),
            'decision_card_id' => (string)($res['decision_card_id'] ?? ''),
            'reason' => (string)($res['reason'] ?? ''),
        ];
    }

    /**
     * Forward server/runtime anomaly event to Guardian Police Advisor.
     *
     * @return array<string, mixed>|null
     */
    public function reportServerEvent(
        string $rule,
        string $process,
        string $command = '',
        string $host = 'localhost',
        string $clientIp = '127.0.0.1'
    ): ?array {
        return $this->post('/api/v1/ingest/server', [
            'rule' => $rule,
            'process' => $process,
            'command' => $command,
            'host' => $host,
            'client_ip' => $clientIp,
        ]);
    }
}
