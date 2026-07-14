<?php

/**
 * Microsoft Defender for Endpoint API client.
 *
 * Authentication: OAuth2 client credentials against Microsoft Entra ID
 * (login.microsoftonline.com), scope <api_url>/.default. The Entra app
 * registration needs the WindowsDefenderATP application permissions:
 * Machine.Read.All (sync) and Machine.Offboard (offboarding).
 *
 * Relevant endpoints used:
 *   GET  /api/machines?$filter=...            — find machine by hostname
 *   GET  /api/machines/{id}                    — machine detail (riskScore, exposureLevel, lastSeen)
 *   GET  /api/machines/{id}/vulnerabilities    — CVE findings on a machine (full detail inline)
 *   POST /api/machines/{id}/offboard           — offboard machine from Defender
 *
 * There is no "delete machine" in the Defender API — offboarding is the
 * destructive analogue (the device stops reporting and ages out of the
 * console). Offboarded machines remain listed for a retention period.
 */
class PluginDefendersyncDefenderapi
{
    private string $apiUrl;
    private string $tenantId;
    private string $clientId;
    private string $clientSecret;

    // Corporate TLS interception may re-sign login.microsoftonline.com with an
    // internal CA; set to false to skip verify. Exposed in config.
    private bool $sslVerify;

    /** Cached OAuth2 bearer token for this instance. */
    private string $token = '';

    /** Unix timestamp at which $token expires. */
    private int $tokenExpires = 0;

    public function __construct(
        string $apiUrl,
        string $tenantId,
        string $clientId,
        string $clientSecret,
        bool $sslVerify = true
    ) {
        $this->apiUrl       = rtrim($apiUrl, '/') !== '' ? rtrim($apiUrl, '/') : 'https://api.securitycenter.microsoft.com';
        $this->tenantId     = trim($tenantId);
        $this->clientId     = trim($clientId);
        $this->clientSecret = $clientSecret;
        $this->sslVerify    = $sslVerify;
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /**
     * Find Defender machine ID(s) matching a GLPI computer short-name.
     *
     * Defender stores FQDNs in computerDnsName (e.g. "server01.domain.local").
     * We pre-filter server-side with an OData startswith on the lowercased
     * short name, then confirm the exact short-name match client-side
     * (case-insensitive, domain suffix stripped) — same contract as the SQL:
     *
     *   CASE WHEN CHARINDEX('.', host_name) - 1 > 0
     *        THEN LEFT(host_name, CHARINDEX('.', host_name) - 1)
     *        ELSE host_name END
     *
     * @param  string   $glpiComputerName Short name as stored in GLPI (e.g. "SERVER01")
     * @return string[] List of matching Defender machine IDs (usually 0 or 1)
     */
    public function findMachineIdsByHostname(string $glpiComputerName): array
    {
        $short = self::stripDomain(trim($glpiComputerName));
        if ($short === '') {
            return [];
        }

        // computerDnsName is stored lowercase in Defender; OData string
        // comparisons are case-sensitive, so filter on the lowercased name.
        $filter   = "startswith(computerDnsName,'" . self::escapeODataString(strtolower($short)) . "')";
        $machines = $this->requestAllPages('GET', '/api/machines?$filter=' . rawurlencode($filter));

        $matched = [];
        foreach ($machines as $machine) {
            if (!is_array($machine) || empty($machine['id'])) {
                continue;
            }
            $dnsName = trim((string) ($machine['computerDnsName'] ?? ''));
            if ($dnsName !== ''
                && strtolower(self::stripDomain($dnsName)) === strtolower($short)) {
                $matched[] = (string) $machine['id'];
            }
        }

        return array_values(array_unique($matched));
    }

    /**
     * Retrieve a Defender machine by its ID: riskScore, exposureLevel,
     * lastSeen, healthStatus, computerDnsName, ...
     */
    public function getMachine(string $machineId): array
    {
        return $this->request('GET', '/api/machines/' . rawurlencode($machineId));
    }

    /**
     * Retrieve the vulnerability findings on a Defender machine.
     *
     * Unlike Nexpose, each item here is the FULL vulnerability entity:
     * {id (CVE), name, description, severity, cvssV3, publishedOn,
     * publicExploit, exploitVerified, ...} — no per-vuln enrichment needed.
     */
    public function getMachineVulnerabilities(string $machineId): array
    {
        return $this->requestAllPages('GET', '/api/machines/' . rawurlencode($machineId) . '/vulnerabilities');
    }

    /**
     * Retrieve the per-software evidence for a machine's vulnerabilities:
     * GET /api/vulnerabilities/machinesVulnerabilities filtered on machineId.
     * Each entry links a CVE to the installed product that triggers it
     * ({cveId, productVendor, productName, productVersion, fixingKbId, ...})
     * — the Defender analogue of Nexpose's detection proof.
     *
     * Requires the EXTRA Vulnerability.Read.All application permission
     * (Machine.Read.All is not enough for /api/vulnerabilities/*). Callers
     * must treat a failure here as non-fatal — evidence is optional.
     */
    public function getMachineVulnerabilityEvidence(string $machineId): array
    {
        $filter = "machineId eq '" . self::escapeODataString($machineId) . "'";
        return $this->requestAllPages(
            'GET',
            '/api/vulnerabilities/machinesVulnerabilities?$filter=' . rawurlencode($filter)
        );
    }

    /**
     * Offboard a machine from Defender for Endpoint — the destructive analogue
     * of Nexpose's asset delete (the API has no hard delete).
     *
     * @param  string $machineId
     * @param  string $comment   Audit comment recorded on the machine action.
     * @return bool True on HTTP 2xx.
     */
    public function offboardMachine(string $machineId, string $comment = 'Offboarded by GLPI DefenderSync'): bool
    {
        $this->request('POST', '/api/machines/' . rawurlencode($machineId) . '/offboard', [
            'Comment' => $comment,
        ]);
        return true; // request() throws on non-2xx
    }

    /**
     * Validate that the Defender API can be reached with the configured
     * credentials: acquires a token and performs a lightweight machines query.
     */
    public function validateAccess(): void
    {
        $this->request('GET', '/api/machines?$top=1');
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /**
     * Strip domain suffix from a hostname.
     *
     *   "server01.domain.local" → "server01"
     *   "server01"              → "server01"
     */
    private static function stripDomain(string $hostname): string
    {
        $dotPos = strpos($hostname, '.');
        return ($dotPos !== false && $dotPos > 0)
            ? substr($hostname, 0, $dotPos)
            : $hostname;
    }

    /**
     * Escape a value for use inside an OData single-quoted string literal.
     */
    private static function escapeODataString(string $value): string
    {
        return str_replace("'", "''", $value);
    }

    /**
     * Fetch every page of a Defender collection ({"value": [...]}) and return
     * the flattened list, following @odata.nextLink when the server pages the
     * response. Hard page cap against a runaway loop.
     *
     * @return array<int,mixed> All items across pages.
     */
    private function requestAllPages(string $method, string $path): array
    {
        $pageCap = 200;   // Safety stop.
        $all     = [];
        $pages   = 0;

        do {
            $response = $this->request($method, $path);
            foreach (self::extractList($response) as $item) {
                $all[] = $item;
            }

            $next = (string) ($response['@odata.nextLink'] ?? '');
            $path = '';
            if ($next !== '') {
                // nextLink is absolute; keep only the path+query for request().
                if (str_starts_with($next, $this->apiUrl)) {
                    $path = substr($next, strlen($this->apiUrl));
                } elseif (str_starts_with($next, '/')) {
                    $path = $next;
                }
                // A nextLink on a foreign host is ignored (loop ends).
            }
            $pages++;
        } while ($path !== '' && $pages < $pageCap);

        return $all;
    }

    /**
     * Normalize a Defender response into a list: collections wrap items in
     * {"value": [...]} (OData convention).
     */
    private static function extractList(array $response): array
    {
        if (isset($response['value']) && is_array($response['value'])) {
            return $response['value'];
        }
        return $response;
    }

    /**
     * Acquire (or reuse) the OAuth2 bearer token via the client-credentials
     * grant. Refreshed when fewer than 5 minutes of lifetime remain, so long
     * cron passes over a large fleet survive the ~1h token expiry.
     */
    private function getToken(): string
    {
        if ($this->token !== '' && $this->tokenExpires > time() + 300) {
            return $this->token;
        }

        if ($this->tenantId === '' || $this->clientId === '' || $this->clientSecret === '') {
            throw new \RuntimeException('DefenderSync: tenant ID, client ID and client secret are required.');
        }

        $url = 'https://login.microsoftonline.com/' . rawurlencode($this->tenantId) . '/oauth2/v2.0/token';
        $ch  = curl_init($url);

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => http_build_query([
                'grant_type'    => 'client_credentials',
                'client_id'     => $this->clientId,
                'client_secret' => $this->clientSecret,
                'scope'         => $this->apiUrl . '/.default',
            ]),
            CURLOPT_SSL_VERIFYPEER => $this->sslVerify,
            CURLOPT_SSL_VERIFYHOST => $this->sslVerify ? 2 : 0,
        ]);

        $raw      = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr  = curl_error($ch);
        curl_close($ch);

        if ($curlErr !== '') {
            throw new \RuntimeException("DefenderSync cURL error on token request: {$curlErr}");
        }

        $decoded = json_decode((string) $raw, true);
        if ($httpCode < 200 || $httpCode >= 300 || !is_array($decoded) || empty($decoded['access_token'])) {
            // Entra error payloads carry a readable error_description; never
            // echo the secret.
            $detail = is_array($decoded)
                ? (string) ($decoded['error_description'] ?? $decoded['error'] ?? '')
                : substr((string) $raw, 0, 300);
            throw new \RuntimeException("DefenderSync token request failed (HTTP {$httpCode}): " . $detail);
        }

        $this->token        = (string) $decoded['access_token'];
        $this->tokenExpires = time() + (int) ($decoded['expires_in'] ?? 3600);

        return $this->token;
    }

    /**
     * Generic cURL wrapper.  Throws \RuntimeException on HTTP errors.
     *
     * @param  string      $method   GET | POST
     * @param  string      $path     e.g. /api/machines?$top=1
     * @param  array|null  $body     JSON-encoded request body (POST only)
     * @return array Decoded JSON response body
     */
    private function request(string $method, string $path, ?array $body = null): array
    {
        $url = $this->apiUrl . $path;
        $ch  = curl_init($url);

        $headers = [
            'Accept: application/json',
            'Content-Type: application/json',
            'Authorization: Bearer ' . $this->getToken(),
        ];

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_SSL_VERIFYPEER => $this->sslVerify,
            CURLOPT_SSL_VERIFYHOST => $this->sslVerify ? 2 : 0,
            CURLOPT_HTTPHEADER     => $headers,
        ]);

        match ($method) {
            'POST'   => (function () use ($ch, $body): void {
                curl_setopt($ch, CURLOPT_POST, true);
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body ?? new \stdClass()));
            })(),
            'GET'    => curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'GET'),
            default  => null,
        };

        $raw      = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr  = curl_error($ch);
        curl_close($ch);

        if ($curlErr !== '') {
            throw new \RuntimeException("DefenderSync cURL error on {$method} {$path}: {$curlErr}");
        }

        if ($httpCode < 200 || $httpCode >= 300) {
            throw new \RuntimeException(
                "DefenderSync HTTP {$httpCode} on {$method} {$path}: " . substr((string) $raw, 0, 500)
            );
        }

        $decoded = json_decode((string) $raw, true);
        return is_array($decoded) ? $decoded : [];
    }
}
