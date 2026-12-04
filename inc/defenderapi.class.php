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
 *
 * Transport (since 1.3.0): PluginDefendersyncResilienthttp (copy of the
 * GLPI-Shared sync-resilience template, do not edit it here) replaces the two
 * former hand-written cURL blocks (token request, API request). What it gives
 * this client:
 *   - Timeouts: 30 s total (unchanged) and a 10 s connect timeout (new: none
 *     was set before, libcurl's own default is 300 s), CONNECT_TIMEOUT / TIMEOUT.
 *   - 429 / 502 / 503 / 504: ONE retry for GET (and for the token request,
 *     which is idempotent), waiting Retry-After up to 10 s (default policy
 *     'honour': a longer Retry-After means "do not retry"). The plugin had no
 *     429 handling before. The offboard POST is never retried.
 *   - Circuit breaker: five consecutive infrastructure failures (cURL error or
 *     502/503/504 after the retry) throw PluginDefendersyncRunabortedexception
 *     and every later call of this instance throws at once. One instance per
 *     run (see PluginDefendersyncSync::buildApi()).
 *   - 401: PluginDefendersyncPermanentauthexception (never retried). 403 is
 *     permanent on the list endpoints (hostname search, Test connection,
 *     offboard: the app lacks Machine.Read.All / Machine.Offboard) and an item
 *     failure (plain RuntimeException) on the per-machine endpoints, where it
 *     means "not allowed on this one machine". The token endpoint: a 4xx
 *     (401 invalid client secret, 400 unknown tenant / bad request) is
 *     permanent too and keeps Entra's own error_description.
 *   - A 2xx that is not the expected JSON (captive portal, proxy page, empty
 *     body, missing "value" list) is a FAILURE on every read endpoint, never an
 *     empty list: the sync turns lists into "this finding is gone".
 *     A truncated list (page cap reached, or an @odata.nextLink on another
 *     host) is a failure too. The offboard POST is the exception: any 2xx is
 *     success without a body check, a 404 means "already gone".
 * Every request goes out with throw_on_auth => false and fail() raises the
 * exception itself, so the message text keeps the pre-1.3.0 shape:
 *   "DefenderSync HTTP <code> on <METHOD> <path>: <scrubbed snippet>"
 *   "DefenderSync cURL error on <METHOD> <path>: <error>"
 *   "DefenderSync token request failed (HTTP <code>): <error_description>"
 * (the query string is no longer part of <path>, the snippet is 300 scrubbed
 * characters instead of 500 raw ones). GLPI's global proxy is NOT used (opt-in,
 * left off).
 */
class PluginDefendersyncDefenderapi
{
    /** Connect timeout in seconds (new in 1.3.0; none was set before). */
    public const CONNECT_TIMEOUT = 10;

    /** Total request timeout in seconds (unchanged since before 1.3.0, token request and API requests alike). */
    public const TIMEOUT = 30;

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

    private PluginDefendersyncResilienthttp $http;

    /**
     * @param array<string,mixed> $httpOptions Overrides for the HTTP client, e.g. ['max_attempts' => 1] for
     *                                         interactive calls ("Sync now", Test connection, review approval).
     */
    public function __construct(
        string $apiUrl,
        string $tenantId,
        string $clientId,
        string $clientSecret,
        bool $sslVerify = true,
        array $httpOptions = []
    ) {
        $this->apiUrl       = rtrim($apiUrl, '/') !== '' ? rtrim($apiUrl, '/') : 'https://api.securitycenter.microsoft.com';
        $this->tenantId     = trim($tenantId);
        $this->clientId     = trim($clientId);
        $this->clientSecret = $clientSecret;
        $this->sslVerify    = $sslVerify;

        $this->http = new PluginDefendersyncResilienthttp($httpOptions + [
            'label'           => 'DefenderSync',
            'ssl_verify'      => $this->sslVerify,
            'connect_timeout' => self::CONNECT_TIMEOUT,
            'timeout'         => self::TIMEOUT,
        ]);
    }

    /**
     * True once the circuit breaker has tripped (5 consecutive infrastructure
     * failures): the run is over and no sweep may act on what it read.
     */
    public function tripped(): bool
    {
        return $this->http->tripped();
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
     * An empty array is a real answer ("Defender has no such machine"): an
     * answer that is not the expected {"value": [...]} JSON, or a truncated
     * paged list, throws instead.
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
        $machines = $this->requestAllPages('/api/machines?$filter=' . rawurlencode($filter), false);

        $matched = [];
        foreach ($machines as $machine) {
            if (!is_array($machine) || empty($machine['id'])) {
                // A machine entry with no usable id is a malformed answer, not "no
                // such machine": skipping it would make a non-empty answer read as
                // "not found" and the caller would write an unmatched placeholder
                // (deleting the item's real machine rows).
                throw new \RuntimeException(self::unexpected('GET', '/api/machines', 'a returned machine has no usable id'));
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
     *
     * @throws \RuntimeException when the answer is not a machine object (it used to come back as an empty array);
     *                           a 403 here is an item failure, a 401 is permanent.
     */
    public function getMachine(string $machineId): array
    {
        $path = '/api/machines/' . rawurlencode($machineId);
        $json = $this->getJson($path, true);
        if (empty($json['id'])) {
            throw new \RuntimeException(self::unexpected('GET', $path, 'the body is not a machine object (no id)'));
        }
        return $json;
    }

    /**
     * Retrieve the vulnerability findings on a Defender machine.
     *
     * Unlike Nexpose, each item here is the FULL vulnerability entity:
     * {id (CVE), name, description, severity, cvssV3, publishedOn,
     * publicExploit, exploitVerified, ...} — no per-vuln enrichment needed.
     *
     * A complete list or an exception: the caller flips every finding NOT in
     * this list to "remediated", so a wrong or truncated answer must never
     * come back as a (shorter) list.
     */
    public function getMachineVulnerabilities(string $machineId): array
    {
        return $this->requestAllPages('/api/machines/' . rawurlencode($machineId) . '/vulnerabilities', true);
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
     * must treat a failure here as non-fatal — evidence is optional. A 403
     * (permission missing) is therefore an ordinary failure here, not a
     * permanent auth failure; a 401, an open breaker or a truncated list
     * still throw the run-level exceptions.
     */
    public function getMachineVulnerabilityEvidence(string $machineId): array
    {
        $filter = "machineId eq '" . self::escapeODataString($machineId) . "'";
        return $this->requestAllPages(
            '/api/vulnerabilities/machinesVulnerabilities?$filter=' . rawurlencode($filter),
            true
        );
    }

    /**
     * Offboard a machine from Defender for Endpoint — the destructive analogue
     * of Nexpose's asset delete (the API has no hard delete).
     *
     * A mutating call: never retried, any 2xx is success WITHOUT a body check
     * (the action entity is not needed), and a 404 means "already gone" and
     * counts as success. Any other refusal throws (a 401/403 as a permanent
     * auth failure: the app lacks Machine.Offboard).
     *
     * @param  string $machineId
     * @param  string $comment   Audit comment recorded on the machine action.
     * @return bool True on HTTP 2xx, or on 404 (the machine is already gone).
     */
    public function offboardMachine(string $machineId, string $comment = 'Offboarded by GLPI DefenderSync'): bool
    {
        $path = '/api/machines/' . rawurlencode($machineId) . '/offboard';
        $resp = $this->send('POST', $path, ['Comment' => $comment]);
        if (!$resp->ok() && $resp->status !== 404) {
            $this->fail($resp, 'POST', $path, false);
        }
        return true;
    }

    /**
     * Validate that the Defender API can be reached with the configured
     * credentials: acquires a token and performs a lightweight machines query
     * whose answer must be the expected {"value": [...]} JSON.
     */
    public function validateAccess(): void
    {
        $this->getListPage('/api/machines?$top=1', false);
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
     * response. A page that is not the collection envelope, a nextLink on
     * another host and the page cap are FAILURES (a truncated list would make
     * the caller treat the missing tail as gone).
     *
     * @param  bool $perItem true on the per-machine endpoints, where a 403 is an item failure.
     * @return array<int,mixed> All items across pages.
     */
    private function requestAllPages(string $path, bool $perItem): array
    {
        $pageCap = 200;   // Safety stop against a runaway loop.
        $all     = [];
        $pages   = 0;
        $first   = $path;

        do {
            $response = $this->getListPage($path, $perItem);
            foreach ($response['value'] as $item) {
                $all[] = $item;
            }

            $next = (string) ($response['@odata.nextLink'] ?? '');
            $path = '';
            if ($next !== '') {
                // nextLink is absolute; keep only the path+query for send().
                // The remainder after the API URL must start at a path or query
                // boundary: "https://api.example.com.evil.net/x" starts with
                // "https://api.example.com" but is another host, and the bearer
                // token must never go there.
                if (str_starts_with($next, $this->apiUrl)
                    && in_array(substr($next, strlen($this->apiUrl), 1), ['/', '?'], true)) {
                    $path = substr($next, strlen($this->apiUrl));
                } elseif (str_starts_with($next, '/')) {
                    $path = $next;
                } else {
                    throw new \RuntimeException(self::unexpected(
                        'GET',
                        $first,
                        'list truncated: @odata.nextLink points to another host than the configured API URL'
                    ));
                }
            }
            $pages++;
        } while ($path !== '' && $pages < $pageCap);

        if ($path !== '') {
            throw new \RuntimeException(self::unexpected('GET', $first, 'list truncated: page cap of ' . $pageCap . ' reached'));
        }

        return $all;
    }

    /**
     * GET one page of a collection: the JSON object with a "value" list, or an exception.
     *
     * @return array<string,mixed>
     */
    private function getListPage(string $path, bool $perItem): array
    {
        $json = $this->getJson($path, $perItem);
        if (!isset($json['value']) || !is_array($json['value']) || !array_is_list($json['value'])) {
            throw new \RuntimeException(self::unexpected('GET', $path, 'the body has no "value" list'));
        }
        // A non-empty list must hold objects (decoded to arrays): a list of
        // scalars is not a collection page, and every caller reads its items as arrays.
        foreach ($json['value'] as $element) {
            if (!is_array($element)) {
                throw new \RuntimeException(self::unexpected('GET', $path, 'the "value" list holds a non-object element'));
            }
        }
        return $json;
    }

    /**
     * GET a JSON answer. A non-2xx goes to fail(); a 2xx whose body is not a
     * JSON object/array (empty body, HTML from a proxy or captive portal) is a
     * failure, NEVER an empty answer.
     *
     * @return array<string,mixed>
     */
    private function getJson(string $path, bool $perItem): array
    {
        $resp = $this->send('GET', $path);
        if (!$resp->ok()) {
            $this->fail($resp, 'GET', $path, $perItem);
        }
        $json = $resp->json();
        if ($json === null) {
            $snippet = $resp->snippet();
            throw new \RuntimeException(self::unexpected(
                'GET',
                $path,
                'HTTP ' . $resp->status . ' but the body is not JSON (captive portal or proxy page?)'
                . ($snippet !== '' ? ': ' . $snippet : '')
            ));
        }
        return $json;
    }

    /** "DefenderSync unexpected answer on <METHOD> <path>: <why>" (no query string). */
    private static function unexpected(string $method, string $path, string $why): string
    {
        return 'DefenderSync unexpected answer on ' . $method . ' ' . self::bare($path) . ': ' . $why;
    }

    /** The path without its query string (the query carries hostnames and OData filters, not secrets, but is noise in a log line). */
    private static function bare(string $path): string
    {
        return explode('?', $path, 2)[0];
    }

    /**
     * Collapse a server explanation to one scrubbed line of at most $max chars.
     */
    private static function oneLine(string $text, int $max = 300): string
    {
        $text = trim((string) preg_replace('/\s+/', ' ', mb_scrub($text)));
        $text = PluginDefendersyncResilienthttp::scrub($text);
        return mb_strlen($text, 'UTF-8') > $max ? mb_substr($text, 0, $max, 'UTF-8') . '...' : $text;
    }

    /**
     * Acquire (or reuse) the OAuth2 bearer token via the client-credentials
     * grant. Refreshed when fewer than 5 minutes of lifetime remain, so long
     * cron passes over a large fleet survive the ~1h token expiry.
     *
     * The request is a POST but idempotent (a client-credentials grant has no
     * side effect), so it is marked retryable like a GET. Failures:
     *   - cURL error                  RuntimeException (counts towards the breaker)
     *   - 4xx (401 invalid client secret, 400 unknown tenant, ...)
     *                                 PluginDefendersyncPermanentauthexception with Entra's error_description
     *   - 429 / 5xx / 3xx             RuntimeException
     *   - 2xx without an access_token RuntimeException (a proxy page is not a token)
     */
    private function getToken(): string
    {
        if ($this->token !== '' && $this->tokenExpires > time() + 300) {
            return $this->token;
        }

        if ($this->tenantId === '' || $this->clientId === '' || $this->clientSecret === '') {
            throw new \RuntimeException('DefenderSync: tenant ID, client ID and client secret are required.');
        }

        $url  = 'https://login.microsoftonline.com/' . rawurlencode($this->tenantId) . '/oauth2/v2.0/token';
        $resp = $this->http->request('POST', $url, [
            'headers'       => ['Accept: application/json'],
            'body'          => [
                'grant_type'    => 'client_credentials',
                'client_id'     => $this->clientId,
                'client_secret' => $this->clientSecret,
                'scope'         => $this->apiUrl . '/.default',
            ],
            'idempotent'    => true,
            'throw_on_auth' => false,
        ]);

        if ($resp->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT) {
            throw new \RuntimeException(
                'DefenderSync cURL error on token request: ' . PluginDefendersyncResilienthttp::scrub($resp->error)
            );
        }

        $decoded = $resp->json();
        if (!$resp->ok()) {
            // Entra error payloads carry a readable error_description; never
            // echo the secret (the helper scrubs what it can, the client
            // secret is never part of an answer).
            $detail = $decoded !== null
                ? self::oneLine((string) ($decoded['error_description'] ?? $decoded['error'] ?? ''))
                : '';
            if ($detail === '') {
                $detail = $resp->snippet();
            }
            $text = 'DefenderSync token request failed (HTTP ' . $resp->status . '): ' . $detail;
            if ($resp->status >= 400 && $resp->status < 500 && $resp->status !== 429) {
                throw new PluginDefendersyncPermanentauthexception(
                    $text . ' (credentials or tenant rejected, permanent, not retried)'
                );
            }
            throw new \RuntimeException($text);
        }

        if ($decoded === null || empty($decoded['access_token']) || !is_string($decoded['access_token'])) {
            $snippet = $resp->snippet();
            throw new \RuntimeException(
                'DefenderSync token request failed (HTTP ' . $resp->status . '): the answer is not a token response'
                . ' (captive portal or proxy page?)' . ($snippet !== '' ? ': ' . $snippet : '')
            );
        }

        $this->token        = $decoded['access_token'];
        $this->tokenExpires = time() + (int) ($decoded['expires_in'] ?? 3600);

        return $this->token;
    }

    /**
     * One authenticated API request through the resilient client. A 401/403 is
     * always handed back (throw_on_auth => false) to fail(), which decides per
     * endpoint whether a 403 is permanent or an item failure. Other permanent
     * causes (an unreadable GLPI proxy password) still come out of the helper.
     *
     * @param  array<string,mixed>|null $body JSON body (POST only)
     * @throws PluginDefendersyncRunabortedexception breaker open
     */
    private function send(string $method, string $path, ?array $body = null): PluginDefendersyncResilienthttpresponse
    {
        $o = [
            'headers'       => ['Accept: application/json'],
            'bearer'        => $this->getToken(),
            'throw_on_auth' => false,
        ];
        if ($method === 'POST') {
            $o['json'] = $body ?? new \stdClass();
        }

        return $this->http->request($method, $this->apiUrl . $path, $o);
    }

    /**
     * Turn a non-2xx answer into the exception callers have always seen.
     *
     * @param bool $perItem true on the per-machine endpoints: a 403 there means "not allowed on this one
     *        machine" and is an ordinary item failure. False on the list endpoints, Test connection and the
     *        offboard POST, where a 403 is as permanent as a 401 (the app lacks a permission).
     */
    private function fail(PluginDefendersyncResilienthttpresponse $resp, string $method, string $path, bool $perItem): never
    {
        $path = self::bare($path);

        if ($resp->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT) {
            throw new \RuntimeException(
                "DefenderSync cURL error on {$method} {$path}: " . PluginDefendersyncResilienthttp::scrub($resp->error)
            );
        }

        $snippet = $resp->snippet();

        if ($resp->kind === PluginDefendersyncResilienthttpresponse::KIND_AUTH
            && ($resp->status === 401 || (!$perItem && $resp->status === 403))) {
            throw new PluginDefendersyncPermanentauthexception(
                "DefenderSync HTTP {$resp->status} on {$method} {$path}: credentials rejected (permanent, not retried)"
                . ($snippet !== '' ? ': ' . $snippet : '.')
            );
        }

        if ($resp->status === 429) {
            $retryAfter = (string) $resp->header('retry-after');
            throw new \RuntimeException(
                "DefenderSync rate limited (HTTP 429) on {$method} {$path}"
                . ($retryAfter !== '' ? '; retry after ' . PluginDefendersyncResilienthttp::scrub($retryAfter) . 's' : '')
                . ($resp->attempts > 1 ? ' (already retried once)' : '')
            );
        }

        throw new \RuntimeException(
            "DefenderSync HTTP {$resp->status} on {$method} {$path}" . ($snippet !== '' ? ': ' . $snippet : '')
        );
    }
}
