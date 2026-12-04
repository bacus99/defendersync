<?php

/**
 * Microsoft Graph advanced hunting client (since 1.4.0, AI agent inventory).
 *
 *   POST https://graph.microsoft.com/v1.0/security/runHuntingQuery   body {"Query": "<kql>"}
 *
 * Commercial cloud only. Authentication: OAuth2 client credentials on the SAME Entra app registration as the
 * Defender for Endpoint client, but a different audience (scope https://graph.microsoft.com/.default), held by its
 * own PluginDefendersyncEntratoken. The app needs the Microsoft Graph APPLICATION permission
 * ThreatHunting.Read.All with admin consent (read access to every advanced hunting table). A missing permission
 * does not fail the token request: it shows up as HTTP 403 on the query, which is permanent here (the query is
 * population-wide, there is no "not allowed on this one item").
 *
 * No Timespan key is sent: the KQL bounds every table itself and the service default is 30 days anyway.
 * The legacy advanced hunting APIs (api.security.microsoft.com .../advancedqueries/run, /advancedhunting/run) are
 * not used: they stop returning data on 2027-02-01.
 *
 * Transport: its OWN PluginDefendersyncResilienthttp instance (template copy, do not edit it here), so its circuit
 * breaker is separate from the findings sync's Defender client. Connect 10 s / total 200 s (Graph stops a query at
 * 3 minutes server side), one retry on 429 / 502 / 503 / 504 under the 'honour' policy (10 s Retry-After cap; the
 * query is read-only, so the POST is marked idempotent), no GLPI proxy. Only cURL errors and 502/503/504 feed the
 * breaker (helper rule); 4xx, 429 and 500 do not.
 *
 * Answers: a 2xx that is not the expected {"schema": [...], "results": [...]} JSON, a paged answer
 * (@odata.nextLink) and an answer at the service row cap are FAILURES, never a (shorter) list: the caller turns a
 * missing agent into "absent". Every row key and schema name is lower-cased; a key collision after lower-casing is
 * a malformed answer.
 *
 * Never logs or puts in a message: the KQL text, the request or response body, any row, the token or the secret.
 * Error text carries only the scrubbed, single-line Graph error message (or the scrubbed body snippet).
 */
final class PluginDefendersyncGraphapi
{
    public const GRAPH_BASE      = 'https://graph.microsoft.com';
    public const HUNT_PATH       = '/v1.0/security/runHuntingQuery';
    public const SCOPE           = 'https://graph.microsoft.com/.default';
    public const CONNECT_TIMEOUT = 10;
    public const TIMEOUT         = 200;     // Graph stops a query at 3 min server side
    public const HARD_ROW_CAP    = 100000;

    /** AgentsInfo columns the agent sync reads (besides the Name / AgentName display column), lower-cased. */
    private const REQUIRED_COLUMNS = ['agentid', 'platform', 'lifecyclestatus', 'rawagentinfo', 'mcpservers', 'timestamp'];

    private PluginDefendersyncResilienthttp $http;
    private PluginDefendersyncEntratoken $auth;

    /**
     * @param array<string,mixed> $httpOptions Overrides for the HTTP client, e.g. ['max_attempts' => 1, 'timeout' => 60]
     *                                         for the interactive "Test AI agent access" button.
     */
    public function __construct(
        string $tenantId,
        string $clientId,
        #[\SensitiveParameter] string $clientSecret,
        bool $sslVerify = true,
        array $httpOptions = []
    ) {
        $this->http = new PluginDefendersyncResilienthttp($httpOptions + [
            'label'           => 'DefenderSync Graph',
            'ssl_verify'      => $sslVerify,
            'connect_timeout' => self::CONNECT_TIMEOUT,
            'timeout'         => self::TIMEOUT,
        ]);
        $this->auth = new PluginDefendersyncEntratoken(
            $this->http,
            $tenantId,
            $clientId,
            $clientSecret,
            self::SCOPE,
            'DefenderSync Graph'
        );
    }

    /**
     * True once the circuit breaker has tripped (5 consecutive infrastructure failures): the run is over and no
     * sweep may act on what it read.
     */
    public function tripped(): bool
    {
        return $this->http->tripped();
    }

    /**
     * Run one advanced hunting query and return its schema and rows, both with lower-cased names.
     *
     * A complete answer or an exception: never a truncated or "best effort" list.
     *
     * @return array{schema: list<string>, rows: list<array<string,mixed>>}  schema names and row keys lower-cased
     *
     * @throws PluginDefendersyncPermanentauthexception 401 / 403 on the query, or the token request rejected
     * @throws PluginDefendersyncRunabortedexception    circuit breaker open
     * @throws \RuntimeException                         any other failure (message scrubbed, never the KQL)
     */
    public function runHuntingQuery(string $kql): array
    {
        $resp = $this->http->request('POST', self::GRAPH_BASE . self::HUNT_PATH, [
            'headers'       => ['Accept: application/json'],
            'bearer'        => $this->auth->token(),
            'json'          => ['Query' => $kql],
            'idempotent'    => true,
            'throw_on_auth' => false,
        ]);

        if (!$resp->ok()) {
            $this->fail($resp);
        }

        $json = $resp->json();
        if ($json === null) {
            $snippet = $resp->snippet();
            throw new \RuntimeException(self::unexpected(
                'HTTP ' . $resp->status . ' but the body is not JSON (captive portal or proxy page?)'
                . ($snippet !== '' ? ': ' . $snippet : '')
            ));
        }

        // results: a list of row objects (decoded to string-keyed arrays).
        $res = $json['results'] ?? $json['Results'] ?? null;
        if (!is_array($res) || !array_is_list($res)) {
            throw new \RuntimeException(self::unexpected('the body has no "results" list'));
        }
        foreach ($res as $row) {
            // A row is a JSON object. A non-empty JSON list is not a row ({} decodes to [] and is let through:
            // a row without columns is the caller's malformed row, not a transport error).
            if (!is_array($row) || ($row !== [] && array_is_list($row))) {
                throw new \RuntimeException(self::unexpected('the "results" list holds a non-object row'));
            }
        }

        // schema: a list of {name|Name, type|Type} objects.
        $sch = $json['schema'] ?? $json['Schema'] ?? null;
        if (!is_array($sch) || !array_is_list($sch)) {
            throw new \RuntimeException(self::unexpected('the body has no "schema" list'));
        }
        $names = [];
        foreach ($sch as $column) {
            $name = is_array($column) ? ($column['name'] ?? $column['Name'] ?? null) : null;
            if (!is_string($name) || $name === '') {
                throw new \RuntimeException(self::unexpected('the body has no "schema" list'));
            }
            $names[] = mb_strtolower($name, 'UTF-8');
        }

        if (isset($json['@odata.nextLink'])) {
            throw new \RuntimeException(self::unexpected('list truncated: unexpected @odata.nextLink'));
        }
        if (count($res) >= self::HARD_ROW_CAP) {
            throw new \RuntimeException(self::unexpected('list truncated: service row cap reached'));
        }

        $rows = [];
        foreach ($res as $row) {
            $lower = array_change_key_case($row, CASE_LOWER);
            if (count($lower) !== count($row)) {
                throw new \RuntimeException(self::unexpected('row key collision after lower-casing'));
            }
            $rows[] = $lower;
        }

        return ['schema' => $names, 'rows' => $rows];
    }

    /**
     * "Test AI agent access": proves the token, the ThreatHunting.Read.All permission, the AgentsInfo table and
     * the columns the sync reads, and counts the local agent installs of the last 30 days. Nothing is written.
     *
     * @return array{name_column: string, local_agents: int}
     *
     * @throws PluginDefendersyncPermanentauthexception credentials rejected or the Graph permission missing
     * @throws \RuntimeException                         table missing, schema changed, or any other failure
     */
    public function validateAccess(): array
    {
        $first = $this->runHuntingQuery('AgentsInfo | take 1');
        $names = $first['schema'];

        if ($names === []) {
            throw new \RuntimeException(
                'DefenderSync Graph: AgentsInfo answered without a schema, its columns cannot be checked (schema changed?)'
            );
        }

        if (in_array('name', $names, true)) {
            $nameColumn = 'Name';
        } elseif (in_array('agentname', $names, true)) {
            $nameColumn = 'AgentName';
        } else {
            throw new \RuntimeException(
                'DefenderSync Graph: AgentsInfo has neither a Name nor an AgentName column (schema changed)'
            );
        }

        $missing = array_values(array_diff(self::REQUIRED_COLUMNS, $names));
        if ($missing !== []) {
            throw new \RuntimeException(
                'DefenderSync Graph: AgentsInfo schema changed: missing ' . implode(', ', $missing)
            );
        }

        $second = $this->runHuntingQuery(
            'AgentsInfo | where Timestamp > ago(30d) | where Platform =~ "LocalAgents"'
            . ' | summarize Installs = dcount(tostring(AgentId))'
        );
        $value       = $second['rows'][0]['installs'] ?? null;
        $localAgents = is_numeric($value) ? (int) $value : -1;
        if ($localAgents < 0) {
            throw new \RuntimeException(self::unexpected('the install count query returned no usable count'));
        }

        return ['name_column' => $nameColumn, 'local_agents' => $localAgents];
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /**
     * Turn a non-2xx answer into an exception. The path in messages is always "POST /v1.0/security/runHuntingQuery";
     * the KQL is never part of a message.
     */
    private function fail(PluginDefendersyncResilienthttpresponse $r): never
    {
        $where = 'POST ' . self::HUNT_PATH;

        if ($r->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT) {
            throw new \RuntimeException(
                'DefenderSync Graph cURL error on ' . $where . ': ' . PluginDefendersyncResilienthttp::scrub($r->error)
            );
        }

        // Graph error envelope: {"error": {"code": "...", "message": "..."}}.
        $msg  = '';
        $json = $r->json();
        if ($json !== null && isset($json['error'])) {
            $error = $json['error'];
            $raw   = is_array($error) ? ($error['message'] ?? null) : $error;
            if (is_scalar($raw)) {
                $msg = self::oneLine((string) $raw);
            }
        }
        if ($msg === '') {
            $msg = $r->snippet();
        }
        $tail = $msg !== '' ? ': ' . $msg : '.';

        if ($r->status === 401) {
            throw new PluginDefendersyncPermanentauthexception(
                'DefenderSync Graph HTTP 401 on ' . $where . ': token rejected (permanent, not retried)' . $tail
            );
        }

        if ($r->status === 403) {
            // Always permanent: the query is population-wide, there is no "not allowed on this one item".
            throw new PluginDefendersyncPermanentauthexception(
                'DefenderSync Graph HTTP 403 on ' . $where . ': the app registration lacks the Microsoft Graph'
                . ' application permission ThreatHunting.Read.All or its admin consent (permanent, not retried)' . $tail
            );
        }

        if ($r->status === 429) {
            $retryAfter = (string) $r->header('retry-after');
            $quota      = $msg !== '' && preg_match('/processing resources|CPU|quota/i', $msg) === 1;
            throw new \RuntimeException(
                'DefenderSync Graph rate limited (HTTP 429) on ' . $where
                . ($retryAfter !== '' ? '; retry after ' . PluginDefendersyncResilienthttp::scrub($retryAfter) . 's' : '')
                . ($r->attempts > 1 ? ' (already retried once)' : '')
                . $tail
                . ($quota ? ' (tenant hunting CPU quota reached; the next scheduled run retries)' : '')
            );
        }

        if ($r->status === 400
            && $msg !== ''
            && preg_match('/AgentsInfo/i', $msg) === 1
            && preg_match('/resolve|recognition|not found|does not exist/i', $msg) === 1) {
            throw new \RuntimeException(
                'DefenderSync Graph: AgentsInfo table not available on this tenant (Defender for Endpoint Plan 2 and'
                . ' local AI agent discovery required, or the schema changed): ' . $msg
            );
        }

        throw new \RuntimeException('DefenderSync Graph HTTP ' . $r->status . ' on ' . $where . $tail);
    }

    /** "DefenderSync Graph unexpected answer on POST /v1.0/security/runHuntingQuery: <why>". */
    private static function unexpected(string $why): string
    {
        return 'DefenderSync Graph unexpected answer on POST ' . self::HUNT_PATH . ': ' . $why;
    }

    /**
     * Collapse a server explanation to one scrubbed line of at most $max chars (copy of Defenderapi::oneLine()).
     */
    private static function oneLine(string $text, int $max = 300): string
    {
        $text = trim((string) preg_replace('/\s+/', ' ', mb_scrub($text)));
        $text = PluginDefendersyncResilienthttp::scrub($text);
        return mb_strlen($text, 'UTF-8') > $max ? mb_substr($text, 0, $max, 'UTF-8') . '...' : $text;
    }
}
