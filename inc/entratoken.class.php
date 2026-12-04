<?php

/**
 * Microsoft Entra ID client-credentials token for ONE audience (scope).
 *
 * Since 1.4.0. Used by PluginDefendersyncGraphapi (scope https://graph.microsoft.com/.default) for the AI agent
 * inventory. The Defender for Endpoint client keeps its own copy of this logic (Defenderapi::getToken(), audience
 * <api_url>/.default).
 *
 * KEEP IN STEP WITH Defenderapi::getToken(); Defenderapi is deliberately not refactored in 1.4.0 (it carries the
 * findings sync and must not change in this release). The only differences: the scope comes from the constructor,
 * and the message prefix is $label instead of the literal 'DefenderSync'.
 *
 * The token request goes through the CALLER's PluginDefendersyncResilienthttp instance, so a failing token
 * endpoint counts toward that client's circuit breaker (and only that one: the Graph client has its own instance,
 * separate from the Defender client's).
 *
 * Failures:
 *   - empty tenant / client id / secret  RuntimeException (nothing is sent)
 *   - cURL error                         RuntimeException (counts towards the breaker)
 *   - 4xx except 429 (401 invalid client secret, 400 unknown tenant, ...)
 *                                        PluginDefendersyncPermanentauthexception with Entra's error_description
 *   - 429 / 5xx / 3xx                    RuntimeException
 *   - 2xx without a string access_token  RuntimeException (a proxy page is not a token)
 * A missing API permission (e.g. Graph ThreatHunting.Read.All) does NOT fail the token request: Entra issues the
 * token anyway and the API answers 403 on the call itself.
 *
 * Never logs or echoes the client secret or the token.
 */
final class PluginDefendersyncEntratoken
{
    /** Refresh the cached token when fewer than this many seconds of lifetime remain. */
    private const REFRESH_MARGIN = 300;

    private PluginDefendersyncResilienthttp $http;
    private string $tenantId;
    private string $clientId;
    private string $clientSecret;
    private string $scope;
    private string $label;

    /** Cached OAuth2 bearer token for this instance. */
    private string $token = '';

    /** Unix timestamp at which $token expires. */
    private int $tokenExpires = 0;

    public function __construct(
        PluginDefendersyncResilienthttp $http,
        string $tenantId,
        string $clientId,
        #[\SensitiveParameter] string $clientSecret,
        string $scope,
        string $label = 'DefenderSync Graph'
    ) {
        $this->http         = $http;
        $this->tenantId     = trim($tenantId);
        $this->clientId     = trim($clientId);
        $this->clientSecret = $clientSecret;
        $this->scope        = $scope;
        $this->label        = $label;
    }

    /**
     * Acquire (or reuse) the bearer token via the client-credentials grant. Refreshed when fewer than 5 minutes of
     * lifetime remain, so a long run survives the ~1 h token expiry.
     *
     * The request is a POST but idempotent (a client-credentials grant has no side effect), so it is marked
     * retryable like a GET.
     *
     * @throws PluginDefendersyncPermanentauthexception credentials or tenant rejected (4xx except 429)
     * @throws PluginDefendersyncRunabortedexception    the circuit breaker of the shared HTTP client is open
     * @throws \RuntimeException                         any other failure
     */
    public function token(): string
    {
        if ($this->token !== '' && $this->tokenExpires > time() + self::REFRESH_MARGIN) {
            return $this->token;
        }

        if ($this->tenantId === '' || $this->clientId === '' || $this->clientSecret === '') {
            throw new \RuntimeException($this->label . ': tenant ID, client ID and client secret are required.');
        }

        $url  = 'https://login.microsoftonline.com/' . rawurlencode($this->tenantId) . '/oauth2/v2.0/token';
        $resp = $this->http->request('POST', $url, [
            'headers'       => ['Accept: application/json'],
            'body'          => [
                'grant_type'    => 'client_credentials',
                'client_id'     => $this->clientId,
                'client_secret' => $this->clientSecret,
                'scope'         => $this->scope,
            ],
            'idempotent'    => true,
            'throw_on_auth' => false,
        ]);

        if ($resp->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT) {
            throw new \RuntimeException(
                $this->label . ' cURL error on token request: ' . PluginDefendersyncResilienthttp::scrub($resp->error)
            );
        }

        $decoded = $resp->json();
        if (!$resp->ok()) {
            // Entra error payloads carry a readable error_description; never echo the secret (the helper scrubs
            // what it can, the client secret is never part of an answer).
            $detail = '';
            if ($decoded !== null) {
                $raw = $decoded['error_description'] ?? $decoded['error'] ?? '';
                $detail = self::oneLine(is_scalar($raw) ? (string) $raw : '');
            }
            if ($detail === '') {
                $detail = $resp->snippet();
            }
            $text = $this->label . ' token request failed (HTTP ' . $resp->status . '): ' . $detail;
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
                $this->label . ' token request failed (HTTP ' . $resp->status . '): the answer is not a token response'
                . ' (captive portal or proxy page?)' . ($snippet !== '' ? ': ' . $snippet : '')
            );
        }

        $this->token        = $decoded['access_token'];
        $this->tokenExpires = time() + (int) ($decoded['expires_in'] ?? 3600);

        return $this->token;
    }

    /**
     * Keep the secret and the token out of var_dump() / print_r() of this object.
     *
     * @return array<string,mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'label'     => $this->label,
            'scope'     => $this->scope,
            'tenant_id' => $this->tenantId,
            'client_id' => $this->clientId,
            'has_token' => $this->token !== '',
        ];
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
