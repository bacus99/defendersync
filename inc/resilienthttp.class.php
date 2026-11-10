<?php

/**
 * DefenderSync - fail-fast HTTP client on plain cURL.
 *
 * Copy-and-rename template (template-version 1.2.0) from
 * GLPI-Shared/templates/sync-resilience/. Rule: GLPI-Shared/rules/glpi-sync-resilience.md, part 2.
 * Placeholders and the four classes in this file: README.md in this folder.
 *
 * Why plain cURL: GLPI 11 has Toolbox::callCurl / getGuzzleClient, GLPI 12 removed them, and GLPI 12's
 * Glpi\Toolbox\HttpClient refuses private-network targets. cURL is the only thing valid on both.
 *
 * One instance per run. It holds the consecutive-failure counter of the circuit breaker.
 *
 *   connect timeout        always set, plus a total timeout. The defaults (10 s / 30 s) match NO existing client:
 *                          every plugin passes its own current values (README table); a default in use is logged once
 *   retry                  only idempotent requests (GET/HEAD by default), only 429 and 502/503/504, at most
 *                          max_attempts (default 2) attempts. 429 policy = rate_limit_policy (see the constructor)
 *   401 / 403              permanent and immediate: PermanentAuthException (carries the server's scrubbed
 *                          explanation), never retried
 *   circuit breaker        N consecutive infrastructure failures (cURL error, or 502/503/504 after the retry
 *                          budget) -> one log line, RunAbortedException, and every later call throws at once
 *   proxy                  GLPI's global proxy settings: OPT-IN per plugin (use_glpi_proxy => true), default OFF so
 *                          that adopting this class never changes how an existing install reaches its targets
 *   secrets                never logged: log lines carry method, host and path only; error text is scrubbed
 *
 * The caller owns: ssl_verify semantics, the Authorization header format (headers are passed verbatim,
 * so a raw "Authorization: <token>" works exactly as before), cursors, and what a non-OK answer means.
 *
 * Dual GLPI 11.0.x / 12.x: curl_*, GLPIKey::decrypt, Toolbox::logInFile and $CFG_GLPI (a plain array in 11; in 12 a
 * Glpi\Config\ConfigContainer implementing ArrayAccess, wrapped at the end of src/autoload/CFG_GLPI.php: only
 * isset / ?? / [] are used here, never array_key_exists, (array) casts or array_* functions).
 * Verified against the 12.0.1 source: CFG_GLPI.php declares `$CFG_GLPI = []` (line 46) but re-wraps it with
 * `new ConfigContainer($CFG_GLPI)` at line 618, so "plain array in 12" is wrong.
 * GLPI 12 additionally has per-context $CFG_GLPI['proxy_exclusions'] (Glpi\Toolbox\HttpClient); this helper does
 * not apply it: use use_glpi_proxy / no_proxy instead.
 * No Guzzle, no Toolbox::callCurl.
 * No curl_close(): it is a no-op since PHP 8.0 and deprecated in PHP 8.5; the handle is freed with unset().
 *
 * @license GPL-3.0-or-later
 */



/** Thrown when the circuit breaker trips. The caller must stop the run and NOT advance any cursor. */
final class PluginDefendersyncRunabortedexception extends \RuntimeException
{
}

/**
 * Thrown on HTTP 401/403 (credentials rejected) and when GLPI's proxy credentials cannot be read. Never retried.
 * The message carries the server's own explanation (scrubbed, 300 chars at most), e.g. Entra's error_description.
 * A cron callback and an ajax handler must catch it (it is not "just an item failure").
 */
final class PluginDefendersyncPermanentauthexception extends \RuntimeException
{
}

/** Immutable answer. Check ok() (or kind), never assume a 2xx. json() returns null for a non-JSON body. */
final class PluginDefendersyncResilienthttpresponse
{
    public const KIND_OK           = 'ok';            // 2xx
    public const KIND_RATE_LIMITED = 'rate_limited';  // 429
    public const KIND_TRANSIENT    = 'transient';     // 502, 503, 504
    public const KIND_AUTH         = 'auth';          // 401, 403
    public const KIND_CLIENT       = 'client_error';  // other 4xx
    public const KIND_SERVER       = 'server_error';  // other 5xx
    public const KIND_REDIRECT     = 'redirect';      // 3xx (never followed)
    public const KIND_TRANSPORT    = 'transport';     // cURL error, no usable HTTP answer

    /** @param array<string,string> $headers lower-case names */
    public function __construct(
        public readonly int $status,
        public readonly string $body,
        public readonly array $headers,
        public readonly int $errno,
        public readonly string $error,
        public readonly string $kind,
        public readonly int $attempts
    ) {
    }

    public function ok(): bool
    {
        return $this->kind === self::KIND_OK;
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }

    /** Decoded JSON object/array, or null when the body is empty, not JSON, or a scalar. [] is a real, empty answer. */
    public function json(): ?array
    {
        $t = trim($this->body);
        if ($t === '') {
            return null;
        }
        try {
            $d = json_decode($t, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return null;
        }
        return is_array($d) ? $d : null;
    }

    /** Short, scrubbed, single-line description of a failed answer. Safe for logs, exceptions and DB columns. */
    public function failureMessage(string $context): string
    {
        if ($this->kind === self::KIND_TRANSPORT) {
            return $context . ': cURL error ' . $this->errno . ': ' . PluginDefendersyncResilienthttp::scrub($this->error);
        }
        $snippet = $this->snippet();
        return $context . ': HTTP ' . $this->status . ($snippet !== '' ? ' - ' . $snippet : '');
    }

    /** The first 300 characters of the body, single line, scrubbed ('' when empty). The server's own explanation. */
    public function snippet(): string
    {
        $s = trim((string) preg_replace('/\s+/', ' ', mb_scrub(mb_substr($this->body, 0, 300, 'UTF-8'))));
        return $s === '' ? '' : PluginDefendersyncResilienthttp::scrub($s);
    }

    /** Adoption shim: replaces the old "if status not 2xx throw RuntimeException" blocks. */
    public function throwIfNotOk(string $context): void
    {
        if (!$this->ok()) {
            throw new \RuntimeException($this->failureMessage($context));
        }
    }
}

final class PluginDefendersyncResilienthttp
{
    public const LOG               = 'defendersync';   // Toolbox::logInFile name
    public const CONNECT_TIMEOUT   = 10;                  // seconds
    public const TIMEOUT           = 30;                  // seconds, whole request
    public const MAX_ATTEMPTS      = 2;                   // 1 try + 1 retry, idempotent requests only
    public const RETRY_AFTER_CAP   = 10;                  // never sleep longer; a longer Retry-After means "do not retry"
    public const BREAKER_THRESHOLD = 5;                   // consecutive infrastructure failures

    /** 429 / Retry-After policies, see the constructor. */
    public const RATE_HONOUR = 'honour';
    public const RATE_CLAMP  = 'clamp';
    public const RATE_NONE   = 'none';

    private const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

    /** @var array<string,mixed> */
    private array $cfg;
    private int $consecutive = 0;
    private ?string $reason  = null;

    /**
     * Options (all optional, but see timeouts): label (name in messages), log (log file name), connect_timeout,
     * timeout, max_attempts, retry_after_cap, breaker_threshold, ssl_verify (true|false|null; null = leave libcurl's
     * default, i.e. verify ON), use_glpi_proxy (default FALSE = opt-in), no_proxy (host or .suffix list, only
     * relevant when use_glpi_proxy is true), user_agent, rate_limit_policy, auth_wording.
     *
     * auth_wording (text of the PermanentAuthException on 401/403):
     *   'default'      "<label>: HTTP <code> from <url> - credentials rejected (permanent, not retried): <reason>"
     *   'method_path'  "<label> HTTP <code> on <METHOD> <path>: credentials rejected (permanent, not retried): <reason>"
     *                  for a plugin whose existing log readers and "Test connection" text match "HTTP <code> on
     *                  <METHOD> <path>" (pentesttoolssync). The host and the query string are never in this form.
     * The exception TYPE is the same either way. For per-endpoint decisions (403 permanent on one endpoint, an item
     * failure on another) pass 'throw_on_auth' => false per call and raise the exception yourself.
     *
     * TIMEOUTS: pass the plugin's CURRENT connect_timeout and timeout (README table). The built-in 10 s / 30 s
     * match no existing client (vmwaresync needs 120 s, pentesttoolssync 60 s, snowsync deliberately stays at 20 s to
     * remain under its gateway limit); when neither is passed, one line says so in the log.
     *
     * rate_limit_policy (what a 429, and a Retry-After on a 503, mean; per call too):
     *   'honour' (default)  wait Retry-After, or 2 s x attempt when absent; a value above retry_after_cap means
     *                       "do not retry" (never an unbounded or long sleep).
     *   'clamp'             pentesttoolssync 1.2.1 policy: wait min(Retry-After, retry_after_cap), or retry_after_cap
     *                       when the header is absent or unreadable, then retry (max_attempts 2 = retry once).
     *                       That plugin fixed a real 520-target cron incident this way: it must pass 'clamp'.
     *   'none'              never retry a 429: the plugin owns its rate-limit policy and gets the 429 answer back
     *                       (KIND_RATE_LIMITED, does not feed the breaker).
     * A plugin that documents its own 429 handling passes 'clamp' or 'none'; it must not inherit 'honour' blindly.
     */
    public function __construct(array $options = [])
    {
        $policy = (string) ($options['rate_limit_policy'] ?? self::RATE_HONOUR);
        if (!in_array($policy, [self::RATE_HONOUR, self::RATE_CLAMP, self::RATE_NONE], true)) {
            $policy = self::RATE_HONOUR;
        }
        $this->cfg = [
            'rate_limit_policy' => $policy,
            'label'             => (string) ($options['label'] ?? 'DefenderSync'),
            'log'               => (string) ($options['log'] ?? self::LOG),
            'connect_timeout'   => max(1, min(60, (int) ($options['connect_timeout'] ?? self::CONNECT_TIMEOUT))),
            'timeout'           => max(1, min(900, (int) ($options['timeout'] ?? self::TIMEOUT))),
            'max_attempts'      => max(1, min(4, (int) ($options['max_attempts'] ?? self::MAX_ATTEMPTS))),
            'retry_after_cap'   => max(0, min(60, (int) ($options['retry_after_cap'] ?? self::RETRY_AFTER_CAP))),
            'breaker_threshold' => max(1, min(50, (int) ($options['breaker_threshold'] ?? self::BREAKER_THRESHOLD))),
            'ssl_verify'        => isset($options['ssl_verify']) ? (bool) $options['ssl_verify'] : null,
            'use_glpi_proxy'    => (bool) ($options['use_glpi_proxy'] ?? false),
            'no_proxy'          => array_values(array_filter(array_map('strval', (array) ($options['no_proxy'] ?? [])))),
            'user_agent'        => isset($options['user_agent']) ? (string) $options['user_agent'] : null,
            'auth_wording'      => (($options['auth_wording'] ?? 'default') === 'method_path') ? 'method_path' : 'default',
        ];
        if (!isset($options['timeout']) && !isset($options['connect_timeout'])) {
            $this->log(sprintf(
                '%s: built-in default timeouts in use (%ds connect, %ds total); pass the plugin\'s own values.',
                $this->cfg['label'],
                $this->cfg['connect_timeout'],
                $this->cfg['timeout']
            ));
        }
    }

    public function tripped(): bool
    {
        return $this->reason !== null;
    }

    /** The single line that was logged when the breaker tripped, or ''. Store it as the run's error. */
    public function reason(): string
    {
        return (string) $this->reason;
    }

    public function consecutiveFailures(): int
    {
        return $this->consecutive;
    }

    /**
     * Per-call options: headers (list of "Name: value", passed VERBATIM), bearer (token string), basic ([user, pass]),
     * body (string, or array = form-encoded), json (any value, sent as JSON), idempotent (bool; default GET/HEAD only),
     * max_attempts, timeout, connect_timeout, ssl_verify, use_glpi_proxy, throw_on_auth (default true; pass false to
     * handle 401 yourself, e.g. a token refresh).
     *
     * @throws PluginDefendersyncRunabortedexception   breaker open (this call or an earlier one)
     * @throws PluginDefendersyncPermanentauthexception      HTTP 401/403 (unless throw_on_auth=false), unreadable GLPI proxy password
     * @throws \InvalidArgumentException programmer error: bad method, URL scheme or header
     */
    public function request(string $method, string $url, array $o = []): PluginDefendersyncResilienthttpresponse
    {
        $method = strtoupper($method);
        if (!in_array($method, self::METHODS, true)) {
            throw new \InvalidArgumentException('Unsupported HTTP method.');
        }
        $this->assertUrl($url);
        if ($this->reason !== null) {
            throw new PluginDefendersyncRunabortedexception($this->reason);
        }

        $idempotent  = array_key_exists('idempotent', $o) ? (bool) $o['idempotent'] : in_array($method, ['GET', 'HEAD'], true);
        $maxAttempts = $idempotent ? max(1, min(4, (int) ($o['max_attempts'] ?? $this->cfg['max_attempts']))) : 1;
        $policy      = (string) ($o['rate_limit_policy'] ?? $this->cfg['rate_limit_policy']);

        $attempt = 0;
        while (true) {
            $attempt++;
            $resp = $this->exec($method, $url, $o, $attempt);
            if ($attempt >= $maxAttempts
                || !in_array($resp->kind, [PluginDefendersyncResilienthttpresponse::KIND_RATE_LIMITED, PluginDefendersyncResilienthttpresponse::KIND_TRANSIENT], true)) {
                break;
            }
            $delay = self::retryDelay($resp, $attempt, (int) $this->cfg['retry_after_cap'], $policy);
            if ($delay === null) {
                break;
            }
            $this->log(sprintf('retry %d for %s %s after HTTP %d in %ds', $attempt, $method, self::safeUrl($url), $resp->status, $delay));
            if ($delay > 0) {
                sleep($delay);
            }
        }
        return $this->settle($resp, $url, $o + ['_method' => $method]);
    }

    public function get(string $url, array $o = []): PluginDefendersyncResilienthttpresponse
    {
        return $this->request('GET', $url, $o);
    }

    public function post(string $url, array $o = []): PluginDefendersyncResilienthttpresponse
    {
        return $this->request('POST', $url, $o);
    }

    /** 'transport' (cURL error), 'ok', 'auth', 'rate_limited', 'transient', 'server_error', 'client_error', 'redirect'. */
    public static function classify(int $errno, int $status): string
    {
        if ($errno !== 0) {
            return PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT;
        }
        if ($status >= 200 && $status < 300) {
            return PluginDefendersyncResilienthttpresponse::KIND_OK;
        }
        if ($status === 401 || $status === 403) {
            return PluginDefendersyncResilienthttpresponse::KIND_AUTH;
        }
        if ($status === 429) {
            return PluginDefendersyncResilienthttpresponse::KIND_RATE_LIMITED;
        }
        if ($status === 502 || $status === 503 || $status === 504) {
            return PluginDefendersyncResilienthttpresponse::KIND_TRANSIENT;
        }
        if ($status >= 500) {
            return PluginDefendersyncResilienthttpresponse::KIND_SERVER;
        }
        if ($status >= 400) {
            return PluginDefendersyncResilienthttpresponse::KIND_CLIENT;
        }
        if ($status >= 300) {
            return PluginDefendersyncResilienthttpresponse::KIND_REDIRECT;
        }
        return PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT;   // status 0 or 1xx without a cURL error: unusable
    }

    /**
     * Seconds to sleep before the next attempt, or null = do not retry. $policy: see the constructor. 'none' never
     * retries a 429; 'clamp' (429 only) waits min(Retry-After, $cap), or $cap when the header is absent or unreadable;
     * 'honour' waits Retry-After and returns null when it exceeds $cap.
     */
    public static function retryDelay(
        PluginDefendersyncResilienthttpresponse $r,
        int $attempt,
        int $cap = self::RETRY_AFTER_CAP,
        string $policy = self::RATE_HONOUR
    ): ?int {
        $rate = $r->kind === PluginDefendersyncResilienthttpresponse::KIND_RATE_LIMITED;
        if ($rate && $policy === self::RATE_NONE) {
            return null;
        }
        $delay = null;
        $ra    = $r->header('retry-after');
        if ($ra !== null && $ra !== '') {
            if (ctype_digit($ra)) {
                $delay = (int) $ra;
            } else {
                $t = strtotime($ra);
                if ($t !== false) {
                    $delay = $t - time();
                }
            }
        }
        if ($rate && $policy === self::RATE_CLAMP) {
            return max(0, min($cap, $delay ?? $cap));
        }
        if ($delay === null) {
            $delay = $rate ? 2 * $attempt : $attempt;
        }
        if ($delay > $cap) {
            return null;
        }
        return max(0, $delay);
    }

    /** scheme://host[:port]/path only: no user info, no query string. Safe to log. */
    public static function safeUrl(string $url): string
    {
        $p = parse_url($url);
        if (!is_array($p) || empty($p['host'])) {
            return '[invalid url]';
        }
        return self::scrub(($p['scheme'] ?? 'http') . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '') . ($p['path'] ?? ''));
    }

    /** Best-effort secret redaction for anything that reaches a log, an exception or a column. */
    public static function scrub(string $s): string
    {
        $rules = [
            '#(authorization\s*[:=]\s*)(?:(?:bearer|basic)\s+)?[^\s,;"\']+#i'                                                           => '$1[redacted]',
            '#\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}#i'                                                                              => '$1 [redacted]',
            '#://[^/\s:@]+:[^/\s@]*@#'                                                                                                  => '://[redacted]@',
            '#((?:access_token|refresh_token|client_secret|secret_key|api[_-]?key|token|secret|password|passwd)["\']?\s*[=:]\s*)["\']?[^\s&,;"\'}]+#i' => '$1[redacted]',
        ];
        foreach ($rules as $pattern => $replacement) {
            $r = preg_replace($pattern, $replacement, $s);
            if ($r === null) {
                return '[unprintable]';
            }
            $s = $r;
        }
        return $s;
    }

    // ------------------------------------------------------------------ internals

    /** Breaker bookkeeping and the permanent-auth rule. Runs once per request(), after the retries. */
    private function settle(PluginDefendersyncResilienthttpresponse $r, string $url, array $o): PluginDefendersyncResilienthttpresponse
    {
        if ($r->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT || $r->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSIENT) {
            $this->consecutive++;
            if ($this->consecutive >= (int) $this->cfg['breaker_threshold']) {
                $last = $r->kind === PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT
                    ? 'cURL error ' . $r->errno . ': ' . self::scrub($r->error)
                    : 'HTTP ' . $r->status;
                $this->reason = sprintf(
                    '%s: aborting run after %d consecutive infrastructure failures (cURL errors or 502/503/504; last: %s on %s). No cursor will be advanced.',
                    $this->cfg['label'],
                    $this->consecutive,
                    $last,
                    self::safeUrl($url)
                );
                $this->log($this->reason);
                throw new PluginDefendersyncRunabortedexception($this->reason);
            }
            return $r;
        }
        $this->consecutive = 0;   // the server answered: it is reachable (4xx, 429, 500 do not count)
        if ($r->kind === PluginDefendersyncResilienthttpresponse::KIND_AUTH && ($o['throw_on_auth'] ?? true)) {
            $why = $r->snippet();   // the server's own (scrubbed) reason, e.g. "AADSTS7000222 client secret keys expired"
            if ($this->cfg['auth_wording'] === 'method_path') {
                $path = (string) (parse_url($url, PHP_URL_PATH) ?? '');
                throw new PluginDefendersyncPermanentauthexception(sprintf(
                    '%s HTTP %d on %s %s: credentials rejected (permanent, not retried)%s',
                    $this->cfg['label'],
                    $r->status,
                    strtoupper((string) ($o['_method'] ?? 'GET')),
                    $path !== '' ? $path : '/',
                    $why !== '' ? ': ' . $why : '.'
                ));
            }
            throw new PluginDefendersyncPermanentauthexception(sprintf(
                '%s: HTTP %d from %s - credentials rejected (permanent, not retried)%s',
                $this->cfg['label'],
                $r->status,
                self::safeUrl($url),
                $why !== '' ? ': ' . $why : '.'
            ));
        }
        return $r;
    }

    private function exec(string $method, string $url, array $o, int $attempt): PluginDefendersyncResilienthttpresponse
    {
        $headers = $this->headers($o);
        $body    = null;
        if (array_key_exists('json', $o)) {
            $body = json_encode($o['json'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($body === false) {
                throw new \InvalidArgumentException('Request body is not JSON-encodable.');
            }
            if (preg_grep('/^content-type\s*:/i', $headers) === []) {
                $headers[] = 'Content-Type: application/json';
            }
        } elseif (isset($o['body'])) {
            $body = is_array($o['body']) ? http_build_query($o['body']) : (string) $o['body'];
        }

        $ch = curl_init();
        if ($ch === false) {
            return new PluginDefendersyncResilienthttpresponse(0, '', [], -1, 'curl_init failed', PluginDefendersyncResilienthttpresponse::KIND_TRANSPORT, $attempt);
        }
        $seen = [];
        $opts = [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => max(1, min(60, (int) ($o['connect_timeout'] ?? $this->cfg['connect_timeout']))),
            CURLOPT_TIMEOUT        => max(1, min(900, (int) ($o['timeout'] ?? $this->cfg['timeout']))),
            CURLOPT_NOSIGNAL       => true,
            CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$seen): int {
                $len = strlen($line);
                $pos = strpos($line, ':');
                if ($pos !== false && $pos > 0) {
                    $seen[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
                }
                return $len;
            },
        ];
        if ($headers !== []) {
            $opts[CURLOPT_HTTPHEADER] = $headers;
        }
        if ($this->cfg['user_agent'] !== null) {
            $opts[CURLOPT_USERAGENT] = $this->cfg['user_agent'];
        }
        $ssl = array_key_exists('ssl_verify', $o) && $o['ssl_verify'] !== null ? (bool) $o['ssl_verify'] : $this->cfg['ssl_verify'];
        if ($ssl !== null) {
            $opts[CURLOPT_SSL_VERIFYPEER] = $ssl;
            $opts[CURLOPT_SSL_VERIFYHOST] = $ssl ? 2 : 0;
        }
        if (isset($o['basic']) && is_array($o['basic']) && count($o['basic']) === 2) {
            $opts[CURLOPT_HTTPAUTH] = CURLAUTH_BASIC;
            $opts[CURLOPT_USERPWD]  = (string) $o['basic'][0] . ':' . (string) $o['basic'][1];
        }
        switch ($method) {
            case 'GET':
                $opts[CURLOPT_HTTPGET] = true;
                break;
            case 'HEAD':
                $opts[CURLOPT_NOBODY] = true;
                break;
            case 'POST':
                $opts[CURLOPT_POST]       = true;
                $opts[CURLOPT_POSTFIELDS] = $body ?? '';
                break;
            default:
                $opts[CURLOPT_CUSTOMREQUEST] = $method;
                if ($body !== null) {
                    $opts[CURLOPT_POSTFIELDS] = $body;
                }
        }
        curl_setopt_array($ch, $opts);
        $this->applyProxy($ch, $url, $o);

        $raw    = curl_exec($ch);
        $errno  = curl_errno($ch);
        $error  = $errno !== 0 ? (string) curl_error($ch) : '';
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        unset($ch);

        return new PluginDefendersyncResilienthttpresponse(
            $status,
            is_string($raw) ? $raw : '',
            $seen,
            $errno,
            $error,
            self::classify($errno, $status),
            $attempt
        );
    }

    /** @return list<string> */
    private function headers(array $o): array
    {
        $out = [];
        foreach ((array) ($o['headers'] ?? []) as $h) {
            if (!is_string($h) || $h === '' || strpbrk($h, "\r\n") !== false) {
                throw new \InvalidArgumentException('Invalid HTTP header.');
            }
            $out[] = $h;
        }
        if (isset($o['bearer']) && $o['bearer'] !== '') {
            $t = (string) $o['bearer'];
            if (strpbrk($t, "\r\n") !== false) {
                throw new \InvalidArgumentException('Invalid bearer token.');
            }
            $out[] = 'Authorization: Bearer ' . $t;
        }
        return $out;
    }

    private function assertUrl(string $url): void
    {
        $p = parse_url($url);
        if (!is_array($p) || empty($p['host']) || !in_array(strtolower((string) ($p['scheme'] ?? '')), ['http', 'https'], true)) {
            throw new \InvalidArgumentException('Only absolute http(s) URLs are allowed.');
        }
    }

    /**
     * Mirrors Toolbox::doCallCurl of GLPI 11.0.12 (src/Toolbox.php:1491-1512), except for the credentials (raw
     * CURLOPT_PROXYUSERNAME / PROXYPASSWORD, see below). Only runs when use_glpi_proxy is on (default off).
     */
    private function applyProxy(\CurlHandle $ch, string $url, array $o): void
    {
        global $CFG_GLPI;
        $use  = array_key_exists('use_glpi_proxy', $o) ? (bool) $o['use_glpi_proxy'] : (bool) $this->cfg['use_glpi_proxy'];
        $host = (string) ($CFG_GLPI['proxy_name'] ?? '');
        if (!$use || $host === '' || $this->bypassProxy($url)) {
            return;
        }
        curl_setopt($ch, CURLOPT_PROXY, $host);
        curl_setopt($ch, CURLOPT_PROXYPORT, (int) ($CFG_GLPI['proxy_port'] ?? 0));
        curl_setopt($ch, CURLOPT_PROXYTYPE, CURLPROXY_HTTP);
        $user = (string) ($CFG_GLPI['proxy_user'] ?? '');
        if ($user !== '') {
            $enc  = (string) ($CFG_GLPI['proxy_passwd'] ?? '');            // stored encrypted, NOT decrypted on load
            $pass = $enc === '' ? '' : (string) ((new \GLPIKey())->decrypt($enc) ?? '');
            // GLPIKey::decrypt() returns '' on a wrong key / bad ciphertext, but returns the ENCRYPTED string unchanged
            // when the key file cannot be read (missing or unreadable glpicrypt.key for the cron user): both mean the
            // password is unusable. Without this check the ciphertext would be sent as the proxy password.
            if ($enc !== '' && ($pass === '' || $pass === $enc)) {
                throw new PluginDefendersyncPermanentauthexception('GLPI proxy password could not be decrypted (glpicrypt.key missing, unreadable or changed?). Request not sent.');
            }
            // Raw values on purpose. Core builds CURLOPT_PROXYUSERPWD from rawurlencode()d parts (GLPI 11) or puts them
            // in a proxy URL (GLPI 12), where decoding is correct; whether libcurl URL-decodes PROXYUSERPWD is not
            // confirmable from GLPI's source. PROXYUSERNAME / PROXYPASSWORD take the raw strings, so the question
            // does not arise. TODO-VERIFY once with a proxy password containing @ and : (expect no 407).
            curl_setopt($ch, CURLOPT_PROXYAUTH, CURLAUTH_BASIC);
            curl_setopt($ch, CURLOPT_PROXYUSERNAME, $user);
            curl_setopt($ch, CURLOPT_PROXYPASSWORD, $pass);
        }
        if (stripos($url, 'https://') === 0) {
            curl_setopt($ch, CURLOPT_HTTPPROXYTUNNEL, true);
        }
    }

    /** no_proxy entries ("nexpose.corp" or ".corp"): each matches that host and every subdomain of it. No wildcards, no CIDR. */
    private function bypassProxy(string $url): bool
    {
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        foreach ($this->cfg['no_proxy'] as $pattern) {
            $bare = ltrim(strtolower(trim((string) $pattern)), '.');
            if ($bare !== '' && ($host === $bare || str_ends_with($host, '.' . $bare))) {
                return true;
            }
        }
        return false;
    }

    private function log(string $message): void
    {
        try {
            \Toolbox::logInFile((string) $this->cfg['log'], '[http] ' . $message . "\n", true);
        } catch (\Throwable $e) {
            // logging must never break the run
        }
    }
}
