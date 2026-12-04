<?php

/**
 * Secret scrubbing for the AI agent inventory (since 1.4.0).
 *
 * Pure functions: no DB, no logging, no state. Everything an agent row or an MCP server row stores goes through
 * here first:
 *   text()           any display field (name, vendor, account, device, ...): one clean line, capped
 *   scrubCommand()   a local MCP server launch command (localMcps[].commandName): credentials removed
 *   scrubEndpoint()  a remote MCP server endpoint (McpServers[].endpoint): scheme://host[:port]/path only
 *   tri()            a Defender boolean in any of its spellings, or null when unknown
 *
 * Redaction levels: 0 nothing removed, 1 a token-like value removed (entropy rule, or a URL query without a
 * credential), 2 a credential pattern removed (secret-looking flag or variable name, known token shape, URL user
 * info, credential query key). A level-2 MCP row is itself a finding (a credential in clear in a launch config).
 *
 * FAIL-CLOSED: a regular expression failure (backtrack limit, bad UTF-8, ...) or any other error never lets the
 * raw text through. text() then returns '', scrubCommand() / scrubEndpoint() return '[withheld: unparseable]' with
 * redaction 2. The raw value is never stored, hashed or logged by this class or because of it.
 *
 * A change to these rules changes the scrubbed text and therefore the MCP row key (sha1 over scrubbed text): one
 * night of "removed" + "new" MCP rows after an upgrade that touches this file.
 */
final class PluginDefendersyncSecretscrub
{
    /** What replaces a removed secret. */
    public const MARK = '[REDACTED]';

    /** What a command or endpoint becomes when it cannot be scrubbed safely. */
    public const WITHHELD = '[withheld: unparseable]';

    /** The KQL cuts commandName / endpoint at this many characters; a value this long was probably cut. */
    public const SOURCE_CUT = 1024;

    private const ELLIPSIS  = "\u{2026}";
    private const TRUNCATED = "\u{2026}[truncated]";

    /** Tab, line feed, vertical tab, form feed, carriage return, NEL, line and paragraph separators: become a space. */
    private const WS_CONTROL_RE = '/[\x{0009}-\x{000D}\x{0085}\x{2028}\x{2029}]/u';

    /**
     * Removed: C0 / C1 controls, the bidi controls of Trojan Source (LRM, RLM, ALM, LRE, RLE, PDF, LRO, RLO, LRI,
     * RLI, FSI, PDI) and the zero-width characters that could split a token past the detectors (ZWSP, ZWNJ, ZWJ,
     * word joiner, BOM).
     */
    private const INVISIBLE_RE = '/[\x{0000}-\x{001F}\x{007F}-\x{009F}\x{061C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}\x{FEFF}]/u';

    /** Secret-looking names (flag, variable, header, query key), on the lower-cased, camelCase-split name. */
    private const KEY_RE = '/(^|[_.\-])(api[_\-]?key|apikey|key|token|access[_\-]?token|refresh[_\-]?token|secret|client[_\-]?secret|password|passwd|pwd|pass|pat|auth|authorization|bearer|credentials?|access[_\-]?key|private[_\-]?key|session|cookie|sig|signature|connection[_\-]?string|conn[_\-]?str)($|[_.\-])/i';

    /**
     * Known credential shapes. The look-behind keeps "sk-" and friends from matching inside an ordinary word
     * ("disk-cache-..."). The PEM rule runs to the end of the text.
     */
    private const TOKEN_RE = '~(?<![A-Za-z0-9])(?:'
        . 'sk-[A-Za-z0-9_\-]{16,}'
        . '|gh[pousr]_[A-Za-z0-9]{20,}'
        . '|github_pat_[A-Za-z0-9_]{20,}'
        . '|glpat-[A-Za-z0-9_\-]{20,}'
        . '|xox[abprs]-[A-Za-z0-9\-]{10,}'
        . '|A[KS]IA[0-9A-Z]{16}'
        . '|AIza[0-9A-Za-z_\-]{35}'
        . '|npm_[A-Za-z0-9]{36}'
        . '|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}'
        . '|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*'
        . '|(?i:bearer)\s+[^\s"\']+'
        . '|(?i:basic)\s+[A-Za-z0-9+/=]{8,}'
        . '|-----BEGIN [A-Z ]*PRIVATE KEY-----.*'
        . ')~su';

    /** Shell-like tokens: a quoted span stays attached to the word it belongs to (--key="a b" is one token). */
    private const SPLIT_RE = '~(?:"[^"]*"|\'[^\']*\'|[^\s"\']+|["\'])+~u';

    /** a. / b.: -x, --name, /name, optionally followed by = or : and a value. */
    private const FLAG_RE = '~^(--?|/)([A-Za-z0-9_.\-]+)(?:([=:])(.*))?$~su';

    /** c.: NAME=value. */
    private const ENV_RE = '~^([A-Za-z_][A-Za-z0-9_]*)=(.+)$~su';

    /** d.: header-style credentials. */
    private const HEADER_RE = '~^(authorization|proxy-authorization|x-api-key|api-key|x-auth-token)\s*([:=])\s*(.*)$~isu';

    /** e.: a URL inside a token. */
    private const URL_RE = '~[A-Za-z][A-Za-z0-9+.\-]*://[^\s"\'<>]+~u';

    /** g.: entropy rule. */
    private const ENTROPY_RE = '~^[A-Za-z0-9+/=_\-]{32,}$~D';
    private const HEX_RE     = '~^[0-9A-Fa-f]{32,}$~D';

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /**
     * One clean display line: non-scalar gives '', controls / bidi / zero-width characters removed, whitespace
     * collapsed, a literal "null" gives '' (GLPI's 'null' quirk would store SQL NULL), at most $max characters
     * (an ellipsis marks a cut and counts toward $max). Any failure gives ''.
     *
     * @param mixed $value
     */
    public static function text($value, int $max = 255): string
    {
        try {
            return self::cleanText($value, $max);
        } catch (\Throwable $e) {
            return '';
        }
    }

    /**
     * Scrub a local MCP server launch command.
     *
     * A non-string value is treated as empty (the caller may pass the decoded JSON value as is).
     *
     * @param mixed $raw
     * @return array{text:string, redaction:int}
     */
    public static function scrubCommand($raw, int $max = 1024): array
    {
        try {
            return self::doScrubCommand(is_scalar($raw) ? (string) $raw : '', $max);
        } catch (\Throwable $e) {
            return ['text' => self::WITHHELD, 'redaction' => 2];
        }
    }

    /**
     * Scrub a remote MCP server endpoint: lower(scheme)://lower(host)[:port]/path, user info, query and fragment
     * removed ("?[query removed]" marks a removed query). A value that is not an absolute URL is scrubbed as a
     * command and has no host.
     *
     * insecure = plain http / ws to anything but localhost, 127.0.0.0/8 or ::1.
     *
     * @param mixed $raw
     * @return array{text:string, redaction:int, host:string, insecure:bool}
     */
    public static function scrubEndpoint($raw, int $max = 1024): array
    {
        try {
            return self::doScrubEndpoint(is_scalar($raw) ? (string) $raw : '', $max);
        } catch (\Throwable $e) {
            return ['text' => self::WITHHELD, 'redaction' => 2, 'host' => '', 'insecure' => false];
        }
    }

    /**
     * A Defender boolean in any spelling: true / "true" / "True" / "1" / 1 give true, false / "false" / "False" /
     * "0" / 0 give false, anything else (null, '', "unknown", an array, ...) gives null.
     *
     * @param mixed $value
     */
    public static function tri($value): ?bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            if ($value == 1) {
                return true;
            }
            if ($value == 0) {
                return false;
            }
            return null;
        }
        if (is_string($value)) {
            $v = strtolower(trim($value));
            if ($v === 'true' || $v === '1') {
                return true;
            }
            if ($v === 'false' || $v === '0') {
                return false;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Rules (every helper throws on a regular expression failure; the public entry points turn that into the
    // fail-closed answer)
    // ------------------------------------------------------------------

    /** @param mixed $value */
    private static function cleanText($value, int $max): string
    {
        if (!is_scalar($value) || $max < 1) {
            return '';
        }
        $s = mb_scrub((string) $value, 'UTF-8');
        $s = self::pregReplace(self::WS_CONTROL_RE, ' ', $s);
        $s = self::pregReplace(self::INVISIBLE_RE, '', $s);
        $s = trim(self::pregReplace('/\s+/u', ' ', $s));
        if ($s === '' || strcasecmp($s, 'null') === 0) {
            return '';
        }
        if (mb_strlen($s, 'UTF-8') > $max) {
            $s = $max > 1
                ? rtrim(mb_substr($s, 0, $max - 1, 'UTF-8')) . self::ELLIPSIS
                : self::ELLIPSIS;
        }
        return $s;
    }

    /** @return array{text:string, redaction:int} */
    private static function doScrubCommand(string $raw, int $max): array
    {
        $t = self::cleanText($raw, 4096);
        if ($t === '' || $max < 1) {
            return ['text' => '', 'redaction' => 0];
        }
        $level = 0;

        // 1. The KQL cut the value at SOURCE_CUT characters: the last token may be half a secret, drop it.
        $truncated = mb_strlen($raw, 'UTF-8') >= self::SOURCE_CUT;
        if ($truncated) {
            $cut = mb_strrpos($t, ' ', 0, 'UTF-8');
            $t   = $cut === false ? '' : mb_substr($t, 0, $cut, 'UTF-8');
        }

        // f. over the whole line first: a PEM block and "Bearer x" / "Basic x" span several tokens.
        $n = 0;
        $t = self::pregReplace(self::TOKEN_RE, self::MARK, $t, $n);
        if ($n > 0) {
            $level = 2;
        }

        // 2. Tokenise.
        $tokens = [];
        if ($t !== '') {
            $mm = [];
            if (preg_match_all(self::SPLIT_RE, $t, $mm) === false) {
                throw new \UnexpectedValueException('preg_match_all failed');
            }
            $tokens = $mm[0];
        }

        // 3. Per token.
        $out         = [];
        $redactNext  = false;
        $schemeAware = false;
        foreach ($tokens as $tok) {
            $tok = (string) $tok;
            if ($redactNext) {
                // After "Authorization:" the next token may be the scheme word, the credential follows it.
                if ($schemeAware && self::isSchemeWord(self::unquote($tok)[1])) {
                    $out[]       = $tok;
                    $schemeAware = false;
                    continue;
                }
                $out[]       = self::MARK;
                $level       = 2;
                $redactNext  = false;
                $schemeAware = false;
                continue;
            }
            $r           = self::scrubToken($tok);
            $out[]       = $r['text'];
            $level       = max($level, $r['level']);
            $redactNext  = $r['next'];
            $schemeAware = $r['scheme'];
        }

        // 4. Rejoin, 5. final net.
        $text = self::net(implode(' ', $out), $level);

        // 6. Cap (the truncation marker survives the cap).
        if ($truncated) {
            $room = $max - mb_strlen(self::TRUNCATED, 'UTF-8') - 1;
            $body = $room > 0 ? rtrim(mb_substr($text, 0, $room, 'UTF-8')) : '';
            $text = $body === '' ? self::TRUNCATED : $body . ' ' . self::TRUNCATED;
        }
        $text = mb_substr($text, 0, $max, 'UTF-8');

        return ['text' => $text, 'redaction' => $level];
    }

    /**
     * Rules a. to g. on one token.
     *
     * @return array{text:string, level:int, next:bool, scheme:bool} next: the following token is the secret;
     *         scheme: a scheme word (Bearer, Basic, Token) may come first and is kept.
     */
    private static function scrubToken(string $tok): array
    {
        [$q, $core, $close] = self::unquote($tok);
        $m = [];

        // a. Inline flag (--api-key=x, /password:x) and b. bare flag (--token x; also --token= x).
        if (self::pregMatch(self::FLAG_RE, $core, $m) === 1 && self::isKeyName($m[2])) {
            $sep = $m[3] ?? '';
            $val = $m[4] ?? '';
            if ($sep === '' || $val === '') {
                return ['text' => $tok, 'level' => 0, 'next' => true, 'scheme' => false];
            }
            return ['text' => $q . $m[1] . $m[2] . $sep . self::MARK . $close, 'level' => 2, 'next' => false, 'scheme' => false];
        }

        // c. Environment assignment (API_KEY=x, githubToken=x).
        if (self::pregMatch(self::ENV_RE, $core, $m) === 1 && self::isKeyName($m[1])) {
            return ['text' => $q . $m[1] . '=' . self::MARK . $close, 'level' => 2, 'next' => false, 'scheme' => false];
        }

        // d. Header style (Authorization: Bearer x, X-Api-Key=x).
        if (self::pregMatch(self::HEADER_RE, $core, $m) === 1) {
            $val = trim($m[3]);
            if ($val === '') {
                return ['text' => $tok, 'level' => 0, 'next' => true, 'scheme' => true];
            }
            return [
                'text'   => $q . $m[1] . $m[2] . ' ' . self::MARK . $close,
                'level'  => 2,
                'next'   => self::isSchemeWord($val),
                'scheme' => false,
            ];
        }

        // e. URLs, f. known shapes, g. entropy: cumulative.
        $level = 0;
        $res   = $tok;
        if (str_contains($res, '://')) {
            $res = self::scrubUrlsIn($res, $level);
        }

        $n   = 0;
        $res = self::pregReplace(self::TOKEN_RE, self::MARK, $res, $n);
        if ($n > 0) {
            $level = 2;
        }

        [$q2, $core2, $close2] = self::unquote($res);
        $g = self::entropyScrub($core2);
        if ($g !== null) {
            $res   = $q2 . $g . $close2;
            $level = max($level, 1);
        }

        return ['text' => $res, 'level' => $level, 'next' => false, 'scheme' => false];
    }

    /**
     * g. on a token core: the value part (after the first = or :) first, then the whole core. A path is never
     * redacted by this rule. Null when nothing matched.
     */
    private static function entropyScrub(string $core): ?string
    {
        if ($core === '') {
            return null;
        }
        $pos = strcspn($core, '=:');
        if ($pos < strlen($core)) {
            $prefix                 = substr($core, 0, $pos + 1);
            [$vq, $vcore, $vclose]  = self::unquote(substr($core, $pos + 1));
            if (self::isPath($vcore)) {
                return null;
            }
            if (self::isEntropic($vcore)) {
                return $prefix . $vq . self::MARK . $vclose;
            }
        }
        if (!self::isPath($core) && self::isEntropic($core)) {
            return self::MARK;
        }
        return null;
    }

    /** e. Every URL inside a token goes through the URL scrub; $level is raised to the worst URL level. */
    private static function scrubUrlsIn(string $s, int &$level): string
    {
        $found = 0;
        $res   = preg_replace_callback(
            self::URL_RE,
            static function (array $m) use (&$found): string {
                $u = self::scrubUrl($m[0], false);
                if ($u === null) {
                    // Looks like a URL but does not parse: removed whole, a credential if it had user info.
                    $found = max($found, str_contains($m[0], '@') ? 2 : 1);
                    return self::MARK;
                }
                $found = max($found, $u['level']);
                return $u['text'];
            },
            $s
        );
        if ($res === null) {
            throw new \UnexpectedValueException('preg_replace_callback failed');
        }
        $level = max($level, $found);
        return $res;
    }

    /** @return array{text:string, redaction:int, host:string, insecure:bool} */
    private static function doScrubEndpoint(string $raw, int $max): array
    {
        $t = self::cleanText($raw, 4096);
        if ($t === '' || $max < 1) {
            return ['text' => '', 'redaction' => 0, 'host' => '', 'insecure' => false];
        }

        // An endpoint is one absolute URL; anything else (no scheme or host, embedded spaces) is scrubbed as a command.
        $u = self::pregMatch('~\s~u', $t) === 1
            ? null
            : self::scrubUrl($t, mb_strlen($raw, 'UTF-8') >= self::SOURCE_CUT);
        if ($u === null) {
            $c = self::doScrubCommand($raw, $max);
            return ['text' => $c['text'], 'redaction' => $c['redaction'], 'host' => '', 'insecure' => false];
        }

        $level = $u['level'];
        $text  = self::net($u['text'], $level);

        return [
            'text'      => mb_substr($text, 0, $max, 'UTF-8'),
            'redaction' => $level,
            'host'      => mb_substr($u['host'], 0, 255, 'UTF-8'),
            'insecure'  => $u['insecure'],
        ];
    }

    /**
     * Rebuild an absolute URL as lower(scheme)://lower(host)[:port]/path: user info dropped (level 2), query
     * replaced with "?[query removed]" (level 2 on a credential key or token-like value, else 1), fragment dropped
     * (level 2 / 1 on the same test, else 0), path segments through f. and g. Null when there is no scheme or host.
     *
     * @param bool $truncated the source cut the value: the last path segment may be half a secret and is replaced
     *                        (only when there is neither query nor fragment, which are dropped anyway)
     * @return array{text:string, level:int, host:string, insecure:bool}|null
     */
    private static function scrubUrl(string $url, bool $truncated): ?array
    {
        $p = parse_url($url);
        if (!is_array($p)) {
            return null;
        }
        $scheme = strtolower((string) ($p['scheme'] ?? ''));
        $host   = mb_strtolower((string) ($p['host'] ?? ''), 'UTF-8');
        if ($scheme === '' || $host === '' || self::pregMatch('~^[a-z][a-z0-9+.\-]*$~', $scheme) !== 1) {
            return null;
        }

        $level = 0;
        if ((string) ($p['user'] ?? '') !== '' || (string) ($p['pass'] ?? '') !== '') {
            $level = 2;
        }
        $port     = isset($p['port']) ? ':' . (int) $p['port'] : '';
        $query    = (string) ($p['query'] ?? '');
        $fragment = (string) ($p['fragment'] ?? '');

        [$path, $pathLevel] = self::scrubPath((string) ($p['path'] ?? ''), $truncated && $query === '' && $fragment === '');
        $level              = max($level, $pathLevel);

        $suffix = '';
        if ($query !== '') {
            $suffix = '?[query removed]';
            $level  = max($level, self::paramsLevel($query, 1));
        }
        if ($fragment !== '') {
            $level = max($level, self::paramsLevel($fragment, 0));
        }

        $local = $host === 'localhost'
            || $host === '::1'
            || $host === '[::1]'
            || (str_starts_with($host, '127.') && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false);

        return [
            'text'     => $scheme . '://' . $host . $port . $path . $suffix,
            'level'    => $level,
            'host'     => $host,
            'insecure' => in_array($scheme, ['http', 'ws'], true) && !$local,
        ];
    }

    /** @return array{0:string, 1:int} the scrubbed path and its level */
    private static function scrubPath(string $path, bool $dropLast): array
    {
        if ($path === '') {
            return ['', 0];
        }
        $segments = explode('/', $path);
        $level    = 0;
        foreach ($segments as $i => $segment) {
            if ($segment === '') {
                continue;
            }
            $n       = 0;
            $segment = self::pregReplace(self::TOKEN_RE, self::MARK, $segment, $n);
            if ($n > 0) {
                $level = 2;
            }
            if ($segment !== self::MARK
                && (self::isEntropic($segment) || self::isEntropic(rawurldecode($segment)))) {
                $segment = self::MARK;
                $level   = max($level, 1);
            }
            $segments[$i] = $segment;
        }
        if ($dropLast) {
            for ($i = count($segments) - 1; $i >= 0; $i--) {
                if ($segments[$i] !== '') {
                    $segments[$i] = self::TRUNCATED;
                    break;
                }
            }
        }
        return [implode('/', $segments), $level];
    }

    /**
     * Level of a removed query string or fragment: 2 when a key is a secret-looking name or a value is a known
     * token shape or token-like, else $base.
     */
    private static function paramsLevel(string $s, int $base): int
    {
        foreach (explode('&', str_replace(';', '&', $s)) as $pair) {
            if ($pair === '') {
                continue;
            }
            $eq  = strpos($pair, '=');
            $key = mb_scrub(rawurldecode($eq === false ? $pair : substr($pair, 0, $eq)), 'UTF-8');
            $val = $eq === false ? '' : mb_scrub(rawurldecode(substr($pair, $eq + 1)), 'UTF-8');
            if ($key !== '' && self::isKeyName($key)) {
                return 2;
            }
            // A bare entry (no "=") is judged as a value.
            $candidate = $eq === false ? $key : $val;
            if ($candidate !== '' && (self::pregMatch(self::TOKEN_RE, $candidate) === 1 || self::isEntropic($candidate))) {
                return 2;
            }
        }
        return $base;
    }

    /** Final net: the transport helper's own scrub. A change it makes counts as a credential (level 2). */
    private static function net(string $text, int &$level): string
    {
        $net = PluginDefendersyncResilienthttp::scrub($text);
        if ($net === '[unprintable]' && $text !== '[unprintable]') {
            throw new \UnexpectedValueException('scrub failed');
        }
        if ($net !== $text) {
            $level = 2;
        }
        return $net;
    }

    /** KEY_RE on the name, camelCase split first (githubToken -> github_token) and lower-cased. */
    private static function isKeyName(string $name): bool
    {
        $snake = self::pregReplace('/(?<=[a-z0-9])(?=[A-Z])/', '_', $name);
        return self::pregMatch(self::KEY_RE, strtolower($snake)) === 1;
    }

    /** 32+ characters of [A-Za-z0-9+/=_-] with a letter and a digit, or 32+ hex characters. */
    private static function isEntropic(string $v): bool
    {
        if (strlen($v) < 32 || self::pregMatch(self::ENTROPY_RE, $v) !== 1) {
            return false;
        }
        if (self::pregMatch(self::HEX_RE, $v) === 1) {
            return true;
        }
        return self::pregMatch('~[A-Za-z]~', $v) === 1 && self::pregMatch('~[0-9]~', $v) === 1;
    }

    /** A path: contains a backslash, or starts with /, ./, ../, ~ or a drive letter. */
    private static function isPath(string $v): bool
    {
        return str_contains($v, '\\')
            || str_starts_with($v, '/')
            || str_starts_with($v, './')
            || str_starts_with($v, '../')
            || str_starts_with($v, '~')
            || self::pregMatch('~^[A-Za-z]:~', $v) === 1;
    }

    private static function isSchemeWord(string $w): bool
    {
        return in_array(strtolower(trim($w)), ['bearer', 'basic', 'token'], true);
    }

    /**
     * Split one level of surrounding quotes off a token.
     *
     * @return array{0:string, 1:string, 2:string} opening quote ('' if none), core, closing quote ('' if unbalanced)
     */
    private static function unquote(string $tok): array
    {
        $first = substr($tok, 0, 1);
        if ($first !== '"' && $first !== "'") {
            return ['', $tok, ''];
        }
        $inner = substr($tok, 1);
        if ($inner !== '' && substr($inner, -1) === $first) {
            return [$first, substr($inner, 0, -1), $first];
        }
        return [$first, $inner, ''];
    }

    /** preg_match that throws instead of returning false. */
    private static function pregMatch(string $pattern, string $subject, ?array &$m = null): int
    {
        $r = preg_match($pattern, $subject, $m);
        if ($r === false) {
            throw new \UnexpectedValueException('preg_match failed');
        }
        return $r;
    }

    /** preg_replace that throws instead of returning null. */
    private static function pregReplace(string $pattern, string $replacement, string $subject, int &$count = 0): string
    {
        $r = preg_replace($pattern, $replacement, $subject, -1, $count);
        if ($r === null) {
            throw new \UnexpectedValueException('preg_replace failed');
        }
        return $r;
    }
}
