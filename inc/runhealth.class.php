<?php

/**
 * DefenderSync - run health: one persisted row per run of a scheduled job.
 *
 * Copy-and-rename template (template-version 1.2.0) from
 * GLPI-Shared/templates/sync-resilience/. Rule: GLPI-Shared/rules/glpi-sync-resilience.md, part 1.
 * Table DDL: hook-snippet.php.template. Placeholders: README.md in this folder.
 *
 * What it does: records start, finish, outcome (running|success|partial|failed|aborted), counts and a
 * trimmed error per run; detects runs that started and never finished; answers "when did this job last
 * succeed"; renders an escaped "last success N ago" banner; prunes old rows.
 *
 * Contract: nothing here ever throws into the caller. A broken or missing runs table degrades to
 * "state = unknown" and a log line, never to a failed sync. Every timestamp is produced in PHP
 * (date('Y-m-d H:i:s')) and compared in PHP, never with SQL NOW().
 *
 * Dual GLPI 11.0.x / 12.x: only $DB->insert/update/delete/request/insertId/tableExists, Toolbox::logInFile,
 * htmlescape(), __() and _n(), all present in both. No *OrDie, no indexExists, no affectedRows.
 *
 * @license GPL-3.0-or-later
 */



final class PluginDefendersyncRunhealth
{
    public const TABLE = 'glpi_plugin_defendersync_runs';
    public const LOG   = 'defendersync';          // Toolbox::logInFile name: <GLPI_LOG_DIR>/defendersync.log

    public const OUTCOME_RUNNING = 'running';
    public const OUTCOME_SUCCESS = 'success';
    public const OUTCOME_PARTIAL = 'partial';        // finished, but some items failed
    public const OUTCOME_FAILED  = 'failed';         // finished, nothing usable
    public const OUTCOME_ABORTED = 'aborted';        // stopped early (circuit breaker, interrupted)

    public const OUTCOMES  = ['running', 'success', 'partial', 'failed', 'aborted'];
    public const TRIGGERS  = ['cron', 'manual', 'cli', 'other'];

    /** A "running" row older than this is a run that never finished (PHP time limit, kill, crash). */
    public const DEFAULT_STUCK_AFTER = 10800;        // seconds
    public const RETENTION_DAYS      = 90;
    private const MAX_ERROR          = 500;

    /** Positive answer only: a transient DB error must not disable run recording for the rest of a long glpi:cron process. */
    private static ?bool $available = null;

    /**
     * Runs begun by THIS process and not yet finished (id => true). They are alive by definition, so they are
     * never reported as "never finished" to the code that is itself running them (guard, banner, begin()).
     * @var array<int,bool>
     */
    private static array $live = [];

    /**
     * True when the runs table exists. Everything else degrades quietly when it does not.
     * Only a positive result is cached; an error or a missing table is re-checked on the next call (one cheap
     * tableExists per call), so a DB hiccup on the first call cannot leave a gap in the history for the whole process.
     */
    public static function available(): bool
    {
        global $DB;
        if (self::$available === true) {
            return true;
        }
        try {
            if (isset($DB) && (bool) $DB->tableExists(self::TABLE)) {
                self::$available = true;
                return true;
            }
        } catch (\Throwable $e) {
            // not cached: retried on the next call
        }
        return false;
    }

    // ------------------------------------------------------------------ write side

    /**
     * Start a run. Also flips this job's long-dead "running" rows to "aborted" (never-finished marking).
     * Returns the run id, or 0 when nothing could be recorded (callers pass 0 to finish(), which ignores it).
     *
     * $stuckAfter must be LONGER than the longest legitimate run of the job (a full scanner sync can take hours):
     * a row still "running" after that is assumed dead, even if another process (a cron run while an admin clicks
     * "Sync now") is in fact still working. Runs begun by this very process are never flipped. Use lock() from
     * DestructiveGuard to stop two runs of one job from overlapping. Use the SAME $stuckAfter in begin(),
     * staleness(), banner() and assertRunHealthy().
     * Record a single-item "Sync now" under its own job name (for example 'sync_item'), never under the cron job:
     * see the rule, part 1.
     */
    public static function begin(string $job = 'sync', string $triggeredBy = 'cron', int $stuckAfter = self::DEFAULT_STUCK_AFTER): int
    {
        global $DB;
        if (!self::available()) {
            return 0;
        }
        $job = self::cleanJob($job);
        try {
            self::markNeverFinished($job, $stuckAfter);
            $DB->insert(self::TABLE, [
                'job'          => $job,
                'triggered_by' => in_array($triggeredBy, self::TRIGGERS, true) ? $triggeredBy : 'other',
                'started_at'   => date('Y-m-d H:i:s'),
                'outcome'      => self::OUTCOME_RUNNING,
            ]);
            $runId = (int) $DB->insertId();
            if ($runId > 0) {
                self::$live[$runId] = true;
            }
            return $runId;
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
            return 0;
        }
    }

    /**
     * Close a run. Call it from a finally-style path so an error still leaves a record.
     * $counts: processed, failed, skipped (other keys ignored). Narrow UPDATE: only these columns, by id.
     * A late finish() overwrites an "aborted" marking on purpose: the process that really ran has the truth.
     * A "partial" with processed = 0 and failed > 0 is stored as "failed": a run where every item failed is not
     * "some items failed", and must neither count as a success nor let a cursor advance.
     */
    public static function finish(int $runId, string $outcome, array $counts = [], string $error = ''): void
    {
        global $DB;
        if ($runId <= 0) {
            return;
        }
        unset(self::$live[$runId]);
        if (!self::available()) {
            return;
        }
        if (!in_array($outcome, self::OUTCOMES, true) || $outcome === self::OUTCOME_RUNNING) {
            $error   = 'invalid outcome passed to finish(): ' . $outcome . ($error !== '' ? ' / ' . $error : '');
            $outcome = self::OUTCOME_FAILED;
        }
        if ($outcome === self::OUTCOME_PARTIAL && self::countOf($counts, 'processed') === 0 && self::countOf($counts, 'failed') > 0) {
            $outcome = self::OUTCOME_FAILED;
        }
        try {
            $DB->update(self::TABLE, [
                'finished_at' => date('Y-m-d H:i:s'),
                'outcome'     => $outcome,
                'processed'   => self::countOf($counts, 'processed'),
                'failed'      => self::countOf($counts, 'failed'),
                'skipped'     => self::countOf($counts, 'skipped'),
                'error'       => self::text($error, self::MAX_ERROR),
            ], ['id' => $runId]);
            if ($runId % 25 === 0) {
                self::prune();   // bounded housekeeping, deterministic, no extra cron needed
            }
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
        }
    }

    /**
     * Flip "running" rows older than $olderThanSeconds to "aborted". Returns how many were found.
     * Select ids first, then update by id list (no dependence on any affected-rows API).
     */
    public static function markNeverFinished(string $job = 'sync', int $olderThanSeconds = self::DEFAULT_STUCK_AFTER): int
    {
        global $DB;
        $ids = [];
        foreach (self::neverFinished($job, $olderThanSeconds) as $row) {
            $ids[] = (int) $row['id'];
        }
        if ($ids === []) {          // an empty IN list throws in GLPI: never pass one
            return 0;
        }
        try {
            $DB->update(self::TABLE, [
                'finished_at' => date('Y-m-d H:i:s'),
                'outcome'     => self::OUTCOME_ABORTED,
                'error'       => 'Run started but never finished (process killed, crashed or hit the PHP time limit).',
            ], ['id' => $ids, 'outcome' => self::OUTCOME_RUNNING]);
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
            return 0;
        }
        return count($ids);
    }

    /** Delete rows older than the retention window, always keeping each job's newest run and newest success. */
    public static function prune(int $retentionDays = self::RETENTION_DAYS): void
    {
        global $DB;
        if (!self::available()) {
            return;
        }
        $cutoff = date('Y-m-d H:i:s', time() - max(7, $retentionDays) * 86400);
        try {
            $jobs = [];
            foreach ($DB->request(['SELECT' => 'job', 'DISTINCT' => true, 'FROM' => self::TABLE]) as $r) {
                $jobs[] = (string) $r['job'];
            }
            foreach ($jobs as $job) {
                $where = ['job' => $job, 'started_at' => ['<', $cutoff]];
                $keep  = [];
                foreach ([self::lastRun($job), self::lastSuccess($job, true)] as $row) {
                    if ($row !== null) {
                        $keep[(int) $row['id']] = (int) $row['id'];
                    }
                }
                if ($keep !== []) {
                    $where['id'] = ['NOT IN', array_values($keep)];
                }
                $DB->delete(self::TABLE, $where);
            }
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
        }
    }

    // ------------------------------------------------------------------ read side

    /**
     * Outcome to pass to finish() for a run that reached its end (not aborted, not an exception):
     * success when nothing failed, failed when items failed and none succeeded, partial otherwise.
     * Use it instead of "failed > 0 means partial": that mislabels a run where the source answered 500 / 429 for
     * every item (the breaker does not trip on those) as a degraded success.
     */
    public static function outcomeFor(array $counts): string
    {
        $failed = self::countOf($counts, 'failed');
        if ($failed === 0) {
            return self::OUTCOME_SUCCESS;
        }
        return self::countOf($counts, 'processed') === 0 ? self::OUTCOME_FAILED : self::OUTCOME_PARTIAL;
    }

    /** Newest run row of the job (any outcome, a young "running" row included), or null. */
    public static function lastRun(string $job = 'sync', bool $finishedOnly = false): ?array
    {
        $where = ['job' => self::cleanJob($job)];
        if ($finishedOnly) {
            $where['outcome'] = ['!=', self::OUTCOME_RUNNING];
        }
        return self::fetchOne($where);
    }

    /** Newest successful run. $acceptPartial = also count "partial" (data was refreshed for part of the items). */
    public static function lastSuccess(string $job = 'sync', bool $acceptPartial = false): ?array
    {
        return self::fetchOne([
            'job'     => self::cleanJob($job),
            'outcome' => $acceptPartial ? [self::OUTCOME_SUCCESS, self::OUTCOME_PARTIAL] : self::OUTCOME_SUCCESS,
        ]);
    }

    /**
     * Rows still "running" after $olderThanSeconds, oldest first (max 50). Read only.
     * Rows of runs begun by THIS process are left out: the caller is the run that is asking, however long it takes.
     */
    public static function neverFinished(string $job = 'sync', int $olderThanSeconds = self::DEFAULT_STUCK_AFTER): array
    {
        global $DB;
        if (!self::available()) {
            return [];
        }
        $rows = [];
        try {
            foreach ($DB->request([
                'FROM'  => self::TABLE,
                'WHERE' => [
                    'job'        => self::cleanJob($job),
                    'outcome'    => self::OUTCOME_RUNNING,
                    'started_at' => ['<', date('Y-m-d H:i:s', time() - max(60, $olderThanSeconds))],
                ],
                'ORDER' => 'id ASC',
                'LIMIT' => 50,
            ]) as $row) {
                if (!isset(self::$live[(int) $row['id']])) {
                    $rows[] = $row;
                }
            }
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
        }
        return $rows;
    }

    /**
     * Health of one job. state is one of:
     *   unknown      runs table missing or unreadable (callers: show nothing, but a destructive guard must refuse)
     *   never        no run recorded yet (or only one still in progress)
     *   stale        last success older than $maxAgeSeconds (wins over every state below)
     *   interrupted  a run started more than $stuckAfter ago and never finished
     *   failing      newest finished run failed or aborted, or no success was ever recorded
     *   degraded     newest finished run was partial and $acceptPartial is false
     *   fresh        last success within $maxAgeSeconds and newest finished run is clean
     * A "running" row is ignored while it is younger than $stuckAfter, and always when this very process began it
     * (it is the run that is asking, however long it takes). A row begun by ANOTHER process counts as stuck once it
     * is older than $stuckAfter, so $stuckAfter must exceed the longest legitimate run (see begin()).
     * Returns state, last_success_at, last_success_age (seconds), last_run, last_finished, max_age.
     */
    public static function staleness(
        string $job = 'sync',
        int $maxAgeSeconds = 86400,
        int $stuckAfter = self::DEFAULT_STUCK_AFTER,
        bool $acceptPartial = true
    ): array {
        $out = [
            'state' => 'unknown', 'last_success_at' => null, 'last_success_age' => null,
            'last_run' => null, 'last_finished' => null, 'max_age' => $maxAgeSeconds,
        ];
        if (!self::available()) {
            return $out;
        }
        $last = self::lastRun($job);
        if ($last === null) {
            $out['state'] = 'never';
            return $out;
        }
        $finished = self::lastRun($job, true);
        $ok       = self::lastSuccess($job, $acceptPartial);
        $stuck    = self::neverFinished($job, $stuckAfter) !== [];

        $out['last_run']      = $last;
        $out['last_finished'] = $finished;

        if ($ok === null) {
            $out['state'] = $stuck ? 'interrupted' : ($finished === null ? 'never' : 'failing');
            return $out;
        }
        $out['last_success_at']  = (string) ($ok['finished_at'] ?? $ok['started_at']);
        $out['last_success_age'] = self::age($out['last_success_at']);

        if ($out['last_success_age'] === null || $out['last_success_age'] > $maxAgeSeconds) {
            $out['state'] = 'stale';
        } elseif ($stuck) {
            $out['state'] = 'interrupted';
        } elseif ($finished !== null && in_array($finished['outcome'], [self::OUTCOME_FAILED, self::OUTCOME_ABORTED], true)) {
            $out['state'] = 'failing';
        } elseif ($finished !== null && $finished['outcome'] === self::OUTCOME_PARTIAL && !$acceptPartial) {
            $out['state'] = 'degraded';
        } else {
            $out['state'] = 'fresh';
        }
        return $out;
    }

    /**
     * Additive keys for a scanner's Exposure API: synced_at = last successful run (GLPI-side, not the scanner-side
     * timestamp); stale = cannot be called fresh; state = the staleness() state. Independent of any item, so it is
     * also the source-level health accessor: a plugin can expose it as its own sourceHealth() for consumers that
     * must know a source is dead even for items whose forItem() answer is null ("never checked").
     *
     * Do NOT write `$result + exposure()`: an unmatched item returns null and `null + array` is a TypeError in
     * PHP 8. Use decorate() below.
     */
    public static function exposure(string $job = 'sync', int $maxAgeSeconds = 172800): array
    {
        $st = self::staleness($job, $maxAgeSeconds, self::DEFAULT_STUCK_AFTER, true);
        return [
            'synced_at' => $st['last_success_at'],
            'stale'     => $st['last_success_at'] === null || in_array($st['state'], ['unknown', 'never', 'stale'], true),
            'state'     => $st['state'],
        ];
    }

    /**
     * Merge the exposure keys into an Exposure API result WITHOUT touching existing keys, and without changing the
     * null / unmatched / matched contract: null (unmatched, never assessed) is returned as null, unchanged.
     *   return PluginDefendersyncRunhealth::decorate($result, 'sync', 2 * 86400);
     * Consumers read synced_at / stale only on arrays, behind isset(), and take staleness for a null from the
     * plugin's source-level accessor (exposure()).
     */
    public static function decorate(?array $result, string $job = 'sync', int $maxAgeSeconds = 172800): ?array
    {
        if ($result === null) {
            return null;
        }
        return $result + self::exposure($job, $maxAgeSeconds);   // "+" keeps every existing key
    }

    /**
     * Value to return from a cron callback. Failed and aborted runs return -1 (shown in Automatic actions).
     * OPEN QUESTION: whether GLPI 12 counts a negative return as a task error (it disables a task after 5 errors).
     * pentesttoolssync 1.4.0 therefore keeps its old "volume > 0 ? 1 : 0" return and shows failed / aborted runs
     * through the runs table and the banner only. Until this is verified live on GLPI 12, a plugin that must not
     * risk an auto-disabled task does the same.
     */
    public static function cronReturn(string $outcome, int $processed): int
    {
        // TODO-VERIFY: a negative return only changes the crontasklog wording in 11.0.12 and 12.0.1 (read, not run live).
        if ($outcome === self::OUTCOME_SUCCESS || $outcome === self::OUTCOME_PARTIAL) {
            return $processed > 0 ? 1 : 0;
        }
        return -1;
    }

    // ------------------------------------------------------------------ banner

    /**
     * HTML for a Tabler alert, or '' when the job is fresh or the state is unknown. Every dynamic value is
     * escaped here (the DB returns raw text, so escape at output). Use where the data is consumed.
     *
     * $showDetail  false = state line only. The detail is the scrubbed upstream error text of the last run (host
     *              names, request ids): show it to administrators only, e.g.
     *              banner(..., showDetail: Session::haveRight('config', UPDATE)).
     * $enabled     false = return ''. Pass the plugin's own "scheduled sync is on" setting: a job that was switched off
     *              on purpose has no fresh runs and would otherwise show a permanent "last successful run N days ago".
     *              This only hides the banner; it does not change staleness() or any guard (after re-enabling, the
     *              first run still counts as "never succeeded" for the guards).
     * After an upgrade that introduces the runs table, the state is 'never' ("no completed run has been recorded
     * yet") until the first run of the job finishes: say so in the CHANGELOG.
     */
    public static function banner(
        string $job = 'sync',
        int $maxAgeSeconds = 86400,
        string $label = 'DefenderSync',
        int $stuckAfter = self::DEFAULT_STUCK_AFTER,
        bool $acceptPartial = true,
        bool $showDetail = true,
        bool $enabled = true
    ): string {
        if (!$enabled) {
            return '';
        }
        $st = self::staleness($job, $maxAgeSeconds, $stuckAfter, $acceptPartial);
        if ($st['state'] === 'fresh' || $st['state'] === 'unknown') {
            return '';
        }
        $d      = 'defendersync';
        $run    = $st['last_run'] ?? [];
        $fin    = $st['last_finished'] ?? [];
        $detail = trim((string) ($fin['error'] ?? ''));
        $age    = $st['last_success_age'];
        $level  = 'warning';

        switch ($st['state']) {
            case 'never':
                $text = sprintf(__('%s: no completed run has been recorded yet.', $d), $label);
                break;
            case 'stale':
                $text = sprintf(__('%s: the last successful run was %s ago.', $d), $label, self::humanAge((int) $age));
                $level = ((int) $age > 3 * $maxAgeSeconds) ? 'danger' : 'warning';
                break;
            case 'interrupted':
                $text   = sprintf(__('%s: a run started and never finished (killed or timed out).', $d), $label);
                $detail = sprintf(__('Started at %s.', $d), (string) ($run['started_at'] ?? ''));
                break;
            case 'degraded':
                $text = sprintf(__('%s: the latest run finished with errors (partial).', $d), $label);
                break;
            default: // failing
                $text = ($fin['outcome'] ?? '') === self::OUTCOME_ABORTED
                    ? sprintf(__('%s: the latest run was aborted.', $d), $label)
                    : sprintf(__('%s: the latest run failed.', $d), $label);
                if ($age !== null) {
                    $detail .= ($detail !== '' ? ' ' : '') . sprintf(__('Last success: %s ago.', $d), self::humanAge((int) $age));
                }
        }
        return '<div class="alert alert-' . $level . '" role="alert">'
            . '<div class="fw-bold">' . \htmlescape($text) . '</div>'
            . ($showDetail && $detail !== '' ? '<div class="text-muted small">' . \htmlescape($detail) . '</div>' : '')
            . '</div>';
    }

    // ------------------------------------------------------------------ internals

    private static function fetchOne(array $where): ?array
    {
        global $DB;
        if (!self::available()) {
            return null;
        }
        try {
            foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => $where, 'ORDER' => 'id DESC', 'LIMIT' => 1]) as $row) {
                return $row;
            }
        } catch (\Throwable $e) {
            self::logError(__METHOD__, $e);
        }
        return null;
    }

    private static function age(?string $timestamp): ?int
    {
        if ($timestamp === null || $timestamp === '') {
            return null;
        }
        $t = strtotime($timestamp);
        return $t === false ? null : max(0, time() - $t);
    }

    private static function humanAge(int $seconds): string
    {
        $d = 'defendersync';
        if ($seconds < 3600) {
            $n = max(1, intdiv($seconds, 60));
            return sprintf(_n('%d minute', '%d minutes', $n, $d), $n);
        }
        if ($seconds < 172800) {
            $n = intdiv($seconds, 3600);
            return sprintf(_n('%d hour', '%d hours', $n, $d), $n);
        }
        $n = intdiv($seconds, 86400);
        return sprintf(_n('%d day', '%d days', $n, $d), $n);
    }

    private static function cleanJob(string $job): string
    {
        $j = substr((string) preg_replace('/[^A-Za-z0-9_.-]/', '', $job), 0, 64);
        return $j === '' ? 'sync' : $j;
    }

    private static function countOf(array $counts, string $key): int
    {
        return max(0, min(4294967295, (int) ($counts[$key] ?? 0)));
    }

    /** Printable, scrubbed, length-capped text for a NOT NULL varchar. Never the literal "null" (GLPI turns it into SQL NULL). */
    private static function text(string $s, int $max): string
    {
        $s = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', self::scrub(mb_scrub($s))));
        if (mb_strlen($s, 'UTF-8') > $max) {
            $s = mb_substr($s, 0, $max - 3, 'UTF-8') . '...';
        }
        return strtolower($s) === 'null' ? '(null)' : $s;
    }

    /** Best-effort secret redaction for anything that reaches a log or a column. Same patterns as the HTTP helper. */
    private static function scrub(string $s): string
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

    private static function logError(string $where, \Throwable $e): void
    {
        try {
            \Toolbox::logInFile(self::LOG, '[run-health ' . $where . '] ' . self::scrub(get_class($e) . ': ' . $e->getMessage()) . "\n", true);
        } catch (\Throwable $ignored) {
            // logging must never break the run
        }
    }
}
