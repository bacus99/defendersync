<?php

/**
 * DefenderSync - fail-closed guards for destructive or sweeping operations.
 *
 * Copy-and-rename template (template-version 1.2.0) from
 * GLPI-Shared/templates/sync-resilience/. Rule: GLPI-Shared/rules/glpi-sync-resilience.md, part 3.
 * Needs PluginDefendersyncRunhealth (same folder). Placeholders: README.md in this folder.
 *
 * Order at every destructive site: precondition (assertRunHealthy) -> sanity cap (ratioGuard) ->
 * preview (dry run first) -> atomic claim -> remote call -> settle. Any doubt means "do nothing and log one line".
 * A guard never replays work: a stuck claim is flagged for a human (flagStuck), not retried.
 *
 * Dual GLPI 11.0.x / 12.x: $DB->update/request/getLock/releaseLock, the affected-rows accessor chosen with
 * method_exists (11 has affectedRows() only; 12 has getAffectedRows() and deprecates affectedRows()),
 * Toolbox::logInFile. No *OrDie, no delete LIMIT, no empty IN list.
 *
 * @license GPL-3.0-or-later
 */



final class PluginDefendersyncDestructiveguard
{
    public const LOG                  = 'defendersync';
    public const DEFAULT_MAX_RATIO    = 0.25;   // refuse to change more than 25% of a known population in one go
    public const DEFAULT_MIN_AFFECTED = 5;      // ...but only enforce the ratio from this many items up
    private const IDENT               = '/^[A-Za-z0-9_]+$/';

    // ------------------------------------------------------------------ preconditions

    /**
     * Refuse (\DomainException) unless this run completed and the source is healthy and fresh.
     * For sweeps driven by a sync RUN (steps 1-3 of the rule). Single-asset, event-driven actions (recycle / purge
     * hooks, a review approval) have no run: do not gate them on this; they use claim() / settle() and treat a
     * 404 as "already gone" (rule, part 3, "Which steps apply where").
     *   $thisRunComplete  caller-computed: breaker not tripped AND the list was not truncated (page cap, foreign
     *                     next link, missing list key) AND the answer was a real, well-formed one.
     *   $acceptPartial    true (default, as the rule says: only a failed, aborted or still-running previous run
     *                     blocks) = a "partial" previous run (some items failed, some succeeded) does not block.
     *                     Pass false for a population-wide sweep (trash, mass offboard) that must not act on a source
     *                     whose last run was degraded. With the default, one permanently failing item can never
     *                     block per-item sweeps forever.
     *   $adminOverride    true = skip the health / freshness check (never the $thisRunComplete check) because an
     *                     administrator explicitly approved this one action (a config value or button the plugin
     *                     clears after use). Logged on every use. Never derive it from anything but that approval.
     * "never" and "unknown" also refuse: the first sweep happens after the first recorded success.
     */
    public static function assertRunHealthy(
        string $job,
        int $maxAgeSeconds,
        bool $thisRunComplete = true,
        bool $acceptPartial = true,
        int $stuckAfter = PluginDefendersyncRunhealth::DEFAULT_STUCK_AFTER,
        bool $adminOverride = false
    ): void {
        if (!$thisRunComplete) {
            throw new \DomainException('this run did not complete (aborted, truncated or malformed answer)');
        }
        if ($adminOverride) {
            self::log(sprintf('[guard] health check for "%s" skipped: explicit administrator override', $job));
            return;
        }
        $st = PluginDefendersyncRunhealth::staleness($job, $maxAgeSeconds, $stuckAfter, $acceptPartial);
        if ($st['state'] !== 'fresh') {
            throw new \DomainException(sprintf('source "%s" is not healthy (state: %s)', $job, $st['state']));
        }
    }

    /**
     * Sanity cap. $affected = items about to change, $total = the known population they are drawn from.
     * Returns null when allowed, otherwise the refusal reason (one line, ready to log).
     * An empty population with work to do is always refused: it is what a failed fetch looks like.
     *
     * KNOWN POPULATION = the set of items the plugin held BEFORE this decision that the same action could touch,
     * counted from the plugin's own tables (not from the source's answer):
     *   population-wide sweep (trash removed targets, mass offboard)  every target / device the plugin tracks;
     *   per-item remediation sweep (findings of one device)           that one device's known findings. Normal
     *       patching can legitimately close most of them (30 of 40 is fine), so such a site passes
     *       $maxRatio = 1.0 (the cap then only keeps the empty-population refusal) and relies on
     *       assertRunHealthy() and on skipping the sweep after an aborted or truncated fetch.
     * A refusal repeats on every run while the cause persists: the plugin offers the one-shot approval of
     * preview() (approve_count) instead of an indefinite block.
     *
     * $minAffected: the percentage cap only applies from this many items up (small sets would trip on a single
     * item). Below it the cap is OFF, so a small population can be swept completely on an empty or garbage answer
     * from the source. A population-wide sweep therefore passes $refuseWholePopulation = true: when the action
     * would touch EVERY item of a known population (affected >= total), it is refused whatever the size, the
     * approve_count approval (preview()) being the way through for a genuine "the last target is gone". Leave it
     * false for per-item remediation sweeps, where closing all of one device's findings is normal.
     *
     * The returned reason carries no "refused" prefix: logPreview() writes "REFUSED (<reason>)" and a caller that
     * logs the reason itself adds its own verdict word, so the text is never doubled.
     */
    public static function ratioGuard(
        int $affected,
        int $total,
        float $maxRatio = self::DEFAULT_MAX_RATIO,
        int $minAffected = self::DEFAULT_MIN_AFFECTED,
        bool $refuseWholePopulation = false
    ): ?string {
        if ($affected <= 0) {
            return null;
        }
        if ($total <= 0) {
            return sprintf('%d item(s) to change but the reference population is empty', $affected);
        }
        if ($refuseWholePopulation && $affected >= $total) {
            return sprintf('%d of %d: the action would touch the whole known population (an empty or wrong answer from the source looks like this)', $affected, $total);
        }
        if ($affected < $minAffected) {
            return null;
        }
        $ratio = $affected / $total;
        if ($ratio > $maxRatio) {
            return sprintf('%d of %d (%.0f%%) exceeds the %.0f%% sanity cap', $affected, $total, $ratio * 100, $maxRatio * 100);
        }
        return null;
    }

    // ------------------------------------------------------------------ preview (dry run first)

    /**
     * Decide without acting. $candidates = what would be changed (list of labels), $total = known population.
     * Options: dry_run, max_ratio, min_affected, refuse_whole_population (see ratioGuard(); population-wide sweeps
     * set it), sample (default 20, max 50), approve_count.
     *   dry_run        FAIL CLOSED: dry-run is on unless the key is present and is exactly boolean false, int 0 or
     *                  the string '0' (what a stored config value looks like). Absent, null, '' or anything else
     *                  stays dry-run, so a blank config row can never switch the destructive step on.
     *   approve_count  one-shot administrator approval of a ratio refusal: when it equals the number of candidates,
     *                  the ratio cap (only) is lifted for this decision and the line is logged as an override. The
     *                  plugin stores it from an explicit admin action and clears it after use; a different candidate
     *                  count is not covered. The "empty reference population" refusal is never overridable.
     * Returns count, total, ratio, max_ratio, refused, reason, override (the lifted reason, or null), dry_run,
     * would_run, sample. The caller acts only when would_run is true.
     */
    public static function preview(array $candidates, int $total, array $o = []): array
    {
        $max    = isset($o['max_ratio']) ? (float) $o['max_ratio'] : self::DEFAULT_MAX_RATIO;
        $minAff = isset($o['min_affected']) ? (int) $o['min_affected'] : self::DEFAULT_MIN_AFFECTED;
        $sample = max(0, min(50, (int) ($o['sample'] ?? 20)));
        $dry    = !array_key_exists('dry_run', $o) || !in_array($o['dry_run'], [false, 0, '0'], true);
        $n      = count($candidates);
        $reason = self::ratioGuard($n, $total, $max, $minAff, !empty($o['refuse_whole_population']));
        $override = null;
        if ($reason !== null && $total > 0 && (int) ($o['approve_count'] ?? 0) === $n && $n > 0) {
            $override = $reason;
            $reason   = null;
        }

        $labels = [];
        foreach (array_slice(array_values($candidates), 0, $sample) as $c) {
            $label = is_scalar($c) ? (string) $c : '[item]';
            $label = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', mb_scrub($label)));
            $labels[] = mb_substr($label, 0, 120, 'UTF-8');
        }
        return [
            'count'     => $n,
            'total'     => $total,
            'ratio'     => $total > 0 ? round($n / $total, 4) : null,
            'max_ratio' => $max,
            'refused'   => $reason !== null,
            'reason'    => $reason,
            'override'  => $override,
            'dry_run'   => $dry,
            'would_run' => $reason === null && !$dry && $n > 0,
            'sample'    => $labels,
        ];
    }

    /** One log line per decision: what, how many, and DRY-RUN / REFUSED / APPLY. Always written (forced). */
    public static function logPreview(string $action, array $p): void
    {
        $verdict = $p['refused'] ? 'REFUSED (' . $p['reason'] . ')' : ($p['dry_run'] ? 'DRY-RUN' : ($p['count'] > 0 ? 'APPLY' : 'NOTHING TO DO'));
        if (!empty($p['override'])) {
            $verdict .= ' [administrator override of: ' . $p['override'] . ']';
        }
        self::log(sprintf(
            '[guard] %s: %d of %d -> %s; sample: %s',
            $action,
            (int) $p['count'],
            (int) $p['total'],
            $verdict,
            implode(', ', array_slice((array) $p['sample'], 0, 5))
        ));
    }

    // ------------------------------------------------------------------ at-most-once

    /**
     * Atomically claim one row: UPDATE ... SET <status>=$to, claim_token, claimed_at WHERE id=? AND <status>=$from.
     * Returns the claim token when THIS caller won, null otherwise (lost the race, wrong state, any error).
     * Do the remote call only on a non-null token. The table needs claim_token VARCHAR(32) NULL and
     * claimed_at TIMESTAMP NULL (hook-snippet.php.template). $extra columns are written in the same UPDATE
     * (reserved columns win over $extra).
     *
     * Affected rows is only the cheap negative (0 = lost). The authoritative answer is reading our own random
     * token back, which does not depend on any affected-rows API (11 can overwrite that counter when a statement
     * raised a warning).
     */
    public static function claim(string $table, int $id, string $from, string $to, array $extra = [], string $statusColumn = 'status'): ?string
    {
        global $DB;
        if ($id <= 0 || $from === $to || !preg_match(self::IDENT, $table) || !preg_match(self::IDENT, $statusColumn)) {
            return null;
        }
        try {
            $token  = bin2hex(random_bytes(8));
            $values = array_merge($extra, [
                $statusColumn => $to,
                'claim_token' => $token,
                'claimed_at'  => date('Y-m-d H:i:s'),
            ]);
            $DB->update($table, $values, ['id' => $id, $statusColumn => $from]);
            if (self::affectedRows() < 1) {            // read immediately: no other DB call in between
                return null;
            }
            return count($DB->request(['SELECT' => 'id', 'FROM' => $table, 'WHERE' => ['id' => $id, 'claim_token' => $token]])) === 1
                ? $token
                : null;
        } catch (\Throwable $e) {
            self::log('[guard] claim failed on ' . $table . '#' . $id . ': ' . \get_class($e));
            return null;
        }
    }

    /** Close a claim: processing -> $to (approved, needs_attention, ...) only for the holder of $token. */
    public static function settle(string $table, int $id, string $token, string $from, string $to, array $extra = [], string $statusColumn = 'status'): bool
    {
        global $DB;
        if ($id <= 0 || $token === '' || !preg_match(self::IDENT, $table) || !preg_match(self::IDENT, $statusColumn)) {
            return false;
        }
        try {
            $DB->update(
                $table,
                array_merge($extra, [$statusColumn => $to]),
                ['id' => $id, 'claim_token' => $token, $statusColumn => $from]
            );
            return self::affectedRows() >= 1;
        } catch (\Throwable $e) {
            self::log('[guard] settle failed on ' . $table . '#' . $id . ': ' . \get_class($e));
            return false;
        }
    }

    /**
     * Stuck-state sweep: claims older than $olderThanSeconds still in $processing go to $needsAttention (for a
     * human). Never back to the start state: a replay could repeat a half-done destructive call. Returns how many.
     */
    public static function flagStuck(string $table, string $processing, string $needsAttention, int $olderThanSeconds = 1800, string $statusColumn = 'status'): int
    {
        global $DB;
        if (!preg_match(self::IDENT, $table) || !preg_match(self::IDENT, $statusColumn) || $processing === $needsAttention) {
            return 0;
        }
        try {
            $ids = [];
            foreach ($DB->request([
                'SELECT' => 'id',
                'FROM'   => $table,
                'WHERE'  => [$statusColumn => $processing, 'claimed_at' => ['<', date('Y-m-d H:i:s', time() - max(60, $olderThanSeconds))]],
                'LIMIT'  => 200,
            ]) as $row) {
                $ids[] = (int) $row['id'];
            }
            if ($ids === []) {     // an empty IN list throws in GLPI
                return 0;
            }
            $DB->update($table, [$statusColumn => $needsAttention], ['id' => $ids, $statusColumn => $processing]);
            return count($ids);
        } catch (\Throwable $e) {
            self::log('[guard] flagStuck failed on ' . $table . ': ' . \get_class($e));
            return 0;
        }
    }

    /**
     * How many claims need a human: rows still in $processing or already in $needsAttention. For the banner and the
     * menu / tab counter of the review screen (0 on any error). flagStuck() is what moves a dead "processing" claim
     * to $needsAttention: call it from the plugin's existing cron and when the review page loads, otherwise nothing
     * ever flips it. The review UI must LIST both statuses (a list limited to 'pending' hides them) with a manual
     * retry / dismiss action; only a human moves such a row back to pending.
     */
    public static function attentionCount(string $table, string $processing = 'processing', string $needsAttention = 'needs_attention', string $statusColumn = 'status'): int
    {
        global $DB;
        if (!preg_match(self::IDENT, $table) || !preg_match(self::IDENT, $statusColumn)) {
            return 0;
        }
        try {
            foreach ($DB->request([
                'COUNT' => 'cpt',
                'FROM'  => $table,
                'WHERE' => [$statusColumn => [$processing, $needsAttention]],
            ]) as $row) {
                return (int) $row['cpt'];
            }
        } catch (\Throwable $e) {
            self::log('[guard] attentionCount failed on ' . $table . ': ' . \get_class($e));
        }
        return 0;
    }

    // ------------------------------------------------------------------ run-level mutual exclusion (optional)

    /**
     * Non-blocking named lock so cron and "Sync now" cannot run the same job at once. false = someone else holds it,
     * or the lock could not be taken because of an error (the two are told apart in the log). Fail closed.
     */
    public static function lock(string $name): bool
    {
        global $DB;
        try {
            return (bool) $DB->getLock(self::lockName($name));
        } catch (\Throwable $e) {
            self::log('[guard] lock "' . $name . '" could not be taken (error, not contention): ' . \get_class($e));
            return false;   // fail closed: no lock, no run
        }
    }

    public static function unlock(string $name): void
    {
        global $DB;
        try {
            $DB->releaseLock(self::lockName($name));
        } catch (\Throwable $e) {
            // released anyway when the DB connection closes
        }
    }

    // ------------------------------------------------------------------ compat

    /** Rows changed by the last UPDATE. 11: affectedRows(); 12: getAffectedRows() (affectedRows() is deprecated there). */
    public static function affectedRows(): int
    {
        global $DB;
        return method_exists($DB, 'getAffectedRows') ? (int) $DB->getAffectedRows() : (int) $DB->affectedRows();
    }

    /**
     * MySQL / MariaDB refuse a GET_LOCK name over 64 characters, and DBmysql::getLock() prepends "<database>." to
     * ours, so the room left depends on the database name. A longer name is shortened and ends in an 8-character
     * hash of the full name, so two long names do not collide (plain truncation would).
     */
    private static function lockName(string $name): string
    {
        global $DB;
        $full = 'defendersync_' . (string) preg_replace('/[^A-Za-z0-9_]/', '', $name);
        $room = max(12, 63 - strlen((string) ($DB->dbdefault ?? '')));
        if (strlen($full) <= $room) {
            return $full;
        }
        return substr($full, 0, $room - 9) . '_' . substr(md5($full), 0, 8);
    }

    private static function log(string $message): void
    {
        try {
            \Toolbox::logInFile(self::LOG, $message . "\n", true);
        } catch (\Throwable $e) {
            // logging must never break the run
        }
    }
}
